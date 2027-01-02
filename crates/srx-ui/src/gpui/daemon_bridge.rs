//! Bounded async background IPC dispatcher, wakeup flag, and MCP DTO scrubbing
//! (`design/reliability.md` Phase 3).

use crate::daemon::{
    DesktopDaemonClient, DesktopLiveAction, DesktopLiveResult, DesktopLiveState, WorkerRequestMeta,
};
use crate::gpui_app::SharbhDesktopView;
use crate::terminal::{DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS, TerminalScreen};
use gpui::{AsyncApp, Context, WeakEntity};
use srx_kit::{PacingTier, PartRegion, SurfaceError};
use srx_proto::{McpCallResp, McpGrantDto, SwarmEventSubscribeRequest};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

/// Zero-dependency async wakeup flag signaled by [`crate::daemon::DaemonWorker`].
#[derive(Default)]
pub(crate) struct WakeupFlag {
    state: std::sync::Mutex<(bool, Option<std::task::Waker>)>,
}

impl WakeupFlag {
    pub(crate) fn notify(&self) {
        let waker = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = true;
            guard.1.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn wait(&self) -> WakeupFuture<'_> {
        WakeupFuture { flag: self }
    }
}

pub(crate) struct WakeupFuture<'a> {
    flag: &'a WakeupFlag,
}

impl std::future::Future for WakeupFuture<'_> {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let mut guard = self.flag.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.0 {
            guard.0 = false;
            guard.1 = None;
            std::task::Poll::Ready(())
        } else {
            guard.1 = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
    }
}

pub(crate) type BgIpcApplyFn = Box<dyn FnOnce(&mut SharbhDesktopView) + Send + 'static>;
pub(crate) type BgIpcTask = Box<dyn FnOnce() -> BgIpcApplyFn + Send + 'static>;

pub(crate) const BG_IPC_QUEUE_CAP: usize = 64;
pub(crate) const BG_IPC_CHAT_QUEUE_CAP: usize = 16;

/// Bounded, lazily spawned background IPC dispatcher that runs blocking daemon RPCs
/// off the GPUI UI thread and marshals view mutations back via [`WakeupFlag`].
///
/// Long-running chat turns run on a dedicated `"srx-ui-bg-chat"` lane so control RPCs
/// (`/interrupt`, approvals, session refreshes) never block behind an active turn.
pub(crate) struct BgIpcDispatcher {
    tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<BgIpcTask>>>,
    chat_tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<BgIpcTask>>>,
    apply_tx: std::sync::mpsc::Sender<BgIpcApplyFn>,
    apply_rx: std::sync::Mutex<std::sync::mpsc::Receiver<BgIpcApplyFn>>,
    wakeup: std::sync::Arc<WakeupFlag>,
}

impl BgIpcDispatcher {
    pub(crate) fn new(wakeup: std::sync::Arc<WakeupFlag>) -> Self {
        let (apply_tx, apply_rx) = std::sync::mpsc::channel();
        Self {
            tx: std::sync::Mutex::new(None),
            chat_tx: std::sync::Mutex::new(None),
            apply_tx,
            apply_rx: std::sync::Mutex::new(apply_rx),
            wakeup,
        }
    }

    pub(crate) fn is_running(&self) -> bool {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).is_some()
            || self
                .chat_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
    }

    fn submit_on_lane(
        &self,
        slot: &std::sync::Mutex<Option<std::sync::mpsc::SyncSender<BgIpcTask>>>,
        thread_name: &'static str,
        cap: usize,
        task: BgIpcTask,
    ) -> bool {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let (tx, rx) = std::sync::mpsc::sync_channel::<BgIpcTask>(cap);
            let apply_tx = self.apply_tx.clone();
            let wakeup = std::sync::Arc::clone(&self.wakeup);
            let spawned = std::thread::Builder::new()
                .name(thread_name.to_owned())
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        let apply = job();
                        if apply_tx.send(apply).is_err() {
                            break;
                        }
                        wakeup.notify();
                    }
                });
            if spawned.is_err() {
                return false;
            }
            *guard = Some(tx);
        }
        match guard.as_ref() {
            Some(tx) => tx.try_send(task).is_ok(),
            None => false,
        }
    }

    pub(crate) fn submit(&self, task: BgIpcTask) -> bool {
        self.submit_on_lane(&self.tx, "srx-ui-bg-ipc", BG_IPC_QUEUE_CAP, task)
    }

    pub(crate) fn submit_chat(&self, task: BgIpcTask) -> bool {
        self.submit_on_lane(&self.chat_tx, "srx-ui-bg-chat", BG_IPC_CHAT_QUEUE_CAP, task)
    }

    pub(crate) fn take_pending(&self) -> Vec<BgIpcApplyFn> {
        let mut out = Vec::new();
        let guard = self.apply_rx.lock().unwrap_or_else(|e| e.into_inner());
        while let Ok(apply) = guard.try_recv() {
            out.push(apply);
        }
        out
    }
}

impl Drop for BgIpcDispatcher {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tx.lock() {
            let _ = guard.take();
        }
        if let Ok(mut guard) = self.chat_tx.lock() {
            let _ = guard.take();
        }
    }
}

pub(crate) fn extract_quota_updated_revision(
    events: &[srx_proto::DaemonEventFrame],
) -> Option<u64> {
    events
        .iter()
        .filter(|ev| matches!(ev.topic.as_str(), "quota.updated" | "quota"))
        .filter_map(|ev| {
            serde_json::from_str::<serde_json::Value>(&ev.payload_json)
                .ok()
                .and_then(|v| v.get("quota_revision").and_then(serde_json::Value::as_u64))
        })
        .max()
}

pub(crate) fn extract_host_discovery_updated_epoch(
    events: &[srx_proto::DaemonEventFrame],
) -> Option<u64> {
    events
        .iter()
        .filter(|ev| ev.topic == srx_proto::HOST_DISCOVERY_EVENT_TOPIC)
        .filter_map(|ev| {
            serde_json::from_str::<serde_json::Value>(&ev.payload_json)
                .ok()
                .and_then(|v| v.get("discovery_epoch").and_then(serde_json::Value::as_u64))
        })
        .max()
}

pub(crate) fn extract_host_usage_rollup_updated_epoch(
    events: &[srx_proto::DaemonEventFrame],
) -> Option<u64> {
    events
        .iter()
        .filter(|ev| ev.topic == srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC)
        .filter_map(|ev| {
            serde_json::from_str::<serde_json::Value>(&ev.payload_json)
                .ok()
                .and_then(|v| v.get("rollup_epoch").and_then(serde_json::Value::as_u64))
        })
        .max()
}

impl SharbhDesktopView {
    /// Dispatches a blocking daemon RPC onto the bounded background IPC worker thread.
    pub(crate) fn dispatch_bg_ipc<F>(&self, work: F) -> bool
    where
        F: FnOnce() -> BgIpcApplyFn + Send + 'static,
    {
        self.bg_ipc.submit(Box::new(work))
    }

    /// Dispatches a long-running blocking chat turn RPC onto the dedicated chat IPC lane so
    /// control RPCs (`/interrupt`, approvals, session refreshes) never queue behind an active turn.
    pub(crate) fn dispatch_bg_chat_ipc<F>(&self, work: F) -> bool
    where
        F: FnOnce() -> BgIpcApplyFn + Send + 'static,
    {
        self.bg_ipc.submit_chat(Box::new(work))
    }

    /// Drains completed background IPC apply callbacks without blocking.
    pub(crate) fn drain_bg_ipc_callbacks(&mut self) -> usize {
        let pending = self.bg_ipc.take_pending();
        let count = pending.len();
        for apply in pending {
            apply(self);
        }
        count
    }
}

pub(crate) fn scrub_mcp_text_bounded(text: &str, max_bytes: usize) -> String {
    use srx_policy::{LinearSecretMatcher, SecretMatcher};
    let (clean, _) = LinearSecretMatcher::new().redact(text);
    let stripped: String = clean
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if stripped.len() <= max_bytes {
        return stripped;
    }
    let mut end = max_bytes;
    while end > 0 && !stripped.is_char_boundary(end) {
        end -= 1;
    }
    stripped[..end].to_owned()
}

pub(crate) fn scrub_mcp_grant_dto(mut grant: McpGrantDto) -> McpGrantDto {
    grant.session_id = scrub_mcp_text_bounded(&grant.session_id, 96);
    grant.server_id = scrub_mcp_text_bounded(&grant.server_id, 96);
    grant.tool_name = scrub_mcp_text_bounded(&grant.tool_name, 96);
    grant.schema_digest_hex = scrub_mcp_text_bounded(&grant.schema_digest_hex, 64);
    grant.tool_fingerprint_hex = scrub_mcp_text_bounded(&grant.tool_fingerprint_hex, 64);
    grant
}

pub(crate) fn scrub_mcp_call_resp(mut resp: McpCallResp) -> McpCallResp {
    resp.session_id = scrub_mcp_text_bounded(&resp.session_id, 96);
    resp.server_id = scrub_mcp_text_bounded(&resp.server_id, 96);
    resp.tool_name = scrub_mcp_text_bounded(&resp.tool_name, 96);
    resp.policy_verdict = scrub_mcp_text_bounded(&resp.policy_verdict, 64);
    resp.result_json = scrub_mcp_text_bounded(&resp.result_json, 4_096);
    resp.error = resp.error.take().map(|e| scrub_mcp_text_bounded(&e, 240));
    resp.stderr_tail = resp
        .stderr_tail
        .take()
        .map(|s| scrub_mcp_text_bounded(&s, 512));
    resp
}

impl SharbhDesktopView {
    /// Applies a [`DesktopLiveState`] snapshot to selections, emulators, and thread lists.
    pub fn apply_daemon_snapshot(&mut self, state: DesktopLiveState) {
        let is_kiosk = self.shell.is_kiosk_tv();
        let connected = state.connected;
        let wt_count = state.worktrees.len();
        let sess_count = state.sessions.len();
        let approval_count = state.pending_approval_count;
        let gate_count = state.open_gate_count;

        let live_worktrees: BTreeSet<String> =
            state.worktrees.iter().map(|w| w.id.clone()).collect();
        let live_runs: BTreeSet<String> = state.runs.iter().map(|r| r.id.clone()).collect();
        let live_sessions: BTreeSet<String> = state
            .sessions
            .iter()
            .map(|s| s.session_id.clone())
            .collect();
        let first_wt = state.worktrees.first().map(|w| w.id.clone());
        let first_run = state.runs.first().map(|r| r.id.clone());
        let first_sess = state.sessions.first().map(|s| s.session_id.clone());

        self.oc.threads = state.threads.clone();
        self.oc.thread_checkpoints = state.thread_checkpoints.clone();
        self.oc.thread_queue = state.thread_queue.clone();
        if let Some(id) = &self.oc.active_thread_id
            && !self.oc.threads.iter().any(|t| &t.id == id)
        {
            self.oc.active_thread_id = None;
        }
        if self.oc.active_thread_id.is_none() {
            self.oc.active_thread_id = self.oc.threads.first().map(|t| t.id.clone());
        }

        let _ = self.shell.apply_live_state_snapshot(state);
        self.observe_quota_rotation();
        if is_kiosk {
            self.tv_disconnected_secs = 0;
        }
        let prev_wt = self.selected_worktree.clone();
        if let Some(id) = &self.selected_worktree
            && !live_worktrees.contains(id)
        {
            self.selected_worktree = None;
        }
        if self.selected_worktree.is_none() && !self.prefer_main_repo {
            self.selected_worktree = first_wt;
        }
        if self.selected_worktree != prev_wt {
            let next_wt = self.selected_worktree.clone();
            self.apply_worktree_workspace_scope(next_wt.as_deref());
        }
        if let Some(id) = &self.selected_run
            && !live_runs.contains(id)
        {
            self.selected_run = None;
        }
        if self.selected_run.is_none() {
            self.selected_run = first_run;
        }
        if connected {
            self.evict_removed_sessions(&live_sessions);
        }
        if self.selected_session.is_none() {
            self.selected_session = first_sess;
        }
        if let Some(sid) = self.selected_session.clone() {
            self.ensure_terminal_emulator(&sid);
        }
        self.status_message = match (approval_count, gate_count) {
            (0, 0) => format!("Synced · {wt_count} worktrees · {sess_count} sessions"),
            (a, 0) => {
                format!("Synced · {wt_count} worktrees · {sess_count} sessions · {a} approvals")
            }
            (0, g) => format!("Synced · {wt_count} worktrees · {sess_count} sessions · {g} gates"),
            (a, g) => format!(
                "Synced · {wt_count} worktrees · {sess_count} sessions · {a} approvals · {g} gates"
            ),
        };
        self.mark_region_dirty(PartRegion::TopBar);
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::StatusBar);
    }

    /// Decodes a local PNG/JPEG/WebP raster off the UI thread into the shared `<= 32 MiB` LRU cache.
    pub fn decode_preview_raster_async(
        &mut self,
        cache_key: String,
        raw_bytes: Vec<u8>,
        cx: &mut Context<'_, Self>,
    ) {
        if self.raster_cache.get(&cache_key).is_some() {
            return;
        }
        self.raster_decode_task = Some(cx.spawn(
            async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
                let decoded = cx
                    .background_executor()
                    .spawn(async move { crate::media::decode_local_raster_bounded(&raw_bytes) })
                    .await;
                let _ = this.update(cx, |view, cx| {
                    match decoded {
                        Ok(img) => {
                            let _ = view.raster_cache.insert(cache_key, img);
                            view.mark_region_dirty(PartRegion::MainStage);
                        }
                        Err(err) => {
                            view.status_message = format!("Raster decode blocked: {err}");
                        }
                    }
                    cx.notify();
                });
            },
        ));
    }

    /// Evicts a single decoded local raster preview on close.
    pub fn evict_preview_raster(&mut self, cache_key: &str) -> bool {
        self.raster_cache.evict(cache_key)
    }

    /// Drops all cached decoded local rasters.
    pub fn clear_preview_rasters(&mut self) {
        self.raster_cache.clear();
    }

    /// Starts the persistent 3-lane [`crate::daemon::DaemonWorker`] and async wakeup drain task.
    pub fn start_daemon_worker(&mut self, cx: &mut Context<'_, Self>) {
        if self.daemon_worker.is_some() {
            return;
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            return;
        };
        let wakeup = std::sync::Arc::clone(&self.daemon_wakeup);
        let notify_cb: crate::daemon::WorkerWakeupFn = std::sync::Arc::new(move || {
            wakeup.notify();
        });
        let client = DesktopDaemonClient::new(dir);
        let quota_sub =
            client.spawn_quota_event_subscriber(Some(std::sync::Arc::clone(&notify_cb)));
        let ui_sub = client.spawn_ui_event_subscriber(Some(std::sync::Arc::clone(&notify_cb)));
        let chat_driver =
            std::sync::Arc::new(crate::daemon::LiveDaemonBackendDriver::new(client.clone()));
        let (chat_ev_tx, chat_ev_rx) = std::sync::mpsc::channel::<srx_proto::ChatStreamEvent>();
        let sub_driver = std::sync::Arc::clone(&chat_driver);
        let sub_wake = std::sync::Arc::clone(&notify_cb);
        let _ = self.dispatch_bg_ipc(move || {
            use crate::daemon::BackendDriver;
            let _ = sub_driver.subscribe_events(
                0,
                Box::new(move |ev| {
                    let _ = chat_ev_tx.send(ev);
                }),
                Some(sub_wake),
            );
            Box::new(|_| {})
        });
        let worker = client.spawn_worker_with_wakeup(Some(notify_cb));
        self.daemon_worker = Some(worker);
        self.quota_event_sub = Some(quota_sub);
        self.ui_event_sub = Some(ui_sub);
        self.chat_backend_driver = Some(chat_driver);
        self.chat_events_rx = Some(chat_ev_rx);
        self.refresh_chat_backends_live();
        self.oc_refresh_all();
        let drain_wakeup = std::sync::Arc::clone(&self.daemon_wakeup);
        self.daemon_worker_drain_task = Some(cx.spawn(
            async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
                loop {
                    drain_wakeup.wait().await;
                    let Ok(keep_going) = this.update(cx, |view, cx| {
                        if view.daemon_worker.is_none() && !view.bg_ipc.is_running() {
                            return false;
                        }
                        if view.drain_daemon_worker_responses() > 0 {
                            cx.notify();
                        }
                        true
                    }) else {
                        break;
                    };
                    if !keep_going {
                        break;
                    }
                }
            },
        ));
    }

    /// Queues one action onto the persistent 3-lane [`crate::daemon::DaemonWorker`].
    pub fn submit_daemon_action(
        &mut self,
        action: DesktopLiveAction,
        session_id: Option<String>,
        is_global_control: bool,
    ) -> Result<u64, SurfaceError> {
        let Some(worker) = self.daemon_worker.as_ref() else {
            return Err(SurfaceError::Platform(
                "daemon worker not running".to_owned(),
            ));
        };
        self.daemon_req_seq = self.daemon_req_seq.wrapping_add(1);
        let req_id = self.daemon_req_seq;
        let meta = WorkerRequestMeta {
            req_id,
            worktree_id: self.selected_worktree.clone(),
            session_id,
            view_epoch: None,
            stream_seq: 0,
            is_global_control,
        };
        worker.submit_with_meta(meta, action)?;
        Ok(req_id)
    }

    /// Probes available local, cloud-proxy, and BYO ACP chat backends off the UI thread.
    pub fn refresh_chat_backends_live(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                use crate::daemon::BackendDriver;
                let driver =
                    crate::daemon::LiveDaemonBackendDriver::new(DesktopDaemonClient::new(sd));
                let res = driver.list_backends();
                Box::new(move |view| {
                    if let Ok(resp) = res {
                        view.chat_egress_tier = resp.egress_tier;
                        if view.selected_backend_id.is_none() {
                            view.selected_backend_id = resp
                                .backends
                                .iter()
                                .find(|b| b.available)
                                .map(|b| b.profile_id.clone());
                        }
                        view.chat_backends = resp.backends;
                    }
                })
            });
        }
    }

    /// Drains completed envelopes from [`crate::daemon::DaemonWorker`] and background IPC callbacks without blocking.
    pub fn drain_daemon_worker_responses(&mut self) -> usize {
        let mut count = self.drain_bg_ipc_callbacks();
        let mut pending_chat = Vec::new();
        if let Some(rx) = self.chat_events_rx.as_ref() {
            while let Ok(ev) = rx.try_recv() {
                pending_chat.push(ev);
            }
        }
        if !pending_chat.is_empty() {
            let now_ms = self.monotonic_origin.elapsed().as_millis() as u64;
            for ev in pending_chat {
                let _ = self.chat_stream.push_event(ev, now_ms);
            }
            let batch = self.drain_chat_stream_into_timeline();
            // A SnapshotReset means the daemon's replay ring already rolled past our cursor on
            // reconnect, so the in-view timeline is stale: reload the session from the daemon.
            if batch.saw_snapshot_reset
                || batch.events.iter().any(|ev| {
                    matches!(
                        ev.kind,
                        srx_proto::ChatStreamEventKind::ApprovalRequired { .. }
                    )
                })
            {
                let _ = self.submit_daemon_action(DesktopLiveAction::Refresh, None, true);
            }
            count += batch.events.len().max(1);
        }
        let Some(worker) = self.daemon_worker.as_ref() else {
            return count;
        };
        let mut drained = Vec::new();
        while let Some(env) = worker.try_recv_envelope() {
            drained.push(env);
        }
        let metrics = worker.metrics();
        self.shell.record_ipc_metrics(&metrics);
        count += drained.len();
        for env in drained {
            match env.result {
                Ok(DesktopLiveResult::Snapshot(snapshot)) => {
                    let rev = snapshot
                        .quota_summary
                        .as_ref()
                        .map(|q| q.quota_revision)
                        .or_else(|| snapshot.pool_status.as_ref().map(|p| p.quota_revision))
                        .unwrap_or(0);
                    if rev > self.last_quota_push_rev {
                        self.last_quota_push_rev = rev;
                    }
                    if let Some(ref discovery) = snapshot.host_discovery {
                        if discovery.discovery_epoch > self.last_discovery_push_epoch {
                            self.last_discovery_push_epoch = discovery.discovery_epoch;
                        }
                        let _ = self.oc.apply_host_discovery(discovery.clone());
                    }
                    if !self.shell.is_kiosk_tv()
                        && let Some(ref rollup) = snapshot.host_usage_rollup
                    {
                        if rollup.rollup_epoch > self.last_usage_rollup_push_epoch {
                            self.last_usage_rollup_push_epoch = rollup.rollup_epoch;
                        }
                        let _ = self.oc.apply_host_usage_rollup(rollup.clone());
                    }
                    self.apply_daemon_snapshot(*snapshot);
                }
                Ok(DesktopLiveResult::HostDiscovery(Some(resp))) => {
                    if resp.discovery_epoch > self.last_discovery_push_epoch {
                        self.last_discovery_push_epoch = resp.discovery_epoch;
                    }
                    if self.oc.apply_host_discovery(resp) {
                        self.mark_region_dirty(PartRegion::MainStage);
                        self.mark_region_dirty(PartRegion::StatusBar);
                    }
                }
                Ok(DesktopLiveResult::HostDiscovery(None)) => {}
                Ok(DesktopLiveResult::HostUsageRollup(Some(resp))) => {
                    if !self.shell.is_kiosk_tv() {
                        if resp.rollup_epoch > self.last_usage_rollup_push_epoch {
                            self.last_usage_rollup_push_epoch = resp.rollup_epoch;
                        }
                        if self.oc.apply_host_usage_rollup(resp) {
                            self.mark_region_dirty(PartRegion::MainStage);
                        }
                    }
                }
                Ok(DesktopLiveResult::HostUsageRollup(None)) => {}
                Ok(DesktopLiveResult::SessionOutputV2(resp)) => {
                    if let Some(sid) = env.meta.session_id
                        && self.apply_session_read_v2_result(sid, resp)
                    {
                        self.mark_region_dirty(PartRegion::TerminalDock);
                    }
                }
                Ok(DesktopLiveResult::SessionOutput(resp)) => {
                    if let Some(sid) = env.meta.session_id {
                        let after_seq = *self.session_cursors.get(&sid).unwrap_or(&0);
                        self.session_cursors.insert(sid.clone(), resp.next_seq);
                        if !resp.data_utf8.is_empty() && resp.next_seq > after_seq {
                            self.terminal_emulators
                                .entry(sid)
                                .or_insert_with(|| {
                                    TerminalScreen::new(DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS)
                                })
                                .feed(&resp.data_utf8);
                            self.stream_poll_count = self.stream_poll_count.saturating_add(1);
                            self.mark_region_dirty(PartRegion::TerminalDock);
                        } else if resp.next_seq != after_seq || !resp.alive {
                            self.mark_region_dirty(PartRegion::TerminalDock);
                        }
                    }
                }
                Ok(DesktopLiveResult::SwarmEvents(events)) => {
                    if !events.is_empty() && self.apply_polled_swarm_events(events) > 0 {
                        self.mark_region_dirty(PartRegion::StatusBar);
                    }
                }
                Err(_) if self.shell.is_kiosk_tv() => {
                    self.tv_disconnected_secs = self.tv_disconnected_secs.saturating_add(1);
                    self.mark_region_dirty(PartRegion::StatusBar);
                }
                Ok(res) => {
                    if self.apply_outliner_live_result(res) {
                        self.mark_region_dirty(PartRegion::MainStage);
                    }
                }
                Err(err) => {
                    self.status_message = format!("Daemon error: {err}");
                    if self.outliner.active {
                        self.outliner.last_error = Some(err.to_string());
                        self.outliner.save_in_flight = false;
                        self.mark_region_dirty(PartRegion::MainStage);
                    }
                    self.mark_region_dirty(PartRegion::StatusBar);
                }
            }
        }
        let quota_events = self
            .quota_event_sub
            .as_ref()
            .map(crate::daemon::QuotaEventSubscriber::drain)
            .unwrap_or_default();
        if let Some(push_rev) = extract_quota_updated_revision(&quota_events) {
            let applied_rev = self
                .shell
                .live_state()
                .quota_summary
                .as_ref()
                .map(|q| q.quota_revision)
                .or_else(|| {
                    self.shell
                        .live_state()
                        .pool_status
                        .as_ref()
                        .map(|p| p.quota_revision)
                })
                .unwrap_or(0);
            if push_rev > applied_rev && push_rev > self.last_quota_push_rev {
                self.last_quota_push_rev = push_rev;
                self.mark_region_dirty(PartRegion::StatusBar);
                let _ = self.submit_daemon_action(DesktopLiveAction::Refresh, None, true);
                count += 1;
            }
        }
        if let Some(push_epoch) = extract_host_discovery_updated_epoch(&quota_events) {
            let applied_epoch = self
                .shell
                .live_state()
                .host_discovery
                .as_ref()
                .map_or(0, |d| d.discovery_epoch);
            if push_epoch > applied_epoch && push_epoch > self.last_discovery_push_epoch {
                self.last_discovery_push_epoch = push_epoch;
                self.mark_region_dirty(PartRegion::StatusBar);
                let _ = self.submit_daemon_action(
                    DesktopLiveAction::HostDiscoveryStatus {
                        force_refresh: false,
                    },
                    None,
                    false,
                );
                count += 1;
            }
        }
        if !self.shell.is_kiosk_tv()
            && let Some(push_epoch) = extract_host_usage_rollup_updated_epoch(&quota_events)
        {
            let applied_epoch = self
                .shell
                .live_state()
                .host_usage_rollup
                .as_ref()
                .map_or(0, |r| r.rollup_epoch);
            if push_epoch > applied_epoch && push_epoch > self.last_usage_rollup_push_epoch {
                self.last_usage_rollup_push_epoch = push_epoch;
                self.mark_region_dirty(PartRegion::StatusBar);
                let _ = self.submit_daemon_action(
                    DesktopLiveAction::HostUsageRollup {
                        force_rescan: false,
                    },
                    None,
                    false,
                );
                count += 1;
            }
        }
        let ui_events = self
            .ui_event_sub
            .as_ref()
            .map(crate::daemon::UiEventSubscriber::drain)
            .unwrap_or_default();
        if !ui_events.is_empty() {
            count += self.apply_ui_event_frames(&ui_events);
        }
        count
    }

    /// Applies drained `"ui"` topic push frames (`CMD_PALETTE_SUMMON`, `CMD_DEEP_LINK_DISPATCH`).
    pub fn apply_ui_event_frames(&mut self, frames: &[srx_proto::DaemonEventFrame]) -> usize {
        let mut applied = 0usize;
        for frame in frames {
            match crate::daemon::parse_ui_event_frame(frame) {
                Some(crate::daemon::UiPushAction::PaletteSummon { query }) => {
                    self.apply_palette_summon(query.as_deref());
                    self.mark_region_dirty(PartRegion::TopBar);
                    self.mark_region_dirty(PartRegion::StatusBar);
                    applied += 1;
                }
                Some(crate::daemon::UiPushAction::DeepLink(resp)) => {
                    self.apply_deep_link_dispatch(&resp);
                    self.mark_region_dirty(PartRegion::TopBar);
                    self.mark_region_dirty(PartRegion::MainStage);
                    self.mark_region_dirty(PartRegion::StatusBar);
                    applied += 1;
                }
                None => {}
            }
        }
        applied
    }

    /// Restarts the background stream loop if it halted under `Dormant0Hz` and is now active.
    pub fn wake_live_stream_loop(&mut self, cx: &mut Context<'_, Self>) {
        if !self.live_stream_loop_running && self.stream_interval_ms().is_some() {
            self.start_live_stream_loop(cx);
        }
    }

    /// Spawns a paced background loop that halts completely under `Dormant0Hz`.
    pub fn start_live_stream_loop(&mut self, cx: &mut Context<'_, Self>) {
        if self.live_stream_loop_running || self.stream_interval_ms().is_none() {
            return;
        }
        self.start_daemon_worker(cx);
        self.live_stream_loop_running = true;
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let started = std::time::Instant::now();
            let mut swarm_elapsed_ms: u64 = 0;
            let mut pressure_elapsed_ms: u64 = 0;
            let mut cached_client: Option<(PathBuf, std::sync::Arc<DesktopDaemonClient>)> = None;
            loop {
                let Ok((interval, tier, kiosk_tv, state_dir_opt, has_worker, targets)) = this
                    .read_with(cx, |view, _| {
                        let mut reqs = Vec::new();
                        if let Some(sel) = view.selected_session.as_deref() {
                            let (after_seq, expected_generation) = view.session_read_v2_params(sel);
                            reqs.push((sel.to_owned(), after_seq, expected_generation));
                        }
                        for sess in &view.shell.live_state().sessions {
                            if reqs.len() >= 5 {
                                break;
                            }
                            if reqs.iter().any(|(id, _, _)| id == &sess.session_id) {
                                continue;
                            }
                            let (after_seq, expected_generation) =
                                view.session_read_v2_params(&sess.session_id);
                            reqs.push((sess.session_id.clone(), after_seq, expected_generation));
                        }
                        (
                            view.stream_interval_ms(),
                            view.active_pacing_tier(),
                            view.shell.is_kiosk_tv(),
                            view.shell.daemon_state_dir(),
                            view.daemon_worker.is_some(),
                            reqs,
                        )
                    })
                else {
                    break;
                };
                let Some(wait_ms) = interval else {
                    let _ = this.update(cx, |view, _| {
                        view.live_stream_loop_running = false;
                    });
                    break;
                };
                if tier == PacingTier::Dormant0Hz {
                    let _ = this.update(cx, |view, _| {
                        view.live_stream_loop_running = false;
                    });
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(wait_ms))
                    .await;
                let elapsed_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                let Ok(should_wake) =
                    this.update(cx, |view, _| view.shell.pacer.should_wake(elapsed_us, tier))
                else {
                    break;
                };
                if !should_wake {
                    continue;
                }
                swarm_elapsed_ms = swarm_elapsed_ms.saturating_add(wait_ms);
                pressure_elapsed_ms = pressure_elapsed_ms.saturating_add(wait_ms);

                if kiosk_tv {
                    if has_worker {
                        let updated = this.update(cx, |view, _| {
                            view.tv_minute_tick = started.elapsed().as_secs() / 60;
                            let _ =
                                view.submit_daemon_action(DesktopLiveAction::Refresh, None, true);
                        });
                        if updated.is_err() {
                            break;
                        }
                    } else if let Some(state_dir) = state_dir_opt {
                        let client = match &cached_client {
                            Some((dir, c)) if *dir == state_dir => std::sync::Arc::clone(c),
                            _ => {
                                let c = std::sync::Arc::new(DesktopDaemonClient::new(
                                    state_dir.clone(),
                                ));
                                cached_client = Some((state_dir, std::sync::Arc::clone(&c)));
                                c
                            }
                        };
                        let refresh_res = cx
                            .background_executor()
                            .spawn(async move { client.execute(DesktopLiveAction::Refresh) })
                            .await;
                        let updated = this.update(cx, |view, cx| {
                            view.tv_minute_tick = started.elapsed().as_secs() / 60;
                            match refresh_res {
                                Ok(DesktopLiveResult::Snapshot(snapshot)) => {
                                    view.tv_disconnected_secs = 0;
                                    view.shell.daemon_snapshot = snapshot.to_snapshot();
                                    view.mark_region_dirty(PartRegion::StatusBar);
                                }
                                _ => {
                                    view.tv_disconnected_secs =
                                        view.tv_disconnected_secs.saturating_add(1);
                                    view.mark_region_dirty(PartRegion::StatusBar);
                                }
                            }
                            cx.notify();
                        });
                        if updated.is_err() {
                            break;
                        }
                    }
                    continue;
                }

                if !targets.is_empty() && has_worker {
                    let queued = this.update(cx, |view, _| {
                        view.maybe_flush_outliner_autosave();
                        for (sid, after_seq, expected_generation) in targets {
                            let _ = view.submit_daemon_action(
                                DesktopLiveAction::ReadSessionV2(srx_proto::SessionReadV2Req {
                                    session_id: sid.clone(),
                                    after_seq,
                                    expected_generation,
                                    max_bytes: Some(16_384),
                                }),
                                Some(sid),
                                false,
                            );
                        }
                    });
                    if queued.is_err() {
                        break;
                    }
                } else if has_worker {
                    let queued = this.update(cx, |view, _| {
                        view.maybe_flush_outliner_autosave();
                    });
                    if queued.is_err() {
                        break;
                    }
                }
                if swarm_elapsed_ms >= 1000 && has_worker {
                    swarm_elapsed_ms = 0;
                    let queued = this.update(cx, |view, _| {
                        let _ = view.submit_daemon_action(
                            DesktopLiveAction::SubscribeSwarmEvents(SwarmEventSubscribeRequest {
                                run_id: None,
                                max_events: 16,
                            }),
                            None,
                            true,
                        );
                    });
                    if queued.is_err() {
                        break;
                    }
                }
                if pressure_elapsed_ms >= 2_000
                    && let Some(state_dir) = state_dir_opt
                {
                    pressure_elapsed_ms = 0;
                    let ack_state_dir = state_dir.clone();
                    let fetched = cx
                        .background_executor()
                        .spawn(async move {
                            DesktopDaemonClient::new(state_dir)
                                .subscribe_ui_pressure(Duration::from_millis(25))
                        })
                        .await;
                    if let Ok(events) = fetched
                        && !events.is_empty()
                    {
                        let push_res = this.update(cx, |view, cx| {
                            let (applied, yield_ack) = view.apply_live_pressure_events(&events);
                            if applied > 0 {
                                cx.notify();
                            }
                            yield_ack
                        });
                        match push_res {
                            Ok(Some(ack)) => {
                                cx.background_executor()
                                    .spawn(async move {
                                        let _ = DesktopDaemonClient::new(ack_state_dir)
                                            .report_ui_effects_yield_ack(&ack);
                                    })
                                    .detach();
                            }
                            Ok(None) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::extract_quota_updated_revision;

    #[test]
    fn quota_updated_push_parser_extracts_max_revision_and_ignores_unrelated_topics() {
        let events = vec![
            srx_proto::DaemonEventFrame {
                seq: 1,
                topic: "swarm.progress".to_owned(),
                payload_json: r#"{"quota_revision":99}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 2,
                topic: "quota.updated".to_owned(),
                payload_json: r#"{"quota_revision":4}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 3,
                topic: "quota".to_owned(),
                payload_json: r#"{"quota_revision":7}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 4,
                topic: "quota.updated".to_owned(),
                payload_json: "not-json".to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 5,
                topic: "quota.updated".to_owned(),
                payload_json: r#"{"other":12}"#.to_owned(),
            },
        ];
        assert_eq!(extract_quota_updated_revision(&events), Some(7));
        assert_eq!(extract_quota_updated_revision(&events[..1]), None);
        assert_eq!(extract_quota_updated_revision(&[]), None);
    }

    #[test]
    fn host_discovery_updated_push_parser_extracts_max_epoch() {
        use super::extract_host_discovery_updated_epoch;
        let events = vec![
            srx_proto::DaemonEventFrame {
                seq: 1,
                topic: "quota.updated".to_owned(),
                payload_json: r#"{"discovery_epoch":50}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 2,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: r#"{"discovery_epoch":2,"probe_stage":"LocalReady"}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 3,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: r#"{"discovery_epoch":9,"probe_stage":"FullReady"}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 4,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: "bad-json".to_owned(),
            },
        ];
        assert_eq!(extract_host_discovery_updated_epoch(&events), Some(9));
        assert_eq!(extract_host_discovery_updated_epoch(&events[..1]), None);
        assert_eq!(extract_host_discovery_updated_epoch(&[]), None);

        let rollup_events = vec![
            srx_proto::DaemonEventFrame {
                seq: 1,
                topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                payload_json:
                    r#"{"enabled":true,"rollup_epoch":4,"files_tracked":2,"provider_count":1}"#
                        .to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 2,
                topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                payload_json:
                    r#"{"enabled":true,"rollup_epoch":11,"files_tracked":5,"provider_count":3}"#
                        .to_owned(),
            },
        ];
        assert_eq!(
            super::extract_host_usage_rollup_updated_epoch(&rollup_events),
            Some(11)
        );
        assert_eq!(
            super::extract_host_usage_rollup_updated_epoch(&events[..1]),
            None
        );
    }

    #[test]
    fn bg_ipc_dispatcher_runs_control_ipc_while_chat_lane_is_blocked() {
        use super::{BgIpcDispatcher, Duration, WakeupFlag};
        let wakeup = std::sync::Arc::new(WakeupFlag::default());
        let dispatcher = BgIpcDispatcher::new(wakeup);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        assert!(dispatcher.submit_chat(Box::new(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
            Box::new(|view| view.status_message = "chat-done".to_owned())
        })));
        assert!(started_rx.recv_timeout(Duration::from_secs(2)).is_ok());

        assert!(dispatcher.submit(Box::new(|| {
            Box::new(|view| view.status_message = "control-done".to_owned())
        })));

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut control_arrived = false;
        while std::time::Instant::now() < deadline {
            if !dispatcher.take_pending().is_empty() {
                control_arrived = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            control_arrived,
            "control RPC must complete while chat lane is blocked"
        );

        let _ = release_tx.send(());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut chat_arrived = false;
        while std::time::Instant::now() < deadline {
            if !dispatcher.take_pending().is_empty() {
                chat_arrived = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(chat_arrived, "chat task must complete after release");
    }
}
