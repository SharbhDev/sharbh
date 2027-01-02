//! Overlay, popover, focus stack, approval capsule, and tool-selection state
//! methods for [`SharbhDesktopView`] (`design/reliability.md` Phase 3 Slice 2).

use crate::daemon::{DesktopDaemonClient, DesktopLiveAction, DesktopLiveResult};
use crate::gpui_app::{
    InputTarget, PendingThreadJoin, QuotaOverrideScope, ReviewSubTab, RotationNotice,
    SettingsSection, SharbhDesktopView,
};
use srx_kit::{OverlayKind, PartRegion, SurfaceError};

impl SharbhDesktopView {
    /// Computes passive Wave 3 attention counters (`0 Hz` when dormant).
    #[must_use]
    pub fn tool_badge_counts(&self) -> srx_kit::ToolBadgeCounts {
        let live = self.shell.live_state();
        let (active_tasks, failed_tasks) = match self.last_bg_tasks.as_ref() {
            Some(bg) => (bg.active_count, bg.failed_count),
            None => {
                let active = live.runs.iter().filter(|r| r.status == "active").count();
                let failed = live.runs.iter().filter(|r| r.status == "failed").count();
                (
                    u16::try_from(active).unwrap_or(u16::MAX),
                    u16::try_from(failed).unwrap_or(u16::MAX),
                )
            }
        };
        let unread_review_hunks =
            u16::try_from(self.shell.diff_review.hunks.len()).unwrap_or(u16::MAX);
        let failed_terminals = u16::try_from(
            live.sessions
                .iter()
                .filter(|s| s.exit_code.is_some_and(|c| c != 0))
                .count(),
        )
        .unwrap_or(u16::MAX);
        let pending_approvals = u16::try_from(
            live.pending_approval_count
                .saturating_add(live.open_gate_count),
        )
        .unwrap_or(u16::MAX);
        srx_kit::ToolBadgeCounts {
            active_tasks,
            failed_tasks,
            unread_review_hunks,
            failed_terminals,
            pending_approvals,
        }
    }

    /// Refreshes the unified background-tasks rollup over `CMD_BG_TASKS_SUMMARY` (`0x00CB`).
    pub fn refresh_bg_tasks_summary(
        &mut self,
        include_completed: bool,
    ) -> Result<srx_proto::BgTasksSummaryResp, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "daemon state_dir not attached".to_owned(),
            ));
        };
        let resp = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).bg_tasks_summary(
            &srx_proto::BgTasksSummaryReq {
                include_completed,
                limit: 64,
            },
        )?;
        self.status_message = format!(
            "Tasks: {} active, {} failed.",
            resp.active_count, resp.failed_count
        );
        self.last_bg_tasks = Some(resp.clone());
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.mark_region_dirty(PartRegion::TopBar);
        Ok(resp)
    }

    pub(crate) fn refresh_bg_tasks_summary_async(&mut self, include_completed: bool) {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return;
        };
        let _ = self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).bg_tasks_summary(
                &srx_proto::BgTasksSummaryReq {
                    include_completed,
                    limit: 64,
                },
            );
            Box::new(move |view| match result {
                Ok(resp) => {
                    view.status_message = format!(
                        "Tasks: {} active, {} failed.",
                        resp.active_count, resp.failed_count
                    );
                    view.last_bg_tasks = Some(resp);
                    view.mark_region_dirty(PartRegion::DiffDrawer);
                    view.mark_region_dirty(PartRegion::TopBar);
                }
                Err(err) => {
                    view.status_message = format!("Tasks sync failed: {err}");
                }
            })
        });
    }

    /// Probes lazy `srx-webview` health posture via `CMD_WEBVIEW_HEALTH` (`0x00CC`).
    pub fn probe_webview_health(&mut self) -> Result<srx_proto::WebviewHealthResp, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "daemon state_dir not attached".to_owned(),
            ));
        };
        let health = self
            .shell
            .subsystems_mut()
            .webview_bridge
            .probe_daemon_health(&dir)?;
        self.status_message = format!(
            "WebView health: {:?} (available_in_build={}).",
            health.state, health.available_in_build
        );
        self.last_webview_health = Some(health.clone());
        Ok(health)
    }

    /// Queries bounded media metadata and handoff posture via `CMD_MEDIA_STAT_RANGE` (`0x00CA`).
    pub fn stat_workspace_media(
        &mut self,
        worktree_id: impl Into<String>,
        rel_path: impl Into<String>,
    ) -> Result<srx_proto::MediaStatRangeResp, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "daemon state_dir not attached".to_owned(),
            ));
        };
        let resp = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).media_stat_range(
            &srx_proto::MediaStatRangeReq {
                worktree_id: worktree_id.into(),
                rel_path: rel_path.into(),
            },
        )?;
        self.status_message = if resp.os_handoff_required {
            format!("Media '{}' requires OS Open in Viewer.", resp.rel_path)
        } else {
            format!(
                "Media '{}' ({}, {} B).",
                resp.rel_path, resp.mime_type, resp.size_bytes
            )
        };
        self.last_media_stat = Some(resp.clone());
        Ok(resp)
    }

    /// Formats the LRU raster cache key for a workspace media preview or PDF page.
    pub(crate) fn media_preview_cache_key(
        worktree_id: &str,
        rel_path: &str,
        page_index: usize,
    ) -> String {
        if page_index == 0 {
            format!("media:{worktree_id}:{rel_path}")
        } else {
            format!("media:{worktree_id}:{rel_path}#p{page_index}")
        }
    }

    /// Steps the active PDF preview page by `delta`, clamping to `0..=999`.
    pub fn step_media_pdf_page(&mut self, delta: isize) -> usize {
        let next = if delta.is_negative() {
            self.media_pdf_page.saturating_sub(delta.unsigned_abs())
        } else {
            self.media_pdf_page.saturating_add(delta.unsigned_abs())
        }
        .min(999);
        self.media_pdf_page = next;
        self.mark_region_dirty(PartRegion::MainStage);
        next
    }

    /// Requests out-of-process SVG/raster/PDF preview rasterization off the UI thread (`CMD_MEDIA_RENDER_PREVIEW`, `0x00D8`).
    pub fn render_workspace_media_async(
        &mut self,
        worktree_id: impl Into<String>,
        rel_path: impl Into<String>,
        max_width: u32,
        max_height: u32,
    ) -> bool {
        self.render_workspace_media_page_async(worktree_id, rel_path, max_width, max_height, 0)
    }

    /// Requests out-of-process preview rasterization for a specific PDF `page_index` off the UI thread.
    pub fn render_workspace_media_page_async(
        &mut self,
        worktree_id: impl Into<String>,
        rel_path: impl Into<String>,
        max_width: u32,
        max_height: u32,
        page_index: usize,
    ) -> bool {
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = "Media preview unavailable: daemon not attached.".to_owned();
            return false;
        };
        let worktree_id = worktree_id.into();
        let rel_path = rel_path.into();
        let dir = dir.to_path_buf();
        self.dispatch_bg_ipc(move || {
            let wt_for_key = worktree_id.clone();
            let path_for_key = rel_path.clone();
            let result = crate::daemon::UiDaemonBridge::new(dir).media_render_preview(
                &srx_proto::MediaRenderPreviewReq {
                    worktree_id,
                    rel_path,
                    max_width,
                    max_height,
                    page_index,
                },
            );
            let decoded = match &result {
                Ok(resp) if !resp.os_handoff_required && resp.png_base64.is_some() => {
                    Some(crate::media::decode_daemon_media_preview_png(resp))
                }
                _ => None,
            };
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        if resp.os_handoff_required {
                            view.status_message =
                                format!("Media '{}' requires OS Open in Viewer.", resp.rel_path);
                        } else {
                            match decoded {
                                Some(Ok(img)) => {
                                    let key = Self::media_preview_cache_key(
                                        &wt_for_key,
                                        &path_for_key,
                                        page_index,
                                    );
                                    let _ = view.raster_cache.insert(key, img);
                                    view.status_message = format!(
                                        "Media '{}' p{} ({}, {}x{}, {} B).",
                                        resp.rel_path,
                                        page_index + 1,
                                        resp.format,
                                        resp.width,
                                        resp.height,
                                        resp.png_bytes
                                    );
                                }
                                Some(Err(err)) => {
                                    view.status_message =
                                        format!("Media '{}' decode blocked: {err}", resp.rel_path);
                                }
                                None => {
                                    view.status_message = format!(
                                        "Media '{}' ({}, {}x{}, {} B; inline preview omitted >32 KiB).",
                                        resp.rel_path,
                                        resp.format,
                                        resp.width,
                                        resp.height,
                                        resp.png_bytes
                                    );
                                }
                            }
                        }
                        if resp.format == "pdf" {
                            view.shell
                                .subsystems_mut()
                                .pdf_viewer
                                .apply_render_preview(&resp, page_index);
                        }
                        view.last_media_preview = Some(resp);
                    }
                    Err(err) => {
                        view.status_message = format!("Media preview failed: {err}");
                    }
                }
                view.mark_region_dirty(PartRegion::MainStage);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Sets the media preview zoom scale, clamping finite values to `0.25..=4.0` (`1.0` on non-finite).
    pub fn set_media_preview_zoom(&mut self, zoom: f32) -> f32 {
        let clamped = if zoom.is_finite() {
            zoom.clamp(0.25, 4.0)
        } else {
            1.0
        };
        self.media_preview_zoom = clamped;
        self.mark_region_dirty(PartRegion::MainStage);
        clamped
    }

    /// Multiplies the current media preview zoom by `factor` (clamped to `0.25..=4.0`).
    pub fn zoom_media_preview(&mut self, factor: f32) -> f32 {
        let next = if factor.is_finite() && factor > 0.0 {
            self.media_preview_zoom * factor
        } else {
            self.media_preview_zoom
        };
        self.set_media_preview_zoom(next)
    }

    /// Resets the media preview zoom back to `1.0` (`100%`).
    pub fn reset_media_preview_zoom(&mut self) -> f32 {
        self.set_media_preview_zoom(1.0)
    }

    /// Steps isolated browser session history (`back`, `forward`, or `reload`) off the UI thread.
    pub fn browser_history_async(&mut self, action: impl Into<String>) -> bool {
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = "Browser history unavailable: daemon not attached.".to_owned();
            return false;
        };
        let action = action.into();
        let dir = dir.to_path_buf();
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).browser_history(
                &srx_proto::BrowserHistoryReq {
                    profile: "default".to_owned(),
                    action: action.clone(),
                },
            );
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.browser_tool.frame_epoch = resp.frame_epoch;
                        view.browser_tool.status = format!(
                            "History {action}: idx {} / {} (epoch {})",
                            resp.index,
                            resp.entries.len(),
                            resp.frame_epoch
                        );
                        view.status_message = format!("Browser history ({action}) updated.");
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("History {action} failed: {err}");
                        view.status_message = format!("Browser history failed: {err}");
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Closes the active isolated browser profile off the UI thread (`CMD_BROWSER_CLOSE`).
    pub fn browser_close_async(&mut self) -> bool {
        if let Some(session_id) = self
            .browser_tool
            .active_viewport
            .as_ref()
            .map(|vp| vp.session_id.clone())
        {
            let _ = self.viewport_close_async(srx_proto::ViewportSessionCloseReq {
                session_id,
                actor_role: Some("Operator".to_owned()),
                surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
            });
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = "Browser close unavailable: daemon not attached.".to_owned();
            return false;
        };
        let dir = dir.to_path_buf();
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).browser_close(
                &srx_proto::BrowserCloseReq {
                    profile: "default".to_owned(),
                },
            );
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.browser_tool.refs.clear();
                        view.browser_tool.frame_epoch = 0;
                        view.browser_tool.status =
                            format!("Profile '{}' closed={}.", resp.profile, resp.closed);
                        view.status_message = "Browser profile closed.".to_owned();
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Close failed: {err}");
                        view.status_message = format!("Browser close failed: {err}");
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Resizes the isolated browser viewport off the UI thread (`CMD_BROWSER_RESIZE`).
    pub fn browser_resize_async(&mut self, width: u32, height: u32) -> bool {
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = "Browser resize unavailable: daemon not attached.".to_owned();
            return false;
        };
        let dir = dir.to_path_buf();
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).browser_resize(
                &srx_proto::BrowserResizeReq {
                    profile: "default".to_owned(),
                    width,
                    height,
                },
            );
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.browser_tool.frame_epoch = resp.frame_epoch;
                        view.browser_tool.status = format!(
                            "Viewport {}x{} (epoch {})",
                            resp.width, resp.height, resp.frame_epoch
                        );
                        view.status_message = "Browser viewport resized.".to_owned();
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Resize failed: {err}");
                        view.status_message = format!("Browser resize failed: {err}");
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Dispatches a validated browser input event off the UI thread (`CMD_BROWSER_INPUT`).
    pub fn browser_input_async(&mut self, req: srx_proto::BrowserInputReq) -> bool {
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = "Browser input unavailable: daemon not attached.".to_owned();
            return false;
        };
        let dir = dir.to_path_buf();
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).browser_input(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.browser_tool.frame_epoch = resp.frame_epoch;
                        view.browser_tool.status = format!(
                            "Input accepted={} (epoch {}): {}",
                            resp.accepted, resp.frame_epoch, resp.detail
                        );
                        view.status_message = "Browser input delivered.".to_owned();
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Input failed: {err}");
                        view.status_message = format!("Browser input failed: {err}");
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    // -----------------------------------------------------------------------
    // Team Spaces off-UI-thread RPCs (ADR-0036, 0x0DC0..=0x0DC7)
    // -----------------------------------------------------------------------

    fn upsert_space_summary(&mut self, summary: srx_proto::SpaceSummaryDto) {
        if let Some(existing) = self
            .active_spaces
            .iter_mut()
            .find(|s| s.space_id == summary.space_id)
        {
            *existing = summary;
        } else {
            self.active_spaces.push(summary);
        }
    }

    fn format_viewport_state(state: &srx_proto::ViewportTakeoverStateDto) -> String {
        match state {
            srx_proto::ViewportTakeoverStateDto::AgentActive => "AgentActive".to_owned(),
            srx_proto::ViewportTakeoverStateDto::HumanTakeoverRequested {
                requested_ns,
                expires_ns,
            } => format!("HumanTakeoverRequested(req={requested_ns},exp={expires_ns})"),
            srx_proto::ViewportTakeoverStateDto::HumanTakeoverActive => {
                "HumanTakeoverActive".to_owned()
            }
            srx_proto::ViewportTakeoverStateDto::Closed => "Closed".to_owned(),
        }
    }

    fn ensure_spaces_allowed_and_dir(&mut self, op: &str) -> Option<std::path::PathBuf> {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Team Spaces denied in TV Kiosk mode (inv-18b).".to_owned();
            return None;
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = format!("Team Spaces {op} unavailable: daemon not attached.");
            return None;
        };
        Some(dir.to_path_buf())
    }

    fn ensure_viewport_allowed_and_dir(&mut self, op: &str) -> Option<std::path::PathBuf> {
        if self.shell.is_kiosk_tv() {
            self.status_message =
                "Browser viewport takeover denied in TV Kiosk mode (inv-19b).".to_owned();
            return None;
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message =
                format!("Browser viewport {op} unavailable: daemon not attached.");
            return None;
        };
        Some(dir.to_path_buf())
    }

    /// Lists Team Spaces off the UI thread (`CMD_SPACE_LIST`, `0x0DC1`).
    pub fn space_list_async(&mut self, req: srx_proto::SpaceListReq) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("list") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_list(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        let count = resp.spaces.len();
                        view.active_spaces = resp.spaces;
                        view.spaces_status = format!("Spaces: {count} active.");
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space list failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Creates a Team Space off the UI thread (`CMD_SPACE_CREATE`, `0x0DC0`).
    pub fn space_create_async(&mut self, req: srx_proto::SpaceCreateReq) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("create") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_create(&req);
            Box::new(move |view| {
                match result {
                    Ok(summary) => {
                        view.spaces_status = format!(
                            "Space '{}' created (epoch {}, members {}).",
                            summary.space_id, summary.current_epoch, summary.member_count
                        );
                        view.upsert_space_summary(summary);
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space create failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Appends a signed DAG node off the UI thread (`CMD_SPACE_DAG_APPEND`, `0x0DC2`).
    pub fn space_dag_append_async(&mut self, req: srx_proto::SpaceDagAppendReq) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("append") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_dag_append(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.spaces_status = format!(
                            "Space '{}' appended node {} (epoch {}).",
                            resp.summary.space_id,
                            &resp.node_hash_hex[..resp.node_hash_hex.len().min(12)],
                            resp.summary.current_epoch
                        );
                        view.upsert_space_summary(resp.summary);
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space append failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Syncs missing DAG nodes off the UI thread (`CMD_SPACE_DAG_SYNC`, `0x0DC3`).
    pub fn space_dag_sync_async(&mut self, req: srx_proto::SpaceDagSyncReq) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("sync") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_dag_sync(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.spaces_status = format!(
                            "Space '{}' sync epoch {} missing {} header={}.",
                            resp.space_id,
                            resp.current_epoch,
                            resp.missing_nodes_json.len(),
                            resp.current_epoch_header_json.is_some()
                        );
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space sync failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Rotates a Team Space epoch off the UI thread (`CMD_SPACE_ROTATE_EPOCH`, `0x0DC4`).
    pub fn space_rotate_epoch_async(&mut self, req: srx_proto::SpaceRotateEpochReq) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("rotate") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_rotate_epoch(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.spaces_status = format!(
                            "Space '{}' rotated to epoch {}.",
                            resp.summary.space_id, resp.summary.current_epoch
                        );
                        view.upsert_space_summary(resp.summary);
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space rotate failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Grants a Space role off the UI thread (`CMD_SPACE_ROLE_GRANT`, `0x0DC5`).
    pub fn space_role_grant_async(&mut self, req: srx_proto::SpaceRoleGrantReq) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("grant") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_role_grant(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.spaces_status = format!(
                            "Space '{}' granted role (members {}).",
                            resp.summary.space_id, resp.summary.member_count
                        );
                        view.upsert_space_summary(resp.summary);
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space grant failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Removes a member and rotates DEK off the UI thread (`CMD_SPACE_MEMBER_REMOVE`, `0x0DC6`).
    pub fn space_member_remove_async(&mut self, req: srx_proto::SpaceMemberRemoveReq) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("remove") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_member_remove(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.spaces_status = format!(
                            "Space '{}' removed member (epoch {}, revoked {}).",
                            resp.summary.space_id,
                            resp.summary.current_epoch,
                            resp.summary.revoked_count
                        );
                        view.upsert_space_summary(resp.summary);
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space remove failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Confirms an edited approval off the UI thread (`CMD_SPACE_APPROVAL_EDIT_CONFIRM`, `0x0DC7`).
    pub fn space_approval_edit_confirm_async(
        &mut self,
        req: srx_proto::SpaceApprovalEditConfirmReq,
    ) -> bool {
        let Some(dir) = self.ensure_spaces_allowed_and_dir("confirm-edit") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).space_approval_edit_confirm(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.spaces_status = format!(
                            "Space '{}' edit confirm accepted={} audit_seq={:?}.",
                            resp.space_id, resp.accepted, resp.audit_seq
                        );
                        view.status_message = view.spaces_status.clone();
                    }
                    Err(err) => {
                        view.spaces_status = format!("Space confirm-edit failed: {err}");
                        view.status_message = view.spaces_status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    // -----------------------------------------------------------------------
    // Split-tier Browser Takeover Viewport off-UI-thread RPCs (ADR-0037)
    // -----------------------------------------------------------------------

    /// Opens an interactive browser viewport off the UI thread (`CMD_VIEWPORT_SESSION_OPEN`).
    pub fn viewport_open_async(&mut self, req: srx_proto::ViewportSessionOpenReq) -> bool {
        let Some(dir) = self.ensure_viewport_allowed_and_dir("open") else {
            return false;
        };
        let requested_url = req.url.clone();
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).viewport_open(&req);
            Box::new(move |view| {
                match result {
                    Ok(dto) => {
                        let st = Self::format_viewport_state(&dto.state);
                        let sid = dto.session_id.clone();
                        view.browser_tool.pending_allow_host = None;
                        view.browser_tool.status = format!(
                            "Viewport '{}' {} {}x{} ({st})",
                            dto.session_id,
                            dto.tier.as_cedar_str(),
                            dto.width,
                            dto.height
                        );
                        view.browser_tool.clear_active_viewport();
                        view.browser_tool.active_viewport = Some(dto);
                        view.status_message = view.browser_tool.status.clone();
                        let _ = view.viewport_frame_pull_async(srx_proto::ViewportFramePullReq {
                            session_id: sid,
                            actor_role: Some("Operator".to_owned()),
                            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                        });
                    }
                    Err(err) => {
                        if err.to_string().contains("Tier B refused") {
                            view.browser_tool.pending_allow_host =
                                crate::antigravity::extract_browser_url_host(&requested_url);
                        }
                        view.browser_tool.status = format!("Viewport open failed: {err}");
                        view.status_message = view.browser_tool.status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Pulls a viewport frame off the UI thread (`CMD_VIEWPORT_FRAME_PULL`).
    pub fn viewport_frame_pull_async(&mut self, req: srx_proto::ViewportFramePullReq) -> bool {
        let Some(dir) = self.ensure_viewport_allowed_and_dir("pull") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).viewport_frame_pull(&req);
            let decoded_png = match &result {
                Ok(resp) => resp
                    .png_bytes
                    .as_deref()
                    .and_then(crate::media::decode_viewport_png_rgba),
                Err(_) => None,
            };
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        let tiles = resp.tiles.len();
                        let png_len = resp.png_bytes.as_ref().map_or(0, Vec::len);
                        view.browser_tool.active_viewport_tiles = tiles;
                        view.browser_tool.active_viewport_bytes = resp.byte_len;
                        view.browser_tool.active_viewport_png_bytes = png_len;
                        view.browser_tool
                            .set_active_viewport_frame(decoded_png.as_ref());
                        view.browser_tool.status = format!(
                            "Viewport '{}' seq {} rects {} bytes {} tiles {} png {}.",
                            resp.session.session_id,
                            resp.session.frame_seq,
                            resp.dirty_rect_count,
                            resp.byte_len,
                            tiles,
                            png_len
                        );
                        let is_tier_a = resp.session.tier == srx_proto::ViewportTierDto::TierA;
                        view.browser_tool.active_viewport = Some(resp.session);
                        view.status_message = view.browser_tool.status.clone();
                        if is_tier_a {
                            view.browser_snapshot_active();
                        }
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Viewport pull failed: {err}");
                        view.status_message = view.browser_tool.status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Sends validated viewport input off the UI thread (`CMD_VIEWPORT_INPUT_SEND`).
    pub fn viewport_input_send_async(&mut self, req: srx_proto::ViewportInputSendReq) -> bool {
        let Some(dir) = self.ensure_viewport_allowed_and_dir("input") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).viewport_input_send(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        let st = Self::format_viewport_state(&resp.session.state);
                        view.browser_tool.status = format!(
                            "Viewport '{}' input '{}' ({st}).",
                            resp.session.session_id, resp.accepted_kind
                        );
                        let is_tier_a = resp.session.tier == srx_proto::ViewportTierDto::TierA;
                        view.browser_tool.active_viewport = Some(resp.session);
                        view.status_message = view.browser_tool.status.clone();
                        if is_tier_a {
                            view.browser_snapshot_active();
                        }
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Viewport input failed: {err}");
                        view.status_message = view.browser_tool.status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Requests or accepts human takeover off the UI thread (`CMD_VIEWPORT_TAKEOVER_REQUEST`).
    pub fn viewport_takeover_async(&mut self, req: srx_proto::ViewportTakeoverReq) -> bool {
        let Some(dir) = self.ensure_viewport_allowed_and_dir("takeover") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).viewport_takeover_request(&req);
            Box::new(move |view| {
                match result {
                    Ok(dto) => {
                        let st = Self::format_viewport_state(&dto.state);
                        view.browser_tool.status =
                            format!("Viewport '{}' takeover ({st}).", dto.session_id);
                        view.browser_tool.active_viewport = Some(dto);
                        view.status_message = view.browser_tool.status.clone();
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Viewport takeover failed: {err}");
                        view.status_message = view.browser_tool.status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Resumes agent control off the UI thread (`CMD_VIEWPORT_TAKEOVER_RESUME`).
    pub fn viewport_resume_async(&mut self, req: srx_proto::ViewportTakeoverResumeReq) -> bool {
        let Some(dir) = self.ensure_viewport_allowed_and_dir("resume") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).viewport_takeover_resume(&req);
            Box::new(move |view| {
                match result {
                    Ok(dto) => {
                        let st = Self::format_viewport_state(&dto.state);
                        view.browser_tool.status =
                            format!("Viewport '{}' resumed ({st}).", dto.session_id);
                        view.browser_tool.active_viewport = Some(dto);
                        view.status_message = view.browser_tool.status.clone();
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Viewport resume failed: {err}");
                        view.status_message = view.browser_tool.status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Closes an interactive viewport session off the UI thread (`CMD_VIEWPORT_SESSION_CLOSE`).
    pub fn viewport_close_async(&mut self, req: srx_proto::ViewportSessionCloseReq) -> bool {
        let Some(dir) = self.ensure_viewport_allowed_and_dir("close") else {
            return false;
        };
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).viewport_close(&req);
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        if view
                            .browser_tool
                            .active_viewport
                            .as_ref()
                            .is_some_and(|v| v.session_id == resp.session_id)
                        {
                            view.browser_tool.clear_active_viewport();
                        }
                        view.browser_tool.status =
                            format!("Viewport '{}' closed={}.", resp.session_id, resp.closed);
                        view.status_message = view.browser_tool.status.clone();
                    }
                    Err(err) => {
                        view.browser_tool.status = format!("Viewport close failed: {err}");
                        view.status_message = view.browser_tool.status.clone();
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
                view.mark_region_dirty(PartRegion::StatusBar);
            })
        })
    }

    /// Toggles a Design Mode overlay (`A`, `G`, or `D`) immediately and syncs with `srxd` off-thread.
    pub fn toggle_design_overlay_async(
        &mut self,
        key: char,
    ) -> Option<srx_kernel::design::OverlayMode> {
        let mode = self.browser_tool.toggle_design_overlay_key(key)?;
        self.status_message = format!(
            "Design Mode overlays: {}",
            self.browser_tool.active_design_shortcuts()
        );
        self.mark_region_dirty(PartRegion::DiffDrawer);
        if let Some(dir) = self.shell.daemon_state_dir() {
            let mode_key = mode.shortcut_key().to_string();
            let dir = dir.to_path_buf();
            let _ = self.dispatch_bg_ipc(move || {
                let result = crate::daemon::UiDaemonBridge::new(dir).design_overlay_state(
                    &srx_proto::DesignOverlayToggleReq {
                        toggle_modes: vec![mode_key],
                        ..srx_proto::DesignOverlayToggleReq::default()
                    },
                );
                Box::new(move |view| {
                    match result {
                        Ok(resp) => {
                            let label = if resp.active_shortcuts.is_empty() {
                                "off".to_owned()
                            } else {
                                resp.active_shortcuts.join(" ")
                            };
                            view.status_message = format!(
                                "Design Mode synced: {label} ({} col, {}px base)",
                                resp.grid_columns, resp.grid_baseline_px
                            );
                        }
                        Err(err) => {
                            view.status_message = format!("Design Mode sync failed: {err}");
                        }
                    }
                    view.mark_region_dirty(PartRegion::DiffDrawer);
                })
            });
        }
        Some(mode)
    }

    /// Resolves a generated bundle location through a workspace-confined Source Map v3 off-thread.
    pub fn resolve_design_sourcemap_async(
        &mut self,
        worktree_id: impl Into<String>,
        map_rel_path: impl Into<String>,
        generated_line: u32,
        generated_column: u32,
    ) -> bool {
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = "Sourcemap lookup unavailable: daemon not attached.".to_owned();
            return false;
        };
        let worktree_id = worktree_id.into();
        let map_rel_path = map_rel_path.into();
        let dir = dir.to_path_buf();
        self.dispatch_bg_ipc(move || {
            let result = crate::daemon::UiDaemonBridge::new(dir).design_sourcemap_resolve(
                &srx_proto::DesignSourcemapResolveReq {
                    worktree_id,
                    map_rel_path,
                    generated_line,
                    generated_column,
                },
            );
            Box::new(move |view| {
                match result {
                    Ok(resp) => {
                        view.status_message = match (&resp.relative_path, resp.line, resp.column) {
                            (Some(path), Some(line), Some(col)) if resp.found => {
                                format!("Sourcemap: {path}:{line}:{col}")
                            }
                            _ => "Sourcemap: no matching location.".to_owned(),
                        };
                        view.browser_tool.last_sourcemap_target = Some(resp);
                    }
                    Err(err) => {
                        view.status_message = format!("Sourcemap lookup failed: {err}");
                    }
                }
                view.mark_region_dirty(PartRegion::DiffDrawer);
            })
        })
    }

    /// Opens a canonical Wave 3 [`srx_kit::ToolId`] in its orthogonal mount region.
    pub fn open_tool(&mut self, tool: srx_kit::ToolId) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            let cap = srx_kit::surface_tool_capability(srx_kit::SurfaceToolKind::TvKiosk, tool);
            if cap == srx_kit::ToolCapability::Unavailable || tool == srx_kit::ToolId::Terminal {
                return Err(SurfaceError::TvKioskReadOnly);
            }
        }
        let t0 = std::time::Instant::now();
        let was_inspector_open = self.inspector_open;
        let prev_drawer_tool = self.active_drawer_tool;
        match tool {
            srx_kit::ToolId::OpenFile => {
                self.active_stage_overlay = None;
                self.active_input = InputTarget::QuickOpen;
                self.status_message =
                    "Jump Anywhere active. Type to filter, Enter to open.".to_owned();
                self.mark_region_dirty(PartRegion::MainStage);
            }
            srx_kit::ToolId::Review => {
                self.active_drawer_tool = srx_kit::ToolId::Review;
                self.review_sub_tab = ReviewSubTab::Diff;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::Terminal => {
                if !self.terminal_drawer_open {
                    self.toggle_terminal_drawer();
                } else {
                    self.active_input = InputTarget::TerminalLive;
                    self.mark_region_dirty(PartRegion::TerminalDock);
                }
            }
            srx_kit::ToolId::Browser => {
                self.active_stage_overlay = None;
                self.active_drawer_tool = srx_kit::ToolId::Browser;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Browser;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                if self.shell.live_state().connected {
                    let _ = self.probe_webview_health();
                }
                self.status_message =
                    "Browser tool active (@eN preview; OS Open in Browser for live sites)."
                        .to_owned();
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::Media => {
                self.active_stage_overlay = None;
                self.active_drawer_tool = srx_kit::ToolId::Media;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Media;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                self.status_message =
                    "Media tool active (inline rasters <= 10 MiB; OS Open in Viewer for PDF/A/V)."
                        .to_owned();
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::Plugins => {
                self.active_drawer_tool = srx_kit::ToolId::Plugins;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::BackgroundTasks => {
                self.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                if self.shell.live_state().connected {
                    self.refresh_bg_tasks_summary_async(false);
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::BlockStack => {
                self.active_drawer_tool = srx_kit::ToolId::BlockStack;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
        }
        if matches!(
            tool,
            srx_kit::ToolId::Review
                | srx_kit::ToolId::Browser
                | srx_kit::ToolId::Media
                | srx_kit::ToolId::Plugins
                | srx_kit::ToolId::BackgroundTasks
                | srx_kit::ToolId::BlockStack
        ) {
            let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            let ts_ms =
                u64::try_from(self.morph_clock_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if !was_inspector_open && self.inspector_open {
                self.shell.record_shell_perf(
                    srx_kit::ShellPerfMetric::DrawerOpenUs,
                    elapsed_us,
                    ts_ms,
                );
            } else if was_inspector_open
                && self.inspector_open
                && prev_drawer_tool != self.active_drawer_tool
            {
                self.shell.record_shell_perf(
                    srx_kit::ShellPerfMetric::DrawerSwitchUs,
                    elapsed_us,
                    ts_ms,
                );
            }
            if !self.inspector_open || prev_drawer_tool != self.active_drawer_tool {
                let _ = self.shell.sample_and_enforce_pss_budget(
                    self.inspector_open || self.terminal_drawer_open,
                    ts_ms,
                );
            }
        }
        Ok(())
    }

    /// Saves a focus frame onto [`Self::focus_restore_stack`].
    pub fn push_focus_frame(&mut self, region: PartRegion, drawer_tool: Option<srx_kit::ToolId>) {
        self.focus_restore_stack.push(srx_kit::FocusFrame {
            region,
            drawer_tool,
            focus_token: 0,
        });
    }

    /// Restores the latest still-valid focus frame or falls back to `PartRegion::MainStage`.
    pub fn restore_focus_frame(&mut self) -> srx_kit::FocusFrame {
        let sidebar_open = !self.sidebar_collapsed;
        let inspector_open = self.inspector_open;
        let terminal_open = self.terminal_drawer_open;
        self.focus_restore_stack
            .pop_valid(|frame| match frame.region {
                PartRegion::WorkspaceRail => sidebar_open,
                PartRegion::DiffDrawer => inspector_open,
                PartRegion::TerminalDock => terminal_open,
                PartRegion::MainStage | PartRegion::TopBar | PartRegion::StatusBar | _ => true,
            })
    }

    /// Toggles the collapsible right inspector and optionally switches its active tab.
    /// Toggles the right inspector drawer, optionally selecting a [`srx_kit::ToolId`].
    pub fn toggle_inspector(&mut self, tool: Option<srx_kit::ToolId>) {
        match tool {
            Some(srx_kit::ToolId::Review) => {
                self.toggle_drawer_target(Some((
                    srx_kit::ToolId::Review,
                    Some(ReviewSubTab::Diff),
                )));
            }
            Some(other) => self.toggle_drawer_target(Some((other, None))),
            None => self.toggle_drawer_target(None),
        }
    }

    /// Toggles the right inspector drawer on a specific [`ReviewSubTab`].
    pub fn toggle_review_sub_tab(&mut self, sub: ReviewSubTab) {
        self.toggle_drawer_target(Some((srx_kit::ToolId::Review, Some(sub))));
    }

    fn toggle_drawer_target(&mut self, target: Option<(srx_kit::ToolId, Option<ReviewSubTab>)>) {
        let t0 = std::time::Instant::now();
        let was_open = self.inspector_open;
        let prev_tool = self.active_drawer_tool;
        let prev_sub = self.review_sub_tab;
        if let Some((t, sub)) = target {
            if self.inspector_open
                && self.active_drawer_tool == t
                && sub.is_none_or(|s| self.review_sub_tab == s)
            {
                self.inspector_open = false;
            } else {
                self.active_drawer_tool = t;
                if let Some(s) = sub {
                    self.review_sub_tab = s;
                }
                self.inspector_open = true;
            }
        } else {
            self.inspector_open = !self.inspector_open;
        }
        if !was_open && self.inspector_open {
            self.push_focus_frame(PartRegion::MainStage, None);
        } else if was_open && !self.inspector_open {
            let _ = self.restore_focus_frame();
        }
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.persist_workbench_layout();
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        let ts_ms = u64::try_from(self.morph_clock_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let switched = (prev_tool, prev_sub) != (self.active_drawer_tool, self.review_sub_tab);
        if !was_open && self.inspector_open {
            self.shell
                .record_shell_perf(srx_kit::ShellPerfMetric::DrawerOpenUs, elapsed_us, ts_ms);
        } else if was_open && self.inspector_open && switched {
            self.shell.record_shell_perf(
                srx_kit::ShellPerfMetric::DrawerSwitchUs,
                elapsed_us,
                ts_ms,
            );
        }
        if !self.inspector_open || switched {
            let _ = self.shell.sample_and_enforce_pss_budget(
                self.inspector_open || self.terminal_drawer_open,
                ts_ms,
            );
        }
    }

    /// Opens the `Cmd+K` Command Palette overlay while remembering prior focus.
    pub fn open_palette(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
            && !self.identity_popover_open
        {
            self.prior_input = self.active_input;
            let region = if self.active_input == InputTarget::TerminalLive {
                PartRegion::TerminalDock
            } else {
                PartRegion::MainStage
            };
            let tool = self.current_drawer_tool();
            self.push_focus_frame(region, tool);
        }
        self.shell.overlays.dismiss(OverlayKind::Modal);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        if !self.shell.overlays.contains(OverlayKind::Palette) {
            self.shell.overlays.push(OverlayKind::Palette);
        }
        self.settings_open = false;
        self.morph_popover_open = false;
        self.identity_popover_open = false;
        self.approval_beacon_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
        }
        self.palette_open = true;
        self.palette_query.clear();
        self.palette_selected = 0;
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Opens the `Settings` modal overlay while remembering prior focus.
    pub fn open_settings(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
            && !self.identity_popover_open
        {
            self.prior_input = self.active_input;
            let region = if self.active_input == InputTarget::TerminalLive {
                PartRegion::TerminalDock
            } else {
                PartRegion::MainStage
            };
            let tool = self.current_drawer_tool();
            self.push_focus_frame(region, tool);
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        if !self.shell.overlays.contains(OverlayKind::Modal) {
            self.shell.overlays.push(OverlayKind::Modal);
        }
        self.palette_open = false;
        self.morph_popover_open = false;
        self.identity_popover_open = false;
        self.approval_beacon_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
        }
        self.settings_open = true;
        self.ime_state.clear();
        self.active_input = InputTarget::SettingsSearch;
    }

    /// Opens the adaptive fidelity popover overlay while remembering prior focus.
    pub fn open_morph_popover(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks morph changes.".to_owned();
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
            && !self.identity_popover_open
        {
            self.prior_input = self.active_input;
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::Modal);
        if !self.shell.overlays.contains(OverlayKind::MorphPopover) {
            self.shell.overlays.push(OverlayKind::MorphPopover);
        }
        self.palette_open = false;
        self.settings_open = false;
        self.identity_popover_open = false;
        self.approval_beacon_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
        }
        self.morph_popover_open = true;
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Toggles the adaptive fidelity popover overlay.
    pub fn toggle_morph_popover(&mut self) {
        if self.morph_popover_open {
            self.close_overlays();
        } else {
            self.open_morph_popover();
        }
    }

    /// Opens the interactive Subscription Quota and Account Pool popover overlay.
    pub fn open_quota_popover(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
            && !self.identity_popover_open
        {
            self.prior_input = self.active_input;
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::Modal);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        self.palette_open = false;
        self.settings_open = false;
        self.morph_popover_open = false;
        self.identity_popover_open = false;
        self.quota_panel.popover_open = true;
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Toggles the interactive Subscription Quota and Account Pool popover overlay.
    pub fn toggle_quota_popover(&mut self) {
        if self.quota_panel.popover_open {
            self.close_overlays();
        } else {
            self.open_quota_popover();
        }
    }

    /// Opens the read-only Sharbh Identity detail popover overlay.
    pub fn open_identity_popover(&mut self) {
        if self.approval_capsule_open || !self.shell.identity_view.active {
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
            && !self.identity_popover_open
        {
            self.prior_input = self.active_input;
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::Modal);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        self.palette_open = false;
        self.settings_open = false;
        self.morph_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
        }
        self.identity_popover_open = true;
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Toggles the read-only Sharbh Identity detail popover overlay.
    pub fn toggle_identity_popover(&mut self) {
        if self.identity_popover_open {
            self.close_overlays();
        } else {
            self.open_identity_popover();
        }
    }

    /// Validates a 64-character ASCII hex identity identifier and rejects recovery-kit markers.
    fn validate_identity_hex_64(raw: &str) -> Result<String, SurfaceError> {
        let trimmed = raw.trim();
        if trimmed.to_ascii_uppercase().contains("SRX-RK1-") {
            return Err(SurfaceError::Platform(
                "Refusing recovery-kit text in identity identifier.".to_owned(),
            ));
        }
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SurfaceError::Platform(
                "Identity identifier must be 64 ASCII hex characters.".to_owned(),
            ));
        }
        if trimmed.bytes().all(|b| b == b'0') {
            return Err(SurfaceError::Platform(
                "Identity identifier must not be all-zero.".to_owned(),
            ));
        }
        Ok(trimmed.to_ascii_lowercase())
    }

    /// Revokes one paired `SrxId` device from the desktop identity popover.
    pub fn revoke_identity_device_from_popover(
        &mut self,
        node_id_hex: &str,
    ) -> Result<srx_proto::IdDeviceRevokeResp, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let clean = Self::validate_identity_hex_64(node_id_hex)?;
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::IdDeviceRevoke(
                srx_proto::IdDeviceRevokeReq {
                    node_id_hex: clean,
                    reason: Some("revoked-from-desktop".to_owned()),
                },
            ))? {
            DesktopLiveResult::IdDeviceRevoked(resp) => resp,
            other => {
                return Err(SurfaceError::Platform(format!(
                    "unexpected device revoke response: {other:?}"
                )));
            }
        };
        let _ = self.shell.dispatch_live_action(DesktopLiveAction::Refresh);
        Ok(resp)
    }

    /// Revokes one federated identity attestation from the desktop identity popover.
    pub fn revoke_identity_federation_from_popover(
        &mut self,
        attestation_id_hex: &str,
    ) -> Result<srx_proto::IdFederationRevokeResp, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let clean = Self::validate_identity_hex_64(attestation_id_hex)?;
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::IdFederationRevoke(
                srx_proto::IdFederationRevokeReq {
                    attestation_id_hex: clean,
                },
            ))? {
            DesktopLiveResult::IdFederationRevoked(resp) => resp,
            other => {
                return Err(SurfaceError::Platform(format!(
                    "unexpected federation revoke response: {other:?}"
                )));
            }
        };
        let _ = self.shell.dispatch_live_action(DesktopLiveAction::Refresh);
        Ok(resp)
    }

    /// Selects the active rolling quota window in session state.
    pub fn select_quota_window(&mut self, window: &str) {
        let mut next = self.quota_panel.clone();
        next.selected_window = window.to_owned();
        self.quota_panel = next.sanitized();
    }

    /// Selects the explicit scope applied by manual account switches.
    pub fn set_quota_override_scope(&mut self, scope: QuotaOverrideScope) {
        self.quota_override_scope = scope;
    }

    /// Switches the active account using the currently selected [`QuotaOverrideScope`].
    pub fn run_scoped_quota_switch(&mut self, provider: &str, account_fp: &str) {
        let active_sid = self.oc.active_session_id.clone();
        let (scope_wire, session_id_arg, ok_msg) =
            match (self.quota_override_scope, active_sid.as_deref()) {
                (QuotaOverrideScope::PinThread, Some(sid)) => (
                    "pin_thread",
                    Some(sid),
                    format!("Pinned {account_fp} for this thread."),
                ),
                (QuotaOverrideScope::NextTurn, Some(sid)) => (
                    "next_turn",
                    Some(sid),
                    format!("Queued {account_fp} for next turn."),
                ),
                (QuotaOverrideScope::PinThread | QuotaOverrideScope::NextTurn, None) => (
                    "default",
                    None,
                    format!("No active thread; set {account_fp} as default."),
                ),
                (QuotaOverrideScope::SetDefault, _) => {
                    ("default", None, format!("Set {account_fp} as default."))
                }
            };
        self.dispatch_quota_pool_action(
            "switch",
            provider,
            account_fp,
            None,
            Some(scope_wire),
            session_id_arg,
        );
        if self.shell.is_kiosk_tv() || self.status_message.starts_with("Pool action failed") {
            return;
        }
        self.status_message = ok_msg;
    }

    /// Clears an active thread or next-turn override without changing the global default account.
    pub fn run_quota_pool_unpin(&mut self, provider: &str, account_fp: &str) {
        if self.shell.is_kiosk_tv() {
            self.dispatch_quota_pool_action("unpin", provider, account_fp, None, None, None);
            return;
        }
        let Some(sid) = self.oc.active_session_id.clone() else {
            self.status_message = "No active thread to unpin.".to_owned();
            return;
        };
        self.dispatch_quota_pool_action("unpin", provider, account_fp, None, None, Some(&sid));
        if self.shell.is_kiosk_tv() || self.status_message.starts_with("Pool action failed") {
            return;
        }
        self.status_message = format!("Cleared thread override for {account_fp}.");
    }

    /// Compares the latest active account against the prior snapshot and records a rotation notice.
    pub fn observe_quota_rotation(&mut self) {
        let live = self.shell.live_state();
        let Some(summary) = live.quota_summary.as_ref() else {
            return;
        };
        let Some(fp) = summary.active_account_fp.as_deref() else {
            return;
        };
        let provider = summary
            .active_provider
            .as_deref()
            .unwrap_or("provider")
            .to_owned();
        let now_ns = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        )
        .unwrap_or(i64::MAX);
        let label = live
            .pool_status
            .as_ref()
            .and_then(|pool| {
                pool.accounts
                    .iter()
                    .find(|a| a.account_fp == fp && a.provider == provider)
                    .or_else(|| pool.accounts.iter().find(|a| a.account_fp == fp))
                    .map(|a| a.handle_label.clone())
            })
            .unwrap_or_else(|| fp.to_owned());

        if let Some((prev_prov, prev_fp, prev_label)) = self.last_active_account.as_ref()
            && (prev_fp != fp || prev_prov != &provider)
        {
            let prev_acct = live.pool_status.as_ref().and_then(|pool| {
                pool.accounts
                    .iter()
                    .find(|a| a.account_fp == *prev_fp && a.provider == *prev_prov)
                    .or_else(|| pool.accounts.iter().find(|a| a.account_fp == *prev_fp))
            });
            let trigger = if let Some(acct) = prev_acct {
                let eff = srx_proto::effective_pool_account_status(acct, now_ns);
                if let Some(reason) = acct.reason_code.as_deref() {
                    reason.to_owned()
                } else if eff == "quarantined" {
                    "403 permanent quarantine".to_owned()
                } else if matches!(eff, "reauth_required" | "auth_expired") {
                    "401 re-auth required".to_owned()
                } else if eff == "cooldown" {
                    "rate-limit cooldown".to_owned()
                } else if acct.draining {
                    "soft-cap draining".to_owned()
                } else {
                    "pool rotation".to_owned()
                }
            } else {
                "pool rotation".to_owned()
            };
            self.rotation_notice = Some(RotationNotice {
                provider: prev_prov.clone(),
                to_provider: provider.clone(),
                from_account_fp: prev_fp.clone(),
                from_label: prev_label.clone(),
                to_account_fp: fp.to_owned(),
                to_label: label.clone(),
                trigger,
                dismissed: false,
            });
        }
        self.last_active_account = Some((provider, fp.to_owned(), label));
    }

    /// Dismisses the active inline rotation notice in the thread stage.
    pub fn dismiss_rotation_notice(&mut self) {
        if let Some(notice) = self.rotation_notice.as_mut() {
            notice.dismissed = true;
        }
    }

    /// Requests switching back to the prior account recorded in the active rotation notice.
    pub fn pin_back_rotated_account(&mut self) {
        let Some(notice) = self.rotation_notice.clone() else {
            return;
        };
        self.run_quota_pool_action("switch", &notice.provider, &notice.from_account_fp);
        if !self.shell.is_kiosk_tv() && !self.status_message.starts_with("Pool action failed") {
            self.dismiss_rotation_notice();
        }
    }

    /// Marks the rotated successor account as draining so warm threads stay paused on it.
    pub fn pause_rotated_account(&mut self) {
        let Some(notice) = self.rotation_notice.clone() else {
            return;
        };
        self.run_quota_pool_action("drain", &notice.to_provider, &notice.to_account_fp);
        if !self.shell.is_kiosk_tv() && !self.status_message.starts_with("Pool action failed") {
            self.dismiss_rotation_notice();
        }
    }

    /// Dispatches a credential pool action via `srxd` (`CMD_POOL_ACTION`, blocked in TV kiosk).
    pub fn run_quota_pool_action(&mut self, action: &str, provider: &str, account_fp: &str) {
        self.dispatch_quota_pool_action(action, provider, account_fp, None, None, None);
    }

    /// Updates an account's Trust Ring via `srxd` (`CMD_POOL_ACTION set_ring`, blocked in TV kiosk).
    pub fn run_quota_pool_set_ring(&mut self, provider: &str, account_fp: &str, trust_ring: &str) {
        self.dispatch_quota_pool_action(
            "set_ring",
            provider,
            account_fp,
            Some(trust_ring),
            None,
            None,
        );
    }

    /// Applies a `PoolActionResp` to `status_message`, returning `true` when accepted.
    pub(crate) fn apply_pool_action_resp(&mut self, resp: &srx_proto::PoolActionResp) -> bool {
        if resp.ok {
            self.status_message = format!(
                "Pool action '{}' applied to {} (rev {}).",
                resp.action, resp.account_fp, resp.quota_revision
            );
            true
        } else {
            self.status_message = format!("Pool action failed: {}", resp.detail);
            false
        }
    }

    fn dispatch_quota_pool_action(
        &mut self,
        action: &str,
        provider: &str,
        account_fp: &str,
        trust_ring: Option<&str>,
        scope: Option<&str>,
        session_id: Option<&str>,
    ) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks account pool mutations.".to_owned();
            return;
        }
        let req = srx_proto::PoolActionReq {
            action: action.to_owned(),
            provider: provider.to_owned(),
            account_fp: account_fp.to_owned(),
            trust_ring: trust_ring.map(str::to_owned),
            expected_token_epoch: None,
            surface_kind: Some("desktop_gui".to_owned()),
            scope: scope.map(str::to_owned),
            session_id: session_id.map(str::to_owned),
        };
        match self
            .shell
            .dispatch_live_action(DesktopLiveAction::PoolAction(req))
        {
            Ok(crate::daemon::DesktopLiveResult::PoolAction(resp)) => {
                let _ = self.apply_pool_action_resp(&resp);
                self.refresh_daemon();
            }
            Ok(_) => {
                self.status_message = format!("Pool action '{action}' completed.");
            }
            Err(err) => {
                self.status_message = format!("Pool action failed: {err}");
            }
        }
    }

    /// Opens the `Settings` modal overlay focused on a specific section.
    pub fn open_settings_section(&mut self, section: SettingsSection) {
        if self.approval_capsule_open {
            return;
        }
        self.settings_section = section;
        self.open_settings();
    }

    /// Closes palette, settings, morph, and quota popover overlays and restores prior keyboard focus.
    ///
    /// Never dismisses a sealed `OverlayKind::ApprovalCard` (`VER-SURF-27`).
    pub fn close_overlays(&mut self) {
        self.tab_overflow_open = false;
        self.approval_beacon_popover_open = false;
        self.backend_picker_open = false;
        self.mode_picker_open = false;
        if self.palette_open
            || self.settings_open
            || self.morph_popover_open
            || self.quota_panel.popover_open
            || self.identity_popover_open
        {
            self.shell.overlays.dismiss(OverlayKind::Palette);
            self.shell.overlays.dismiss(OverlayKind::Modal);
            self.shell.overlays.dismiss(OverlayKind::MorphPopover);
            self.palette_open = false;
            self.settings_open = false;
            self.morph_popover_open = false;
            self.identity_popover_open = false;
            if self.quota_panel.popover_open {
                self.quota_panel.popover_open = false;
            }
            self.ime_state.clear();
            let _ = self.restore_focus_frame();
            self.active_input = self.prior_input;
        }
    }

    /// Validates and stages an `srx://thread/` deep link without auto-joining.
    pub fn open_thread_deep_link(
        &mut self,
        raw: &str,
        now_ms: u64,
        egress: srx_proto::EgressTier,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        match self
            .deep_link_guard
            .validate_with_egress(raw, now_ms, egress)?
        {
            crate::security::DeepLinkAction::JoinThread {
                thread_id,
                relay_url,
                ..
            } => {
                if relay_url.is_empty() {
                    return Err(SurfaceError::Platform(
                        "thread deep link requires a validated self-hosted relay".to_owned(),
                    ));
                }
                self.pending_thread_join = Some(PendingThreadJoin {
                    thread_id,
                    relay_url,
                    opened_at: std::time::Instant::now(),
                    approval_id: None,
                    challenge_blake3: None,
                    minimized: false,
                });
                self.status_message = "Confirm thread join after 500 ms safety dwell.".to_owned();
                Ok(())
            }
            _ => Err(SurfaceError::Platform(
                "expected srx://thread/ deep link".to_owned(),
            )),
        }
    }

    /// Opens the Command Palette and prefills `query` without auto-submitting (`CMD_PALETTE_SUMMON`).
    pub fn apply_palette_summon(&mut self, query: Option<&str>) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        self.dismiss_canvas_turn0_hint();
        self.open_palette();
        if let Some(q) = query {
            let capped: String = q
                .chars()
                .filter(|c| !c.is_control() && !srx_policy::is_invisible_format(*c))
                .take(srx_proto::MAX_PALETTE_SUMMON_QUERY_BYTES)
                .collect();
            self.palette_query = capped;
        }
        self.palette_selected = 0;
    }

    /// Applies a daemon-verified [`srx_proto::DeepLinkDispatchResp`] without silent execution.
    pub fn apply_deep_link_dispatch(&mut self, resp: &srx_proto::DeepLinkDispatchResp) {
        match resp.mode {
            srx_proto::LinkActionMode::Deny => {
                let reason = resp
                    .deny_reason
                    .as_deref()
                    .unwrap_or("deep link denied by daemon");
                self.status_message = format!("Deep link blocked: {reason}");
            }
            srx_proto::LinkActionMode::Open => match resp.action.as_ref() {
                Some(srx_proto::DeepLinkTarget::OpenWorkspace { path }) => {
                    self.status_message = format!("Open workspace: {path}");
                }
                Some(srx_proto::DeepLinkTarget::OpenSession { id }) => {
                    if !id.is_empty() {
                        self.selected_session = Some(id.clone());
                    }
                    self.status_message = format!("Opened session: {id}");
                }
                Some(srx_proto::DeepLinkTarget::ReviewDiff { id }) => {
                    self.inspector_open = true;
                    self.status_message = format!("Review diff: {id}");
                }
                Some(srx_proto::DeepLinkTarget::ShowPlan { id }) => {
                    self.status_message = format!("Show plan: {id}");
                }
                _ => {
                    self.status_message = "Deep link open target missing.".to_owned();
                }
            },
            srx_proto::LinkActionMode::Stage => match resp.action.as_ref() {
                Some(srx_proto::DeepLinkTarget::StagePalette { query }) => {
                    self.apply_palette_summon(Some(query));
                    self.status_message = "Staged Command Palette query.".to_owned();
                }
                Some(srx_proto::DeepLinkTarget::StagePrompt { query }) => {
                    self.oc.composer_text = query.clone();
                    self.status_message = "Staged composer prompt without submit.".to_owned();
                }
                _ => {
                    self.status_message = "Deep link stage target missing.".to_owned();
                }
            },
            srx_proto::LinkActionMode::Confirm => {
                if self.shell.is_kiosk_tv() {
                    self.status_message = "TV kiosk cannot confirm external links.".to_owned();
                    return;
                }
                if let Some(srx_proto::DeepLinkTarget::JoinThread {
                    thread_id,
                    relay_url,
                }) = resp.action.as_ref()
                {
                    self.pending_thread_join = Some(PendingThreadJoin {
                        thread_id: thread_id.clone(),
                        relay_url: relay_url.clone(),
                        opened_at: std::time::Instant::now(),
                        approval_id: resp.approval_id.clone(),
                        challenge_blake3: resp.challenge_blake3,
                        minimized: false,
                    });
                    self.status_message =
                        "Confirm thread join after 500 ms safety dwell.".to_owned();
                }
            }
        }
    }

    /// Toggles minimizing the pending deep-link Safety Capsule without deciding (`Alt+A`).
    pub fn toggle_minimize_pending_thread_join(&mut self) {
        if let Some(p) = self.pending_thread_join.as_mut() {
            p.minimized = !p.minimized;
            self.status_message = if p.minimized {
                "Minimized thread join capsule without a decision.".to_owned()
            } else {
                "Restored thread join capsule.".to_owned()
            };
        }
    }

    /// Confirms a staged `srx://thread/` join once `elapsed_ms >= 500 ms`.
    pub fn confirm_pending_thread_join(&mut self, elapsed_ms: u64) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if elapsed_ms < crate::security::DEEP_LINK_MIN_DWELL_MS {
            return Err(SurfaceError::Platform(format!(
                "thread join blocked: {} ms dwell remaining",
                crate::security::DEEP_LINK_MIN_DWELL_MS.saturating_sub(elapsed_ms)
            )));
        }
        let Some(pending) = self.pending_thread_join.clone() else {
            return Err(SurfaceError::Platform("no pending thread join".to_owned()));
        };
        if let (Some(approval_id), Some(dir)) = (
            pending.approval_id.as_deref(),
            self.shell.daemon_state_dir(),
        ) {
            DesktopDaemonClient::new(dir).approval_decide_with_digest(
                approval_id,
                true,
                "operator",
                pending.challenge_blake3,
            )?;
        }
        let prev_relay = self.zed_collab.relay_url.clone();
        let prev_room = self.zed_collab.active_room_id.clone();
        self.zed_collab.set_relay_url(&pending.relay_url, false)?;
        self.zed_collab.active_room_id = Some(pending.thread_id);
        if let Err(err) = self.execute_palette_action("collab: join room") {
            self.zed_collab.relay_url = prev_relay;
            self.zed_collab.active_room_id = prev_room;
            return Err(err);
        }
        self.pending_thread_join = None;
        Ok(())
    }

    pub(crate) fn effective_collab_room_id(&self) -> String {
        self.zed_collab
            .active_room_id
            .clone()
            .unwrap_or_else(|| self.zed_delta.active_worktree_id.clone())
    }

    /// Cancels any staged `srx://thread/` join confirmation modal.
    pub fn cancel_pending_thread_join(&mut self) {
        if let Some(pending) = self.pending_thread_join.take()
            && let (Some(approval_id), Some(dir)) = (
                pending.approval_id.as_deref(),
                self.shell.daemon_state_dir(),
            )
        {
            let _ = DesktopDaemonClient::new(dir).approval_decide_with_digest(
                approval_id,
                false,
                "operator",
                pending.challenge_blake3,
            );
        }
        self.status_message = "Cancelled thread join.".to_owned();
    }

    pub(crate) fn jump_to_followed_peer(&mut self, doc_path: &str, line_1based: usize) {
        if doc_path.trim().is_empty() {
            return;
        }
        let same_file = self
            .workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.rel_path == doc_path);
        if !same_file && self.open_workspace_file(doc_path).is_err() {
            return;
        }
        let _ = self.select_editor_line(line_1based.saturating_sub(1));
    }

    pub(crate) fn apply_collab_peer_cursors(
        &mut self,
        cursors: Vec<srx_proto::CollabPeerCursorDto>,
    ) -> usize {
        let mut applied = 0usize;
        for dto in cursors {
            let mut peer_id = String::with_capacity(64);
            for b in dto.node_id {
                use std::fmt::Write as _;
                let _ = write!(&mut peer_id, "{b:02x}");
            }
            let presence = crate::zed_collab::UiPeerPresence {
                peer_id,
                display_name: dto.device_label,
                doc_path: dto.doc_id,
                line: dto.line as usize,
                col: dto.col as usize,
                muted: false,
                deafened: false,
            };
            if self.zed_collab.upsert_peer_presence(presence).is_ok() {
                applied = applied.saturating_add(1);
            }
        }
        if self.zed_collab.following_peer.is_some()
            && let Some((doc, line)) = self
                .zed_collab
                .synced_cursor()
                .map(|(d, l, _)| (d.to_owned(), l))
        {
            self.jump_to_followed_peer(&doc, line);
        }
        applied
    }

    /// Fetches bounded remote peer cursors from `srxd` and updates `self.zed_collab`.
    pub fn sync_collab_peer_cursors(&mut self) -> Result<usize, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Ok(0);
        };
        let resp = DesktopDaemonClient::new(dir).collab_peer_cursors(
            &srx_proto::CollabPeerCursorsReq {
                room_id: self.effective_collab_room_id(),
                doc_id: None,
            },
        )?;
        Ok(self.apply_collab_peer_cursors(resp.cursors))
    }

    /// Opens the sealed `Cedar` approval overlay (`SafetyCapsule`) without stealing prior focus.
    pub fn open_approval_capsule(&mut self) {
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
            && !self.identity_popover_open
            && !self.approval_capsule_open
        {
            self.prior_input = self.active_input;
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::Modal);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        self.palette_open = false;
        self.settings_open = false;
        self.morph_popover_open = false;
        self.identity_popover_open = false;
        self.approval_beacon_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
        }
        if !self.shell.overlays.contains(OverlayKind::ApprovalCard) {
            self.shell.overlays.push(OverlayKind::ApprovalCard);
        }
        self.active_resize = None;
        self.term_dragging = false;
        let now_ms = self.morph_now_ms();
        self.shell.notify_approval_modal_mounted(now_ms);
        self.approval_capsule_open = true;
        self.approval_esc_hint_visible = false;
        self.approval_selected = 0;
        self.approval_dwell_started_at = Some(std::time::Instant::now());
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Minimizes the approval capsule back to the titlebar beacon without approving or denying.
    pub fn minimize_approval_capsule(&mut self) {
        if self.approval_capsule_open {
            self.shell.overlays.dismiss(OverlayKind::ApprovalCard);
            self.shell.notify_approval_modal_dismissed();
            self.approval_capsule_open = false;
            self.approval_esc_hint_visible = false;
            self.approval_dwell_started_at = None;
            self.ime_state.clear();
            self.active_input = self.prior_input;
            self.status_message = "Approval minimized to titlebar beacon (Alt+A).".to_owned();
        }
    }

    /// Toggles the sealed `Cedar` approval overlay (`Alt+A`).
    pub fn toggle_approval_capsule(&mut self) {
        if self.approval_capsule_open {
            self.minimize_approval_capsule();
        } else {
            self.open_approval_capsule();
        }
    }

    /// Toggles Zen Mode through `IdeWorkbenchController` and syncs/restores chrome visibility.
    pub fn toggle_zen_mode(&mut self) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let entering = !self.shell.ide().zen_mode.active;
        if entering {
            self.zen_saved_sidebar_collapsed = Some(self.sidebar_collapsed);
            self.shell.ide_mut().secondary_sidebar.visible = self.inspector_open;
            self.shell.ide_mut().bottom_panel.visible = self.terminal_drawer_open;
        }
        self.shell
            .dispatch_ide_action(crate::ide::IdeAction::ToggleZenMode)?;
        let active = self.shell.ide().zen_mode.active;
        if active {
            self.sidebar_collapsed = true;
            self.inspector_open = false;
            self.terminal_drawer_open = false;
            self.status_message = "Entered Zen Mode.".to_owned();
        } else {
            self.sidebar_collapsed = self.zen_saved_sidebar_collapsed.take().unwrap_or(false);
            self.inspector_open = self.shell.ide().secondary_sidebar.visible;
            self.terminal_drawer_open = self.shell.ide().bottom_panel.visible;
            self.status_message = "Exited Zen Mode.".to_owned();
        }
        Ok(active)
    }

    /// Toggles Sublime Distraction-Free Mode via `zen_mode` canvas override while preserving `SafetyCapsuleLock`.
    pub fn toggle_distraction_free(&mut self) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self.distraction_free {
            self.df_saved_chrome = Some((
                self.sidebar_collapsed,
                self.inspector_open,
                self.terminal_drawer_open,
            ));
            let current_posture = self.workbench_surface_cfg.chrome_posture;
            let frame = srx_kit::FocusFrame {
                region: srx_kit::PartRegion::MainStage,
                drawer_tool: self.inspector_open.then_some(self.active_drawer_tool),
                focus_token: 0,
            };
            let next_posture = self.shell.ide_mut().zen_mode.enter_canvas(
                current_posture,
                &mut self.focus_restore_stack,
                frame,
            );
            self.minimal_shell.set_posture(next_posture);
            self.distraction_free = true;
            self.sidebar_collapsed = true;
            self.inspector_open = false;
            self.terminal_drawer_open = false;
            self.status_bar_peek_open = false;
            self.status_message = "Entered Distraction-Free Mode.".to_owned();
        } else {
            self.distraction_free = false;
            let (sb, insp, term) = self.df_saved_chrome.take().unwrap_or((false, false, false));
            if let Some((restored_posture, _frame)) = self
                .shell
                .ide_mut()
                .zen_mode
                .exit_canvas(&mut self.focus_restore_stack)
            {
                self.minimal_shell.set_posture(restored_posture);
            }
            self.sidebar_collapsed = sb;
            self.inspector_open = insp;
            self.terminal_drawer_open = term;
            self.status_message = "Exited Distraction-Free Mode.".to_owned();
        }
        Ok(self.distraction_free)
    }
}
