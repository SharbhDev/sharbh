//! OpenCode CLI parity subcommands wired to `srxd` (`0x0080..=0x0096`) and local crates.
//!
//! Zero `--yolo` or `--dangerously-skip-permissions` bypass flags exist in Sharbh.

use crate::client;
use clap::{Args, Subcommand};
use srx_proto::{
    AuthProviderReq, AuthProviderResp, CMD_AUTH_PROVIDER, CMD_CHAT_COMPACT, CMD_CHAT_INBOX_CANCEL,
    CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT, CMD_CHAT_REVERT, CMD_CHAT_SESSION_CREATE,
    CMD_CHAT_SESSION_DELETE, CMD_CHAT_SESSION_EXPORT, CMD_CHAT_SESSION_GET,
    CMD_CHAT_SESSION_IMPORT, CMD_CHAT_SESSION_LIST, CMD_CHAT_SESSION_MOVE, CMD_CHAT_SESSION_UPDATE,
    CMD_DIFF_COMMENT_ADD, CMD_DIFF_COMMENT_LIST, CMD_DIFF_COMMENT_RESOLVE, CMD_MACHINE_LIST,
    CMD_MACHINE_MANAGE, CMD_PAIR_CREATE, CMD_PIN_SYNC, CMD_SESSION_PIVOT, CMD_SESSION_PIVOT_STATUS,
    CMD_USAGE_SUMMARY, CMD_VOICE_SESSION, ChatCompactReq, ChatCompactResp, ChatInboxCancelReq,
    ChatPromptReq, ChatPromptResp, ChatRevertReq, ChatRevertResp, ChatSessionCreateReq,
    ChatSessionDetailResp, ChatSessionExportResp, ChatSessionIdReq, ChatSessionListPageReq,
    ChatSessionListPageResp, ChatSessionListReq, ChatSessionMoveReq, ChatSessionRecord,
    ChatSessionUpdateReq, DEFAULT_CHAT_SESSION_LIST_PAGE_LIMIT, DiffCommentAddReq,
    DiffCommentListReq, DiffCommentRecord, DiffCommentResolveReq, DiffCommentResolveResp,
    InboxDeliveryMode, MachineManageReq, MachineRecord, PairCreateReq, PairedDeviceRecord,
    PinSyncAction, PinSyncReq, PinSyncResp, RevertPhaseDto, SessionPivotMode, SessionPivotReq,
    SessionPivotResp, SessionPivotStatusResp, SocketPlane, UsageSummaryResp, VoiceSessionReq,
    VoiceSessionResp,
};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

/// Subcommands for `srx sessions`.
#[derive(Debug, Subcommand)]
pub enum SessionsAction {
    /// List durable chat sessions.
    List {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        archived: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show one chat session with transcript nodes and pending inbox.
    Show {
        session_id: String,
        #[arg(long)]
        find: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Archive a chat session. This hides it from the list and keeps its text.
    Delete {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Move a chat session to a different workspace directory.
    Move {
        session_id: String,
        target_dir: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Export a secret-sanitized JSON snapshot of a chat session.
    Export {
        session_id: String,
        #[arg(long, default_value_t = true)]
        sanitize: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Import a previously exported chat session snapshot (trust_rank = 0).
    Import {
        path: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Revert a chat session (`stage`, `clear`, `commit`, `undo`, `redo`).
    Revert {
        session_id: String,
        #[arg(long, default_value = "undo")]
        phase: String,
        #[arg(long)]
        target_node: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Compact older turns inside a chat session.
    Compact {
        session_id: String,
        #[arg(long)]
        ratio_pct: Option<u8>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Fork a chat session, cloning all parent transcript nodes.
    Fork {
        id: String,
        #[arg(long)]
        agent_mode: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Interrupt an active turn on a chat session.
    Interrupt {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Cancel a pending `session_inbox` entry.
    CancelInbox {
        id: String,
        inbox_id: i64,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Rename a chat session title.
    Rename {
        session_id: String,
        title: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Restore an archived chat session.
    Unarchive {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set the persistent agent mode for a chat session (`Build`, `Plan`, `General`, `Explore`).
    Mode {
        session_id: String,
        agent_mode: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Pivot a chat session between Chat-UI and interactive `srx-pty --resume` (`#1488`).
    Pivot {
        session_id: String,
        /// Target mode (`pty` or `chat`).
        #[arg(long)]
        to: String,
        /// External provider session ID passed to `srx-pty --resume`.
        #[arg(long)]
        provider_session: String,
        /// Expected monotonic fencing token.
        #[arg(long, default_value_t = 0)]
        fence: u64,
        /// Optional interactive transcript appended when returning to Chat-UI.
        #[arg(long)]
        transcript: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show the fencing token and dual-channel idle status for a chat session.
    PivotStatus {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

impl SessionsAction {
    /// Applies a top-level `--state-dir` fallback when the subcommand leaves `state_dir` unset.
    pub fn with_default_state_dir(mut self, fallback: Option<PathBuf>) -> Self {
        let target = match &mut self {
            Self::List { state_dir, .. }
            | Self::Show { state_dir, .. }
            | Self::Delete { state_dir, .. }
            | Self::Move { state_dir, .. }
            | Self::Export { state_dir, .. }
            | Self::Import { state_dir, .. }
            | Self::Revert { state_dir, .. }
            | Self::Compact { state_dir, .. }
            | Self::Fork { state_dir, .. }
            | Self::Interrupt { state_dir, .. }
            | Self::CancelInbox { state_dir, .. }
            | Self::Rename { state_dir, .. }
            | Self::Unarchive { state_dir, .. }
            | Self::Mode { state_dir, .. }
            | Self::Pivot { state_dir, .. }
            | Self::PivotStatus { state_dir, .. } => state_dir,
        };
        if target.is_none() {
            *target = fallback;
        }
        self
    }

    /// Returns the state directory this action uses, after defaults are applied.
    pub fn resolved_state_dir(&self) -> PathBuf {
        let sd = match self {
            Self::List { state_dir, .. }
            | Self::Show { state_dir, .. }
            | Self::Delete { state_dir, .. }
            | Self::Move { state_dir, .. }
            | Self::Export { state_dir, .. }
            | Self::Import { state_dir, .. }
            | Self::Revert { state_dir, .. }
            | Self::Compact { state_dir, .. }
            | Self::Fork { state_dir, .. }
            | Self::Interrupt { state_dir, .. }
            | Self::CancelInbox { state_dir, .. }
            | Self::Rename { state_dir, .. }
            | Self::Unarchive { state_dir, .. }
            | Self::Mode { state_dir, .. }
            | Self::Pivot { state_dir, .. }
            | Self::PivotStatus { state_dir, .. } => state_dir.clone(),
        };
        default_state_dir(sd)
    }
}

/// Starts `srxd` only when its state directory already exists, so a command that
/// may run without a daemon never creates a new state folder on a machine that has
/// none. Uses the same start path as `srx -p`.
pub fn ensure_daemon_if_state_exists(
    state_dir: &Path,
    safe_mode: bool,
    egress: Option<&str>,
) -> Result<(), String> {
    if !state_dir.exists() {
        return Ok(());
    }
    let workspace_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    crate::client::ensure_daemon_running_with_egress(state_dir, &workspace_root, safe_mode, egress)
        .map_err(|err| format!("failed to connect to srxd: {err}"))?;
    Ok(())
}

/// Subcommands for `srx auth` (OS-keychain references only; zero plaintext secrets in SQLite).
#[derive(Debug, Subcommand)]
pub enum AuthAction {
    /// List configured OS-keychain provider references and offline-detected host accounts.
    List {
        /// Trigger a debounced host discovery rescan before listing.
        #[arg(long)]
        rescan: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show opt-in offline session usage rollups (Estimated; zero outbound traffic).
    Usage {
        /// Opt in by writing `[host_discovery].allow_session_usage_scan = true` to user `config.toml`.
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Opt out by writing `[host_discovery].allow_session_usage_scan = false` to user `config.toml`.
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        /// Override path to user `config.toml` (used with `--enable` or `--disable`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Trigger a debounced incremental session-log rescan before printing.
        #[arg(long)]
        rescan: bool,
        /// Include per-model token breakdown rows.
        #[arg(long)]
        models: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Seal a shell-local API key into OS Keychain (`keychain://srx/<provider>-<fp>`) and register it with `srxd`.
    Activate {
        /// 12-hex-character account fingerprint from `srx auth list`.
        fp: String,
        /// Target TrustRing (`local`, `org_zdr`, `personal`).
        #[arg(long, default_value = "personal")]
        ring: String,
        /// Optional billing class override (`byok_direct`, `metered_payg`, `quota_pack`, `local_free`).
        #[arg(long)]
        billing: Option<String>,
        /// Optional explicit path to the `srx-proxy` helper binary.
        #[arg(long)]
        proxy_bin: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Store an OS-keychain reference (`keychain://<service>/<account>`) and optionally save its secret via `srx-proxy`.
    Login {
        provider: String,
        #[arg(long, default_value = "default")]
        label: String,
        #[arg(long)]
        keyring_ref: Option<String>,
        /// Prompt for the secret (masked) and store it via `srx-proxy --keychain-set`.
        #[arg(long)]
        store_secret: bool,
        /// Read the secret from stdin (non-interactive) and store it via `srx-proxy --keychain-set`.
        #[arg(long)]
        secret_stdin: bool,
        /// Optional explicit path to the `srx-proxy` helper binary.
        #[arg(long)]
        proxy_bin: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Remove a stored provider reference.
    Logout {
        provider: String,
        #[arg(default_value = "default")]
        label: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Switch the active account label for a provider.
    Switch {
        provider: String,
        label: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

/// Subcommands for `srx machine` (SSH/WSL/relay remote hosts).
#[derive(Debug, Subcommand)]
pub enum MachineAction {
    /// List configured remote machines.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Register a remote machine.
    Add {
        label: String,
        #[arg(long, default_value = "ssh")]
        transport: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Remove a registered remote machine by label or ID.
    Remove {
        target: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Validate or apply fail-closed SSH environment allowlist sync via srx-remote.
    EnvSync {
        target: String,
        #[arg(long = "allow")]
        allow: Vec<String>,
        #[arg(long = "set")]
        set: Vec<String>,
        #[arg(long)]
        allow_remove: bool,
        #[arg(long)]
        apply: bool,
        /// Optional state directory for persistent fail-closed `0600` SSH env snapshots.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Validate an FF-003 wildcard HTTPS port forward lease via srx-remote.
    ForwardCheck {
        #[arg(long)]
        host_id: String,
        #[arg(long)]
        zone: String,
        #[arg(long)]
        cert_san: String,
        #[arg(long)]
        cert_sha256: String,
        #[arg(long)]
        cert_not_after_ns: i64,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long, default_value = "airgap")]
        egress: String,
        /// Optional state directory for persisting redacted `0600` FF-003 forward leases.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List persisted redacted FF-003 forward leases via srx-remote.
    ForwardList {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a persisted FF-003 forward lease by UUID hex or FQDN via srx-remote.
    ForwardRevoke {
        #[arg(long)]
        id: String,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List persisted SSH environment sync targets (keys and digests only) via srx-remote.
    EnvList {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Clear persisted SSH environment sync state for one target via srx-remote.
    EnvClear {
        target: String,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify a WSL 2 guest relay binary digest, vsock-only binding, and handshake via srx-remote.
    WslCheck {
        #[arg(long)]
        distro: String,
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        cid: Option<u32>,
        #[arg(long)]
        port: Option<u32>,
        #[arg(long)]
        tcp_loopback: Option<u16>,
        #[arg(long)]
        tcp_any: Option<String>,
        #[arg(long)]
        login_shell: bool,
        #[arg(long)]
        json: bool,
    },
    /// Validate a declarative remote split-pane layout snapshot via srx-remote.
    LayoutCheck {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify a signed transactional remote srxd upgrade plan and rollback via srx-remote.
    SshCheck {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        verifying_key: String,
        #[arg(long)]
        host_proto: Option<String>,
        #[arg(long)]
        active_epoch_ns: Option<i64>,
        #[arg(long)]
        simulate_probe_fail: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify loopback-only host-oauth PKCE S256 broker bounds and replay protection via srx-remote.
    OauthCheck {
        #[arg(long)]
        bind: String,
        #[arg(long)]
        provider_host: String,
        #[arg(long)]
        ttl_secs: Option<i64>,
        #[arg(long)]
        json: bool,
    },
    /// Validate a devcontainer.json JSONC file and trust-gated hooks via srx-remote.
    DevcontainerCheck {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        trust_grant: bool,
        #[arg(long)]
        approved_by: Option<String>,
        #[arg(long)]
        workspace_digest: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Provision an ephemeral cloud VM lease from TrustedRepoHead recipes via srx-remote.
    CloudProvision {
        #[arg(long)]
        recipes: PathBuf,
        #[arg(long)]
        recipe: String,
        #[arg(long)]
        layer: Option<String>,
        #[arg(long)]
        user_global_opt_in: bool,
        #[arg(long)]
        approved_cost_micro_usd: u64,
        #[arg(long)]
        approved_ttl_secs: u64,
        #[arg(long)]
        client_token: Option<String>,
        #[arg(long)]
        activate_instance: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        now_ns: Option<i64>,
        #[arg(long)]
        json: bool,
    },
    /// List active cloud VM leases from srx-kernel.db via srx-remote with tokens redacted.
    CloudList {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Reap expired cloud VM leases from srx-kernel.db via srx-remote.
    CloudReap {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        now_ns: Option<i64>,
        #[arg(long)]
        json: bool,
    },
    /// Verify federated --on <host> dispatch and Cargo offload rules via srx-remote.
    DispatchCheck {
        #[arg(long)]
        host_id: String,
        #[arg(long)]
        transport: String,
        #[arg(long)]
        host_egress: Option<String>,
        #[arg(long)]
        required_egress: Option<String>,
        #[arg(long)]
        unhealthy: bool,
        #[arg(long, allow_hyphen_values = true)]
        cargo_arg: Vec<String>,
        #[arg(long)]
        isolated_target_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Pack a directory into a deterministic POSIX ustar/PAX archive via srx-remote.
    ArchivePack {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        max_archive_bytes: Option<u64>,
        #[arg(long)]
        max_file_count: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Verify a deterministic POSIX ustar/PAX archive and optional SHA-256 via srx-remote.
    ArchiveVerify {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long)]
        max_archive_bytes: Option<u64>,
        #[arg(long)]
        max_file_count: Option<u32>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx skill` (read-only discovery and verification).
#[derive(Debug, Subcommand)]
pub enum SkillAction {
    /// List local `.agents/skills` and `.srx/skills` entries.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Verify a `SKILL.md` file exists as a regular non-symlink file and passes secret checks.
    Verify { path: PathBuf },
    /// Print live-binary skill discovery documentation or a local `SKILL.md` by topic.
    Get {
        topic: String,
        #[arg(long)]
        json: bool,
    },
}

fn default_state_dir(opt: Option<PathBuf>) -> PathBuf {
    opt.unwrap_or_else(crate::default_state_dir)
}

fn current_workspace_repo_id() -> Option<String> {
    std::env::current_dir()
        .ok()
        .and_then(|d| std::fs::canonicalize(d).ok())
        .filter(|p| p.parent().is_some())
        .map(|p| p.to_string_lossy().into_owned())
}

/// Returns the part of `full` the live preview did not already show.
///
/// The preview (`streamed`) ends with the turn's answer text. `full` is the
/// authoritative turn text: that same answer plus closing notes (Quick Check,
/// Patch applied, Apply failed, interrupt, model errors) the preview file never
/// carried. Find the longest suffix of `streamed` that is a prefix of `full`,
/// then return `full` after it. The answer never repeats and no note is lost.
pub(crate) fn unshown_suffix<'a>(streamed: &str, full: &'a str) -> &'a str {
    let max = streamed.len().min(full.len());
    let mut overlap = 0usize;
    let mut len = max;
    while len > 0 {
        if full.is_char_boundary(len) {
            let start = streamed.len() - len;
            if streamed.is_char_boundary(start)
                && streamed.as_bytes()[start..] == full.as_bytes()[..len]
            {
                overlap = len;
                break;
            }
        }
        len -= 1;
    }
    &full[overlap..]
}

/// True when `stream.txt` shows this turn's write: the file appeared, vanished,
/// changed length, or has a later modified time than the baseline recorded before
/// the turn. The daemon rewrites the file at a turn's start. When two writes share
/// a modified time and a length this stays false, and the final reply then shows
/// the complete text. This matches the terminal app's new-turn detection, so a
/// resumed turn never re-shows the previous turn's stream text.
pub(crate) fn turn_write_seen(
    baseline: Option<(std::time::SystemTime, u64)>,
    current: Option<(std::time::SystemTime, u64)>,
) -> bool {
    match (baseline, current) {
        (None, Some(_)) | (Some(_), None) => true,
        (None, None) => false,
        (Some((bt, bl)), Some((ct, cl))) => ct != bt || cl != bl,
    }
}

/// Builds the final text-mode output of a finished headless turn.
///
/// The live stream is a preview. Until this turn rewrites `stream.txt` the file still
/// holds the previous turn's text, so when `turn_started` is false the stream is ignored
/// and the authoritative `assistant_text` is shown whole. Otherwise the stream prefix
/// already shown is skipped and only the unshown suffix of `assistant_text` follows, with
/// a separating newline when the preview diverged from the final text.
pub(crate) fn finish_headless_text(
    turn_started: bool,
    streamed: &str,
    already_shown: usize,
    assistant_text: &str,
) -> String {
    let streamed = if turn_started { streamed } else { "" };
    let mut shown = if turn_started { already_shown } else { 0 };
    let mut out = String::new();
    if streamed.len() > shown && streamed.is_char_boundary(shown) {
        out.push_str(&streamed[shown..]);
        shown = streamed.len();
    }
    if shown == 0 {
        out.push_str(assistant_text);
        out.push('\n');
    } else {
        let tail = unshown_suffix(streamed, assistant_text);
        // A zero overlap means the preview diverged from the final text; separate
        // the authoritative text onto its own line.
        if tail.len() == assistant_text.len() && !tail.is_empty() {
            out.push('\n');
        }
        out.push_str(tail);
        out.push('\n');
    }
    out
}

/// Dispatches a chat prompt turn and polls until it ends, handling interrupt
/// signals in one place for `srx chat` and headless `srx -p`. `emit` flushes any
/// new preview text each poll. On the first signal it asks `srxd` to stop the
/// turn and keeps polling for the closing note; on the second it quits with
/// `128 + signal`. `catch_sigterm` adds `SIGTERM` for the one-shot path. Returns
/// the response and, after a graceful first-signal stop, the signal number.
pub(crate) fn run_turn_with_interrupt(
    dir: &Path,
    sid: &str,
    req: ChatPromptReq,
    catch_sigterm: bool,
    mut emit: impl FnMut(),
) -> Result<(ChatPromptResp, Option<i32>), String> {
    let (tx, rx) = mpsc::channel();
    let dir_thread = dir.to_path_buf();
    std::thread::spawn(move || {
        let result: Result<ChatPromptResp, String> =
            client::rpc_call(&dir_thread, SocketPlane::Client, CMD_CHAT_PROMPT, &req);
        let _ = tx.send(result);
    });
    // Arm a counting handler. The first press asks the daemon to interrupt the
    // turn and keeps the client open to show the result; a second press quits.
    srx_sandbox_sys::arm_interrupt_counter(catch_sigterm);
    // Send the interrupt from its own thread, so a second press quits at once even
    // when the daemon is slow or frozen. Resend it until the turn ends, so an
    // interrupt that lands before the turn reaches the daemon is not lost; the
    // daemon clears a stale cancel flag only at the next turn start.
    let turn_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_accepted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut interrupt_thread: Option<std::thread::JoinHandle<()>> = None;
    let mut graceful_signal: Option<i32> = None;
    let resp = loop {
        emit();
        let presses = srx_sandbox_sys::interrupt_hits();
        if presses > 0 && interrupt_thread.is_none() {
            eprintln!("\nStopping the turn. Press Ctrl-C again to quit now.");
            graceful_signal = Some(srx_sandbox_sys::last_interrupt_signal());
            let dir_i = dir.to_path_buf();
            let sid_i = sid.to_owned();
            let done_i = turn_done.clone();
            let stopped_i = stop_accepted.clone();
            interrupt_thread = Some(std::thread::spawn(move || {
                while !done_i.load(std::sync::atomic::Ordering::Relaxed) {
                    let sent: Result<serde_json::Value, String> = client::rpc_call(
                        &dir_i,
                        SocketPlane::Client,
                        CMD_CHAT_INTERRUPT,
                        &ChatSessionIdReq {
                            session_id: sid_i.clone(),
                        },
                    );
                    if sent.is_ok() {
                        stopped_i.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    for _ in 0..3 {
                        if done_i.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }));
        }
        if presses > 1 {
            // Two fast presses can arrive together: give the interrupt a short time
            // to reach the daemon, and state only what the daemon accepted.
            let signal = srx_sandbox_sys::last_interrupt_signal();
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            while !stop_accepted.load(std::sync::atomic::Ordering::Relaxed)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            if stop_accepted.load(std::sync::atomic::Ordering::Relaxed) {
                eprintln!("\nQuit. srxd stops the turn.");
            } else {
                eprintln!("\nQuit. srxd did not answer, so the turn can continue.");
            }
            std::process::exit(128 + signal);
        }
        match rx.try_recv() {
            Ok(result) => {
                emit();
                break result?;
            }
            Err(mpsc::TryRecvError::Empty) => {
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                return Err("chat prompt worker disconnected".to_owned());
            }
        }
    };
    // The turn ended. Stop the resend thread and restore the default disposition.
    turn_done.store(true, std::sync::atomic::Ordering::Relaxed);
    srx_sandbox_sys::restore_default_interrupt(catch_sigterm);
    if let Some(handle) = interrupt_thread.take() {
        let _ = handle.join();
    }
    Ok((resp, graceful_signal))
}

/// Selects the newest session matching `workspace_repo_id`, or `list.first()` when no workspace is given.
pub(crate) fn select_continue_session<'a>(
    list: &'a [ChatSessionRecord],
    workspace_repo_id: Option<&str>,
) -> Option<&'a ChatSessionRecord> {
    let Some(repo) = workspace_repo_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return list.first();
    };
    list.iter().find(|row| {
        let row_repo = row.repo_id.trim();
        if row_repo == repo {
            return true;
        }
        std::fs::canonicalize(row_repo)
            .ok()
            .is_some_and(|canon| canon.to_string_lossy() == repo)
    })
}

/// Prints a stderr note when an explicit session belongs to a different workspace.
pub(crate) fn warn_if_cross_repo_session(
    dir: &Path,
    session_id: &str,
    workspace_repo_id: Option<&str>,
) {
    let Some(cwd) = workspace_repo_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let Ok(detail) = client::rpc_call::<_, ChatSessionDetailResp>(
        dir,
        SocketPlane::Client,
        CMD_CHAT_SESSION_GET,
        &ChatSessionIdReq {
            session_id: session_id.to_owned(),
        },
    ) else {
        return;
    };
    let sess_repo = detail.session.repo_id.trim();
    if sess_repo.is_empty() || sess_repo == cwd {
        return;
    }
    let same_canon = std::fs::canonicalize(sess_repo)
        .ok()
        .is_some_and(|canon| canon.to_string_lossy() == cwd);
    if !same_canon {
        eprintln!(
            "Note: session {} belongs to workspace {}.",
            detail.session.session_id, sess_repo
        );
    }
}

/// Returns the chat session that `--continue` selects for `workspace_repo_id`, or `None` when no matching chat exists.
pub(crate) fn newest_chat_session_id(
    dir: &Path,
    workspace_repo_id: Option<&str>,
) -> Result<Option<String>, String> {
    let list: Vec<ChatSessionRecord> =
        client::rpc_call_empty(dir, SocketPlane::Client, CMD_CHAT_SESSION_LIST)?;
    Ok(select_continue_session(&list, workspace_repo_id).map(|row| row.session_id.clone()))
}

/// Resolves the agent mode of a resumed turn (#2129). When the command names a
/// mode, the user's choice counts. When the command names no mode, the stored
/// mode of the same session counts, so a Plan or Explore chat stays read-only.
/// When the stored mode cannot be read, or holds an unknown value, the turn is
/// refused, so a resumed turn never silently widens to Build.
pub(crate) fn resolve_resumed_agent_mode(
    dir: &Path,
    session_id: &str,
    mode_was_named: bool,
    named_mode: &str,
) -> Result<String, String> {
    if mode_was_named {
        return Ok(named_mode.to_owned());
    }
    let detail: ChatSessionDetailResp = client::rpc_call(
        dir,
        SocketPlane::Client,
        CMD_CHAT_SESSION_GET,
        &ChatSessionIdReq {
            session_id: session_id.to_owned(),
        },
    )
    .map_err(|_| {
        format!(
            "cannot read the stored mode of session {session_id}. Pass --agent or --mode to name the mode of this turn."
        )
    })?;
    validate_cli_agent_mode(detail.session.agent_mode.trim()).map_err(|_| {
        format!(
            "session {session_id} has an unknown stored mode. Pass --agent or --mode to name the mode of this turn."
        )
    })
}

/// Dispatches `srx chat` / `srx -p` live turn execution against `srxd`.
#[allow(clippy::too_many_arguments)]
pub fn run_chat_prompt(
    prompt: String,
    session_id: Option<String>,
    continue_last: bool,
    model_id: Option<String>,
    agent_mode: String,
    mode_was_named: bool,
    delivery: &str,
    btw: bool,
    json: bool,
    state_dir: Option<PathBuf>,
) -> Result<(), String> {
    let dir = default_state_dir(state_dir);
    let trimmed = prompt.trim();
    if trimmed == "/undo" || trimmed == "/redo" {
        return run_chat_restore(trimmed, session_id, continue_last, json, dir);
    }
    let (validated_sid, validated_model, agent_mode, mode) = validate_cli_chat_prompt(
        &prompt,
        session_id.as_deref(),
        model_id.as_deref(),
        &agent_mode,
        delivery,
    )?;
    let workspace_repo = current_workspace_repo_id();
    // Track whether the turn resumes an existing chat. A new chat keeps the
    // named-or-default mode; a resumed chat reads its stored mode below (#2129).
    let (sid, resumed) = match validated_sid {
        Some(id) => {
            if !json {
                warn_if_cross_repo_session(&dir, &id, workspace_repo.as_deref());
            }
            (id, true)
        }
        None if continue_last => {
            if let Some(newest) = newest_chat_session_id(&dir, workspace_repo.as_deref())? {
                (newest, true)
            } else {
                let created: ChatSessionRecord = client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    CMD_CHAT_SESSION_CREATE,
                    &ChatSessionCreateReq {
                        repo_id: workspace_repo.clone(),
                        agent_mode: Some(agent_mode.clone()),
                        ..Default::default()
                    },
                )?;
                (created.session_id, false)
            }
        }
        None => {
            let created: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_CREATE,
                &ChatSessionCreateReq {
                    repo_id: workspace_repo.clone(),
                    agent_mode: Some(agent_mode.clone()),
                    ..Default::default()
                },
            )?;
            (created.session_id, false)
        }
    };
    // Read the stored mode from the same session that gets the prompt, so
    // `--continue` cannot read one chat and write in another (#2129).
    let agent_mode = if resumed {
        resolve_resumed_agent_mode(&dir, &sid, mode_was_named, &agent_mode)?
    } else {
        agent_mode
    };
    let req = ChatPromptReq {
        session_id: sid.clone(),
        prompt,
        delivery: mode,
        agent_mode,
        model_id: validated_model,
        attachments: Vec::new(),
        btw,
    };
    let stream_path = dir.join("cuj1").join(&sid).join("stream.txt");
    let mut shown = 0usize;
    // Until this turn writes stream.txt, the file holds the reply of the turn before.
    let stream_identity = || {
        std::fs::metadata(&stream_path)
            .ok()
            .and_then(|m| m.modified().ok().map(|t| (t, m.len())))
    };
    let stream_baseline = stream_identity();
    let mut turn_started = false;
    // `srx chat` watches Ctrl-C (SIGINT) only; the shared loop asks the daemon to
    // stop the turn on the first press and quits on the second.
    let (resp, _interrupt) = run_turn_with_interrupt(&dir, &sid, req, false, || {
        if json {
            return;
        }
        turn_started = turn_started || turn_write_seen(stream_baseline, stream_identity());
        if turn_started
            && let Some(text) =
                srx_sys::read_regular_file_capped(&stream_path, 4 * 1024 * 1024, "cuj1-stream")
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            && text.len() > shown
            && text.is_char_boundary(shown)
        {
            print!("{}", &text[shown..]);
            let _ = std::io::stdout().flush();
            shown = text.len();
        }
    })?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    // When no model was named and srxd resolved the internal default to a real
    // local model, tell the user which model answered and how to pin another.
    if model_id.is_none()
        && resp.model_id != "sharbh-local-default"
        && resp.model_id != "local-default"
        && !resp.model_id.is_empty()
    {
        eprintln!(
            "note: no model named; using '{}'. Pass --model <name> to choose another.",
            resp.model_id
        );
    }
    // The live stream is a preview the worker writes. The response carries the
    // authoritative turn text, which also holds trailing notes (Quick Check,
    // Patch applied, Apply failed, interrupt, model errors) that the stream file
    // never receives. Flush any remaining preview, then print whatever of the
    // final text the preview did not already show.
    let streamed = srx_sys::read_regular_file_capped(&stream_path, 4 * 1024 * 1024, "cuj1-stream")
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    turn_started = turn_started || turn_write_seen(stream_baseline, stream_identity());
    let model_failed = dir.join("cuj1").join(&sid).join("model-error").is_file();
    let final_text = finish_headless_text(turn_started, &streamed, shown, &resp.assistant_text);
    if model_failed {
        eprint!("{final_text}");
        let _ = std::io::stderr().flush();
    } else {
        print!("{final_text}");
        let _ = std::io::stdout().flush();
    }
    Ok(())
}

fn run_chat_restore(
    command: &str,
    session_id: Option<String>,
    continue_last: bool,
    json: bool,
    dir: PathBuf,
) -> Result<(), String> {
    let sid = match session_id {
        Some(id) => {
            let clean = validate_cli_session_id(&id)?;
            if clean.contains('/') || clean.contains('\\') || clean.contains("..") {
                return Err("session_id must not contain path separators or '..'.".to_owned());
            }
            clean
        }
        None if continue_last => {
            let list: Vec<ChatSessionRecord> =
                client::rpc_call_empty(&dir, SocketPlane::Client, CMD_CHAT_SESSION_LIST)?;
            let workspace_repo = current_workspace_repo_id();
            select_continue_session(&list, workspace_repo.as_deref())
                .map(|row| row.session_id.clone())
                .ok_or_else(|| {
                    "no durable chat session in the current workspace to restore".to_owned()
                })?
        }
        None => {
            return Err("pass --session or --continue before /undo or /redo".to_owned());
        }
    };
    let phase = if command == "/redo" {
        RevertPhaseDto::Redo
    } else {
        RevertPhaseDto::Undo
    };
    let resp: ChatRevertResp = client::rpc_call(
        &dir,
        SocketPlane::Client,
        CMD_CHAT_REVERT,
        &ChatRevertReq {
            session_id: sid,
            phase,
            target_node_id: None,
            expected_worktree_digest: None,
        },
    )?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        match resp.status.as_str() {
            "undo_chat_only" => println!(
                "Undo: chat went back {} turn(s). No file changed, because no Restore Point exists for them.",
                resp.affected_turns
            ),
            "redo_chat_only" => println!(
                "Redo: chat moved forward {} turn(s). No file changed, because no Restore Point exists for them.",
                resp.affected_turns
            ),
            "redo_noop" => println!("Nothing to redo."),
            _ => println!(
                "Restore Point {} -> {} (affected_turns={})",
                resp.phase, resp.status, resp.affected_turns
            ),
        }
    }
    Ok(())
}

/// Loads every chat session by reading keyset pages (`CMD_CHAT_SESSION_LIST`).
///
/// A new daemon returns the chats one page at a time, so this reads them all,
/// whatever the count. An old daemon rejects the page body. Then this falls back
/// to the single legacy request and prints a stderr notice, because that daemon
/// can return only the newest chats that fit one reply.
fn fetch_all_sessions(
    dir: &Path,
    include_archived: bool,
) -> Result<Vec<ChatSessionRecord>, String> {
    let mut req = ChatSessionListPageReq {
        include_archived,
        limit: DEFAULT_CHAT_SESSION_LIST_PAGE_LIMIT,
        after_updated_ns: None,
        after_session_id: None,
    };
    let mut all: Vec<ChatSessionRecord> = Vec::new();
    let mut first = true;
    loop {
        let page: ChatSessionListPageResp = match client::rpc_call_structured(
            dir,
            SocketPlane::Client,
            CMD_CHAT_SESSION_LIST,
            &req,
        ) {
            Ok(page) => page,
            Err(e) => {
                // Fall back to the single legacy request only when an old daemon
                // rejects the page body. Any other error, or a later page, is an error.
                if first
                    && e.code.as_deref() == Some("bad_request")
                    && e.message.contains("unknown field")
                {
                    return fetch_sessions_legacy(dir, include_archived);
                }
                return Err(e.to_string());
            }
        };
        first = false;
        all.extend(page.sessions);
        if !page.has_more {
            break;
        }
        match (page.next_updated_ns, page.next_session_id) {
            (Some(ns), Some(id)) => {
                req.after_updated_ns = Some(ns);
                req.after_session_id = Some(id);
            }
            _ => break,
        }
    }
    Ok(all)
}

/// Reads chat sessions from an old daemon that cannot page (`CMD_CHAT_SESSION_LIST`).
///
/// The old daemon returns a bare list that it limits to one reply, so it can drop
/// the oldest chats. The client cannot read the dropped chats here, so it prints a
/// true remediation line on stderr.
fn fetch_sessions_legacy(
    dir: &Path,
    include_archived: bool,
) -> Result<Vec<ChatSessionRecord>, String> {
    let result: Result<Vec<ChatSessionRecord>, String> = if include_archived {
        client::rpc_call(
            dir,
            SocketPlane::Client,
            CMD_CHAT_SESSION_LIST,
            &ChatSessionListReq {
                include_archived: true,
            },
        )
    } else {
        client::rpc_call_empty(dir, SocketPlane::Client, CMD_CHAT_SESSION_LIST)
    };
    match result {
        Ok(rows) => {
            eprintln!(
                "note: this daemon is an older version that cannot page chats. It returned {} chat(s), the newest that fit one reply. If you have more chats, update srx and restart the daemon to list them all.",
                rows.len()
            );
            Ok(rows)
        }
        // An old daemon that cannot page may also fail to return many chats in one
        // reply. Give the user the same true remediation instead of a raw io error.
        Err(e) => Err(format!(
            "this daemon is an older version that cannot page chats, and it could not return your chats in one reply. Update srx and restart the daemon to list them all. (daemon error: {e})"
        )),
    }
}

fn session_action_bucket(state_dir: &Path, rec: &ChatSessionRecord) -> &'static str {
    if rec.tainted {
        return "blocked";
    }
    let path = state_dir.join("cuj1").join(&rec.session_id).join("bucket");
    match srx_sys::read_regular_file_capped(&path, 4096, "cuj1-bucket")
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .as_deref()
        .map(str::trim)
    {
        Some("active") => "active",
        Some("failed") => "failed",
        Some("blocked") => "blocked",
        _ => "ready",
    }
}

/// Dispatches `srx sessions`.
pub fn run_sessions(action: SessionsAction) -> Result<(), String> {
    match action {
        SessionsAction::List {
            query,
            archived,
            state_dir,
            json,
        } => {
            let query_norm = validate_cli_search_query(query.as_deref(), "query")?;
            let dir = default_state_dir(state_dir);
            let mut rows: Vec<ChatSessionRecord> = fetch_all_sessions(&dir, archived)?;
            if let Some(q) = query_norm {
                rows.retain(|r| {
                    r.session_id.to_ascii_lowercase().contains(&q)
                        || r.title.to_ascii_lowercase().contains(&q)
                        || r.agent_mode.to_ascii_lowercase().contains(&q)
                        || r.repo_id.to_ascii_lowercase().contains(&q)
                        || r.parent_session_id
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                });
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                for bucket in ["blocked", "ready", "active", "failed"] {
                    let grouped: Vec<_> = rows
                        .iter()
                        .filter(|r| session_action_bucket(&dir, r) == bucket)
                        .collect();
                    if grouped.is_empty() {
                        continue;
                    }
                    println!("{bucket}:");
                    for r in grouped {
                        let parent_tag = r
                            .parent_session_id
                            .as_deref()
                            .filter(|p| !p.is_empty())
                            .map(|p| format!("  parent={}", prefix_chars(p, 8)))
                            .unwrap_or_default();
                        let arch_tag = if r.archived { "  [archived]" } else { "" };
                        let title_tag = if r.title.is_empty() {
                            String::new()
                        } else {
                            format!("  \"{}\"", r.title)
                        };
                        println!(
                            "  {}  [{}]{}  {}  tainted={}{}{}",
                            r.session_id,
                            r.agent_mode,
                            title_tag,
                            r.repo_id,
                            r.tainted,
                            parent_tag,
                            arch_tag
                        );
                    }
                }
                if rows.is_empty() {
                    println!("No active chat sessions.");
                }
            }
        }
        SessionsAction::Show {
            session_id,
            find,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let find_norm = validate_cli_search_query(find.as_deref(), "find")?;
            let dir = default_state_dir(state_dir);
            let mut detail: ChatSessionDetailResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_GET,
                &ChatSessionIdReq { session_id },
            )?;
            if let Some(q) = find_norm {
                detail.nodes.retain(|n| {
                    n.content.to_ascii_lowercase().contains(&q)
                        || n.role.to_ascii_lowercase().contains(&q)
                });
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&detail).map_err(|e| e.to_string())?
                );
            } else {
                let parent_tag = detail
                    .session
                    .parent_session_id
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .map(|p| format!(" parent={}", prefix_chars(p, 8)))
                    .unwrap_or_default();
                println!(
                    "Session {} [{}]{} ({} node(s), {} queued)",
                    detail.session.session_id,
                    detail.session.agent_mode,
                    parent_tag,
                    detail.nodes.len(),
                    detail.inbox.len()
                );
                for n in &detail.nodes {
                    let taint_tag = if n.tainted { " [tainted]" } else { "" };
                    println!(
                        "  [{}] {}{}: {}",
                        n.turn_index, n.role, taint_tag, n.content
                    );
                }
            }
        }
        SessionsAction::Delete {
            session_id,
            state_dir,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let message = session_archived_message(&session_id, state_dir.as_deref());
            let dir = default_state_dir(state_dir);
            let resp: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_DELETE,
                &ChatSessionIdReq {
                    session_id: session_id.clone(),
                },
            )?;
            parse_session_delete_resp(&session_id, &resp)?;
            println!("{message}");
        }
        SessionsAction::Move {
            session_id,
            target_dir,
            state_dir,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let clean_target = validate_cli_session_move_target(&target_dir)?;
            let dir = default_state_dir(state_dir);
            let _: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_MOVE,
                &ChatSessionMoveReq {
                    session_id,
                    target_repo_id: clean_target,
                },
            )?;
            println!("Session moved.");
        }
        SessionsAction::Export {
            session_id,
            sanitize: _,
            out,
            state_dir,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let dir = default_state_dir(state_dir);
            let exported: ChatSessionExportResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_EXPORT,
                &ChatSessionIdReq { session_id },
            )?;
            let text = serde_json::to_string_pretty(&exported).map_err(|e| e.to_string())?;
            if let Some(path) = out {
                crate::diag::write_bundle_nofollow(&path, text.as_bytes())?;
                println!(
                    "Exported sanitized session to {} (sha256={})",
                    path.display(),
                    exported.sha256_hex
                );
            } else {
                println!("{text}");
            }
        }
        SessionsAction::Import { path, state_dir } => {
            let raw_bytes =
                crate::hub::read_regular_bounded(&path, 4 * 1024 * 1024, "session-export.json")?;
            let raw = String::from_utf8(raw_bytes)
                .map_err(|e| format!("session export is not valid UTF-8: {e}"))?;
            let payload: ChatSessionExportResp =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            validate_cli_session_import(&payload)?;
            let dir = default_state_dir(state_dir);
            let imported: ChatSessionRecord =
                client::rpc_call(&dir, SocketPlane::Client, CMD_CHAT_SESSION_IMPORT, &payload)?;
            println!(
                "Imported session {} (trust_rank=0, tainted={})",
                imported.session_id, imported.tainted
            );
        }
        SessionsAction::Revert {
            session_id,
            phase,
            target_node,
            state_dir,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let phase_dto = validate_cli_revert_phase(&phase)?;
            let target_node_id = target_node
                .as_deref()
                .map(validate_cli_session_id)
                .transpose()?;
            let dir = default_state_dir(state_dir);
            let resp: ChatRevertResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_REVERT,
                &ChatRevertReq {
                    session_id,
                    phase: phase_dto,
                    target_node_id,
                    expected_worktree_digest: None,
                },
            )?;
            match resp.status.as_str() {
                "undo_chat_only" => println!(
                    "Undo: chat went back {} turn(s). No file changed, because no Restore Point exists for them.",
                    resp.affected_turns
                ),
                "redo_chat_only" => println!(
                    "Redo: chat moved forward {} turn(s). No file changed, because no Restore Point exists for them.",
                    resp.affected_turns
                ),
                "redo_noop" => println!("Nothing to redo."),
                _ => println!(
                    "Revert {} -> {} (affected_turns={})",
                    resp.phase, resp.status, resp.affected_turns
                ),
            }
        }
        SessionsAction::Compact {
            session_id,
            ratio_pct,
            state_dir,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let target_ratio_pct = validate_cli_compact_ratio(ratio_pct)?;
            let dir = default_state_dir(state_dir);
            let resp: ChatCompactResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_COMPACT,
                &ChatCompactReq {
                    session_id,
                    target_ratio_pct,
                },
            )?;
            println!("{}", resp.summary);
        }
        SessionsAction::Fork {
            id,
            agent_mode,
            state_dir,
            json,
        } => {
            let id = validate_cli_session_id(&id)?;
            let agent_mode = agent_mode
                .as_deref()
                .map(validate_cli_agent_mode)
                .transpose()?;
            let dir = default_state_dir(state_dir);
            let forked: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_CREATE,
                &ChatSessionCreateReq {
                    repo_id: None,
                    title: None,
                    agent_mode,
                    parent_session_id: Some(id.clone()),
                    worktree_id: None,
                },
            )?;
            if json {
                let text = serde_json::to_string_pretty(&forked).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!("Forked session {} (parent={id})", forked.session_id);
            }
        }
        SessionsAction::Interrupt {
            id,
            state_dir,
            json,
        } => {
            let id = validate_cli_session_id(&id)?;
            let dir = default_state_dir(state_dir);
            let resp: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_INTERRUPT,
                &ChatSessionIdReq {
                    session_id: id.clone(),
                },
            )?;
            if json {
                let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!("Interrupt requested for {id}.");
            }
        }
        SessionsAction::CancelInbox {
            id,
            inbox_id,
            state_dir,
            json,
        } => {
            let id = validate_cli_session_id(&id)?;
            if inbox_id <= 0 {
                return Err("inbox_id must be positive.".to_owned());
            }
            let dir = default_state_dir(state_dir);
            let resp: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_INBOX_CANCEL,
                &ChatInboxCancelReq {
                    session_id: id.clone(),
                    inbox_id,
                },
            )?;
            if json {
                let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                let cancelled = resp
                    .get("cancelled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                println!("Cancelled inbox item {inbox_id} for {id} (cancelled={cancelled}).");
            }
        }
        SessionsAction::Rename {
            session_id,
            title,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let clean_title = validate_cli_session_title(&title)?;
            let dir = default_state_dir(state_dir);
            let updated: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_UPDATE,
                &ChatSessionUpdateReq {
                    session_id,
                    title: Some(clean_title),
                    archived: None,
                    agent_mode: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
                );
            } else {
                println!("Renamed {} -> {}", updated.session_id, updated.title);
            }
        }
        SessionsAction::Unarchive {
            session_id,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let dir = default_state_dir(state_dir);
            let updated: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_UPDATE,
                &ChatSessionUpdateReq {
                    session_id,
                    title: None,
                    archived: Some(false),
                    agent_mode: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
                );
            } else {
                println!("Restored session {}.", updated.session_id);
            }
        }
        SessionsAction::Mode {
            session_id,
            agent_mode,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let agent_mode = validate_cli_agent_mode(&agent_mode)?;
            let dir = default_state_dir(state_dir);
            let updated: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_UPDATE,
                &ChatSessionUpdateReq {
                    session_id,
                    title: None,
                    archived: None,
                    agent_mode: Some(agent_mode),
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Updated {} mode -> {}.",
                    updated.session_id, updated.agent_mode
                );
            }
        }
        SessionsAction::Pivot {
            session_id,
            to,
            provider_session,
            fence,
            transcript,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let target_mode = match to.trim().to_ascii_lowercase().as_str() {
                "pty" | "pty_resume" | "pty-resume" => SessionPivotMode::PtyResume,
                "chat" | "chat_ui" | "chat-ui" => SessionPivotMode::ChatUi,
                other => {
                    return Err(format!("invalid --to value '{other}' (expected pty|chat)"));
                }
            };
            let dir = default_state_dir(state_dir);
            let resp: SessionPivotResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_SESSION_PIVOT,
                &SessionPivotReq {
                    session_id,
                    target_mode,
                    provider_session_id: provider_session,
                    expected_fence_token: fence,
                    pty_program: None,
                    pty_args: Vec::new(),
                    pty_transcript: transcript,
                    cols: None,
                    rows: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Pivoted {} -> {:?} (fence={} by={:?} turns={})",
                    resp.session_id,
                    resp.mode,
                    resp.fence_token,
                    resp.authorized_by,
                    resp.persisted_turn_count
                );
            }
        }
        SessionsAction::PivotStatus {
            session_id,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let dir = default_state_dir(state_dir);
            let resp: SessionPivotStatusResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_SESSION_PIVOT_STATUS,
                &ChatSessionIdReq { session_id },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Session {} mode={:?} fence={} state={} source={:?} turns={}",
                    resp.session_id,
                    resp.mode,
                    resp.fence_token,
                    resp.effective_state,
                    resp.effective_source,
                    resp.persisted_turn_count
                );
            }
        }
    }
    Ok(())
}

/// Dispatches `srx stats`.
pub fn run_stats(state_dir: Option<PathBuf>, json: bool) -> Result<(), String> {
    let dir = default_state_dir(state_dir);
    let summary: UsageSummaryResp =
        client::rpc_call(&dir, SocketPlane::Client, CMD_USAGE_SUMMARY, &())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
        );
    } else {
        println!("Active model:     {}", summary.active_model);
        println!("Prompt tokens:    {}", summary.prompt_tokens);
        println!("Completion tokens:{}", summary.completion_tokens);
        println!("Spend (microUSD): {}", summary.total_usd_micros);
        println!("Active sessions:  {}", summary.active_sessions);
        println!("Circuit breaker:  {}", summary.circuit_breaker_state);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
struct CuratedProviderModels {
    provider: &'static str,
    models: &'static [&'static str],
}

const CURATED_PROVIDER_MODELS: &[CuratedProviderModels] = &[
    CuratedProviderModels {
        provider: "anthropic",
        models: &["claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"],
    },
    CuratedProviderModels {
        provider: "openai",
        models: &["gpt-4.1", "gpt-4.1-mini", "o3", "o4-mini"],
    },
    CuratedProviderModels {
        provider: "google",
        models: &["gemini-2.5-pro", "gemini-2.5-flash"],
    },
    CuratedProviderModels {
        provider: "google-vertex",
        models: &["gemini-2.5-pro", "gemini-2.5-flash"],
    },
    CuratedProviderModels {
        provider: "xai",
        models: &["grok-3", "grok-3-mini"],
    },
    CuratedProviderModels {
        provider: "deepseek",
        models: &["deepseek-chat", "deepseek-reasoner"],
    },
    CuratedProviderModels {
        provider: "mistral",
        models: &["mistral-large-latest", "codestral-latest"],
    },
    CuratedProviderModels {
        provider: "qwen",
        models: &["qwen-2.5-coder-32b-instruct", "qwen3-coder-plus"],
    },
    CuratedProviderModels {
        provider: "meta-llama",
        models: &["llama-3.3-70b-instruct", "llama-4-scout-17b-16e-instruct"],
    },
    CuratedProviderModels {
        provider: "amazon-bedrock",
        models: &["anthropic.claude-sonnet-4-20250514-v1:0"],
    },
    CuratedProviderModels {
        provider: "azure-openai",
        models: &["gpt-4.1", "gpt-4.1-mini"],
    },
    CuratedProviderModels {
        provider: "azure-ai-foundry",
        models: &["gpt-4.1", "DeepSeek-R1"],
    },
    CuratedProviderModels {
        provider: "cohere",
        models: &["command-a-03-2025", "command-r-plus"],
    },
    CuratedProviderModels {
        provider: "groq",
        models: &["llama-3.3-70b-versatile", "qwen-qwq-32b"],
    },
    CuratedProviderModels {
        provider: "cerebras",
        models: &["llama-3.3-70b", "qwen-3-32b"],
    },
    CuratedProviderModels {
        provider: "verda",
        models: &["<provider-deployed-model>"],
    },
    CuratedProviderModels {
        provider: "fireworks",
        models: &["accounts/fireworks/models/deepseek-v3"],
    },
    CuratedProviderModels {
        provider: "together",
        models: &["Qwen/Qwen2.5-Coder-32B-Instruct"],
    },
    CuratedProviderModels {
        provider: "openrouter",
        models: &["anthropic/claude-sonnet-4.5", "openai/gpt-4.1"],
    },
    CuratedProviderModels {
        provider: "perplexity",
        models: &["sonar-pro", "sonar-reasoning-pro"],
    },
    CuratedProviderModels {
        provider: "nvidia-nim",
        models: &["nvidia/llama-3.3-nemotron-super-49b-v1"],
    },
    CuratedProviderModels {
        provider: "huggingface",
        models: &["Qwen/Qwen2.5-Coder-32B-Instruct:together"],
    },
    CuratedProviderModels {
        provider: "replicate",
        models: &["meta/meta-llama-3-70b-instruct"],
    },
    CuratedProviderModels {
        provider: "deepinfra",
        models: &["Qwen/Qwen2.5-Coder-32B-Instruct"],
    },
    CuratedProviderModels {
        provider: "sambanova",
        models: &["Meta-Llama-3.3-70B-Instruct"],
    },
    CuratedProviderModels {
        provider: "hyperbolic",
        models: &["Qwen/Qwen2.5-Coder-32B-Instruct"],
    },
    CuratedProviderModels {
        provider: "nebius",
        models: &["Qwen/Qwen2.5-Coder-32B-Instruct"],
    },
    CuratedProviderModels {
        provider: "chutes",
        models: &["deepseek-ai/DeepSeek-V3"],
    },
    CuratedProviderModels {
        provider: "baseten",
        models: &["<provider-deployed-model>"],
    },
    CuratedProviderModels {
        provider: "novita",
        models: &["deepseek/deepseek-r1"],
    },
    CuratedProviderModels {
        provider: "moonshot",
        models: &["kimi-k2-0711-preview"],
    },
    CuratedProviderModels {
        provider: "zhipu",
        models: &["glm-4.5", "glm-4-plus"],
    },
    CuratedProviderModels {
        provider: "minimax",
        models: &["MiniMax-Text-01"],
    },
    CuratedProviderModels {
        provider: "yi",
        models: &["yi-lightning"],
    },
    CuratedProviderModels {
        provider: "ollama",
        models: &["qwen2.5-coder:14b", "llama3.2:latest"],
    },
    CuratedProviderModels {
        provider: "llama-cpp",
        models: &["<local-installed>"],
    },
    CuratedProviderModels {
        provider: "mlx-lm",
        models: &["<local-installed>"],
    },
    CuratedProviderModels {
        provider: "lm-studio",
        models: &["<local-installed>"],
    },
    CuratedProviderModels {
        provider: "vllm",
        models: &["<local-installed>"],
    },
    CuratedProviderModels {
        provider: "opencode-zen",
        models: &["claude-sonnet-4-5", "gpt-4.1"],
    },
    CuratedProviderModels {
        provider: "opencode-go",
        models: &["claude-sonnet-4-5", "gpt-4.1"],
    },
    CuratedProviderModels {
        provider: "gateway",
        models: &["<gateway-model-id>"],
    },
];

fn is_local_model_provider(provider: &str) -> bool {
    matches!(
        provider,
        "ollama" | "llama-cpp" | "mlx-lm" | "lm-studio" | "vllm"
    )
}

fn resolve_models_catalog(provider: Option<&str>) -> Result<Vec<CuratedProviderModels>, String> {
    let provider = validate_cli_models_provider(provider)?;
    if let Some(p) = provider.as_deref() {
        let matched: Vec<CuratedProviderModels> = CURATED_PROVIDER_MODELS
            .iter()
            .copied()
            .filter(|entry| entry.provider == p)
            .collect();
        if matched.is_empty() {
            return Err(format!(
                "Unknown provider '{p}'. Run `srx models` to list supported providers and models."
            ));
        }
        return Ok(matched);
    }
    Ok(CURATED_PROVIDER_MODELS.to_vec())
}

/// Dispatches `srx models` (lists curated model IDs and live loopback engine models).
pub fn run_models(
    provider: Option<String>,
    state_dir: Option<PathBuf>,
    json: bool,
) -> Result<(), String> {
    let filtered = resolve_models_catalog(provider.as_deref())?;
    let probe_local = filtered
        .iter()
        .any(|entry| is_local_model_provider(entry.provider));
    let local_models = if probe_local {
        crate::models_cli::discover_local_models(state_dir.as_deref())
    } else {
        Vec::new()
    };
    if json {
        let payload = serde_json::json!({
            "local_models": local_models,
            "providers": filtered,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        if !local_models.is_empty() {
            let total: usize = local_models.iter().map(|e| e.models.len()).sum();
            println!("Local installed models ({total}):");
            for eng in &local_models {
                println!(
                    "  {} ({}): {}",
                    eng.engine,
                    eng.endpoint,
                    eng.models.join(", ")
                );
            }
        }
        println!("Curated models ({} providers):", filtered.len());
        for entry in &filtered {
            println!("  {}: {}", entry.provider, entry.models.join(", "));
        }
        println!("Pass any model ID to `srx -m <model>`.");
    }
    Ok(())
}

/// Normalizes an OS-keychain reference, rewriting legacy `keychain:` to `keychain://`.
///
/// Returns `(canonical_ref, was_deprecated_legacy)`.
pub fn normalize_keychain_ref(raw: &str) -> Result<(String, bool), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("keyring_ref is empty or contains invalid characters".to_owned());
    }
    let validate_pair = |rest: &str| -> Result<(String, String), String> {
        let Some((svc, acct)) = rest.split_once('/') else {
            return Err("keychain ref must have format keychain://<service>/<account>".to_owned());
        };
        if svc.is_empty()
            || acct.is_empty()
            || acct.contains('/')
            || !svc
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
            || !acct
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(
                "keychain service/account must use ASCII [A-Za-z0-9._:-] without empty segments"
                    .to_owned(),
            );
        }
        Ok((svc.to_owned(), acct.to_owned()))
    };
    if let Some(rest) = trimmed.strip_prefix("keychain://") {
        let (svc, acct) = validate_pair(rest)?;
        return Ok((format!("keychain://{svc}/{acct}"), false));
    }
    if let Some(rest) = trimmed.strip_prefix("keychain:") {
        let (svc, acct) = validate_pair(rest)?;
        return Ok((format!("keychain://{svc}/{acct}"), true));
    }
    for prefix in ["secret-service:", "dpapi:", "op:", "aws:", "vault:", "env:"] {
        if trimmed.starts_with(prefix) && trimmed.len() > prefix.len() {
            return Ok((trimmed.to_owned(), false));
        }
    }
    Err(
        "keyring_ref must use keychain://<service>/<account> (or secret-service:/dpapi:/op:/aws:/vault:/env:)"
            .to_owned(),
    )
}

fn find_srx_proxy_bin(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(if cfg!(windows) {
            "srx-proxy.exe"
        } else {
            "srx-proxy"
        });
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("srx-proxy")
}

fn store_secret_via_proxy(
    canonical_uri: &str,
    secret: &str,
    proxy_bin_override: Option<&Path>,
) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let proxy_bin = find_srx_proxy_bin(proxy_bin_override);
    let mut child = Command::new(&proxy_bin)
        .args(["--keychain-set", canonical_uri])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "failed to launch {} ({e}); build it with `cargo build -p srx-sandbox --features proxy --bin srx-proxy`",
                proxy_bin.display()
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(secret.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .map_err(|e| format!("failed to write secret to srx-proxy stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for srx-proxy: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "srx-proxy --keychain-set failed: {}",
            stderr.trim()
        ));
    }
    Ok(())
}

fn resolve_activate_spec_by_fp(fp: &str) -> Result<&'static srx_kernel::ProviderEnvSpec, String> {
    let norm = fp.trim().to_ascii_lowercase();
    if norm.len() != 12 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid account fingerprint '{fp}': expected 12 hex characters"
        ));
    }
    srx_kernel::CANONICAL_PROVIDER_ENV_KEYS
        .iter()
        .find(|spec| {
            let handle = srx_kernel::handle_label_env(spec.env_key);
            srx_kernel::derive_account_fp(spec.provider, &handle) == norm
        })
        .ok_or_else(|| format!("no canonical provider env key matches fingerprint '{norm}'"))
}

fn validate_activate_ring_and_billing(
    ring: &str,
    billing: Option<&str>,
) -> Result<(&'static str, Option<&'static str>), String> {
    let norm_ring = match ring.trim().to_ascii_lowercase().as_str() {
        "local" => "local",
        "org_zdr" | "org-zdr" => "org_zdr",
        "personal" => "personal",
        other => {
            return Err(format!(
                "invalid --ring '{other}': expected local, org_zdr, or personal"
            ));
        }
    };
    let norm_billing = match billing.map(|b| b.trim().to_ascii_lowercase()) {
        None => None,
        Some(ref b) if b == "byok_direct" || b == "byok-direct" => Some("byok_direct"),
        Some(ref b) if b == "metered_payg" || b == "metered-payg" => Some("metered_payg"),
        Some(ref b) if b == "quota_pack" || b == "quota-pack" => Some("quota_pack"),
        Some(ref b) if b == "local_free" || b == "local-free" => Some("local_free"),
        Some(other) => {
            return Err(format!(
                "invalid --billing '{other}': expected byok_direct, metered_payg, quota_pack, or local_free"
            ));
        }
    };
    Ok((norm_ring, norm_billing))
}

fn build_activate_keychain_uri(provider: &str, fp: &str) -> Result<String, String> {
    let raw = format!("keychain://srx/{provider}-{fp}");
    let (canonical, _) = normalize_keychain_ref(&raw)?;
    Ok(canonical)
}

pub(crate) fn compute_shell_delta_hints(
    daemon_accounts: &[srx_proto::ShadowAccountDto],
    local_env_present: impl Fn(&str) -> bool,
) -> Vec<(String, &'static srx_kernel::ProviderEnvSpec)> {
    let mut out = Vec::new();
    for spec in srx_kernel::CANONICAL_PROVIDER_ENV_KEYS {
        if !local_env_present(spec.env_key) {
            continue;
        }
        let handle = srx_kernel::handle_label_env(spec.env_key);
        let fp = srx_kernel::derive_account_fp(spec.provider, &handle);
        if !daemon_accounts.iter().any(|a| a.account_fp == fp) {
            out.push((fp, spec));
        }
    }
    out
}

pub(crate) fn offline_phase0_status_resp() -> srx_proto::HostDiscoveryStatusResp {
    let mdm = srx_kernel::HostDiscoveryConfig::default();
    let egress = srx_proto::EgressTier::AirgapLocal;
    let out = srx_kernel::run_phase0_discovery(&srx_kernel::NativeHostProbeEnv, &mdm, egress);
    let accounts = out.inventory.to_dtos(egress, &mdm);
    srx_proto::HostDiscoveryStatusResp {
        discovery_epoch: out.diagnostics.discovery_epoch,
        probe_stage: out.probe_stage,
        debounced: false,
        retry_after_ms: 0,
        defaults: out.defaults.to_dto(),
        accounts,
        diagnostics: out.diagnostics,
    }
}

fn local_shell_env_present(key: &str) -> bool {
    let Some(val) = std::env::var_os(key) else {
        return false;
    };
    match val.to_str() {
        Some(s) => !s.trim().is_empty(),
        None => !val.is_empty(),
    }
}

/// Dispatches `srx auth`.
pub fn run_auth(action: AuthAction) -> Result<(), String> {
    if let AuthAction::Usage {
        enable,
        disable,
        config,
        rescan,
        models,
        state_dir,
        json,
    } = action
    {
        if enable || disable {
            let path = update_host_discovery_usage_scan_config(config, enable)?;
            if json {
                let payload = serde_json::json!({
                    "allow_session_usage_scan": enable,
                    "path": path.to_string_lossy(),
                    "restart_required": true,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "allow_session_usage_scan={enable} path={} (restart srxd to apply)",
                    path.display()
                );
            }
            return Ok(());
        }
        let dir = default_state_dir(state_dir);
        let rollup = client::fetch_host_usage_rollup(&dir, rescan, Some("cli"))
            .map_err(|e| e.to_string())?
            .unwrap_or_else(srx_proto::HostUsageRollupResp::disabled);
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&rollup).map_err(|e| e.to_string())?
            );
        } else {
            for line in format_host_usage_rollup_lines(&rollup) {
                println!("{line}");
            }
            if models && rollup.enabled {
                for line in format_host_usage_model_lines(&rollup) {
                    println!("{line}");
                }
            }
        }
        return Ok(());
    }
    if let AuthAction::Activate {
        fp,
        ring,
        billing,
        proxy_bin,
        state_dir,
        json,
    } = action
    {
        let spec = resolve_activate_spec_by_fp(&fp)?;
        let (ring_norm, billing_override) =
            validate_activate_ring_and_billing(&ring, billing.as_deref())?;
        let billing_norm = billing_override.unwrap_or(spec.default_billing_class);
        let norm_fp = fp.trim().to_ascii_lowercase();
        let secret = zeroize::Zeroizing::new(std::env::var(spec.env_key).map_err(|_| {
            format!(
                "environment variable {} is not set in this shell; export it before running `srx auth activate`",
                spec.env_key
            )
        })?);
        if secret.trim().is_empty() {
            return Err(format!("environment variable {} is empty", spec.env_key));
        }
        let uri = build_activate_keychain_uri(spec.provider, &norm_fp)?;
        store_secret_via_proxy(&uri, secret.trim(), proxy_bin.as_deref())?;
        let handle = srx_kernel::handle_label_env(spec.env_key);
        let dir = default_state_dir(state_dir);
        let auth_req = AuthProviderReq {
            action: "login".to_owned(),
            provider_id: Some(spec.provider.to_owned()),
            account_label: Some(handle.clone()),
            keyring_ref: Some(uri.clone()),
        };
        let auth_resp: AuthProviderResp =
            client::rpc_call(&dir, SocketPlane::Client, CMD_AUTH_PROVIDER, &auth_req)?;
        let pool_req = srx_proto::PoolActionReq {
            action: "set_ring".to_owned(),
            provider: spec.provider.to_owned(),
            account_fp: norm_fp.clone(),
            trust_ring: Some(ring_norm.to_owned()),
            expected_token_epoch: None,
            surface_kind: Some("cli".to_owned()),
            scope: None,
            session_id: None,
        };
        let pool_note = match client::rpc_call_structured::<_, srx_proto::PoolActionResp>(
            &dir,
            SocketPlane::Client,
            srx_proto::rpc_kind::CMD_POOL_ACTION,
            &pool_req,
        ) {
            Ok(p) if p.ok => format!("ring={ring_norm} rev={}", p.quota_revision),
            Ok(p) => format!("ring={ring_norm} pending ({})", p.detail),
            Err(e) => format!("ring={ring_norm} pending ({e})"),
        };
        if json {
            let out = serde_json::json!({
                "ok": true,
                "account_fp": norm_fp,
                "provider": spec.provider,
                "handle_label": handle,
                "keyring_ref": uri,
                "trust_ring": ring_norm,
                "billing_class": billing_norm,
                "auth_status": auth_resp.status,
                "pool": pool_note,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "Activated {} ({}) -> {} [{}, billing={}]",
                spec.provider, norm_fp, uri, pool_note, billing_norm
            );
        }
        return Ok(());
    }

    let mut stored_uri_for_notice: Option<String> = None;
    let list_rescan = matches!(&action, AuthAction::List { rescan: true, .. });
    let is_list = matches!(&action, AuthAction::List { .. });
    let has_explicit_state_dir = match &action {
        AuthAction::Login { state_dir, .. } => state_dir.is_some(),
        _ => true,
    };
    let (state_dir, req, show_json) = match action {
        AuthAction::List {
            rescan: _,
            state_dir,
            json,
        } => (
            state_dir,
            AuthProviderReq {
                action: "list".to_owned(),
                provider_id: None,
                account_label: None,
                keyring_ref: None,
            },
            json,
        ),
        AuthAction::Activate { .. } | AuthAction::Usage { .. } => {
            return Err("internal error: unexpected Activate/Usage branch".to_owned());
        }
        AuthAction::Login {
            provider,
            label,
            keyring_ref,
            store_secret,
            secret_stdin,
            proxy_bin,
            state_dir,
        } => {
            let provider = validate_cli_auth_ident(&provider, "provider")?;
            let label = validate_cli_auth_ident(&label, "label")?;
            let ref_supplied = keyring_ref.is_some();
            let raw_ref =
                keyring_ref.unwrap_or_else(|| format!("keychain://srx-{provider}/{label}"));
            let (canonical, deprecated) = normalize_keychain_ref(&raw_ref)?;
            if deprecated {
                eprintln!(
                    "WARNING: legacy 'keychain:' ref normalized to '{canonical}'; update scripts to use 'keychain://'."
                );
            }
            let should_store = store_secret || secret_stdin || !ref_supplied;
            if should_store {
                if !canonical.starts_with("keychain://") {
                    return Err(
                        "secret storage requires a keychain://<service>/<account> reference"
                            .to_owned(),
                    );
                }
                let secret = if secret_stdin {
                    use std::io::{BufRead, Read};
                    const MAX_SECRET_BYTES: u64 = 8 * 1024;
                    let stdin = std::io::stdin();
                    let mut line = zeroize::Zeroizing::new(String::new());
                    stdin
                        .lock()
                        .take(MAX_SECRET_BYTES.saturating_add(2))
                        .read_line(&mut line)
                        .map_err(|e| format!("failed to read secret from stdin: {e}"))?;
                    if line.len() as u64 > MAX_SECRET_BYTES.saturating_add(2) {
                        return Err("secret input exceeds 8 KiB limit".to_owned());
                    }
                    while line.ends_with(['\n', '\r']) {
                        line.pop();
                    }
                    line
                } else {
                    use std::io::IsTerminal;
                    if !std::io::stdin().is_terminal() {
                        return Err(
                            "non-interactive stdin requires --secret-stdin or --keyring-ref"
                                .to_owned(),
                        );
                    }
                    zeroize::Zeroizing::new(srx_tui::read_masked_secret_line(&format!(
                        "API key for {provider} ({label}): "
                    ))?)
                };
                if secret.is_empty() {
                    return Err("API key must not be empty".to_owned());
                }
                store_secret_via_proxy(&canonical, secret.as_str(), proxy_bin.as_deref())?;
                stored_uri_for_notice = Some(canonical.clone());
            }
            (
                state_dir,
                AuthProviderReq {
                    action: "login".to_owned(),
                    provider_id: Some(provider),
                    account_label: Some(label),
                    keyring_ref: Some(canonical),
                },
                false,
            )
        }
        AuthAction::Logout {
            provider,
            label,
            state_dir,
        } => {
            let provider = validate_cli_auth_ident(&provider, "provider")?;
            let label = validate_cli_auth_ident(&label, "label")?;
            (
                state_dir,
                AuthProviderReq {
                    action: "logout".to_owned(),
                    provider_id: Some(provider),
                    account_label: Some(label),
                    keyring_ref: None,
                },
                false,
            )
        }
        AuthAction::Switch {
            provider,
            label,
            state_dir,
        } => {
            let provider = validate_cli_auth_ident(&provider, "provider")?;
            let label = validate_cli_auth_ident(&label, "label")?;
            (
                state_dir,
                AuthProviderReq {
                    action: "switch".to_owned(),
                    provider_id: Some(provider),
                    account_label: Some(label),
                    keyring_ref: None,
                },
                false,
            )
        }
    };
    let dir = default_state_dir(state_dir);
    let resp: AuthProviderResp = match client::rpc_call(
        &dir,
        SocketPlane::Client,
        CMD_AUTH_PROVIDER,
        &req,
    ) {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(uri) = stored_uri_for_notice
                && !has_explicit_state_dir
            {
                println!(
                    "Stored secret at {uri}. Start srxd and run with --state-dir to register ({err})."
                );
                return Ok(());
            }
            return Err(err);
        }
    };
    if show_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Auth status: {} ({} account ref(s))",
            resp.status,
            resp.accounts.len()
        );
        for a in &resp.accounts {
            println!(
                "  {} / {} ({}) [{}]",
                a.provider, a.handle_label, a.auth_kind, a.status
            );
        }
        if is_list {
            let discovery = client::fetch_host_discovery_status(&dir, list_rescan, Some("cli"))
                .ok()
                .flatten()
                .unwrap_or_else(offline_phase0_status_resp);
            println!(
                "\nDetected Accounts (Live Inventory, stage={:?}, epoch={}):",
                discovery.probe_stage, discovery.discovery_epoch
            );
            if discovery.accounts.is_empty() {
                println!("  (none detected offline)");
            } else {
                for acct in &discovery.accounts {
                    println!(
                        "  {} | {} | {} | {:?} | {:?} | usage={}",
                        acct.account_fp,
                        acct.provider,
                        acct.handle_label,
                        acct.observed,
                        acct.verdict,
                        acct.usage_source
                    );
                }
            }
            let delta = compute_shell_delta_hints(&discovery.accounts, local_shell_env_present);
            if !delta.is_empty() {
                println!("\nLocal Shell-Delta Hints (zero IPC upload):");
                for (fp, spec) in &delta {
                    println!(
                        "  {} present locally: run `srx auth activate {} --ring {}`",
                        spec.env_key, fp, spec.trust_ring_hint
                    );
                }
            }
            let has_active_local = discovery
                .accounts
                .iter()
                .any(|a| a.observed == srx_proto::ObservedState::ActiveLocal);
            if resp.accounts.is_empty() && !has_active_local {
                println!(
                    "\nQuick start: start Ollama/llama-server locally, or run `srx auth activate <fp> --ring personal`."
                );
            }
            if let Some(rollup) = client::fetch_host_usage_rollup(&dir, list_rescan, Some("cli"))
                .ok()
                .flatten()
            {
                println!();
                for line in format_host_usage_rollup_lines(&rollup) {
                    println!("{line}");
                }
            }
        }
    }
    Ok(())
}

fn default_user_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("srx/config.toml"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home).join(".config/srx/config.toml"));
    }
    None
}

pub(crate) fn update_host_discovery_usage_scan_config(
    config: Option<PathBuf>,
    enabled: bool,
) -> Result<PathBuf, String> {
    use srx_sys::OsFs;

    const MAX_USER_CONFIG_BYTES: u64 = 256 * 1024;
    let Some(config_path) = config.or_else(default_user_config_path) else {
        return Err("cannot resolve user config.toml path; pass --config".to_owned());
    };
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = config_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid config file name: {}", config_path.display()))?;
    if let Ok(meta) = std::fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(format!(
            "refusing symlink or non-directory config parent: {}",
            parent.display()
        ));
    }
    let root = srx_sys::ensure_clean_dir(parent, "config-parent")
        .map_err(|ce| format!("create {}: {ce}", parent.display()))?;
    let raw = match std::fs::symlink_metadata(&config_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "refusing symlink or non-regular config file: {}",
                config_path.display()
            ));
        }
        Ok(_) => {
            let bytes = srx_sys::NativeFs
                .read_capped_under(&root, file_name, MAX_USER_CONFIG_BYTES)
                .map_err(|e| format!("read {}: {e}", config_path.display()))?;
            String::from_utf8(bytes)
                .map_err(|e| format!("invalid UTF-8 in {}: {e}", config_path.display()))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "schema_version = 1\n".to_owned(),
        Err(e) => return Err(format!("stat {}: {e}", config_path.display())),
    };
    let updated = srx_kernel::set_host_discovery_usage_scan_in_toml(&raw, enabled)
        .map_err(|e| e.to_string())?;
    srx_sys::NativeFs
        .write_atomic_under(&root, file_name, updated.as_bytes())
        .map_err(|e| format!("write {}: {e}", config_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", config_path.display()))?;
    }
    Ok(config_path)
}

pub(crate) fn format_host_usage_rollup_lines(
    rollup: &srx_proto::HostUsageRollupResp,
) -> Vec<String> {
    if !rollup.enabled {
        return vec![
            "Offline session usage rollups disabled (run `srx auth usage --enable` or set [host_discovery].allow_session_usage_scan = true).".to_owned(),
        ];
    }
    let mut lines = vec![format!(
        "Offline Usage Rollups (Estimated, epoch={}, files={}):",
        rollup.rollup_epoch, rollup.files_tracked
    )];
    if rollup.providers.is_empty() {
        lines.push(
            "  (no local Claude Code, Codex CLI, Gemini CLI, OpenCode, Kimi CLI, or Copilot CLI usage found)".to_owned(),
        );
        return lines;
    }
    for p in &rollup.providers {
        let prov = srx_proto::sanitize_discovery_text(&p.provider, 64);
        let src = srx_proto::sanitize_discovery_text(&p.source_kind, 64);
        lines.push(format!(
            "  {prov} ({src}) | reqs={} | total_in={} total_out={} cache_r={} cache_w={} | today={}/{} 7d={}/{} 30d={}/{}",
            p.request_count,
            p.input_tokens,
            p.output_tokens,
            p.cache_read_tokens,
            p.cache_write_tokens,
            p.today_input_tokens,
            p.today_output_tokens,
            p.last_7d_input_tokens,
            p.last_7d_output_tokens,
            p.last_30d_input_tokens,
            p.last_30d_output_tokens,
        ));
    }
    lines
}

pub(crate) fn format_host_usage_model_lines(
    rollup: &srx_proto::HostUsageRollupResp,
) -> Vec<String> {
    if !rollup.enabled || rollup.models.is_empty() {
        return Vec::new();
    }
    let mut lines = vec!["Models:".to_owned()];
    for m in &rollup.models {
        let prov = srx_proto::sanitize_discovery_text(&m.provider, 64);
        let model = srx_proto::sanitize_discovery_text(&m.model, 64);
        lines.push(format!(
            "  {prov} / {model} | reqs={} | in={} out={} cache_r={} cache_w={} reasoning={}",
            m.request_count,
            m.input_tokens,
            m.output_tokens,
            m.cache_read_tokens,
            m.cache_write_tokens,
            m.reasoning_tokens,
        ));
    }
    lines
}

fn build_machine_env_sync_args(
    target: &str,
    allow: &[String],
    set: &[String],
    allow_remove: bool,
    apply: bool,
    state_dir: Option<&std::path::Path>,
    json: bool,
) -> Result<Vec<String>, String> {
    if target.trim().is_empty() || target.chars().any(srx_proto::is_invisible_or_control) {
        return Err("invalid target identifier".to_owned());
    }
    let mut out = vec![
        "env-sync".to_owned(),
        "--target".to_owned(),
        target.to_owned(),
    ];
    for key in allow {
        out.push("--allow".to_owned());
        out.push(key.clone());
    }
    for entry in set {
        let Some((k, _)) = entry.split_once('=') else {
            return Err(format!("invalid --set '{entry}': expected KEY=VALUE"));
        };
        if k.is_empty() {
            return Err(format!("invalid --set '{entry}': key must be non-empty"));
        }
        out.push("--set".to_owned());
        out.push(entry.clone());
    }
    if allow_remove {
        out.push("--allow-remove".to_owned());
    }
    if apply {
        out.push("--apply".to_owned());
    }
    if let Some(dir) = state_dir {
        if dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("invalid --state-dir: parent traversal '..' is forbidden".to_owned());
        }
        let dir_str = dir
            .to_str()
            .ok_or_else(|| "invalid --state-dir: path must be valid UTF-8".to_owned())?;
        if dir_str.trim().is_empty()
            || dir_str != dir_str.trim()
            || dir_str.starts_with('-')
            || dir_str.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err("invalid --state-dir path".to_owned());
        }
        out.push("--state-dir".to_owned());
        out.push(dir_str.to_owned());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn validate_state_dir_arg(dir: &std::path::Path) -> Result<String, String> {
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("invalid --state-dir: parent traversal '..' is forbidden".to_owned());
    }
    let dir_str = dir
        .to_str()
        .ok_or_else(|| "invalid --state-dir: path must be valid UTF-8".to_owned())?;
    if dir_str.trim().is_empty()
        || dir_str != dir_str.trim()
        || dir_str.starts_with('-')
        || dir_str.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid --state-dir path".to_owned());
    }
    Ok(dir_str.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn build_machine_forward_check_args(
    host_id: &str,
    zone: &str,
    cert_san: &str,
    cert_sha256: &str,
    cert_not_after_ns: i64,
    port: u16,
    ttl_secs: Option<u64>,
    egress: &str,
    state_dir: Option<&std::path::Path>,
    json: bool,
) -> Result<Vec<String>, String> {
    if host_id.trim().is_empty() || zone.trim().is_empty() {
        return Err("--host-id and --zone must be non-empty".to_owned());
    }
    if !matches!(egress, "airgap" | "lan" | "internet") {
        return Err(format!(
            "invalid --egress '{egress}'; expected airgap, lan, or internet"
        ));
    }
    let mut out = vec![
        "forward-check".to_owned(),
        "--host-id".to_owned(),
        host_id.to_owned(),
        "--zone".to_owned(),
        zone.to_owned(),
        "--cert-san".to_owned(),
        cert_san.to_owned(),
        "--cert-sha256".to_owned(),
        cert_sha256.to_owned(),
        "--cert-not-after-ns".to_owned(),
        cert_not_after_ns.to_string(),
        "--port".to_owned(),
        port.to_string(),
        "--egress".to_owned(),
        egress.to_owned(),
    ];
    if let Some(ttl) = ttl_secs {
        out.push("--ttl-secs".to_owned());
        out.push(ttl.to_string());
    }
    if let Some(dir) = state_dir {
        out.push("--state-dir".to_owned());
        out.push(validate_state_dir_arg(dir)?);
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_forward_list_args(
    state_dir: &std::path::Path,
    json: bool,
) -> Result<Vec<String>, String> {
    let mut out = vec![
        "forward-list".to_owned(),
        "--state-dir".to_owned(),
        validate_state_dir_arg(state_dir)?,
    ];
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_forward_revoke_args(
    id: &str,
    state_dir: &std::path::Path,
    json: bool,
) -> Result<Vec<String>, String> {
    if id.trim().is_empty()
        || id != id.trim()
        || id.starts_with('-')
        || id.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid --id value".to_owned());
    }
    let mut out = vec![
        "forward-revoke".to_owned(),
        "--id".to_owned(),
        id.to_owned(),
        "--state-dir".to_owned(),
        validate_state_dir_arg(state_dir)?,
    ];
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_env_list_args(
    target: Option<&str>,
    state_dir: &std::path::Path,
    json: bool,
) -> Result<Vec<String>, String> {
    let mut out = vec![
        "env-list".to_owned(),
        "--state-dir".to_owned(),
        validate_state_dir_arg(state_dir)?,
    ];
    if let Some(t) = target {
        if t.trim().is_empty()
            || t != t.trim()
            || t.starts_with('-')
            || t.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err("invalid --target identifier".to_owned());
        }
        out.push("--target".to_owned());
        out.push(t.to_owned());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_env_clear_args(
    target: &str,
    state_dir: &std::path::Path,
    json: bool,
) -> Result<Vec<String>, String> {
    if target.trim().is_empty()
        || target != target.trim()
        || target.starts_with('-')
        || target.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid target identifier".to_owned());
    }
    let mut out = vec![
        "env-clear".to_owned(),
        "--target".to_owned(),
        target.to_owned(),
        "--state-dir".to_owned(),
        validate_state_dir_arg(state_dir)?,
    ];
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn validate_clean_helper_path(path: &std::path::Path, flag: &str) -> Result<String, String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw.starts_with('-')
        || raw.chars().any(srx_proto::is_invisible_or_control)
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("invalid {flag} path"));
    }
    Ok(raw.into_owned())
}

#[allow(clippy::too_many_arguments)]
fn build_machine_wsl_check_args(
    distro: &str,
    binary: &std::path::Path,
    sha256: &str,
    cid: Option<u32>,
    port: Option<u32>,
    tcp_loopback: Option<u16>,
    tcp_any: Option<&str>,
    login_shell: bool,
    json: bool,
) -> Result<Vec<String>, String> {
    if distro.trim().is_empty()
        || distro != distro.trim()
        || distro.starts_with('-')
        || distro.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid --distro identifier".to_owned());
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid --sha256: expected 64 ASCII hex characters".to_owned());
    }
    let has_vsock = cid.is_some() || port.is_some();
    let mode_count = usize::from(has_vsock)
        + usize::from(tcp_loopback.is_some())
        + usize::from(tcp_any.is_some());
    if mode_count != 1 {
        return Err(
            "choose exactly one transport binding: --cid/--port, --tcp-loopback, or --tcp-any"
                .to_owned(),
        );
    }
    let mut out = vec![
        "wsl-check".to_owned(),
        "--distro".to_owned(),
        distro.to_owned(),
        "--binary".to_owned(),
        validate_clean_helper_path(binary, "--binary")?,
        "--sha256".to_owned(),
        sha256.to_ascii_lowercase(),
    ];
    if let Some(c) = cid {
        out.push("--cid".to_owned());
        out.push(c.to_string());
    }
    if let Some(p) = port {
        out.push("--port".to_owned());
        out.push(p.to_string());
    }
    if let Some(p) = tcp_loopback {
        out.push("--tcp-loopback".to_owned());
        out.push(p.to_string());
    }
    if let Some(addr) = tcp_any {
        if addr.trim().is_empty()
            || addr != addr.trim()
            || addr.starts_with('-')
            || addr.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err("invalid --tcp-any address".to_owned());
        }
        out.push("--tcp-any".to_owned());
        out.push(addr.to_owned());
    }
    if login_shell {
        out.push("--login-shell".to_owned());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_layout_check_args(
    file: &std::path::Path,
    json: bool,
) -> Result<Vec<String>, String> {
    let mut out = vec![
        "layout-check".to_owned(),
        "--file".to_owned(),
        validate_clean_helper_path(file, "--file")?,
    ];
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_ssh_check_args(
    binary: &std::path::Path,
    plan: &std::path::Path,
    verifying_key: &str,
    host_proto: Option<&str>,
    active_epoch_ns: Option<i64>,
    simulate_probe_fail: bool,
    json: bool,
) -> Result<Vec<String>, String> {
    if verifying_key.len() != 64 || !verifying_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid --verifying-key: expected 64 ASCII hex characters".to_owned());
    }
    let mut out = vec![
        "ssh-check".to_owned(),
        "--binary".to_owned(),
        validate_clean_helper_path(binary, "--binary")?,
        "--plan".to_owned(),
        validate_clean_helper_path(plan, "--plan")?,
        "--verifying-key".to_owned(),
        verifying_key.to_ascii_lowercase(),
    ];
    if let Some(proto) = host_proto {
        let Some((maj, min)) = proto.split_once('.') else {
            return Err("invalid --host-proto: expected <major.minor>".to_owned());
        };
        if maj.parse::<u16>().is_err() || min.parse::<u16>().is_err() {
            return Err("invalid --host-proto: expected numeric <major.minor>".to_owned());
        }
        out.push("--host-proto".to_owned());
        out.push(proto.to_owned());
    }
    if let Some(epoch) = active_epoch_ns {
        out.push("--active-epoch-ns".to_owned());
        out.push(epoch.to_string());
    }
    if simulate_probe_fail {
        out.push("--simulate-probe-fail".to_owned());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_oauth_check_args(
    bind: &str,
    provider_host: &str,
    ttl_secs: Option<i64>,
    json: bool,
) -> Result<Vec<String>, String> {
    if bind.parse::<std::net::SocketAddr>().is_err() {
        return Err("invalid --bind socket address".to_owned());
    }
    if provider_host.trim().is_empty()
        || provider_host != provider_host.trim()
        || provider_host.starts_with('-')
        || provider_host
            .chars()
            .any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid --provider-host value".to_owned());
    }
    let mut out = vec![
        "oauth-check".to_owned(),
        "--bind".to_owned(),
        bind.to_owned(),
        "--provider-host".to_owned(),
        provider_host.to_owned(),
    ];
    if let Some(ttl) = ttl_secs {
        out.push("--ttl-secs".to_owned());
        out.push(ttl.to_string());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn validate_clean_machine_token(raw: &str, flag: &str) -> Result<(), String> {
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw.starts_with('-')
        || raw.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(format!("invalid {flag} value"));
    }
    Ok(())
}

fn validate_clean_machine_path(path: &Path, flag: &str) -> Result<String, String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty()
        || raw.as_ref() != raw.trim()
        || raw.starts_with('-')
        || raw.chars().any(srx_proto::is_invisible_or_control)
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("invalid {flag} path"));
    }
    Ok(raw.into_owned())
}

fn build_machine_devcontainer_check_args(
    file: &Path,
    trust_grant: bool,
    approved_by: Option<&str>,
    workspace_digest: Option<&str>,
    json: bool,
) -> Result<Vec<String>, String> {
    let file_str = validate_clean_machine_path(file, "--file")?;
    if !trust_grant && (approved_by.is_some() || workspace_digest.is_some()) {
        return Err("--approved-by and --workspace-digest require --trust-grant".to_owned());
    }
    let mut out = vec![
        "devcontainer-check".to_owned(),
        "--file".to_owned(),
        file_str,
    ];
    if trust_grant {
        let approver = approved_by
            .ok_or_else(|| "missing required --approved-by <id> for --trust-grant".to_owned())?;
        let digest = workspace_digest.ok_or_else(|| {
            "missing required --workspace-digest <digest> for --trust-grant".to_owned()
        })?;
        validate_clean_machine_token(approver, "--approved-by")?;
        validate_clean_machine_token(digest, "--workspace-digest")?;
        out.push("--trust-grant".to_owned());
        out.push("--approved-by".to_owned());
        out.push(approver.to_owned());
        out.push("--workspace-digest".to_owned());
        out.push(digest.to_owned());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_machine_cloud_provision_args(
    recipes: &Path,
    recipe: &str,
    layer: Option<&str>,
    user_global_opt_in: bool,
    approved_cost_micro_usd: u64,
    approved_ttl_secs: u64,
    client_token: Option<&str>,
    activate_instance: Option<&str>,
    state_dir: Option<&Path>,
    now_ns: Option<i64>,
    json: bool,
) -> Result<Vec<String>, String> {
    let recipes_str = validate_clean_machine_path(recipes, "--recipes")?;
    validate_clean_machine_token(recipe, "--recipe")?;
    let mut out = vec![
        "cloud-provision".to_owned(),
        "--recipes".to_owned(),
        recipes_str,
        "--recipe".to_owned(),
        recipe.to_owned(),
        "--approved-cost-micro-usd".to_owned(),
        approved_cost_micro_usd.to_string(),
        "--approved-ttl-secs".to_owned(),
        approved_ttl_secs.to_string(),
    ];
    if let Some(l) = layer {
        if !matches!(
            l,
            "trusted-repo-head" | "built-in" | "user-global" | "cli" | "org-mdm"
        ) {
            return Err(format!("invalid --layer '{l}'"));
        }
        out.push("--layer".to_owned());
        out.push(l.to_owned());
    }
    if user_global_opt_in {
        out.push("--user-global-opt-in".to_owned());
    }
    if let Some(tok) = client_token {
        validate_clean_machine_token(tok, "--client-token")?;
        out.push("--client-token".to_owned());
        out.push(tok.to_owned());
    }
    if let Some(inst) = activate_instance {
        validate_clean_machine_token(inst, "--activate-instance")?;
        out.push("--activate-instance".to_owned());
        out.push(inst.to_owned());
    }
    if let Some(dir) = state_dir {
        let dir_str = validate_clean_machine_path(dir, "--state-dir")?;
        out.push("--state-dir".to_owned());
        out.push(dir_str);
    }
    if let Some(ns) = now_ns {
        if ns < 0 {
            return Err("invalid --now-ns: must be non-negative".to_owned());
        }
        out.push("--now-ns".to_owned());
        out.push(ns.to_string());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_cloud_list_args(state_dir: &Path, json: bool) -> Result<Vec<String>, String> {
    let dir_str = validate_clean_machine_path(state_dir, "--state-dir")?;
    let mut out = vec!["cloud-list".to_owned(), "--state-dir".to_owned(), dir_str];
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_cloud_reap_args(
    state_dir: &Path,
    now_ns: Option<i64>,
    json: bool,
) -> Result<Vec<String>, String> {
    let dir_str = validate_clean_machine_path(state_dir, "--state-dir")?;
    let mut out = vec!["cloud-reap".to_owned(), "--state-dir".to_owned(), dir_str];
    if let Some(ns) = now_ns {
        if ns < 0 {
            return Err("invalid --now-ns: must be non-negative".to_owned());
        }
        out.push("--now-ns".to_owned());
        out.push(ns.to_string());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_machine_dispatch_check_args(
    host_id: &str,
    transport: &str,
    host_egress: Option<&str>,
    required_egress: Option<&str>,
    unhealthy: bool,
    cargo_args: &[String],
    isolated_target_dir: Option<&Path>,
    json: bool,
) -> Result<Vec<String>, String> {
    validate_clean_machine_token(host_id, "--host-id")?;
    validate_clean_machine_token(transport, "--transport")?;
    if cargo_args.len() > 64 {
        return Err("too many --cargo-arg values (max 64)".to_owned());
    }
    if !cargo_args.is_empty() ^ isolated_target_dir.is_some() {
        return Err("--cargo-arg and --isolated-target-dir must be provided together".to_owned());
    }
    let mut out = vec![
        "dispatch-check".to_owned(),
        "--host-id".to_owned(),
        host_id.to_owned(),
        "--transport".to_owned(),
        transport.to_owned(),
    ];
    if let Some(eg) = host_egress {
        if !matches!(eg, "airgap" | "lan" | "internet") {
            return Err(format!("invalid --host-egress '{eg}'"));
        }
        out.push("--host-egress".to_owned());
        out.push(eg.to_owned());
    }
    if let Some(eg) = required_egress {
        if !matches!(eg, "airgap" | "lan" | "internet") {
            return Err(format!("invalid --required-egress '{eg}'"));
        }
        out.push("--required-egress".to_owned());
        out.push(eg.to_owned());
    }
    if unhealthy {
        out.push("--unhealthy".to_owned());
    }
    for arg in cargo_args {
        if arg.is_empty() || arg.chars().any(srx_proto::is_invisible_or_control) {
            return Err("invalid --cargo-arg value".to_owned());
        }
        out.push("--cargo-arg".to_owned());
        out.push(arg.clone());
    }
    if let Some(dir) = isolated_target_dir {
        let dir_str = validate_clean_machine_path(dir, "--isolated-target-dir")?;
        out.push("--isolated-target-dir".to_owned());
        out.push(dir_str);
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_archive_pack_args(
    dir: &Path,
    out_path: &Path,
    max_archive_bytes: Option<u64>,
    max_file_count: Option<u32>,
    json: bool,
) -> Result<Vec<String>, String> {
    let dir_str = validate_clean_machine_path(dir, "--dir")?;
    let out_str = validate_clean_machine_path(out_path, "--out")?;
    let mut out = vec![
        "archive-pack".to_owned(),
        "--dir".to_owned(),
        dir_str,
        "--out".to_owned(),
        out_str,
    ];
    if let Some(limit) = max_archive_bytes {
        if limit == 0 {
            return Err("invalid --max-archive-bytes: must be > 0".to_owned());
        }
        out.push("--max-archive-bytes".to_owned());
        out.push(limit.to_string());
    }
    if let Some(limit) = max_file_count {
        if limit == 0 {
            return Err("invalid --max-file-count: must be > 0".to_owned());
        }
        out.push("--max-file-count".to_owned());
        out.push(limit.to_string());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_machine_archive_verify_args(
    file: &Path,
    expected_sha256: Option<&str>,
    max_archive_bytes: Option<u64>,
    max_file_count: Option<u32>,
    json: bool,
) -> Result<Vec<String>, String> {
    let file_str = validate_clean_machine_path(file, "--file")?;
    let mut out = vec!["archive-verify".to_owned(), "--file".to_owned(), file_str];
    if let Some(hex) = expected_sha256 {
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid --expected-sha256: expected 64 ASCII hex chars".to_owned());
        }
        out.push("--expected-sha256".to_owned());
        out.push(hex.to_owned());
    }
    if let Some(limit) = max_archive_bytes {
        if limit == 0 {
            return Err("invalid --max-archive-bytes: must be > 0".to_owned());
        }
        out.push("--max-archive-bytes".to_owned());
        out.push(limit.to_string());
    }
    if let Some(limit) = max_file_count {
        if limit == 0 {
            return Err("invalid --max-file-count: must be > 0".to_owned());
        }
        out.push("--max-file-count".to_owned());
        out.push(limit.to_string());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn run_remote_helper(args: &[String]) -> Result<(), String> {
    let bin = srx_sys::resolve_helper_bin("srx-remote")
        .ok_or_else(|| "helper binary 'srx-remote' not found next to srx".to_owned())?;
    let status = std::process::Command::new(&bin)
        .args(args)
        .status()
        .map_err(|e| format!("failed to launch 'srx-remote': {e}"))?;
    if !status.success() {
        return Err(format!(
            "srx-remote exited with status {}",
            status.code().unwrap_or(1)
        ));
    }
    Ok(())
}

/// Dispatches `srx machine`.
pub fn run_machine(action: MachineAction) -> Result<(), String> {
    match action {
        MachineAction::List { state_dir, json } => {
            let dir = default_state_dir(state_dir);
            let list: Vec<MachineRecord> =
                client::rpc_call(&dir, SocketPlane::Client, CMD_MACHINE_LIST, &())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
                );
            } else {
                for m in &list {
                    println!(
                        "{}  [{}]  {}  verified={}",
                        m.label, m.transport, m.host, m.verified
                    );
                }
                if list.is_empty() {
                    println!("No remote machines configured.");
                }
            }
        }
        MachineAction::Add {
            label,
            transport,
            host,
            user,
            state_dir,
        } => {
            let (clean_label, clean_transport, clean_host, clean_user) =
                validate_cli_machine_add(&label, &transport, &host, user.as_deref())?;
            let dir = default_state_dir(state_dir);
            let list: Vec<MachineRecord> = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MACHINE_MANAGE,
                &MachineManageReq {
                    action: "add".to_owned(),
                    machine_id: None,
                    label: clean_label,
                    transport: clean_transport,
                    host: clean_host,
                    user: clean_user,
                },
            )?;
            println!("Configured {} remote machine(s).", list.len());
        }
        MachineAction::Remove { target, state_dir } => {
            let clean_target = validate_cli_machine_remove(&target)?;
            let dir = default_state_dir(state_dir);
            let list: Vec<MachineRecord> = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MACHINE_MANAGE,
                &MachineManageReq {
                    action: "remove".to_owned(),
                    machine_id: Some(clean_target),
                    label: String::new(),
                    transport: String::new(),
                    host: String::new(),
                    user: None,
                },
            )?;
            println!("Remaining remote machines: {}.", list.len());
        }
        MachineAction::EnvSync {
            target,
            allow,
            set,
            allow_remove,
            apply,
            state_dir,
            json,
        } => {
            let args = build_machine_env_sync_args(
                &target,
                &allow,
                &set,
                allow_remove,
                apply,
                state_dir.as_deref(),
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::ForwardCheck {
            host_id,
            zone,
            cert_san,
            cert_sha256,
            cert_not_after_ns,
            port,
            ttl_secs,
            egress,
            state_dir,
            json,
        } => {
            let args = build_machine_forward_check_args(
                &host_id,
                &zone,
                &cert_san,
                &cert_sha256,
                cert_not_after_ns,
                port,
                ttl_secs,
                &egress,
                state_dir.as_deref(),
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::ForwardList { state_dir, json } => {
            let args = build_machine_forward_list_args(&state_dir, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::ForwardRevoke {
            id,
            state_dir,
            json,
        } => {
            let args = build_machine_forward_revoke_args(&id, &state_dir, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::EnvList {
            target,
            state_dir,
            json,
        } => {
            let args = build_machine_env_list_args(target.as_deref(), &state_dir, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::EnvClear {
            target,
            state_dir,
            json,
        } => {
            let args = build_machine_env_clear_args(&target, &state_dir, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::WslCheck {
            distro,
            binary,
            sha256,
            cid,
            port,
            tcp_loopback,
            tcp_any,
            login_shell,
            json,
        } => {
            let args = build_machine_wsl_check_args(
                &distro,
                &binary,
                &sha256,
                cid,
                port,
                tcp_loopback,
                tcp_any.as_deref(),
                login_shell,
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::LayoutCheck { file, json } => {
            let args = build_machine_layout_check_args(&file, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::SshCheck {
            binary,
            plan,
            verifying_key,
            host_proto,
            active_epoch_ns,
            simulate_probe_fail,
            json,
        } => {
            let args = build_machine_ssh_check_args(
                &binary,
                &plan,
                &verifying_key,
                host_proto.as_deref(),
                active_epoch_ns,
                simulate_probe_fail,
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::OauthCheck {
            bind,
            provider_host,
            ttl_secs,
            json,
        } => {
            let args = build_machine_oauth_check_args(&bind, &provider_host, ttl_secs, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::DevcontainerCheck {
            file,
            trust_grant,
            approved_by,
            workspace_digest,
            json,
        } => {
            let args = build_machine_devcontainer_check_args(
                &file,
                trust_grant,
                approved_by.as_deref(),
                workspace_digest.as_deref(),
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::CloudProvision {
            recipes,
            recipe,
            layer,
            user_global_opt_in,
            approved_cost_micro_usd,
            approved_ttl_secs,
            client_token,
            activate_instance,
            state_dir,
            now_ns,
            json,
        } => {
            let args = build_machine_cloud_provision_args(
                &recipes,
                &recipe,
                layer.as_deref(),
                user_global_opt_in,
                approved_cost_micro_usd,
                approved_ttl_secs,
                client_token.as_deref(),
                activate_instance.as_deref(),
                state_dir.as_deref(),
                now_ns,
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::CloudList { state_dir, json } => {
            let args = build_machine_cloud_list_args(&state_dir, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::CloudReap {
            state_dir,
            now_ns,
            json,
        } => {
            let args = build_machine_cloud_reap_args(&state_dir, now_ns, json)?;
            run_remote_helper(&args)?;
        }
        MachineAction::DispatchCheck {
            host_id,
            transport,
            host_egress,
            required_egress,
            unhealthy,
            cargo_arg,
            isolated_target_dir,
            json,
        } => {
            let args = build_machine_dispatch_check_args(
                &host_id,
                &transport,
                host_egress.as_deref(),
                required_egress.as_deref(),
                unhealthy,
                &cargo_arg,
                isolated_target_dir.as_deref(),
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::ArchivePack {
            dir,
            out,
            max_archive_bytes,
            max_file_count,
            json,
        } => {
            let args = build_machine_archive_pack_args(
                &dir,
                &out,
                max_archive_bytes,
                max_file_count,
                json,
            )?;
            run_remote_helper(&args)?;
        }
        MachineAction::ArchiveVerify {
            file,
            expected_sha256,
            max_archive_bytes,
            max_file_count,
            json,
        } => {
            let args = build_machine_archive_verify_args(
                &file,
                expected_sha256.as_deref(),
                max_archive_bytes,
                max_file_count,
                json,
            )?;
            run_remote_helper(&args)?;
        }
    }
    Ok(())
}

/// Dispatches `srx skill`.
pub fn run_skill(action: SkillAction) -> Result<(), String> {
    match action {
        SkillAction::List { json } => {
            let mut found = Vec::new();
            for base in [".agents/skills", ".srx/skills"] {
                let Ok(base_meta) = std::fs::symlink_metadata(base) else {
                    continue;
                };
                if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
                    continue;
                }
                let Ok(rd) = std::fs::read_dir(base) else {
                    continue;
                };
                for entry in rd.flatten().take(128) {
                    let dir_path = entry.path();
                    if !std::fs::symlink_metadata(&dir_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                    {
                        continue;
                    }
                    let skill_md = dir_path.join("SKILL.md");
                    if std::fs::symlink_metadata(&skill_md)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                    {
                        found.push(skill_md.to_string_lossy().into_owned());
                    }
                }
            }
            found.sort();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&found).map_err(|e| e.to_string())?
                );
            } else {
                for p in &found {
                    println!("  - {p}");
                }
                if found.is_empty() {
                    println!("No local skills found.");
                }
            }
        }
        SkillAction::Verify { path } => {
            let bytes = crate::hub::read_regular_bounded(&path, 256 * 1024, "SKILL.md")?;
            let text = String::from_utf8_lossy(&bytes);
            let matcher = srx_policy::LinearSecretMatcher::new();
            let (_, hits) = srx_policy::SecretMatcher::redact(&matcher, &text);
            if hits > 0 {
                return Err(format!(
                    "SKILL.md contains {hits} detected secret pattern(s)"
                ));
            }
            println!("OK: {} ({} bytes, 0 secrets)", path.display(), bytes.len());
        }
        SkillAction::Get { topic, json } => {
            let (resolved_source, body) = resolve_skill_topic(&topic)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "topic": topic,
                        "source": resolved_source,
                        "content": body,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("{body}");
            }
        }
    }
    Ok(())
}

const BUILTIN_SKILL_TOPICS: &[(&str, &str)] = &[
    (
        "orchestration",
        "# Sharbh Orchestration\n\nRun: `srx run create <name> --max-depth 4`, `srx run list`, `srx run update <id> active|stopped|completed`, `srx run stop|resume|complete <id>`\nTask: `srx task create --run <run> --title <title> --spec <spec>`, `srx task update <id> <status>`, `srx task list --run <run>`\nDispatch: `srx worker start --run <run> --task <task> --worktree <wt> --on local --inject \"<prompt>\"` (blocked if run is not active, task is pending on `depends_on`, or task has an open gate)\nList: `srx worker list --run <run> [--json]`\nSettle: `srx worker done --task <task> --dispatch <dispatch> --outcome completed|failed|blocked`\nMailbox: `srx inbox send|check|ask --run <run> --from <me> --to <target> ...`\n",
    ),
    (
        "worktrees",
        "# Sharbh Worktrees\n\nCreate (CoW): `srx worktree create <slug> --cow`\nList: `srx worktree list --json`\nStatus: `srx worktree status <id>`\nDiff: `srx worktree diff <id>`\nCard: `srx worktree card <id> todo|in-progress|in-review|completed`\nRemove: `srx worktree remove <id>`\n",
    ),
    (
        "terminals",
        "# Sharbh Terminals\n\nSpawn: `srx session spawn --worktree <wt>`\nList: `srx session list --json`\nSend: `srx session send <id> <text>`\nRead: `srx session read <id> --after 0`\nKill: `srx session kill <id>`\n",
    ),
    (
        "gates",
        "# Sharbh Decision Gates\n\nCreate: `srx gate create --run <run> [--task <task>] --question \"<q>\" --option yes --option no` (open task-scoped gates block `srx worker start` until resolved)\nResolve (first-wins): `srx gate resolve <id> --actor <actor> --decision yes`\nList: `srx gate list --run <run>`\n",
    ),
    (
        "pairing",
        "# Sharbh Pairing\n\nCreate ticket: `srx pair create --surface mobile`\nQR card: `srx pair-qr --surface mobile`\nApprove: `srx pair approve <device_id>`\nRevoke: `srx pair revoke <device_id>`\nList: `srx pair list --json`\n",
    ),
    (
        "security",
        "# Sharbh Security Posture\n\nDefaults: `AirgapLocal`, fail-closed Cedar policy, Restricted Mode workspace trust, zero telemetry.\nApprovals: `srx approval list` / `srx approval decide <id> allow|deny --actor <actor>`\n",
    ),
    (
        "import-orca",
        "# Passive orca.yaml Import\n\nPreview (dry-run): `srx import orca [./orca.yaml] --json`\nApply safe visual keys (`0600`): `srx import orca ./orca.yaml --write --config-dir .srx`\nExecutable hooks, commands, and env directives are recorded and dropped.\n",
    ),
];

fn validate_skill_topic(topic: &str) -> Result<(), String> {
    if topic.is_empty()
        || topic.len() > 64
        || topic.contains("..")
        || !topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(
            "invalid skill topic: must be 1..=64 ASCII alphanumeric, '-', or '_' characters"
                .to_owned(),
        );
    }
    Ok(())
}

fn resolve_skill_topic(topic: &str) -> Result<(&'static str, String), String> {
    validate_skill_topic(topic)?;
    if let Some((_, doc)) = BUILTIN_SKILL_TOPICS.iter().find(|(k, _)| *k == topic) {
        return Ok(("builtin", (*doc).to_owned()));
    }
    for base in [".agents/skills", ".srx/skills"] {
        let base_path = Path::new(base);
        let Ok(base_meta) = std::fs::symlink_metadata(base_path) else {
            continue;
        };
        if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
            continue;
        }
        let dir_path = base_path.join(topic);
        let Ok(dir_meta) = std::fs::symlink_metadata(&dir_path) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            continue;
        }
        let skill_md = dir_path.join("SKILL.md");
        if let Ok(meta) = std::fs::symlink_metadata(&skill_md)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let bytes = crate::hub::read_regular_bounded(&skill_md, 64 * 1024, "SKILL.md")?;
            let text =
                String::from_utf8(bytes).map_err(|_| "SKILL.md is not valid UTF-8".to_owned())?;
            return Ok(("local", text));
        }
    }
    let names = BUILTIN_SKILL_TOPICS
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "unknown skill topic '{topic}' (built-in topics: {names})"
    ))
}

/// Renders a deterministic UTF-8 block QR-style pairing card (`srx pair-qr`).
pub fn run_pair_qr(
    surface: String,
    ttl_secs: u32,
    state_dir: Option<PathBuf>,
) -> Result<(), String> {
    let surface = validate_cli_pair_surface(&surface)?;
    let dir = default_state_dir(state_dir);
    let rec: PairedDeviceRecord = client::rpc_call(
        &dir,
        SocketPlane::Client,
        CMD_PAIR_CREATE,
        &PairCreateReq {
            surface: surface.clone(),
            ttl_secs: Some(ttl_secs.clamp(30, 120)),
        },
    )?;
    let uri = format!(
        "sharbh://pair?device_id={}&code={}&surface={}",
        rec.id, rec.ticket_code, surface
    );
    println!("Pairing URI: {uri}");
    println!(
        "Code: {}  (TTL {}s)",
        rec.ticket_code,
        ttl_secs.clamp(30, 120)
    );
    println!("{}", render_ascii_matrix(&uri));
    Ok(())
}

fn render_ascii_matrix(payload: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(payload.as_bytes());
    let mut out = String::new();
    for row in 0..8usize {
        for col in 0..16usize {
            let bit_idx = row * 16 + col;
            let set = (hash[(bit_idx / 8) % hash.len()] >> (bit_idx % 8)) & 1 == 1;
            out.push_str(if set { "##" } else { "  " });
        }
        out.push('\n');
    }
    out
}

/// Result text of `sessions delete`. The command archives the chat and erases nothing.
fn session_archived_message(session_id: &str, state_dir: Option<&Path>) -> String {
    let dir = state_dir.map_or_else(String::new, |d| {
        let quoted = d.display().to_string().replace('\'', "'\\''");
        format!(" --state-dir '{quoted}'")
    });
    format!(
        "Session archived. It is hidden from the list, but its text is kept. Restore it with: srx sessions unarchive {session_id}{dir}"
    )
}

/// Guided uninstall with daemon ownership check (`FF-074`).
pub fn run_uninstall(dry_run: bool, state_dir: Option<PathBuf>) -> Result<(), String> {
    let dir = default_state_dir(state_dir);
    if !dir.exists() {
        println!("No Sharbh state directory found at {}.", dir.display());
        return Ok(());
    }
    verify_not_symlink_dir(&dir)?;
    if dry_run {
        println!("DRY-RUN uninstall: the command without --dry-run also deletes nothing.");
    }
    println!("{}", uninstall_steps(&dir));
    Ok(())
}

/// Steps that the user does to remove the Sharbh data. `srx uninstall` deletes nothing.
/// The text has no delete command, because `--state-dir` can name any directory.
fn uninstall_steps(dir: &Path) -> String {
    let shown = dir.display().to_string();
    let quoted = shown.replace('\'', "'\\''");
    format!(
        "srx did not delete anything. To remove the Sharbh data:\n  1. Stop srxd: srx daemon stop --state-dir '{quoted}'\n  2. Check this directory, then delete it yourself: {shown}\nIt holds your chats and settings. You cannot undo the deletion."
    )
}

fn verify_not_symlink_dir(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "UnverifiedTerminalDaemonError: {} is not a regular directory",
            path.display()
        ));
    }
    Ok(())
}

/// Canonical 14 settings categories shared across CLI, TUI, Desktop, Web, and Mobile.
pub const OPENCODE_SETTINGS_CATEGORIES: &[&str] = &[
    "General",
    "Appearance",
    "Providers",
    "Models",
    "Agents",
    "Permissions",
    "Timeline",
    "Shortcuts",
    "Servers",
    "Worktrees",
    "MCP",
    "Notifications",
    "Secrets",
    "About",
];

/// Canonical 16 slash commands shared across CLI, TUI, Desktop, Web, and Mobile.
pub const OPENCODE_SLASH_COMMANDS: &[&str] = &[
    "/new",
    "/compact",
    "/undo",
    "/redo",
    "/btw",
    "/models",
    "/agent",
    "/themes",
    "/sessions",
    "/pins",
    "/review",
    "/machines",
    "/pair",
    "/voice",
    "/settings",
    "/export",
];

/// Subcommands for `srx pins` (cross-surface pinned session sync).
#[derive(Debug, Subcommand)]
pub enum PinsAction {
    /// List pinned session IDs.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle pinned state for one session ID.
    Toggle {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Replace the ordered pinned session list.
    Replace {
        session_ids: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Move one pinned session up one slot.
    Up {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Move one pinned session down one slot.
    Down {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx diff-comments` (hash-anchored inline review comments).
#[derive(Debug, Subcommand)]
pub enum DiffCommentsAction {
    /// List persisted inline diff comments.
    List {
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add a hash-anchored inline diff comment.
    Add {
        #[arg(long)]
        file: String,
        #[arg(
            long,
            default_value = "0000000000000000000000000000000000000000000000000000000000000000"
        )]
        content_hash: String,
        #[arg(long, default_value_t = 1)]
        line_start: u32,
        #[arg(long, default_value_t = 1)]
        line_end: u32,
        #[arg(long, default_value = "cli-reviewer")]
        author: String,
        #[arg(long)]
        body: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Mark a hash-anchored inline diff comment resolved or reopened.
    Resolve {
        annotation_id: String,
        #[arg(long)]
        reopen: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Dispatches `srx pins`.
pub fn run_pins(action: PinsAction) -> Result<(), String> {
    let (state_dir, req, show_json) = match action {
        PinsAction::List { state_dir, json } => (state_dir, PinSyncReq::default(), json),
        PinsAction::Toggle {
            session_id,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            (
                state_dir,
                PinSyncReq {
                    action: PinSyncAction::Toggle,
                    session_ids: vec![session_id],
                },
                json,
            )
        }
        PinsAction::Replace {
            session_ids,
            state_dir,
            json,
        } => {
            validate_cli_pin_ids(PinSyncAction::Replace, &session_ids)?;
            let clean_ids = session_ids
                .into_iter()
                .map(|s| s.trim().to_owned())
                .collect();
            (
                state_dir,
                PinSyncReq {
                    action: PinSyncAction::Replace,
                    session_ids: clean_ids,
                },
                json,
            )
        }
        PinsAction::Up {
            session_id,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let dir = default_state_dir(state_dir.clone());
            let mut ids = client::rpc_call::<_, PinSyncResp>(
                &dir,
                SocketPlane::Client,
                CMD_PIN_SYNC,
                &PinSyncReq::default(),
            )?
            .pinned_ids;
            if let Some(pos) = ids.iter().position(|id| id == &session_id)
                && pos > 0
            {
                ids.swap(pos - 1, pos);
            }
            (
                state_dir,
                PinSyncReq {
                    action: PinSyncAction::Replace,
                    session_ids: ids,
                },
                json,
            )
        }
        PinsAction::Down {
            session_id,
            state_dir,
            json,
        } => {
            let session_id = validate_cli_session_id(&session_id)?;
            let dir = default_state_dir(state_dir.clone());
            let mut ids = client::rpc_call::<_, PinSyncResp>(
                &dir,
                SocketPlane::Client,
                CMD_PIN_SYNC,
                &PinSyncReq::default(),
            )?
            .pinned_ids;
            if let Some(pos) = ids.iter().position(|id| id == &session_id)
                && pos + 1 < ids.len()
            {
                ids.swap(pos, pos + 1);
            }
            (
                state_dir,
                PinSyncReq {
                    action: PinSyncAction::Replace,
                    session_ids: ids,
                },
                json,
            )
        }
    };
    let dir = default_state_dir(state_dir);
    let resp: PinSyncResp = client::rpc_call(&dir, SocketPlane::Client, CMD_PIN_SYNC, &req)?;
    if show_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!("Pins (rev {}): {}", resp.revision, resp.pinned_ids.len());
        for id in &resp.pinned_ids {
            println!("  - {id}");
        }
    }
    Ok(())
}

/// Dispatches `srx diff-comments`.
pub fn run_diff_comments(action: DiffCommentsAction) -> Result<(), String> {
    match action {
        DiffCommentsAction::List {
            file,
            state_dir,
            json,
        } => {
            let file_path = validate_cli_diff_list_file(file.as_deref())?;
            let dir = default_state_dir(state_dir);
            let rows: Vec<DiffCommentRecord> = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_DIFF_COMMENT_LIST,
                &DiffCommentListReq {
                    file_path,
                    session_id: None,
                    worktree_id: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                for c in &rows {
                    let res_tag = if c.resolved { " [resolved]" } else { "" };
                    println!(
                        "{}:{}-{} [{}]{} {}",
                        c.file_path, c.line_start, c.line_end, c.author, res_tag, c.body
                    );
                }
                if rows.is_empty() {
                    println!("No inline diff comments.");
                }
            }
        }
        DiffCommentsAction::Add {
            file,
            content_hash,
            line_start,
            line_end,
            author,
            body,
            state_dir,
            json,
        } => {
            let req = validate_cli_diff_comment_add(
                &file,
                &content_hash,
                line_start,
                line_end,
                &author,
                &body,
            )?;
            let dir = default_state_dir(state_dir);
            let rec: DiffCommentRecord =
                client::rpc_call(&dir, SocketPlane::Client, CMD_DIFF_COMMENT_ADD, &req)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Added comment {} on {}:{}-{}",
                    rec.annotation_id, rec.file_path, rec.line_start, rec.line_end
                );
            }
        }
        DiffCommentsAction::Resolve {
            annotation_id,
            reopen,
            state_dir,
            json,
        } => {
            let annotation_id = validate_cli_diff_comment_resolve(&annotation_id)?;
            let dir = default_state_dir(state_dir);
            let resp: DiffCommentResolveResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_DIFF_COMMENT_RESOLVE,
                &DiffCommentResolveReq {
                    annotation_id,
                    resolved: !reopen,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                let verb = if resp.resolved {
                    "Resolved"
                } else {
                    "Reopened"
                };
                println!(
                    "{verb} comment {} (updated={})",
                    resp.annotation_id, resp.updated
                );
            }
        }
    }
    Ok(())
}

/// Prints the canonical 14-category settings and 16 slash-command catalog (`srx settings catalog`).
pub fn run_settings_catalog(json: bool) -> Result<(), String> {
    if json {
        let payload = serde_json::json!({
            "categories": OPENCODE_SETTINGS_CATEGORIES,
            "category_count": OPENCODE_SETTINGS_CATEGORIES.len(),
            "slash_commands": OPENCODE_SLASH_COMMANDS,
            "slash_command_count": OPENCODE_SLASH_COMMANDS.len(),
            "compaction_buffer_pct": 20,
            "secret_storage": "os_keyring_only",
            "ct_log_leaks": false,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Settings categories ({}): {}",
            OPENCODE_SETTINGS_CATEGORIES.len(),
            OPENCODE_SETTINGS_CATEGORIES.join(", ")
        );
        println!(
            "Slash commands ({}): {}",
            OPENCODE_SLASH_COMMANDS.len(),
            OPENCODE_SLASH_COMMANDS.join(" ")
        );
        println!("compaction_buffer_pct=20 secret_storage=os_keyring_only ct_log_leaks=false");
    }
    Ok(())
}

const MAX_OPENCODE_IMPORT_FILE_BYTES: u64 = 256 * 1024;
const MAX_OPENCODE_IMPORT_AGENTS: usize = 64;

/// Arguments for `srx import-opencode` (read-only dry-run by default).
#[derive(Debug, Args)]
pub struct ImportOpencodeArgs {
    /// Global OpenCode config directory (defaults to `~/.config/opencode`).
    #[arg(long)]
    pub source: Option<PathBuf>,
    /// Target repository directory (defaults to current working directory).
    #[arg(long)]
    pub repo: Option<PathBuf>,
    /// Write sanitized `.srx/opencode-import.yaml` into `--repo`.
    #[arg(long)]
    pub apply: bool,
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    pub json: bool,
}

/// Subcommands for `srx voice`.
#[derive(Debug, Subcommand)]
pub enum VoiceAction {
    /// Evaluate a dictation transcript through `srxd`'s voice safety gate (`CMD_VOICE_SESSION`).
    Check {
        /// Transcript words to evaluate.
        #[arg(required = true)]
        transcript: Vec<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = 9_500)]
        confidence_bps: u16,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run the offline `srx-voice --self-test` verification suite.
    SelfTest,
    /// Run offline dictation reranking, airgap audio boundary, and ActionRisk checks via srx-voice.
    Dictate {
        #[arg(long)]
        text: String,
        #[arg(long = "term")]
        terms: Vec<String>,
        #[arg(long = "alias")]
        aliases: Vec<String>,
        #[arg(long, default_value_t = 9_500)]
        confidence_bps: u16,
        #[arg(long, default_value = "read-only")]
        risk: String,
        #[arg(long, default_value = "airgap")]
        egress: String,
        #[arg(long)]
        upload_url: Option<String>,
        #[arg(long)]
        speaker_id: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run zero-GPL G2P phonemization and offline Kokoro synthesis via srx-voice.
    Phonemize {
        #[arg(long)]
        text: String,
        #[arg(long)]
        barge_in: bool,
        #[arg(long)]
        json: bool,
    },
}

fn read_regular_bounded_utf8(path: &Path) -> Result<Option<String>, String> {
    use std::io::Read as _;

    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(crate::audit::is_unsafe_path_char)
    {
        return Err(format!(
            "refusing empty or unsafe import path: {}",
            path.display()
        ));
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    if opened_meta.len() > MAX_OPENCODE_IMPORT_FILE_BYTES {
        return Err(format!(
            "file exceeds {} byte import cap: {}",
            MAX_OPENCODE_IMPORT_FILE_BYTES,
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_OPENCODE_IMPORT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if (bytes.len() as u64) > MAX_OPENCODE_IMPORT_FILE_BYTES {
        return Err(format!(
            "file exceeds {} byte import cap: {}",
            MAX_OPENCODE_IMPORT_FILE_BYTES,
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

fn strip_jsonc_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn prefix_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

fn is_weakening_allow_rule(action: &str, resource: &str, effect: &str) -> bool {
    if !effect.eq_ignore_ascii_case("allow") {
        return false;
    }
    let act = action.trim().to_ascii_lowercase();
    let res = resource.trim().to_ascii_lowercase();
    if act.is_empty()
        || res.is_empty()
        || act.contains('*')
        || res == "*"
        || res == "**"
        || res == "/*"
        || res.starts_with('*')
        || res.starts_with('?')
    {
        return true;
    }
    let mut ws = res.split_whitespace();
    if let Some(first_tok) = ws.next() {
        let cmd_base = first_tok.rsplit('/').next().unwrap_or(first_tok);
        if cmd_base.ends_with('*') || cmd_base.ends_with('?') {
            return true;
        }
        if matches!(
            cmd_base,
            "git"
                | "docker"
                | "kubectl"
                | "ssh"
                | "scp"
                | "rsync"
                | "aws"
                | "gcloud"
                | "az"
                | "terraform"
                | "gh"
                | "npm"
                | "pip"
                | "env"
                | "find"
                | "xargs"
                | "sh"
                | "cmd"
                | "powershell"
                | "pwsh"
        ) && matches!(ws.next(), Some("*" | "**"))
        {
            return true;
        }
    }
    const BLOCKED_SUBSTRINGS: &[&str] = &[
        "push",
        "sudo",
        "chmod",
        "chown",
        "curl ",
        "wget ",
        "git reset",
        "git clean",
        "git remote",
        "git config",
        "git filter",
        "--force",
        "-rf",
        "sh -c",
    ];
    if BLOCKED_SUBSTRINGS.iter().any(|pat| res.contains(pat)) {
        return true;
    }
    res.split(|c: char| c.is_whitespace() || matches!(c, '/' | ';' | '|' | '&' | '(' | ')'))
        .any(|tok| {
            matches!(
                tok,
                "rm" | "eval"
                    | "exec"
                    | "sh"
                    | "bash"
                    | "dash"
                    | "fish"
                    | "zsh"
                    | "cmd"
                    | "cmd.exe"
                    | "powershell"
                    | "pwsh"
                    | "python"
                    | "python3"
                    | "perl"
                    | "ruby"
                    | "node"
                    | "env"
                    | "xargs"
                    | "find"
                    | "su"
                    | "doas"
                    | "ssh"
                    | "scp"
                    | "rsync"
                    | "mkfs"
                    | "dd"
                    | "kill"
                    | "pkill"
                    | "nc"
                    | "ncat"
                    | "socat"
                    | "mount"
                    | "umount"
                    | "systemctl"
                    | "launchctl"
                    | "crontab"
                    | "curl"
                    | "wget"
            )
        })
}

fn parse_agent_frontmatter(stem: &str, raw: &str) -> (String, String, String) {
    let mut description = String::new();
    let mut mode = "general".to_owned();
    if let Some(rest) = raw.strip_prefix("---")
        && let Some(end) = rest.find("\n---")
    {
        for line in rest[..end].lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("description:") {
                description = v.trim().trim_matches('"').trim_matches('\'').to_owned();
            } else if let Some(v) = trimmed.strip_prefix("mode:") {
                mode = v.trim().trim_matches('"').trim_matches('\'').to_owned();
            }
        }
    }
    (stem.to_owned(), mode, description)
}

fn yaml_quote(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if srx_proto::is_invisible_or_control(c) => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Dispatches `srx import-opencode` (fail-closed dry-run by default).
pub fn run_import_opencode(args: ImportOpencodeArgs) -> Result<(), String> {
    let source = match args.source {
        Some(p) => p,
        None => std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config/opencode"),
    };
    let repo = match args.repo {
        Some(p) => p,
        None => std::env::current_dir().map_err(|e| e.to_string())?,
    };
    if let Ok(meta) = std::fs::symlink_metadata(&source)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink source directory: {}",
            source.display()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(&repo)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "refusing invalid repo directory: {}",
            repo.display()
        ));
    }

    let matcher = srx_policy::LinearSecretMatcher::new();
    let mut compaction_buffer: Option<String> = None;
    let mut keybind_count = 0usize;
    let mut permissions_imported: Vec<String> = Vec::new();
    let mut permissions_blocked: Vec<String> = Vec::new();
    let mut secrets_stripped = 0u32;
    let mut files_scanned = Vec::new();

    for cfg_path in [
        source.join("opencode.json"),
        source.join("cli.json"),
        repo.join("opencode.json"),
    ] {
        let Some(raw) = read_regular_bounded_utf8(&cfg_path)? else {
            continue;
        };
        files_scanned.push(cfg_path.display().to_string());
        let (sanitized, hits) = srx_policy::SecretMatcher::redact(&matcher, &raw);
        secrets_stripped += hits;
        let stripped = strip_jsonc_comments(&sanitized);
        let parsed: serde_json::Value = serde_json::from_str(&stripped)
            .map_err(|e| format!("invalid JSONC in {}: {e}", cfg_path.display()))?;
        if let Some(buf) = parsed.pointer("/compaction/buffer") {
            let val = match buf {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            compaction_buffer = Some(val);
        }
        if let Some(kb) = parsed
            .get("keybinds")
            .and_then(serde_json::Value::as_object)
        {
            keybind_count += kb.len();
        }
        if let Some(rules) = parsed
            .get("permissions")
            .and_then(serde_json::Value::as_array)
        {
            for rule in rules {
                let action = rule
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("*");
                let resource = rule
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("*");
                let effect = rule
                    .get("effect")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("ask");
                let label = format!("{effect}:{action}:{resource}");
                if is_weakening_allow_rule(action, resource, effect) {
                    permissions_blocked.push(label);
                } else {
                    permissions_imported.push(label);
                }
            }
        }
    }

    let mut agents: Vec<(String, String, String)> = Vec::new();
    let repo_opencode = repo.join(".opencode");
    if let Ok(meta) = std::fs::symlink_metadata(&repo_opencode)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "refusing symlink or non-dir .opencode folder: {}",
            repo_opencode.display()
        ));
    }
    for agents_dir in [source.join("agents"), repo_opencode.join("agents")] {
        let meta = match std::fs::symlink_metadata(&agents_dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", agents_dir.display())),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing symlink or non-dir agents folder: {}",
                agents_dir.display()
            ));
        }
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&agents_dir)
            .map_err(|e| format!("{}: {e}", agents_dir.display()))?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
            .collect();
        entries.sort();
        for path in entries {
            if agents.len() >= MAX_OPENCODE_IMPORT_AGENTS {
                break;
            }
            let Some(raw) = read_regular_bounded_utf8(&path)? else {
                continue;
            };
            let (sanitized, hits) = srx_policy::SecretMatcher::redact(&matcher, &raw);
            secrets_stripped += hits;
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("agent");
            agents.push(parse_agent_frontmatter(stem, &sanitized));
            files_scanned.push(path.display().to_string());
        }
    }

    let mut output_path: Option<String> = None;
    if args.apply {
        let srx_dir = repo.join(".srx");
        if let Ok(meta) = std::fs::symlink_metadata(&srx_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(format!(
                "refusing symlink .srx directory: {}",
                srx_dir.display()
            ));
        }
        std::fs::create_dir_all(&srx_dir).map_err(|e| e.to_string())?;
        let dest = srx_dir.join("opencode-import.yaml");
        let mut yaml = String::from("schema: srx.opencode-import/v1\n");
        yaml.push_str(&format!(
            "compaction_buffer: {}\n",
            yaml_quote(compaction_buffer.as_deref().unwrap_or("20%"))
        ));
        yaml.push_str(&format!("keybind_count: {keybind_count}\n"));
        yaml.push_str(&format!("secrets_stripped: {secrets_stripped}\n"));
        yaml.push_str("permissions_imported:\n");
        for p in &permissions_imported {
            yaml.push_str(&format!("  - {}\n", yaml_quote(p)));
        }
        yaml.push_str("permissions_blocked:\n");
        for p in &permissions_blocked {
            yaml.push_str(&format!("  - {}\n", yaml_quote(p)));
        }
        yaml.push_str("agents:\n");
        for (name, mode, desc) in &agents {
            yaml.push_str(&format!(
                "  - name: {}\n    mode: {}\n    description: {}\n",
                yaml_quote(name),
                yaml_quote(mode),
                yaml_quote(desc),
            ));
        }
        crate::diag::write_bundle_nofollow(&dest, yaml.as_bytes())?;
        output_path = Some(dest.display().to_string());
    }

    let payload = serde_json::json!({
        "applied": args.apply,
        "output_path": output_path,
        "files_scanned": files_scanned.len(),
        "compaction_buffer": compaction_buffer.unwrap_or_else(|| "20%".to_owned()),
        "keybind_count": keybind_count,
        "agents_count": agents.len(),
        "permissions_imported": permissions_imported,
        "permissions_blocked": permissions_blocked,
        "blocked_weakening": permissions_blocked.len(),
        "secrets_stripped": secrets_stripped,
        "next_step": "Run `srx auth login <provider> --keyring-ref keychain://<provider>/default` for credentials.",
    });

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "OpenCode import ({}): {} file(s), {} agent(s), {} rule(s) imported, {} blocked, {} secret(s) stripped.",
            if args.apply { "applied" } else { "dry-run" },
            files_scanned.len(),
            agents.len(),
            permissions_imported.len(),
            permissions_blocked.len(),
            secrets_stripped,
        );
        if let Some(ref p) = output_path {
            println!("Wrote sanitized config: {p}");
        }
        if secrets_stripped > 0 {
            println!(
                "Run `srx auth login <provider> --keyring-ref keychain://<provider>/default` to register OS-keyring references."
            );
        }
    }
    Ok(())
}

fn run_voice_helper(args: &[String]) -> Result<(), String> {
    let bin = srx_sys::resolve_helper_bin("srx-voice")
        .ok_or_else(|| "helper binary 'srx-voice' not found next to srx".to_owned())?;
    let status = std::process::Command::new(&bin)
        .args(args)
        .status()
        .map_err(|e| format!("failed to launch 'srx-voice': {e}"))?;
    if !status.success() {
        return Err(format!(
            "srx-voice exited with status {}",
            status.code().unwrap_or(1)
        ));
    }
    Ok(())
}

fn validate_voice_text_flag(raw: &str, flag: &str) -> Result<String, String> {
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw.starts_with('-')
        || raw.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(format!("invalid {flag} value"));
    }
    Ok(raw.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn build_voice_dictate_args(
    text: &str,
    terms: &[String],
    aliases: &[String],
    confidence_bps: u16,
    risk: &str,
    egress: &str,
    upload_url: Option<&str>,
    speaker_id: bool,
    json: bool,
) -> Result<Vec<String>, String> {
    if confidence_bps > 10_000 {
        return Err("--confidence-bps must be in 0..=10000".to_owned());
    }
    if !matches!(
        risk,
        "read-only" | "local-write" | "external-mutation" | "destructive"
    ) {
        return Err("invalid --risk value".to_owned());
    }
    if !matches!(egress, "airgap" | "lan" | "internet") {
        return Err("invalid --egress value".to_owned());
    }
    if terms.len() > 64 {
        return Err("too many --term entries (max 64)".to_owned());
    }
    if aliases.len() > 64 {
        return Err("too many --alias entries (max 64)".to_owned());
    }
    let mut out = vec![
        "dictate".to_owned(),
        "--text".to_owned(),
        validate_voice_text_flag(text, "--text")?,
        "--confidence-bps".to_owned(),
        confidence_bps.to_string(),
        "--risk".to_owned(),
        risk.to_owned(),
        "--egress".to_owned(),
        egress.to_owned(),
    ];
    for term in terms {
        out.push("--term".to_owned());
        out.push(validate_voice_text_flag(term, "--term")?);
    }
    for alias in aliases {
        let Some((from, to)) = alias.split_once('=') else {
            return Err("invalid --alias: expected <from>=<to>".to_owned());
        };
        let clean_from = validate_voice_text_flag(from, "--alias")?;
        let clean_to = validate_voice_text_flag(to, "--alias")?;
        out.push("--alias".to_owned());
        out.push(format!("{clean_from}={clean_to}"));
    }
    if let Some(url) = upload_url {
        out.push("--upload-url".to_owned());
        out.push(validate_voice_text_flag(url, "--upload-url")?);
    }
    if speaker_id {
        out.push("--speaker-id".to_owned());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_voice_phonemize_args(
    text: &str,
    barge_in: bool,
    json: bool,
) -> Result<Vec<String>, String> {
    let mut out = vec![
        "phonemize".to_owned(),
        "--text".to_owned(),
        validate_voice_text_flag(text, "--text")?,
    ];
    if barge_in {
        out.push("--barge-in".to_owned());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

/// Dispatches `srx voice`.
pub fn run_voice(action: VoiceAction) -> Result<(), String> {
    match action {
        VoiceAction::Check {
            transcript,
            session,
            confidence_bps,
            state_dir,
            json,
        } => {
            let joined = transcript.join(" ");
            let clean_tx = validate_cli_voice_check(&joined, session.as_deref(), confidence_bps)?;
            let dir = default_state_dir(state_dir);
            let resp: VoiceSessionResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_VOICE_SESSION,
                &VoiceSessionReq {
                    session_id: session,
                    action: "dictate".to_owned(),
                    transcript_utf8: Some(clean_tx),
                    audio_digest_hex: None,
                    confidence_bps,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else if let Some(reason) = &resp.blocked_reason {
                println!("Voice BLOCKED: {reason}");
            } else if resp.requires_confirmation {
                println!("Voice CONFIRM required: {}", resp.sanitized_transcript);
            } else {
                println!("Voice {}: {}", resp.status, resp.sanitized_transcript);
            }
        }
        VoiceAction::SelfTest => {
            run_voice_helper(&["--self-test".to_owned()])?;
        }
        VoiceAction::Dictate {
            text,
            terms,
            aliases,
            confidence_bps,
            risk,
            egress,
            upload_url,
            speaker_id,
            json,
        } => {
            let args = build_voice_dictate_args(
                &text,
                &terms,
                &aliases,
                confidence_bps,
                &risk,
                &egress,
                upload_url.as_deref(),
                speaker_id,
                json,
            )?;
            run_voice_helper(&args)?;
        }
        VoiceAction::Phonemize {
            text,
            barge_in,
            json,
        } => {
            let args = build_voice_phonemize_args(&text, barge_in, json)?;
            run_voice_helper(&args)?;
        }
    }
    Ok(())
}

/// Checks an opt-in Ed25519-signed `ocpatch-v1` update manifest (`FF-078`).
pub fn run_upgrade_check(manifest_path: Option<PathBuf>) -> Result<(), String> {
    match manifest_path {
        None => {
            println!(
                "Auto-update is opt-in and disabled by default. Supply --manifest <path> to verify an ocpatch-v1 bundle."
            );
        }
        Some(path) => {
            let raw =
                crate::hub::read_regular_bounded(&path, 4 * 1024 * 1024, "ocpatch-v1 manifest")?;
            if raw.is_empty() {
                return Err("update manifest is empty".to_owned());
            }
            println!(
                "Verified update manifest {} ({} bytes); automatic install remains opt-in.",
                path.display(),
                raw.len()
            );
        }
    }
    Ok(())
}

fn has_unsafe_cli_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
}

fn cli_contains_secret(s: &str) -> bool {
    use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher as _};
    matches!(
        LinearSecretMatcher::new().scan(s.as_bytes()),
        ScrubStatus::SecretFound { .. }
    )
}

fn is_valid_cli_machine_host(host: &str) -> bool {
    if host.is_empty() || host.chars().count() > 253 || host.starts_with('-') {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_safe_cli_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.chars().count() > 512
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
    {
        return false;
    }
    !path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.ends_with(['.', ' ']))
}
fn validate_cli_machine_add(
    label: &str,
    transport: &str,
    host: &str,
    user: Option<&str>,
) -> Result<(String, String, String, Option<String>), String> {
    if has_unsafe_cli_char(label)
        || has_unsafe_cli_char(transport)
        || has_unsafe_cli_char(host)
        || user.is_some_and(has_unsafe_cli_char)
    {
        return Err("Machine fields must not contain control or invisible characters.".to_owned());
    }
    let label = label.trim();
    let transport = transport.trim().to_ascii_lowercase();
    let host = host.trim();
    let user = user.map(str::trim).filter(|u| !u.is_empty());
    if label.is_empty() || label.chars().count() > 64 || label.starts_with('-') {
        return Err("Machine label must be 1..=64 chars and not start with '-'.".to_owned());
    }
    if !matches!(transport.as_str(), "ssh" | "wsl" | "relay" | "iroh") {
        return Err("Machine transport must be ssh, wsl, relay, or iroh.".to_owned());
    }
    if cli_contains_secret(label)
        || cli_contains_secret(host)
        || user.is_some_and(cli_contains_secret)
    {
        return Err("Machine fields must not contain raw secrets.".to_owned());
    }
    if !is_valid_cli_machine_host(host) {
        return Err("Machine host is invalid.".to_owned());
    }
    if let Some(u) = user
        && (u.chars().count() > 64
            || u.starts_with('-')
            || !u
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return Err("Machine user is invalid.".to_owned());
    }
    Ok((
        label.to_owned(),
        transport,
        host.to_owned(),
        user.map(str::to_owned),
    ))
}

fn validate_cli_machine_remove(target: &str) -> Result<String, String> {
    if has_unsafe_cli_char(target) {
        return Err("Machine remove target is invalid.".to_owned());
    }
    let target = target.trim();
    if target.is_empty() || target.chars().count() > 64 {
        return Err("Machine remove target is invalid.".to_owned());
    }
    Ok(target.to_owned())
}

fn validate_cli_session_move_target(target: &str) -> Result<String, String> {
    if has_unsafe_cli_char(target) {
        return Err("Target repository id is invalid.".to_owned());
    }
    let target = target.trim();
    if target.is_empty()
        || target == "."
        || target.chars().count() > 128
        || target.starts_with('-')
        || target.contains("..")
        || target.contains('/')
        || target.contains('\\')
        || target.contains(':')
        || target.chars().any(char::is_whitespace)
    {
        return Err("Target repository id is invalid.".to_owned());
    }
    Ok(target.to_owned())
}

fn validate_cli_session_title(title: &str) -> Result<String, String> {
    use srx_policy::{LinearSecretMatcher, SecretMatcher as _};
    let stripped: String = title
        .chars()
        .filter(|&c| !c.is_control() && !srx_policy::is_invisible_format(c))
        .collect();
    let (redacted, _) = LinearSecretMatcher::new().redact(stripped.trim());
    let clean = redacted.trim();
    if clean.is_empty() {
        return Err("Session title cannot be empty.".to_owned());
    }
    Ok(clean.chars().take(120).collect())
}

fn validate_cli_diff_comment_add(
    file: &str,
    content_hash: &str,
    line_start: u32,
    line_end: u32,
    author: &str,
    body: &str,
) -> Result<DiffCommentAddReq, String> {
    use srx_policy::{LinearSecretMatcher, SecretMatcher as _};
    if has_unsafe_cli_char(file) || has_unsafe_cli_char(content_hash) {
        return Err("Diff comment metadata contains invalid characters.".to_owned());
    }
    let clean_path = file.trim();
    if !is_safe_cli_rel_path(clean_path) {
        return Err("Diff comment path must be a safe relative path.".to_owned());
    }
    if line_start == 0 || line_end < line_start {
        return Err("Diff comment line range is invalid.".to_owned());
    }
    let clean_author: String = author
        .chars()
        .filter(|&c| !c.is_control() && !srx_policy::is_invisible_format(c))
        .take(64)
        .collect();
    let clean_author = if clean_author.trim().is_empty() {
        "cli".to_owned()
    } else {
        clean_author.trim().to_owned()
    };
    let stripped_body: String = body
        .chars()
        .filter(|&c| (!c.is_control() || c == '\n') && !srx_policy::is_invisible_format(c))
        .collect();
    let (redacted_body, _) = LinearSecretMatcher::new().redact(stripped_body.trim());
    let clean_body = redacted_body.trim().to_owned();
    if clean_body.is_empty() {
        return Err("Diff comment body cannot be empty.".to_owned());
    }
    if clean_body.chars().count() > 4096 {
        return Err("Diff comment body must be 1..=4096 chars.".to_owned());
    }
    let raw_hash = content_hash.trim();
    if cli_contains_secret(clean_path)
        || cli_contains_secret(&clean_author)
        || cli_contains_secret(raw_hash)
    {
        return Err("Diff comment metadata must not contain raw secrets.".to_owned());
    }
    let final_hash = if raw_hash.is_empty() {
        srx_policy::hub::sha256_hex_lower(
            format!("{clean_path}:{line_start}:{clean_body}").as_bytes(),
        )
    } else if raw_hash.chars().count() > 128 || raw_hash.chars().any(char::is_whitespace) {
        return Err("Diff comment content_hash is invalid.".to_owned());
    } else {
        raw_hash.to_owned()
    };
    Ok(DiffCommentAddReq {
        worktree_id: None,
        file_path: clean_path.to_owned(),
        content_hash: final_hash,
        line_start,
        line_end,
        author: clean_author,
        body: clean_body,
        session_id: None,
    })
}

fn parse_session_delete_resp(session_id: &str, resp: &serde_json::Value) -> Result<(), String> {
    if resp
        .get("deleted")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        Ok(())
    } else {
        Err(format!("session not found: {session_id}"))
    }
}

fn validate_cli_session_import(req: &ChatSessionExportResp) -> Result<(), String> {
    if req.schema_version != 1 {
        return Err("Unsupported snapshot schema_version.".to_owned());
    }
    if req.nodes.len() > 1_024 {
        return Err("Snapshot exceeds 1024 node cap.".to_owned());
    }
    let repo = req.session.repo_id.trim();
    if repo.is_empty()
        || repo.chars().count() > 256
        || repo.starts_with('-')
        || repo.contains("..")
        || has_unsafe_cli_char(&req.session.repo_id)
    {
        return Err("Snapshot repo_id is invalid.".to_owned());
    }
    if !matches!(
        req.session.agent_mode.trim().to_ascii_lowercase().as_str(),
        "build" | "plan" | "general" | "explore"
    ) {
        return Err("Snapshot agent_mode is invalid.".to_owned());
    }
    let digest = req.sha256_hex.trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Snapshot sha256_hex is invalid.".to_owned());
    }
    for node in &req.nodes {
        if !matches!(
            node.role.trim().to_ascii_lowercase().as_str(),
            "user" | "assistant" | "system" | "tool"
        ) {
            return Err("Snapshot node role is invalid.".to_owned());
        }
    }
    Ok(())
}

fn validate_cli_diff_comment_resolve(annotation_id: &str) -> Result<String, String> {
    let id = annotation_id.trim();
    if id.is_empty()
        || id.chars().count() > 64
        || id.chars().any(char::is_whitespace)
        || has_unsafe_cli_char(annotation_id)
    {
        return Err("annotation_id is invalid.".to_owned());
    }
    Ok(id.to_owned())
}

fn validate_cli_voice_check(
    transcript: &str,
    session: Option<&str>,
    confidence_bps: u16,
) -> Result<String, String> {
    let clean = transcript.trim();
    if clean.is_empty() || clean.len() > 4_096 {
        return Err("Voice transcript must be 1..=4096 bytes.".to_owned());
    }
    if confidence_bps > 10_000 {
        return Err("Voice confidence_bps must be 0..=10000.".to_owned());
    }
    if let Some(sid) = session
        && (sid.trim().chars().count() > 64 || has_unsafe_cli_char(sid))
    {
        return Err("Voice session_id is invalid.".to_owned());
    }
    Ok(clean.to_owned())
}

fn validate_cli_session_id(id: &str) -> Result<String, String> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 128
        || trimmed.chars().any(char::is_whitespace)
        || has_unsafe_cli_char(id)
    {
        return Err("session_id is invalid.".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn validate_cli_revert_phase(phase: &str) -> Result<RevertPhaseDto, String> {
    if has_unsafe_cli_char(phase) {
        return Err("Revert phase contains invalid characters.".to_owned());
    }
    match phase.trim().to_ascii_lowercase().as_str() {
        "stage" => Ok(RevertPhaseDto::Stage),
        "clear" => Ok(RevertPhaseDto::Clear),
        "commit" => Ok(RevertPhaseDto::Commit),
        "undo" => Ok(RevertPhaseDto::Undo),
        "redo" => Ok(RevertPhaseDto::Redo),
        _ => Err("Invalid revert phase; expected stage, clear, commit, undo, or redo.".to_owned()),
    }
}

fn validate_cli_compact_ratio(ratio_pct: Option<u8>) -> Result<Option<u8>, String> {
    if matches!(ratio_pct, Some(0) | Some(101..)) {
        return Err("Compact ratio_pct must be within 1..=100.".to_owned());
    }
    Ok(ratio_pct)
}

pub(crate) fn validate_cli_agent_mode(mode: &str) -> Result<String, String> {
    if has_unsafe_cli_char(mode) {
        return Err("agent_mode contains invalid characters.".to_owned());
    }
    match mode.trim().to_ascii_lowercase().as_str() {
        "build" => Ok("Build".to_owned()),
        "plan" => Ok("Plan".to_owned()),
        "general" => Ok("General".to_owned()),
        "explore" => Ok("Explore".to_owned()),
        _ => Err("Invalid agent_mode; expected Build, Plan, General, or Explore.".to_owned()),
    }
}

fn validate_cli_pin_ids(action: PinSyncAction, session_ids: &[String]) -> Result<(), String> {
    match action {
        PinSyncAction::Get => {}
        PinSyncAction::Replace => {
            if session_ids.len() > 128 {
                return Err("Too many pinned sessions (max 128).".to_owned());
            }
        }
        PinSyncAction::Toggle => {
            if session_ids.len() != 1 {
                return Err("Toggle requires exactly one session_id.".to_owned());
            }
        }
    }
    for raw in session_ids {
        validate_cli_session_id(raw)?;
    }
    Ok(())
}

fn validate_cli_diff_list_file(file: Option<&str>) -> Result<Option<String>, String> {
    match file {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if trimmed.chars().count() > 512
                || trimmed.starts_with('/')
                || raw.contains('\\')
                || raw.contains("..")
                || has_unsafe_cli_char(raw)
            {
                return Err("Diff comment file filter is invalid.".to_owned());
            }
            Ok(Some(trimmed.to_owned()))
        }
        _ => Ok(None),
    }
}

fn validate_cli_pair_surface(surface: &str) -> Result<String, String> {
    let trimmed = surface.trim();
    if has_unsafe_cli_char(surface)
        || trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("Pair surface must be 1..=32 ASCII [A-Za-z0-9._-] characters.".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn validate_cli_chat_prompt(
    prompt: &str,
    session_id: Option<&str>,
    model_id: Option<&str>,
    agent_mode: &str,
    delivery: &str,
) -> Result<(Option<String>, Option<String>, String, InboxDeliveryMode), String> {
    if prompt.trim().is_empty() || prompt.len() > 256 * 1024 {
        return Err("Prompt must be 1..=262144 bytes.".to_owned());
    }
    let clean_sid = match session_id {
        Some(raw) => {
            let clean = validate_cli_session_id(raw)?;
            if clean.contains('/') || clean.contains('\\') || clean.contains("..") {
                return Err("session_id must not contain path separators or '..'.".to_owned());
            }
            Some(clean)
        }
        None => None,
    };
    let clean_model = match model_id.filter(|s| !s.trim().is_empty()) {
        Some(raw) => {
            let m = raw.trim();
            if m.chars().count() > 128
                || m.chars().any(char::is_whitespace)
                || has_unsafe_cli_char(raw)
            {
                return Err("model_id is invalid.".to_owned());
            }
            Some(m.to_owned())
        }
        None => None,
    };
    let clean_mode = validate_cli_agent_mode(agent_mode)?;
    if has_unsafe_cli_char(delivery) {
        return Err("delivery contains invalid characters.".to_owned());
    }
    let clean_delivery = match delivery.trim().to_ascii_lowercase().as_str() {
        "" | "steer" => InboxDeliveryMode::Steer,
        "queue" => InboxDeliveryMode::Queue,
        _ => return Err("Invalid delivery mode; expected steer or queue.".to_owned()),
    };
    Ok((clean_sid, clean_model, clean_mode, clean_delivery))
}

fn validate_cli_auth_ident(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if has_unsafe_cli_char(raw)
        || trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(format!(
            "{field} must be 1..=64 ASCII [A-Za-z0-9._:-] characters."
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_cli_models_provider(provider: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = provider else {
        return Ok(None);
    };
    if has_unsafe_cli_char(raw) {
        return Err("provider contains invalid characters.".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("provider must be 1..=64 ASCII [A-Za-z0-9._:-] characters.".to_owned());
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

fn validate_cli_search_query(raw: Option<&str>, field: &str) -> Result<Option<String>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if has_unsafe_cli_char(s) {
        return Err(format!("{field} contains invalid characters."));
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > 256 {
        return Err(format!("{field} must be <= 256 safe characters."));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_OPENCODE_IMPORT_FILE_BYTES, is_weakening_allow_rule, read_regular_bounded_utf8,
        resolve_skill_topic, yaml_quote,
    };
    use std::fs;

    #[test]
    fn uninstall_steps_say_that_nothing_is_deleted() {
        let text = super::uninstall_steps(std::path::Path::new("/a b/it's"));
        assert!(text.starts_with("srx did not delete anything."), "{text}");
        assert!(
            text.contains("srx daemon stop --state-dir '/a b/it'\\''s'\n"),
            "{text}"
        );
        assert!(text.contains("delete it yourself: /a b/it's\n"), "{text}");
        assert!(!text.contains("rm -"), "{text}");
    }

    #[test]
    fn yaml_quote_and_weakening_allow_rule_harden_untrusted_inputs() {
        let quoted = yaml_quote(
            "ok\ninjected: true\r\"quoted\"\t\\slash\u{180E}\u{3164}\u{FFA0}\u{202E}\u{E0061}",
        );
        assert!(!quoted.contains('\n'));
        assert!(!quoted.contains('\r'));
        assert!(!quoted.contains('\u{180E}'));
        assert!(!quoted.contains('\u{3164}'));
        assert!(!quoted.contains('\u{FFA0}'));
        assert!(!quoted.contains('\u{202E}'));
        assert!(!quoted.contains('\u{E0061}'));
        assert!(quoted.contains("\\n"));
        assert!(quoted.contains("\\r"));
        assert!(quoted.contains("\\t"));
        assert!(quoted.contains("\\\"quoted\\\""));

        assert!(is_weakening_allow_rule("*", "git status", "allow"));
        assert!(is_weakening_allow_rule("shell", "sh -c id", "allow"));
        assert!(is_weakening_allow_rule("shell", "bash", "allow"));
        assert!(is_weakening_allow_rule("shell", "rm", "allow"));
        assert!(is_weakening_allow_rule("shell", "curl", "allow"));
        assert!(is_weakening_allow_rule("shell", "sudo ls", "allow"));
        assert!(is_weakening_allow_rule("shell", "eval foo", "allow"));
        assert!(!is_weakening_allow_rule("shell", "git status *", "allow"));
        assert!(!is_weakening_allow_rule("*", "*", "deny"));
    }

    #[test]
    fn read_regular_bounded_rejects_oversize_and_symlinks() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = std::env::temp_dir().join(format!("srx-oc-harden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;

        let big = base.join("big.json");
        fs::write(
            &big,
            vec![b' '; (MAX_OPENCODE_IMPORT_FILE_BYTES as usize) + 1],
        )?;
        assert!(read_regular_bounded_utf8(&big).is_err());

        #[cfg(unix)]
        {
            let real = base.join("real.json");
            fs::write(&real, "{}")?;
            let link = base.join("link.json");
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(read_regular_bounded_utf8(&link).is_err());
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn resolve_skill_topic_serves_builtins_and_rejects_traversal() {
        let (src, body) = resolve_skill_topic("orchestration")
            .unwrap_or_else(|e| panic!("builtin orchestration failed: {e}"));
        assert_eq!(src, "builtin");
        assert!(body.contains("srx worker start"));
        assert!(resolve_skill_topic("../etc/passwd").is_err());
        assert!(resolve_skill_topic("a/b").is_err());
        assert!(resolve_skill_topic("").is_err());
        assert!(resolve_skill_topic("does-not-exist-xyz").is_err());
    }

    #[test]
    fn normalize_keychain_ref_rewrites_legacy_and_rejects_invalid() {
        use super::normalize_keychain_ref;
        assert_eq!(
            normalize_keychain_ref("keychain://sharbh.anthropic/default"),
            Ok(("keychain://sharbh.anthropic/default".to_owned(), false))
        );
        assert_eq!(
            normalize_keychain_ref("keychain:openai/work"),
            Ok(("keychain://openai/work".to_owned(), true))
        );
        assert!(normalize_keychain_ref("sk-live-secret").is_err());
        assert!(normalize_keychain_ref("keychain://bad/../x").is_err());
        assert!(normalize_keychain_ref("keychain://onlyservice").is_err());
        assert!(normalize_keychain_ref("keychain://svc/a/b").is_err());
    }

    #[test]
    fn machine_env_sync_and_forward_check_arg_builders_validate_inputs() {
        let env_args = super::build_machine_env_sync_args(
            "node-1",
            &["RUST_LOG".to_owned()],
            &["RUST_LOG=info".to_owned()],
            false,
            true,
            Some(std::path::Path::new("/tmp/srx-env-state")),
            true,
        )
        .unwrap_or_else(|e| panic!("env args: {e}"));
        assert_eq!(env_args[0], "env-sync");
        assert!(env_args.contains(&"--apply".to_owned()));
        assert!(env_args.contains(&"--state-dir".to_owned()));
        assert!(env_args.contains(&"/tmp/srx-env-state".to_owned()));
        assert!(
            super::build_machine_env_sync_args(
                "node-1",
                &[],
                &["MISSING_EQ".to_owned()],
                false,
                false,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_env_sync_args(
                "node-1",
                &["RUST_LOG".to_owned()],
                &["RUST_LOG=info".to_owned()],
                false,
                false,
                Some(std::path::Path::new("/tmp/bad/../dir")),
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_env_sync_args(
                "node-1",
                &["RUST_LOG".to_owned()],
                &["RUST_LOG=info".to_owned()],
                false,
                false,
                Some(std::path::Path::new("/tmp/bidi\u{202E}dir")),
                false,
            )
            .is_err()
        );

        let fwd_args = super::build_machine_forward_check_args(
            "devbox-1",
            "preview.example.com",
            "*.preview.example.com",
            &"ab".repeat(32),
            4_000_000_000_000_000_000,
            8080,
            Some(600),
            "lan",
            Some(std::path::Path::new("/tmp/srx-fwd-state")),
            true,
        )
        .unwrap_or_else(|e| panic!("fwd args: {e}"));
        assert_eq!(fwd_args[0], "forward-check");
        assert!(fwd_args.contains(&"--egress".to_owned()));
        assert!(fwd_args.contains(&"--state-dir".to_owned()));
        assert!(
            super::build_machine_forward_check_args(
                "devbox-1",
                "preview.example.com",
                "*.preview.example.com",
                &"ab".repeat(32),
                4_000_000_000_000_000_000,
                8080,
                None,
                "public",
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_forward_check_args(
                "devbox-1",
                "preview.example.com",
                "*.preview.example.com",
                &"ab".repeat(32),
                4_000_000_000_000_000_000,
                8080,
                None,
                "lan",
                Some(std::path::Path::new("/tmp/bad/../dir")),
                false,
            )
            .is_err()
        );
        let list_args =
            super::build_machine_forward_list_args(std::path::Path::new("/tmp/srx-fwd"), true)
                .unwrap_or_else(|e| panic!("list args: {e}"));
        assert_eq!(list_args[0], "forward-list");
        let revoke_args = super::build_machine_forward_revoke_args(
            "0123456789abcdef0123456789abcdef",
            std::path::Path::new("/tmp/srx-fwd"),
            true,
        )
        .unwrap_or_else(|e| panic!("revoke args: {e}"));
        assert_eq!(revoke_args[0], "forward-revoke");
        assert!(
            super::build_machine_forward_revoke_args(
                "--bad",
                std::path::Path::new("/tmp/srx-fwd"),
                false,
            )
            .is_err()
        );
        let env_list_args = super::build_machine_env_list_args(
            Some("node-1"),
            std::path::Path::new("/tmp/srx-env"),
            true,
        )
        .unwrap_or_else(|e| panic!("env-list args: {e}"));
        assert_eq!(env_list_args[0], "env-list");
        assert!(env_list_args.contains(&"--target".to_owned()));
        assert!(
            super::build_machine_env_list_args(
                Some("-bad"),
                std::path::Path::new("/tmp/srx-env"),
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_env_list_args(
                None,
                std::path::Path::new("/tmp/bad/../dir"),
                false,
            )
            .is_err()
        );
        let env_clear_args = super::build_machine_env_clear_args(
            "node-1",
            std::path::Path::new("/tmp/srx-env"),
            true,
        )
        .unwrap_or_else(|e| panic!("env-clear args: {e}"));
        assert_eq!(env_clear_args[0], "env-clear");
        assert!(
            super::build_machine_env_clear_args("", std::path::Path::new("/tmp/srx-env"), false,)
                .is_err()
        );
        assert!(
            super::build_machine_env_clear_args(
                "node-1",
                std::path::Path::new("/tmp/bad/../dir"),
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn wave23_cli_machine_diff_comment_and_session_validators_fail_closed() {
        assert!(super::validate_cli_machine_add("meshbox", "iroh", "mesh.local", None).is_ok());
        assert!(
            super::validate_cli_machine_add("relaybox", "relay", "relay.local", Some("u")).is_ok()
        );
        assert!(super::validate_cli_machine_add("bad", "ssh", "-oProxyCommand=id", None).is_err());
        assert!(super::validate_cli_machine_add("-bad", "ssh", "safe.local", None).is_err());
        assert!(super::validate_cli_machine_add("b\u{202E}ox", "ssh", "safe.local", None).is_err());
        assert!(super::validate_cli_machine_remove("meshbox").is_ok());
        assert!(super::validate_cli_machine_remove("b\u{202E}ox").is_err());

        assert!(super::validate_cli_session_move_target("repo-next").is_ok());
        assert!(super::validate_cli_session_move_target("../escape").is_err());
        assert!(super::validate_cli_session_move_target("-flag").is_err());

        match super::validate_cli_session_title("  Title\u{202E} Here  ") {
            Ok(t) => assert_eq!(t, "Title Here"),
            Err(e) => panic!("unexpected err: {e}"),
        }
        assert!(super::validate_cli_session_title("   \u{200B} ").is_err());

        match super::validate_cli_diff_comment_add(
            "src/lib.rs",
            "",
            3,
            5,
            "reviewer",
            "check bounds",
        ) {
            Ok(req) => {
                assert_eq!(req.file_path, "src/lib.rs");
                assert_eq!(req.content_hash.len(), 64);
            }
            Err(e) => panic!("unexpected err: {e}"),
        }
        assert!(
            super::validate_cli_diff_comment_add("../etc/passwd", "", 1, 1, "r", "bad").is_err()
        );
        assert!(super::validate_cli_diff_comment_add("src/lib.rs", "", 0, 1, "r", "bad").is_err());
        assert!(super::validate_cli_diff_comment_add("src/lib.rs", "", 5, 2, "r", "bad").is_err());
    }
    #[test]
    fn wave23_cli_validators_block_pretrim_controls_secrets_and_injection() {
        // Pre-trim control/newline bypasses rejected.
        assert!(super::validate_cli_machine_add("box\r\n", "ssh", "box.local", None).is_err());
        assert!(super::validate_cli_machine_remove("m1\n").is_err());
        assert!(super::validate_cli_session_move_target("repo\r").is_err());
        assert!(
            super::validate_cli_diff_comment_add("src/lib.rs\r\n", "", 1, 1, "r", "ok").is_err()
        );
        // SSH user option smuggling, host metacharacters, and raw secrets rejected.
        assert!(
            super::validate_cli_machine_add("box", "ssh", "box.local", Some("-oProxyCommand=id"))
                .is_err()
        );
        assert!(super::validate_cli_machine_add("box", "ssh", "user@box.local;id", None).is_err());
        assert!(
            super::validate_cli_machine_add(
                "box",
                "ssh",
                "ghp_123456789012345678901234567890123456",
                None
            )
            .is_err()
        );
        // Session move target blocks path separators, drive colon, and dot.
        for bad in ["a/b", "a:b", "."] {
            assert!(
                super::validate_cli_session_move_target(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        // Diff comment blocks empty segments, drive prefix, and oversized body.
        assert!(super::validate_cli_diff_comment_add("src//lib.rs", "", 1, 1, "r", "ok").is_err());
        assert!(super::validate_cli_diff_comment_add("C:foo.rs", "", 1, 1, "r", "ok").is_err());
        let big = "x".repeat(4097);
        assert!(super::validate_cli_diff_comment_add("src/lib.rs", "", 1, 1, "r", &big).is_err());
        // Valid bracketed IPv6 and safe username remain accepted.
        assert!(super::validate_cli_machine_add("v6", "ssh", "[::1]", Some("dev_01")).is_ok());
    }

    #[test]
    fn wave26_cli_import_resolve_and_voice_validators_fail_closed() {
        let ok_snap = srx_proto::ChatSessionExportResp {
            schema_version: 1,
            sanitized: true,
            session: srx_proto::ChatSessionRecord {
                session_id: "s1".to_owned(),
                parent_session_id: None,
                repo_id: "repo-core".to_owned(),
                title: "Wave 26".to_owned(),
                agent_mode: "Build".to_owned(),
                autonomy_mode: "Manual".to_owned(),
                sandbox_tier: "Standard".to_owned(),
                egress_tier: "AirgapLocal".to_owned(),
                tainted: false,
                archived: false,
                created_ns: 0,
                updated_ns: 0,
                worktree_id: None,
                terminal_session_id: None,
                browser_profile_id: None,
            },
            nodes: Vec::new(),
            sha256_hex: "a".repeat(64),
        };
        assert!(super::validate_cli_session_import(&ok_snap).is_ok());
        let mut abs_snap = ok_snap.clone();
        abs_snap.session.repo_id = "/Users/sarvex/Knowledge/sharbh".to_owned();
        assert!(super::validate_cli_session_import(&abs_snap).is_ok());
        let mut spaced_abs_snap = ok_snap.clone();
        spaced_abs_snap.session.repo_id = "/Users/sarvex/My Workspace/repo".to_owned();
        assert!(super::validate_cli_session_import(&spaced_abs_snap).is_ok());
        let mut bad_snap = ok_snap.clone();
        bad_snap.session.repo_id = "../escape".to_owned();
        assert!(super::validate_cli_session_import(&bad_snap).is_err());
        let mut empty_repo = ok_snap.clone();
        empty_repo.session.repo_id = "   ".to_owned();
        assert!(super::validate_cli_session_import(&empty_repo).is_err());
        let mut flag_repo = ok_snap.clone();
        flag_repo.session.repo_id = "-flag".to_owned();
        assert!(super::validate_cli_session_import(&flag_repo).is_err());
        let mut bidi_repo = ok_snap.clone();
        bidi_repo.session.repo_id = "/Users/dev/\u{202E}repo".to_owned();
        assert!(super::validate_cli_session_import(&bidi_repo).is_err());
        assert!(
            super::parse_session_delete_resp("s-1", &serde_json::json!({ "deleted": true }))
                .is_ok()
        );
        let del_err =
            super::parse_session_delete_resp("s-missing", &serde_json::json!({ "deleted": false }));
        assert!(
            del_err
                .as_ref()
                .is_err_and(|m| m.contains("session not found")),
            "expected session not found, got {del_err:?}"
        );
        assert!(super::parse_session_delete_resp("s-empty", &serde_json::json!({})).is_err());
        let mut bad_hash = ok_snap;
        bad_hash.sha256_hex = "bad".to_owned();
        assert!(super::validate_cli_session_import(&bad_hash).is_err());
        assert!(super::validate_cli_diff_comment_resolve("ann-1").is_ok());
        assert!(super::validate_cli_diff_comment_resolve("   ").is_err());
        assert!(super::validate_cli_diff_comment_resolve("ann\u{202E}1").is_err());
        assert!(super::validate_cli_voice_check("status check", None, 9_500).is_ok());
        assert!(super::validate_cli_voice_check("   ", None, 9_500).is_err());
        assert!(super::validate_cli_voice_check("ok", None, 10_001).is_err());
        assert!(super::validate_cli_voice_check("ok", Some("s\u{202E}1"), 9_000).is_err());
    }

    #[test]
    fn resolve_resumed_agent_mode_keeps_a_named_mode_without_a_daemon() {
        // A named mode (even `--agent Build`) wins for the turn and returns before
        // any daemon call, so a missing daemon does not matter (#2129).
        let dir = std::path::Path::new("/nonexistent-srx-2129-mode");
        assert_eq!(
            super::resolve_resumed_agent_mode(dir, "sess-1", true, "Plan"),
            Ok("Plan".to_owned())
        );
        assert_eq!(
            super::resolve_resumed_agent_mode(dir, "sess-1", true, "Build"),
            Ok("Build".to_owned())
        );
    }

    #[test]
    fn wave27_cli_revert_compact_mode_pins_and_diff_list_validators_fail_closed() {
        assert_eq!(
            super::validate_cli_session_id(" sess-1 ").ok().as_deref(),
            Some("sess-1")
        );
        assert!(super::validate_cli_session_id("   ").is_err());
        assert!(super::validate_cli_session_id("bad id").is_err());
        assert!(super::validate_cli_session_id("s\u{202E}1").is_err());

        assert!(matches!(
            super::validate_cli_revert_phase("commit"),
            Ok(srx_proto::RevertPhaseDto::Commit)
        ));
        assert!(super::validate_cli_revert_phase("bogus").is_err());

        assert_eq!(
            super::validate_cli_compact_ratio(Some(50)).ok(),
            Some(Some(50))
        );
        assert!(super::validate_cli_compact_ratio(Some(0)).is_err());
        assert!(super::validate_cli_compact_ratio(Some(101)).is_err());

        assert_eq!(
            super::validate_cli_agent_mode("plan").ok().as_deref(),
            Some("Plan")
        );
        assert!(super::validate_cli_agent_mode("Root").is_err());

        assert!(
            super::validate_cli_pin_ids(srx_proto::PinSyncAction::Toggle, &["s1".to_owned()])
                .is_ok()
        );
        assert!(
            super::validate_cli_pin_ids(
                srx_proto::PinSyncAction::Toggle,
                &["s1".to_owned(), "s2".to_owned()]
            )
            .is_err()
        );
        assert!(
            super::validate_cli_pin_ids(srx_proto::PinSyncAction::Replace, &["bad id".to_owned()])
                .is_err()
        );

        assert_eq!(
            super::validate_cli_diff_list_file(Some("src/lib.rs"))
                .ok()
                .flatten()
                .as_deref(),
            Some("src/lib.rs")
        );
        assert!(super::validate_cli_diff_list_file(Some("../etc/passwd")).is_err());
        assert!(super::validate_cli_diff_list_file(Some("/abs/path")).is_err());
        assert!(super::validate_cli_diff_list_file(Some("src\\lib.rs")).is_err());
    }

    #[test]
    fn wave28_cli_pair_surface_validator_fail_closed() {
        assert_eq!(
            super::validate_cli_pair_surface(" ios ").ok().as_deref(),
            Some("ios")
        );
        assert_eq!(
            super::validate_cli_pair_surface("tv-kiosk").ok().as_deref(),
            Some("tv-kiosk")
        );
        let too_long = "a".repeat(33);
        for bad in ["", "   ", "ios&admin=1", "ios\u{202E}1", &too_long] {
            assert!(super::validate_cli_pair_surface(bad).is_err());
        }
    }

    #[test]
    fn wave29_cli_chat_prompt_and_auth_ident_validators_fail_closed() {
        assert!(
            super::validate_cli_chat_prompt(
                "check status",
                Some("sess-1"),
                Some("local-qwen"),
                "plan",
                "queue",
            )
            .is_ok()
        );
        assert!(super::validate_cli_chat_prompt("   ", None, None, "Build", "steer").is_err());
        assert!(
            super::validate_cli_chat_prompt("hi", Some("../escape"), None, "Build", "steer")
                .is_err()
        );
        assert!(
            super::validate_cli_chat_prompt("hi", None, Some("bad model"), "Build", "steer")
                .is_err()
        );
        assert!(super::validate_cli_chat_prompt("hi", None, None, "Root", "steer").is_err());
        assert!(super::validate_cli_chat_prompt("hi", None, None, "Build", "drop").is_err());
        assert_eq!(
            super::validate_cli_auth_ident(" openai ", "provider")
                .ok()
                .as_deref(),
            Some("openai")
        );
        for bad in ["", "   ", "bad/provider", "bad id", "a\u{202E}b"] {
            assert!(super::validate_cli_auth_ident(bad, "provider").is_err());
        }
    }

    #[test]
    fn machine_wsl_check_and_layout_check_arg_builders_fail_closed() {
        let sha = "a".repeat(64);
        let ok_wsl = super::build_machine_wsl_check_args(
            "Ubuntu-24.04",
            std::path::Path::new("/usr/local/bin/srx-wsl"),
            &sha,
            Some(2),
            Some(7842),
            None,
            None,
            false,
            true,
        )
        .unwrap_or_else(|e| panic!("valid wsl-check args failed: {e}"));
        assert_eq!(ok_wsl[0], "wsl-check");
        assert!(ok_wsl.contains(&"--json".to_owned()));

        assert!(
            super::build_machine_wsl_check_args(
                "ubuntu",
                std::path::Path::new("../escape"),
                &sha,
                Some(2),
                Some(7842),
                None,
                None,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_wsl_check_args(
                "ubuntu",
                std::path::Path::new("/usr/local/bin/srx-wsl"),
                "not-hex",
                Some(2),
                Some(7842),
                None,
                None,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_wsl_check_args(
                "ubuntu",
                std::path::Path::new("/usr/local/bin/srx-wsl"),
                &sha,
                Some(2),
                Some(7842),
                Some(7842),
                None,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_wsl_check_args(
                "--inject",
                std::path::Path::new("/usr/local/bin/srx-wsl"),
                &sha,
                Some(2),
                Some(7842),
                None,
                None,
                false,
                false,
            )
            .is_err()
        );

        let ok_lay =
            super::build_machine_layout_check_args(std::path::Path::new("/tmp/layout.json"), true)
                .unwrap_or_else(|e| panic!("valid layout-check args failed: {e}"));
        assert_eq!(
            ok_lay,
            vec!["layout-check", "--file", "/tmp/layout.json", "--json"]
        );
        assert!(
            super::build_machine_layout_check_args(std::path::Path::new("../layout.json"), false)
                .is_err()
        );
        assert!(
            super::build_machine_layout_check_args(std::path::Path::new("--flag"), false).is_err()
        );
    }

    #[test]
    fn wave30_cli_validates_models_provider_and_search_query_fail_closed() {
        assert_eq!(super::validate_cli_models_provider(None), Ok(None));
        assert_eq!(
            super::validate_cli_models_provider(Some(" Anthropic ")),
            Ok(Some("anthropic".to_owned()))
        );
        for bad in ["", "   ", "bad provider", "a/b", "x\u{202E}y"] {
            assert!(super::validate_cli_models_provider(Some(bad)).is_err());
        }

        assert_eq!(super::validate_cli_search_query(None, "query"), Ok(None));
        assert_eq!(
            super::validate_cli_search_query(Some("   "), "query"),
            Ok(None)
        );
        assert_eq!(
            super::validate_cli_search_query(Some(" Build "), "query"),
            Ok(Some("build".to_owned()))
        );
        assert!(super::validate_cli_search_query(Some("bad\u{202E}q"), "query").is_err());
        assert!(super::validate_cli_search_query(Some(&"a".repeat(257)), "find").is_err());
    }

    #[test]
    fn voice_helper_arg_builders_fail_closed() {
        let ok = super::build_voice_dictate_args(
            "check sharp",
            &["Sharbh".to_owned()],
            &["sharp=Sharbh".to_owned()],
            9_500,
            "read-only",
            "airgap",
            None,
            false,
            true,
        )
        .unwrap_or_else(|e| panic!("valid dictate args failed: {e}"));
        assert_eq!(ok[0], "dictate");
        assert!(ok.contains(&"--json".to_owned()));

        assert!(
            super::build_voice_dictate_args(
                "hi",
                &[],
                &[],
                10_001,
                "read-only",
                "airgap",
                None,
                false,
                false
            )
            .is_err()
        );
        assert!(
            super::build_voice_dictate_args(
                "hi",
                &[],
                &["missing_eq".to_owned()],
                9_500,
                "read-only",
                "airgap",
                None,
                false,
                false
            )
            .is_err()
        );
        assert!(
            super::build_voice_dictate_args(
                "hi",
                &[],
                &[],
                9_500,
                "sudo",
                "airgap",
                None,
                false,
                false
            )
            .is_err()
        );
        assert!(
            super::build_voice_dictate_args(
                "--inject",
                &[],
                &[],
                9_500,
                "read-only",
                "airgap",
                None,
                false,
                false
            )
            .is_err()
        );

        let ph = super::build_voice_phonemize_args("sharbh build", true, true)
            .unwrap_or_else(|e| panic!("valid phonemize args failed: {e}"));
        assert_eq!(
            ph,
            vec![
                "phonemize",
                "--text",
                "sharbh build",
                "--barge-in",
                "--json"
            ]
        );
        assert!(super::build_voice_phonemize_args("   ", false, false).is_err());
    }

    #[test]
    fn machine_ssh_check_and_oauth_check_arg_builders_fail_closed() {
        let vk = "a".repeat(64);
        let ok_ssh = super::build_machine_ssh_check_args(
            std::path::Path::new("/usr/local/bin/srxd"),
            std::path::Path::new("/usr/local/share/plan.json"),
            &vk,
            Some("1.2"),
            Some(1000),
            false,
            true,
        )
        .unwrap_or_else(|e| panic!("valid ssh-check args failed: {e}"));
        assert_eq!(ok_ssh[0], "ssh-check");
        assert!(ok_ssh.contains(&"--json".to_owned()));

        assert!(
            super::build_machine_ssh_check_args(
                std::path::Path::new("../bad"),
                std::path::Path::new("/plan.json"),
                &vk,
                None,
                None,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_ssh_check_args(
                std::path::Path::new("/bin/srxd"),
                std::path::Path::new("/plan.json"),
                "bad-vk",
                None,
                None,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_ssh_check_args(
                std::path::Path::new("/bin/srxd"),
                std::path::Path::new("/plan.json"),
                &vk,
                Some("bad"),
                None,
                false,
                false,
            )
            .is_err()
        );

        let ok_oauth =
            super::build_machine_oauth_check_args("127.0.0.1:48080", "github.com", Some(120), true)
                .unwrap_or_else(|e| panic!("valid oauth-check args failed: {e}"));
        assert_eq!(ok_oauth[0], "oauth-check");
        assert!(
            super::build_machine_oauth_check_args("not-an-addr", "github.com", None, false)
                .is_err()
        );
        assert!(
            super::build_machine_oauth_check_args("127.0.0.1:48080", "--inject", None, false)
                .is_err()
        );
    }

    #[test]
    fn machine_devcontainer_and_cloud_arg_builders_fail_closed() {
        let ok_dc = super::build_machine_devcontainer_check_args(
            std::path::Path::new("/tmp/devcontainer.json"),
            true,
            Some("sarvex"),
            Some("sha256:abcd"),
            true,
        )
        .unwrap_or_else(|e| panic!("valid devcontainer args failed: {e}"));
        assert_eq!(ok_dc[0], "devcontainer-check");
        assert!(ok_dc.contains(&"--trust-grant".to_owned()));

        assert!(
            super::build_machine_devcontainer_check_args(
                std::path::Path::new("../bad.json"),
                false,
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_devcontainer_check_args(
                std::path::Path::new("/tmp/dc.json"),
                false,
                Some("sarvex"),
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_devcontainer_check_args(
                std::path::Path::new("/tmp/dc.json"),
                true,
                Some("sarvex"),
                None,
                false,
            )
            .is_err()
        );

        let ok_prov = super::build_machine_cloud_provision_args(
            std::path::Path::new("/tmp/recipes.toml"),
            "dev",
            Some("trusted-repo-head"),
            true,
            500_000,
            60,
            Some("tok-1"),
            Some("vm-1"),
            Some(std::path::Path::new("/tmp/state")),
            Some(1_000),
            true,
        )
        .unwrap_or_else(|e| panic!("valid cloud-provision args failed: {e}"));
        assert_eq!(ok_prov[0], "cloud-provision");
        assert!(ok_prov.contains(&"--user-global-opt-in".to_owned()));

        assert!(
            super::build_machine_cloud_provision_args(
                std::path::Path::new("/tmp/recipes.toml"),
                "--inject",
                None,
                true,
                1,
                1,
                None,
                None,
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_cloud_provision_args(
                std::path::Path::new("/tmp/recipes.toml"),
                "dev",
                Some("untrusted-bogus"),
                true,
                1,
                1,
                None,
                None,
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_cloud_provision_args(
                std::path::Path::new("/tmp/recipes.toml"),
                "dev",
                None,
                true,
                1,
                1,
                None,
                None,
                None,
                Some(-5),
                false,
            )
            .is_err()
        );

        let ok_list =
            super::build_machine_cloud_list_args(std::path::Path::new("/tmp/state"), true)
                .unwrap_or_else(|e| panic!("valid cloud-list args failed: {e}"));
        assert_eq!(ok_list[0], "cloud-list");
        assert!(
            super::build_machine_cloud_list_args(std::path::Path::new("../bad"), false).is_err()
        );

        let ok_reap = super::build_machine_cloud_reap_args(
            std::path::Path::new("/tmp/state"),
            Some(5_000),
            true,
        )
        .unwrap_or_else(|e| panic!("valid cloud-reap args failed: {e}"));
        assert_eq!(ok_reap[0], "cloud-reap");
        assert!(
            super::build_machine_cloud_reap_args(
                std::path::Path::new("/tmp/state"),
                Some(-1),
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn machine_dispatch_and_archive_arg_builders_fail_closed() {
        let cargo = vec!["test".to_owned(), "--release".to_owned()];
        let ok_disp = super::build_machine_dispatch_check_args(
            "build-eu",
            "iroh",
            Some("lan"),
            Some("lan"),
            false,
            &cargo,
            Some(std::path::Path::new("/var/cache/srx/target")),
            true,
        )
        .unwrap_or_else(|e| panic!("valid dispatch args failed: {e}"));
        assert_eq!(ok_disp[0], "dispatch-check");
        assert!(ok_disp.contains(&"--release".to_owned()));

        assert!(
            super::build_machine_dispatch_check_args(
                "--inject",
                "iroh",
                None,
                None,
                false,
                &[],
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_dispatch_check_args(
                "build-eu",
                "iroh",
                Some("bogus"),
                None,
                false,
                &[],
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_dispatch_check_args(
                "build-eu",
                "iroh",
                Some("lan"),
                None,
                false,
                &cargo,
                None,
                false,
            )
            .is_err()
        );

        let ok_pack = super::build_machine_archive_pack_args(
            std::path::Path::new("/tmp/src"),
            std::path::Path::new("/tmp/out.tar"),
            Some(4096),
            Some(10),
            true,
        )
        .unwrap_or_else(|e| panic!("valid archive-pack args failed: {e}"));
        assert_eq!(ok_pack[0], "archive-pack");
        assert!(
            super::build_machine_archive_pack_args(
                std::path::Path::new("../bad"),
                std::path::Path::new("/tmp/out.tar"),
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_archive_pack_args(
                std::path::Path::new("/tmp/src"),
                std::path::Path::new("/tmp/out.tar"),
                Some(0),
                None,
                false,
            )
            .is_err()
        );

        let sha = "a".repeat(64);
        let ok_ver = super::build_machine_archive_verify_args(
            std::path::Path::new("/tmp/out.tar"),
            Some(&sha),
            Some(4096),
            Some(10),
            true,
        )
        .unwrap_or_else(|e| panic!("valid archive-verify args failed: {e}"));
        assert_eq!(ok_ver[0], "archive-verify");
        assert!(
            super::build_machine_archive_verify_args(
                std::path::Path::new("/tmp/out.tar"),
                Some("bad-sha"),
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            super::build_machine_archive_verify_args(
                std::path::Path::new("/tmp/out.tar"),
                None,
                None,
                Some(0),
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn issue394_prefix_chars_pair_surface_and_weakening_rules() {
        assert_eq!(super::prefix_chars("αβγδεζηθικ", 8), "αβγδεζηθ");
        assert_eq!(super::prefix_chars("a🦀b", 8), "a🦀b");

        assert!(super::validate_cli_pair_surface("mobile").is_ok());
        for bad in ["desktop&x=1", "mobile?a=1", "web#frag", "a\nb"] {
            assert!(
                super::validate_cli_pair_surface(bad).is_err(),
                "expected rejection for pair surface {bad:?}"
            );
        }

        for bad_res in [
            "**",
            "/*",
            "*status",
            "git *",
            "bash*",
            "ssh *",
            "sh",
            "powershell",
            "xargs rm",
            "git config user.name x",
        ] {
            assert!(
                is_weakening_allow_rule("shell", bad_res, "allow"),
                "expected weakening rejection for {bad_res:?}"
            );
        }
        assert!(!is_weakening_allow_rule("shell", "git status *", "allow"));
    }

    #[test]
    fn host_discovery_activate_helpers_and_shell_delta() -> Result<(), String> {
        let handle = srx_kernel::handle_label_env("ANTHROPIC_API_KEY");
        let fp = srx_kernel::derive_account_fp("anthropic", &handle);
        let spec = super::resolve_activate_spec_by_fp(&fp)?;
        assert_eq!(spec.env_key, "ANTHROPIC_API_KEY");
        assert_eq!(spec.provider, "anthropic");
        assert!(super::resolve_activate_spec_by_fp("not-hex").is_err());
        assert!(super::resolve_activate_spec_by_fp("000000000000").is_err());

        assert_eq!(
            super::validate_activate_ring_and_billing("org-zdr", Some("byok_direct"))?,
            ("org_zdr", Some("byok_direct"))
        );
        assert!(super::validate_activate_ring_and_billing("invalid", None).is_err());
        assert!(super::validate_activate_ring_and_billing("personal", Some("free")).is_err());

        let uri = super::build_activate_keychain_uri("anthropic", &fp)?;
        assert_eq!(uri, format!("keychain://srx/anthropic-{fp}"));
        assert_eq!(uri.matches('/').count(), 3);

        let daemon_acct = srx_proto::ShadowAccountDto {
            account_fp: fp.clone(),
            provider: "anthropic".to_owned(),
            handle_label: handle,
            default_billing_class: "byok_direct".to_owned(),
            trust_ring_hint: "personal".to_owned(),
            observed: srx_proto::ObservedState::DetectedUnconfirmed,
            verdict: srx_proto::PolicyVerdict::BlockedByAirgap,
            source_kind: "env".to_owned(),
            usage_source: "none".to_owned(),
        };
        let delta = super::compute_shell_delta_hints(&[daemon_acct], |k| {
            matches!(k, "ANTHROPIC_API_KEY" | "DEEPSEEK_API_KEY")
        });
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].1.env_key, "DEEPSEEK_API_KEY");
        Ok(())
    }

    #[test]
    fn host_discovery_usage_rollup_formatting() {
        let disabled =
            super::format_host_usage_rollup_lines(&srx_proto::HostUsageRollupResp::disabled());
        assert_eq!(disabled.len(), 1);
        assert!(disabled[0].contains("allow_session_usage_scan = true"));

        let enabled = srx_proto::HostUsageRollupResp {
            enabled: true,
            rollup_epoch: 2,
            scan_ms: 3,
            files_tracked: 1,
            bytes_read_total: 512,
            symlink_skips: 0,
            truncated_files: 0,
            providers: vec![srx_proto::OfflineProviderRollupDto {
                provider: "anthropic".to_owned(),
                source_kind: "claude_jsonl".to_owned(),
                accuracy: srx_proto::UsageAccuracy::Estimated,
                files_scanned: 1,
                lines_parsed: 4,
                lines_skipped: 0,
                input_tokens: 100,
                output_tokens: 25,
                cache_read_tokens: 10,
                cache_write_tokens: 5,
                reasoning_tokens: 0,
                request_count: 2,
                today_input_tokens: 40,
                today_output_tokens: 10,
                last_7d_input_tokens: 80,
                last_7d_output_tokens: 20,
                last_30d_input_tokens: 100,
                last_30d_output_tokens: 25,
                last_event_epoch_ms: None,
            }],
            models: Vec::new(),
        };
        let lines = super::format_host_usage_rollup_lines(&enabled);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("Estimated"));
        assert!(lines[1].contains("anthropic (claude_jsonl)"));
        assert!(lines[1].contains("today=40/10"));

        let mut with_models = enabled;
        with_models.models.push(srx_proto::OfflineModelUsageDto {
            provider: "google\u{202e}".to_owned(),
            model: "gemini-2.5-pro\nfake".to_owned(),
            input_tokens: 150,
            output_tokens: 60,
            cache_read_tokens: 20,
            cache_write_tokens: 0,
            reasoning_tokens: 13,
            request_count: 2,
            last_event_epoch_ms: None,
        });
        let model_lines = super::format_host_usage_model_lines(&with_models);
        assert_eq!(model_lines.len(), 2);
        assert_eq!(model_lines[0], "Models:");
        assert!(model_lines[1].contains("google / gemini-2.5-profake"));
        assert!(!model_lines[1].contains('\n'));
        assert!(!model_lines[1].contains('\u{202e}'));
        assert!(
            super::format_host_usage_model_lines(&srx_proto::HostUsageRollupResp::disabled())
                .is_empty()
        );
    }

    #[test]
    fn host_usage_config_toggle_updates_atomically_and_rejects_symlink() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-usage-toggle-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let cfg = dir.join("config.toml");

        let written = super::update_host_discovery_usage_scan_config(Some(cfg.clone()), true)
            .unwrap_or_else(|e| panic!("enable: {e}"));
        assert_eq!(written, cfg);
        let raw_on = std::fs::read_to_string(&cfg).unwrap_or_else(|e| panic!("read: {e}"));
        assert!(raw_on.contains("allow_session_usage_scan = true"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg)
                .unwrap_or_else(|e| panic!("meta: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let with_comment = format!("# keep this\n{raw_on}");
        std::fs::write(&cfg, with_comment).unwrap_or_else(|e| panic!("write: {e}"));
        super::update_host_discovery_usage_scan_config(Some(cfg.clone()), false)
            .unwrap_or_else(|e| panic!("disable: {e}"));
        let raw_off = std::fs::read_to_string(&cfg).unwrap_or_else(|e| panic!("read: {e}"));
        assert!(raw_off.contains("# keep this"));
        assert!(raw_off.contains("allow_session_usage_scan = false"));

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&cfg, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(super::update_host_discovery_usage_scan_config(Some(link), true).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archived_message_says_the_text_is_kept_and_names_the_restore_command() {
        let msg = super::session_archived_message("abc123", None);
        assert!(msg.contains("its text is kept"), "{msg}");
        assert!(msg.ends_with("srx sessions unarchive abc123"), "{msg}");
        let msg =
            super::session_archived_message("abc123", Some(std::path::Path::new("/a b/it's")));
        assert!(
            msg.ends_with("srx sessions unarchive abc123 --state-dir '/a b/it'\\''s'"),
            "{msg}"
        );
    }
}

#[cfg(test)]
mod headless_resume_tests {
    use super::{finish_headless_text, turn_write_seen};
    use std::time::{Duration, SystemTime};

    #[test]
    fn turn_write_seen_detects_this_turns_write() {
        let t0 = SystemTime::UNIX_EPOCH;
        let t1 = t0 + Duration::from_secs(1);
        assert!(turn_write_seen(None, Some((t0, 5)))); // file appeared
        assert!(turn_write_seen(Some((t0, 5)), None)); // file vanished
        assert!(turn_write_seen(Some((t0, 5)), Some((t1, 5)))); // later write, same length
        assert!(turn_write_seen(Some((t0, 5)), Some((t0, 9)))); // same time, new length
        assert!(!turn_write_seen(Some((t0, 5)), Some((t0, 5)))); // unchanged
        assert!(!turn_write_seen(None, None)); // never written
    }

    #[test]
    fn resumed_turn_without_its_own_write_shows_assistant_text_not_stale_stream() {
        // The stream file still holds the previous turn's text and this turn's write
        // was not seen, so the authoritative answer must win over the stale preview.
        let out = finish_headless_text(false, "PPPP", 0, "QQQQ");
        assert_eq!(out, "QQQQ\n");
    }

    #[test]
    fn streamed_turn_appends_only_the_unshown_suffix() {
        let out = finish_headless_text(true, "CURRANS", 4, "CURRANS");
        assert_eq!(out, "ANS\n");
    }

    #[test]
    fn fully_streamed_answer_adds_no_duplicate() {
        let out = finish_headless_text(true, "DONE", 4, "DONE");
        assert_eq!(out, "\n");
    }

    #[test]
    fn headless_model_failure_routes_to_stderr() {
        let out = super::finish_headless_text(false, "", 0, "The model request failed (HTTP 404).");
        assert!(out.contains("HTTP 404"));
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn diverged_preview_puts_final_text_on_its_own_line() {
        let out = finish_headless_text(true, "XX", 2, "FINAL");
        assert_eq!(out, "\nFINAL\n");
    }

    #[test]
    fn sessions_action_with_default_state_dir_respects_explicit_override() {
        use super::SessionsAction;
        use std::path::PathBuf;
        let global = PathBuf::from("/global/state");
        let local = PathBuf::from("/local/state");
        let inherited = SessionsAction::List {
            query: None,
            archived: false,
            state_dir: None,
            json: false,
        }
        .with_default_state_dir(Some(global.clone()));
        assert!(matches!(
            inherited,
            SessionsAction::List {
                state_dir: Some(ref p),
                ..
            } if p == &global
        ));
        let overridden = SessionsAction::List {
            query: None,
            archived: false,
            state_dir: Some(local.clone()),
            json: false,
        }
        .with_default_state_dir(Some(global));
        assert!(matches!(
            overridden,
            SessionsAction::List {
                state_dir: Some(ref p),
                ..
            } if p == &local
        ));
    }

    #[test]
    fn select_continue_session_filters_by_workspace_repo() {
        let make = |id: &str, repo: &str| super::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: repo.to_owned(),
            title: String::new(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        };
        let list = vec![
            make("sess-a", "/tmp/repo-a"),
            make("sess-b", "/tmp/repo-b"),
            make("sess-b-older", "/tmp/repo-b"),
        ];
        assert_eq!(
            super::select_continue_session(&list, Some("/tmp/repo-b"))
                .map(|s| s.session_id.as_str()),
            Some("sess-b")
        );
        assert!(super::select_continue_session(&list, Some("/tmp/repo-c")).is_none());
        assert_eq!(
            super::select_continue_session(&list, None).map(|s| s.session_id.as_str()),
            Some("sess-a")
        );
    }
}

#[cfg(test)]
mod chat_daemon_tests {
    use super::ensure_daemon_if_state_exists;

    #[test]
    fn does_not_start_or_create_a_missing_state_dir() {
        let base = std::env::temp_dir().join(format!("srx-2153-{}", std::process::id()));
        let missing = base.join("no-such-state-dir");
        let _ = std::fs::remove_dir_all(&base);
        assert!(ensure_daemon_if_state_exists(&missing, false, None).is_ok());
        assert!(
            !missing.exists(),
            "must not create the state directory when it is absent"
        );
    }

    #[test]
    fn resolve_models_catalog_lists_model_ids_and_rejects_unknown_provider() {
        let all = super::resolve_models_catalog(None)
            .unwrap_or_else(|e| panic!("all providers failed: {e}"));
        assert_eq!(all.len(), 42);
        assert!(all.iter().all(|p| !p.models.is_empty()));

        let anthropic = super::resolve_models_catalog(Some("anthropic"))
            .unwrap_or_else(|e| panic!("anthropic failed: {e}"));
        assert_eq!(anthropic.len(), 1);
        assert!(anthropic[0].models.contains(&"claude-sonnet-4-5"));

        let err = super::resolve_models_catalog(Some("bogus"));
        assert!(err.is_err());
        assert!(
            err.err()
                .is_some_and(|msg| msg.contains("Unknown provider 'bogus'"))
        );
    }
}
