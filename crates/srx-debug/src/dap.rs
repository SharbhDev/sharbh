//! Facade re-exporting pure `shodh::dap` codec/state plus `worker`-gated `SandboxedDapClient`.

#[cfg(feature = "worker")]
use crate::types::DebugError;
pub use shodh::dap::{
    BreakpointSpec, BreakpointState, DapMessage, DapSessionState, MAX_DAP_FRAME_BYTES,
    MAX_DAP_HEADER_BYTES, MAX_DAP_HEADERS, decode_dap_frame, encode_dap_frame,
    exchange_dap_request_with_clock, read_dap_frame_from_bufread, read_dap_frame_from_reader,
};
#[cfg(feature = "worker")]
use std::collections::BTreeMap;

/// Exchanges one DAP request over buffered duplex streams using `SystemDebugClock`.
#[cfg(feature = "worker")]
pub fn exchange_dap_request<R: std::io::BufRead, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    state: &mut DapSessionState,
    console: &mut crate::disasm::AnsiDebugConsole,
    drained_events: &mut Vec<DapMessage>,
    req: &DapMessage,
) -> Result<DapMessage, DebugError> {
    exchange_dap_request_with_clock(
        reader,
        writer,
        state,
        console,
        drained_events,
        req,
        &crate::types::SystemDebugClock,
    )
}

/// Live sandboxed DAP client backed by [`srx_sandbox::LocalSandboxProvider::spawn_piped`].
#[cfg(feature = "worker")]
pub struct SandboxedDapClient {
    provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
    handle: srx_sandbox::SandboxHandle,
    peer_id: String,
    pid: u32,
    started_ns: i64,
    stderr_drain: Option<srx_sandbox::StderrDrainHandle>,
    reaped: bool,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    state: DapSessionState,
    console: crate::disasm::AnsiDebugConsole,
    drained_events: Vec<DapMessage>,
}

#[cfg(feature = "worker")]
fn now_epoch_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[cfg(feature = "worker")]
fn dap_peer_id(spec: &srx_sandbox::SandboxSpec) -> String {
    let name = spec
        .command
        .first()
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("adapter");
    format!("dap:{name}")
}

#[cfg(feature = "worker")]
impl SandboxedDapClient {
    fn build_dap_sandbox_spec(
        plan: &crate::sandbox::ConfinedAdapterPlan,
        workspace_root: &std::path::Path,
        env: BTreeMap<String, String>,
    ) -> srx_sandbox::SandboxSpec {
        let mut command = Vec::with_capacity(1 + plan.args.len());
        command.push(plan.program.to_string_lossy().into_owned());
        command.extend(plan.args.iter().cloned());
        srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([0u8; 16]),
            requested_tier: plan.sandbox_tier,
            egress_tier: plan.egress_tier,
            worktree_root: workspace_root.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command,
            clean_env: env,
            wall_timeout: std::time::Duration::from_secs(3600),
            memory_limit_bytes: 2 * 1024 * 1024 * 1024,
            cpu_quota_percent: 200,
            max_pids: 128,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: true,
        }
    }

    /// Spawns a confined DAP adapter from `plan` via `provider.spawn_piped`.
    pub fn spawn_confined(
        plan: &crate::sandbox::ConfinedAdapterPlan,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        workspace_root: &std::path::Path,
        env: BTreeMap<String, String>,
    ) -> Result<Self, DebugError> {
        let spec = Self::build_dap_sandbox_spec(plan, workspace_root, env);
        Self::spawn_piped_spec(&spec, provider)
    }

    /// Spawns a confined DAP adapter from `plan` with `bin-locks.toml` pinning enforced.
    pub fn spawn_confined_pinned(
        plan: &crate::sandbox::ConfinedAdapterPlan,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        workspace_root: &std::path::Path,
        env: BTreeMap<String, String>,
        lock_path: &std::path::Path,
        policy: &srx_sandbox::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(Self, srx_sandbox::PinVerifyOutcome), DebugError> {
        let spec = Self::build_dap_sandbox_spec(plan, workspace_root, env);
        Self::spawn_piped_spec_pinned(&spec, provider, lock_path, policy, now_secs)
    }

    /// Spawns a confined DAP adapter directly from a [`srx_sandbox::SandboxSpec`].
    pub fn spawn_piped_spec(
        spec: &srx_sandbox::SandboxSpec,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
    ) -> Result<Self, DebugError> {
        let started_ns = now_epoch_ns();
        let peer_id = dap_peer_id(spec);
        let child = provider
            .spawn_piped(spec)
            .map_err(|e| DebugError::PolicyDenied(format!("sandboxed DAP spawn failed: {e}")))?;
        let stderr_drain = Some(srx_sandbox::spawn_stderr_ring_drain(
            child.stderr,
            srx_sandbox::MAX_STDERR_RING_BYTES,
        ));
        Ok(Self {
            provider,
            handle: child.handle,
            peer_id,
            pid: child.pid,
            started_ns,
            stderr_drain,
            reaped: false,
            stdin: child.stdin,
            stdout: std::io::BufReader::new(child.stdout),
            state: DapSessionState::new(),
            console: crate::disasm::AnsiDebugConsole::new(),
            drained_events: Vec::new(),
        })
    }

    /// Spawns a confined DAP adapter from `spec` with `bin-locks.toml` pinning enforced.
    pub fn spawn_piped_spec_pinned(
        spec: &srx_sandbox::SandboxSpec,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        lock_path: &std::path::Path,
        policy: &srx_sandbox::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(Self, srx_sandbox::PinVerifyOutcome), DebugError> {
        let started_ns = now_epoch_ns();
        let peer_id = dap_peer_id(spec);
        let (child, outcome) = provider
            .spawn_piped_pinned(spec, lock_path, policy, now_secs)
            .map_err(|e| {
                DebugError::PolicyDenied(format!("sandboxed pinned DAP spawn failed: {e}"))
            })?;
        let stderr_drain = Some(srx_sandbox::spawn_stderr_ring_drain(
            child.stderr,
            srx_sandbox::MAX_STDERR_RING_BYTES,
        ));
        Ok((
            Self {
                provider,
                handle: child.handle,
                peer_id,
                pid: child.pid,
                started_ns,
                stderr_drain,
                reaped: false,
                stdin: child.stdin,
                stdout: std::io::BufReader::new(child.stdout),
                state: DapSessionState::new(),
                console: crate::disasm::AnsiDebugConsole::new(),
                drained_events: Vec::new(),
            },
            outcome,
        ))
    }

    /// Returns the spawned adapter process ID.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns `(contents, truncated_bytes, redacted_count)` from the scrubbed `stderr` ring buffer.
    #[must_use]
    pub fn stderr_snapshot(&self) -> (String, u64, u64) {
        self.stderr_drain
            .as_ref()
            .map_or_else(Default::default, srx_sandbox::StderrDrainHandle::snapshot)
    }

    /// Terminates the adapter tree, joins `stderr` draining, and returns a uniform reap record.
    pub fn reap_recorded(
        &mut self,
        reason: srx_sandbox::SandboxReapReason,
    ) -> Result<srx_sandbox::SandboxProcessReapRecord, DebugError> {
        let rec = self
            .provider
            .reap_tree_recorded(
                &self.handle,
                &self.peer_id,
                self.pid,
                self.started_ns,
                reason,
                self.stderr_drain.take(),
                std::time::Duration::from_millis(200),
            )
            .map_err(|e| DebugError::PolicyDenied(format!("sandboxed DAP reap failed: {e}")))?;
        self.reaped = true;
        Ok(rec)
    }

    /// Returns the active [`DapSessionState`].
    pub const fn state(&self) -> &DapSessionState {
        &self.state
    }

    /// Returns mutable access to the active [`DapSessionState`].
    pub fn state_mut(&mut self) -> &mut DapSessionState {
        &mut self.state
    }

    /// Returns the secret-scrubbed [`crate::disasm::AnsiDebugConsole`].
    pub const fn console(&self) -> &crate::disasm::AnsiDebugConsole {
        &self.console
    }

    /// Takes buffered DAP events drained during prior requests.
    pub fn take_events(&mut self) -> Vec<DapMessage> {
        std::mem::take(&mut self.drained_events)
    }

    /// Sends `req` and waits for the matching DAP response while draining events.
    pub fn send_request_and_wait(&mut self, req: DapMessage) -> Result<DapMessage, DebugError> {
        exchange_dap_request(
            &mut self.stdout,
            &mut self.stdin,
            &mut self.state,
            &mut self.console,
            &mut self.drained_events,
            &req,
        )
    }

    /// Sends DAP `initialize` and waits for the adapter response.
    pub fn initialize(&mut self, adapter_id: &str) -> Result<DapMessage, DebugError> {
        let req = self.state.build_initialize_request(adapter_id);
        self.send_request_and_wait(req)
    }

    /// Sends DAP `configurationDone` and waits for the adapter response.
    pub fn configuration_done(&mut self) -> Result<DapMessage, DebugError> {
        let req = self.state.build_configuration_done_request();
        self.send_request_and_wait(req)
    }

    /// Sends DAP `setBreakpoints` and updates tracked breakpoint verification state.
    pub fn set_breakpoints(
        &mut self,
        file_path: &str,
        specs: &[BreakpointSpec],
    ) -> Result<DapMessage, DebugError> {
        let req = self.state.build_set_breakpoints_request(file_path, specs);
        self.send_request_and_wait(req)
    }

    /// Evaluates an expression only after passing [`crate::sandbox::evaluate_dap_expression_policy`].
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_checked(
        &mut self,
        expression: &str,
        frame_id: Option<u64>,
        context: &str,
        approval_granted: bool,
        policy: &dyn srx_policy::PolicyEngine,
        base_ctx: &srx_policy::PolicyContext,
        now_ns: i64,
    ) -> Result<DapMessage, DebugError> {
        crate::sandbox::evaluate_dap_expression_policy(
            expression,
            approval_granted,
            policy,
            base_ctx,
            now_ns,
        )?;
        let req = self
            .state
            .build_evaluate_request(expression, frame_id, context);
        self.send_request_and_wait(req)
    }

    /// Sends a safe detach `disconnect` request (`terminateDebuggee: false`).
    pub fn safe_detach(&mut self) -> Result<DapMessage, DebugError> {
        let req = self.state.build_safe_detach_request();
        self.send_request_and_wait(req)
    }
}

#[cfg(feature = "worker")]
impl Drop for SandboxedDapClient {
    fn drop(&mut self) {
        if !self.reaped {
            use srx_sandbox::SandboxProvider;
            let _ = self.provider.terminate_tree(&self.handle);
            self.reaped = true;
        }
        if let Some(drain) = self.stderr_drain.take() {
            let _ = drain.finish();
        }
    }
}

#[cfg(all(test, unix, feature = "worker"))]
mod tests {
    use super::*;

    #[cfg(all(unix, feature = "worker"))]
    #[test]
    fn sandboxed_dap_client_spawns_via_spawn_piped_and_terminates_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([9u8; 16]),
            requested_tier: srx_proto::SandboxTier::Tier3WorktreeOnly,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: std::env::temp_dir().to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec!["/bin/cat".to_owned()],
            clean_env: BTreeMap::new(),
            wall_timeout: std::time::Duration::from_secs(30),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let mut client = SandboxedDapClient::spawn_piped_spec(&spec, provider)?;
        let req = client.state_mut().build_threads_request();
        let wire = encode_dap_frame(&req)?;
        client.stdin.write_all(&wire)?;
        client.stdin.flush()?;
        let echoed = read_dap_frame_from_bufread(&mut client.stdout)?;
        assert_eq!(echoed, Some(req));
        drop(client);
        Ok(())
    }

    #[cfg(all(unix, feature = "worker"))]
    #[test]
    fn sandboxed_dap_client_spawn_piped_spec_pinned_tofu_and_blocks_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-dap-pinned-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let real_bin = dir.join("mock-dap-bin");
        let link_bin = dir.join("mock-dap-link");
        let lock_path = dir.join("state").join(srx_sandbox::BIN_LOCKS_FILENAME);
        std::fs::write(&real_bin, b"#!/bin/sh\nexec /bin/cat\n")?;
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755))?;
        symlink(&real_bin, &link_bin)?;

        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([10u8; 16]),
            requested_tier: srx_proto::SandboxTier::Tier3WorktreeOnly,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: dir.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec![link_bin.to_string_lossy().into_owned()],
            clean_env: BTreeMap::new(),
            wall_timeout: std::time::Duration::from_secs(30),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let policy = srx_sandbox::BinLockPolicy {
            tool_id: "dap:mock".to_owned(),
            provenance: srx_sandbox::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        let (mut c1, out1) = SandboxedDapClient::spawn_piped_spec_pinned(
            &spec,
            std::sync::Arc::clone(&provider),
            &lock_path,
            &policy,
            20,
        )?;
        assert!(matches!(out1, srx_sandbox::PinVerifyOutcome::AutoPinned(_)));
        let req = c1.state_mut().build_threads_request();
        let wire = encode_dap_frame(&req)?;
        c1.stdin.write_all(&wire)?;
        c1.stdin.flush()?;
        assert_eq!(read_dap_frame_from_bufread(&mut c1.stdout)?, Some(req));
        drop(c1);

        let (c2, out2) = SandboxedDapClient::spawn_piped_spec_pinned(
            &spec,
            std::sync::Arc::clone(&provider),
            &lock_path,
            &policy,
            21,
        )?;
        assert!(matches!(out2, srx_sandbox::PinVerifyOutcome::Verified(_)));
        drop(c2);

        std::fs::write(&real_bin, b"#!/bin/sh\necho drifted\n")?;
        assert!(
            SandboxedDapClient::spawn_piped_spec_pinned(&spec, provider, &lock_path, &policy, 22,)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(all(unix, feature = "worker"))]
    #[test]
    fn sandboxed_dap_client_drains_scrubbed_stderr_and_records_reap()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        let fake_gh = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([11u8; 16]),
            requested_tier: srx_proto::SandboxTier::Tier3WorktreeOnly,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: std::env::temp_dir().to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                format!("printf 'leak={fake_gh}\\n' >&2; exec /bin/cat"),
            ],
            clean_env: BTreeMap::new(),
            wall_timeout: std::time::Duration::from_secs(30),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let mut client = SandboxedDapClient::spawn_piped_spec(&spec, provider)?;
        let req = client.state_mut().build_threads_request();
        let wire = encode_dap_frame(&req)?;
        client.stdin.write_all(&wire)?;
        client.stdin.flush()?;
        assert_eq!(read_dap_frame_from_bufread(&mut client.stdout)?, Some(req));
        let rec = client.reap_recorded(srx_sandbox::SandboxReapReason::Shutdown)?;
        assert!(rec.peer_id.starts_with("dap:"));
        assert!(rec.pid > 0);
        assert!(rec.reaped_ns >= rec.started_ns);
        assert!(!rec.stderr_tail.contains(&fake_gh));
        assert!(rec.stderr_redacted_count >= 1);
        Ok(())
    }
}
