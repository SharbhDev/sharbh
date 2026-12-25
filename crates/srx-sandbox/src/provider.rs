//! Local `SandboxProvider` facade and `srx doctor` probe runner.

use crate::broker::is_bidi_or_invisible_control;
use crate::{
    BlockExplainCard, DoctorReport, EgressEnforcement, FsMode, LatencyClass, SandboxCapabilities,
    SandboxError, SandboxHandle, SandboxProvider, SandboxSpec,
};
use srx_proto::{EgressTier, SandboxTier};
use srx_sandbox_sys::{
    ChildProcessHandle, HostSandboxProbe, JailPlan, probe_host_sandbox, spawn_confined_process,
    terminate_process_group,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// Minimum `Argon2id` memory cost in KiB (`64 MiB`).
pub const MIN_KDF_MEMORY_KIB: u32 = 65_536;

/// Maximum concurrent active sandbox child handles tracked by [`LocalSandboxProvider`].
pub const MAX_SANDBOX_HANDLES: usize = 256;

const MAX_SANDBOX_RO_MOUNTS: usize = 64;
const MAX_SANDBOX_PATH_BYTES: usize = 4_096;
const MAX_SANDBOX_COMMAND_ARGS: usize = 1_024;
const MAX_SANDBOX_ENV_VARS: usize = 256;

fn is_valid_sandbox_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_SANDBOX_PATH_BYTES
        && path.trim() == path
        && !path.chars().any(is_bidi_or_invisible_control)
        && !Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn is_dangerous_loader_env_key(key: &str) -> bool {
    matches!(
        key.to_ascii_uppercase().as_str(),
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "LD_AUDIT"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "DYLD_FRAMEWORK_PATH"
            | "BASH_ENV"
            | "ENV"
            | "PYTHONSTARTUP"
            | "NODE_OPTIONS"
            | "RUBYOPT"
            | "PERL5OPT"
    )
}

/// Local OS confinement provider backed by `srx-sandbox-sys`.
pub struct LocalSandboxProvider {
    probe: HostSandboxProbe,
    strict_airgap_required: bool,
    handles: Mutex<BTreeMap<String, ChildProcessHandle>>,
}

impl Default for LocalSandboxProvider {
    fn default() -> Self {
        Self::new(false)
    }
}

impl LocalSandboxProvider {
    /// Creates a provider using live host OS probes.
    pub fn new(strict_airgap_required: bool) -> Self {
        Self {
            probe: probe_host_sandbox(),
            strict_airgap_required,
            handles: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates a provider from an explicit probe snapshot (useful for fault-injection tests).
    pub fn from_probe(probe: HostSandboxProbe, strict_airgap_required: bool) -> Self {
        Self {
            probe,
            strict_airgap_required,
            handles: Mutex::new(BTreeMap::new()),
        }
    }

    /// Builds a three-line `BlockExplainCard` for sandbox or policy denials.
    pub fn explain_block(summary: &str, reason: &str, remediation: &str) -> BlockExplainCard {
        BlockExplainCard {
            summary: summary.to_owned(),
            reason: reason.to_owned(),
            remediation: remediation.to_owned(),
        }
    }

    /// Waits for a spawned child process and returns its exit code.
    pub fn wait_child(&self, handle: &SandboxHandle) -> Result<i32, SandboxError> {
        let mut child = {
            let mut guard = self
                .handles
                .lock()
                .map_err(|_| SandboxError::HelperSpawnFailed("handle map lock poisoned".into()))?;
            guard.remove(&handle.instance_id)
        };
        if let Some(ref mut proc_handle) = child {
            proc_handle
                .wait()
                .map_err(|e| SandboxError::HelperSpawnFailed(e.to_string()))
        } else {
            Err(SandboxError::HelperSpawnFailed(format!(
                "unknown sandbox handle: {}",
                handle.instance_id
            )))
        }
    }

    /// Runs non-destructive host diagnostics for `srx doctor`.
    pub fn doctor_report(&self) -> DoctorReport {
        let caps = self.probe_capabilities();
        let mut notes = self.probe.notes.clone();
        let wasm_bin = locate_srx_wasm_bin();
        let ptc_wasm_available = wasm_bin.is_some();
        let ptc_self_test_ok = wasm_bin.is_some_and(|bin| {
            std::process::Command::new(bin)
                .arg("--self-test")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        let ptc_jail_plan_ok = self.probe.has_seatbelt
            || self.probe.landlock_abi.is_some()
            || self.probe.has_bwrap
            || self.probe.windows_job_objects;
        if !ptc_wasm_available {
            notes
                .push("srx-wasm binary not found; PTC execute_code degrades to ptc=off".to_owned());
        } else if !ptc_self_test_ok {
            notes.push("srx-wasm --self-test failed".to_owned());
        }
        let sandbox = format!(
            "{} ({:?}, {:?})",
            caps.backend_id, caps.tier, caps.egress_enforcement
        );
        DoctorReport {
            os: self.probe.os.clone(),
            arch: self.probe.arch.clone(),
            kernel_version: self.probe.kernel_version.clone(),
            backend_id: caps.backend_id,
            recommended_tier: caps.tier,
            egress_enforcement: caps.egress_enforcement,
            can_enforce_airgap_alone: caps.can_enforce_airgap_alone,
            same_uid_ptrace_isolated: caps.same_uid_ptrace_isolated,
            has_kvm: self.probe.has_kvm,
            landlock_abi: self.probe.landlock_abi,
            has_bwrap: self.probe.has_bwrap,
            has_seatbelt: self.probe.has_seatbelt,
            has_apple_container: self.probe.has_apple_container,
            windows_job_objects: self.probe.windows_job_objects,
            cedar_schema_valid: srx_policy::CedarPolicyEngine::new([0u8; 32]).is_ok(),
            kdf_min_memory_kib: MIN_KDF_MEMORY_KIB,
            ptc_wasm_available,
            ptc_self_test_ok,
            ptc_jail_plan_ok,
            sandbox,
            secrets_vault: "host-proxy-injected (zero ambient secrets)".to_owned(),
            ui_renderer: "gpui-0.3 (native desktop)".to_owned(),
            sync_mode: srx_proto::SyncModeKind::LocalSolo,
            certification: crate::CertificationBadge::SoftwareOracle,
            notes,
        }
    }
}

fn locate_srx_wasm_bin() -> Option<std::path::PathBuf> {
    srx_sys::resolve_helper_bin("srx-wasm")
}

#[cfg(test)]
fn locate_srx_wasm_bin_from(
    exe_path: Option<&std::path::Path>,
    libexec_override: Option<&std::path::Path>,
    path_var: Option<&std::ffi::OsStr>,
) -> Option<std::path::PathBuf> {
    srx_sys::resolve_helper_bin_from("srx-wasm", exe_path, libexec_override, path_var)
}

impl SandboxProvider for LocalSandboxProvider {
    fn probe_capabilities(&self) -> SandboxCapabilities {
        // `LocalSandboxProvider::spawn()` only executes local OS sandboxes or worktree-only fallback.
        // Never advertise `Tier1MicroVm` or `Strict` without an executable Tier-1 driver.
        let (backend_id, tier, egress_enforcement, fs_mode, max_latency_class) =
            if self.probe.landlock_abi.is_some_and(|v| v >= 4) || self.probe.has_bwrap {
                (
                    "linux-landlock-seccomp".to_owned(),
                    SandboxTier::Tier2OsSandbox,
                    EgressEnforcement::Strict,
                    FsMode::ImmutableRootRwWorktree,
                    LatencyClass::TenToHundredMs,
                )
            } else if self.probe.landlock_abi.is_some() {
                (
                    "linux-landlock-legacy".to_owned(),
                    SandboxTier::Tier2OsSandbox,
                    EgressEnforcement::BestEffort,
                    FsMode::ImmutableRootRwWorktree,
                    LatencyClass::TenToHundredMs,
                )
            } else if self.probe.has_seatbelt {
                (
                    "macos-seatbelt".to_owned(),
                    SandboxTier::Tier2OsSandbox,
                    EgressEnforcement::BestEffort,
                    FsMode::ImmutableRootRwWorktree,
                    LatencyClass::TenToHundredMs,
                )
            } else if self.probe.windows_job_objects {
                (
                    "windows-job-object".to_owned(),
                    SandboxTier::Tier2OsSandbox,
                    EgressEnforcement::BestEffort,
                    FsMode::ImmutableRootRwWorktree,
                    LatencyClass::TenToHundredMs,
                )
            } else {
                (
                    "worktree-only".to_owned(),
                    SandboxTier::Tier3WorktreeOnly,
                    EgressEnforcement::None,
                    FsMode::WorktreeOnly,
                    LatencyClass::SubMillisecond,
                )
            };

        let backend_kind = if tier == SandboxTier::Tier3WorktreeOnly {
            crate::SandboxBackendKind::WorktreeOnly
        } else {
            crate::SandboxBackendKind::LocalOs
        };
        SandboxCapabilities {
            backend_id,
            tier,
            target_os_arch: format!("{}-{}", self.probe.os, self.probe.arch),
            supports_suspend_resume: false,
            egress_enforcement,
            fs_mode,
            max_latency_class,
            can_enforce_airgap_alone: self.probe.can_enforce_airgap_alone,
            same_uid_ptrace_isolated: self.probe.same_uid_ptrace_isolated,
            memory_fork_verified: false,
            backend_kind,
        }
    }

    fn spawn(&self, spec: &SandboxSpec) -> Result<SandboxHandle, SandboxError> {
        let (handle, _child) = self.spawn_internal(spec, false)?;
        Ok(handle)
    }

    fn suspend(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Err(SandboxError::PlatformMismatch {
            required: "Tier1MicroVm".to_owned(),
            actual: "local-process".to_owned(),
        })
    }

    fn resume(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
        Err(SandboxError::PlatformMismatch {
            required: "Tier1MicroVm".to_owned(),
            actual: "local-process".to_owned(),
        })
    }

    fn terminate_tree(&self, handle: &SandboxHandle) -> Result<(), SandboxError> {
        self.terminate_tree_with_grace(handle, Duration::from_millis(200))
    }
}

impl LocalSandboxProvider {
    /// Spawns a confined child process with piped `stdin`/`stdout`/`stderr` (`ADR-0035`).
    pub fn spawn_piped(
        &self,
        spec: &SandboxSpec,
    ) -> Result<crate::PipedSandboxChild, SandboxError> {
        let (handle, pipes) = self.spawn_internal(spec, true)?;
        let Some((pid, stdin, stdout, stderr)) = pipes else {
            let _ = self.terminate_tree(&handle);
            return Err(SandboxError::HelperSpawnFailed(
                "piped sandbox child missing stdio handles".to_owned(),
            ));
        };
        Ok(crate::PipedSandboxChild {
            handle,
            pid,
            stdin,
            stdout,
            stderr,
        })
    }

    /// Verifies `spec.command[0]` against `bin-locks.toml` (or TOFU auto-pins eligible operator-local
    /// read-only air-gapped tools), then spawns the canonical path via [`Self::spawn_piped`].
    pub fn spawn_piped_pinned(
        &self,
        spec: &SandboxSpec,
        lock_path: &std::path::Path,
        policy: &crate::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(crate::PipedSandboxChild, crate::PinVerifyOutcome), SandboxError> {
        let Some(candidate) = spec.command.first().filter(|c| !c.is_empty()) else {
            return Err(SandboxError::PolicyDenied(
                "sandbox command must be non-empty".to_owned(),
            ));
        };
        let mut store = crate::BinLockStore::load(lock_path)?;
        let outcome = store.resolve_or_verify(policy, std::path::Path::new(candidate), now_secs)?;
        if matches!(outcome, crate::PinVerifyOutcome::AutoPinned(_)) {
            store.save(lock_path)?;
        }
        let canonical = outcome
            .entry()
            .canonical_path
            .to_str()
            .ok_or_else(|| {
                SandboxError::PolicyDenied("canonical binary path must be valid UTF-8".to_owned())
            })?
            .to_owned();
        let mut pinned_spec = spec.clone();
        pinned_spec.command[0] = canonical;
        let child = self.spawn_piped(&pinned_spec)?;
        Ok((child, outcome))
    }

    #[allow(clippy::type_complexity)]
    fn spawn_internal(
        &self,
        spec: &SandboxSpec,
        stdio_piped: bool,
    ) -> Result<
        (
            SandboxHandle,
            Option<(
                u32,
                std::process::ChildStdin,
                std::process::ChildStdout,
                std::process::ChildStderr,
            )>,
        ),
        SandboxError,
    > {
        if spec.command.is_empty()
            || spec.command.len() > MAX_SANDBOX_COMMAND_ARGS
            || spec.command[0].is_empty()
            || spec.command[0].len() > MAX_SANDBOX_PATH_BYTES
            || spec.command[0].trim() != spec.command[0]
            || spec.command[0].chars().any(is_bidi_or_invisible_control)
            || spec.command.iter().any(|arg| arg.contains('\0'))
        {
            return Err(SandboxError::PolicyDenied(
                "invalid sandbox command or arguments".to_owned(),
            ));
        }
        if !is_valid_sandbox_path(&spec.worktree_root) {
            return Err(SandboxError::PolicyDenied(
                "invalid sandbox worktree_root path".to_owned(),
            ));
        }
        if spec.read_only_mounts.len() > MAX_SANDBOX_RO_MOUNTS {
            return Err(SandboxError::PolicyDenied(format!(
                "sandbox read_only_mounts exceeds cap ({MAX_SANDBOX_RO_MOUNTS})"
            )));
        }
        for mount in &spec.read_only_mounts {
            if !is_valid_sandbox_path(mount) {
                return Err(SandboxError::PolicyDenied(
                    "invalid sandbox read_only_mount path".to_owned(),
                ));
            }
        }
        if spec.clean_env.len() > MAX_SANDBOX_ENV_VARS {
            return Err(SandboxError::PolicyDenied(format!(
                "sandbox clean_env exceeds cap ({MAX_SANDBOX_ENV_VARS})"
            )));
        }
        for (k, v) in &spec.clean_env {
            if k.is_empty()
                || k.trim() != k
                || k.contains('=')
                || k.chars().any(is_bidi_or_invisible_control)
                || v.contains('\0')
                || is_dangerous_loader_env_key(k)
            {
                return Err(SandboxError::PolicyDenied(
                    "invalid or forbidden sandbox environment variable".to_owned(),
                ));
            }
        }
        let allow_loopback_port = match spec.proxy_listen_addr.as_deref() {
            Some(raw) => {
                let addr =
                    raw.parse::<std::net::SocketAddr>()
                        .map_err(|_| SandboxError::SsrfBlocked {
                            target_ip: raw.to_owned(),
                            rule: "proxy_listen_must_be_loopback".to_owned(),
                        })?;
                if !addr.ip().is_loopback() || addr.port() == 0 {
                    return Err(SandboxError::SsrfBlocked {
                        target_ip: raw.to_owned(),
                        rule: "proxy_listen_must_be_loopback".to_owned(),
                    });
                }
                Some(addr.port())
            }
            None => None,
        };
        {
            let guard = self
                .handles
                .lock()
                .map_err(|_| SandboxError::HelperSpawnFailed("handle map lock poisoned".into()))?;
            if guard.len() >= MAX_SANDBOX_HANDLES {
                return Err(SandboxError::PolicyDenied(format!(
                    "sandbox handle cap ({MAX_SANDBOX_HANDLES}) reached"
                )));
            }
        }

        let caps = self.probe_capabilities();
        if spec.requested_tier == SandboxTier::Tier1MicroVm {
            return Err(SandboxError::PlatformMismatch {
                required: "Tier1MicroVm".to_owned(),
                actual: "local-process".to_owned(),
            });
        }
        if spec.egress_tier == EgressTier::AirgapLocal
            && self.strict_airgap_required
            && !caps.can_enforce_airgap_alone
        {
            return Err(SandboxError::InsufficientAirgap {
                backend: caps.backend_id,
                reason: "Host backend cannot enforce strict AirgapLocal alone.".to_owned(),
            });
        }
        if spec.requested_tier == SandboxTier::Tier2OsSandbox
            && self.probe.os == "macos"
            && !self.probe.has_seatbelt
            && !self.probe.has_apple_container
        {
            return Err(SandboxError::SeatbeltUnavailable);
        }

        let mut ro_mounts = spec.read_only_mounts.clone();
        let plan_dir = Path::new(&spec.worktree_root)
            .join("plan")
            .to_string_lossy()
            .into_owned();
        if !ro_mounts.contains(&plan_dir) {
            ro_mounts.push(plan_dir);
        }

        let plan = JailPlan {
            worktree_root: spec.worktree_root.clone(),
            read_only_mounts: ro_mounts,
            writable_dirs: spec.writable_dirs.clone(),
            command: spec.command.clone(),
            clean_env: spec.clean_env.clone(),
            deny_network: spec.egress_tier == EgressTier::AirgapLocal,
            allow_loopback_port,
            allow_loopback_bind: false,
            allow_network_bind: false,
            allow_network_inbound: false,
            allow_udp: false,
            allow_unix_socket_dir: spec.allow_unix_socket_dir.clone(),
            allow_metal: false,
            metal_cache_dir: None,
            restrict_socket_umask: false,
            stdio_piped,
            use_seatbelt_if_available: spec.requested_tier != SandboxTier::Tier3WorktreeOnly,
            inherit_handles: spec.inherit_handles.clone(),
            allow_debugger: spec.allow_debugger,
        };

        let mut child = spawn_confined_process(&plan)
            .map_err(|e| SandboxError::HelperSpawnFailed(e.to_string()))?;
        let pid = child.pid;
        let pipes = if stdio_piped {
            match (child.take_stdin(), child.take_stdout(), child.take_stderr()) {
                (Some(stdin), Some(stdout), Some(stderr)) => Some((pid, stdin, stdout, stderr)),
                _ => {
                    let _ = terminate_process_group(&mut child, Duration::from_millis(50));
                    return Err(SandboxError::HelperSpawnFailed(
                        "confined child failed to expose stdio pipes".to_owned(),
                    ));
                }
            }
        } else {
            None
        };
        let instance_id = format!("sbx-{pid}");
        let microvm_detected_but_unwired = self.probe.has_kvm || self.probe.has_apple_container;
        let actual_tier = if spec.requested_tier == SandboxTier::Tier3WorktreeOnly {
            SandboxTier::Tier3WorktreeOnly
        } else {
            caps.tier
        };
        let residual_risk_note = if actual_tier == SandboxTier::Tier3WorktreeOnly
            || caps.egress_enforcement != EgressEnforcement::Strict
            || microvm_detected_but_unwired
        {
            let suffix = if microvm_detected_but_unwired {
                "; microvm_backend=unavailable"
            } else {
                ""
            };
            Some(format!(
                "egress_enforcement={:?}; same_uid_ptrace_isolated={}{suffix}",
                caps.egress_enforcement, caps.same_uid_ptrace_isolated
            ))
        } else {
            None
        };

        let mut guard = self
            .handles
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("handle map lock poisoned".into()))?;
        guard.insert(instance_id.clone(), child);

        Ok((
            SandboxHandle {
                instance_id,
                tier_used: actual_tier,
                residual_risk_note,
            },
            pipes,
        ))
    }

    /// Terminates a spawned process tree with an explicit `SIGTERM` grace duration.
    pub fn terminate_tree_with_grace(
        &self,
        handle: &SandboxHandle,
        grace: Duration,
    ) -> Result<(), SandboxError> {
        let mut child = {
            let mut guard = self
                .handles
                .lock()
                .map_err(|_| SandboxError::HelperSpawnFailed("handle map lock poisoned".into()))?;
            guard.remove(&handle.instance_id)
        };
        if let Some(ref mut proc_handle) = child {
            terminate_process_group(proc_handle, grace)
                .map_err(|e| SandboxError::HelperSpawnFailed(e.to_string()))?;
        }
        Ok(())
    }
}

/// Convenience helper for `srx doctor` and `srxd`.
pub fn run_doctor_probes() -> DoctorReport {
    LocalSandboxProvider::default().doctor_report()
}

#[cfg(test)]
mod piped_tests {
    use super::*;
    use srx_proto::SessionId;
    #[cfg(unix)]
    use std::io::{Read, Write};

    #[cfg(unix)]
    #[test]
    fn spawn_piped_exchanges_stdio_and_terminates_cleanly() {
        let tmp = std::env::temp_dir().join(format!("srx-spawn-piped-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let provider = LocalSandboxProvider::new(false);
        let spec = SandboxSpec {
            session_id: srx_proto::SessionId([0x11; 16]),
            requested_tier: SandboxTier::Tier3WorktreeOnly,
            egress_tier: EgressTier::AirgapLocal,
            worktree_root: tmp.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec!["/bin/cat".to_owned()],
            clean_env: std::collections::BTreeMap::new(),
            wall_timeout: Duration::from_secs(5),
            memory_limit_bytes: 64 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 16,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let mut child = provider
            .spawn_piped(&spec)
            .unwrap_or_else(|e| panic!("spawn_piped failed: {e}"));
        let res = (|| -> std::io::Result<String> {
            child.stdin.write_all(b"hello-piped\n")?;
            child.stdin.flush()?;
            drop(child.stdin);
            let mut out = String::new();
            child.stdout.read_to_string(&mut out)?;
            Ok(out)
        })();
        let _ = provider.terminate_tree(&child.handle);
        let _ = std::fs::remove_dir_all(&tmp);
        let out = res.unwrap_or_else(|e| panic!("pipe io failed: {e}"));
        assert_eq!(out, "hello-piped\n");
    }

    #[cfg(unix)]
    #[test]
    fn locate_srx_wasm_resolves_libexec_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let base =
            std::env::temp_dir().join(format!("srx-sandbox-wasm-libexec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bin_dir = base.join("bin");
        let libexec_dir = base.join("libexec/sharbh");
        let _ = std::fs::create_dir_all(&bin_dir);
        let _ = std::fs::create_dir_all(&libexec_dir);

        let bin_srx = bin_dir.join("srx");
        let helper = libexec_dir.join("srx-wasm");
        std::fs::write(&bin_srx, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write bin/srx: {e}"));
        std::fs::write(&helper, b"#!/bin/sh\n")
            .unwrap_or_else(|e| panic!("write libexec helper: {e}"));
        std::fs::set_permissions(&bin_srx, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod bin/srx: {e}"));
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod helper: {e}"));

        let resolved = locate_srx_wasm_bin_from(Some(&bin_srx), None, None);
        let expected = std::fs::canonicalize(&helper).unwrap_or_else(|_| helper.clone());
        assert_eq!(resolved.as_deref(), Some(expected.as_path()));

        // Symlinked helper must fail closed.
        let real_target = base.join("real-wasm");
        std::fs::write(&real_target, b"#!/bin/sh\n")
            .unwrap_or_else(|e| panic!("write real target: {e}"));
        std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod real target: {e}"));
        let _ = std::fs::remove_file(&helper);
        std::os::unix::fs::symlink(&real_target, &helper)
            .unwrap_or_else(|e| panic!("symlink helper: {e}"));
        assert!(locate_srx_wasm_bin_from(Some(&bin_srx), None, None).is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_piped_pinned_tofu_auto_pins_and_blocks_drift_and_repo() -> Result<(), String> {
        use std::io::Read;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp =
            std::env::temp_dir().join(format!("srx-spawn-pinned-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| format!("mkdir tmp: {e}"))?;
        let real_bin = tmp.join("tool-real.sh");
        let link_bin = tmp.join("tool-link.sh");
        let lock_path = tmp.join("state").join(crate::BIN_LOCKS_FILENAME);
        std::fs::write(&real_bin, b"#!/bin/sh\nprintf 'pinned-ok\\n'\n")
            .map_err(|e| format!("write real_bin: {e}"))?;
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod real_bin: {e}"))?;
        symlink(&real_bin, &link_bin).map_err(|e| format!("symlink: {e}"))?;

        let provider = LocalSandboxProvider::new(false);
        let make_spec = |cmd: &std::path::Path| SandboxSpec {
            session_id: srx_proto::SessionId([0x22; 16]),
            requested_tier: SandboxTier::Tier3WorktreeOnly,
            egress_tier: EgressTier::AirgapLocal,
            worktree_root: tmp.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec![cmd.to_string_lossy().into_owned()],
            clean_env: std::collections::BTreeMap::new(),
            wall_timeout: Duration::from_secs(5),
            memory_limit_bytes: 64 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 16,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };

        let repo_policy = crate::BinLockPolicy {
            tool_id: "repo:tool".to_owned(),
            provenance: crate::ToolProvenance::RepoDeclared,
            read_only: true,
            egress_tier: EgressTier::AirgapLocal,
        };
        assert!(
            provider
                .spawn_piped_pinned(&make_spec(&link_bin), &lock_path, &repo_policy, 100)
                .is_err(),
            "repo-declared tool must fail closed before spawn"
        );

        let local_policy = crate::BinLockPolicy {
            tool_id: "lsp:tool".to_owned(),
            provenance: crate::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: EgressTier::AirgapLocal,
        };
        let (mut child1, outcome1) = provider
            .spawn_piped_pinned(&make_spec(&link_bin), &lock_path, &local_policy, 101)
            .map_err(|e| format!("first spawn_piped_pinned failed: {e}"))?;
        assert!(matches!(outcome1, crate::PinVerifyOutcome::AutoPinned(_)));
        let mut out1 = String::new();
        let read_res1 = child1.stdout.read_to_string(&mut out1);
        let _ = provider.terminate_tree(&child1.handle);
        read_res1.map_err(|e| format!("read child1 stdout: {e}"))?;
        assert_eq!(out1, "pinned-ok\n");

        let mode = std::fs::symlink_metadata(&lock_path)
            .map_err(|e| format!("stat lock_path: {e}"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let (child2, outcome2) = provider
            .spawn_piped_pinned(&make_spec(&link_bin), &lock_path, &local_policy, 102)
            .map_err(|e| format!("second spawn_piped_pinned failed: {e}"))?;
        assert!(matches!(outcome2, crate::PinVerifyOutcome::Verified(_)));
        let _ = provider.terminate_tree(&child2.handle);

        std::fs::write(&real_bin, b"#!/bin/sh\nprintf 'drifted\\n'\n")
            .map_err(|e| format!("overwrite real_bin: {e}"))?;
        let drift_err = provider
            .spawn_piped_pinned(&make_spec(&link_bin), &lock_path, &local_policy, 103)
            .err()
            .ok_or_else(|| "expected drift error".to_owned())?;
        assert!(
            drift_err.to_string().contains("drift"),
            "unexpected drift error: {drift_err}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    fn sample_spec() -> SandboxSpec {
        SandboxSpec {
            session_id: SessionId([1u8; 16]),
            requested_tier: SandboxTier::Tier3WorktreeOnly,
            egress_tier: EgressTier::AirgapLocal,
            worktree_root: ".".to_owned(),
            read_only_mounts: Vec::new(),
            command: vec!["echo".to_owned(), "ok".to_owned()],
            clean_env: BTreeMap::new(),
            wall_timeout: Duration::from_secs(5),
            memory_limit_bytes: 64 * 1024 * 1024,
            cpu_quota_percent: 50,
            max_pids: 16,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        }
    }

    #[test]
    fn provider_spawn_rejects_parent_traversal_nul_args_and_loader_env_injection() {
        let provider = LocalSandboxProvider::new(false);

        let mut bad_wt = sample_spec();
        bad_wt.worktree_root = "../escape".to_owned();
        assert!(provider.spawn(&bad_wt).is_err());

        let mut bad_arg = sample_spec();
        bad_arg.command.push("a\0b".to_owned());
        assert!(provider.spawn(&bad_arg).is_err());

        let mut bad_env = sample_spec();
        bad_env
            .clean_env
            .insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
        assert!(provider.spawn(&bad_env).is_err());

        let mut bad_dyld = sample_spec();
        bad_dyld.clean_env.insert(
            "dyld_insert_libraries".to_owned(),
            "/tmp/evil.dylib".to_owned(),
        );
        assert!(provider.spawn(&bad_dyld).is_err());
    }
}
