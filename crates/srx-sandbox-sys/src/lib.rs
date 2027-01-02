#![deny(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Audited OS confinement, capability probe, and `pre_exec` leaf crate for `srx-sandbox`.

mod env;
mod guard;
#[cfg(feature = "keychain")]
pub mod keychain;
mod keyring;
mod memory;
#[cfg(feature = "pqc-compsig")]
pub mod pqc;
mod probe;
mod process;
#[cfg(feature = "proximity-os")]
pub mod proximity;
mod sbpl;
mod signal;
mod wfp;

pub use env::{
    MAX_EXTRA_ENV_ALLOWLIST, MAX_EXTRA_ENV_KEY_BYTES, PROVIDER_API_KEY_ENV, is_blocked_env_key,
    scrub_child_env, scrub_child_env_allowlist, unset_process_env, unset_provider_secrets,
};
pub use guard::{guard_process_group, run_group_guard};
#[cfg(feature = "keychain")]
pub use keychain::{
    InMemoryKeychainStore, KeychainError, KeychainRef, KeychainStore, OsKeychainStore,
};
#[cfg(all(unix, feature = "keychain"))]
pub use keyring::SecretToolStore;
pub use keyring::{parse_os_keyring_ref, read_os_keyring_secret};
pub use memory::{
    MappedWeightFile, PortOwnerVerdict, apply_nocache_hint, available_memory_bytes, current_euid,
    flush_and_drop_page_cache, listener_pid_for_port, listener_uid_for_addr, proc_pidpath,
    total_memory_bytes,
};
pub use probe::{
    HostRadioProbe, HostSandboxProbe, has_active_network_route_or_iface, probe_host_radio_advisory,
    probe_host_sandbox,
};
#[cfg(target_os = "linux")]
pub use probe::{has_active_non_loopback_iface, has_default_ipv4_route, has_default_ipv6_route};
#[cfg(all(target_os = "linux", feature = "jail"))]
pub use process::apply_linux_jail_in_current_process;
#[cfg(target_os = "linux")]
pub use process::fexecve_pinned_fd;
#[cfg(unix)]
pub use process::{CdpPipeChild, spawn_with_cdp_pipes};
pub use process::{
    ChildProcessHandle, JailPlan, open_pinned_executable_nofollow, spawn_confined_process,
    spawn_pinned_executable, terminate_process_group, validate_windows_batch_args,
};
pub use sbpl::{
    SbplConfig, generate_room_b_agent_sbpl_profile, generate_sbpl_profile,
    generate_sbpl_profile_with_deny_reads,
};
pub use signal::{
    arm_interrupt_counter, arm_terminal_restore, disarm_terminal_restore, interrupt_hits,
    last_interrupt_signal, restore_default_interrupt,
};
pub use wfp::{
    AppContainerCapability, WfpAction, WfpAddrScope, WfpFilterRule, WfpLayer, WfpProtocol,
    WindowsEgressConfig, WindowsEgressPolicy, build_windows_egress_policy,
    build_windows_egress_policy_from_plan, render_wfp_audit_summary,
    validate_windows_egress_policy,
};

/// Returns `true` for Unicode BiDi overrides and invisible format/separator/tag characters.
pub(crate) const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Error returned by `srx-sandbox-sys` confinement primitives.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxSysError {
    #[error("sandbox command list is empty")]
    EmptyCommand,
    #[error("unsafe Windows batch argument rejected: {0}")]
    UnsafeBatchArgument(String),
    #[error("confined process spawn failed: {0}")]
    SpawnFailed(String),
    #[error("Linux jail setup failed: {0}")]
    JailFailed(String),
    #[error("platform capability unavailable: {0}")]
    Unsupported(String),
}
