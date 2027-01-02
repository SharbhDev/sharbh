#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Sandbox facade, SSRF guard, `PreviewProxy`, and feature-gated `srx-proxy` / `srx-jail`.

pub mod bin_locks;
pub mod broker;
pub mod byok_guard;
#[cfg(feature = "client-fetch")]
pub mod hub_download;
#[cfg(feature = "proxy")]
pub mod kdf;
pub mod oauth;
#[cfg(feature = "proxy")]
pub mod oauth_refresh;
pub mod observability;
#[cfg(feature = "oci-fetch")]
pub mod oci;
#[cfg(feature = "pqc-tls")]
pub mod pqc_tls;
mod preview;
mod provider;
#[cfg(feature = "proxy")]
pub mod proxy_server;
mod scrub;
mod ssrf;
pub mod tier1;
#[cfg(feature = "client-fetch")]
pub mod tls_dial;
pub mod twin;
mod types;
pub mod updater;

pub use bin_locks::{
    BIN_LOCKS_FILENAME, BIN_LOCKS_SCHEMA_VERSION, BinLockEntry, BinLockPolicy, BinLockStore,
    MAX_BIN_LOCK_BINARY_BYTES, MAX_BIN_LOCK_ENTRIES, MAX_BIN_LOCKS_FILE_BYTES, MAX_TOOL_ID_BYTES,
    PinVerifyOutcome, ToolProvenance, resolve_and_hash_binary, verify_canonical_binary_nofollow,
};
pub use broker::{
    BrokerSecretRef, BrokerSecretResolver, InMemoryBrokerResolver, MAX_BROKER_REF_BYTES,
    MAX_BROKER_SECRET_BYTES, parse_broker_secret_ref,
};
#[cfg(feature = "proxy")]
pub use broker::{ChainedBrokerResolver, KeychainStoreBrokerResolver, OsKeychainBrokerResolver};
pub use byok_guard::{
    ALLOWED_INFERENCE_PATHS, BLOCKED_EXFIL_PREFIXES, ByokRouteDecision, CedarGrantScope,
    CoalescedGateOutcome, CoalescedRegistryGate, MAX_COALESCED_DENIAL_WAITS, RegistryMountDecision,
    SENSITIVE_BYOK_ENV_KEYS, sanitize_tool_child_env, validate_byok_inference_route,
    validate_registry_mount_path,
};
#[cfg(feature = "client-fetch")]
pub use hub_download::{
    BEP52_BLOCK_BYTES, HubDownloadPolicy, HubDownloadResult, HubDownloadTarget, HubFetchResult,
    HubFetchTarget, MAX_MIRROR_CHUNK_BYTES, MAX_MIRROR_REDIRECTS, MAX_MIRROR_RESPONSE_HEADER_BYTES,
    WebSeedBep52Target, bep52_piece_leaves, bep52_piece_pad, compute_bep52_merkle_root_from_pieces,
    compute_bep52_piece_hash, download_hub_artifact, download_hub_artifact_blocking,
    download_verified_webseed, download_verified_weight,
};

pub use oauth::{
    BoundAccessToken, MAX_OAUTH_TOKENS, MAX_RFC9728_METADATA_BYTES, OAuthTokenVault,
    PKCE_METHOD_S256, PkceChallenge, ProtectedResourceMetadata, build_oauth_authorize_url,
    encode_base64url_no_pad, parse_and_validate_rfc9728_metadata, verify_pkce_s256,
};
pub use observability::{
    MAX_STDERR_RING_BYTES, MIN_STDERR_RING_BYTES, SandboxProcessReapRecord, SandboxReapReason,
    StderrDrainHandle, StderrRingBuffer, spawn_stderr_ring_drain,
};
#[cfg(feature = "oci-fetch")]
pub use oci::{
    MAX_OCI_ARTIFACT_BYTES, MAX_OCI_MANIFEST_BYTES, MAX_OCI_REDIRECTS, MAX_OCI_REF_BYTES,
    OciFetchPolicy, OciPinnedReference, OciPulledBlob, ensure_ring_rustls_provider,
    parse_digest_pinned_oci_reference, pull_verified_oci_blob,
};
#[cfg(feature = "pqc-tls")]
pub use pqc_tls::{
    X25519MLKEM768, build_pqc_strict_webpki_client_config, build_pqc_tls13_client_config,
    pqc_ring_provider,
};
pub use preview::{
    LoopbackPreviewProxy, MAX_PREVIEW_ROUTES, PREVIEW_COOKIE_NAME, generate_forward_uuid,
};
pub use provider::{
    LocalSandboxProvider, MAX_SANDBOX_HANDLES, MIN_KDF_MEMORY_KIB, run_doctor_probes,
};
pub use scrub::StreamingSecretScrubber;
#[cfg(unix)]
pub use srx_sandbox_sys::{CdpPipeChild, spawn_with_cdp_pipes};
pub use srx_sandbox_sys::{
    ChildProcessHandle, HostRadioProbe, HostSandboxProbe, JailPlan, MappedWeightFile,
    available_memory_bytes, current_euid, guard_process_group, has_active_network_route_or_iface,
    listener_pid_for_port, probe_host_radio_advisory, probe_host_sandbox, proc_pidpath,
    scrub_child_env, scrub_child_env_allowlist, spawn_confined_process, terminate_process_group,
    total_memory_bytes,
};
pub use ssrf::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_REDIRECTS, IpCidr, RedirectDecision, SsrfPolicy,
    check_ip_allowed, check_ip_with_policy, check_redirect, check_redirect_with_targets,
    check_thunderbolt_mesh_peer_ip, match_pinned_allowlist, parse_and_check_host_ip,
    parse_and_check_host_with_policy, strip_anti_spoof_headers,
};
pub use tier1::{
    AppleContainerSandboxConfig, MAX_PINNED_TIER1_BINARY_BYTES, MandrhRpcSandboxConfig,
    Tier1DispatchRouter, validate_cow_writeback_paths,
};
pub use twin::{
    RuntimeTwinProvider, Tier1RuntimeTwinProvider, TwinInfraError, TwinProviderHandle,
    TwinSnapshotArtifact, TwinSpawnRequest, TwinStepRequest, TwinStepResult,
    format_runtime_twin_lease_path, validate_twin_spawn_request, verify_fork_reseed_barrier,
};
pub use types::*;
pub use updater::{
    DeltaDecompressor, DeltaOp, IdentityDecompressor, MAX_OCPATCH_BUNDLE_BYTES,
    MAX_OCPATCH_BUNDLE_ENTRIES, MAX_OCPATCH_OPS, MAX_OCPATCH_TARGET_BYTES, MAX_PINNED_UPDATER_KEYS,
    OCPATCH_BUNDLE_SCHEMA_VERSION, OCPATCH_SIGNING_DOMAIN, OCPATCH_V1_MAGIC, OcpatchBinaryEntry,
    OcpatchBundleManifest, OcpatchCompression, OcpatchError, OcpatchFetchMode, OcpatchManifest,
    UpdaterPolicy, ZSTD_FRAME_MAGIC, ZstdDeltaDecompressor, apply_ocpatch_bundle_v1,
    apply_ocpatch_v1, apply_ocpatch_v1_with_mode, encode_ocpatch_v1,
    ocpatch_manifest_signing_bytes, sha256_bytes, sign_ocpatch_manifest, validate_ocpatch_bundle,
    verify_ocpatch_manifest, verify_ocpatch_manifest_with_mode,
};
