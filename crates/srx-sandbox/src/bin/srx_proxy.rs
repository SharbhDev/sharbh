#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Isolated `srx-proxy` helper binary (`ScopedReverseProxy`, `OptInLocalCaMitm`, and `Argon2id` KDF).

use serde::Deserialize;
use srx_proto::EgressTier;
use srx_sandbox::kdf::{MIN_KDF_ITERATIONS, MIN_KDF_PARALLELISM, derive_sync};
use srx_sandbox::oauth_refresh::{
    OAUTH_TOKEN_ENDPOINT_ALLOWLIST, OAuthRefreshError, OAuthRefreshRequest,
    refresh_oauth_tokens_exclusive,
};
use srx_sandbox::proxy_server::{
    ProxyRunConfig, build_rustls_client_config, decode_hex_32, run_proxy_with_options,
};
use srx_sandbox::{
    BrokerSecretResolver, ChainedBrokerResolver, HubDownloadPolicy, HubDownloadTarget,
    HubFetchTarget, InMemoryBrokerResolver, MAX_MIRROR_REDIRECTS, MIN_KDF_MEMORY_KIB,
    OsKeychainBrokerResolver, PinnedAllowRule, WebSeedBep52Target, download_hub_artifact,
    download_verified_webseed, download_verified_weight,
};
use srx_sandbox_sys::keychain::MAX_KEYCHAIN_SECRET_BYTES;
use srx_sandbox_sys::{KeychainRef, KeychainStore, OsKeychainStore};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use zeroize::Zeroizing;

const MAX_PROXY_CONFIG_BYTES: usize = 256 * 1024;
const MAX_BROKER_STDIN_BYTES: usize = 64 * 1024;
const MAX_REFRESH_REQUEST_BYTES: u64 = 4 * 1024;

use srx_proto::is_invisible_or_control as is_bidi_or_invisible_control;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn print_help() {
    println!("srx-proxy - Isolated loopback reverse proxy, Hub fetcher, and Argon2id KDF helper");
    println!();
    println!("USAGE:");
    println!(
        "  srx-proxy --receipt-pubkey-hex <64-hex> --config-json <path> [--broker-stdin-json] [--pqc-strict-tls]"
    );
    println!("  srx-proxy --hub-fetch-json <path> [--pqc-strict-tls]");
    #[cfg(feature = "oci-fetch")]
    println!("  srx-proxy --oci-pull-json <path> [--pqc-strict-tls]");
    println!("  srx-proxy --kdf-helper");
    println!("  srx-proxy --oauth-refresh-stdin");
    println!("  srx-proxy --keychain-set <keychain://service/account>");
    println!("  srx-proxy --keychain-delete <keychain://service/account>");
    println!("  srx-proxy --version");
    println!("  srx-proxy --help");
}

enum ProxyMode {
    Help,
    Version,
    KdfHelper,
    OAuthRefresh,
    KeychainSet {
        uri: String,
    },
    KeychainDelete {
        uri: String,
    },
    HubFetch {
        spec_path: String,
        pqc_strict_tls: bool,
    },
    #[cfg(feature = "oci-fetch")]
    OciPull {
        spec_path: String,
        pqc_strict_tls: bool,
    },
    Serve {
        pubkey_hex: String,
        config_path: String,
        broker_stdin_json: bool,
        pqc_strict_tls: bool,
    },
}

fn parse_proxy_args(args: &[String]) -> Result<ProxyMode, String> {
    if args.iter().any(|a| a == "--oauth-refresh-stdin") {
        if args.len() != 1 {
            return Err("--oauth-refresh-stdin must be invoked alone".to_owned());
        }
        return Ok(ProxyMode::OAuthRefresh);
    }
    let mut help = false;
    let mut version = false;
    let mut kdf_helper = false;
    let mut keychain_set: Option<String> = None;
    let mut keychain_delete: Option<String> = None;
    let mut hub_fetch_path: Option<String> = None;
    #[cfg(feature = "oci-fetch")]
    let mut oci_pull_path: Option<String> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut config_path: Option<String> = None;
    let mut broker_stdin_json = false;
    let mut pqc_strict_tls = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                help = true;
                i += 1;
            }
            "-V" | "--version" => {
                version = true;
                i += 1;
            }
            "--kdf-helper" => {
                kdf_helper = true;
                i += 1;
            }
            "--keychain-set" => {
                if keychain_set.is_some() {
                    return Err("duplicate flag: --keychain-set".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --keychain-set".to_owned());
                };
                keychain_set = Some(val.clone());
                i += 2;
            }
            "--keychain-delete" => {
                if keychain_delete.is_some() {
                    return Err("duplicate flag: --keychain-delete".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --keychain-delete".to_owned());
                };
                keychain_delete = Some(val.clone());
                i += 2;
            }
            "--hub-fetch-json" => {
                if hub_fetch_path.is_some() {
                    return Err("duplicate flag: --hub-fetch-json".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --hub-fetch-json".to_owned());
                };
                hub_fetch_path = Some(val.clone());
                i += 2;
            }
            #[cfg(feature = "oci-fetch")]
            "--oci-pull-json" => {
                if oci_pull_path.is_some() {
                    return Err("duplicate flag: --oci-pull-json".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --oci-pull-json".to_owned());
                };
                oci_pull_path = Some(val.clone());
                i += 2;
            }
            "--receipt-pubkey-hex" => {
                if pubkey_hex.is_some() {
                    return Err("duplicate flag: --receipt-pubkey-hex".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --receipt-pubkey-hex".to_owned());
                };
                pubkey_hex = Some(val.clone());
                i += 2;
            }
            "--config-json" => {
                if config_path.is_some() {
                    return Err("duplicate flag: --config-json".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --config-json".to_owned());
                };
                config_path = Some(val.clone());
                i += 2;
            }
            "--broker-stdin-json" => {
                if broker_stdin_json {
                    return Err("duplicate flag: --broker-stdin-json".to_owned());
                }
                broker_stdin_json = true;
                i += 1;
            }
            "--pqc-strict-tls" => {
                if pqc_strict_tls {
                    return Err("duplicate flag: --pqc-strict-tls".to_owned());
                }
                pqc_strict_tls = true;
                i += 1;
            }
            other => {
                return Err(format!("unknown flag '{other}'"));
            }
        }
    }

    if help {
        return Ok(ProxyMode::Help);
    }
    if version {
        return Ok(ProxyMode::Version);
    }
    #[cfg(feature = "oci-fetch")]
    if kdf_helper && oci_pull_path.is_some() {
        return Err("--kdf-helper cannot be combined with --oci-pull-json".to_owned());
    }
    if kdf_helper {
        if pubkey_hex.is_some()
            || config_path.is_some()
            || hub_fetch_path.is_some()
            || keychain_set.is_some()
            || keychain_delete.is_some()
            || broker_stdin_json
            || pqc_strict_tls
        {
            return Err(
                "--kdf-helper cannot be combined with --receipt-pubkey-hex, --config-json, --broker-stdin-json, --hub-fetch-json, --keychain-set, --keychain-delete, or --pqc-strict-tls"
                    .to_owned(),
            );
        }
        return Ok(ProxyMode::KdfHelper);
    }
    if keychain_set.is_some() && keychain_delete.is_some() {
        return Err("--keychain-set cannot be combined with --keychain-delete".to_owned());
    }
    if let Some(uri) = keychain_set {
        if pubkey_hex.is_some()
            || config_path.is_some()
            || hub_fetch_path.is_some()
            || broker_stdin_json
            || pqc_strict_tls
        {
            return Err("--keychain-set must be invoked alone".to_owned());
        }
        return Ok(ProxyMode::KeychainSet { uri });
    }
    if let Some(uri) = keychain_delete {
        if pubkey_hex.is_some()
            || config_path.is_some()
            || hub_fetch_path.is_some()
            || broker_stdin_json
            || pqc_strict_tls
        {
            return Err("--keychain-delete must be invoked alone".to_owned());
        }
        return Ok(ProxyMode::KeychainDelete { uri });
    }
    #[cfg(feature = "oci-fetch")]
    if hub_fetch_path.is_some() && oci_pull_path.is_some() {
        return Err("--hub-fetch-json cannot be combined with --oci-pull-json".to_owned());
    }
    if let Some(spec_path) = hub_fetch_path {
        if pubkey_hex.is_some() || config_path.is_some() || broker_stdin_json {
            return Err(
                "--hub-fetch-json cannot be combined with --receipt-pubkey-hex, --config-json, or --broker-stdin-json"
                    .to_owned(),
            );
        }
        return Ok(ProxyMode::HubFetch {
            spec_path,
            pqc_strict_tls,
        });
    }
    #[cfg(feature = "oci-fetch")]
    if let Some(spec_path) = oci_pull_path {
        if pubkey_hex.is_some() || config_path.is_some() || broker_stdin_json {
            return Err(
                "--oci-pull-json cannot be combined with --receipt-pubkey-hex, --config-json, or --broker-stdin-json"
                    .to_owned(),
            );
        }
        return Ok(ProxyMode::OciPull {
            spec_path,
            pqc_strict_tls,
        });
    }
    let Some(pubkey_hex) = pubkey_hex else {
        return Err("missing required --receipt-pubkey-hex <64-hex>".to_owned());
    };
    let Some(config_path) = config_path else {
        return Err("missing required --config-json <path>".to_owned());
    };
    Ok(ProxyMode::Serve {
        pubkey_hex,
        config_path,
        broker_stdin_json,
        pqc_strict_tls,
    })
}

fn read_bounded_regular_config(path: &str, flag_name: &str) -> Result<String, String> {
    if path.is_empty()
        || path.chars().any(is_bidi_or_invisible_control)
        || Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("invalid {flag_name} path"));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat {flag_name} '{path}': {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{flag_name} '{path}' must be a regular non-symlink file"
        ));
    }
    if meta.len() > MAX_PROXY_CONFIG_BYTES as u64 {
        return Err(format!(
            "{flag_name} '{path}' exceeds {MAX_PROXY_CONFIG_BYTES} byte limit"
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open {flag_name} '{path}': {e}"))?;
    let open_meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect {flag_name} '{path}': {e}"))?;
    if !open_meta.file_type().is_file() {
        return Err(format!(
            "{flag_name} '{path}' must be a regular non-symlink file"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != meta.dev() || open_meta.ino() != meta.ino() {
            return Err(format!(
                "{flag_name} '{path}' changed during open (TOCTOU detected)"
            ));
        }
    }
    if open_meta.len() > MAX_PROXY_CONFIG_BYTES as u64 {
        return Err(format!(
            "{flag_name} '{path}' exceeds {MAX_PROXY_CONFIG_BYTES} byte limit"
        ));
    }
    let mut buf = Vec::new();
    let cap = (MAX_PROXY_CONFIG_BYTES as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {flag_name} '{path}': {e}"))?;
    if buf.len() > MAX_PROXY_CONFIG_BYTES {
        return Err(format!(
            "{flag_name} '{path}' exceeds {MAX_PROXY_CONFIG_BYTES} byte limit"
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("{flag_name} '{path}' contains invalid UTF-8: {e}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum HubFetchMode {
    Artifact,
    Weight,
    Webseed,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HubEgressTierArg {
    #[default]
    AirgapLocal,
    LanVpnMesh,
    InternetRelay,
}

impl From<HubEgressTierArg> for EgressTier {
    fn from(value: HubEgressTierArg) -> Self {
        match value {
            HubEgressTierArg::AirgapLocal => EgressTier::AirgapLocal,
            HubEgressTierArg::LanVpnMesh => EgressTier::LanVpnMesh,
            HubEgressTierArg::InternetRelay => EgressTier::InternetRelay,
        }
    }
}

const fn default_max_redirects() -> u8 {
    MAX_MIRROR_REDIRECTS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HubFetchCliSpec {
    mode: HubFetchMode,
    #[serde(default)]
    egress_tier: HubEgressTierArg,
    #[serde(default)]
    allow_lan_rfc1918: bool,
    #[serde(default)]
    pqc_strict_tls: bool,
    #[serde(default)]
    allowlist: Vec<PinnedAllowRule>,
    #[serde(default)]
    redirect_host_allowlist: Vec<PinnedAllowRule>,
    #[serde(default = "default_max_redirects")]
    max_redirects: u8,
    #[serde(default)]
    auth_bearer_env: Option<String>,
    url: String,
    dest_path: String,
    #[serde(default)]
    max_bytes: Option<u64>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    expected_bytes: Option<u64>,
    #[serde(default)]
    chunk_size: Option<u32>,
    #[serde(default)]
    chunk_sha256s: Vec<String>,
    #[serde(default)]
    piece_length: Option<u32>,
    #[serde(default)]
    piece_hashes: Vec<String>,
    #[serde(default)]
    expected_merkle_root: Option<String>,
}

const MAX_ENV_NAME_BYTES: usize = 128;
const MAX_BEARER_TOKEN_BYTES: usize = 8 * 1024;
const MAX_BROKER_ENTRIES: usize = 256;
const MAX_BROKER_REF_BYTES: usize = 256;

fn is_valid_env_name(name: &str) -> bool {
    if name.len() > MAX_ENV_NAME_BYTES {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn load_optional_bearer_from_env(name: Option<&str>) -> Result<Option<Zeroizing<String>>, String> {
    let Some(env_name) = name else {
        return Ok(None);
    };
    if !is_valid_env_name(env_name) {
        return Err(format!("invalid auth_bearer_env name '{env_name}'"));
    }
    let val =
        Zeroizing::new(std::env::var(env_name).map_err(|_| {
            format!("missing environment variable '{env_name}' for auth_bearer_env")
        })?);
    if val.is_empty()
        || val.len() > MAX_BEARER_TOKEN_BYTES
        || val
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(format!(
            "environment variable '{env_name}' is empty or contains invalid characters"
        ));
    }
    Ok(Some(val))
}

fn validate_hub_fetch_fields(url: &str, dest_path: &str) -> Result<(), String> {
    if url.is_empty() || url.chars().any(is_bidi_or_invisible_control) {
        return Err("invalid hub fetch url".to_owned());
    }
    if dest_path.is_empty()
        || dest_path.chars().any(is_bidi_or_invisible_control)
        || Path::new(dest_path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("invalid dest_path".to_owned());
    }
    Ok(())
}

fn run_hub_fetch(spec_path: &str, cli_pqc_strict_tls: bool) -> ExitCode {
    let raw_spec = match read_bounded_regular_config(spec_path, "--hub-fetch-json") {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    let spec: HubFetchCliSpec = match serde_json::from_str(&raw_spec) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: invalid --hub-fetch-json payload: {err}");
            return ExitCode::FAILURE;
        }
    };
    if spec.allow_lan_rfc1918 && !matches!(spec.egress_tier, HubEgressTierArg::LanVpnMesh) {
        eprintln!("ERROR: allow_lan_rfc1918 is only permitted with egress_tier 'lan_vpn_mesh'");
        return ExitCode::FAILURE;
    }
    if let Err(err) = validate_hub_fetch_fields(&spec.url, &spec.dest_path) {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }
    let auth_bearer = match load_optional_bearer_from_env(spec.auth_bearer_env.as_deref()) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    let pqc_strict_tls = spec.pqc_strict_tls || cli_pqc_strict_tls;
    let tls_config = if pqc_strict_tls {
        match srx_sandbox::proxy_server::build_pqc_required_rustls_client_config() {
            Ok(cfg) => Some(Arc::new(cfg)),
            Err(err) => {
                eprintln!("ERROR: PQC TLS initialization failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let policy = HubDownloadPolicy {
        egress_tier: spec.egress_tier.into(),
        allow_lan_rfc1918: spec.allow_lan_rfc1918,
        pqc_strict_tls,
        allowlist: spec.allowlist,
        redirect_host_allowlist: spec.redirect_host_allowlist,
        max_redirects: spec.max_redirects.min(MAX_MIRROR_REDIRECTS),
        auth_bearer,
        tls_config,
        tls_addr_override: None,
    };
    let dest_path = Path::new(&spec.dest_path);

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("ERROR: runtime init failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let summary = match spec.mode {
        HubFetchMode::Artifact => {
            let Some(max_bytes) = spec.max_bytes else {
                eprintln!("ERROR: mode 'artifact' requires max_bytes");
                return ExitCode::FAILURE;
            };
            if spec.expected_bytes.is_some()
                || spec.chunk_size.is_some()
                || !spec.chunk_sha256s.is_empty()
                || spec.piece_length.is_some()
                || !spec.piece_hashes.is_empty()
                || spec.expected_merkle_root.is_some()
            {
                eprintln!("ERROR: mode 'artifact' does not accept weight or webseed fields");
                return ExitCode::FAILURE;
            }
            let target = HubFetchTarget {
                url: spec.url,
                max_bytes,
                expected_sha256: spec.expected_sha256,
            };
            match rt.block_on(download_hub_artifact(&target, dest_path, &policy)) {
                Ok(res) => serde_json::json!({
                    "mode": "artifact",
                    "dest_path": res.dest_path.to_string_lossy(),
                    "sha256": res.sha256,
                    "bytes_written": res.bytes_written,
                    "redirects_followed": res.redirects_followed,
                    "final_origin": res.final_origin,
                }),
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        HubFetchMode::Weight => {
            if spec.max_bytes.is_some()
                || spec.piece_length.is_some()
                || !spec.piece_hashes.is_empty()
                || spec.expected_merkle_root.is_some()
            {
                eprintln!("ERROR: mode 'weight' does not accept max_bytes or webseed fields");
                return ExitCode::FAILURE;
            }
            let Some(expected_sha256) = spec.expected_sha256 else {
                eprintln!("ERROR: mode 'weight' requires expected_sha256");
                return ExitCode::FAILURE;
            };
            let Some(expected_bytes) = spec.expected_bytes else {
                eprintln!("ERROR: mode 'weight' requires expected_bytes");
                return ExitCode::FAILURE;
            };
            let Some(chunk_size) = spec.chunk_size else {
                eprintln!("ERROR: mode 'weight' requires chunk_size");
                return ExitCode::FAILURE;
            };
            let target = HubDownloadTarget {
                url: spec.url,
                expected_sha256,
                expected_bytes,
                chunk_size,
                chunk_sha256s: spec.chunk_sha256s,
            };
            match rt.block_on(download_verified_weight(&target, dest_path, &policy)) {
                Ok(res) => serde_json::json!({
                    "mode": "weight",
                    "dest_path": res.dest_path.to_string_lossy(),
                    "sha256": res.sha256,
                    "bytes_written": res.bytes_written,
                    "chunks_verified": res.chunks_verified,
                    "chunks_resumed": res.chunks_resumed,
                    "redirects_followed": res.redirects_followed,
                    "final_origin": res.final_origin,
                }),
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        HubFetchMode::Webseed => {
            if spec.max_bytes.is_some()
                || spec.expected_sha256.is_some()
                || spec.chunk_size.is_some()
                || !spec.chunk_sha256s.is_empty()
            {
                eprintln!(
                    "ERROR: mode 'webseed' does not accept max_bytes, expected_sha256, chunk_size, or chunk_sha256s"
                );
                return ExitCode::FAILURE;
            }
            let Some(expected_bytes) = spec.expected_bytes else {
                eprintln!("ERROR: mode 'webseed' requires expected_bytes");
                return ExitCode::FAILURE;
            };
            let Some(piece_length) = spec.piece_length else {
                eprintln!("ERROR: mode 'webseed' requires piece_length");
                return ExitCode::FAILURE;
            };
            let Some(expected_merkle_root) = spec.expected_merkle_root else {
                eprintln!("ERROR: mode 'webseed' requires expected_merkle_root");
                return ExitCode::FAILURE;
            };
            if spec.piece_hashes.is_empty() {
                eprintln!("ERROR: mode 'webseed' requires non-empty piece_hashes");
                return ExitCode::FAILURE;
            }
            let target = WebSeedBep52Target {
                url: spec.url,
                expected_bytes,
                piece_length,
                piece_hashes: spec.piece_hashes,
                expected_merkle_root,
            };
            match rt.block_on(download_verified_webseed(&target, dest_path, &policy)) {
                Ok(res) => serde_json::json!({
                    "mode": "webseed",
                    "dest_path": res.dest_path.to_string_lossy(),
                    "sha256": res.sha256,
                    "bytes_written": res.bytes_written,
                    "chunks_verified": res.chunks_verified,
                    "chunks_resumed": res.chunks_resumed,
                    "redirects_followed": res.redirects_followed,
                    "final_origin": res.final_origin,
                }),
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
    };

    match serde_json::to_string(&summary) {
        Ok(line) => {
            println!("{line}");
            let _ = std::io::stdout().flush();
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: failed to encode summary JSON: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_broker_map_json(raw: &str) -> Result<InMemoryBrokerResolver, String> {
    if raw.len() > MAX_BROKER_STDIN_BYTES {
        return Err(format!(
            "--broker-stdin-json exceeds {MAX_BROKER_STDIN_BYTES} byte limit"
        ));
    }
    let map: BTreeMap<String, String> = serde_json::from_str(raw)
        .map_err(|e| format!("invalid --broker-stdin-json payload: {e}"))?;
    if map.len() > MAX_BROKER_ENTRIES {
        return Err(format!(
            "--broker-stdin-json exceeds {MAX_BROKER_ENTRIES} entries"
        ));
    }
    let mut resolver = InMemoryBrokerResolver::new();
    for (raw_ref, secret) in map {
        let secret = Zeroizing::new(secret);
        if raw_ref.is_empty()
            || raw_ref.len() > MAX_BROKER_REF_BYTES
            || raw_ref.chars().any(is_bidi_or_invisible_control)
            || secret.is_empty()
            || secret.len() > MAX_BEARER_TOKEN_BYTES
            || secret.chars().any(is_bidi_or_invisible_control)
        {
            return Err(
                "broker map entries must be non-empty, bounded, and free of control or BiDi characters"
                    .to_owned(),
            );
        }
        resolver
            .insert(&raw_ref, secret.as_str())
            .map_err(|e| format!("invalid broker reference: {e}"))?;
    }
    Ok(resolver)
}

fn read_broker_resolver_from_stdin() -> Result<InMemoryBrokerResolver, String> {
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((MAX_BROKER_STDIN_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read --broker-stdin-json from stdin: {e}"))?;
    if buf.len() > MAX_BROKER_STDIN_BYTES {
        return Err(format!(
            "--broker-stdin-json exceeds {MAX_BROKER_STDIN_BYTES} byte limit"
        ));
    }
    let raw = std::str::from_utf8(buf.as_slice())
        .map_err(|e| format!("--broker-stdin-json contains invalid UTF-8: {e}"))?;
    parse_broker_map_json(raw)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `srxd` passes `--parent-pid`, so that no serving proxy survives it.
    if let Err(err) = srx_sys::watch_parent_from_args(&mut args) {
        eprintln!("ERROR: {err}.");
        return ExitCode::FAILURE;
    }
    let mode = match parse_proxy_args(&args) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("ERROR: {err}.");
            return ExitCode::FAILURE;
        }
    };
    let (pubkey_hex, config_path, broker_stdin_json, cli_pqc_strict_tls) = match mode {
        ProxyMode::Help => {
            print_help();
            return ExitCode::SUCCESS;
        }
        ProxyMode::Version => {
            println!("srx-proxy {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ProxyMode::KdfHelper => return run_kdf_helper(),
        ProxyMode::OAuthRefresh => return run_oauth_refresh(),
        ProxyMode::KeychainSet { uri } => {
            let store = OsKeychainStore::new();
            match run_keychain_set_with_store(&uri, std::io::stdin().lock(), &store) {
                Ok(json) => {
                    println!("{json}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        ProxyMode::KeychainDelete { uri } => {
            let store = OsKeychainStore::new();
            match run_keychain_delete_with_store(&uri, &store) {
                Ok(json) => {
                    println!("{json}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        ProxyMode::HubFetch {
            spec_path,
            pqc_strict_tls,
        } => return run_hub_fetch(&spec_path, pqc_strict_tls),
        #[cfg(feature = "oci-fetch")]
        ProxyMode::OciPull {
            spec_path,
            pqc_strict_tls,
        } => return run_oci_pull(&spec_path, pqc_strict_tls),
        ProxyMode::Serve {
            pubkey_hex,
            config_path,
            broker_stdin_json,
            pqc_strict_tls,
        } => (pubkey_hex, config_path, broker_stdin_json, pqc_strict_tls),
    };
    let pubkey = match decode_hex_32(&pubkey_hex) {
        Ok(k) if k != [0u8; 32] => match ed25519_dalek::VerifyingKey::from_bytes(&k) {
            Ok(vk) if !vk.is_weak() => k,
            _ => {
                eprintln!("ERROR: --receipt-pubkey-hex must be a non-weak Ed25519 public key");
                return ExitCode::FAILURE;
            }
        },
        Ok(_) => {
            eprintln!("ERROR: --receipt-pubkey-hex must not be all-zero");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("ERROR: invalid --receipt-pubkey-hex: {err}");
            return ExitCode::FAILURE;
        }
    };
    let raw_cfg = match read_bounded_regular_config(&config_path, "--config-json") {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut run_cfg: ProxyRunConfig = match serde_json::from_str(&raw_cfg) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("ERROR: invalid --config-json payload: {err}");
            return ExitCode::FAILURE;
        }
    };
    if cli_pqc_strict_tls {
        run_cfg.pqc_strict_tls = true;
    }
    let primary_resolver: Option<Arc<dyn BrokerSecretResolver>> = if broker_stdin_json {
        match read_broker_resolver_from_stdin() {
            Ok(map) => Some(Arc::new(map)),
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let resolver: Option<Arc<dyn BrokerSecretResolver>> = Some(Arc::new(
        ChainedBrokerResolver::new(primary_resolver, Arc::new(OsKeychainBrokerResolver::new())),
    ));
    let tls_preflight = if run_cfg.pqc_strict_tls {
        srx_sandbox::proxy_server::build_pqc_required_rustls_client_config()
    } else {
        srx_sandbox::proxy_server::build_rustls_client_config()
    };
    if let Err(err) = tls_preflight {
        eprintln!("ERROR: TLS initialization failed: {err}");
        return ExitCode::FAILURE;
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("ERROR: runtime init failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let res = rt.block_on(run_proxy_with_options(
        run_cfg,
        pubkey,
        resolver,
        None,
        None,
        |addr| {
            println!("{{\"listen_addr\":\"{addr}\"}}");
            let _ = std::io::stdout().flush();
        },
    ));
    if let Err(err) = res {
        eprintln!("ERROR: proxy exited with error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(feature = "oci-fetch")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OciPullSpecFile {
    oci_ref: String,
    dest_path: String,
    egress_tier: EgressTier,
    #[serde(default)]
    allow_lan_rfc1918: bool,
    #[serde(default)]
    pqc_strict_tls: bool,
    max_artifact_bytes: u64,
    allowed_registries: Vec<String>,
    #[serde(default)]
    allowed_redirect_hosts: Vec<String>,
    #[serde(default)]
    max_redirects: Option<u8>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[cfg(feature = "oci-fetch")]
fn write_oci_blob_atomic_0400(dest_path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::path::Component;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dest_str = dest_path.to_string_lossy();
    if dest_path.as_os_str().is_empty()
        || dest_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || dest_str.chars().any(is_bidi_or_invisible_control)
    {
        return Err("invalid dest_path".to_owned());
    }
    let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err("dest_path must have a non-empty parent directory".to_owned());
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err("dest_path parent must be a real non-symlink directory".to_owned());
        }
        Err(err) => {
            return Err(format!("failed to stat dest_path parent: {err}"));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("dest_path must not be a symlink or special file".to_owned());
    }
    let Some(filename) = dest_path.file_name().and_then(|n| n.to_str()) else {
        return Err("dest_path must have a valid UTF-8 filename".to_owned());
    };
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut created = None;
    for attempt in 0u32..16 {
        let candidate =
            dest_path.with_file_name(format!(".{filename}.{pid}.{nanos}.{attempt}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_o_nofollow() | unix_o_nonblock())
                .mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("failed to create temp output: {err}")),
        }
    }
    let Some((tmp_path, mut file)) = created else {
        return Err("failed to allocate unique temp output path".to_owned());
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to stat temp output: {err}"));
        }
    };
    if !meta.file_type().is_file() {
        let _ = fs::remove_file(&tmp_path);
        return Err("temporary output path must be a regular file".to_owned());
    }
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write verified OCI blob: {err}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o400)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to set 0400 mode on OCI blob: {err}"));
        }
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err("dest_path must not be a symlink or special file".to_owned());
    }
    if let Err(err) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to finalize OCI blob: {err}"));
    }
    Ok(())
}

#[cfg(feature = "oci-fetch")]
fn run_oci_pull(spec_path: &str, cli_pqc_strict_tls: bool) -> ExitCode {
    let raw = match read_bounded_regular_config(spec_path, "--oci-pull-json") {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    let spec: OciPullSpecFile = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: invalid --oci-pull-json payload: {err}");
            return ExitCode::FAILURE;
        }
    };
    let dest_path = Path::new(&spec.dest_path);
    if spec.dest_path.is_empty()
        || dest_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || spec.dest_path.chars().any(is_bidi_or_invisible_control)
    {
        eprintln!("ERROR: invalid dest_path");
        return ExitCode::FAILURE;
    }
    let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        eprintln!("ERROR: dest_path must have a non-empty parent directory");
        return ExitCode::FAILURE;
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        Ok(_) => {
            eprintln!("ERROR: dest_path parent must be a real non-symlink directory");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("ERROR: failed to stat dest_path parent: {err}");
            return ExitCode::FAILURE;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        eprintln!("ERROR: dest_path must not be a symlink or special file");
        return ExitCode::FAILURE;
    }
    if dest_path.file_name().and_then(|n| n.to_str()).is_none() {
        eprintln!("ERROR: dest_path must have a valid UTF-8 filename");
        return ExitCode::FAILURE;
    }
    let pqc_strict_tls = spec.pqc_strict_tls || cli_pqc_strict_tls;
    let tls_config = if pqc_strict_tls {
        match srx_sandbox::proxy_server::build_pqc_required_rustls_client_config() {
            Ok(cfg) => Some(Arc::new(cfg)),
            Err(err) => {
                eprintln!("ERROR: PQC TLS initialization failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let policy = srx_sandbox::OciFetchPolicy {
        egress_tier: spec.egress_tier,
        allow_lan_rfc1918: spec.allow_lan_rfc1918,
        pqc_strict_tls,
        max_artifact_bytes: spec.max_artifact_bytes,
        allowed_registries: spec.allowed_registries,
        allowed_redirect_hosts: spec.allowed_redirect_hosts,
        max_redirects: spec.max_redirects.unwrap_or(srx_sandbox::MAX_OCI_REDIRECTS),
        timeout_secs: spec.timeout_secs.unwrap_or(30),
        tls_config,
        tls_addr_override: None,
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("ERROR: runtime init failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let pulled = match rt.block_on(srx_sandbox::pull_verified_oci_blob(&spec.oci_ref, &policy)) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = write_oci_blob_atomic_0400(dest_path, &pulled.bytes) {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }

    let summary = serde_json::json!({
        "mode": "oci_pull",
        "reference": pulled.reference,
        "manifest_digest_sha256": pulled.manifest_digest_sha256,
        "digest_sha256": pulled.digest_sha256,
        "media_type": pulled.media_type,
        "bytes_written": pulled.bytes.len(),
        "dest_path": spec.dest_path,
    });
    match serde_json::to_string(&summary) {
        Ok(line) => {
            println!("{line}");
            let _ = std::io::stdout().flush();
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: failed to encode summary JSON: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_kdf_helper() -> ExitCode {
    let mut salt = [0u8; 32];
    if let Err(err) = std::io::stdin().read_exact(&mut salt) {
        eprintln!("ERROR: failed to read 32-byte salt from stdin pipe: {err}");
        return ExitCode::FAILURE;
    }
    const MAX_PASSPHRASE_BYTES: usize = 4096;
    let mut pass_buf = Zeroizing::new(Vec::new());
    if let Err(err) = std::io::stdin()
        .take((MAX_PASSPHRASE_BYTES + 1) as u64)
        .read_to_end(&mut pass_buf)
    {
        eprintln!("ERROR: failed to read passphrase from stdin pipe: {err}");
        return ExitCode::FAILURE;
    }
    if pass_buf.len() > MAX_PASSPHRASE_BYTES {
        eprintln!("ERROR: passphrase exceeds {MAX_PASSPHRASE_BYTES} byte limit.");
        return ExitCode::FAILURE;
    }
    let key = match derive_sync(
        &pass_buf,
        &salt,
        MIN_KDF_MEMORY_KIB,
        MIN_KDF_ITERATIONS,
        MIN_KDF_PARALLELISM,
    ) {
        Ok(k) => k,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = std::io::stdout().write_all(key.as_ref()) {
        eprintln!("ERROR: failed to write derived key to stdout pipe: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Runs one OAuth refresh grant. Exit `2` means the server rejected the grant.
fn run_oauth_refresh() -> ExitCode {
    let mut raw = Vec::new();
    if std::io::stdin()
        .take(MAX_REFRESH_REQUEST_BYTES)
        .read_to_end(&mut raw)
        .is_err()
    {
        eprintln!("ERROR: cannot read the refresh request from stdin.");
        return ExitCode::FAILURE;
    }
    // The parser error is dropped: it can quote whatever was piped in.
    let Ok(request) = serde_json::from_slice::<OAuthRefreshRequest>(&raw) else {
        eprintln!("ERROR: stdin is not a valid OAuth refresh request.");
        return ExitCode::FAILURE;
    };
    let Ok(tls_config) = build_rustls_client_config() else {
        eprintln!("ERROR: TLS initialization failed.");
        return ExitCode::FAILURE;
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("ERROR: runtime init failed.");
        return ExitCode::FAILURE;
    };
    let Some(home) = std::env::home_dir() else {
        eprintln!("ERROR: no home directory for the refresh lock.");
        return ExitCode::FAILURE;
    };
    let store = OsKeychainStore::new();
    match runtime.block_on(refresh_oauth_tokens_exclusive(
        &home.join(".srx").join("locks"),
        &request,
        OAUTH_TOKEN_ENDPOINT_ALLOWLIST,
        &store,
        Arc::new(tls_config),
        None,
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}.");
            match err {
                OAuthRefreshError::Rejected { .. } => ExitCode::from(2),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

fn run_keychain_set_with_store<R: Read, S: KeychainStore>(
    uri: &str,
    reader: R,
    store: &S,
) -> Result<String, String> {
    let reference = KeychainRef::parse(uri).map_err(|e| e.to_string())?;
    let max_read = (MAX_KEYCHAIN_SECRET_BYTES as u64).saturating_add(2);
    let mut raw = Zeroizing::new(Vec::new());
    reader
        .take(max_read.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read secret from stdin: {e}"))?;
    if raw.len() as u64 > max_read {
        return Err("secret stdin exceeds maximum size".to_owned());
    }
    let text = Zeroizing::new(
        String::from_utf8(raw.to_vec()).map_err(|_| "secret stdin must be valid UTF-8")?,
    );
    let trimmed = text.trim_end_matches(['\r', '\n']);
    store
        .write_secret(&reference, trimmed)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "status": "stored",
        "ref": reference.to_uri(),
    })
    .to_string())
}

fn run_keychain_delete_with_store<S: KeychainStore>(
    uri: &str,
    store: &S,
) -> Result<String, String> {
    let reference = KeychainRef::parse(uri).map_err(|e| e.to_string())?;
    store.delete_secret(&reference).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "status": "deleted",
        "ref": reference.to_uri(),
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::{MAX_BROKER_STDIN_BYTES, ProxyMode, parse_broker_map_json, parse_proxy_args};
    use srx_sandbox::{BrokerSecretResolver, parse_broker_secret_ref};

    #[test]
    fn parses_broker_stdin_json_flag_and_rejects_duplicates() {
        let args = vec![
            "--receipt-pubkey-hex".to_owned(),
            "11".repeat(32),
            "--config-json".to_owned(),
            "/tmp/proxy.json".to_owned(),
            "--broker-stdin-json".to_owned(),
        ];
        match parse_proxy_args(&args) {
            Ok(ProxyMode::Serve {
                broker_stdin_json, ..
            }) => assert!(broker_stdin_json),
            _ => panic!("expected Serve mode"),
        }

        let mut dup = args;
        dup.push("--broker-stdin-json".to_owned());
        assert!(parse_proxy_args(&dup).is_err());

        let bad_combo = vec!["--kdf-helper".to_owned(), "--broker-stdin-json".to_owned()];
        assert!(parse_proxy_args(&bad_combo).is_err());
    }

    #[test]
    fn broker_map_json_accepts_valid_and_rejects_invalid_or_oversize()
    -> Result<(), Box<dyn std::error::Error>> {
        let resolver = parse_broker_map_json(r#"{"keychain://drill/canary":"dummy-val-42"}"#)?;
        let parsed = parse_broker_secret_ref("keychain://drill/canary")?;
        assert_eq!(resolver.resolve(&parsed)?, "dummy-val-42");

        assert!(parse_broker_map_json(r#"{"bad-ref":"dummy"}"#).is_err());
        assert!(parse_broker_map_json(r#"{"keychain://drill/canary":""}"#).is_err());
        assert!(parse_broker_map_json(r#"{"keychain://drill/canary":"bad\nval"}"#).is_err());

        let huge = format!(
            "{{\"keychain://drill/canary\":\"{}\"}}",
            "x".repeat(MAX_BROKER_STDIN_BYTES)
        );
        assert!(parse_broker_map_json(&huge).is_err());
        Ok(())
    }

    #[cfg(feature = "oci-fetch")]
    #[test]
    fn parses_oci_pull_json_flag_and_rejects_conflicts() {
        let args = vec!["--oci-pull-json".to_owned(), "/tmp/oci.json".to_owned()];
        match parse_proxy_args(&args) {
            Ok(ProxyMode::OciPull { spec_path, .. }) => assert_eq!(spec_path, "/tmp/oci.json"),
            _ => panic!("expected OciPull mode"),
        }

        let dup = vec![
            "--oci-pull-json".to_owned(),
            "/tmp/a.json".to_owned(),
            "--oci-pull-json".to_owned(),
            "/tmp/b.json".to_owned(),
        ];
        assert!(parse_proxy_args(&dup).is_err());

        for conflict in ["--kdf-helper", "--hub-fetch-json", "--broker-stdin-json"] {
            let mut mixed = args.clone();
            mixed.push(conflict.to_owned());
            if conflict == "--hub-fetch-json" {
                mixed.push("/tmp/hub.json".to_owned());
            }
            assert!(
                parse_proxy_args(&mixed).is_err(),
                "expected conflict for {conflict}"
            );
        }
    }

    #[test]
    fn config_reader_rejects_unicode_tag_and_symlink() -> Result<(), Box<dyn std::error::Error>> {
        assert!(
            super::read_bounded_regular_config("/tmp/bad\u{E0061}.json", "--config-json").is_err()
        );
        assert!(
            super::read_bounded_regular_config("/tmp/bad\u{034F}.json", "--config-json").is_err()
        );
        assert!(
            super::read_bounded_regular_config("/tmp/../escape.json", "--config-json").is_err()
        );
        assert!(super::validate_hub_fetch_fields("https://hub.test/a", "/tmp/out.bin").is_ok());
        assert!(super::validate_hub_fetch_fields("", "/tmp/out.bin").is_err());
        assert!(
            super::validate_hub_fetch_fields("https://hub.test/\u{E0061}", "/tmp/out.bin").is_err()
        );
        assert!(
            super::validate_hub_fetch_fields("https://hub.test/a", "/tmp/../escape.bin").is_err()
        );

        #[cfg(unix)]
        {
            let base =
                std::env::temp_dir().join(format!("srx-proxy-cfg-sym-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base)?;
            let real = base.join("real.json");
            std::fs::write(&real, "{}")?;
            let link = base.join("link.json");
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(
                super::read_bounded_regular_config(&link.to_string_lossy(), "--config-json")
                    .is_err()
            );
            let _ = std::fs::remove_dir_all(&base);
        }
        Ok(())
    }

    #[cfg(feature = "oci-fetch")]
    #[test]
    fn write_oci_blob_atomic_0400_guards_and_leaves_no_temps()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srx-proxy-oci-wr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base)?;

        let out = base.join("blob.wasm");
        super::write_oci_blob_atomic_0400(&out, b"verified-bytes")?;
        assert_eq!(std::fs::read(&out)?, b"verified-bytes");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o400);
        }

        // Parent traversal rejected.
        assert!(super::write_oci_blob_atomic_0400(&base.join("../escape.wasm"), b"x").is_err());

        // No leftover .tmp files.
        let temps: Vec<_> = std::fs::read_dir(&base)?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(temps.is_empty(), "leftover tmp files: {temps:?}");

        #[cfg(unix)]
        {
            let outside = base.join("outside");
            std::fs::create_dir_all(&outside)?;
            let sym_parent = base.join("sym_parent");
            std::os::unix::fs::symlink(&outside, &sym_parent)?;
            assert!(
                super::write_oci_blob_atomic_0400(&sym_parent.join("blob.wasm"), b"x").is_err()
            );

            let sym_dest = base.join("sym_dest.wasm");
            std::os::unix::fs::symlink(outside.join("target.wasm"), &sym_dest)?;
            assert!(super::write_oci_blob_atomic_0400(&sym_dest, b"x").is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn parses_pqc_strict_tls_flag_and_rejects_duplicates_and_kdf_conflict() {
        let serve = vec![
            "--receipt-pubkey-hex".to_owned(),
            "11".repeat(32),
            "--config-json".to_owned(),
            "/tmp/proxy.json".to_owned(),
            "--pqc-strict-tls".to_owned(),
        ];
        match parse_proxy_args(&serve) {
            Ok(ProxyMode::Serve { pqc_strict_tls, .. }) => assert!(pqc_strict_tls),
            _ => panic!("expected Serve mode"),
        }

        let hub = vec![
            "--hub-fetch-json".to_owned(),
            "/tmp/hub.json".to_owned(),
            "--pqc-strict-tls".to_owned(),
        ];
        match parse_proxy_args(&hub) {
            Ok(ProxyMode::HubFetch { pqc_strict_tls, .. }) => assert!(pqc_strict_tls),
            _ => panic!("expected HubFetch mode"),
        }

        #[cfg(feature = "oci-fetch")]
        {
            let oci = vec![
                "--oci-pull-json".to_owned(),
                "/tmp/oci.json".to_owned(),
                "--pqc-strict-tls".to_owned(),
            ];
            match parse_proxy_args(&oci) {
                Ok(ProxyMode::OciPull { pqc_strict_tls, .. }) => assert!(pqc_strict_tls),
                _ => panic!("expected OciPull mode"),
            }
        }

        let mut dup = serve;
        dup.push("--pqc-strict-tls".to_owned());
        assert!(parse_proxy_args(&dup).is_err());

        let kdf_conflict = vec!["--kdf-helper".to_owned(), "--pqc-strict-tls".to_owned()];
        assert!(parse_proxy_args(&kdf_conflict).is_err());
    }

    #[test]
    fn proxy_and_hub_specs_default_pqc_strict_tls_false_and_parse_true()
    -> Result<(), Box<dyn std::error::Error>> {
        let hub_default: super::HubFetchCliSpec = serde_json::from_str(
            r#"{"mode":"artifact","url":"https://example.com/a","dest_path":"/tmp/a","max_bytes":16}"#,
        )?;
        assert!(!hub_default.pqc_strict_tls);

        let hub_true: super::HubFetchCliSpec = serde_json::from_str(
            r#"{"mode":"artifact","pqc_strict_tls":true,"url":"https://example.com/a","dest_path":"/tmp/a","max_bytes":16}"#,
        )?;
        assert!(hub_true.pqc_strict_tls);

        let sid = srx_proto::SessionId([1u8; 16]);
        let proxy_default_json = serde_json::json!({
            "proxy": {
                "session_id": sid,
                "mode": srx_sandbox::ProxyMode::ScopedReverseProxy,
                "egress_tier": srx_proto::EgressTier::InternetRelay,
                "allowlist": [],
                "deny_private_ranges": true,
                "max_body_bytes": 1024,
            },
            "upstream_base_url": "https://allowlist",
        });
        let proxy_default: super::ProxyRunConfig = serde_json::from_value(proxy_default_json)?;
        assert!(!proxy_default.pqc_strict_tls);

        let proxy_true_json = serde_json::json!({
            "proxy": {
                "session_id": sid,
                "mode": srx_sandbox::ProxyMode::ScopedReverseProxy,
                "egress_tier": srx_proto::EgressTier::InternetRelay,
                "allowlist": [],
                "deny_private_ranges": true,
                "max_body_bytes": 1024,
            },
            "upstream_base_url": "https://allowlist",
            "pqc_strict_tls": true,
        });
        let proxy_true: super::ProxyRunConfig = serde_json::from_value(proxy_true_json)?;
        assert!(proxy_true.pqc_strict_tls);
        Ok(())
    }

    #[test]
    fn keychain_cli_modes_parse_and_roundtrip_without_echoing_secret() {
        use super::{run_keychain_delete_with_store, run_keychain_set_with_store};
        use srx_sandbox_sys::{InMemoryKeychainStore, KeychainRef, KeychainStore};

        let set_args = vec![
            "--keychain-set".to_owned(),
            "keychain://sharbh.anthropic/work".to_owned(),
        ];
        assert!(matches!(
            parse_proxy_args(&set_args),
            Ok(ProxyMode::KeychainSet { .. })
        ));
        let del_args = vec![
            "--keychain-delete".to_owned(),
            "keychain://sharbh.anthropic/work".to_owned(),
        ];
        assert!(matches!(
            parse_proxy_args(&del_args),
            Ok(ProxyMode::KeychainDelete { .. })
        ));
        let conflict = vec![
            "--keychain-set".to_owned(),
            "keychain://a/b".to_owned(),
            "--keychain-delete".to_owned(),
            "keychain://a/b".to_owned(),
        ];
        assert!(parse_proxy_args(&conflict).is_err());

        let store = InMemoryKeychainStore::new();
        let secret = "sk-test-never-echo-me-12345";
        let uri = "keychain://sharbh.anthropic/work";
        let set_out = run_keychain_set_with_store(uri, format!("{secret}\n").as_bytes(), &store)
            .unwrap_or_else(|e| panic!("keychain set: {e}"));
        assert!(set_out.contains("\"status\":\"stored\""));
        assert!(!set_out.contains(secret));

        let kref = KeychainRef::parse(uri).unwrap_or_else(|e| panic!("parse ref: {e}"));
        assert_eq!(
            store.read_secret(&kref).ok().map(|s| s.as_str().to_owned()),
            Some(secret.to_owned())
        );

        let del_out = run_keychain_delete_with_store(uri, &store)
            .unwrap_or_else(|e| panic!("keychain delete: {e}"));
        assert!(del_out.contains("\"status\":\"deleted\""));
        assert!(!del_out.contains(secret));
        assert!(store.read_secret(&kref).is_err());
    }
}
