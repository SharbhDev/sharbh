//! HTTPS provider routes for `srx-llm`, egressing through the scoped `srx-proxy` (`ADR-0006`).
//!
//! `srx-llm` links no TLS stack. `srx-proxy` verifies provider certificates with `rustls`,
//! pins SSRF-checked addresses, and injects the keychain secret named by the route.
//! [`HyperLocalClient`] stays loopback-only and talks HTTP to that proxy.

use crate::http::HyperLocalClient;
use crate::{EngineKind, LlmError, WireProtocol};
use serde::Serialize;
use srx_proto::{EgressTier, SessionId, is_invisible_or_control};

const MAX_BROKER_REF_BYTES: usize = 512;
const KEYCHAIN_SECRET_PREFIXES: &[&str] = &[
    "SRX-RK1-",
    "SRX-PQC-SK1:",
    "SRX-PQC-WRAP1:",
    "SRX-SECRET:",
    "Bearer ",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "sk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "hf_",
    "AIzaSy",
    "xoxb-",
    "xoxp-",
    "glpat-",
    "whsec_",
    "srx_gw_",
    "srx_hub_",
    "srx_zen_",
    "srx_go_",
    "-----BEGIN ",
];

#[derive(Clone, Copy, Serialize)]
enum ProxyModeWire {
    ScopedReverseProxy,
}

#[derive(Serialize)]
struct PinnedAllowRuleWire {
    scheme: String,
    host: String,
    path_prefix: String,
    credential_slot: String,
    account_handle_header: Option<String>,
    require_cedar_permit: bool,
    max_redirects: u8,
}

#[derive(Serialize)]
struct ProxyConfigWire {
    session_id: SessionId,
    mode: ProxyModeWire,
    egress_tier: EgressTier,
    allowlist: Vec<PinnedAllowRuleWire>,
    deny_private_ranges: bool,
    max_body_bytes: u64,
}

fn validate_broker_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('-')
        && !seg.contains("..")
        && !seg.chars().any(|c| {
            c.is_whitespace()
                || is_invisible_or_control(c)
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '<'
                        | '>'
                        | '\\'
                        | '\''
                        | '"'
                        | '?'
                        | '#'
                        | '%'
                        | '*'
                        | '!'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                )
        })
}

fn validate_keychain_secret_ref(raw: &str) -> Result<(), LlmError> {
    let refused = || invalid("credential must be a keychain://service/account reference");
    if raw.is_empty() || raw.len() > MAX_BROKER_REF_BYTES {
        return Err(refused());
    }
    if raw
        .chars()
        .any(|c| c.is_whitespace() || is_invisible_or_control(c))
    {
        return Err(refused());
    }
    if KEYCHAIN_SECRET_PREFIXES
        .iter()
        .any(|prefix| raw.contains(prefix))
    {
        return Err(refused());
    }
    let rest = raw.strip_prefix("keychain://").ok_or_else(refused)?;
    let mut parts = rest.split('/');
    let (Some(service), Some(account), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(refused());
    };
    if !validate_broker_segment(service) || !validate_broker_segment(account) {
        return Err(refused());
    }
    Ok(())
}
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

const PROXY_MAX_BODY_BYTES: u64 = 8 * 1024 * 1024;
const PROXY_START_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROXY_BANNER_BYTES: u64 = 1024;
/// Environment the proxy child keeps so the OS keychain stays reachable.
const PROXY_ENV: [&str; 4] = [
    "HOME",
    "USER",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];

fn invalid(detail: &str) -> LlmError {
    LlmError::TransportFailed {
        detail: detail.to_owned(),
    }
}

fn is_valid_https_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return false;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some(tld) = labels.last().copied() else {
        return false;
    };
    if tld.starts_with("0x") || !tld.bytes().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_proxy_bin(proxy_bin: &Path) -> Result<(), LlmError> {
    if !proxy_bin.is_absolute() {
        return Err(invalid("srx-proxy binary path must be absolute"));
    }
    let meta = std::fs::symlink_metadata(proxy_bin)
        .map_err(|e| invalid(&format!("cannot inspect srx-proxy binary: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(invalid(
            "srx-proxy binary must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o022) != 0 {
            return Err(invalid(
                "srx-proxy binary must not be group- or world-writable",
            ));
        }
    }
    Ok(())
}

struct ScrubbedSeed([u8; 32]);

impl Drop for ScrubbedSeed {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// One pinned HTTPS provider endpoint. The default egress tier is `AirgapLocal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsRoute {
    host: String,
    port: u16,
    path: String,
    protocol: WireProtocol,
    credential_ref: Option<String>,
    egress: EgressTier,
}

/// Canonical hosted HTTPS provider presets supported by [`HttpsRoute::preset`].
///
/// Regional, tenant-scoped, and local loopback providers use `--base-url https://...`
/// or `--host`/`--port`.
pub const PRESET_PROVIDERS: &[&str] = &[
    "anthropic",
    "openai",
    "openrouter",
    "google",
    "gemini",
    "xai",
    "deepseek",
    "mistral",
    "cohere",
    "groq",
    "cerebras",
    "fireworks",
    "together",
    "perplexity",
    "nvidia-nim",
    "huggingface",
    "deepinfra",
    "sambanova",
    "hyperbolic",
    "nebius",
    "chutes",
    "novita",
    "moonshot",
];

impl HttpsRoute {
    /// Returns the built-in route for a canonical hosted HTTPS provider in [`PRESET_PROVIDERS`].
    pub fn preset(provider: &str) -> Result<Self, LlmError> {
        let norm = provider.trim().to_ascii_lowercase();
        if norm == "perplexity" {
            return Ok(Self {
                host: "api.perplexity.ai".to_owned(),
                port: 443,
                path: "/chat/completions".to_owned(),
                protocol: WireProtocol::OpenAiChat,
                credential_ref: None,
                egress: EgressTier::AirgapLocal,
            });
        }
        let (base, protocol) = match norm.as_str() {
            "anthropic" => (
                "https://api.anthropic.com/v1",
                WireProtocol::AnthropicMessages,
            ),
            "openai" => ("https://api.openai.com/v1", WireProtocol::OpenAiChat),
            "gemini" | "google" => (
                "https://generativelanguage.googleapis.com/v1beta/openai",
                WireProtocol::OpenAiChat,
            ),
            "openrouter" => ("https://openrouter.ai/api/v1", WireProtocol::OpenAiChat),
            "xai" => ("https://api.x.ai/v1", WireProtocol::OpenAiChat),
            "deepseek" => ("https://api.deepseek.com/v1", WireProtocol::OpenAiChat),
            "mistral" => ("https://api.mistral.ai/v1", WireProtocol::OpenAiChat),
            "cohere" => (
                "https://api.cohere.ai/compatibility/v1",
                WireProtocol::OpenAiChat,
            ),
            "groq" => ("https://api.groq.com/openai/v1", WireProtocol::OpenAiChat),
            "cerebras" => ("https://api.cerebras.ai/v1", WireProtocol::OpenAiChat),
            "fireworks" => (
                "https://api.fireworks.ai/inference/v1",
                WireProtocol::OpenAiChat,
            ),
            "together" => ("https://api.together.xyz/v1", WireProtocol::OpenAiChat),
            "nvidia-nim" => (
                "https://integrate.api.nvidia.com/v1",
                WireProtocol::OpenAiChat,
            ),
            "huggingface" => ("https://router.huggingface.co/v1", WireProtocol::OpenAiChat),
            "deepinfra" => (
                "https://api.deepinfra.com/v1/openai",
                WireProtocol::OpenAiChat,
            ),
            "sambanova" => ("https://api.sambanova.ai/v1", WireProtocol::OpenAiChat),
            "hyperbolic" => ("https://api.hyperbolic.xyz/v1", WireProtocol::OpenAiChat),
            "nebius" => ("https://api.studio.nebius.com/v1", WireProtocol::OpenAiChat),
            "chutes" => ("https://llm.chutes.ai/v1", WireProtocol::OpenAiChat),
            "novita" => ("https://api.novita.ai/v3/openai", WireProtocol::OpenAiChat),
            "moonshot" => ("https://api.moonshot.ai/v1", WireProtocol::OpenAiChat),
            _ => {
                return Err(invalid(
                    "unknown provider preset; pass a catalog preset name or use --base-url https://...",
                ));
            }
        };
        Self::from_base_url(base, protocol)
    }

    /// Parses `https://host[:port][/prefix]`. The protocol selects the final path segment.
    pub fn from_base_url(base_url: &str, protocol: WireProtocol) -> Result<Self, LlmError> {
        let rest = base_url
            .strip_prefix("https://")
            .ok_or_else(|| invalid("provider base URL must use https://"))?;
        if !rest.bytes().all(|b| b.is_ascii_graphic())
            || rest.contains(['@', '?', '#', '\\', '%', ';'])
        {
            return Err(invalid("provider base URL contains forbidden characters"));
        }
        let (authority, prefix) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, ""),
        };
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| invalid("provider base URL port is invalid"))?,
            ),
            None => (authority, 443),
        };
        if !is_valid_https_host(host) {
            return Err(invalid("provider base URL host is invalid"));
        }
        let prefix = prefix.trim_end_matches('/');
        if prefix.len() > 1024
            || prefix.contains("//")
            || prefix.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(invalid("provider base URL path is invalid"));
        }
        let prefix = if prefix.is_empty() { "/v1" } else { prefix };
        let leaf = match protocol {
            WireProtocol::AnthropicMessages => "messages",
            WireProtocol::OpenAiResponses => "responses",
            WireProtocol::OpenAiChat | WireProtocol::SrxLoopback => "chat/completions",
            WireProtocol::GoogleGemini | WireProtocol::AwsBedrockConverse => {
                return Err(invalid(
                    "this protocol needs a model-specific path; use openai or anthropic",
                ));
            }
        };
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            path: format!("{prefix}/{leaf}"),
            protocol,
            credential_ref: None,
            egress: EgressTier::AirgapLocal,
        })
    }

    /// Names the broker secret that `srx-proxy` injects. Raw secrets are refused.
    pub fn with_credential(mut self, reference: &str) -> Result<Self, LlmError> {
        validate_keychain_secret_ref(reference)?;
        self.credential_ref = Some(reference.to_owned());
        Ok(self)
    }

    /// Sets the operator-selected egress tier.
    #[must_use]
    pub fn with_egress(mut self, egress: EgressTier) -> Self {
        self.egress = egress;
        self
    }

    /// Returns the egress tier of this route.
    #[must_use]
    pub fn egress(&self) -> EgressTier {
        self.egress
    }

    /// Returns the pinned upstream host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Builds a serve route for a catalog provider.
    ///
    /// The keychain slot matches the `srxd` CUJ1 convention: `google` uses
    /// `keychain://sharbh/gemini`, and every other preset uses its own name.
    pub fn for_serve(provider: &str, egress: EgressTier) -> Result<Self, LlmError> {
        let norm = provider.trim().to_ascii_lowercase();
        let preset = match norm.as_str() {
            "google" | "gemini" => "gemini",
            other => other,
        };
        let slot = format!("keychain://sharbh/{preset}");
        Ok(Self::preset(preset)?
            .with_credential(&slot)?
            .with_egress(egress))
    }

    /// Returns the catalog provider for a pinned preset host.
    #[must_use]
    pub fn provider_for_host(host: &str) -> Option<&'static str> {
        let host = host
            .split_once(':')
            .map_or(host, |(name, _)| name)
            .trim()
            .to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        for &name in PRESET_PROVIDERS {
            if name == "gemini" {
                continue;
            }
            if let Ok(route) = Self::preset(name)
                && route.host == host
            {
                return Some(name);
            }
        }
        None
    }

    /// Builds the `srx-proxy --config-json` payload. It holds secret references only.
    pub fn proxy_config_json(&self, session: SessionId) -> Result<String, LlmError> {
        if self.egress == EgressTier::AirgapLocal {
            return Err(invalid(
                "egress tier AirgapLocal blocks remote providers; select a wider tier",
            ));
        }
        let proxy = ProxyConfigWire {
            session_id: session,
            mode: ProxyModeWire::ScopedReverseProxy,
            egress_tier: self.egress,
            allowlist: vec![PinnedAllowRuleWire {
                scheme: "https".to_owned(),
                host: self.host.clone(),
                path_prefix: self.path.clone(),
                credential_slot: self.credential_ref.clone().unwrap_or_default(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 0,
            }],
            deny_private_ranges: true,
            max_body_bytes: PROXY_MAX_BODY_BYTES,
        };
        let upstream = if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        };
        Ok(serde_json::json!({ "proxy": proxy, "upstream_base_url": upstream }).to_string())
    }

    /// Returns the loopback client that talks to a running `srx-proxy` for this route.
    ///
    /// `receipt_seed` signs one declassification receipt for each request.
    pub fn client(
        &self,
        proxy: SocketAddr,
        receipt_seed: [u8; 32],
    ) -> Result<HyperLocalClient, LlmError> {
        if !proxy.ip().is_loopback() || proxy.port() == 0 {
            return Err(invalid(
                "srx-proxy address must be loopback with a non-zero port",
            ));
        }
        let url = if proxy.is_ipv6() {
            format!("http://[{}]:{}", proxy.ip(), proxy.port())
        } else {
            format!("http://{}:{}", proxy.ip(), proxy.port())
        };
        Ok(
            HyperLocalClient::new(url, EngineKind::Proxy, None, None, None, 0)?
                .with_protocol(self.protocol)
                .with_upstream_host(&self.host)?
                .with_upstream_port(self.port)?
                .with_request_path(&self.path)?
                .with_receipt_seed(receipt_seed),
        )
    }
}

/// A private `srx-proxy` child for one HTTPS route. Dropping it kills the process.
#[derive(Debug)]
pub struct RouteProxy {
    _child: tokio::process::Child,
}

impl RouteProxy {
    /// Starts `proxy_bin` for `route` with a fresh receipt key.
    ///
    /// Keep the returned handle alive for as long as the client is in use.
    pub async fn spawn(
        route: &HttpsRoute,
        proxy_bin: &Path,
        session: SessionId,
    ) -> Result<(Self, HyperLocalClient), LlmError> {
        let config = route.proxy_config_json(session)?;
        validate_proxy_bin(proxy_bin)?;
        let mut seed = ScrubbedSeed([0u8; 32]);
        getrandom::fill(&mut seed.0).map_err(|_| invalid("receipt key generation failed"))?;
        let pubkey = ed25519_dalek::SigningKey::from_bytes(&seed.0)
            .verifying_key()
            .to_bytes();
        let config_file = PrivateConfig::write(&config)?;
        let mut command = tokio::process::Command::new(proxy_bin);
        command
            .arg("--receipt-pubkey-hex")
            .arg(hex(&pubkey))
            .arg("--config-json")
            .arg(&config_file.0)
            .args(srx_sys::parent_pid_args())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for name in PROXY_ENV {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let mut child = command
            .spawn()
            .map_err(|e| invalid(&format!("cannot start srx-proxy: {e}")))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| invalid("srx-proxy stdout is unavailable"))?;
        let mut banner = String::new();
        tokio::time::timeout(
            PROXY_START_TIMEOUT,
            BufReader::new(stdout.take(MAX_PROXY_BANNER_BYTES)).read_line(&mut banner),
        )
        .await
        .map_err(|_| invalid("srx-proxy did not report a listen address in time"))?
        .map_err(|e| invalid(&format!("cannot read srx-proxy output: {e}")))?;
        let addr = parse_listen_addr(&banner)?;
        let client = route.client(addr, seed.0)?;
        Ok((Self { _child: child }, client))
    }
}

fn parse_listen_addr(banner: &str) -> Result<SocketAddr, LlmError> {
    serde_json::from_str::<serde_json::Value>(banner.trim())
        .ok()
        .and_then(|v| v.get("listen_addr")?.as_str()?.parse::<SocketAddr>().ok())
        .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
        .ok_or_else(|| invalid("srx-proxy failed to start; see its error output"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Owner-only temporary proxy config, removed on drop.
struct PrivateConfig(PathBuf);

impl PrivateConfig {
    fn write(json: &str) -> Result<Self, LlmError> {
        use std::io::Write;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| invalid("config name generation failed"))?;
        let path = std::env::temp_dir().join(format!("srx-proxy-{}.json", hex(&nonce)));
        let mut file = srx_sys::open_new_private_file(&path, "proxy config")
            .map_err(|e| invalid(&format!("cannot create proxy config: {e}")))?;
        let config = Self(path);
        file.write_all(json.as_bytes())
            .map_err(|e| invalid(&format!("cannot write proxy config: {e}")))?;
        Ok(config)
    }
}

impl Drop for PrivateConfig {
    fn drop(&mut self) {
        let _ = srx_sys::remove_regular_file_nofollow(&self.0, "proxy config");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_banner_is_parsed_and_junk_is_refused() -> Result<(), LlmError> {
        assert_eq!(
            parse_listen_addr("{\"listen_addr\":\"127.0.0.1:4100\"}\n")?.port(),
            4100
        );
        assert!(parse_listen_addr("").is_err());
        assert!(parse_listen_addr("ERROR: nope").is_err());
        assert!(parse_listen_addr("{\"listen_addr\":\"169.254.169.254:80\"}\n").is_err());
        assert!(parse_listen_addr("{\"listen_addr\":\"0.0.0.0:4100\"}\n").is_err());
        assert!(parse_listen_addr("{\"listen_addr\":\"127.0.0.1:0\"}\n").is_err());
        Ok(())
    }

    #[test]
    fn from_base_url_rejects_malformed_hosts() {
        let too_long = format!("https://{}.com/v1", "a".repeat(254));
        for bad in [
            "https://..example.com/v1",
            "https://a..b.com/v1",
            "https://-bad.example.com/v1",
            "https://bad-.example.com/v1",
            "https://example.com./v1",
            "https://localhost/v1",
            "https://api.localhost/v1",
            "https://127.0.0.1/v1",
            "https://169.254.169.254/v1",
            "https://[::1]/v1",
            "https://2130706433/v1",
            "https://0x7f000001/v1",
            "https://0x7f.0x00.0x00.0x01/v1",
            "https://0177.0.0.1/v1",
            "https://api.example.com/v1;foo=bar",
            too_long.as_str(),
        ] {
            assert!(
                HttpsRoute::from_base_url(bad, WireProtocol::OpenAiChat).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn client_requires_loopback_and_brackets_ipv6() -> Result<(), LlmError> {
        let route = HttpsRoute::preset("openai")?;
        let non_loopback: SocketAddr = "169.254.169.254:8080"
            .parse()
            .map_err(|_| invalid("parse failed"))?;
        assert!(route.client(non_loopback, [0x22; 32]).is_err());
        let zero_port: SocketAddr = "127.0.0.1:0".parse().map_err(|_| invalid("parse failed"))?;
        assert!(route.client(zero_port, [0x22; 32]).is_err());
        let v6_loopback: SocketAddr = "[::1]:4242".parse().map_err(|_| invalid("parse failed"))?;
        assert!(route.client(v6_loopback, [0x22; 32]).is_ok());
        Ok(())
    }

    #[test]
    fn validate_proxy_bin_rejects_relative_symlink_and_writable()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(validate_proxy_bin(Path::new("srx-proxy")).is_err());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-llm-proxybin-{nanos}"));
        std::fs::create_dir_all(&dir)?;
        let bin = dir.join("srx-proxy");
        std::fs::write(&bin, b"#!/bin/sh\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700))?;
            assert!(validate_proxy_bin(&bin).is_ok());
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777))?;
            assert!(validate_proxy_bin(&bin).is_err());
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700))?;
            let link = dir.join("link");
            symlink(&bin, &link)?;
            assert!(validate_proxy_bin(&link).is_err());
        }
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn private_config_is_owner_only_and_removed_on_drop() -> Result<(), Box<dyn std::error::Error>>
    {
        let config = PrivateConfig::write("{}")?;
        let path = config.0.clone();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        drop(config);
        assert!(!path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn spawn_refuses_airgap_before_starting_a_process() -> Result<(), LlmError> {
        let route = HttpsRoute::preset("openai")?;
        let res = RouteProxy::spawn(
            &route,
            Path::new("/nonexistent/srx-proxy"),
            SessionId([1u8; 16]),
        )
        .await;
        assert!(matches!(
            res,
            Err(LlmError::TransportFailed { ref detail }) if detail.contains("AirgapLocal")
        ));
        Ok(())
    }

    #[test]
    fn preset_supports_gemini_and_huggingface_routes() -> Result<(), LlmError> {
        let gemini = HttpsRoute::preset("gemini")?;
        assert_eq!(gemini.host, "generativelanguage.googleapis.com");
        assert_eq!(gemini.path, "/v1beta/openai/chat/completions");
        let hf = HttpsRoute::preset("huggingface")?;
        assert_eq!(hf.host, "router.huggingface.co");
        assert_eq!(hf.path, "/v1/chat/completions");
        Ok(())
    }

    #[test]
    fn serve_route_uses_cuj1_keychain_slots() -> Result<(), LlmError> {
        let openai = HttpsRoute::for_serve("openai", EgressTier::InternetRelay)?;
        let json = openai.proxy_config_json(SessionId([1u8; 16]))?;
        assert!(json.contains("keychain://sharbh/openai"));
        let google = HttpsRoute::for_serve("google", EgressTier::InternetRelay)?;
        let google_json = google.proxy_config_json(SessionId([2u8; 16]))?;
        assert!(google_json.contains("keychain://sharbh/gemini"));
        assert_eq!(
            HttpsRoute::provider_for_host("api.anthropic.com"),
            Some("anthropic")
        );
        assert_eq!(
            HttpsRoute::provider_for_host("generativelanguage.googleapis.com"),
            Some("google")
        );
        assert!(HttpsRoute::for_serve("azure-openai", EgressTier::InternetRelay).is_err());
        Ok(())
    }

    #[test]
    fn serve_cloud_route_maps_catalog_and_fails_closed() -> Result<(), LlmError> {
        let (provider, route) = crate::serve_cloud_route("gpt-5", None, EgressTier::InternetRelay)?;
        assert_eq!(provider, "openai");
        assert_eq!(route.host(), "api.openai.com");
        let json = route.proxy_config_json(SessionId([3u8; 16]))?;
        assert!(json.contains("keychain://sharbh/openai"));

        let (google, google_route) =
            crate::serve_cloud_route("gemini-2.5-pro", None, EgressTier::InternetRelay)?;
        assert_eq!(google, "google");
        assert_eq!(google_route.host(), "generativelanguage.googleapis.com");
        let google_json = google_route.proxy_config_json(SessionId([4u8; 16]))?;
        assert!(google_json.contains("keychain://sharbh/gemini"));

        let (pinned, _) = crate::serve_cloud_route(
            "custom",
            Some("api.anthropic.com"),
            EgressTier::InternetRelay,
        )?;
        assert_eq!(pinned, "anthropic");

        assert!(
            crate::serve_cloud_route("vertex/gemini-2.5-pro", None, EgressTier::InternetRelay)
                .is_err()
        );
        assert!(
            crate::serve_cloud_route("unknown-model", None, EgressTier::InternetRelay).is_err()
        );
        assert!(
            crate::serve_cloud_route("gpt-5", Some("evil.example"), EgressTier::InternetRelay)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn proxy_config_wire_matches_srx_sandbox_schema_and_validates_keychain_refs()
    -> Result<(), Box<dyn std::error::Error>> {
        let route = HttpsRoute::preset("openai")?.with_egress(EgressTier::InternetRelay);
        let raw = route.proxy_config_json(SessionId([7u8; 16]))?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        let parsed: srx_sandbox::ProxyConfig = serde_json::from_value(val["proxy"].clone())?;
        assert_eq!(parsed.session_id, SessionId([7u8; 16]));
        assert_eq!(parsed.mode, srx_sandbox::ProxyMode::ScopedReverseProxy);
        assert_eq!(parsed.egress_tier, EgressTier::InternetRelay);
        assert_eq!(parsed.allowlist.len(), 1);
        assert_eq!(parsed.allowlist[0].host, "api.openai.com");
        assert!(parsed.deny_private_ranges);

        assert!(validate_keychain_secret_ref("keychain://sharbh/openai").is_ok());
        for bad in [
            "",
            "aws://us-east-1/key",
            "op://vault/item/field",
            "keychain://only-service",
            "keychain://svc/acc/extra",
            "keychain://../acc",
            "keychain://svc/sk-secret123",
            "keychain://svc/acc;id",
            "keychain://svc/acc\u{202E}",
        ] {
            assert!(
                validate_keychain_secret_ref(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn hyper_local_client_still_rejects_https_urls() {
        let err = HyperLocalClient::new(
            "https://api.openai.com/v1".to_owned(),
            EngineKind::Proxy,
            None,
            None,
            None,
            0,
        );
        assert!(matches!(err, Err(LlmError::NonLoopbackRejected { .. })));
    }
}
