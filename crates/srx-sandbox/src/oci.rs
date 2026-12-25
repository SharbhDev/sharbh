//! Optional `v0.4.0` clean-room pure-Rust OCI Distribution v1.1 puller (`FF-172`, `ADR-0015`).
//!
//! Reuses `srx-sandbox`'s `proxy` stack (`hyper` + `tokio-rustls` + `ring` + `webpki-roots`)
//! with zero additional external crates, zero `Zlib` license exceptions, dial-time SSRF IP
//! pinning, bounded streaming reads, and constant-time SHA-256 verification.

use crate::broker::is_bidi_or_invisible_control;
use crate::proxy_server::{
    build_pqc_required_rustls_client_config, build_rustls_client_config,
    connect_pinned_tls_to_addr, dial_pinned_outbound_tls,
};
use crate::ssrf::split_authority_host_port;
use crate::{SandboxError, parse_and_check_host_ip};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::StatusCode;
use hyper::header::{ACCEPT, CONNECTION, CONTENT_LENGTH, HOST, LOCATION, USER_AGENT};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use srx_proto::EgressTier;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

/// Hard maximum OCI plugin artifact byte ceiling (`100 MiB`).
pub const MAX_OCI_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
/// Hard maximum OCI image manifest byte ceiling (`1 MiB`).
pub const MAX_OCI_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Hard maximum OCI reference URI byte length.
pub const MAX_OCI_REF_BYTES: usize = 512;
/// Hard maximum HTTPS redirects followed for OCI blob CDN fetches.
pub const MAX_OCI_REDIRECTS: u8 = 5;

const MAX_OCI_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const OCI_USER_AGENT: &str = "sharbh-srx-oci/0.0.1";
const OCI_MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_BLOB_ACCEPT: &str = "application/octet-stream";

/// Parsed, digest-pinned `oci://<registry>/<repository>@sha256:<64hex>` reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciPinnedReference {
    pub registry: String,
    pub host: String,
    pub port: u16,
    pub repository: String,
    pub digest_sha256: String,
}

/// Fail-closed policy controlling digest-pinned OCI plugin pulls.
#[derive(Clone, Debug)]
pub struct OciFetchPolicy {
    pub egress_tier: EgressTier,
    pub allow_lan_rfc1918: bool,
    pub pqc_strict_tls: bool,
    pub max_artifact_bytes: u64,
    pub allowed_registries: Vec<String>,
    /// Additional HTTPS CDN hosts allowed exclusively for OCI blob redirects.
    pub allowed_redirect_hosts: Vec<String>,
    pub max_redirects: u8,
    pub timeout_secs: u64,
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Test-only address override preserving real `tokio-rustls` SNI and SSRF checks.
    pub tls_addr_override: Option<SocketAddr>,
}

/// Verified OCI plugin blob returned after constant-time SHA-256 verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciPulledBlob {
    pub reference: String,
    pub manifest_digest_sha256: String,
    pub digest_sha256: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciImageManifest {
    schema_version: u32,
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciDescriptor {
    media_type: String,
    digest: String,
    size: u64,
}

/// Installs `rustls`'s `ring` crypto provider as the process default (idempotent).
pub fn ensure_ring_rustls_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_ascii_digits_nonempty(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn ct_verify_sha256_hex(
    actual: &[u8; 32],
    expected_hex: &str,
    context: &str,
) -> Result<String, SandboxError> {
    let actual_hex = hex_encode_32(actual);
    if actual_hex
        .as_bytes()
        .ct_eq(expected_hex.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(SandboxError::PolicyDenied(format!(
            "OCI {context} SHA-256 digest mismatch"
        )));
    }
    Ok(actual_hex)
}

/// Strictly parses an `oci://<registry>/<repository>@sha256:<64hex>` URI.
///
/// Rejects mutable `:tag` suffixes, non-`oci://` schemes, userinfo, backslashes,
/// fragments, traversal, bare hosts (except `localhost`), whitespace, and control chars.
pub fn parse_digest_pinned_oci_reference(raw: &str) -> Result<OciPinnedReference, SandboxError> {
    if raw.is_empty() || raw.len() > MAX_OCI_REF_BYTES {
        return Err(SandboxError::PolicyDenied(
            "OCI reference must be 1..=512 bytes".to_owned(),
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::PolicyDenied(
            "OCI reference contains whitespace, control, or invisible characters".to_owned(),
        ));
    }
    let Some(without_scheme) = raw.strip_prefix("oci://") else {
        return Err(SandboxError::PolicyDenied(
            "OCI reference must use the oci:// scheme".to_owned(),
        ));
    };
    let Some((target, digest)) = without_scheme.split_once("@sha256:") else {
        return Err(SandboxError::PolicyDenied(
            "OCI reference must be pinned with @sha256:<64 lowercase hex>".to_owned(),
        ));
    };
    if target.contains('@') || digest.contains('@') {
        return Err(SandboxError::PolicyDenied(
            "OCI reference cannot contain multiple '@'".to_owned(),
        ));
    }
    if target.contains('\\') || target.contains('#') || target.contains('?') {
        return Err(SandboxError::PolicyDenied(
            "OCI reference cannot contain backslash, query, or fragment".to_owned(),
        ));
    }
    if !is_lower_sha256_hex(digest) {
        return Err(SandboxError::PolicyDenied(
            "OCI digest must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    let Some((registry_raw, repository)) = target.split_once('/') else {
        return Err(SandboxError::PolicyDenied(
            "OCI reference must include <registry>/<repository>".to_owned(),
        ));
    };
    if registry_raw.is_empty() || registry_raw.contains('@') {
        return Err(SandboxError::PolicyDenied(
            "OCI registry host is empty or contains userinfo".to_owned(),
        ));
    }
    let (host_raw, port_opt) = split_authority_host_port(registry_raw)?;
    let port = port_opt.unwrap_or(443);
    let host = host_raw.to_ascii_lowercase();
    let registry = registry_raw.to_ascii_lowercase();
    if host != "localhost" && !host.contains('.') {
        return Err(SandboxError::PolicyDenied(
            "OCI registry host must be a qualified domain or localhost".to_owned(),
        ));
    }
    if repository.is_empty()
        || repository.contains(':')
        || repository.contains('%')
        || repository.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
    {
        return Err(SandboxError::PolicyDenied(
            "OCI repository is empty, contains mutable tag, encoded chars, or traversal segment"
                .to_owned(),
        ));
    }
    Ok(OciPinnedReference {
        registry,
        host,
        port,
        repository: repository.to_owned(),
        digest_sha256: digest.to_owned(),
    })
}

fn authority_matches_allowlist_entry(entry: &str, authority: &str, host: &str, port: u16) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case(authority) {
        return true;
    }
    // Bare hostname allowlist entries only authorize the standard HTTPS port (443).
    if let Ok((entry_host, entry_port)) = split_authority_host_port(trimmed) {
        return entry_host.eq_ignore_ascii_case(host) && entry_port.unwrap_or(443) == port;
    }
    false
}

fn parse_redirect_https_target(raw: &str) -> Result<(String, String, u16, String), SandboxError> {
    if raw.is_empty()
        || raw.len() > MAX_OCI_REF_BYTES * 4
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::RedirectBlocked {
            location: "<invalid-redirect-chars>".to_owned(),
        });
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(SandboxError::RedirectBlocked {
            location: raw.to_owned(),
        });
    };
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (a, tail) = rest.split_at(idx);
            let p = if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            };
            (a, p)
        }
        None => (rest, "/".to_owned()),
    };
    let lower_raw = raw.to_ascii_lowercase();
    if authority.contains('@')
        || authority.contains('\\')
        || rest.contains('#')
        || path_and_query.contains('\\')
        || lower_raw.contains("%00")
        || lower_raw.contains("%0a")
        || lower_raw.contains("%0d")
    {
        return Err(SandboxError::RedirectBlocked {
            location: raw.to_owned(),
        });
    }
    let (host_raw, port_opt) =
        split_authority_host_port(authority).map_err(|_| SandboxError::RedirectBlocked {
            location: raw.to_owned(),
        })?;
    let port = port_opt.unwrap_or(443);
    if port == 0 {
        return Err(SandboxError::RedirectBlocked {
            location: raw.to_owned(),
        });
    }
    Ok((
        authority.to_ascii_lowercase(),
        host_raw.to_ascii_lowercase(),
        port,
        path_and_query,
    ))
}

async fn https_get_bounded(
    parsed: &OciPinnedReference,
    path: &str,
    accept: &str,
    max_bytes: u64,
    allow_redirects: bool,
    policy: &OciFetchPolicy,
    tls_cfg: &Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, SandboxError> {
    let io_timeout = Duration::from_secs(policy.timeout_secs.clamp(1, 120));
    let max_hops = policy.max_redirects.min(MAX_OCI_REDIRECTS);
    let mut cur_registry = parsed.registry.clone();
    let mut cur_host = parsed.host.clone();
    let mut cur_port = parsed.port;
    let mut cur_path = path.to_owned();
    let mut redirects_followed = 0u8;

    loop {
        let tls_stream = if let Some(override_addr) = policy.tls_addr_override {
            connect_pinned_tls_to_addr(override_addr, &cur_host, Arc::clone(tls_cfg)).await?
        } else {
            dial_pinned_outbound_tls(
                &cur_host,
                cur_port,
                policy.egress_tier,
                policy.allow_lan_rfc1918,
                Arc::clone(tls_cfg),
            )
            .await?
        };

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) =
            tokio::time::timeout(io_timeout, hyper::client::conn::http1::handshake(io))
                .await
                .map_err(|_| {
                    SandboxError::HelperSpawnFailed("OCI HTTP handshake timed out".into())
                })?
                .map_err(|e| {
                    SandboxError::HelperSpawnFailed(format!("OCI HTTP handshake failed: {e}"))
                })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("GET")
            .uri(&cur_path)
            .header(HOST, &cur_registry)
            .header(ACCEPT, accept)
            .header(USER_AGENT, OCI_USER_AGENT)
            .header(CONNECTION, "close")
            .body(Full::new(Bytes::new()))
            .map_err(|e| {
                SandboxError::PolicyDenied(format!("build OCI GET request failed: {e}"))
            })?;

        let mut resp = tokio::time::timeout(io_timeout, sender.send_request(req))
            .await
            .map_err(|_| SandboxError::HelperSpawnFailed("OCI response timed out".into()))?
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("OCI request failed: {e}")))?;

        let header_bytes: usize = resp
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
            .sum();
        if header_bytes > MAX_OCI_RESPONSE_HEADER_BYTES {
            return Err(SandboxError::PolicyDenied(
                "OCI response headers exceed limit".into(),
            ));
        }

        let status = resp.status();
        if allow_redirects
            && matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            )
        {
            if redirects_followed >= max_hops {
                return Err(SandboxError::RedirectBlocked {
                    location: "<max-redirects-exceeded>".to_owned(),
                });
            }
            let mut locs = resp.headers().get_all(LOCATION).iter();
            let Some(loc_val) = locs.next() else {
                return Err(SandboxError::RedirectBlocked {
                    location: "<missing-location>".to_owned(),
                });
            };
            if locs.next().is_some() {
                return Err(SandboxError::RedirectBlocked {
                    location: "<duplicate-location>".to_owned(),
                });
            }
            let loc = loc_val
                .to_str()
                .map_err(|_| SandboxError::RedirectBlocked {
                    location: "<non-utf8-location>".to_owned(),
                })?;
            let (next_registry, next_host, next_port, next_path) =
                parse_redirect_https_target(loc)?;
            parse_and_check_host_ip(&next_host, policy.egress_tier, policy.allow_lan_rfc1918)?;
            let allowed_reg = policy.allowed_registries.iter().any(|r| {
                authority_matches_allowlist_entry(r, &next_registry, &next_host, next_port)
            });
            let allowed_cdn = policy.allowed_redirect_hosts.iter().any(|h| {
                authority_matches_allowlist_entry(h, &next_registry, &next_host, next_port)
            });
            if !allowed_reg && !allowed_cdn {
                return Err(SandboxError::RedirectBlocked {
                    location: loc.to_owned(),
                });
            }
            cur_registry = next_registry;
            cur_host = next_host;
            cur_port = next_port;
            cur_path = next_path;
            redirects_followed = redirects_followed.saturating_add(1);
            continue;
        }

        if status != StatusCode::OK {
            return Err(SandboxError::HelperSpawnFailed(format!(
                "unexpected OCI HTTP status {status}"
            )));
        }

        let mut expected_cl: Option<u64> = None;
        let mut cl_headers = resp.headers().get_all(CONTENT_LENGTH).iter();
        if let Some(cl_val) = cl_headers.next() {
            if cl_headers.next().is_some() {
                return Err(SandboxError::PolicyDenied(
                    "duplicate Content-Length header rejected".into(),
                ));
            }
            let cl_str = cl_val.to_str().map_err(|_| {
                SandboxError::PolicyDenied("non-UTF-8 Content-Length header".into())
            })?;
            if !is_ascii_digits_nonempty(cl_str) {
                return Err(SandboxError::PolicyDenied(
                    "invalid Content-Length header".into(),
                ));
            }
            let cl: u64 = cl_str
                .parse()
                .map_err(|_| SandboxError::PolicyDenied("invalid Content-Length header".into()))?;
            if cl > max_bytes {
                return Err(SandboxError::BodyTooLarge {
                    actual: cl,
                    limit: max_bytes,
                });
            }
            expected_cl = Some(cl);
        }

        let mut buf = Vec::new();
        let body = resp.body_mut();
        while let Some(frame_res) = tokio::time::timeout(io_timeout, body.frame())
            .await
            .map_err(|_| SandboxError::HelperSpawnFailed("OCI body read timed out".into()))?
        {
            let frame = frame_res
                .map_err(|e| SandboxError::HelperSpawnFailed(format!("OCI body error: {e}")))?;
            if let Ok(data) = frame.into_data() {
                let next_len = (buf.len() as u64).saturating_add(data.len() as u64);
                if next_len > max_bytes {
                    return Err(SandboxError::BodyTooLarge {
                        actual: next_len,
                        limit: max_bytes,
                    });
                }
                buf.extend_from_slice(&data);
            }
        }
        if let Some(cl) = expected_cl
            && buf.len() as u64 != cl
        {
            return Err(SandboxError::PolicyDenied(format!(
                "OCI response body length {} does not match Content-Length {cl}",
                buf.len()
            )));
        }
        return Ok(buf);
    }
}

/// Pulls a single-layer digest-pinned OCI v1.1 artifact over HTTPS (`rustls` + `ring`)
/// and verifies both manifest and blob SHA-256 digests in constant time.
pub async fn pull_verified_oci_blob(
    raw_ref: &str,
    policy: &OciFetchPolicy,
) -> Result<OciPulledBlob, SandboxError> {
    if policy.egress_tier == EgressTier::AirgapLocal {
        return Err(SandboxError::PolicyDenied(
            "OCI fetch is forbidden under AirgapLocal egress tier".to_owned(),
        ));
    }
    if policy.max_artifact_bytes == 0 || policy.max_artifact_bytes > MAX_OCI_ARTIFACT_BYTES {
        return Err(SandboxError::PolicyDenied(format!(
            "max_artifact_bytes must be in 1..={MAX_OCI_ARTIFACT_BYTES}"
        )));
    }
    let parsed = parse_digest_pinned_oci_reference(raw_ref)?;
    if !policy
        .allowed_registries
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&parsed.registry))
    {
        return Err(SandboxError::PolicyDenied(format!(
            "OCI registry '{}' is not in allowed_registries",
            parsed.registry
        )));
    }
    parse_and_check_host_ip(&parsed.host, policy.egress_tier, policy.allow_lan_rfc1918)?;

    ensure_ring_rustls_provider();
    let tls_cfg = match policy.tls_config.clone() {
        Some(cfg) => cfg,
        None if policy.pqc_strict_tls => Arc::new(build_pqc_required_rustls_client_config()?),
        None => Arc::new(build_rustls_client_config()?),
    };

    let manifest_path = format!(
        "/v2/{}/manifests/sha256:{}",
        parsed.repository, parsed.digest_sha256
    );
    let manifest_bytes = https_get_bounded(
        &parsed,
        &manifest_path,
        OCI_MANIFEST_ACCEPT,
        MAX_OCI_MANIFEST_BYTES,
        false,
        policy,
        &tls_cfg,
    )
    .await?;
    let manifest_digest: [u8; 32] = Sha256::digest(&manifest_bytes).into();
    let manifest_digest_hex =
        ct_verify_sha256_hex(&manifest_digest, &parsed.digest_sha256, "manifest")?;

    let manifest: OciImageManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| SandboxError::PolicyDenied(format!("invalid OCI image manifest JSON: {e}")))?;
    if manifest.schema_version != 2 {
        return Err(SandboxError::PolicyDenied(format!(
            "unsupported OCI manifest schemaVersion {}",
            manifest.schema_version
        )));
    }
    if manifest.layers.len() != 1 {
        return Err(SandboxError::PolicyDenied(format!(
            "OCI plugin artifact must contain exactly 1 layer, found {}",
            manifest.layers.len()
        )));
    }
    let layer = &manifest.layers[0];
    if layer.media_type.trim().is_empty()
        || layer.media_type.len() > 256
        || layer
            .media_type
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::PolicyDenied(
            "OCI layer mediaType is empty, oversized, or contains unsafe characters".to_owned(),
        ));
    }
    let Some(layer_hex) = layer.digest.strip_prefix("sha256:") else {
        return Err(SandboxError::PolicyDenied(
            "OCI layer digest must use sha256: prefix".to_owned(),
        ));
    };
    if !is_lower_sha256_hex(layer_hex) {
        return Err(SandboxError::PolicyDenied(
            "OCI layer digest must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    if layer.size > policy.max_artifact_bytes {
        return Err(SandboxError::BodyTooLarge {
            actual: layer.size,
            limit: policy.max_artifact_bytes,
        });
    }

    let blob_path = format!("/v2/{}/blobs/sha256:{layer_hex}", parsed.repository);
    let blob_bytes = https_get_bounded(
        &parsed,
        &blob_path,
        OCI_BLOB_ACCEPT,
        policy.max_artifact_bytes,
        true,
        policy,
        &tls_cfg,
    )
    .await?;
    if blob_bytes.len() as u64 != layer.size {
        return Err(SandboxError::PolicyDenied(format!(
            "OCI blob byte length {} does not match manifest size {}",
            blob_bytes.len(),
            layer.size
        )));
    }
    let actual_blob_digest: [u8; 32] = Sha256::digest(&blob_bytes).into();
    let blob_digest_hex = ct_verify_sha256_hex(&actual_blob_digest, layer_hex, "blob")?;

    Ok(OciPulledBlob {
        reference: raw_ref.to_owned(),
        manifest_digest_sha256: manifest_digest_hex,
        digest_sha256: blob_digest_hex,
        media_type: layer.media_type.clone(),
        bytes: blob_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_tls_pair(hosts: Vec<String>) -> (tokio_rustls::TlsAcceptor, Arc<rustls::ClientConfig>) {
        let mut ca_params = CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|e| panic!("ca params: {e}"));
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "srx-oci-test-ca");
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .unwrap_or_else(|e| panic!("ca key: {e}"));
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .unwrap_or_else(|e| panic!("ca self_signed: {e}"));
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let srv_params =
            CertificateParams::new(hosts).unwrap_or_else(|e| panic!("srv params: {e}"));
        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .unwrap_or_else(|e| panic!("srv key: {e}"));
        let srv_cert = srv_params
            .signed_by(&srv_key, &ca_issuer)
            .unwrap_or_else(|e| panic!("srv sign: {e}"));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|e| panic!("srv versions: {e}"))
            .with_no_client_auth()
            .with_single_cert(
                vec![srv_cert.der().clone()],
                PrivateKeyDer::try_from(srv_key.serialize_der())
                    .unwrap_or_else(|e| panic!("srv der: {e}")),
            )
            .unwrap_or_else(|e| panic!("srv cfg: {e}"));

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ca_cert.der().clone())
            .unwrap_or_else(|e| panic!("add root: {e}"));
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|e| panic!("cli versions: {e}"))
            .with_root_certificates(roots)
            .with_no_client_auth();

        (
            tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)),
            Arc::new(client_cfg),
        )
    }

    async fn spawn_oci_server(
        acceptor: tokio_rustls::TlsAcceptor,
        manifest_path: String,
        manifest_bytes: Vec<u8>,
        blob_path: String,
        blob_bytes: Vec<u8>,
        max_conns: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"));
        let handle = tokio::spawn(async move {
            for _ in 0..max_conns {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut buf = vec![0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("");
                let (status, content_type, body) = if target == manifest_path {
                    ("200 OK", OCI_MANIFEST_ACCEPT, manifest_bytes.as_slice())
                } else if target == blob_path {
                    ("200 OK", OCI_BLOB_ACCEPT, blob_bytes.as_slice())
                } else {
                    ("404 Not Found", "text/plain", b"not found".as_slice())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(body).await;
            }
        });
        (addr, handle)
    }

    #[test]
    fn parses_strict_digest_pinned_oci_ref_and_rejects_mutable_tags() -> Result<(), SandboxError> {
        let digest = "ab".repeat(32);
        let uri = format!("oci://ghcr.io/sharbhdev/plugins/lint@sha256:{digest}");
        let parsed = parse_digest_pinned_oci_reference(&uri)?;
        assert_eq!(parsed.registry, "ghcr.io");
        assert_eq!(parsed.host, "ghcr.io");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.repository, "sharbhdev/plugins/lint");
        assert_eq!(parsed.digest_sha256, digest);

        let with_port = parse_digest_pinned_oci_reference(&format!(
            "oci://GHCR.IO:8443/acme/p@sha256:{digest}"
        ))?;
        assert_eq!(with_port.registry, "ghcr.io:8443");
        assert_eq!(with_port.host, "ghcr.io");
        assert_eq!(with_port.port, 8443);

        for bad in [
            format!("https://ghcr.io/acme/p@sha256:{digest}"),
            "oci://ghcr.io/acme/p:latest".to_owned(),
            format!("oci://ghcr.io/acme/p:v1@sha256:{digest}"),
            format!("oci://ghcr.io/acme/p@sha256:{}", "AB".repeat(32)),
            format!("oci://ghcr.io/acme/../p@sha256:{digest}"),
            format!("oci://user@ghcr.io/acme/p@sha256:{digest}"),
            format!("oci://barehost/acme/p@sha256:{digest}"),
            format!("oci://ghcr.io/acme/p?foo=bar@sha256:{digest}"),
            format!("oci://ghcr.io/acme/p#frag@sha256:{digest}"),
            format!("oci://ghcr.io/acme\\p@sha256:{digest}"),
            format!("oci://ghcr.io/acme/%2e%2e/p@sha256:{digest}"),
            format!("oci://ghcr.io/acme/p%2fother@sha256:{digest}"),
        ] {
            assert!(
                parse_digest_pinned_oci_reference(&bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }
        Ok(())
    }

    #[test]
    fn pull_verified_oci_blob_denies_airgap_and_unlisted_registries_offline() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime build failed: {e}"));
        let digest = "ab".repeat(32);
        let uri = format!("oci://ghcr.io/sharbhdev/plugins/lint@sha256:{digest}");

        let airgap = OciFetchPolicy {
            egress_tier: EgressTier::AirgapLocal,
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            max_artifact_bytes: 1024 * 1024,
            allowed_registries: vec!["ghcr.io".to_owned()],
            allowed_redirect_hosts: Vec::new(),
            max_redirects: MAX_OCI_REDIRECTS,
            timeout_secs: 5,
            tls_config: None,
            tls_addr_override: None,
        };
        let err_airgap = rt.block_on(pull_verified_oci_blob(&uri, &airgap));
        assert!(matches!(err_airgap, Err(SandboxError::PolicyDenied(_))));

        let unlisted = OciFetchPolicy {
            egress_tier: EgressTier::InternetRelay,
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            max_artifact_bytes: 1024 * 1024,
            allowed_registries: vec!["mirror.corp.example".to_owned()],
            allowed_redirect_hosts: Vec::new(),
            max_redirects: MAX_OCI_REDIRECTS,
            timeout_secs: 5,
            tls_config: None,
            tls_addr_override: None,
        };
        let err_reg = rt.block_on(pull_verified_oci_blob(&uri, &unlisted));
        assert!(matches!(err_reg, Err(SandboxError::PolicyDenied(_))));
    }

    #[test]
    fn pull_verified_oci_blob_loopback_tls_verifies_and_rejects_tampering_or_oversize() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime build failed: {e}"));

        rt.block_on(async {
            let blob = b"sharbh-wasm-plugin-bytes-v1".to_vec();
            let blob_sha = hex_encode_32(&Sha256::digest(&blob).into());
            let media_type = "application/vnd.wasm.content.layer.v1+wasm";
            let manifest_json = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{{"mediaType":"{media_type}","digest":"sha256:{blob_sha}","size":{}}}]}}"#,
                blob.len()
            );
            let manifest_bytes = manifest_json.into_bytes();
            let manifest_sha = hex_encode_32(&Sha256::digest(&manifest_bytes).into());
            let manifest_path = format!(
                "/v2/sharbhdev/plugins/lint/manifests/sha256:{manifest_sha}"
            );
            let blob_path = format!("/v2/sharbhdev/plugins/lint/blobs/sha256:{blob_sha}");
            let uri = format!(
                "oci://ghcr.io/sharbhdev/plugins/lint@sha256:{manifest_sha}"
            );

            // 1. Valid manifest + blob roundtrip.
            let (acceptor, client_cfg) = make_tls_pair(vec!["ghcr.io".to_owned()]);
            let (addr, server) = spawn_oci_server(
                acceptor,
                manifest_path.clone(),
                manifest_bytes.clone(),
                blob_path.clone(),
                blob.clone(),
                2,
            )
            .await;
            let policy = OciFetchPolicy {
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                pqc_strict_tls: false,
                max_artifact_bytes: 1024 * 1024,
                allowed_registries: vec!["ghcr.io".to_owned()],
                allowed_redirect_hosts: Vec::new(),
                max_redirects: MAX_OCI_REDIRECTS,
                timeout_secs: 5,
                tls_config: Some(Arc::clone(&client_cfg)),
                tls_addr_override: Some(addr),
            };
            let pulled = pull_verified_oci_blob(&uri, &policy)
                .await
                .unwrap_or_else(|e| panic!("expected valid OCI pull: {e}"));
            let _ = server.await;
            assert_eq!(pulled.reference, uri);
            assert_eq!(pulled.manifest_digest_sha256, manifest_sha);
            assert_eq!(pulled.digest_sha256, blob_sha);
            assert_eq!(pulled.media_type, media_type);
            assert_eq!(pulled.bytes, blob);

            // 2. Tampered blob (flipped byte) rejected with PolicyDenied.
            let mut tampered = blob.clone();
            tampered[0] ^= 0x01;
            let (acceptor2, client_cfg2) = make_tls_pair(vec!["ghcr.io".to_owned()]);
            let (addr2, server2) = spawn_oci_server(
                acceptor2,
                manifest_path.clone(),
                manifest_bytes.clone(),
                blob_path.clone(),
                tampered,
                2,
            )
            .await;
            let tampered_policy = OciFetchPolicy {
                tls_config: Some(Arc::clone(&client_cfg2)),
                tls_addr_override: Some(addr2),
                ..policy.clone()
            };
            let tamper_err = pull_verified_oci_blob(&uri, &tampered_policy).await;
            let _ = server2.await;
            assert!(
                matches!(tamper_err, Err(SandboxError::PolicyDenied(_))),
                "expected PolicyDenied on tampered blob, got {tamper_err:?}"
            );

            // 3. Oversized layer relative to max_artifact_bytes rejected with BodyTooLarge.
            let (acceptor3, client_cfg3) = make_tls_pair(vec!["ghcr.io".to_owned()]);
            let (addr3, server3) = spawn_oci_server(
                acceptor3,
                manifest_path,
                manifest_bytes,
                blob_path,
                blob.clone(),
                1,
            )
            .await;
            let small_cap = (blob.len() - 1) as u64;
            let oversize_policy = OciFetchPolicy {
                max_artifact_bytes: small_cap,
                tls_config: Some(client_cfg3),
                tls_addr_override: Some(addr3),
                ..policy
            };
            let size_err = pull_verified_oci_blob(&uri, &oversize_policy).await;
            let _ = server3.await;
            assert!(
                matches!(
                    size_err,
                    Err(SandboxError::BodyTooLarge { actual, limit })
                        if actual == blob.len() as u64 && limit == small_cap
                ),
                "expected BodyTooLarge on oversized layer, got {size_err:?}"
            );
        });
    }

    #[test]
    fn pull_verified_oci_blob_follows_allowlisted_https_redirect_and_blocks_unlisted_or_http() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime build failed: {e}"));

        rt.block_on(async {
            let blob = b"sharbh-cdn-redirected-wasm".to_vec();
            let blob_sha = hex_encode_32(&Sha256::digest(&blob).into());
            let manifest_json = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{{"mediaType":"application/vnd.wasm.content.layer.v1+wasm","digest":"sha256:{blob_sha}","size":{}}}]}}"#,
                blob.len()
            );
            let manifest_bytes = manifest_json.into_bytes();
            let manifest_sha = hex_encode_32(&Sha256::digest(&manifest_bytes).into());
            let manifest_path = format!(
                "/v2/sharbhdev/plugins/lint/manifests/sha256:{manifest_sha}"
            );
            let blob_path = format!("/v2/sharbhdev/plugins/lint/blobs/sha256:{blob_sha}");
            let cdn_path = format!("/blobs/sha256:{blob_sha}");
            let uri = format!(
                "oci://ghcr.io/sharbhdev/plugins/lint@sha256:{manifest_sha}"
            );

            let run_server = |acceptor: tokio_rustls::TlsAcceptor,
                              location: String,
                              max_conns: usize| {
                let m_path = manifest_path.clone();
                let m_bytes = manifest_bytes.clone();
                let b_path = blob_path.clone();
                let c_path = cdn_path.clone();
                let b_bytes = blob.clone();
                async move {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .unwrap_or_else(|e| panic!("bind: {e}"));
                    let addr = listener
                        .local_addr()
                        .unwrap_or_else(|e| panic!("addr: {e}"));
                    let handle = tokio::spawn(async move {
                        for _ in 0..max_conns {
                            let Ok((tcp, _)) = listener.accept().await else {
                                break;
                            };
                            let Ok(mut tls) = acceptor.accept(tcp).await else {
                                continue;
                            };
                            let mut buf = vec![0u8; 4096];
                            let n = tls.read(&mut buf).await.unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let target = req
                                .lines()
                                .next()
                                .unwrap_or("")
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or("");
                            let resp = if target == m_path {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: {OCI_MANIFEST_ACCEPT}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    m_bytes.len()
                                );
                                let _ = tls.write_all(head.as_bytes()).await;
                                let _ = tls.write_all(&m_bytes).await;
                                continue;
                            } else if target == b_path {
                                format!(
                                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                            } else if target == c_path {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: {OCI_BLOB_ACCEPT}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    b_bytes.len()
                                );
                                let _ = tls.write_all(head.as_bytes()).await;
                                let _ = tls.write_all(&b_bytes).await;
                                continue;
                            } else {
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_owned()
                            };
                            let _ = tls.write_all(resp.as_bytes()).await;
                        }
                    });
                    (addr, handle)
                }
            };

            let https_loc = format!("https://cdn.ghcr.test{cdn_path}");
            let (acc1, cli1) = make_tls_pair(vec!["ghcr.io".to_owned(), "cdn.ghcr.test".to_owned()]);
            let (addr1, srv1) = run_server(acc1, https_loc.clone(), 3).await;
            let ok_policy = OciFetchPolicy {
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                pqc_strict_tls: false,
                max_artifact_bytes: 1024 * 1024,
                allowed_registries: vec!["ghcr.io".to_owned()],
                allowed_redirect_hosts: vec!["cdn.ghcr.test".to_owned()],
                max_redirects: MAX_OCI_REDIRECTS,
                timeout_secs: 5,
                tls_config: Some(cli1),
                tls_addr_override: Some(addr1),
            };
            let pulled = pull_verified_oci_blob(&uri, &ok_policy)
                .await
                .unwrap_or_else(|e| panic!("expected allowlisted redirect pull: {e}"));
            let _ = srv1.await;
            assert_eq!(pulled.bytes, blob);

            // Unlisted CDN host fails closed.
            let (acc2, cli2) = make_tls_pair(vec!["ghcr.io".to_owned(), "cdn.ghcr.test".to_owned()]);
            let (addr2, srv2) = run_server(acc2, https_loc, 2).await;
            let unlisted_policy = OciFetchPolicy {
                allowed_redirect_hosts: Vec::new(),
                tls_config: Some(cli2),
                tls_addr_override: Some(addr2),
                ..ok_policy.clone()
            };
            let unlisted_err = pull_verified_oci_blob(&uri, &unlisted_policy).await;
            let _ = srv2.await;
            assert!(matches!(unlisted_err, Err(SandboxError::RedirectBlocked { .. })));

            // HTTP downgrade redirect fails closed.
            let http_loc = format!("http://cdn.ghcr.test{cdn_path}");
            let (acc3, cli3) = make_tls_pair(vec!["ghcr.io".to_owned(), "cdn.ghcr.test".to_owned()]);
            let (addr3, srv3) = run_server(acc3, http_loc, 2).await;
            let downgrade_policy = OciFetchPolicy {
                tls_config: Some(cli3),
                tls_addr_override: Some(addr3),
                ..ok_policy
            };
            let downgrade_err = pull_verified_oci_blob(&uri, &downgrade_policy).await;
            let _ = srv3.await;
            assert!(matches!(downgrade_err, Err(SandboxError::RedirectBlocked { .. })));
        });
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn pull_verified_oci_blob_pqc_strict_tls_fails_closed_without_pqc_tls_feature() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime build failed: {e}"));
        let digest = "ab".repeat(32);
        let uri = format!("oci://ghcr.io/sharbhdev/plugins/lint@sha256:{digest}");
        let policy = OciFetchPolicy {
            egress_tier: EgressTier::InternetRelay,
            allow_lan_rfc1918: false,
            pqc_strict_tls: true,
            max_artifact_bytes: 1024 * 1024,
            allowed_registries: vec!["ghcr.io".to_owned()],
            allowed_redirect_hosts: Vec::new(),
            max_redirects: MAX_OCI_REDIRECTS,
            timeout_secs: 5,
            tls_config: None,
            tls_addr_override: None,
        };
        let err = rt.block_on(pull_verified_oci_blob(&uri, &policy));
        assert!(matches!(err, Err(SandboxError::PolicyDenied(_))));
    }

    #[test]
    fn redirect_allowlist_enforces_exact_port_binding() {
        assert!(authority_matches_allowlist_entry(
            "cdn.ghcr.test",
            "cdn.ghcr.test",
            "cdn.ghcr.test",
            443
        ));
        assert!(authority_matches_allowlist_entry(
            "cdn.ghcr.test",
            "cdn.ghcr.test:443",
            "cdn.ghcr.test",
            443
        ));
        assert!(!authority_matches_allowlist_entry(
            "cdn.ghcr.test",
            "cdn.ghcr.test:8443",
            "cdn.ghcr.test",
            8443
        ));
        assert!(authority_matches_allowlist_entry(
            "cdn.ghcr.test:8443",
            "cdn.ghcr.test:8443",
            "cdn.ghcr.test",
            8443
        ));
        assert!(parse_redirect_https_target("https://cdn.ghcr.test/a%0db").is_err());
    }
}
