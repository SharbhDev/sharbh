//! Security policy, CSP split, `PairingTicket` auth, SAS codes, and `ZeroizeOnDrop` sessions.

use crate::error::WebError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_icons::theme::{ThemeFamily, ThemeId};
use srx_kit::{UiDensity, WebGpuFailoverState};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{EgressTier, PairingTicket, PeerRole, SurfaceKind};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum `PairingTicket` and `/r/<slug>` TTL (`120 s` per `INV-SURF-07`).
pub const MAX_PAIRING_TTL_NS: i64 = 120 * 1_000_000_000;
/// Maximum active web session duration (`8 h`).
pub const MAX_SESSION_TTL_NS: i64 = 8 * 3600 * 1_000_000_000;
/// Rate-limit window for pairing claims (`60 s`).
pub const RATE_WINDOW_NS: i64 = 60 * 1_000_000_000;
/// Maximum pairing claim attempts per client IP per rate window.
pub const MAX_PAIRING_PER_IP: u32 = 16;
/// Maximum pending opaque `/r/<slug>` entries held in memory.
pub const MAX_SLUG_ENTRIES: usize = 256;
/// Maximum unexpired replay-tracked pairing nonces held in memory.
pub const MAX_USED_NONCES: usize = 4096;
/// Maximum active in-memory web sessions.
pub const MAX_ACTIVE_SESSIONS: usize = 256;
/// Maximum tracked client IP rate-limit buckets.
pub const MAX_IP_RATE_BUCKETS: usize = 4096;
/// Maximum in-memory audit events retained by `WebAuthState`.
pub const MAX_AUDIT_EVENTS: usize = 64;
pub use crate::csp::{
    DOCUMENT_CSP, EDITOR_DOCUMENT_CSP, MAX_RELAY_URL_BYTES, STATIC_NO_JS_CSP, validate_relay_url,
};

static ENTROPY_SEQ: AtomicU64 = AtomicU64::new(1);

/// Runtime configuration for `srx web serve` and `app.sharbh.dev`.
#[derive(Debug, Clone)]
pub struct WebSecurityConfig {
    pub bind: String,
    pub root_dir: Option<PathBuf>,
    pub workspace_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub relay_urls: Vec<String>,
    pub egress: EgressTier,
    pub allow_remote: bool,
    pub surface_config_path: Option<PathBuf>,
}

impl Default for WebSecurityConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:3773".to_owned(),
            root_dir: None,
            workspace_dir: None,
            state_dir: None,
            relay_urls: Vec::new(),
            egress: EgressTier::AirgapLocal,
            allow_remote: false,
            surface_config_path: None,
        }
    }
}

/// Returns `true` when `bind` targets a loopback address (`127.0.0.1`, `::1`, or `localhost`).
pub fn is_loopback_bind(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    if let Some((host, port)) = bind.rsplit_once(':')
        && port.parse::<u16>().is_ok()
    {
        let bare = host.trim_matches(['[', ']']);
        return bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1";
    }
    false
}

/// Validates the complete server configuration fail-closed before binding sockets.
pub fn validate_config(cfg: &WebSecurityConfig) -> Result<(), WebError> {
    let valid_bind = cfg.bind.parse::<SocketAddr>().is_ok()
        || cfg
            .bind
            .rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
    if !valid_bind {
        return Err(WebError::BadRequest(format!(
            "Invalid bind address '{}'.",
            cfg.bind
        )));
    }
    if !is_loopback_bind(&cfg.bind) && !cfg.allow_remote {
        return Err(WebError::Forbidden(format!(
            "Refusing non-loopback bind '{}' without --allow-remote.",
            cfg.bind
        )));
    }
    for url in &cfg.relay_urls {
        let _ = validate_relay_url(url, cfg.egress)?;
    }
    Ok(())
}

/// Returns the normative HTTP response headers for top-level HTML documents (`specs/surfaces.md` §6.8).
pub fn document_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Cross-Origin-Opener-Policy", "same-origin".to_owned()),
        ("Cross-Origin-Embedder-Policy", "require-corp".to_owned()),
        ("X-Frame-Options", "DENY".to_owned()),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Referrer-Policy", "no-referrer".to_owned()),
        (
            "Permissions-Policy",
            "camera=(self), microphone=(), geolocation=()".to_owned(),
        ),
        ("Cache-Control", "no-store".to_owned()),
        ("Content-Security-Policy", STATIC_NO_JS_CSP.to_owned()),
    ]
}

/// Returns the normative HTTP response headers for the `/editor` `wasm32` island document.
pub fn editor_document_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Cross-Origin-Opener-Policy", "same-origin".to_owned()),
        ("Cross-Origin-Embedder-Policy", "require-corp".to_owned()),
        ("X-Frame-Options", "DENY".to_owned()),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Referrer-Policy", "no-referrer".to_owned()),
        (
            "Permissions-Policy",
            "camera=(self), microphone=(), geolocation=()".to_owned(),
        ),
        ("Cache-Control", "no-store".to_owned()),
        ("Content-Security-Policy", EDITOR_DOCUMENT_CSP.to_owned()),
    ]
}

/// Returns the HTTP response headers for the Dedicated Worker script (`VER-SURF-67`).
///
/// Only the Worker response header extends `connect-src` with operator-pinned relay URLs.
pub fn worker_headers(cfg: &WebSecurityConfig) -> Result<Vec<(&'static str, String)>, WebError> {
    let csp = crate::csp::build_worker_csp(&cfg.relay_urls, cfg.egress)?;
    Ok(vec![
        ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Cache-Control", "no-store".to_owned()),
        ("Content-Security-Policy", csp),
    ])
}

/// Canonical signing payload for a [`PairingTicket`] (matches `crates/srx-relay/src/push.rs`).
pub fn pairing_ticket_signing_bytes(ticket: &PairingTicket) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + 16 + 32 + 1 + 1 + 32 + 8 + 16);
    out.extend_from_slice(b"srx.pair.v1");
    out.extend_from_slice(&ticket.ticket_id);
    out.extend_from_slice(&ticket.host_node_id);
    out.push(ticket.intended_surface as u8);
    out.push(ticket.max_role as u8);
    push_opt_str(&mut out, ticket.lan_hint.as_deref());
    push_opt_str(&mut out, ticket.relay_hint.as_deref());
    out.extend_from_slice(&ticket.nonce);
    out.extend_from_slice(&ticket.expires_ns.to_le_bytes());
    out
}

fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => out.push(0),
        Some(s) => {
            let bytes = s.as_bytes();
            out.push(1);
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }
}

/// Returns a deterministic 6-digit visual SAS verification code (`"NNN-NNN"`).
pub fn compute_sas_code(ticket: &PairingTicket, session_salt: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.sas.v1");
    hasher.update(ticket.host_node_id);
    hasher.update(ticket.nonce);
    hasher.update(session_salt);
    let digest = hasher.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03}-{:03}", num / 1_000, num % 1_000)
}

/// Derives fresh 32-byte key material from OS CSPRNG, `RandomState`, clock, and label.
pub fn derive_ephemeral_bytes(label: &[u8], counter: u64) -> [u8; 32] {
    let now = system_now_ns();
    let seq = ENTROPY_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(b"srx.web.entropy.v2");
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut os_bytes = [0u8; 32];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut os_bytes).is_ok()
        {
            hasher.update(os_bytes);
        }
        os_bytes.zeroize();
    }
    for i in 0u64..4 {
        let mut rs = RandomState::new().build_hasher();
        rs.write_u64(i);
        rs.write_u64(seq);
        hasher.update(rs.finish().to_le_bytes());
    }
    hasher.update(label);
    hasher.update(now.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(counter.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da: [u8; 32] = Sha256::digest(a.as_bytes()).into();
    let db: [u8; 32] = Sha256::digest(b.as_bytes()).into();
    constant_time_eq_32(&da, &db)
}

fn is_valid_session_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Mints a short-lived Ed25519-signed [`PairingTicket`] (`1..=120 s` TTL).
pub fn mint_signed_ticket(
    signing_key: &SigningKey,
    ttl_secs: u64,
    now_ns: i64,
    relay_hint: Option<String>,
    seed_counter: u64,
) -> Result<PairingTicket, WebError> {
    if ttl_secs == 0 || ttl_secs > 120 {
        return Err(WebError::PairingTicketRejected(
            "TTL must be between 1 and 120 seconds.".to_owned(),
        ));
    }
    if let Some(ref hint) = relay_hint
        && (hint.len() > MAX_RELAY_URL_BYTES || hint.chars().any(char::is_control))
    {
        return Err(WebError::PairingTicketRejected(
            "relay_hint exceeds 512 bytes or contains control characters.".to_owned(),
        ));
    }
    let tid_full = derive_ephemeral_bytes(b"ticket_id", seed_counter);
    let mut ticket_id = [0u8; 16];
    ticket_id.copy_from_slice(&tid_full[..16]);
    let nonce = derive_ephemeral_bytes(b"nonce", seed_counter);
    let mut ticket = PairingTicket {
        ticket_id,
        host_node_id: signing_key.verifying_key().to_bytes(),
        intended_surface: SurfaceKind::Web,
        max_role: PeerRole::Operator,
        lan_hint: Some("127.0.0.1".to_owned()),
        relay_hint,
        nonce,
        expires_ns: now_ns.saturating_add((ttl_secs as i64).saturating_mul(1_000_000_000)),
        host_sig: [0u8; 64],
    };
    let msg = pairing_ticket_signing_bytes(&ticket);
    ticket.host_sig = signing_key.sign(&msg).to_bytes();
    Ok(ticket)
}

/// Ephemeral in-memory session key zeroized immediately on drop (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WebSessionKey(pub [u8; 32]);

fn default_ui_density() -> UiDensity {
    UiDensity::Normal
}

fn default_theme_slug() -> String {
    "sharbh-dark".to_owned()
}

fn default_morph_profile() -> String {
    "auto".to_owned()
}

/// Returns the canonical family slug for a built-in [`ThemeId`].
#[must_use]
pub const fn theme_family_slug(id: ThemeId) -> &'static str {
    match id.family() {
        Some(f) => f.slug(),
        None => "hc",
    }
}

/// Returns the canonical family slug for a unified [`srx_icons::community::ThemeRef`].
#[must_use]
pub const fn theme_ref_family_slug(theme_ref: srx_icons::community::ThemeRef) -> &'static str {
    match theme_ref {
        srx_icons::community::ThemeRef::Builtin(id) => theme_family_slug(id),
        srx_icons::community::ThemeRef::Community(id) => id.slug(),
    }
}

/// Validates a theme identifier strictly against the compiled `srx-icons` allowlist.
///
/// Accepts built-in Trinity/HC slugs, community OSS theme slugs, bare family slugs, or legacy aliases.
pub fn validate_theme_slug(
    raw: &str,
) -> Result<(srx_icons::community::ThemeRef, &'static str), WebError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(WebError::BadRequest("Invalid theme slug.".to_owned()));
    }
    if let Some(theme_ref) = srx_icons::community::ThemeRef::from_slug(trimmed) {
        return Ok((theme_ref, theme_ref.slug()));
    }
    if let Some(family) = ThemeFamily::from_slug(trimmed) {
        let id = family.dark_theme();
        return Ok((srx_icons::community::ThemeRef::Builtin(id), id.slug()));
    }
    if trimmed == "hc" {
        return Ok((
            srx_icons::community::ThemeRef::Builtin(ThemeId::HcDark),
            ThemeId::HcDark.slug(),
        ));
    }
    Err(WebError::BadRequest("Unknown theme slug.".to_owned()))
}

/// Parses a strict canonical [`UiDensity`] name (`"compact"`, `"normal"`, or `"comfortable"`).
pub fn parse_ui_density(raw: &str) -> Result<UiDensity, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "compact" => Ok(UiDensity::Compact),
        "normal" => Ok(UiDensity::Normal),
        "comfortable" => Ok(UiDensity::Comfortable),
        _ => Err(WebError::BadRequest("Invalid UI density.".to_owned())),
    }
}

/// Validates an adaptive fidelity profile string (`"auto"`, `"f0"`..=`"f5"`, or canonical/legacy name).
pub fn validate_morph_profile(raw: &str) -> Result<String, WebError> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm == "auto" {
        return Ok(norm);
    }
    if let Some(p) = srx_proto::FidelityProfile::parse_str(&norm) {
        return Ok(p.short_code().to_ascii_lowercase());
    }
    Err(WebError::BadRequest("Invalid morph profile.".to_owned()))
}

/// In-memory authenticated web session (never stored in cookies or Web Storage).
pub struct WebSession {
    pub token_hex: String,
    pub sas_code: String,
    pub role: PeerRole,
    pub created_ns: i64,
    pub expires_ns: i64,
    pub key: WebSessionKey,
    pub gpu_state: WebGpuFailoverState,
    pub theme_family: String,
    pub theme_slug: String,
    pub cvd_safe: bool,
    pub ui_density: UiDensity,
    pub morph_profile: String,
}

impl Drop for WebSession {
    fn drop(&mut self) {
        self.token_hex.zeroize();
    }
}

/// Safe public summary returned after successful pairing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSessionSummary {
    pub session_token: String,
    pub sas_code: String,
    pub role: String,
    pub expires_ns: i64,
    pub gpu_backend: String,
    pub theme_family: String,
    #[serde(default = "default_theme_slug")]
    pub theme_slug: String,
    #[serde(default)]
    pub cvd_safe: bool,
    #[serde(default = "default_ui_density")]
    pub ui_density: UiDensity,
    #[serde(default = "default_morph_profile")]
    pub morph_profile: String,
}

impl From<&WebSession> for WebSessionSummary {
    fn from(s: &WebSession) -> Self {
        Self {
            session_token: s.token_hex.clone(),
            sas_code: s.sas_code.clone(),
            role: format!("{:?}", s.role),
            expires_ns: s.expires_ns,
            gpu_backend: format!("{:?}", s.gpu_state.backend),
            theme_family: s.theme_family.clone(),
            theme_slug: s.theme_slug.clone(),
            cvd_safe: s.cvd_safe,
            ui_density: s.ui_density,
            morph_profile: s.morph_profile.clone(),
        }
    }
}

/// Redacted in-memory audit event recorded for web workspace actions.
#[derive(Debug, Clone, Serialize)]
pub struct WebAuditEvent {
    pub ts_ns: i64,
    pub kind: String,
    pub actor_role: String,
    pub target: String,
    pub verdict: String,
}

/// Stateful single-use ticket, slug, rate-limit, audit ring, and session registry.
pub struct WebAuthState {
    host_key: SigningKey,
    used_nonces: BTreeMap<[u8; 32], i64>,
    ip_attempts: BTreeMap<String, (i64, u32)>,
    slugs: BTreeMap<String, (PairingTicket, i64)>,
    sessions: BTreeMap<String, WebSession>,
    audit_log: VecDeque<WebAuditEvent>,
    counter: u64,
    initial_ui_density: UiDensity,
    initial_morph_profile: String,
}

impl Default for WebAuthState {
    fn default() -> Self {
        Self::new()
    }
}

impl WebAuthState {
    /// Creates a new auth state with an ephemeral Ed25519 host key.
    pub fn new() -> Self {
        let mut seed = derive_ephemeral_bytes(b"host_key", 0);
        let host_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self {
            host_key,
            used_nonces: BTreeMap::new(),
            ip_attempts: BTreeMap::new(),
            slugs: BTreeMap::new(),
            sessions: BTreeMap::new(),
            audit_log: VecDeque::new(),
            counter: 1,
            initial_ui_density: UiDensity::Normal,
            initial_morph_profile: "auto".to_owned(),
        }
    }

    /// Seeds initial density and morph profile applied to newly created sessions.
    pub fn seed_surface_defaults(&mut self, density: UiDensity, morph_profile: String) {
        self.initial_ui_density = density;
        if let Ok(valid) = validate_morph_profile(&morph_profile) {
            self.initial_morph_profile = valid;
        }
    }

    /// Returns the hex-encoded host Ed25519 public key.
    pub fn host_node_id_hex(&self) -> String {
        hex_encode(&self.host_key.verifying_key().to_bytes())
    }

    /// Mints a short-lived signed [`PairingTicket`] owned by this host.
    pub fn mint_ticket(
        &mut self,
        ttl_secs: u64,
        relay_hint: Option<String>,
        now_ns: i64,
    ) -> Result<PairingTicket, WebError> {
        self.counter = self.counter.wrapping_add(1);
        mint_signed_ticket(&self.host_key, ttl_secs, now_ns, relay_hint, self.counter)
    }

    /// Registers an opaque single-use `/r/<slug>` handoff token (`<= 120 s` TTL).
    pub fn register_slug(
        &mut self,
        ticket: PairingTicket,
        now_ns: i64,
    ) -> Result<String, WebError> {
        self.slugs.retain(|_, (_, exp)| *exp > now_ns);
        if ticket.expires_ns <= now_ns
            || ticket.expires_ns.saturating_sub(now_ns) > MAX_PAIRING_TTL_NS
        {
            return Err(WebError::PairingTicketRejected(
                "Slug TTL must be positive and at most 120 seconds.".to_owned(),
            ));
        }
        if self.slugs.len() >= MAX_SLUG_ENTRIES {
            return Err(WebError::PairingTicketRejected(
                "Pending pairing slug capacity reached.".to_owned(),
            ));
        }
        self.counter = self.counter.wrapping_add(1);
        let raw = derive_ephemeral_bytes(b"slug", self.counter);
        let slug = hex_encode(&raw[..12]);
        let exp = ticket.expires_ns;
        self.slugs.insert(slug.clone(), (ticket, exp));
        Ok(slug)
    }

    /// Consumes a `/r/<slug>` entry once and verifies the underlying ticket.
    pub fn claim_slug(
        &mut self,
        slug: &str,
        client_ip: &str,
        now_ns: i64,
    ) -> Result<WebSessionSummary, WebError> {
        self.check_rate_limit(client_ip, now_ns)?;
        let Some((ticket, exp)) = self.slugs.remove(slug) else {
            return Err(WebError::PairingTicketRejected(
                "Unknown or already used pairing slug.".to_owned(),
            ));
        };
        if exp <= now_ns {
            return Err(WebError::PairingTicketRejected(
                "Pairing slug expired.".to_owned(),
            ));
        }
        self.claim_ticket_inner(&ticket, None, now_ns)
    }

    /// Validates a signed [`PairingTicket`] (`<= 120 s` TTL, rate limit, single-use nonce, SAS).
    pub fn claim_ticket(
        &mut self,
        ticket: &PairingTicket,
        client_ip: &str,
        expected_sas: Option<&str>,
        now_ns: i64,
    ) -> Result<WebSessionSummary, WebError> {
        self.check_rate_limit(client_ip, now_ns)?;
        self.claim_ticket_inner(ticket, expected_sas, now_ns)
    }

    fn claim_ticket_inner(
        &mut self,
        ticket: &PairingTicket,
        expected_sas: Option<&str>,
        now_ns: i64,
    ) -> Result<WebSessionSummary, WebError> {
        if ticket.expires_ns <= now_ns
            || ticket.expires_ns.saturating_sub(now_ns) > MAX_PAIRING_TTL_NS
        {
            return Err(WebError::PairingTicketRejected(
                "Ticket expired or TTL exceeds 120 seconds.".to_owned(),
            ));
        }
        if ticket.intended_surface != SurfaceKind::Web {
            return Err(WebError::PairingTicketRejected(
                "Ticket is not bound to the Web surface.".to_owned(),
            ));
        }
        if ticket.nonce == [0u8; 32] || ticket.ticket_id == [0u8; 16] {
            return Err(WebError::PairingTicketRejected(
                "Ticket nonce and ticket_id must be non-zero.".to_owned(),
            ));
        }
        let expected_host_key = self.host_key.verifying_key().to_bytes();
        if !constant_time_eq_32(&ticket.host_node_id, &expected_host_key) {
            return Err(WebError::PairingTicketRejected(
                "Ticket host_node_id does not match this host.".to_owned(),
            ));
        }
        let pk = VerifyingKey::from_bytes(&ticket.host_node_id)
            .map_err(|_| WebError::PairingTicketRejected("Invalid host public key.".to_owned()))?;
        let sig = Signature::from_bytes(&ticket.host_sig);
        let msg = pairing_ticket_signing_bytes(ticket);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| WebError::PairingTicketRejected("Invalid host signature.".to_owned()))?;

        self.used_nonces.retain(|_, exp| *exp > now_ns);
        if self.used_nonces.contains_key(&ticket.nonce) {
            return Err(WebError::PairingTicketRejected(
                "Ticket nonce was already used.".to_owned(),
            ));
        }
        if self.used_nonces.len() >= MAX_USED_NONCES {
            return Err(WebError::PairingTicketRejected(
                "Pairing nonce registry capacity reached.".to_owned(),
            ));
        }
        self.used_nonces.insert(ticket.nonce, ticket.expires_ns);

        self.counter = self.counter.wrapping_add(1);
        let salt = derive_ephemeral_bytes(b"sas_salt", self.counter);
        let sas_code = compute_sas_code(ticket, &salt);
        if let Some(expected) = expected_sas.map(str::trim).filter(|s| !s.is_empty())
            && !constant_time_str_eq(expected, &sas_code)
        {
            return Err(WebError::InnerE2eeHandshakeFailed(
                "SAS verification code mismatch.".to_owned(),
            ));
        }

        self.sessions.retain(|_, s| s.expires_ns > now_ns);
        if self.sessions.len() >= MAX_ACTIVE_SESSIONS {
            return Err(WebError::PairingTicketRejected(
                "Active web session capacity reached.".to_owned(),
            ));
        }

        let token_bytes = derive_ephemeral_bytes(b"session_token", self.counter);
        let token_hex = hex_encode(&token_bytes);
        let key_bytes = derive_ephemeral_bytes(b"session_key", self.counter);
        let session = WebSession {
            token_hex: token_hex.clone(),
            sas_code,
            role: ticket.max_role,
            created_ns: now_ns,
            expires_ns: now_ns.saturating_add(MAX_SESSION_TTL_NS),
            key: WebSessionKey(key_bytes),
            gpu_state: WebGpuFailoverState::new(false),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: self.initial_ui_density,
            morph_profile: self.initial_morph_profile.clone(),
        };
        let summary = WebSessionSummary::from(&session);
        self.sessions.insert(token_hex, session);
        Ok(summary)
    }

    #[cfg(test)]
    pub(crate) fn insert_test_kiosk_session(&mut self, now_ns: i64) -> String {
        self.counter = self.counter.wrapping_add(1);
        let token_bytes = derive_ephemeral_bytes(b"kiosk_test_token", self.counter);
        let token_hex = hex_encode(&token_bytes);
        let key_bytes = derive_ephemeral_bytes(b"kiosk_test_key", self.counter);
        let session = WebSession {
            token_hex: token_hex.clone(),
            sas_code: "000000".to_owned(),
            role: PeerRole::KioskViewer,
            created_ns: now_ns,
            expires_ns: now_ns.saturating_add(MAX_SESSION_TTL_NS),
            key: WebSessionKey(key_bytes),
            gpu_state: WebGpuFailoverState::new(false),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: self.initial_ui_density,
            morph_profile: self.initial_morph_profile.clone(),
        };
        self.sessions.insert(token_hex.clone(), session);
        token_hex
    }

    /// Returns a session summary when `token` is active and unexpired.
    pub fn get_session(&mut self, token: &str, now_ns: i64) -> Option<WebSessionSummary> {
        if !is_valid_session_token(token) {
            return None;
        }
        let expired = self
            .sessions
            .get(token)
            .is_some_and(|s| s.expires_ns <= now_ns);
        if expired {
            let _ = self.sessions.remove(token);
            return None;
        }
        self.sessions.get(token).map(WebSessionSummary::from)
    }

    /// Updates server-side session appearance state without cookies or Web Storage.
    pub fn update_appearance(
        &mut self,
        token: &str,
        now_ns: i64,
        theme_slug: Option<&str>,
        cvd_safe: Option<bool>,
        ui_density: Option<UiDensity>,
        morph_profile: Option<&str>,
    ) -> Result<WebSessionSummary, WebError> {
        if !is_valid_session_token(token) {
            return Err(WebError::Unauthorized(
                "Invalid or expired session token.".to_owned(),
            ));
        }
        let expired = self
            .sessions
            .get(token)
            .is_some_and(|s| s.expires_ns <= now_ns);
        if expired {
            let _ = self.sessions.remove(token);
            return Err(WebError::Unauthorized(
                "Session expired or logged out.".to_owned(),
            ));
        }
        let validated_theme = match theme_slug {
            Some(raw) => Some(validate_theme_slug(raw)?),
            None => None,
        };
        let validated_morph = match morph_profile {
            Some(raw) => Some(validate_morph_profile(raw)?),
            None => None,
        };
        let session = self
            .sessions
            .get_mut(token)
            .ok_or_else(|| WebError::Unauthorized("Session expired or logged out.".to_owned()))?;
        if let Some((theme_ref, slug)) = validated_theme {
            session.theme_slug = slug.to_owned();
            session.theme_family = theme_ref_family_slug(theme_ref).to_owned();
        }
        if let Some(cvd) = cvd_safe {
            session.cvd_safe = cvd;
        }
        if let Some(density) = ui_density {
            session.ui_density = density;
        }
        if let Some(morph) = validated_morph {
            session.morph_profile = morph;
        }
        Ok(WebSessionSummary::from(&*session))
    }

    /// Removes and drops an active session, zeroizing [`WebSessionKey`] via `ZeroizeOnDrop`.
    pub fn logout(&mut self, token: &str) -> bool {
        if !is_valid_session_token(token) {
            return false;
        }
        self.sessions.remove(token).is_some()
    }

    /// Returns the number of active unexpired sessions after pruning expired ones.
    pub fn active_session_count(&mut self, now_ns: i64) -> usize {
        self.sessions.retain(|_, s| s.expires_ns > now_ns);
        self.sessions.len()
    }

    /// Revokes every active session, triggering `ZeroizeOnDrop` on all session keys.
    pub fn revoke_all(&mut self) -> usize {
        let count = self.sessions.len();
        self.sessions.clear();
        count
    }

    /// Revokes every active session when requested by an authenticated `Operator`.
    pub fn revoke_all_for_operator(&mut self, token: &str, now_ns: i64) -> Result<usize, WebError> {
        if !is_valid_session_token(token) {
            return Err(WebError::Unauthorized(
                "Invalid or expired session token.".to_owned(),
            ));
        }
        let role = self
            .sessions
            .get(token)
            .filter(|s| s.expires_ns > now_ns)
            .map(|s| s.role)
            .ok_or_else(|| WebError::Unauthorized("Session expired or logged out.".to_owned()))?;
        if role != PeerRole::Operator {
            return Err(WebError::Forbidden(
                "Only Operator sessions can revoke all sessions.".to_owned(),
            ));
        }
        Ok(self.revoke_all())
    }

    /// Mints a single-use `/r/<slug>` invite for an authenticated Operator session (`<= 120 s` TTL).
    pub fn mint_slug_for_session(
        &mut self,
        token: &str,
        role: PeerRole,
        ttl_secs: u64,
        now_ns: i64,
    ) -> Result<(String, i64), WebError> {
        if !is_valid_session_token(token) {
            return Err(WebError::Unauthorized(
                "Invalid or expired session token.".to_owned(),
            ));
        }
        let session_role = self
            .sessions
            .get(token)
            .filter(|s| s.expires_ns > now_ns)
            .map(|s| s.role)
            .ok_or_else(|| {
                WebError::Unauthorized("Invalid or expired session token.".to_owned())
            })?;
        if session_role != PeerRole::Operator {
            return Err(WebError::Forbidden(
                "Only Operator sessions can mint peer invites.".to_owned(),
            ));
        }
        let mut ticket = self.mint_ticket(ttl_secs, None, now_ns)?;
        if role != ticket.max_role {
            ticket.max_role = role;
            let msg = pairing_ticket_signing_bytes(&ticket);
            ticket.host_sig = self.host_key.sign(&msg).to_bytes();
        }
        let expires_ns = ticket.expires_ns;
        let slug = self.register_slug(ticket, now_ns)?;
        Ok((slug, expires_ns))
    }

    /// Reports a QR camera abort (`SRX-WEB-E05`) instructing manual paste fallback.
    pub fn handle_camera_abort(reason: &str) -> WebError {
        WebError::CameraAccessAborted(reason.to_owned())
    }

    /// Appends one secret-scrubbed event to the bounded in-memory audit ring.
    pub fn record_audit(
        &mut self,
        ts_ns: i64,
        kind: &str,
        actor_role: &str,
        target: &str,
        verdict: &str,
    ) {
        let scrub = |raw: &str| -> String {
            raw.chars()
                .filter(|&c| !c.is_control() && !crate::workspace::is_bidi_override(c))
                .take(160)
                .collect()
        };
        let matcher = LinearSecretMatcher::new();
        let (redacted, _) = matcher.redact(target);
        if self.audit_log.len() >= MAX_AUDIT_EVENTS {
            self.audit_log.pop_front();
        }
        self.audit_log.push_back(WebAuditEvent {
            ts_ns,
            kind: scrub(kind),
            actor_role: scrub(actor_role),
            target: scrub(&redacted),
            verdict: scrub(verdict),
        });
    }

    /// Returns up to `limit` newest-first redacted audit events.
    pub fn recent_audit(&self, limit: usize) -> Vec<WebAuditEvent> {
        let cap = limit.min(MAX_AUDIT_EVENTS);
        self.audit_log.iter().rev().take(cap).cloned().collect()
    }

    fn check_rate_limit(&mut self, client_ip: &str, now_ns: i64) -> Result<(), WebError> {
        self.ip_attempts
            .retain(|_, (start, _)| now_ns.saturating_sub(*start) < RATE_WINDOW_NS);
        if !self.ip_attempts.contains_key(client_ip)
            && self.ip_attempts.len() >= MAX_IP_RATE_BUCKETS
        {
            return Err(WebError::PairingTicketRejected(
                "Pairing rate-limit table capacity reached.".to_owned(),
            ));
        }
        let entry = self
            .ip_attempts
            .entry(client_ip.to_owned())
            .or_insert((now_ns, 0));
        if now_ns.saturating_sub(entry.0) >= RATE_WINDOW_NS {
            *entry = (now_ns, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > MAX_PAIRING_PER_IP {
            return Err(WebError::PairingTicketRejected(
                "Too many pairing attempts from this address. Wait 60 seconds.".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Returns current UNIX timestamp in nanoseconds clamped to `i64`.
pub fn system_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ticket_signed_for_non_web_surface() {
        let mut auth = WebAuthState::new();
        let now = system_now_ns();
        let mut ticket = auth
            .mint_ticket(60, None, now)
            .unwrap_or_else(|e| panic!("mint failed: {e}"));
        ticket.intended_surface = SurfaceKind::Cli;
        let msg = pairing_ticket_signing_bytes(&ticket);
        ticket.host_sig = auth.host_key.sign(&msg).to_bytes();
        let err = auth.claim_ticket(&ticket, "127.0.0.1", None, now).err();
        assert_eq!(err.as_ref().map(WebError::code), Some("SRX-WEB-E02"));
    }

    #[test]
    fn default_web_security_config_binds_loopback_port_3773() {
        let cfg = WebSecurityConfig::default();
        assert_eq!(cfg.bind, "127.0.0.1:3773");
        assert!(is_loopback_bind(&cfg.bind));
        assert!(validate_config(&cfg).is_ok());
    }
}
