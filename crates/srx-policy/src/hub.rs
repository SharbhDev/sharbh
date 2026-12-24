//! Shared `TUF` + `DSSE` v1.0 Ed25519 verifier and trust lattice for Sharbh Hub (`ADR-0014`).

use crate::is_invisible_format;
/// Ed25519 signing key type accepted by [`sign_dsse_envelope`] and [`HubSnapshotSigningKeys`].
pub use ed25519_dalek::SigningKey as HubSigningKey;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use srx_proto::{
    HUB_DISPLAY_SHARD_SCHEMA_VERSION, HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
    HUB_DSSE_REVOCATION_PAYLOAD_TYPE, HUB_DSSE_ROOT_PAYLOAD_TYPE, HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
    HUB_DSSE_TARGETS_PAYLOAD_TYPE, HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
    HUB_MAX_DISPLAY_SHARD_GZIP_BYTES, HUB_MAX_DISPLAY_SHARD_ROWS, HUB_MAX_SNAPSHOT_BYTES,
    HUB_MAX_WEIGHT_CHUNKS, HUB_SNAPSHOT_SCHEMA_VERSION, HUB_WASI_HARD_MAX_FUEL_BUDGET,
    HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES, HUB_WASI_HARD_MAX_TABLE_ELEMENTS,
    HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS, HUB_WASI_MAX_CAPABILITIES, HUB_WEIGHT_CHUNK_BYTES,
    HubArtifactClass, HubDisplayShard, HubDisplayShardDigest, HubDsseEnvelope, HubDsseSignature,
    HubListingStatus, HubManifest, HubTargetDigest, HubTrustTier, MirrorLocator, StaticHubSnapshot,
    TufClientState, TufRevocationMetadata, TufRoleDelegation, TufRootMetadata, TufSnapshotMetadata,
    TufTargetFileMeta, TufTargetsMetadata, TufTimestampMetadata, UserPinnedWeightRequest,
};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

/// Compiled-in live Trinity Ed25519 TUF root v1 (`hub.sharbh.dev`, `hub.shulni.dev`, `hub.prangri.dev`).
/// Contains public keys only; never store private signing seeds in source control.
pub const DEFAULT_TRINITY_TUF_ROOT_JSON: &str = r#"{
  "schema_version": 1,
  "version": 1,
  "expires_utc_secs": 2000000000,
  "keys": {
    "evals-1": "6e6cd9c813a791c7e6599806206ec0b0910c10e00c8954a12e49e09efe3d840a",
    "policies-1": "d6967c732d9739b2a9738a50cf8b14b7e3e9b42a5c6f350ac98678655e0d609e",
    "root-1": "55288825970f3d37bd5d0d2d52dc0509b6e2e86ff1260c2a34a5bfe965acce00",
    "skills-1": "19d27d0cd146a1a663a98a4cd05637aa473bbfc77a316b5baa6cbdbe7afd9d0d",
    "themes-1": "a053efe5ad7382aef1650c1228e0ec3ae655dfc04a7a3581cae89938c1946d34"
  },
  "root": { "threshold": 1, "key_ids": ["root-1"] },
  "timestamp": { "threshold": 1, "key_ids": ["root-1"] },
  "snapshot": { "threshold": 1, "key_ids": ["root-1"] },
  "revocation": { "threshold": 1, "key_ids": ["root-1"] },
  "targets": {
    "skill": { "threshold": 1, "key_ids": ["skills-1"] },
    "cedar_policy_pack": { "threshold": 1, "key_ids": ["policies-1"] },
    "theme": { "threshold": 1, "key_ids": ["themes-1"] },
    "eval_smoke_suite": { "threshold": 1, "key_ids": ["evals-1"] }
  }
}"#;

/// Parses the compiled-in live Trinity Ed25519 TUF root metadata.
pub fn default_trinity_tuf_root() -> Result<TufRootMetadata, HubTrustError> {
    serde_json::from_str(DEFAULT_TRINITY_TUF_ROOT_JSON).map_err(|e| {
        HubTrustError::InvalidEncoding {
            detail: format!("invalid compiled-in Trinity TUF root JSON: {e}"),
        }
    })
}

const MAX_DSSE_SIGNATURES: usize = 32;
const MAX_TUF_METADATA_BYTES: usize = 1024 * 1024;
const MAX_MIRROR_URL_BYTES: usize = 2048;
const MAX_MANIFEST_MIRRORS: usize = 16;
const ALLOWED_BASE_SPDX: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Apache-2.0 WITH LLVM-exception",
];
const FORBIDDEN_WEIGHT_EXTS: &[&str] = &[".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt"];
const ALLOWED_WEIGHT_EXTS: &[&str] = &[".gguf", ".safetensors"];
const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Errors emitted while verifying Sharbh Hub `TUF` snapshots, `DSSE` envelopes, or pinned weights.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HubTrustError {
    #[error("hub snapshot size {actual} exceeds limit {max}")]
    SnapshotTooLarge { actual: usize, max: usize },
    #[error("invalid hub encoding: {detail}")]
    InvalidEncoding { detail: String },
    #[error("unexpected DSSE payloadType '{actual}', expected '{expected}'")]
    PayloadTypeMismatch { expected: String, actual: String },
    #[error("DSSE signature verification failed: {detail}")]
    SignatureInvalid { detail: String },
    #[error("role '{role}' threshold not met: verified {verified} of {required}")]
    ThresholdNotMet {
        role: String,
        verified: usize,
        required: usize,
    },
    #[error("signing key '{key_id}' is revoked")]
    KeyRevoked { key_id: String },
    #[error("manifest digest '{sha256}' is revoked")]
    ManifestRevoked { sha256: String },
    #[error("rollback detected for '{role}': incoming {incoming} < pinned {pinned}")]
    RollbackDetected {
        role: String,
        incoming: u64,
        pinned: u64,
    },
    #[error("metadata '{role}' expired at {expires_utc_secs} (now {now_utc_secs})")]
    MetadataExpired {
        role: String,
        expires_utc_secs: i64,
        now_utc_secs: i64,
    },
    #[error("digest mismatch for '{context}'")]
    DigestMismatch { context: String },
    #[error("artifact id '{id}' violates delegation prefix '{prefix}'")]
    DelegationPrefixViolation { id: String, prefix: String },
    #[error("key '{key_id}' is not authorized for role '{role}'")]
    CrossClassKeyViolation { key_id: String, role: String },
    #[error("license '{spdx}' is not allowed for artifact class '{class}'")]
    LicenseNotAllowed { spdx: String, class: String },
    #[error("blind holdout artifact '{id}' is forbidden on public Sharbh Hub")]
    BlindHoldoutForbidden { id: String },
    #[error("WASI 0.3 plugin artifact '{id}' is not yet enabled before v0.4.0")]
    WasiPluginNotYetEnabled { id: String },
    #[error("unsupported Hub artifact class '{class}'")]
    UnsupportedArtifactClass { class: String },
    #[error("invalid WASI 0.3 capability proof for '{id}': {detail}")]
    InvalidWasiCapabilityProof { id: String, detail: String },
    #[error("unsafe weight artifact format in URL '{url}'")]
    UnsafeArtifactFormat { url: String },
    #[error("invalid mirror URL '{url}': {detail}")]
    InvalidMirrorUrl { url: String, detail: String },
    #[error("invalid chunk layout for '{id}': {detail}")]
    InvalidChunkLayout { id: String, detail: String },
    #[error("UserPinned digest bypass is restricted to passive ModelWeight artifacts")]
    UserPinnedRequiresModelWeight,
    #[error("UserPinned digest bypass is blocked under OrgMdm policy")]
    UserPinnedBlockedByOrgMdm,
    #[error("invalid immutable commit OID '{oid}' (expected 40 lowercase hex chars)")]
    InvalidCommitOid { oid: String },
    #[error("invalid SHA-256 digest '{digest}' (expected 64 lowercase hex chars)")]
    InvalidSha256 { digest: String },
}

/// Feature gates applied during static Hub snapshot verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HubVerifyOptions {
    /// Disabled by default until `srx-wasm` and `srx-wit` ship in `v0.4.0`.
    pub allow_wasi_plugins: bool,
}

/// Verified manifest entry emitted by [`verify_static_hub_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifestEntry {
    pub manifest: HubManifest,
    pub manifest_sha256: String,
    pub verified_key_ids: Vec<String>,
}

/// Verified static Sharbh Hub snapshot and updated monotonic client state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHubSnapshot {
    pub root: TufRootMetadata,
    pub timestamp: TufTimestampMetadata,
    pub snapshot: TufSnapshotMetadata,
    pub revocation: TufRevocationMetadata,
    pub manifests: BTreeMap<String, VerifiedManifestEntry>,
    pub next_client_state: TufClientState,
}

/// Signing key bundles passed to [`build_signed_hub_snapshot`].
#[derive(Debug)]
pub struct HubSnapshotSigningKeys<'a> {
    pub root: Vec<(&'a str, &'a SigningKey)>,
    pub timestamp: Vec<(&'a str, &'a SigningKey)>,
    pub snapshot: Vec<(&'a str, &'a SigningKey)>,
    pub revocation: Vec<(&'a str, &'a SigningKey)>,
    pub targets: BTreeMap<HubArtifactClass, Vec<(&'a str, &'a SigningKey)>>,
}

/// Version and expiry parameters passed to [`build_signed_hub_snapshot`].
#[derive(Debug, Clone)]
pub struct HubSnapshotVersions {
    pub generated_utc_secs: i64,
    pub expires_utc_secs: i64,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub targets_versions: BTreeMap<HubArtifactClass, u64>,
}

/// Computes exact `DSSE` v1.0 Pre-Authentication Encoding (`PAE`).
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let type_len = payload_type.len().to_string();
    let body_len = payload_bytes.len().to_string();
    let total =
        7 + type_len.len() + 1 + payload_type.len() + 1 + body_len.len() + 1 + payload_bytes.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(type_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(body_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_bytes);
    out
}

/// Encodes raw bytes with standard RFC 4648 Base64.
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHA[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHA[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHA[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decodes standard RFC 4648 Base64 bounded to `max_bytes`.
pub fn decode_base64_bounded(input: &str, max_bytes: usize) -> Result<Vec<u8>, HubTrustError> {
    let raw = input.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(HubTrustError::InvalidEncoding {
            detail: "base64 length must be a positive multiple of 4".to_owned(),
        });
    }
    let max_encoded = max_bytes.div_ceil(3).saturating_mul(4);
    if raw.len() > max_encoded {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("base64 input exceeds {max_bytes}-byte limit"),
        });
    }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    let mut iter = raw.as_chunks::<4>().0.iter().peekable();
    while let Some(q) = iter.next() {
        let is_last = iter.peek().is_none();
        let v0 = b64_value(q[0]).ok_or_else(|| HubTrustError::InvalidEncoding {
            detail: "invalid base64 character".to_owned(),
        })?;
        let v1 = b64_value(q[1]).ok_or_else(|| HubTrustError::InvalidEncoding {
            detail: "invalid base64 character".to_owned(),
        })?;
        if q[2] == b'=' {
            if !is_last || q[3] != b'=' || (v1 & 0x0f) != 0 {
                return Err(HubTrustError::InvalidEncoding {
                    detail: "invalid or non-canonical base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if q[3] == b'=' {
            let v2 = b64_value(q[2]).ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "invalid base64 character".to_owned(),
            })?;
            if !is_last || (v2 & 0x03) != 0 {
                return Err(HubTrustError::InvalidEncoding {
                    detail: "invalid or non-canonical base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_value(q[2]).ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "invalid base64 character".to_owned(),
            })?;
            let v3 = b64_value(q[3]).ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "invalid base64 character".to_owned(),
            })?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    if out.len() > max_bytes {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("decoded payload exceeds {max_bytes}-byte limit"),
        });
    }
    Ok(out)
}

/// Returns lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_lower(&digest)
}

/// Streams `reader` through SHA-256 using a fixed `64 KiB` buffer, capped at `max_bytes`.
pub fn sha256_hex_lower_reader<R: std::io::Read>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<(String, u64), HubTrustError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| HubTrustError::InvalidEncoding {
                detail: format!("stream read failed: {e}"),
            })?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "stream length overflow".to_owned(),
            })?;
        if total > max_bytes {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("stream exceeds {max_bytes}-byte limit"),
            });
        }
        hasher.update(&buf[..n]);
    }
    Ok((encode_hex_lower(&hasher.finalize()), total))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], HubTrustError> {
    if !is_valid_sha256_lower(input) {
        return Err(HubTrustError::InvalidSha256 {
            digest: input.to_owned(),
        });
    }
    let mut out = [0u8; 32];
    let bytes = input.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble_lower(bytes[i * 2])?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble_lower(b: u8) -> Result<u8, HubTrustError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(HubTrustError::InvalidEncoding {
            detail: "expected lowercase hex digit".to_owned(),
        }),
    }
}

fn is_valid_sha256_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_commit_oid_lower(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn ct_eq_hex_digest(
    actual_bytes: &[u8],
    expected_hex: &str,
    context: &str,
) -> Result<(), HubTrustError> {
    let expected = decode_hex_32(expected_hex)?;
    let actual: [u8; 32] = Sha256::digest(actual_bytes).into();
    if actual.ct_eq(&expected).unwrap_u8() != 1 {
        return Err(HubTrustError::DigestMismatch {
            context: context.to_owned(),
        });
    }
    Ok(())
}

fn has_unsafe_text(s: &str) -> bool {
    s.is_empty()
        || s.chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
}

const MAX_SPDX_TOKENS: usize = 64;
const MAX_SPDX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HubSpdxToken {
    LParen,
    RParen,
    And,
    Or,
    Atom(String),
}

fn is_hub_spdx_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+' | ':')
}

fn tokenize_hub_spdx(expression: &str) -> Option<Vec<HubSpdxToken>> {
    let mut raw: Vec<String> = Vec::new();
    let mut chars = expression.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == '(' {
            raw.push("(".to_owned());
        } else if c == ')' {
            raw.push(")".to_owned());
        } else if is_hub_spdx_ident_char(c) {
            let mut ident = String::new();
            ident.push(c);
            while let Some(&next) = chars.peek() {
                if is_hub_spdx_ident_char(next) {
                    ident.push(next);
                    let _ = chars.next();
                } else {
                    break;
                }
            }
            raw.push(ident);
        } else {
            return None;
        }
    }
    let mut tokens = Vec::with_capacity(raw.len());
    let mut idx = 0usize;
    while idx < raw.len() {
        if tokens.len() >= MAX_SPDX_TOKENS {
            return None;
        }
        match raw[idx].as_str() {
            "(" => tokens.push(HubSpdxToken::LParen),
            ")" => tokens.push(HubSpdxToken::RParen),
            "AND" => tokens.push(HubSpdxToken::And),
            "OR" => tokens.push(HubSpdxToken::Or),
            "WITH" => return None,
            id => {
                if idx + 1 < raw.len() && raw[idx + 1] == "WITH" {
                    let exc = raw.get(idx + 2)?;
                    if matches!(exc.as_str(), "(" | ")" | "AND" | "OR" | "WITH") {
                        return None;
                    }
                    tokens.push(HubSpdxToken::Atom(format!("{id} WITH {exc}")));
                    idx += 2;
                } else {
                    tokens.push(HubSpdxToken::Atom(id.to_owned()));
                }
            }
        }
        idx += 1;
    }
    Some(tokens)
}

struct HubSpdxParser<'a> {
    tokens: &'a [HubSpdxToken],
    pos: usize,
    depth: usize,
    allow_cc_by_4: bool,
}

impl<'a> HubSpdxParser<'a> {
    fn parse_or(&mut self) -> Option<bool> {
        let mut allowed = self.parse_and()?;
        while matches!(self.tokens.get(self.pos), Some(HubSpdxToken::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            allowed = allowed || rhs;
        }
        Some(allowed)
    }

    fn parse_and(&mut self) -> Option<bool> {
        let mut allowed = self.parse_primary()?;
        while matches!(self.tokens.get(self.pos), Some(HubSpdxToken::And)) {
            self.pos += 1;
            let rhs = self.parse_primary()?;
            allowed = allowed && rhs;
        }
        Some(allowed)
    }

    fn parse_primary(&mut self) -> Option<bool> {
        match self.tokens.get(self.pos) {
            Some(HubSpdxToken::LParen) => {
                if self.depth >= MAX_SPDX_DEPTH {
                    return None;
                }
                self.depth += 1;
                self.pos += 1;
                let inner = self.parse_or()?;
                if !matches!(self.tokens.get(self.pos), Some(HubSpdxToken::RParen)) {
                    return None;
                }
                self.pos += 1;
                self.depth -= 1;
                Some(inner)
            }
            Some(HubSpdxToken::Atom(atom)) => {
                self.pos += 1;
                if atom == "CC-BY-4.0" {
                    Some(self.allow_cc_by_4)
                } else {
                    Some(ALLOWED_BASE_SPDX.contains(&atom.as_str()))
                }
            }
            _ => None,
        }
    }
}

/// Checks whether `spdx` expression is allowed on the closed `P-13` allowlist for `class`.
///
/// Uses strict SPDX boolean algebra (`AND` requires both, `OR` accepts either) with zero
/// crate-name exceptions and `CC-BY-4.0` scoped exclusively to `ModelWeight`.
pub fn is_allowed_hub_spdx(spdx: &str, class: HubArtifactClass) -> bool {
    if !class.is_known()
        || spdx.is_empty()
        || spdx.trim() != spdx
        || spdx
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
    {
        return false;
    }
    let Some(tokens) = tokenize_hub_spdx(spdx) else {
        return false;
    };
    if tokens.is_empty() {
        return false;
    }
    let mut parser = HubSpdxParser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
        allow_cc_by_4: class == HubArtifactClass::ModelWeight,
    };
    match parser.parse_or() {
        Some(allowed) => parser.pos == tokens.len() && allowed,
        None => false,
    }
}

fn class_name(class: &HubArtifactClass) -> &str {
    class.as_str()
}

/// Signs `payload` under `DSSE` v1.0 PAE with one or more Ed25519 keys.
pub fn sign_dsse_envelope(
    payload_type: &str,
    payload: &[u8],
    signers: &[(&str, &SigningKey)],
) -> Result<HubDsseEnvelope, HubTrustError> {
    if signers.is_empty() || signers.len() > MAX_DSSE_SIGNATURES {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("signer count must be 1..={MAX_DSSE_SIGNATURES}"),
        });
    }
    let pae = dsse_pae(payload_type, payload);
    let mut seen = BTreeSet::new();
    let mut signatures = Vec::with_capacity(signers.len());
    for &(key_id, sk) in signers {
        if has_unsafe_text(key_id) || !seen.insert(key_id) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("invalid or duplicate signer keyid '{key_id}'"),
            });
        }
        let sig = sk.sign(&pae);
        signatures.push(HubDsseSignature {
            keyid: key_id.to_owned(),
            sig: encode_base64(&sig.to_bytes()),
        });
    }
    Ok(HubDsseEnvelope {
        payload_type: payload_type.to_owned(),
        payload: encode_base64(payload),
        signatures,
    })
}

fn parse_strict_verifying_key(key_id: &str, pk_hex: &str) -> Result<VerifyingKey, HubTrustError> {
    let pk_bytes = decode_hex_32(pk_hex)?;
    if pk_bytes == [0u8; 32] {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("all-zero Ed25519 public key rejected for '{key_id}'"),
        });
    }
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| HubTrustError::SignatureInvalid {
        detail: format!("invalid Ed25519 public key for '{key_id}': {e}"),
    })?;
    if vk.is_weak() {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("weak small-order Ed25519 public key rejected for '{key_id}'"),
        });
    }
    Ok(vk)
}

fn validate_delegation(
    role: &str,
    delegation: &TufRoleDelegation,
    keys: &BTreeMap<String, String>,
) -> Result<(), HubTrustError> {
    if delegation.threshold == 0 || usize::from(delegation.threshold) > delegation.key_ids.len() {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("invalid threshold for role '{role}'"),
        });
    }
    let mut seen = BTreeSet::new();
    for key_id in &delegation.key_ids {
        if has_unsafe_text(key_id) || !seen.insert(key_id.as_str()) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("invalid or duplicate keyid '{key_id}' in role '{role}'"),
            });
        }
        let Some(pk_hex) = keys.get(key_id) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("role '{role}' references unknown keyid '{key_id}'"),
            });
        };
        let _ = parse_strict_verifying_key(key_id, pk_hex)?;
    }
    Ok(())
}

fn validate_root_structure(root: &TufRootMetadata) -> Result<(), HubTrustError> {
    if root.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported TUF root schema_version {}",
                root.schema_version
            ),
        });
    }
    if root.version == 0 {
        return Err(HubTrustError::InvalidEncoding {
            detail: "TUF root version must be >= 1".to_owned(),
        });
    }
    for (key_id, pk_hex) in &root.keys {
        if has_unsafe_text(key_id) {
            return Err(HubTrustError::InvalidEncoding {
                detail: "invalid keyid in TUF root keys map".to_owned(),
            });
        }
        let _ = parse_strict_verifying_key(key_id, pk_hex)?;
    }
    validate_delegation("root", &root.root, &root.keys)?;
    validate_delegation("timestamp", &root.timestamp, &root.keys)?;
    validate_delegation("snapshot", &root.snapshot, &root.keys)?;
    validate_delegation("revocation", &root.revocation, &root.keys)?;
    for (class, delegation) in &root.targets {
        validate_delegation(class_name(class), delegation, &root.keys)?;
    }
    Ok(())
}

/// Signs `payload` under `DSSE` v1.0 PAE from a 32-byte Ed25519 seed and returns
/// the envelope alongside its lowercase hex verifying key.
pub fn sign_dsse_envelope_from_seed(
    payload_type: &str,
    payload: &[u8],
    key_id: &str,
    seed: &[u8; 32],
) -> Result<(HubDsseEnvelope, String), HubTrustError> {
    if seed == &[0u8; 32] {
        return Err(HubTrustError::SignatureInvalid {
            detail: "all-zero Ed25519 signing seed rejected".to_owned(),
        });
    }
    let mut seed_copy = *seed;
    let sk = SigningKey::from_bytes(&seed_copy);
    seed_copy.zeroize();
    let vk_hex = encode_hex_lower(sk.verifying_key().as_bytes());
    let envelope = sign_dsse_envelope(payload_type, payload, &[(key_id, &sk)])?;
    Ok((envelope, vk_hex))
}

/// Verifies a single-signer `DSSE` v1.0 Ed25519 envelope against a pinned hex verifying key.
pub fn verify_single_dsse_ed25519(
    expected_payload_type: &str,
    envelope: &HubDsseEnvelope,
    key_id: &str,
    verifying_key_hex: &str,
    max_payload_bytes: usize,
) -> Result<Vec<u8>, HubTrustError> {
    let mut keys = BTreeMap::new();
    keys.insert(key_id.to_owned(), verifying_key_hex.to_owned());
    let delegation = TufRoleDelegation {
        threshold: 1,
        key_ids: vec![key_id.to_owned()],
    };
    let revoked = BTreeSet::new();
    let (payload, _) = verify_dsse_threshold(
        "dsse",
        expected_payload_type,
        envelope,
        &keys,
        &delegation,
        &revoked,
        max_payload_bytes,
    )?;
    Ok(payload)
}

/// Verifies a `DSSE` v1.0 envelope against a single `TUF` role delegation and Ed25519 threshold.
pub fn verify_dsse_threshold(
    role: &str,
    expected_payload_type: &str,
    envelope: &HubDsseEnvelope,
    keys: &BTreeMap<String, String>,
    delegation: &TufRoleDelegation,
    revoked_keys: &BTreeSet<String>,
    max_payload_bytes: usize,
) -> Result<(Vec<u8>, Vec<String>), HubTrustError> {
    if envelope.payload_type != expected_payload_type {
        return Err(HubTrustError::PayloadTypeMismatch {
            expected: expected_payload_type.to_owned(),
            actual: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() || envelope.signatures.len() > MAX_DSSE_SIGNATURES {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("signature count must be 1..={MAX_DSSE_SIGNATURES}"),
        });
    }
    validate_delegation(role, delegation, keys)?;
    let allowed: BTreeSet<&str> = delegation.key_ids.iter().map(String::as_str).collect();
    let payload_bytes = decode_base64_bounded(&envelope.payload, max_payload_bytes)?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);

    let mut seen = BTreeSet::new();
    let mut verified_key_ids = Vec::with_capacity(envelope.signatures.len());
    for entry in &envelope.signatures {
        if has_unsafe_text(&entry.keyid) || !seen.insert(entry.keyid.as_str()) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("invalid or duplicate signature keyid '{}'", entry.keyid),
            });
        }
        if revoked_keys.contains(&entry.keyid) {
            return Err(HubTrustError::KeyRevoked {
                key_id: entry.keyid.clone(),
            });
        }
        if !allowed.contains(entry.keyid.as_str()) {
            if keys.contains_key(&entry.keyid) {
                return Err(HubTrustError::CrossClassKeyViolation {
                    key_id: entry.keyid.clone(),
                    role: role.to_owned(),
                });
            }
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("unknown signer keyid '{}'", entry.keyid),
            });
        }
        let Some(pk_hex) = keys.get(&entry.keyid) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("missing public key for '{}'", entry.keyid),
            });
        };
        let vk = parse_strict_verifying_key(&entry.keyid, pk_hex)?;
        let sig_bytes = decode_base64_bounded(&entry.sig, 64)?;
        let sig_arr: [u8; 64] =
            sig_bytes
                .try_into()
                .map_err(|_| HubTrustError::SignatureInvalid {
                    detail: "Ed25519 signature must be exactly 64 bytes".to_owned(),
                })?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&pae, &sig)
            .map_err(|e| HubTrustError::SignatureInvalid {
                detail: format!("DSSE signature mismatch for '{}': {e}", entry.keyid),
            })?;
        verified_key_ids.push(entry.keyid.clone());
    }

    if verified_key_ids.len() < usize::from(delegation.threshold) {
        return Err(HubTrustError::ThresholdNotMet {
            role: role.to_owned(),
            verified: verified_key_ids.len(),
            required: usize::from(delegation.threshold),
        });
    }
    Ok((payload_bytes, verified_key_ids))
}

fn check_not_expired(
    role: &str,
    expires_utc_secs: i64,
    now_utc_secs: i64,
) -> Result<(), HubTrustError> {
    if expires_utc_secs <= now_utc_secs {
        return Err(HubTrustError::MetadataExpired {
            role: role.to_owned(),
            expires_utc_secs,
            now_utc_secs,
        });
    }
    Ok(())
}

fn parse_strict_port(url: &str, port_s: &str) -> Result<(), HubTrustError> {
    if port_s.is_empty()
        || !port_s.bytes().all(|b| b.is_ascii_digit())
        || port_s.parse::<u16>().ok().filter(|&p| p > 0).is_none()
    {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "invalid port".to_owned(),
        });
    }
    Ok(())
}

fn validate_hostname_labels(url: &str, host: &str) -> Result<(), HubTrustError> {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "invalid host".to_owned(),
        });
    }
    for label in host.split('.') {
        let valid_len = !label.is_empty() && label.len() <= 63;
        let valid_chars = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let valid_edges = !label.starts_with('-') && !label.ends_with('-');
        if !valid_len || !valid_chars || !valid_edges {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "invalid host label".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_https_mirror_url(url: &str) -> Result<String, HubTrustError> {
    if url.is_empty()
        || url.len() > MAX_MIRROR_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_invisible_format(c))
    {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "contains invalid length, whitespace, control, or BiDi characters".to_owned(),
        });
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "must use https:// scheme".to_owned(),
        });
    };
    let (authority, path_part) = match rest.find(['/', '?', '#']) {
        Some(idx) => rest.split_at(idx),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "invalid authority or embedded credentials".to_owned(),
        });
    }
    let host = if let Some(h) = authority.strip_prefix('[') {
        let Some((inner, tail)) = h.split_once(']') else {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "unclosed IPv6 bracket".to_owned(),
            });
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "invalid IPv6 literal".to_owned(),
            });
        }
        if !tail.is_empty() {
            let Some(port_s) = tail.strip_prefix(':') else {
                return Err(HubTrustError::InvalidMirrorUrl {
                    url: url.to_owned(),
                    detail: "unexpected trailing characters after IPv6 literal".to_owned(),
                });
            };
            parse_strict_port(url, port_s)?;
        }
        inner
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "unexpected IPv6 bracket in authority".to_owned(),
            });
        }
        let h = match authority.split_once(':') {
            Some((h, port_s)) => {
                parse_strict_port(url, port_s)?;
                h
            }
            None => authority,
        };
        validate_hostname_labels(url, h)?;
        h
    };
    let host_lower = host.to_ascii_lowercase();
    if is_forbidden_mirror_host(&host_lower) {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "loopback, private, link-local, or metadata mirror host rejected".to_owned(),
        });
    }
    let clean_path = path_part.split(['?', '#']).next().unwrap_or("");
    let lower_path = clean_path.to_ascii_lowercase();
    if path_part.contains('\\')
        || clean_path.split('/').any(|s| s == ".." || s == ".")
        || lower_path.contains("%2e")
        || lower_path.contains("%2f")
        || lower_path.contains("%5c")
        || lower_path.contains("%00")
    {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "path traversal rejected".to_owned(),
        });
    }
    Ok(host_lower)
}

fn is_forbidden_mirror_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn is_forbidden_mirror_host(host_lower: &str) -> bool {
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "metadata.google.internal"
        || host_lower == "metadata.goog"
    {
        return true;
    }
    if let Ok(v4) = host_lower.parse::<std::net::Ipv4Addr>() {
        return is_forbidden_mirror_ipv4(v4);
    }
    if let Ok(v6) = host_lower.parse::<std::net::Ipv6Addr>() {
        let seg0 = v6.segments()[0];
        let is_ula = (seg0 & 0xfe00) == 0xfc00;
        let is_ll = (seg0 & 0xffc0) == 0xfe80;
        let mapped_bad = v6.to_ipv4_mapped().is_some_and(is_forbidden_mirror_ipv4);
        let compat_bad = v6.to_ipv4().is_some_and(is_forbidden_mirror_ipv4);
        return v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || is_ula
            || is_ll
            || mapped_bad
            || compat_bad;
    }
    false
}

fn validate_weight_url_format(url: &str) -> Result<String, HubTrustError> {
    let host = validate_https_mirror_url(url)?;
    let path_only = url
        .strip_prefix("https://")
        .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
        .unwrap_or("/")
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if FORBIDDEN_WEIGHT_EXTS
        .iter()
        .any(|ext| path_only.ends_with(ext))
    {
        return Err(HubTrustError::UnsafeArtifactFormat {
            url: url.to_owned(),
        });
    }
    if !ALLOWED_WEIGHT_EXTS
        .iter()
        .any(|ext| path_only.ends_with(ext))
    {
        return Err(HubTrustError::UnsafeArtifactFormat {
            url: url.to_owned(),
        });
    }
    Ok(host)
}

fn validate_artifact_id(id: &str, class: &HubArtifactClass) -> Result<(), HubTrustError> {
    let prefix = class.delegation_prefix();
    if has_unsafe_text(id) || id.contains('\\') || id.contains(' ') {
        return Err(HubTrustError::DelegationPrefixViolation {
            id: id.to_owned(),
            prefix: prefix.unwrap_or("<unknown>/").to_owned(),
        });
    }
    let suffix = match prefix {
        Some(expected_prefix) => {
            let Some(rest) = id.strip_prefix(expected_prefix) else {
                return Err(HubTrustError::DelegationPrefixViolation {
                    id: id.to_owned(),
                    prefix: expected_prefix.to_owned(),
                });
            };
            rest
        }
        None => {
            let Some((role_prefix, rest)) = id.split_once('/') else {
                return Err(HubTrustError::DelegationPrefixViolation {
                    id: id.to_owned(),
                    prefix: "<unknown>/".to_owned(),
                });
            };
            if role_prefix.is_empty() || role_prefix == "." || role_prefix == ".." {
                return Err(HubTrustError::DelegationPrefixViolation {
                    id: id.to_owned(),
                    prefix: "<unknown>/".to_owned(),
                });
            }
            rest
        }
    };
    if suffix.is_empty()
        || suffix
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(HubTrustError::DelegationPrefixViolation {
            id: id.to_owned(),
            prefix: prefix.unwrap_or("<unknown>/").to_owned(),
        });
    }
    Ok(())
}

fn is_valid_kebab_segment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

fn is_valid_wit_world(raw: &str) -> bool {
    if has_unsafe_text(raw) {
        return false;
    }
    let Some((left, version)) = raw.split_once('@') else {
        return false;
    };
    let mut parts = version.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if ![maj, min, pat]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let Some((ns_pkg, iface)) = left.split_once('/') else {
        return false;
    };
    let Some((ns, pkg)) = ns_pkg.split_once(':') else {
        return false;
    };
    is_valid_kebab_segment(ns) && is_valid_kebab_segment(pkg) && is_valid_kebab_segment(iface)
}

fn is_valid_wasi_capability(cap: &str) -> bool {
    if has_unsafe_text(cap) || cap.contains('*') {
        return false;
    }
    if matches!(
        cap,
        "blob_read" | "blob_write" | "event_emit" | "clock_read"
    ) {
        return true;
    }
    if let Some(tool) = cap.strip_prefix("tool_invoke:") {
        return !tool.is_empty()
            && tool.len() <= 64
            && !tool.contains("..")
            && tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    }
    if let Some(wit) = cap.strip_prefix("custom:") {
        return is_valid_wit_world(wit);
    }
    false
}

/// Validates a `WASI 0.3` Hub plugin manifest's `WasiCapabilityProof` and `.wasm` mirrors.
pub fn validate_wasi_capability_proof(manifest: &HubManifest) -> Result<(), HubTrustError> {
    let Some(proof) = &manifest.wasi_capability_proof else {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "missing wasi_capability_proof".to_owned(),
        });
    };
    if !is_valid_wit_world(&proof.wit_world) {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("invalid wit_world '{}'", proof.wit_world),
        });
    }
    if proof.declared_capabilities.is_empty()
        || proof.declared_capabilities.len() > HUB_WASI_MAX_CAPABILITIES
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("capability count must be 1..={HUB_WASI_MAX_CAPABILITIES}"),
        });
    }
    let mut seen = BTreeSet::new();
    for cap in &proof.declared_capabilities {
        if !is_valid_wasi_capability(cap) || !seen.insert(cap.as_str()) {
            return Err(HubTrustError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!("invalid or duplicate capability '{cap}'"),
            });
        }
    }
    if !is_valid_sha256_lower(&proof.cedar_policy_sha256) {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "invalid cedar_policy_sha256".to_owned(),
        });
    }
    if proof.max_fuel_budget == 0 || proof.max_fuel_budget > HUB_WASI_HARD_MAX_FUEL_BUDGET {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_fuel_budget out of bounds".to_owned(),
        });
    }
    if proof.max_linear_memory_bytes == 0
        || proof.max_linear_memory_bytes > HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_linear_memory_bytes out of bounds".to_owned(),
        });
    }
    if proof.max_wall_timeout_ms == 0
        || proof.max_wall_timeout_ms > HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_wall_timeout_ms out of bounds".to_owned(),
        });
    }
    if proof.max_table_elements > HUB_WASI_HARD_MAX_TABLE_ELEMENTS {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_table_elements out of bounds".to_owned(),
        });
    }
    if manifest.mirrors.is_empty() || manifest.mirrors.len() > MAX_MANIFEST_MIRRORS {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("WASI plugin must declare 1..={MAX_MANIFEST_MIRRORS} mirrors"),
        });
    }
    for mirror in &manifest.mirrors {
        let _ = validate_https_mirror_url(&mirror.url)?;
        let path_only = mirror
            .url
            .strip_prefix("https://")
            .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
            .unwrap_or("")
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !path_only.ends_with(".wasm") {
            return Err(HubTrustError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!("WASI plugin mirror '{}' must end with .wasm", mirror.url),
            });
        }
    }
    Ok(())
}

/// Verifies a `WASI 0.3` Hub plugin's `Cedar` policy digest, syntax, and capability subset.
pub fn verify_wasi_plugin_capability_proof(
    manifest: &HubManifest,
    cedar_policy_src: &str,
    allowed_capabilities: &BTreeSet<String>,
) -> Result<(), HubTrustError> {
    if manifest.class != HubArtifactClass::WasiPlugin {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "manifest class must be wasi_plugin".to_owned(),
        });
    }
    validate_wasi_capability_proof(manifest)?;
    let Some(proof) = &manifest.wasi_capability_proof else {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "missing wasi_capability_proof".to_owned(),
        });
    };
    ct_eq_hex_digest(
        cedar_policy_src.as_bytes(),
        &proof.cedar_policy_sha256,
        "wasi cedar policy",
    )?;
    let _ = crate::inspect_cedar_policies(cedar_policy_src).map_err(|e| {
        HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("invalid Cedar policy: {e}"),
        }
    })?;
    for cap in &proof.declared_capabilities {
        if !allowed_capabilities.contains(cap) {
            return Err(HubTrustError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!("capability '{cap}' is not permitted by operator allowlist"),
            });
        }
    }
    Ok(())
}

fn validate_manifest_contents(
    id: &str,
    class: &HubArtifactClass,
    target_digest: &HubTargetDigest,
    manifest: &HubManifest,
    opts: HubVerifyOptions,
) -> Result<(), HubTrustError> {
    if !class.is_known() {
        return Err(HubTrustError::UnsupportedArtifactClass {
            class: class.as_str().to_owned(),
        });
    }
    if manifest.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported manifest schema_version {}",
                manifest.schema_version
            ),
        });
    }
    if manifest.id != id || &manifest.class != class {
        return Err(HubTrustError::DelegationPrefixViolation {
            id: manifest.id.clone(),
            prefix: class.delegation_prefix().unwrap_or("<unknown>/").to_owned(),
        });
    }
    if manifest.is_blind_holdout {
        return Err(HubTrustError::BlindHoldoutForbidden {
            id: manifest.id.clone(),
        });
    }
    if manifest.class == HubArtifactClass::WasiPlugin {
        if !opts.allow_wasi_plugins {
            return Err(HubTrustError::WasiPluginNotYetEnabled {
                id: manifest.id.clone(),
            });
        }
        validate_wasi_capability_proof(manifest)?;
    }
    if has_unsafe_text(&manifest.version) {
        return Err(HubTrustError::InvalidEncoding {
            detail: "manifest version is empty or contains unsafe characters".to_owned(),
        });
    }
    if !is_allowed_hub_spdx(&manifest.license_spdx, manifest.class.clone())
        || manifest.license_spdx != target_digest.license_spdx
    {
        return Err(HubTrustError::LicenseNotAllowed {
            spdx: manifest.license_spdx.clone(),
            class: class_name(&manifest.class).to_owned(),
        });
    }
    if !is_valid_sha256_lower(&manifest.sha256) {
        return Err(HubTrustError::InvalidSha256 {
            digest: manifest.sha256.clone(),
        });
    }
    if manifest.byte_size == 0 || manifest.byte_size != target_digest.byte_size {
        return Err(HubTrustError::DigestMismatch {
            context: format!("manifest byte_size for '{id}'"),
        });
    }
    if manifest.mirrors.is_empty() || manifest.mirrors.len() > MAX_MANIFEST_MIRRORS {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: String::new(),
            detail: format!("manifest must declare 1..={MAX_MANIFEST_MIRRORS} mirrors"),
        });
    }
    for mirror in &manifest.mirrors {
        if has_unsafe_text(&mirror.provider) {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: mirror.url.clone(),
                detail: "mirror provider must not be empty".to_owned(),
            });
        }
        if let Some(oid) = &mirror.commit_oid
            && !is_valid_commit_oid_lower(oid)
        {
            return Err(HubTrustError::InvalidCommitOid { oid: oid.clone() });
        }
        if *class == HubArtifactClass::ModelWeight {
            let host = validate_weight_url_format(&mirror.url)?;
            let norm_host = host.trim_end_matches('.');
            if (norm_host == "huggingface.co" || norm_host.ends_with(".huggingface.co"))
                && !mirror
                    .commit_oid
                    .as_deref()
                    .is_some_and(is_valid_commit_oid_lower)
            {
                return Err(HubTrustError::InvalidCommitOid {
                    oid: mirror.commit_oid.clone().unwrap_or_default(),
                });
            }
        } else {
            let _ = validate_https_mirror_url(&mirror.url)?;
        }
    }
    if *class == HubArtifactClass::ModelWeight {
        if manifest.chunk_size == 0 || manifest.chunk_size > HUB_WEIGHT_CHUNK_BYTES {
            return Err(HubTrustError::InvalidChunkLayout {
                id: manifest.id.clone(),
                detail: format!("chunk_size must be 1..={HUB_WEIGHT_CHUNK_BYTES}"),
            });
        }
        let expected_chunks = manifest.byte_size.div_ceil(u64::from(manifest.chunk_size));
        if expected_chunks == 0
            || expected_chunks > HUB_MAX_WEIGHT_CHUNKS as u64
            || manifest.chunk_sha256s.len() as u64 != expected_chunks
        {
            return Err(HubTrustError::InvalidChunkLayout {
                id: manifest.id.clone(),
                detail: format!(
                    "expected {expected_chunks} chunk hashes, got {}",
                    manifest.chunk_sha256s.len()
                ),
            });
        }
        for digest in &manifest.chunk_sha256s {
            if !is_valid_sha256_lower(digest) {
                return Err(HubTrustError::InvalidSha256 {
                    digest: digest.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Verifies a static signed Sharbh Hub snapshot against a pinned `TUF` root and client state.
pub fn verify_static_hub_snapshot(
    snapshot_json: &[u8],
    pinned_root: &TufRootMetadata,
    local_state: &TufClientState,
    now_utc_secs: i64,
    opts: HubVerifyOptions,
) -> Result<VerifiedHubSnapshot, HubTrustError> {
    if snapshot_json.len() > HUB_MAX_SNAPSHOT_BYTES {
        return Err(HubTrustError::SnapshotTooLarge {
            actual: snapshot_json.len(),
            max: HUB_MAX_SNAPSHOT_BYTES,
        });
    }
    validate_root_structure(pinned_root)?;
    let snap_pkg: StaticHubSnapshot =
        serde_json::from_slice(snapshot_json).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid StaticHubSnapshot JSON: {e}"),
        })?;
    if snap_pkg.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported snapshot schema_version {}",
                snap_pkg.schema_version
            ),
        });
    }

    // 1. Verify root metadata against pinned root; if rotated, verify against new root too.
    let empty_revoked = BTreeSet::new();
    let (root_bytes, _) = verify_dsse_threshold(
        "root",
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &snap_pkg.root_envelope,
        &pinned_root.keys,
        &pinned_root.root,
        &empty_revoked,
        MAX_TUF_METADATA_BYTES,
    )?;
    let active_root: TufRootMetadata =
        serde_json::from_slice(&root_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufRootMetadata JSON: {e}"),
        })?;
    validate_root_structure(&active_root)?;
    let min_root = pinned_root.version.max(local_state.root_version);
    if active_root.version < min_root {
        return Err(HubTrustError::RollbackDetected {
            role: "root".to_owned(),
            incoming: active_root.version,
            pinned: min_root,
        });
    }
    check_not_expired("root", active_root.expires_utc_secs, now_utc_secs)?;
    if active_root.version > pinned_root.version {
        let _ = verify_dsse_threshold(
            "root",
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &snap_pkg.root_envelope,
            &active_root.keys,
            &active_root.root,
            &empty_revoked,
            MAX_TUF_METADATA_BYTES,
        )?;
    } else if active_root != *pinned_root {
        return Err(HubTrustError::SignatureInvalid {
            detail: "same-version TUF root differs from pinned root".to_owned(),
        });
    }

    // 2. Verify monotonic revocation epoch.
    let (rev_bytes, _) = verify_dsse_threshold(
        "revocation",
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &snap_pkg.revocation_envelope,
        &active_root.keys,
        &active_root.revocation,
        &empty_revoked,
        MAX_TUF_METADATA_BYTES,
    )?;
    let revocation: TufRevocationMetadata =
        serde_json::from_slice(&rev_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufRevocationMetadata JSON: {e}"),
        })?;
    if revocation.epoch < local_state.revocation_epoch {
        return Err(HubTrustError::RollbackDetected {
            role: "revocation".to_owned(),
            incoming: revocation.epoch,
            pinned: local_state.revocation_epoch,
        });
    }
    check_not_expired("revocation", revocation.expires_utc_secs, now_utc_secs)?;
    let mut revoked_keys = BTreeSet::new();
    for key_id in &revocation.revoked_key_ids {
        if has_unsafe_text(key_id) {
            return Err(HubTrustError::InvalidEncoding {
                detail: "invalid revoked key id".to_owned(),
            });
        }
        revoked_keys.insert(key_id.clone());
    }
    let mut revoked_manifests = BTreeSet::new();
    for digest in &revocation.revoked_manifest_sha256s {
        if !is_valid_sha256_lower(digest) {
            return Err(HubTrustError::InvalidSha256 {
                digest: digest.clone(),
            });
        }
        revoked_manifests.insert(digest.clone());
    }

    // 3. Verify timestamp metadata.
    let (ts_bytes, _) = verify_dsse_threshold(
        "timestamp",
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &snap_pkg.timestamp_envelope,
        &active_root.keys,
        &active_root.timestamp,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    let timestamp: TufTimestampMetadata =
        serde_json::from_slice(&ts_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufTimestampMetadata JSON: {e}"),
        })?;
    if timestamp.version < local_state.timestamp_version {
        return Err(HubTrustError::RollbackDetected {
            role: "timestamp".to_owned(),
            incoming: timestamp.version,
            pinned: local_state.timestamp_version,
        });
    }
    check_not_expired("timestamp", timestamp.expires_utc_secs, now_utc_secs)?;
    if timestamp.revocation_epoch != revocation.epoch {
        return Err(HubTrustError::DigestMismatch {
            context: "timestamp revocation_epoch".to_owned(),
        });
    }

    // 4. Verify snapshot metadata bound to timestamp and revocation hashes.
    let (snapshot_bytes, _) = verify_dsse_threshold(
        "snapshot",
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_pkg.snapshot_envelope,
        &active_root.keys,
        &active_root.snapshot,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    ct_eq_hex_digest(&snapshot_bytes, &timestamp.snapshot_sha256, "snapshot")?;
    let snapshot: TufSnapshotMetadata =
        serde_json::from_slice(&snapshot_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufSnapshotMetadata JSON: {e}"),
        })?;
    if snapshot.version != timestamp.snapshot_version {
        return Err(HubTrustError::DigestMismatch {
            context: "snapshot version vs timestamp".to_owned(),
        });
    }
    if snapshot.version < local_state.snapshot_version {
        return Err(HubTrustError::RollbackDetected {
            role: "snapshot".to_owned(),
            incoming: snapshot.version,
            pinned: local_state.snapshot_version,
        });
    }
    check_not_expired("snapshot", snapshot.expires_utc_secs, now_utc_secs)?;
    if snapshot.revocation_epoch != revocation.epoch {
        return Err(HubTrustError::DigestMismatch {
            context: "snapshot revocation_epoch".to_owned(),
        });
    }
    ct_eq_hex_digest(&rev_bytes, &snapshot.revocation_sha256, "revocation")?;
    validate_display_shard_digests(&snapshot.display_shards)?;

    // 5. Verify exact per-class targets set with zero extra unindexed roles.
    if snap_pkg.targets_envelopes.len() != snapshot.targets_versions.len()
        || !snap_pkg
            .targets_envelopes
            .keys()
            .all(|k| snapshot.targets_versions.contains_key(k))
    {
        return Err(HubTrustError::DigestMismatch {
            context: "targets_envelopes keys mismatch snapshot".to_owned(),
        });
    }

    let mut next_targets_versions = local_state.targets_versions.clone();
    let mut expected_manifests: BTreeMap<String, (HubArtifactClass, HubTargetDigest)> =
        BTreeMap::new();
    for (class, meta) in &snapshot.targets_versions {
        let Some(delegation) = active_root.targets.get(class) else {
            return Err(HubTrustError::CrossClassKeyViolation {
                key_id: String::new(),
                role: class_name(class).to_owned(),
            });
        };
        let Some(env) = snap_pkg.targets_envelopes.get(class) else {
            return Err(HubTrustError::DigestMismatch {
                context: format!("missing targets envelope for {}", class_name(class)),
            });
        };
        let (targets_bytes, _) = verify_dsse_threshold(
            class_name(class),
            HUB_DSSE_TARGETS_PAYLOAD_TYPE,
            env,
            &active_root.keys,
            delegation,
            &revoked_keys,
            MAX_TUF_METADATA_BYTES,
        )?;
        if targets_bytes.len() as u64 != meta.bytes {
            return Err(HubTrustError::DigestMismatch {
                context: format!("targets byte size for {}", class_name(class)),
            });
        }
        ct_eq_hex_digest(&targets_bytes, &meta.sha256, class_name(class))?;
        let targets: TufTargetsMetadata =
            serde_json::from_slice(&targets_bytes).map_err(|e| HubTrustError::InvalidEncoding {
                detail: format!("invalid TufTargetsMetadata JSON: {e}"),
            })?;
        if &targets.class != class || targets.version != meta.version {
            return Err(HubTrustError::DigestMismatch {
                context: format!("targets metadata mismatch for {}", class_name(class)),
            });
        }
        if let Some(&prev) = local_state.targets_versions.get(class)
            && targets.version < prev
        {
            return Err(HubTrustError::RollbackDetected {
                role: class_name(class).to_owned(),
                incoming: targets.version,
                pinned: prev,
            });
        }
        check_not_expired(class_name(class), targets.expires_utc_secs, now_utc_secs)?;
        next_targets_versions.insert(class.clone(), targets.version);

        for (id, digest) in targets.manifests {
            validate_artifact_id(&id, class)?;
            if expected_manifests
                .insert(id.clone(), (class.clone(), digest))
                .is_some()
            {
                return Err(HubTrustError::InvalidEncoding {
                    detail: format!("duplicate manifest id '{id}' across targets roles"),
                });
            }
        }
    }

    // 6. Verify every indexed manifest strictly against its own class delegation.
    if snap_pkg.manifest_envelopes.len() != expected_manifests.len()
        || !snap_pkg
            .manifest_envelopes
            .keys()
            .all(|k| expected_manifests.contains_key(k))
    {
        return Err(HubTrustError::DigestMismatch {
            context: "manifest_envelopes keys mismatch targets".to_owned(),
        });
    }

    let mut manifests = BTreeMap::new();
    for (id, (class, target_digest)) in expected_manifests {
        let Some(delegation) = active_root.targets.get(&class) else {
            return Err(HubTrustError::CrossClassKeyViolation {
                key_id: String::new(),
                role: class_name(&class).to_owned(),
            });
        };
        let Some(env) = snap_pkg.manifest_envelopes.get(&id) else {
            return Err(HubTrustError::DigestMismatch {
                context: format!("missing manifest envelope for '{id}'"),
            });
        };
        let (manifest_bytes, verified_key_ids) = verify_dsse_threshold(
            class_name(&class),
            HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
            env,
            &active_root.keys,
            delegation,
            &revoked_keys,
            MAX_TUF_METADATA_BYTES,
        )?;
        ct_eq_hex_digest(&manifest_bytes, &target_digest.sha256, &id)?;
        let manifest_sha256 = sha256_hex_lower(&manifest_bytes);
        if revoked_manifests.contains(&manifest_sha256) {
            return Err(HubTrustError::ManifestRevoked {
                sha256: manifest_sha256,
            });
        }
        if !class.is_known() {
            // Preserve forward compatibility across N-1..N-4 skew: verify envelope/digest/revocation,
            // then skip deserializing unknown-class manifests so older clients do not break.
            continue;
        }
        let manifest: HubManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
            HubTrustError::InvalidEncoding {
                detail: format!("invalid HubManifest JSON for '{id}': {e}"),
            }
        })?;
        if revoked_manifests.contains(&manifest.sha256) {
            return Err(HubTrustError::ManifestRevoked {
                sha256: manifest.sha256.clone(),
            });
        }
        validate_manifest_contents(&id, &class, &target_digest, &manifest, opts)?;
        manifests.insert(
            id,
            VerifiedManifestEntry {
                manifest,
                manifest_sha256,
                verified_key_ids,
            },
        );
    }

    let next_client_state = TufClientState {
        root_version: active_root.version,
        timestamp_version: timestamp.version,
        snapshot_version: snapshot.version,
        revocation_epoch: revocation.epoch,
        targets_versions: next_targets_versions,
    };

    Ok(VerifiedHubSnapshot {
        root: active_root,
        timestamp,
        snapshot,
        revocation,
        manifests,
        next_client_state,
    })
}

/// Validates a per-invocation `UserPinned` unsigned model weight request (`ADR-0014`).
pub fn authorize_user_pinned_weight(
    class: HubArtifactClass,
    req: &UserPinnedWeightRequest,
    org_mdm_active: bool,
) -> Result<HubTrustTier, HubTrustError> {
    if !class.allows_user_pinned() {
        return Err(HubTrustError::UserPinnedRequiresModelWeight);
    }
    if org_mdm_active {
        return Err(HubTrustError::UserPinnedBlockedByOrgMdm);
    }
    if !is_valid_commit_oid_lower(&req.commit_oid) {
        return Err(HubTrustError::InvalidCommitOid {
            oid: req.commit_oid.clone(),
        });
    }
    if !is_valid_sha256_lower(&req.expected_sha256) {
        return Err(HubTrustError::InvalidSha256 {
            digest: req.expected_sha256.clone(),
        });
    }
    if req.expected_bytes == 0 {
        return Err(HubTrustError::InvalidChunkLayout {
            id: req.expected_sha256.clone(),
            detail: "expected_bytes must be greater than zero".to_owned(),
        });
    }
    if !is_allowed_hub_spdx(&req.license_spdx, HubArtifactClass::ModelWeight) {
        return Err(HubTrustError::LicenseNotAllowed {
            spdx: req.license_spdx.clone(),
            class: class_name(&HubArtifactClass::ModelWeight).to_owned(),
        });
    }
    let _ = validate_weight_url_format(&req.mirror_url)?;
    Ok(HubTrustTier::UserPinned)
}

/// Builds a deterministic, signed [`StaticHubSnapshot`] for static Hub publishing and tests.
pub fn build_signed_hub_snapshot(
    root: &TufRootMetadata,
    revocation: &TufRevocationMetadata,
    manifests: &[HubManifest],
    versions: &HubSnapshotVersions,
    signing_keys: &HubSnapshotSigningKeys<'_>,
) -> Result<StaticHubSnapshot, HubTrustError> {
    let root_bytes = serde_json::to_vec(root).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize root: {e}"),
    })?;
    let root_envelope =
        sign_dsse_envelope(HUB_DSSE_ROOT_PAYLOAD_TYPE, &root_bytes, &signing_keys.root)?;

    let rev_bytes = serde_json::to_vec(revocation).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize revocation: {e}"),
    })?;
    let revocation_envelope = sign_dsse_envelope(
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &rev_bytes,
        &signing_keys.revocation,
    )?;
    let rev_sha256 = sha256_hex_lower(&rev_bytes);

    let mut grouped: BTreeMap<HubArtifactClass, BTreeMap<String, HubTargetDigest>> =
        BTreeMap::new();
    let mut manifest_envelopes = BTreeMap::new();
    for manifest in manifests {
        let Some(class_signers) = signing_keys.targets.get(&manifest.class) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!(
                    "missing signing keys for class {}",
                    class_name(&manifest.class)
                ),
            });
        };
        let m_bytes = serde_json::to_vec(manifest).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("serialize manifest '{}': {e}", manifest.id),
        })?;
        let m_sha = sha256_hex_lower(&m_bytes);
        let env = sign_dsse_envelope(HUB_DSSE_MANIFEST_PAYLOAD_TYPE, &m_bytes, class_signers)?;
        manifest_envelopes.insert(manifest.id.clone(), env);
        grouped.entry(manifest.class.clone()).or_default().insert(
            manifest.id.clone(),
            HubTargetDigest {
                sha256: m_sha,
                byte_size: manifest.byte_size,
                license_spdx: manifest.license_spdx.clone(),
            },
        );
    }

    let mut targets_envelopes = BTreeMap::new();
    let mut targets_meta_map = BTreeMap::new();
    for (class, map) in grouped {
        let Some(class_signers) = signing_keys.targets.get(&class) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("missing signing keys for class {}", class_name(&class)),
            });
        };
        let version = versions.targets_versions.get(&class).copied().unwrap_or(1);
        let targets = TufTargetsMetadata {
            class: class.clone(),
            version,
            expires_utc_secs: versions.expires_utc_secs,
            manifests: map,
        };
        let t_bytes = serde_json::to_vec(&targets).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("serialize targets {}: {e}", class_name(&class)),
        })?;
        let t_sha = sha256_hex_lower(&t_bytes);
        let env = sign_dsse_envelope(HUB_DSSE_TARGETS_PAYLOAD_TYPE, &t_bytes, class_signers)?;
        targets_envelopes.insert(class.clone(), env);
        targets_meta_map.insert(
            class,
            TufTargetFileMeta {
                version,
                sha256: t_sha,
                bytes: t_bytes.len() as u64,
            },
        );
    }

    let snapshot = TufSnapshotMetadata {
        version: versions.snapshot_version,
        expires_utc_secs: versions.expires_utc_secs,
        targets_versions: targets_meta_map,
        revocation_epoch: revocation.epoch,
        revocation_sha256: rev_sha256,
        display_shards: Vec::new(),
    };
    let snap_bytes = serde_json::to_vec(&snapshot).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize snapshot: {e}"),
    })?;
    let snapshot_envelope = sign_dsse_envelope(
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_bytes,
        &signing_keys.snapshot,
    )?;
    let snap_sha256 = sha256_hex_lower(&snap_bytes);

    let timestamp = TufTimestampMetadata {
        version: versions.timestamp_version,
        expires_utc_secs: versions.expires_utc_secs,
        snapshot_version: versions.snapshot_version,
        snapshot_sha256: snap_sha256,
        revocation_epoch: revocation.epoch,
    };
    let ts_bytes = serde_json::to_vec(&timestamp).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize timestamp: {e}"),
    })?;
    let timestamp_envelope = sign_dsse_envelope(
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &ts_bytes,
        &signing_keys.timestamp,
    )?;

    Ok(StaticHubSnapshot {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        generated_utc_secs: versions.generated_utc_secs,
        root_envelope,
        timestamp_envelope,
        snapshot_envelope,
        revocation_envelope,
        targets_envelopes,
        manifest_envelopes,
    })
}

/// Convenience helper for callers creating a [`MirrorLocator`] entry.
pub fn mirror_locator(url: &str, commit_oid: Option<&str>, provider: &str) -> MirrorLocator {
    MirrorLocator {
        url: url.to_owned(),
        commit_oid: commit_oid.map(str::to_owned),
        provider: provider.to_owned(),
    }
}

const MAX_DISPLAY_SUMMARY_BYTES: usize = 512;

fn is_valid_display_tap_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

fn validate_display_shard_digests(digests: &[HubDisplayShardDigest]) -> Result<(), HubTrustError> {
    let mut seen_ids = BTreeSet::new();
    for shard in digests {
        if has_unsafe_text(&shard.shard_id) || has_unsafe_text(&shard.facet) {
            return Err(HubTrustError::InvalidEncoding {
                detail: "display shard id or facet is empty or unsafe".to_owned(),
            });
        }
        if !seen_ids.insert(shard.shard_id.as_str()) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("duplicate display shard_id '{}'", shard.shard_id),
            });
        }
        if usize::from(shard.row_count) > HUB_MAX_DISPLAY_SHARD_ROWS {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "display shard '{}' row_count {} exceeds {}",
                    shard.shard_id, shard.row_count, HUB_MAX_DISPLAY_SHARD_ROWS
                ),
            });
        }
        if shard.gzip_bytes as usize > HUB_MAX_DISPLAY_SHARD_GZIP_BYTES {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "display shard '{}' gzip_bytes {} exceeds {}",
                    shard.shard_id, shard.gzip_bytes, HUB_MAX_DISPLAY_SHARD_GZIP_BYTES
                ),
            });
        }
        if !is_valid_sha256_lower(&shard.sha256) {
            return Err(HubTrustError::InvalidSha256 {
                digest: shard.sha256.clone(),
            });
        }
    }
    Ok(())
}

/// Validates a decoupled paginated [`HubDisplayShard`] against `FF-173` bounds and optional digest.
pub fn validate_display_shard(
    shard: &HubDisplayShard,
    expected_digest: Option<&HubDisplayShardDigest>,
    shard_bytes: Option<&[u8]>,
) -> Result<(), HubTrustError> {
    if shard.schema_version != HUB_DISPLAY_SHARD_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported display shard schema_version {}",
                shard.schema_version
            ),
        });
    }
    if has_unsafe_text(&shard.shard_id) || has_unsafe_text(&shard.facet) {
        return Err(HubTrustError::InvalidEncoding {
            detail: "display shard id or facet is empty or unsafe".to_owned(),
        });
    }
    if shard.total_pages == 0 || shard.page >= shard.total_pages {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "invalid display shard pagination page={} total_pages={}",
                shard.page, shard.total_pages
            ),
        });
    }
    if shard.rows.len() > HUB_MAX_DISPLAY_SHARD_ROWS {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "display shard '{}' rows {} exceeds {}",
                shard.shard_id,
                shard.rows.len(),
                HUB_MAX_DISPLAY_SHARD_ROWS
            ),
        });
    }
    if let Some(digest) = expected_digest {
        validate_display_shard_digests(std::slice::from_ref(digest))?;
        if digest.shard_id != shard.shard_id
            || digest.facet != shard.facet
            || digest.page != shard.page
            || usize::from(digest.row_count) != shard.rows.len()
        {
            return Err(HubTrustError::DigestMismatch {
                context: format!("display shard metadata for '{}'", shard.shard_id),
            });
        }
        if let Some(raw) = shard_bytes {
            ct_eq_hex_digest(raw, &digest.sha256, &shard.shard_id)?;
        }
    }
    for row in &shard.rows {
        if has_unsafe_text(&row.coordinate)
            || has_unsafe_text(&row.id)
            || has_unsafe_text(&row.version)
            || row.summary.len() > MAX_DISPLAY_SUMMARY_BYTES
            || row
                .summary
                .chars()
                .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
        {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid display row text for '{}'", row.id),
            });
        }
        if !is_valid_sha256_lower(&row.sha256) {
            return Err(HubTrustError::InvalidSha256 {
                digest: row.sha256.clone(),
            });
        }
        let Some((lhs, ver)) = row.coordinate.split_once('@') else {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("coordinate '{}' missing '@version'", row.coordinate),
            });
        };
        if ver != row.version || lhs.contains("..") || lhs.contains('\\') || lhs.contains(' ') {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid coordinate '{}'", row.coordinate),
            });
        }
        let Some(tap_prefix) = lhs.strip_suffix(&format!("/{}", row.id)) else {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "coordinate '{}' does not match id '{}'",
                    row.coordinate, row.id
                ),
            });
        };
        if !is_valid_display_tap_id(tap_prefix) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid tap_id '{tap_prefix}' in coordinate"),
            });
        }
        validate_artifact_id(&row.id, &row.class)?;
        if row.status != HubListingStatus::Tombstone
            && row.class.is_known()
            && !is_allowed_hub_spdx(&row.license_spdx, row.class.clone())
        {
            return Err(HubTrustError::LicenseNotAllowed {
                spdx: row.license_spdx.clone(),
                class: class_name(&row.class).to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod dsse_seed_tests {
    use super::*;

    #[test]
    fn sign_from_seed_and_verify_single_dsse_roundtrip_and_rejections() {
        let seed = [0x42u8; 32];
        let payload = br#"{"hello":"world"}"#;
        let (env, vk_hex) = sign_dsse_envelope_from_seed(
            "application/vnd.in-toto+json",
            payload,
            "org-audit-1",
            &seed,
        )
        .unwrap_or_else(|e| panic!("sign failed: {e}"));
        assert_eq!(vk_hex.len(), 64);

        let verified = verify_single_dsse_ed25519(
            "application/vnd.in-toto+json",
            &env,
            "org-audit-1",
            &vk_hex,
            1024,
        )
        .unwrap_or_else(|e| panic!("verify failed: {e}"));
        assert_eq!(verified, payload);

        // All-zero seed rejected.
        assert!(
            sign_dsse_envelope_from_seed(
                "application/vnd.in-toto+json",
                payload,
                "org-audit-1",
                &[0u8; 32],
            )
            .is_err()
        );

        // Mutated payload rejected.
        let mut tampered = env;
        tampered.payload = encode_base64(br#"{"hello":"evil!"}"#);
        assert!(
            verify_single_dsse_ed25519(
                "application/vnd.in-toto+json",
                &tampered,
                "org-audit-1",
                &vk_hex,
                1024,
            )
            .is_err()
        );
    }

    #[test]
    fn sha256_reader_matches_slice_and_enforces_cap() {
        let empty = &[][..];
        let (digest, len) =
            sha256_hex_lower_reader(&mut &empty[..], 0).unwrap_or_else(|e| panic!("empty: {e}"));
        assert_eq!(len, 0);
        assert_eq!(digest, sha256_hex_lower(empty));

        let multi_chunk: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = sha256_hex_lower(&multi_chunk);
        let (actual, actual_len) =
            sha256_hex_lower_reader(&mut multi_chunk.as_slice(), multi_chunk.len() as u64)
                .unwrap_or_else(|e| panic!("exact cap: {e}"));
        assert_eq!(actual_len, multi_chunk.len() as u64);
        assert_eq!(actual, expected);

        assert!(
            sha256_hex_lower_reader(&mut multi_chunk.as_slice(), (multi_chunk.len() - 1) as u64)
                .is_err()
        );
    }

    #[test]
    fn default_trinity_tuf_root_parses_with_expected_delegations() {
        let root = default_trinity_tuf_root()
            .unwrap_or_else(|e| panic!("default_trinity_tuf_root failed: {e}"));
        assert_eq!(root.version, 1);
        assert_eq!(root.root.threshold, 1);
        assert!(root.keys.contains_key("root-1"));
        assert_eq!(root.targets.len(), 4);
        assert!(root.targets.contains_key(&HubArtifactClass::Theme));
        assert!(root.targets.contains_key(&HubArtifactClass::Skill));
        assert!(
            root.targets
                .contains_key(&HubArtifactClass::CedarPolicyPack)
        );
        assert!(root.targets.contains_key(&HubArtifactClass::EvalSmokeSuite));
    }

    #[test]
    fn mirror_url_rejects_ssrf_hosts_and_encoded_traversal() {
        for bad_url in [
            "https://127.0.0.1/model.gguf",
            "https://[::1]/model.gguf",
            "https://[::ffff:127.0.0.1]/model.gguf",
            "https://169.254.169.254/latest/meta-data/model.gguf",
            "https://10.0.0.5/model.gguf",
            "https://100.64.0.1/model.gguf",
            "https://localhost/model.gguf",
            "https://metadata.google.internal/model.gguf",
            "https://cdn.example.com/%2e%2e/secret.gguf",
            "https://cdn.example.com/./model.gguf",
            "https://cdn.example.com/a%5cb/model.gguf",
        ] {
            assert!(
                validate_https_mirror_url(bad_url).is_err(),
                "expected mirror URL rejection for {bad_url:?}"
            );
        }
        assert!(validate_https_mirror_url("https://hub.sharbh.dev/objects/model.gguf").is_ok());
    }
}
