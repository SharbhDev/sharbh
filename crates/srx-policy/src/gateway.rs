//! Ed25519 `X-Srx-Route-Attestation` verification and `pack` admission checks (`ADR-0014`).

use crate::hub::{decode_base64_bounded, encode_base64};
use crate::is_invisible_format;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use srx_proto::{
    GATEWAY_ATTESTATION_DOMAIN, GATEWAY_PACK_MAX_CONCURRENT_STREAMS, GatewayMode,
    RouteAttestationPayload, SignedRouteAttestation,
};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Maximum serialized Base64 `x-srx-route-attestation` header byte size (`8 KiB`).
pub const MAX_ROUTE_ATTESTATION_HEADER_BYTES: usize = 8 * 1024;

/// Errors emitted while verifying Gateway route attestations or `pack` admission rules.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum GatewayAttestationError {
    #[error("route attestation header size {actual} exceeds limit {max}")]
    HeaderTooLarge { actual: usize, max: usize },
    #[error("invalid route attestation encoding: {detail}")]
    InvalidEncoding { detail: String },
    #[error("empty or unsafe attestation field '{field}'")]
    UnsafeField { field: String },
    #[error("route attestation signing key '{key_id}' is revoked")]
    KeyRevoked { key_id: String },
    #[error("unknown route attestation signing key '{key_id}'")]
    UnknownKey { key_id: String },
    #[error("route attestation Ed25519 signature verification failed")]
    SignatureInvalid,
    #[error("route attestation request_id mismatch: expected '{expected}', got '{actual}'")]
    RequestIdMismatch { expected: String, actual: String },
    #[error("bulk DarkFactory/Refinery fan-out is denied on pack tier")]
    PackBulkFanoutDenied,
    #[error("pack concurrent stream limit ({max}) exceeded (active {active})")]
    PackStreamLimitExceeded { active: u32, max: u32 },
}

const MAX_ATTESTATION_ID_BYTES: usize = 128;
const MAX_ATTESTATION_FIELD_BYTES: usize = 256;

fn is_unsafe_id(value: &str) -> bool {
    value.is_empty()
        || value.len() > MAX_ATTESTATION_ID_BYTES
        || value
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_invisible_format(c))
}

fn is_unsafe_field(value: &str) -> bool {
    value.trim().is_empty()
        || value.trim() != value
        || value.len() > MAX_ATTESTATION_FIELD_BYTES
        || value
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
}

fn validate_attestation_fields(
    key_id: &str,
    payload: &RouteAttestationPayload,
) -> Result<(), GatewayAttestationError> {
    for (field, val) in [
        ("key_id", key_id),
        ("request_id", payload.request_id.as_str()),
    ] {
        if is_unsafe_id(val) {
            return Err(GatewayAttestationError::UnsafeField {
                field: field.to_owned(),
            });
        }
    }
    for (field, val) in [
        ("upstream_provider", payload.upstream_provider.as_str()),
        ("model_id", payload.model_id.as_str()),
        ("zdr_contract_id", payload.zdr_contract_id.as_str()),
    ] {
        if is_unsafe_field(val) {
            return Err(GatewayAttestationError::UnsafeField {
                field: field.to_owned(),
            });
        }
    }
    Ok(())
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], GatewayAttestationError> {
    if hex.len() != 64 {
        return Err(GatewayAttestationError::InvalidEncoding {
            detail: "expected 64-character lowercase hex public key".to_owned(),
        });
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => {
                return Err(GatewayAttestationError::InvalidEncoding {
                    detail: "invalid lowercase hex digit".to_owned(),
                });
            }
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => {
                return Err(GatewayAttestationError::InvalidEncoding {
                    detail: "invalid lowercase hex digit".to_owned(),
                });
            }
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Returns domain-separated RFC 8785 JCS signing bytes for a [`RouteAttestationPayload`].
pub fn route_attestation_signing_bytes(payload: &RouteAttestationPayload) -> Vec<u8> {
    let jcs = payload.canonical_jcs_json();
    let mut out = Vec::with_capacity(GATEWAY_ATTESTATION_DOMAIN.len() + jcs.len());
    out.extend_from_slice(GATEWAY_ATTESTATION_DOMAIN);
    out.extend_from_slice(jcs.as_bytes());
    out
}

/// Signs a [`RouteAttestationPayload`] with Ed25519.
pub fn sign_route_attestation(
    payload: &RouteAttestationPayload,
    key_id: &str,
    signing_key: &SigningKey,
) -> Result<SignedRouteAttestation, GatewayAttestationError> {
    validate_attestation_fields(key_id, payload)?;
    let msg = route_attestation_signing_bytes(payload);
    let sig = signing_key.sign(&msg);
    Ok(SignedRouteAttestation {
        key_id: key_id.to_owned(),
        payload: payload.clone(),
        signature_b64: encode_base64(&sig.to_bytes()),
    })
}

/// Encodes a [`SignedRouteAttestation`] into a Base64 HTTP header value (`<= 8 KiB`).
pub fn encode_route_attestation_header(
    att: &SignedRouteAttestation,
) -> Result<String, GatewayAttestationError> {
    let json = serde_json::to_vec(att).map_err(|e| GatewayAttestationError::InvalidEncoding {
        detail: e.to_string(),
    })?;
    let b64 = encode_base64(&json);
    if b64.len() > MAX_ROUTE_ATTESTATION_HEADER_BYTES {
        return Err(GatewayAttestationError::HeaderTooLarge {
            actual: b64.len(),
            max: MAX_ROUTE_ATTESTATION_HEADER_BYTES,
        });
    }
    Ok(b64)
}

/// Verifies a Base64 `x-srx-route-attestation` header against trusted Ed25519 keys.
pub fn verify_route_attestation_header(
    header_val: &str,
    trusted_keys: &BTreeMap<String, String>,
    revoked_keys: &BTreeSet<String>,
    expected_request_id: Option<&str>,
) -> Result<SignedRouteAttestation, GatewayAttestationError> {
    if header_val.len() > MAX_ROUTE_ATTESTATION_HEADER_BYTES {
        return Err(GatewayAttestationError::HeaderTooLarge {
            actual: header_val.len(),
            max: MAX_ROUTE_ATTESTATION_HEADER_BYTES,
        });
    }
    let json =
        decode_base64_bounded(header_val, MAX_ROUTE_ATTESTATION_HEADER_BYTES).map_err(|e| {
            GatewayAttestationError::InvalidEncoding {
                detail: e.to_string(),
            }
        })?;
    let att: SignedRouteAttestation =
        serde_json::from_slice(&json).map_err(|e| GatewayAttestationError::InvalidEncoding {
            detail: e.to_string(),
        })?;
    validate_attestation_fields(&att.key_id, &att.payload)?;
    if revoked_keys.contains(&att.key_id) {
        return Err(GatewayAttestationError::KeyRevoked {
            key_id: att.key_id.clone(),
        });
    }
    let Some(pk_hex) = trusted_keys.get(&att.key_id) else {
        return Err(GatewayAttestationError::UnknownKey {
            key_id: att.key_id.clone(),
        });
    };
    let pk_bytes = decode_hex_32(pk_hex)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| GatewayAttestationError::SignatureInvalid)?;
    if vk.is_weak() {
        return Err(GatewayAttestationError::SignatureInvalid);
    }
    let sig_bytes = decode_base64_bounded(&att.signature_b64, 64).map_err(|e| {
        GatewayAttestationError::InvalidEncoding {
            detail: e.to_string(),
        }
    })?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| GatewayAttestationError::SignatureInvalid)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = route_attestation_signing_bytes(&att.payload);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| GatewayAttestationError::SignatureInvalid)?;
    if let Some(exp) = expected_request_id
        && att.payload.request_id != exp
    {
        return Err(GatewayAttestationError::RequestIdMismatch {
            expected: exp.to_owned(),
            actual: att.payload.request_id.clone(),
        });
    }
    Ok(att)
}

/// Formats verified route attestation fields for `compute_receipts.ext_jcs`.
pub fn format_attestation_ext_jcs(att: &SignedRouteAttestation) -> String {
    let val = serde_json::json!({
        "route_attestation_key_id": att.key_id,
        "route_attestation_jcs": att.payload.canonical_jcs_json(),
        "upstream_provider": att.payload.upstream_provider,
        "zdr_contract_id": att.payload.zdr_contract_id,
        "cost_micros": att.payload.cost_micros,
    });
    serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned())
}

/// Rejects bulk `DarkFactory`/`Refinery` fan-out and excess concurrent streams on `pack` tier.
pub fn evaluate_pack_job_admission(
    mode: GatewayMode,
    is_bulk_fanout: bool,
    active_streams: u32,
) -> Result<(), GatewayAttestationError> {
    if mode == GatewayMode::Pack {
        if is_bulk_fanout {
            return Err(GatewayAttestationError::PackBulkFanoutDenied);
        }
        if active_streams >= GATEWAY_PACK_MAX_CONCURRENT_STREAMS {
            return Err(GatewayAttestationError::PackStreamLimitExceeded {
                active: active_streams,
                max: GATEWAY_PACK_MAX_CONCURRENT_STREAMS,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use srx_proto::RouteAttestationPayload;

    fn sample_payload() -> RouteAttestationPayload {
        RouteAttestationPayload {
            request_id: "req-1".to_owned(),
            upstream_provider: "anthropic".to_owned(),
            model_id: "claude-sonnet".to_owned(),
            zdr_contract_id: "zdr-v1".to_owned(),
            cost_micros: 1_200,
            cache_hit_tokens: 0,
        }
    }

    #[test]
    fn rejects_weak_small_order_ed25519_key_and_untrimmed_or_oversized_fields()
    -> Result<(), GatewayAttestationError> {
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let payload = sample_payload();
        let att = sign_route_attestation(&payload, "gw-weak", &sk)?;
        let hdr = encode_route_attestation_header(&att)?;

        // Ed25519 identity point [0x01, 0x00, ..., 0x00] is a weak small-order key.
        let mut weak_keys = BTreeMap::new();
        weak_keys.insert("gw-weak".to_owned(), format!("01{}", "00".repeat(31)));
        assert!(matches!(
            verify_route_attestation_header(&hdr, &weak_keys, &BTreeSet::new(), Some("req-1")),
            Err(GatewayAttestationError::SignatureInvalid)
        ));

        assert!(matches!(
            sign_route_attestation(&payload, " gw-1 ", &sk),
            Err(GatewayAttestationError::UnsafeField { .. })
        ));
        let mut oversized = payload;
        oversized.model_id = "m".repeat(MAX_ATTESTATION_FIELD_BYTES + 1);
        assert!(matches!(
            sign_route_attestation(&oversized, "gw-1", &sk),
            Err(GatewayAttestationError::UnsafeField { .. })
        ));
        Ok(())
    }
}
