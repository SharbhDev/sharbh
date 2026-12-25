//! Ed25519 `X-Srx-Route-Attestation` verification and `pack` admission checks (`ADR-0014`).
//!
//! Re-exported from `srx-proto` (`ed25519` feature) so zero-Cedar callers avoid `cedar-policy`.

pub use srx_proto::gateway_attestation::*;

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use srx_proto::RouteAttestationPayload;
    use std::collections::{BTreeMap, BTreeSet};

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
        oversized.model_id = "m".repeat(257);
        assert!(matches!(
            sign_route_attestation(&oversized, "gw-1", &sk),
            Err(GatewayAttestationError::UnsafeField { .. })
        ));
        Ok(())
    }
}
