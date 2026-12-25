//! Multi-signature `OrgMdm` v2 overlay, sticky emergency freeze, quorum rotation,
//! and dual-anchor offline lease evaluation (`SEAM-03`, `specs/sandbox.md` §3.3.1).
//!
//! Zero-Cedar cryptographic verification primitives are re-exported from `srx-proto` (`ed25519`).

use crate::{ParsedCedarPolicyMeta, inspect_cedar_policies};
use srx_proto::OrgMdmEnvelopeV2;
pub use srx_proto::quorum_crypto::*;

/// Verifies a `2-of-3` tighten-only `forbid` [`OrgMdmEnvelopeV2`] overlay.
pub fn verify_org_mdm_v2(
    env: &OrgMdmEnvelopeV2,
    root: &OrgQuorumTrustRoot,
    min_policy_epoch: u64,
) -> Result<Vec<ParsedCedarPolicyMeta>, OrgQuorumError> {
    verify_org_mdm_v2_signatures(env, root, min_policy_epoch)?;

    let metas = inspect_cedar_policies(&env.cedar_payload)
        .map_err(|e| OrgQuorumError::PolicyViolation(e.to_string()))?;
    if metas.is_empty() {
        return Err(OrgQuorumError::PolicyViolation(
            "OrgMdm v2 overlay must contain at least one forbid policy".to_owned(),
        ));
    }
    if metas.iter().any(|m| !m.is_forbid) {
        return Err(OrgQuorumError::PolicyViolation(
            "OrgMdm v2 overlay allows forbid policies only (permit rejected)".to_owned(),
        ));
    }
    Ok(metas)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use srx_proto::{
        EmergencyFreezeFrameV1, OrgFreezeClearReq, OrgKeySig, OrgQuorumRotateReq,
        PRICING_RATE_CARD_V1_SCHEMA_VER, PricingRateCardV1, SPEND_LEASE_V1_SCHEMA_VER,
        SpendLeaseV1,
    };
    use std::collections::BTreeMap;

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    const FORBID_CEDAR: &str = r#"
forbid (
    principal,
    action == Srx::Action::"ForcePush",
    resource
) when {
    principal is Srx::Agent
};
"#;

    const PERMIT_CEDAR: &str = r#"
permit (
    principal,
    action == Srx::Action::"ForcePush",
    resource
) when {
    principal is Srx::Agent
};
"#;

    fn test_keys_and_root() -> (Vec<(&'static str, SigningKey)>, OrgQuorumTrustRoot) {
        let k1 = SigningKey::from_bytes(&[0x11u8; 32]);
        let k2 = SigningKey::from_bytes(&[0x22u8; 32]);
        let k3 = SigningKey::from_bytes(&[0x33u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), k1.verifying_key().to_bytes());
        keys.insert("k2".to_owned(), k2.verifying_key().to_bytes());
        keys.insert("k3".to_owned(), k3.verifying_key().to_bytes());
        let root = OrgQuorumTrustRoot {
            signer_set_epoch: 1,
            keys,
        };
        (vec![("k1", k1), ("k2", k2), ("k3", k3)], root)
    }

    #[test]
    fn org_mdm_v2_enforces_2of3_forbid_only_and_anti_rollback() -> Result<(), OrgQuorumError> {
        let (keys, root) = test_keys_and_root();
        let mut env = OrgMdmEnvelopeV2 {
            schema_ver: 2,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            policy_epoch: 10,
            not_after_ns: 50_000,
            max_wall_ns: 10_000,
            cedar_payload: FORBID_CEDAR.to_owned(),
            signatures: Vec::new(),
        };
        let s1 = sign_org_mdm_v2(&env, keys[0].0, &keys[0].1);
        let s2 = sign_org_mdm_v2(&env, keys[1].0, &keys[1].1);

        // Single signature fails quorum.
        env.signatures = vec![s1.clone()];
        assert!(matches!(
            verify_org_mdm_v2(&env, &root, 10),
            Err(OrgQuorumError::QuorumInsufficient(_))
        ));

        // Duplicate signer fails closed.
        env.signatures = vec![s1.clone(), s1.clone()];
        assert!(matches!(
            verify_org_mdm_v2(&env, &root, 10),
            Err(OrgQuorumError::DuplicateSigner(_))
        ));

        // Valid 2-of-3 forbid overlay passes.
        env.signatures = vec![s1, s2];
        let metas = verify_org_mdm_v2(&env, &root, 10)?;
        assert_eq!(metas.len(), 1);
        assert!(metas[0].is_forbid);

        // Epoch rollback fails closed.
        assert!(matches!(
            verify_org_mdm_v2(&env, &root, 11),
            Err(OrgQuorumError::Rollback(_))
        ));

        // Permit policy fails closed even with valid 2-of-3 signatures.
        let mut permit_env = env;
        permit_env.cedar_payload = PERMIT_CEDAR.to_owned();
        permit_env.signatures = vec![
            sign_org_mdm_v2(&permit_env, keys[0].0, &keys[0].1),
            sign_org_mdm_v2(&permit_env, keys[1].0, &keys[1].1),
        ];
        assert!(matches!(
            verify_org_mdm_v2(&permit_env, &root, 10),
            Err(OrgQuorumError::PolicyViolation(_))
        ));
        Ok(())
    }

    #[test]
    fn freeze_is_1of3_and_clear_requires_2of3_and_epoch() -> Result<(), OrgQuorumError> {
        let (keys, root) = test_keys_and_root();
        let mut frame = EmergencyFreezeFrameV1 {
            schema_ver: 1,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            policy_epoch: 12,
            selector_scope: "team".to_owned(),
            selector_value: "payments".to_owned(),
            reason_code: 1001,
            issued_ns: 1_000,
            expires_ns: 5_000,
            signature: OrgKeySig {
                key_id: String::new(),
                signature_hex: String::new(),
            },
        };
        frame.signature = sign_org_freeze_v1(&frame, keys[2].0, &keys[2].1);
        verify_org_freeze_v1(&frame, &root, 12)?;

        let mut bad_scope = frame.clone();
        bad_scope.selector_scope = "invalid".to_owned();
        bad_scope.signature = sign_org_freeze_v1(&bad_scope, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_org_freeze_v1(&bad_scope, &root, 12),
            Err(OrgQuorumError::InvalidField(_))
        ));

        let mut clear = OrgFreezeClearReq {
            schema_ver: 1,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            clear_epoch: 12,
            issued_ns: 2_000,
            signatures: Vec::new(),
        };
        clear.signatures = vec![sign_org_freeze_clear_v1(&clear, keys[0].0, &keys[0].1)];
        assert!(matches!(
            verify_org_freeze_clear_v1(&clear, &root, 12),
            Err(OrgQuorumError::QuorumInsufficient(_))
        ));

        clear.signatures = vec![
            sign_org_freeze_clear_v1(&clear, keys[0].0, &keys[0].1),
            sign_org_freeze_clear_v1(&clear, keys[1].0, &keys[1].1),
        ];
        verify_org_freeze_clear_v1(&clear, &root, 12)?;
        assert!(matches!(
            verify_org_freeze_clear_v1(&clear, &root, 13),
            Err(OrgQuorumError::Rollback(_))
        ));
        Ok(())
    }

    #[test]
    fn quorum_rotate_enforces_cooldown_for_2of3_and_immediate_for_3of3()
    -> Result<(), OrgQuorumError> {
        let (keys, root) = test_keys_and_root();
        let k4 = SigningKey::from_bytes(&[0x44u8; 32]);
        let now_ns: i64 = 1_000_000;
        let mut req = OrgQuorumRotateReq {
            schema_ver: 1,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 2,
            remove_key_id: "k3".to_owned(),
            add_key_id: "k4".to_owned(),
            add_verifying_key_hex: hex_lower(&k4.verifying_key().to_bytes()),
            effective_after_ns: now_ns + 10,
            signatures: Vec::new(),
        };
        req.signatures = vec![
            sign_org_quorum_rotate_v1(&req, keys[0].0, &keys[0].1),
            sign_org_quorum_rotate_v1(&req, keys[1].0, &keys[1].1),
        ];
        assert!(matches!(
            verify_org_quorum_rotate_v1(&req, &root, now_ns),
            Err(OrgQuorumError::CooldownRequired(_))
        ));

        // Adding the 3rd signature bypasses cool-down immediately.
        req.signatures
            .push(sign_org_quorum_rotate_v1(&req, keys[2].0, &keys[2].1));
        let immediate = verify_org_quorum_rotate_v1(&req, &root, now_ns)?;
        assert!(immediate.immediate);
        assert_eq!(immediate.next_root.signer_set_epoch, 2);
        assert!(immediate.next_root.keys.contains_key("k4"));
        assert!(!immediate.next_root.keys.contains_key("k3"));

        // 2-of-3 with full 48h cool-down succeeds with immediate = false.
        req.effective_after_ns = now_ns + ORG_QUORUM_COOLDOWN_NS;
        req.signatures = vec![
            sign_org_quorum_rotate_v1(&req, keys[0].0, &keys[0].1),
            sign_org_quorum_rotate_v1(&req, keys[1].0, &keys[1].1),
        ];
        let delayed = verify_org_quorum_rotate_v1(&req, &root, now_ns)?;
        assert!(!delayed.immediate);
        Ok(())
    }

    #[test]
    fn dual_anchor_lease_handles_wall_elapsed_backwards_jump_and_sticky_freeze() {
        let base = OrgLeaseState {
            not_after_ns: 10_000,
            max_wall_ns: 5_000,
            elapsed_wall_ns: 1_000,
            freeze_active: false,
        };
        assert_eq!(
            evaluate_org_lease(&base, 5_000, 4_900, 500),
            OrgLeaseGraceMode::Active
        );
        assert_eq!(
            evaluate_org_lease(&base, 10_001, 10_000, 500),
            OrgLeaseGraceMode::GraceTightened
        );
        let elapsed_expired = OrgLeaseState {
            elapsed_wall_ns: 5_001,
            ..base
        };
        assert_eq!(
            evaluate_org_lease(&elapsed_expired, 5_000, 4_900, 500),
            OrgLeaseGraceMode::GraceTightened
        );
        assert_eq!(
            evaluate_org_lease(&base, 4_000, 5_000, 500),
            OrgLeaseGraceMode::GraceTightened
        );
        let frozen = OrgLeaseState {
            freeze_active: true,
            ..base
        };
        assert_eq!(
            evaluate_org_lease(&frozen, 5_000, 4_900, 500),
            OrgLeaseGraceMode::Frozen
        );
    }

    #[test]
    fn quorum_rejects_weak_keys_sig_flood_c1_controls_and_noop_rotation()
    -> Result<(), OrgQuorumError> {
        let (keys, mut root) = test_keys_and_root();
        let mut small_order = [0u8; 32];
        small_order[0] = 1; // Ed25519 identity point (order 1, weak key).

        // Weak/all-zero keys rejected in verify_org_quorum_rotate_v1.
        for bad_key in [[0u8; 32], small_order] {
            let mut req = OrgQuorumRotateReq {
                schema_ver: 1,
                org_scope: "acme".to_owned(),
                signer_set_epoch: 2,
                remove_key_id: "k3".to_owned(),
                add_key_id: "k4".to_owned(),
                add_verifying_key_hex: hex_lower(&bad_key),
                effective_after_ns: ORG_QUORUM_COOLDOWN_NS + 10,
                signatures: Vec::new(),
            };
            req.signatures = vec![
                sign_org_quorum_rotate_v1(&req, keys[0].0, &keys[0].1),
                sign_org_quorum_rotate_v1(&req, keys[1].0, &keys[1].1),
            ];
            assert!(matches!(
                verify_org_quorum_rotate_v1(&req, &root, 0),
                Err(OrgQuorumError::InvalidField(_))
            ));
        }

        // No-op rotation (same key_id and same bytes) rejected.
        let mut noop = OrgQuorumRotateReq {
            schema_ver: 1,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 2,
            remove_key_id: "k3".to_owned(),
            add_key_id: "k3".to_owned(),
            add_verifying_key_hex: hex_lower(&keys[2].1.verifying_key().to_bytes()),
            effective_after_ns: ORG_QUORUM_COOLDOWN_NS + 10,
            signatures: Vec::new(),
        };
        noop.signatures = vec![
            sign_org_quorum_rotate_v1(&noop, keys[0].0, &keys[0].1),
            sign_org_quorum_rotate_v1(&noop, keys[1].0, &keys[1].1),
        ];
        assert!(matches!(
            verify_org_quorum_rotate_v1(&noop, &root, 0),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // C1 control and leading/trailing whitespace rejected in org_scope.
        for bad_scope in ["acme\u{0085}", " acme", "acme "] {
            let mut env = OrgMdmEnvelopeV2 {
                schema_ver: 2,
                org_scope: bad_scope.to_owned(),
                signer_set_epoch: 1,
                policy_epoch: 1,
                not_after_ns: 5_000,
                max_wall_ns: 1_000,
                cedar_payload: FORBID_CEDAR.to_owned(),
                signatures: Vec::new(),
            };
            env.signatures = vec![
                sign_org_mdm_v2(&env, keys[0].0, &keys[0].1),
                sign_org_mdm_v2(&env, keys[1].0, &keys[1].1),
            ];
            assert!(matches!(
                verify_org_mdm_v2(&env, &root, 1),
                Err(OrgQuorumError::InvalidField(_))
            ));
        }

        // Signature flood beyond MAX_QUORUM_SIGNATURES rejected.
        let mut flood_env = OrgMdmEnvelopeV2 {
            schema_ver: 2,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            policy_epoch: 1,
            not_after_ns: 5_000,
            max_wall_ns: 1_000,
            cedar_payload: FORBID_CEDAR.to_owned(),
            signatures: Vec::new(),
        };
        let one = sign_org_mdm_v2(&flood_env, keys[0].0, &keys[0].1);
        flood_env.signatures = vec![one; MAX_QUORUM_SIGNATURES + 1];
        assert!(matches!(
            verify_org_mdm_v2(&flood_env, &root, 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Weak pinned key in trust root rejected by verify_org_freeze_v1.
        root.keys.insert("weak".to_owned(), small_order);
        let freeze = EmergencyFreezeFrameV1 {
            schema_ver: 1,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            policy_epoch: 1,
            selector_scope: "global".to_owned(),
            selector_value: String::new(),
            reason_code: 1,
            issued_ns: 100,
            expires_ns: 500,
            signature: OrgKeySig {
                key_id: "weak".to_owned(),
                signature_hex: hex_lower(&[0u8; 64]),
            },
        };
        assert!(matches!(
            verify_org_freeze_v1(&freeze, &root, 1),
            Err(OrgQuorumError::InvalidSignature(_))
        ));
        Ok(())
    }

    #[test]
    fn validate_org_quorum_trust_root_rejects_empty_zero_weak_and_bad_ids()
    -> Result<(), OrgQuorumError> {
        let (_, mut root) = test_keys_and_root();
        validate_org_quorum_trust_root(&root)?;

        // Empty map fails closed.
        let empty = OrgQuorumTrustRoot {
            signer_set_epoch: 1,
            keys: BTreeMap::new(),
        };
        assert!(matches!(
            validate_org_quorum_trust_root(&empty),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // All-zero key rejected.
        let mut zero_root = root.clone();
        zero_root.keys.insert("z".to_owned(), [0u8; 32]);
        assert!(matches!(
            validate_org_quorum_trust_root(&zero_root),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Small-order weak Ed25519 identity point rejected.
        let mut small_order = [0u8; 32];
        small_order[0] = 1;
        let mut weak_root = root.clone();
        weak_root.keys.insert("w".to_owned(), small_order);
        assert!(matches!(
            validate_org_quorum_trust_root(&weak_root),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Invalid key_id with whitespace rejected.
        let valid_bytes = root
            .keys
            .get("k1")
            .copied()
            .ok_or_else(|| OrgQuorumError::InvalidField("missing k1".to_owned()))?;
        root.keys.insert(" bad".to_owned(), valid_bytes);
        assert!(matches!(
            validate_org_quorum_trust_root(&root),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Overflow beyond MAX_QUORUM_SIGNATURES rejected.
        let mut over = BTreeMap::new();
        for idx in 0..=MAX_QUORUM_SIGNATURES {
            over.insert(format!("k{idx}"), valid_bytes);
        }
        assert!(matches!(
            validate_org_quorum_trust_root(&OrgQuorumTrustRoot {
                signer_set_epoch: 1,
                keys: over,
            }),
            Err(OrgQuorumError::InvalidField(_))
        ));
        Ok(())
    }

    #[test]
    fn spend_lease_v1_verifies_round_trip_and_rejects_invalid_cases() -> Result<(), OrgQuorumError>
    {
        let (keys, root) = test_keys_and_root();
        let issued_ns = 1_700_000_000_000_000_000i64;
        let expires_ns = issued_ns + 3_600 * 1_000_000_000;
        let mut lease = SpendLeaseV1 {
            schema_ver: SPEND_LEASE_V1_SCHEMA_VER,
            lease_id: "01950000-0000-7000-8000-000000000001".to_owned(),
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            cost_center: Some("eng-101".to_owned()),
            principal_scope: "agent:coder".to_owned(),
            budget_micro_usd: 5_000_000,
            max_request_micro_usd: Some(500_000),
            issued_ns,
            expires_ns,
            allow_local_fallback: true,
            signature: OrgKeySig {
                key_id: String::new(),
                signature_hex: String::new(),
            },
        };
        lease.signature = sign_spend_lease_v1(&lease, keys[0].0, &keys[0].1);

        // Valid within window and within 60s skew before issued_ns.
        verify_spend_lease_v1(&lease, &root, issued_ns + 1_000)?;
        verify_spend_lease_v1(&lease, &root, issued_ns - SPEND_LEASE_CLOCK_SKEW_NS)?;

        // Expired lease rejected.
        assert!(matches!(
            verify_spend_lease_v1(&lease, &root, expires_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Future-dated past 60s skew rejected.
        assert!(matches!(
            verify_spend_lease_v1(&lease, &root, issued_ns - SPEND_LEASE_CLOCK_SKEW_NS - 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // TTL > 7 days rejected.
        let mut long_ttl = lease.clone();
        long_ttl.expires_ns = issued_ns + MAX_SPEND_LEASE_TTL_NS + 1;
        long_ttl.signature = sign_spend_lease_v1(&long_ttl, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_spend_lease_v1(&long_ttl, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Signer-set epoch rollback and future mismatch rejected.
        let mut rollback = lease.clone();
        rollback.signer_set_epoch = 0;
        rollback.signature = sign_spend_lease_v1(&rollback, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_spend_lease_v1(&rollback, &root, issued_ns + 1),
            Err(OrgQuorumError::Rollback(_))
        ));

        let mut future_epoch = lease.clone();
        future_epoch.signer_set_epoch = 2;
        future_epoch.signature = sign_spend_lease_v1(&future_epoch, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_spend_lease_v1(&future_epoch, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Zero budget and max_request > budget rejected.
        let mut zero_budget = lease.clone();
        zero_budget.budget_micro_usd = 0;
        zero_budget.max_request_micro_usd = None;
        zero_budget.signature = sign_spend_lease_v1(&zero_budget, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_spend_lease_v1(&zero_budget, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        let mut over_req = lease.clone();
        over_req.max_request_micro_usd = Some(over_req.budget_micro_usd + 1);
        over_req.signature = sign_spend_lease_v1(&over_req, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_spend_lease_v1(&over_req, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Malformed UUID (uppercase) rejected.
        let mut bad_uuid = lease.clone();
        bad_uuid.lease_id = "01950000-0000-7000-8000-00000000000A".to_owned();
        bad_uuid.signature = sign_spend_lease_v1(&bad_uuid, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_spend_lease_v1(&bad_uuid, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Tampered budget or allow_local_fallback fails signature verification.
        let mut tampered_budget = lease.clone();
        tampered_budget.budget_micro_usd += 1;
        assert!(matches!(
            verify_spend_lease_v1(&tampered_budget, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidSignature(_))
        ));

        let mut tampered_fallback = lease.clone();
        tampered_fallback.allow_local_fallback = false;
        assert!(matches!(
            verify_spend_lease_v1(&tampered_fallback, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidSignature(_))
        ));

        // Cross-domain signature reuse (freeze domain) fails closed.
        let freeze_frame = EmergencyFreezeFrameV1 {
            schema_ver: 1,
            org_scope: lease.org_scope.clone(),
            signer_set_epoch: lease.signer_set_epoch,
            policy_epoch: 1,
            selector_scope: "global".to_owned(),
            selector_value: String::new(),
            reason_code: 1,
            issued_ns,
            expires_ns,
            signature: OrgKeySig {
                key_id: String::new(),
                signature_hex: String::new(),
            },
        };
        let mut cross_domain = lease;
        cross_domain.signature = sign_org_freeze_v1(&freeze_frame, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_spend_lease_v1(&cross_domain, &root, issued_ns + 1),
            Err(OrgQuorumError::InvalidSignature(_))
        ));
        Ok(())
    }

    #[test]
    fn pricing_rate_card_v1_verifies_round_trip_and_rejects_bad_cards() -> Result<(), OrgQuorumError>
    {
        use srx_proto::ModelPriceOverride;

        let (keys, root) = test_keys_and_root();
        let issued_ns = 1_700_000_000_000_000_000i64;
        let expires_ns = issued_ns + 30 * 24 * 3600 * 1_000_000_000;
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "gpt-5".to_owned(),
            ModelPriceOverride {
                input_micro_usd_per_mtok: 1_500_000,
                output_micro_usd_per_mtok: 3_000_000,
            },
        );
        overrides.insert(
            "claude-sonnet-4".to_owned(),
            ModelPriceOverride {
                input_micro_usd_per_mtok: 2_500_000,
                output_micro_usd_per_mtok: 12_000_000,
            },
        );
        let mut card = PricingRateCardV1 {
            schema_ver: PRICING_RATE_CARD_V1_SCHEMA_VER,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            revision_epoch: 5,
            issued_ns,
            expires_ns,
            zero_byok_markup: true,
            overrides,
            signature: OrgKeySig {
                key_id: String::new(),
                signature_hex: String::new(),
            },
        };
        card.signature = sign_pricing_rate_card_v1(&card, keys[0].0, &keys[0].1);

        let rev = verify_pricing_rate_card_v1(&card, &root, 5, issued_ns + 1_000)?;
        assert_eq!(rev.len(), 64);
        assert_eq!(rev, pricing_rate_card_v1_sha256_hex(&card));

        // Revision rollback rejected.
        assert!(matches!(
            verify_pricing_rate_card_v1(&card, &root, 6, issued_ns + 1_000),
            Err(OrgQuorumError::Rollback(_))
        ));

        // zero_byok_markup = false rejected.
        let mut markup = card.clone();
        markup.zero_byok_markup = false;
        markup.signature = sign_pricing_rate_card_v1(&markup, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&markup, &root, 1, issued_ns + 1_000),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Empty and >256 overrides rejected.
        let mut empty = card.clone();
        empty.overrides.clear();
        empty.signature = sign_pricing_rate_card_v1(&empty, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&empty, &root, 1, issued_ns + 1_000),
            Err(OrgQuorumError::InvalidField(_))
        ));

        let mut too_many = card.clone();
        too_many.overrides.clear();
        for idx in 0..=MAX_PRICING_OVERRIDES {
            too_many.overrides.insert(
                format!("m-{idx}"),
                ModelPriceOverride {
                    input_micro_usd_per_mtok: 1,
                    output_micro_usd_per_mtok: 2,
                },
            );
        }
        too_many.signature = sign_pricing_rate_card_v1(&too_many, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&too_many, &root, 1, issued_ns + 1_000),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Expired, future-dated, and >90d TTL rejected.
        assert!(matches!(
            verify_pricing_rate_card_v1(&card, &root, 1, expires_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));
        assert!(matches!(
            verify_pricing_rate_card_v1(&card, &root, 1, issued_ns - SPEND_LEASE_CLOCK_SKEW_NS - 1),
            Err(OrgQuorumError::InvalidField(_))
        ));
        let mut long_ttl = card.clone();
        long_ttl.expires_ns = issued_ns + MAX_PRICING_RATE_CARD_TTL_NS + 1;
        long_ttl.signature = sign_pricing_rate_card_v1(&long_ttl, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&long_ttl, &root, 1, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Tampered price fails signature verification.
        let mut tampered = card.clone();
        if let Some(entry) = tampered.overrides.get_mut("gpt-5") {
            entry.input_micro_usd_per_mtok += 1;
        }
        assert!(matches!(
            verify_pricing_rate_card_v1(&tampered, &root, 1, issued_ns + 1),
            Err(OrgQuorumError::InvalidSignature(_))
        ));

        // Cross-domain signature reuse fails closed.
        let freeze_frame = EmergencyFreezeFrameV1 {
            schema_ver: 1,
            org_scope: card.org_scope.clone(),
            signer_set_epoch: card.signer_set_epoch,
            policy_epoch: 1,
            selector_scope: "global".to_owned(),
            selector_value: String::new(),
            reason_code: 1,
            issued_ns,
            expires_ns,
            signature: OrgKeySig {
                key_id: String::new(),
                signature_hex: String::new(),
            },
        };
        let mut cross = card.clone();
        cross.signature = sign_org_freeze_v1(&freeze_frame, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&cross, &root, 1, issued_ns + 1),
            Err(OrgQuorumError::InvalidSignature(_))
        ));

        // Excessive input/output prices rejected.
        let mut high_in = card.clone();
        if let Some(entry) = high_in.overrides.get_mut("gpt-5") {
            entry.input_micro_usd_per_mtok = MAX_PRICING_RATE_MICRO_USD_PER_MTOK + 1;
        }
        high_in.signature = sign_pricing_rate_card_v1(&high_in, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&high_in, &root, 1, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        let mut high_out = card.clone();
        if let Some(entry) = high_out.overrides.get_mut("gpt-5") {
            entry.output_micro_usd_per_mtok = MAX_PRICING_RATE_MICRO_USD_PER_MTOK + 1;
        }
        high_out.signature = sign_pricing_rate_card_v1(&high_out, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&high_out, &root, 1, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        // Embedded whitespace in model_id and org_scope rejected.
        let mut bad_model = card.clone();
        bad_model.overrides.insert(
            "gpt 5".to_owned(),
            ModelPriceOverride {
                input_micro_usd_per_mtok: 100,
                output_micro_usd_per_mtok: 200,
            },
        );
        bad_model.signature = sign_pricing_rate_card_v1(&bad_model, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&bad_model, &root, 1, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));

        let mut bad_scope = card;
        bad_scope.org_scope = "acme corp".to_owned();
        bad_scope.signature = sign_pricing_rate_card_v1(&bad_scope, keys[0].0, &keys[0].1);
        assert!(matches!(
            verify_pricing_rate_card_v1(&bad_scope, &root, 1, issued_ns + 1),
            Err(OrgQuorumError::InvalidField(_))
        ));
        Ok(())
    }

    #[test]
    fn duplicate_verifying_key_alias_and_zero_lease_bounds_fail_closed() {
        let k1 = SigningKey::from_bytes(&[0x11u8; 32]);
        let pk1 = k1.verifying_key().to_bytes();
        let mut aliased = BTreeMap::new();
        aliased.insert("k1".to_owned(), pk1);
        aliased.insert("k2".to_owned(), pk1);
        let dup_root = OrgQuorumTrustRoot {
            signer_set_epoch: 1,
            keys: aliased,
        };
        assert!(matches!(
            validate_org_quorum_trust_root(&dup_root),
            Err(OrgQuorumError::DuplicateSigner(_))
        ));

        let mut env = OrgMdmEnvelopeV2 {
            schema_ver: 2,
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            policy_epoch: 10,
            not_after_ns: 50_000,
            max_wall_ns: 10_000,
            cedar_payload: FORBID_CEDAR.to_owned(),
            signatures: Vec::new(),
        };
        env.signatures = vec![
            sign_org_mdm_v2(&env, "k1", &k1),
            sign_org_mdm_v2(&env, "k2", &k1),
        ];
        assert!(matches!(
            verify_org_mdm_v2(&env, &dup_root, 10),
            Err(OrgQuorumError::DuplicateSigner(_))
        ));

        let (_, good_root) = test_keys_and_root();
        let mut zero_wall = env;
        zero_wall.max_wall_ns = 0;
        assert!(matches!(
            verify_org_mdm_v2(&zero_wall, &good_root, 10),
            Err(OrgQuorumError::InvalidField(_))
        ));
    }
}
