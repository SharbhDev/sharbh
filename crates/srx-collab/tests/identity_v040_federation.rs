#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use srx_collab::{
    IdentityError, enforce_min_envelope_ver, parse_and_validate_did_web,
    validate_rfc8628_device_auth, verify_oidc_jwt_with_jwks,
};
use srx_proto::{
    FederationKind, IdentityFailureCode, OidcDeviceAuthStart, VaultEpochHeader, VaultId,
};

fn base64url_nopad(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    if i < input.len() {
        let rem = input.len() - i;
        let n = (u32::from(input[i]) << 16)
            | if rem == 2 {
                u32::from(input[i + 1]) << 8
            } else {
                0
            };
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if rem == 2 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        }
    }
    out
}

fn sign_jwt(sk: &SigningKey, alg: &str, kid: &str, claims: &serde_json::Value) -> String {
    let header = serde_json::json!({ "alg": alg, "typ": "JWT", "kid": kid });
    let h = base64url_nopad(header.to_string().as_bytes());
    let p = base64url_nopad(claims.to_string().as_bytes());
    let signing_input = format!("{h}.{p}");
    let sig = sk.sign(signing_input.as_bytes()).to_bytes();
    format!("{signing_input}.{}", base64url_nopad(&sig))
}

fn jwks_for(sk: &SigningKey, kid: &str) -> String {
    let pk = sk.verifying_key().to_bytes();
    serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "kid": kid,
            "x": base64url_nopad(&pk),
        }]
    })
    .to_string()
}

#[test]
fn did_web_and_rfc8628_validation() {
    assert_eq!(
        parse_and_validate_did_web("did:web:idp.example.com").ok(),
        Some("https://idp.example.com/.well-known/did.json".to_owned())
    );
    assert_eq!(
        parse_and_validate_did_web("did:web:idp.example.com:orgs:eng").ok(),
        Some("https://idp.example.com/orgs/eng/did.json".to_owned())
    );
    for bad in [
        "",
        "did:key:z123",
        "did:web:127.0.0.1",
        "did:web:0x7f.0.0.1",
        "did:web:0177.0.0.1",
        "did:web:127.0.0.0x1",
        "did:web:bad..example.com",
        "did:web:a b.example.com",
        "did:web:localhost",
        "did:web:host.local",
        "did:web:idp.example.com:..",
        "did:web:idp.example.com:%2e%2e",
        "did:web:idp.example.com/evil",
        "did:web:idp.example.com?x=1",
        "did:web:idp.example.com\u{202E}",
    ] {
        assert!(
            matches!(
                parse_and_validate_did_web(bad),
                Err(IdentityError::Failure(
                    IdentityFailureCode::FederationTokenInvalid,
                    _
                ))
            ),
            "expected invalid did:web rejected: {bad}"
        );
    }

    let ok_start = OidcDeviceAuthStart {
        device_code: "dev-123".to_owned(),
        user_code: "ABCD-EFGH".to_owned(),
        verification_uri: "https://idp.example.com/device".to_owned(),
        expires_in_secs: 600,
        interval_secs: 5,
    };
    assert!(validate_rfc8628_device_auth(&ok_start).is_ok());

    let mut bad_scheme = ok_start.clone();
    bad_scheme.verification_uri = "http://idp.example.com/device".to_owned();
    assert!(validate_rfc8628_device_auth(&bad_scheme).is_err());

    let mut bad_interval = ok_start;
    bad_interval.interval_secs = 2;
    assert!(validate_rfc8628_device_auth(&bad_interval).is_err());
}

#[test]
fn oidc_jwks_eddsa_verification_and_anti_downgrade() {
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let other_sk = SigningKey::from_bytes(&[0x43u8; 32]);
    let jwks = jwks_for(&sk, "k1");
    let now = 1_700_000_000i64;
    let claims = serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "alice",
        "aud": ["sharbh-cli", "other"],
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 600,
    });

    let valid_jwt = sign_jwt(&sk, "EdDSA", "k1", &claims);
    let rec = verify_oidc_jwt_with_jwks(
        &valid_jwt,
        &jwks,
        "https://idp.example.com",
        "sharbh-cli",
        Some("did:web:idp.example.com"),
        now,
    )
    .unwrap_or_else(|e| panic!("expected valid jwt: {e}"));
    assert_eq!(rec.kind, FederationKind::DidWeb);
    assert_eq!(rec.subject, "alice");
    assert_eq!(rec.jwks_kid, "k1");
    assert_eq!(rec.attestation_id_hex.len(), 64);

    // Reject alg:none, wrong kid, wrong signer, expired, wrong iss/aud, did:web host mismatch.
    let none_jwt = sign_jwt(&sk, "none", "k1", &claims);
    assert!(
        verify_oidc_jwt_with_jwks(
            &none_jwt,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    let wrong_kid = sign_jwt(&sk, "EdDSA", "k2", &claims);
    assert!(
        verify_oidc_jwt_with_jwks(
            &wrong_kid,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    let wrong_sig = sign_jwt(&other_sk, "EdDSA", "k1", &claims);
    assert!(
        verify_oidc_jwt_with_jwks(
            &wrong_sig,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now + 601
        )
        .is_err()
    );
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &jwks,
            "https://other.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &jwks,
            "https://idp.example.com",
            "wrong-aud",
            None,
            now
        )
        .is_err()
    );
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            Some("did:web:evil.example.com"),
            now
        )
        .is_err()
    );

    // Reject hex/octal IPv4 and malformed issuer hosts.
    for bad_iss in [
        "https://0x7f.0.0.1",
        "https://127.0.0.0x1",
        "https://bad..example.com",
        "https://a b.example.com",
    ] {
        let iss_claims = serde_json::json!({
            "iss": bad_iss,
            "sub": "alice",
            "aud": "sharbh-cli",
            "iat": now - 10,
            "exp": now + 600,
        });
        let iss_jwt = sign_jwt(&sk, "EdDSA", "k1", &iss_claims);
        assert!(
            verify_oidc_jwt_with_jwks(&iss_jwt, &jwks, bad_iss, "sharbh-cli", None, now).is_err(),
            "expected issuer rejected: {bad_iss}"
        );
    }

    // Reject non-integer nbf claim and exp <= iat.
    let bad_nbf = serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "alice",
        "aud": "sharbh-cli",
        "iat": now - 10,
        "nbf": "9999999999",
        "exp": now + 600,
    });
    let bad_nbf_jwt = sign_jwt(&sk, "EdDSA", "k1", &bad_nbf);
    assert!(
        verify_oidc_jwt_with_jwks(
            &bad_nbf_jwt,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    let bad_exp = serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "alice",
        "aud": "sharbh-cli",
        "iat": now + 10,
        "exp": now + 10,
    });
    let bad_exp_jwt = sign_jwt(&sk, "EdDSA", "k1", &bad_exp);
    assert!(
        verify_oidc_jwt_with_jwks(
            &bad_exp_jwt,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );

    // Anti-downgrade guard.
    let v1_header = VaultEpochHeader {
        srx_id: [1u8; 32],
        vault_id: VaultId::Secrets,
        vault_epoch: 1,
        envelope_ver: 1,
        writer_node_id: [2u8; 32],
        writer_sig: [0u8; 64],
        stanzas: Vec::new(),
    };
    assert!(enforce_min_envelope_ver(&v1_header, 1).is_ok());
    assert!(matches!(
        enforce_min_envelope_ver(&v1_header, 2),
        Err(IdentityError::Failure(
            IdentityFailureCode::EnvelopeDowngradeRejected,
            _
        ))
    ));
}

#[cfg(feature = "identity-pqc")]
#[test]
fn xwing_v2_envelope_roundtrip_or_fail_closed_without_archive() {
    use srx_collab::{
        derive_recovery_xwing_keypair, open_vault_snapshot_v2_xwing, seal_vault_snapshot_v2_xwing,
    };
    use srx_proto::{DeviceCert, SignerRole, SurfaceKind, VAULT_MASK_ALL_V030};

    let seed = [0x77u8; 32];
    if !srx_sandbox_sys::pqc::is_pqc_archive_linked() {
        eprintln!("skipping live X-Wing v2 envelope test: srx-pqc-sys archive is not linked");
        assert!(derive_recovery_xwing_keypair(&seed).is_err());
        return;
    }

    let kp = derive_recovery_xwing_keypair(&seed)
        .unwrap_or_else(|e| panic!("derive xwing keypair: {e}"));
    let kp2 = derive_recovery_xwing_keypair(&seed)
        .unwrap_or_else(|e| panic!("deterministic xwing keypair: {e}"));
    assert_eq!(kp.public_key_bytes(), kp2.public_key_bytes());
    assert_eq!(kp.public_key_bytes().len(), 1216);

    let wrong_kp = derive_recovery_xwing_keypair(&[0x78u8; 32])
        .unwrap_or_else(|e| panic!("derive wrong xwing keypair: {e}"));

    let writer_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let srx_id = [0x11u8; 32];
    let cert = DeviceCert {
        srx_id,
        node_id: writer_sk.verifying_key().to_bytes(),
        device_label: "Desk".to_owned(),
        surface_kind: SurfaceKind::DesktopGui,
        vault_mask: VAULT_MASK_ALL_V030,
        role: SignerRole::Operational,
        issued_entry_hash: [0x33u8; 32],
    };
    let recipient_id = [0x44u8; 32];
    let plaintext = b"quantum-safe vault payload";
    let env = seal_vault_snapshot_v2_xwing(
        srx_id,
        VaultId::Secrets,
        1,
        &cert,
        &writer_sk,
        &[(recipient_id, kp.public_key_bytes())],
        plaintext,
    )
    .unwrap_or_else(|e| panic!("seal v2 xwing: {e}"));
    assert_eq!(env.header.envelope_ver, 2);
    assert_eq!(env.header.stanzas[0].encap_pk.len(), 1120);

    let opened = open_vault_snapshot_v2_xwing(&env, &cert, recipient_id, &kp, 1, 2)
        .unwrap_or_else(|e| panic!("open v2 xwing: {e}"));
    assert_eq!(opened, plaintext);

    assert!(open_vault_snapshot_v2_xwing(&env, &cert, recipient_id, &wrong_kp, 1, 2).is_err());
    assert!(open_vault_snapshot_v2_xwing(&env, &cert, recipient_id, &kp, 2, 2).is_err());
}
