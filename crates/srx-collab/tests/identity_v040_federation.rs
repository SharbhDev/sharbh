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

#[cfg(feature = "identity-sync")]
#[test]
fn oidc_jwks_es256_p256_verifies_and_rejects_alg_confusion_and_bad_keys() {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .unwrap_or_else(|e| panic!("generate p256 keypair: {e}"));
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .unwrap_or_else(|e| panic!("load p256 keypair: {e}"));
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let x_b64 = base64url_nopad(&pub_bytes[1..33]);
    let y_b64 = base64url_nopad(&pub_bytes[33..65]);

    let jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": "es-k1",
            "x": x_b64,
            "y": y_b64,
        }]
    })
    .to_string();

    let now = 1_700_000_000i64;
    let claims = serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "bob",
        "aud": "sharbh-cli",
        "iat": now - 10,
        "exp": now + 600,
    });
    let sign_es256 = |alg: &str, kid: &str, body: &serde_json::Value| -> String {
        let header = serde_json::json!({ "alg": alg, "typ": "JWT", "kid": kid });
        let h = base64url_nopad(header.to_string().as_bytes());
        let p = base64url_nopad(body.to_string().as_bytes());
        let input = format!("{h}.{p}");
        let sig = kp
            .sign(&rng, input.as_bytes())
            .unwrap_or_else(|e| panic!("sign es256: {e}"));
        format!("{input}.{}", base64url_nopad(sig.as_ref()))
    };

    let valid_jwt = sign_es256("ES256", "es-k1", &claims);
    let rec = verify_oidc_jwt_with_jwks(
        &valid_jwt,
        &jwks,
        "https://idp.example.com",
        "sharbh-cli",
        None,
        now,
    )
    .unwrap_or_else(|e| panic!("expected valid ES256 jwt: {e}"));
    assert_eq!(rec.kind, FederationKind::OidcJwks);
    assert_eq!(rec.subject, "bob");
    assert_eq!(rec.jwks_kid, "es-k1");

    let did_rec = verify_oidc_jwt_with_jwks(
        &valid_jwt,
        &jwks,
        "https://idp.example.com",
        "sharbh-cli",
        Some("did:web:idp.example.com"),
        now,
    )
    .unwrap_or_else(|e| panic!("expected valid ES256 did:web jwt: {e}"));
    assert_eq!(did_rec.kind, FederationKind::DidWeb);

    // Tampered signature must fail.
    let mut parts: Vec<&str> = valid_jwt.split('.').collect();
    let mut bad_sig = parts[2].as_bytes().to_vec();
    bad_sig[0] = if bad_sig[0] == b'A' { b'B' } else { b'A' };
    let bad_sig_str = String::from_utf8(bad_sig).unwrap_or_default();
    parts[2] = &bad_sig_str;
    let tampered = parts.join(".");
    assert!(matches!(
        verify_oidc_jwt_with_jwks(
            &tampered,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        ),
        Err(IdentityError::Failure(
            IdentityFailureCode::FederationTokenInvalid,
            _
        ))
    ));

    // Reject alg confusion: EdDSA against EC key, ES256 against OKP key, mismatched JWK alg.
    let eddsa_jwt = sign_es256("EdDSA", "es-k1", &claims);
    assert!(
        verify_oidc_jwt_with_jwks(
            &eddsa_jwt,
            &jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    let okp_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let okp_jwks = jwks_for(&okp_sk, "es-k1");
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &okp_jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    let wrong_jwk_alg = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "EdDSA",
            "kid": "es-k1",
            "x": x_b64,
            "y": y_b64,
        }]
    })
    .to_string();
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &wrong_jwk_alg,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    let p384_jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-384",
            "use": "sig",
            "kid": "es-k1",
            "x": x_b64,
            "y": y_b64,
        }]
    })
    .to_string();
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &p384_jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    let short_y_jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "kid": "es-k1",
            "x": x_b64,
            "y": base64url_nopad(&pub_bytes[33..64]),
        }]
    })
    .to_string();
    assert!(
        verify_oidc_jwt_with_jwks(
            &valid_jwt,
            &short_y_jwks,
            "https://idp.example.com",
            "sharbh-cli",
            None,
            now
        )
        .is_err()
    );
    for bad_alg in ["none", "HS256"] {
        let bad_jwt = sign_es256(bad_alg, "es-k1", &claims);
        assert!(
            verify_oidc_jwt_with_jwks(
                &bad_jwt,
                &jwks,
                "https://idp.example.com",
                "sharbh-cli",
                None,
                now
            )
            .is_err(),
            "expected alg rejected: {bad_alg}"
        );
    }
}
