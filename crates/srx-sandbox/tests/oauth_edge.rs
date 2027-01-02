//! Tier 1 external tests for Milestone 3 edge OAuth custody and `bin-locks.toml` v2 (`ADR-0046`).
#![cfg(feature = "proxy")]

use ed25519_dalek::{Signer, SigningKey};
use srx_proto::EgressTier;
use srx_sandbox::bin_locks::{BIN_LOCKS_SCHEMA_VERSION, BinLockStore};
use srx_sandbox::oauth::parse_and_validate_rfc9728_metadata;
use srx_sandbox::oauth_refresh::{
    SignedOAuthIssuerEntry, SignedOAuthIssuersFile, canonical_oauth_issuers_bytes,
    load_signed_oauth_issuers,
};
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)?;
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("srx-oauth-edge-{tag}-{hex}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn rfc9728_metadata_rejects_duplicate_json_keys() {
    let allowed = vec!["https://auth.example.test".to_owned()];
    let dup_resource = br#"{
        "resource": "https://api.example.test",
        "resource": "https://evil.example.test",
        "authorization_servers": ["https://auth.example.test"]
    }"#;
    let err = parse_and_validate_rfc9728_metadata(
        dup_resource,
        "https://api.example.test",
        &allowed,
        EgressTier::InternetRelay,
    );
    assert!(err.is_err(), "duplicate resource key must be rejected");

    let dup_servers = br#"{
        "resource": "https://api.example.test",
        "authorization_servers": ["https://auth.example.test"],
        "authorization_servers": ["https://evil.example.test"]
    }"#;
    let err2 = parse_and_validate_rfc9728_metadata(
        dup_servers,
        "https://api.example.test",
        &allowed,
        EgressTier::InternetRelay,
    );
    assert!(
        err2.is_err(),
        "duplicate authorization_servers key must be rejected"
    );
}

#[test]
fn load_signed_oauth_issuers_verifies_signature_and_rejects_tampering() -> TestResult {
    let tmp = TempDir::new("issuers")?;
    let path = tmp.0.join("oauth-issuers.json");
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let pk = sk.verifying_key().to_bytes();

    let issuers = vec![SignedOAuthIssuerEntry {
        issuer_url: "https://auth.openai.com".to_owned(),
        token_url: "https://auth.openai.com/oauth/token".to_owned(),
    }];
    let msg = canonical_oauth_issuers_bytes(1, &issuers);
    let sig = sk.sign(&msg);
    let file = SignedOAuthIssuersFile {
        schema_ver: 1,
        issuers: issuers.clone(),
        signature_hex: hex_encode(&sig.to_bytes()),
    };
    std::fs::write(&path, serde_json::to_vec(&file)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }

    let loaded = load_signed_oauth_issuers(&path, &pk)?;
    assert_eq!(loaded, issuers);

    // Tamper with issuer_url without re-signing.
    let mut tampered = file.clone();
    tampered.issuers[0].issuer_url = "https://evil.example.test".to_owned();
    std::fs::write(&path, serde_json::to_vec(&tampered)?)?;
    assert!(load_signed_oauth_issuers(&path, &pk).is_err());

    // Restore valid payload but verify with wrong public key.
    std::fs::write(&path, serde_json::to_vec(&file)?)?;
    let wrong_pk = SigningKey::from_bytes(&[0x99; 32])
        .verifying_key()
        .to_bytes();
    assert!(load_signed_oauth_issuers(&path, &wrong_pk).is_err());
    Ok(())
}

#[test]
fn bin_locks_v1_loads_without_merkle_and_v2_round_trips_merkle() -> TestResult {
    let sha = "a".repeat(64);
    let merkle = "b".repeat(64);

    let v1_toml = format!(
        "schema_version = 1\n\n[[bin]]\ntool_id = \"rg\"\ncanonical_path = \"/usr/bin/rg\"\nsha256 = \"{sha}\"\npinned_at_secs = 1700000000\nread_only = true\nauto_pinned = false\n"
    );
    let parsed_v1 = BinLockStore::parse_toml(&v1_toml)?;
    assert_eq!(parsed_v1.schema_version, 1);
    let entry_v1 = parsed_v1
        .entries()
        .get("rg")
        .ok_or("missing rg entry in v1")?;
    assert_eq!(entry_v1.bundle_merkle_blake3, None);

    let v2_toml = format!(
        "schema_version = {BIN_LOCKS_SCHEMA_VERSION}\n\n[[bin]]\ntool_id = \"rg\"\ncanonical_path = \"/usr/bin/rg\"\nsha256 = \"{sha}\"\npinned_at_secs = 1700000000\nread_only = true\nauto_pinned = false\nbundle_merkle_blake3 = \"{merkle}\"\n"
    );
    let parsed_v2 = BinLockStore::parse_toml(&v2_toml)?;
    assert_eq!(parsed_v2.schema_version, BIN_LOCKS_SCHEMA_VERSION);
    let reserialized = parsed_v2.to_toml()?;
    let round_trip = BinLockStore::parse_toml(&reserialized)?;
    let entry_v2 = round_trip
        .entries()
        .get("rg")
        .ok_or("missing rg entry in v2 round-trip")?;
    assert_eq!(
        entry_v2.bundle_merkle_blake3.as_deref(),
        Some(merkle.as_str())
    );
    Ok(())
}

#[test]
fn rfc9728_metadata_enforces_exact_resource_path_when_specified() {
    let allowed = vec!["https://auth.example.test".to_owned()];
    let meta = br#"{
        "resource": "https://mcp.example.com/v1/mcp",
        "authorization_servers": ["https://auth.example.test"]
    }"#;

    assert!(
        parse_and_validate_rfc9728_metadata(
            meta,
            "https://mcp.example.com/v1/mcp",
            &allowed,
            EgressTier::InternetRelay,
        )
        .is_ok()
    );
    assert!(
        parse_and_validate_rfc9728_metadata(
            meta,
            "https://mcp.example.com/v1/mcp/",
            &allowed,
            EgressTier::InternetRelay,
        )
        .is_ok()
    );
    // Origin-only callers continue to accept any valid resource path under that origin.
    assert!(
        parse_and_validate_rfc9728_metadata(
            meta,
            "https://mcp.example.com",
            &allowed,
            EgressTier::InternetRelay,
        )
        .is_ok()
    );

    for bad_resource in [
        "https://mcp.example.com/v1/other",
        "https://mcp.example.com/v1/mcp/extra",
        "https://mcp.example.com",
    ] {
        let payload = format!(
            "{{\"resource\":\"{bad_resource}\",\"authorization_servers\":[\"https://auth.example.test\"]}}"
        );
        assert!(
            parse_and_validate_rfc9728_metadata(
                payload.as_bytes(),
                "https://mcp.example.com/v1/mcp",
                &allowed,
                EgressTier::InternetRelay,
            )
            .is_err(),
            "expected path mismatch rejection for {bad_resource}"
        );
    }
}
