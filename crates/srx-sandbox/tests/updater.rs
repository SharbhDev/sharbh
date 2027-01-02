//! Unit tests for the opt-in signed `ocpatch-v1` delta updater (`FF-078`).

use ed25519_dalek::SigningKey;
use srx_sandbox::{
    DeltaOp, IdentityDecompressor, OcpatchCompression, OcpatchError, OcpatchManifest,
    UpdaterPolicy, apply_ocpatch_v1, encode_ocpatch_v1, sha256_bytes, sign_ocpatch_manifest,
};

fn build_signed_fixture() -> (UpdaterPolicy, OcpatchManifest, Vec<u8>, Vec<u8>, Vec<u8>) {
    let base = b"Sharbh runtime v0.3.0 payload".to_vec();
    let target = b"Sharbh runtime v0.4.0 payload!".to_vec();
    // "Sharbh runtime v0." = 18 bytes, '3' = index 18, ".0 payload" = 10 bytes (offset 19..29).
    let ops = vec![
        DeltaOp::Copy {
            base_offset: 0,
            len: 18,
        },
        DeltaOp::Insert(b"4".to_vec()),
        DeltaOp::Copy {
            base_offset: 19,
            len: 10,
        },
        DeltaOp::Insert(b"!".to_vec()),
    ];
    let patch = encode_ocpatch_v1(&ops).unwrap_or_else(|e| panic!("encode failed: {e}"));
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let mut manifest = OcpatchManifest {
        version: "0.4.0".to_owned(),
        base_sha256: sha256_bytes(&base),
        target_sha256: sha256_bytes(&target),
        patch_sha256: sha256_bytes(&patch),
        target_len: target.len() as u64,
        compression: OcpatchCompression::Identity,
        ed25519_sig: [0u8; 64],
    };
    sign_ocpatch_manifest(&mut manifest, &sk);
    let policy = UpdaterPolicy {
        enabled_by_opt_in: true,
        proxy_endpoint: "http://127.0.0.1:43123".to_owned(),
        pinned_verifying_keys: vec![pk],
    };
    (policy, manifest, base, patch, target)
}

#[test]
fn updater_stays_disabled_by_default_and_enforces_proxy_and_signatures() {
    let (policy, manifest, base, patch, target) = build_signed_fixture();
    let url = "http://127.0.0.1:43123/updates/0.4.0.ocpatch";

    // Default policy fails closed until explicit opt-in.
    assert!(matches!(
        apply_ocpatch_v1(
            &UpdaterPolicy::default(),
            &manifest,
            url,
            &base,
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::UpdaterDisabled)
    ));

    // Direct non-proxy URL rejected.
    assert!(matches!(
        apply_ocpatch_v1(
            &policy,
            &manifest,
            "https://cdn.example.com/0.4.0.ocpatch",
            &base,
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::ProxyRequired { .. })
    ));

    // Valid signed roundtrip succeeds.
    let out = apply_ocpatch_v1(
        &policy,
        &manifest,
        url,
        &base,
        &patch,
        &IdentityDecompressor,
    )
    .unwrap_or_else(|e| panic!("valid apply failed: {e}"));
    assert_eq!(out, target);

    // Tampered signature rejected.
    let mut bad_sig = manifest.clone();
    bad_sig.ed25519_sig[0] ^= 0xFF;
    assert!(matches!(
        apply_ocpatch_v1(&policy, &bad_sig, url, &base, &patch, &IdentityDecompressor),
        Err(OcpatchError::InvalidSignature)
    ));

    // Tampered base digest rejected.
    assert!(matches!(
        apply_ocpatch_v1(
            &policy,
            &manifest,
            url,
            b"wrong base bytes",
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::BaseDigestMismatch)
    ));

    // Zstd stream without configured decoder fails closed.
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let mut zstd_manifest = manifest.clone();
    zstd_manifest.compression = OcpatchCompression::Zstd;
    sign_ocpatch_manifest(&mut zstd_manifest, &sk);
    assert!(matches!(
        apply_ocpatch_v1(
            &policy,
            &zstd_manifest,
            url,
            &base,
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::ZstdDecoderUnavailable)
    ));
}

#[test]
fn ocpatch_rejects_out_of_bounds_copy_and_target_hash_mismatch() {
    let sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let policy = UpdaterPolicy {
        enabled_by_opt_in: true,
        proxy_endpoint: "http://127.0.0.1:43123".to_owned(),
        pinned_verifying_keys: vec![pk],
    };
    let base = b"short".to_vec();
    let bad_patch = encode_ocpatch_v1(&[DeltaOp::Copy {
        base_offset: 3,
        len: 10,
    }])
    .unwrap_or_else(|e| panic!("encode failed: {e}"));
    let mut manifest = OcpatchManifest {
        version: "0.4.0".to_owned(),
        base_sha256: sha256_bytes(&base),
        target_sha256: [0xAA; 32],
        patch_sha256: sha256_bytes(&bad_patch),
        target_len: 10,
        compression: OcpatchCompression::Identity,
        ed25519_sig: [0u8; 64],
    };
    sign_ocpatch_manifest(&mut manifest, &sk);
    assert!(matches!(
        apply_ocpatch_v1(
            &policy,
            &manifest,
            "http://127.0.0.1:43123/bad",
            &base,
            &bad_patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::InvalidPatch { .. })
    ));
}

#[test]
fn ocpatch_rejects_proxy_spoofing_bad_version_and_small_order_keys() {
    let (policy, manifest, base, patch, target) = build_signed_fixture();

    for bad_url in [
        "http://127.0.0.1:43123@evil.com/updates/0.4.0.ocpatch",
        "http://127.0.0.1:43123.evil.com/updates/0.4.0.ocpatch",
        "http://127.0.0.1:43123/p\r\nHost: evil",
        "http://127.0.0.1:43123\\updates\\0.4.0.ocpatch",
        "http://127.0.0.1:43123/updates/0.4.0.ocpatch ",
    ] {
        assert!(
            matches!(
                apply_ocpatch_v1(
                    &policy,
                    &manifest,
                    bad_url,
                    &base,
                    &patch,
                    &IdentityDecompressor
                ),
                Err(OcpatchError::ProxyRequired { .. })
            ),
            "expected ProxyRequired for {bad_url:?}"
        );
    }

    for bad_endpoint in [
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:43123@evil.com",
        "http://127.0.0.1:43123/prefix",
    ] {
        let mut bad_policy = policy.clone();
        bad_policy.proxy_endpoint = bad_endpoint.to_owned();
        let url = format!("{bad_endpoint}/updates/0.4.0.ocpatch");
        assert!(
            matches!(
                apply_ocpatch_v1(
                    &bad_policy,
                    &manifest,
                    &url,
                    &base,
                    &patch,
                    &IdentityDecompressor
                ),
                Err(OcpatchError::ProxyRequired { .. })
            ),
            "expected ProxyRequired for endpoint {bad_endpoint:?}"
        );
    }

    // Valid IPv6 loopback succeeds.
    let mut ipv6_policy = policy.clone();
    ipv6_policy.proxy_endpoint = "http://[::1]:43123".to_owned();
    let out = apply_ocpatch_v1(
        &ipv6_policy,
        &manifest,
        "http://[::1]:43123/updates/0.4.0.ocpatch",
        &base,
        &patch,
        &IdentityDecompressor,
    )
    .unwrap_or_else(|e| panic!("ipv6 loopback failed: {e}"));
    assert_eq!(out, target);

    // Invalid manifest versions are rejected.
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let url = "http://127.0.0.1:43123/updates/0.4.0.ocpatch";
    for bad_ver in ["", "0.4.0\n", "0.4.0 beta", &"9".repeat(129)] {
        let mut bad_manifest = manifest.clone();
        bad_manifest.version = bad_ver.to_owned();
        sign_ocpatch_manifest(&mut bad_manifest, &sk);
        assert!(
            matches!(
                apply_ocpatch_v1(
                    &policy,
                    &bad_manifest,
                    url,
                    &base,
                    &patch,
                    &IdentityDecompressor
                ),
                Err(OcpatchError::InvalidPatch { .. })
            ),
            "expected InvalidPatch for version len={}",
            bad_ver.len()
        );
    }

    // Small-order public keys are rejected by strict Ed25519 verification.
    let mut small_order_one = [0u8; 32];
    small_order_one[0] = 1;
    let mut weak_policy = policy.clone();
    weak_policy.pinned_verifying_keys = vec![[0u8; 32], small_order_one];
    assert!(matches!(
        apply_ocpatch_v1(
            &weak_policy,
            &manifest,
            url,
            &base,
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::InvalidSignature)
    ));
}

#[test]
fn ocpatch_rejects_leading_zero_port_invisibles_traversal_zero_digests_and_key_cap() {
    use srx_sandbox::MAX_PINNED_UPDATER_KEYS;

    let (policy, manifest, base, patch, _target) = build_signed_fixture();
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let url = "http://127.0.0.1:43123/updates/0.4.0.ocpatch";

    // Leading-zero proxy port rejected.
    let mut lz_policy = policy.clone();
    lz_policy.proxy_endpoint = "http://127.0.0.1:04312".to_owned();
    assert!(matches!(
        apply_ocpatch_v1(
            &lz_policy,
            &manifest,
            "http://127.0.0.1:04312/updates/0.4.0.ocpatch",
            &base,
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::ProxyRequired { .. })
    ));

    // Fragment, parent traversal, and invisible chars in fetch URL rejected.
    for bad_url in [
        "http://127.0.0.1:43123/updates/0.4.0.ocpatch#frag",
        "http://127.0.0.1:43123/updates/../secret.ocpatch",
        "http://127.0.0.1:43123/updates/\u{3164}0.4.0.ocpatch",
        "http://127.0.0.1:43123/updates/\u{202E}0.4.0.ocpatch",
    ] {
        assert!(
            matches!(
                apply_ocpatch_v1(
                    &policy,
                    &manifest,
                    bad_url,
                    &base,
                    &patch,
                    &IdentityDecompressor
                ),
                Err(OcpatchError::ProxyRequired { .. })
            ),
            "expected ProxyRequired for {bad_url:?}"
        );
    }

    // Invisible chars in manifest version rejected.
    for bad_ver in ["0.4.0\u{3164}", "0.4.0\u{FFF9}", "0.4.0\u{E0001}"] {
        let mut m = manifest.clone();
        m.version = bad_ver.to_owned();
        sign_ocpatch_manifest(&mut m, &sk);
        assert!(matches!(
            apply_ocpatch_v1(&policy, &m, url, &base, &patch, &IdentityDecompressor),
            Err(OcpatchError::InvalidPatch { .. })
        ));
    }

    // All-zero manifest digests rejected.
    for idx in 0..3 {
        let mut m = manifest.clone();
        match idx {
            0 => m.base_sha256 = [0u8; 32],
            1 => m.target_sha256 = [0u8; 32],
            _ => m.patch_sha256 = [0u8; 32],
        }
        sign_ocpatch_manifest(&mut m, &sk);
        assert!(matches!(
            apply_ocpatch_v1(&policy, &m, url, &base, &patch, &IdentityDecompressor),
            Err(OcpatchError::InvalidPatch { .. })
        ));
    }

    // Pinned verifying key count exceeding cap rejected.
    let mut cap_policy = policy.clone();
    cap_policy.pinned_verifying_keys =
        vec![policy.pinned_verifying_keys[0]; MAX_PINNED_UPDATER_KEYS + 1];
    assert!(matches!(
        apply_ocpatch_v1(
            &cap_policy,
            &manifest,
            url,
            &base,
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::InvalidSignature)
    ));

    // Weak small-order Ed25519 identity point pinned as updater key is rejected.
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    let weak_vk = match ed25519_dalek::VerifyingKey::from_bytes(&weak_pk) {
        Ok(vk) => vk,
        Err(e) => panic!("identity point must decode: {e}"),
    };
    assert!(weak_vk.is_weak());
    let mut weak_policy = policy;
    weak_policy.pinned_verifying_keys = vec![weak_pk];
    let mut weak_manifest = manifest;
    weak_manifest.ed25519_sig = [0u8; 64];
    assert!(matches!(
        apply_ocpatch_v1(
            &weak_policy,
            &weak_manifest,
            url,
            &base,
            &patch,
            &IdentityDecompressor
        ),
        Err(OcpatchError::InvalidSignature)
    ));
}

#[test]
fn ocpatch_rejects_encoded_traversal_protocol_relative_oversized_and_sanitizes_errors() {
    let (policy, manifest, base, patch, _target) = build_signed_fixture();
    let oversized_url = format!("http://127.0.0.1:43123/{}", "a".repeat(2048));
    for bad_url in [
        "http://127.0.0.1:43123//evil.com/p",
        "http://127.0.0.1:43123/%2e%2e/secret",
        "http://127.0.0.1:43123/%2Fetc/passwd",
        "http://127.0.0.1:43123/p%5csecret",
        "http://127.0.0.1:43123/p%00",
        oversized_url.as_str(),
    ] {
        assert!(
            matches!(
                apply_ocpatch_v1(
                    &policy,
                    &manifest,
                    bad_url,
                    &base,
                    &patch,
                    &IdentityDecompressor
                ),
                Err(OcpatchError::ProxyRequired { .. })
            ),
            "expected ProxyRequired for {bad_url:?}"
        );
    }

    let dirty_url = "http://127.0.0.1:43123/updates/\x1b[31m\u{202E}bad.ocpatch";
    let err = apply_ocpatch_v1(
        &policy,
        &manifest,
        dirty_url,
        &base,
        &patch,
        &IdentityDecompressor,
    );
    match err {
        Err(OcpatchError::ProxyRequired { url }) => {
            assert!(!url.contains('\x1b'));
            assert!(!url.contains('\u{202E}'));
            assert!(url.contains("\\u{001B}"));
            assert!(url.contains("\\u{202E}"));
        }
        other => panic!("expected ProxyRequired, got {other:?}"),
    }
}

#[test]
fn offline_mode_and_tuf_pinned_keys_enforce_invariants() {
    let (_policy, manifest, base, patch, target) = build_signed_fixture();
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk = sk.verifying_key().to_bytes();

    // Empty, zero, weak, and oversized key sets fail closed.
    assert!(matches!(
        UpdaterPolicy::from_verified_tuf_keys(true, "http://127.0.0.1:43123", &[]),
        Err(OcpatchError::InvalidSignature)
    ));
    assert!(matches!(
        UpdaterPolicy::from_verified_tuf_keys(true, "http://127.0.0.1:43123", &[[0u8; 32]]),
        Err(OcpatchError::InvalidSignature)
    ));
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    assert!(matches!(
        UpdaterPolicy::from_verified_tuf_keys(true, "http://127.0.0.1:43123", &[weak_pk]),
        Err(OcpatchError::InvalidSignature)
    ));
    let too_many = vec![pk; srx_sandbox::MAX_PINNED_UPDATER_KEYS + 1];
    assert!(matches!(
        UpdaterPolicy::from_verified_tuf_keys(true, "http://127.0.0.1:43123", &too_many),
        Err(OcpatchError::InvalidSignature)
    ));

    // Duplicate valid keys deduplicate preserving order.
    let policy = UpdaterPolicy::from_verified_tuf_keys(true, "http://127.0.0.1:1", &[pk, pk])
        .unwrap_or_else(|e| panic!("valid tuf keys failed: {e}"));
    assert_eq!(policy.pinned_verifying_keys, vec![pk]);

    // OfflineFromDir bypasses proxy URL requirement but still checks opt-in and signature.
    let disabled = UpdaterPolicy::from_verified_tuf_keys(false, "http://127.0.0.1:1", &[pk])
        .unwrap_or_else(|e| panic!("disabled policy: {e}"));
    assert!(matches!(
        srx_sandbox::apply_ocpatch_v1_with_mode(
            &disabled,
            &manifest,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir,
            &base,
            &patch,
            &IdentityDecompressor,
        ),
        Err(OcpatchError::UpdaterDisabled)
    ));

    let out = srx_sandbox::apply_ocpatch_v1_with_mode(
        &policy,
        &manifest,
        srx_sandbox::OcpatchFetchMode::OfflineFromDir,
        &base,
        &patch,
        &IdentityDecompressor,
    )
    .unwrap_or_else(|e| panic!("offline apply failed: {e}"));
    assert_eq!(out, target);

    let mut bad_sig = manifest;
    bad_sig.ed25519_sig[0] ^= 0x01;
    assert!(matches!(
        srx_sandbox::verify_ocpatch_manifest_with_mode(
            &policy,
            &bad_sig,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir,
        ),
        Err(OcpatchError::InvalidSignature)
    ));
}

#[test]
fn ocpatch_bundle_patches_multiple_binaries_and_rejects_hazards() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root =
        std::env::temp_dir().join(format!("srx-ocpatch-bundle-{}-{nanos}", std::process::id()));
    let base_root = root.join("base");
    let patch_dir = root.join("patches");
    let stage_root = root.join("stage");
    fs::create_dir_all(base_root.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
    fs::create_dir_all(base_root.join("libexec/sharbh"))
        .unwrap_or_else(|e| panic!("mkdir libexec: {e}"));
    fs::create_dir_all(&patch_dir).unwrap_or_else(|e| panic!("mkdir patches: {e}"));
    fs::create_dir_all(&stage_root).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let policy = UpdaterPolicy::from_verified_tuf_keys(
        true,
        "http://127.0.0.1:1",
        &[sk.verifying_key().to_bytes()],
    )
    .unwrap_or_else(|e| panic!("policy: {e}"));

    let mk_entry = |rel: &str, patch_file: &str, base: &[u8], tgt: &[u8]| {
        fs::write(base_root.join(rel), base).unwrap_or_else(|e| panic!("write base: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(base_root.join(rel), fs::Permissions::from_mode(0o755))
                .unwrap_or_else(|e| panic!("chmod base: {e}"));
        }
        let patch = encode_ocpatch_v1(&[DeltaOp::Insert(tgt.to_vec())])
            .unwrap_or_else(|e| panic!("encode: {e}"));
        fs::write(patch_dir.join(patch_file), &patch)
            .unwrap_or_else(|e| panic!("write patch: {e}"));
        let mut manifest = OcpatchManifest {
            version: "9.1.0".to_owned(),
            base_sha256: sha256_bytes(base),
            target_sha256: sha256_bytes(tgt),
            patch_sha256: sha256_bytes(&patch),
            target_len: tgt.len() as u64,
            compression: OcpatchCompression::Identity,
            ed25519_sig: [0u8; 64],
        };
        sign_ocpatch_manifest(&mut manifest, &sk);
        srx_sandbox::OcpatchBinaryEntry {
            rel_path: rel.to_owned(),
            patch_filename: patch_file.to_owned(),
            manifest,
        }
    };

    let e1 = mk_entry("bin/srx", "srx.ocpatch", b"srx-v1", b"srx-v2");
    let e2 = mk_entry(
        "libexec/sharbh/srxd",
        "srxd.ocpatch",
        b"srxd-v1",
        b"srxd-v2",
    );
    let bundle = srx_sandbox::OcpatchBundleManifest {
        schema_version: srx_sandbox::OCPATCH_BUNDLE_SCHEMA_VERSION,
        version: "9.1.0".to_owned(),
        target: "aarch64-apple-darwin".to_owned(),
        entries: vec![e1.clone(), e2.clone()],
    };

    // Valid roundtrip preserves executable mode on Unix.
    let written = srx_sandbox::apply_ocpatch_bundle_v1(
        &policy,
        &bundle,
        srx_sandbox::OcpatchFetchMode::OfflineFromDir,
        &base_root,
        &patch_dir,
        &stage_root,
        &IdentityDecompressor,
    )
    .unwrap_or_else(|e| panic!("bundle apply failed: {e}"));
    assert_eq!(written, vec!["bin/srx", "libexec/sharbh/srxd"]);
    assert_eq!(
        fs::read(stage_root.join("bin/srx")).unwrap_or_else(|e| panic!("read srx: {e}")),
        b"srx-v2"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(stage_root.join("bin/srx"))
            .unwrap_or_else(|e| panic!("stat srx: {e}"))
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o755);
    }

    // Reject path traversal.
    let mut bad_trav = bundle.clone();
    bad_trav.entries[0].rel_path = "../escape".to_owned();
    assert!(
        srx_sandbox::validate_ocpatch_bundle(
            &policy,
            &bad_trav,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir
        )
        .is_err()
    );

    // Reject case-insensitive target collision.
    let mut bad_col = bundle.clone();
    bad_col.entries[1].rel_path = "bin/Srx".to_owned();
    assert!(
        srx_sandbox::validate_ocpatch_bundle(
            &policy,
            &bad_col,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir
        )
        .is_err()
    );

    // Reject version mismatch between bundle and entry manifest.
    let mut bad_ver = bundle.clone();
    bad_ver.version = "9.2.0".to_owned();
    assert!(
        srx_sandbox::validate_ocpatch_bundle(
            &policy,
            &bad_ver,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir
        )
        .is_err()
    );

    // Reject aggregate target cap overflow.
    let mut big_entry = e1.clone();
    big_entry.manifest.target_len = srx_sandbox::MAX_OCPATCH_TARGET_BYTES as u64;
    sign_ocpatch_manifest(&mut big_entry.manifest, &sk);
    let mut entries = Vec::new();
    for i in 0..5 {
        let mut clone = big_entry.clone();
        clone.rel_path = format!("bin/b{i}");
        clone.patch_filename = format!("b{i}.ocpatch");
        entries.push(clone);
    }
    let bad_cap = srx_sandbox::OcpatchBundleManifest {
        schema_version: srx_sandbox::OCPATCH_BUNDLE_SCHEMA_VERSION,
        version: "9.1.0".to_owned(),
        target: "aarch64-apple-darwin".to_owned(),
        entries,
    };
    assert!(matches!(
        srx_sandbox::validate_ocpatch_bundle(
            &policy,
            &bad_cap,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir
        ),
        Err(OcpatchError::TargetTooLarge { .. })
    ));

    // Reject tampered patch digest.
    let stage_tamper = root.join("stage-tamper");
    fs::create_dir_all(&stage_tamper).unwrap_or_else(|e| panic!("mkdir stage_tamper: {e}"));
    fs::write(patch_dir.join("srx.ocpatch"), b"tampered")
        .unwrap_or_else(|e| panic!("write tamper: {e}"));
    assert!(matches!(
        srx_sandbox::apply_ocpatch_bundle_v1(
            &policy,
            &bundle,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir,
            &base_root,
            &patch_dir,
            &stage_tamper,
            &IdentityDecompressor,
        ),
        Err(OcpatchError::PatchDigestMismatch)
    ));

    let _ = fs::remove_dir_all(&root);
}

fn encode_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    // Window_Descriptor 0x38 => windowLog 17 => 128 KiB window (RFC 8878).
    let mut out = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38];
    if payload.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return out;
    }
    let chunks: Vec<&[u8]> = payload.chunks(128 * 1024).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let last = u32::from(idx + 1 == chunks.len());
        let hdr = last | ((chunk.len() as u32) << 3);
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.extend_from_slice(chunk);
    }
    out
}

fn encode_zstd_rle_bomb(byte: u8, total_len: usize) -> Vec<u8> {
    // Window_Descriptor 0x38 => windowLog 17 => 128 KiB window (RFC 8878).
    let mut out = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38];
    let mut remaining = total_len;
    while remaining > 0 {
        let block = remaining.min(128 * 1024);
        remaining -= block;
        let last = u32::from(remaining == 0);
        let hdr = last | (1 << 1) | ((block as u32) << 3);
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.push(byte);
    }
    out
}

#[test]
fn zstd_delta_decompressor_applies_signed_zstd_patch_and_rejects_bombs() {
    use srx_sandbox::{DeltaDecompressor, ZstdDeltaDecompressor};

    let base = b"Sharbh zstd base payload v1".to_vec();
    let target = b"Sharbh zstd target payload v2!".to_vec();
    let raw_patch = encode_ocpatch_v1(&[DeltaOp::Insert(target.clone())])
        .unwrap_or_else(|e| panic!("encode: {e}"));
    let zstd_patch = encode_zstd_raw_frame(&raw_patch);

    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let policy = UpdaterPolicy::from_verified_tuf_keys(
        true,
        "http://127.0.0.1:1",
        &[sk.verifying_key().to_bytes()],
    )
    .unwrap_or_else(|e| panic!("policy: {e}"));
    let mut manifest = OcpatchManifest {
        version: "0.3.0".to_owned(),
        base_sha256: sha256_bytes(&base),
        target_sha256: sha256_bytes(&target),
        patch_sha256: sha256_bytes(&zstd_patch),
        target_len: target.len() as u64,
        compression: OcpatchCompression::Zstd,
        ed25519_sig: [0u8; 64],
    };
    sign_ocpatch_manifest(&mut manifest, &sk);

    // Valid Zstd patch roundtrip succeeds.
    let out = srx_sandbox::apply_ocpatch_v1_with_mode(
        &policy,
        &manifest,
        srx_sandbox::OcpatchFetchMode::OfflineFromDir,
        &base,
        &zstd_patch,
        &ZstdDeltaDecompressor,
    )
    .unwrap_or_else(|e| panic!("zstd apply failed: {e}"));
    assert_eq!(out, target);

    // Bad magic, trailing bytes, corrupt frame, and RLE bomb fail closed.
    assert!(matches!(
        ZstdDeltaDecompressor.decompress(OcpatchCompression::Zstd, b"not-zstd", 4096),
        Err(OcpatchError::InvalidPatch { .. })
    ));
    let mut with_trailing = zstd_patch.clone();
    with_trailing.push(0x00);
    assert!(matches!(
        ZstdDeltaDecompressor.decompress(OcpatchCompression::Zstd, &with_trailing, 4096),
        Err(OcpatchError::InvalidPatch { .. })
    ));
    assert!(matches!(
        ZstdDeltaDecompressor.decompress(
            OcpatchCompression::Zstd,
            &[0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF],
            4096
        ),
        Err(OcpatchError::InvalidPatch { .. })
    ));
    let bomb = encode_zstd_rle_bomb(0x41, 256 * 1024);
    assert!(matches!(
        ZstdDeltaDecompressor.decompress(OcpatchCompression::Zstd, &bomb, 1024),
        Err(OcpatchError::InvalidPatch { .. })
    ));
}

#[test]
fn ocpatch_bundle_rejects_symlink_roots_aliasing_oversized_zstd_and_sanitizes_errors() {
    use srx_sandbox::{DeltaDecompressor, ZstdDeltaDecompressor};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Cap raw compressed Zstd and Identity payloads at MAX_OCPATCH_TARGET_BYTES even with usize::MAX.
    let mut oversized = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38];
    oversized.resize(srx_sandbox::MAX_OCPATCH_TARGET_BYTES + 1, 0x41);
    assert!(matches!(
        ZstdDeltaDecompressor.decompress(OcpatchCompression::Zstd, &oversized, usize::MAX),
        Err(OcpatchError::InvalidPatch { .. })
    ));
    assert!(matches!(
        IdentityDecompressor.decompress(OcpatchCompression::Identity, &oversized, usize::MAX),
        Err(OcpatchError::InvalidPatch { .. })
    ));

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "srx-ocpatch-bundle-hardening-{}-{nanos}",
        std::process::id()
    ));
    let base_root = root.join("base");
    let patch_dir = root.join("patches");
    let stage_root = root.join("stage");
    fs::create_dir_all(base_root.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
    fs::create_dir_all(&patch_dir).unwrap_or_else(|e| panic!("mkdir patches: {e}"));
    fs::create_dir_all(&stage_root).unwrap_or_else(|e| panic!("mkdir stage: {e}"));
    fs::write(base_root.join("bin/srx"), b"v1").unwrap_or_else(|e| panic!("write base: {e}"));
    let patch = encode_ocpatch_v1(&[DeltaOp::Insert(b"v2".to_vec())])
        .unwrap_or_else(|e| panic!("encode: {e}"));
    fs::write(patch_dir.join("srx.ocpatch"), &patch).unwrap_or_else(|e| panic!("write patch: {e}"));

    let sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let policy = UpdaterPolicy::from_verified_tuf_keys(
        true,
        "http://127.0.0.1:1",
        &[sk.verifying_key().to_bytes()],
    )
    .unwrap_or_else(|e| panic!("policy: {e}"));
    let mut manifest = OcpatchManifest {
        version: "9.2.0".to_owned(),
        base_sha256: sha256_bytes(b"v1"),
        target_sha256: sha256_bytes(b"v2"),
        patch_sha256: sha256_bytes(&patch),
        target_len: 2,
        compression: OcpatchCompression::Identity,
        ed25519_sig: [0u8; 64],
    };
    sign_ocpatch_manifest(&mut manifest, &sk);
    let bundle = srx_sandbox::OcpatchBundleManifest {
        schema_version: srx_sandbox::OCPATCH_BUNDLE_SCHEMA_VERSION,
        version: "9.2.0".to_owned(),
        target: "aarch64-apple-darwin".to_owned(),
        entries: vec![srx_sandbox::OcpatchBinaryEntry {
            rel_path: "bin/srx".to_owned(),
            patch_filename: "srx.ocpatch".to_owned(),
            manifest,
        }],
    };

    // Reject staging_root aliasing base_root or patch_dir.
    assert!(matches!(
        srx_sandbox::apply_ocpatch_bundle_v1(
            &policy,
            &bundle,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir,
            &base_root,
            &patch_dir,
            &base_root,
            &IdentityDecompressor,
        ),
        Err(OcpatchError::InvalidPatch { .. })
    ));
    assert!(matches!(
        srx_sandbox::apply_ocpatch_bundle_v1(
            &policy,
            &bundle,
            srx_sandbox::OcpatchFetchMode::OfflineFromDir,
            &base_root,
            &patch_dir,
            &patch_dir,
            &IdentityDecompressor,
        ),
        Err(OcpatchError::InvalidPatch { .. })
    ));

    #[cfg(unix)]
    {
        let base_link = root.join("base-link");
        let patch_link = root.join("patch-link");
        let stage_link = root.join("stage-link");
        std::os::unix::fs::symlink(&base_root, &base_link)
            .unwrap_or_else(|e| panic!("symlink base: {e}"));
        std::os::unix::fs::symlink(&patch_dir, &patch_link)
            .unwrap_or_else(|e| panic!("symlink patch: {e}"));
        std::os::unix::fs::symlink(&stage_root, &stage_link)
            .unwrap_or_else(|e| panic!("symlink stage: {e}"));
        for (b, p, s) in [
            (&base_link, &patch_dir, &stage_root),
            (&base_root, &patch_link, &stage_root),
            (&base_root, &patch_dir, &stage_link),
        ] {
            assert!(matches!(
                srx_sandbox::apply_ocpatch_bundle_v1(
                    &policy,
                    &bundle,
                    srx_sandbox::OcpatchFetchMode::OfflineFromDir,
                    b,
                    p,
                    s,
                    &IdentityDecompressor,
                ),
                Err(OcpatchError::InvalidPatch { .. })
            ));
        }
    }

    // Sanitize ANSI/BiDi sequences in error details.
    let mut bad_rel = bundle.clone();
    bad_rel.entries[0].rel_path = "bin/\x1b[31m\u{202E}evil".to_owned();
    let err_rel = srx_sandbox::validate_ocpatch_bundle(
        &policy,
        &bad_rel,
        srx_sandbox::OcpatchFetchMode::OfflineFromDir,
    )
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    assert!(!err_rel.contains('\x1b'));
    assert!(!err_rel.contains('\u{202E}'));

    let mut bad_patch = bundle.clone();
    bad_patch.entries[0].patch_filename = "bad\x1b[31m\u{202E}.ocpatch".to_owned();
    let err_patch = srx_sandbox::validate_ocpatch_bundle(
        &policy,
        &bad_patch,
        srx_sandbox::OcpatchFetchMode::OfflineFromDir,
    )
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    assert!(!err_patch.contains('\x1b'));
    assert!(!err_patch.contains('\u{202E}'));

    let mut bad_ver = bundle;
    bad_ver.entries[0].manifest.version = "9.9.9\x1b[31m\u{202E}".to_owned();
    let err_ver = srx_sandbox::validate_ocpatch_bundle(
        &policy,
        &bad_ver,
        srx_sandbox::OcpatchFetchMode::OfflineFromDir,
    )
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    assert!(!err_ver.contains('\x1b'));
    assert!(!err_ver.contains('\u{202E}'));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn apply_ocpatch_bundle_rejects_symlink_ancestors_padded_and_traversal_roots() {
    use std::fs;
    let sk = SigningKey::from_bytes(&[13u8; 32]);
    let policy = UpdaterPolicy {
        enabled_by_opt_in: true,
        proxy_endpoint: "http://127.0.0.1:8080".to_owned(),
        pinned_verifying_keys: vec![sk.verifying_key().to_bytes()],
    };
    let root =
        std::env::temp_dir().join(format!("srx-updater-ancestor-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let base_root = root.join("base");
    let patch_dir = root.join("patch");
    let stage_root = root.join("stage");
    fs::create_dir_all(base_root.join("bin")).unwrap_or_else(|e| panic!("mkdir base: {e}"));
    fs::create_dir_all(&patch_dir).unwrap_or_else(|e| panic!("mkdir patch: {e}"));
    fs::create_dir_all(&stage_root).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

    let base_bytes = b"srx-v1";
    let tgt_bytes = b"srx-v2";
    fs::write(base_root.join("bin/srx"), base_bytes).unwrap_or_else(|e| panic!("write base: {e}"));
    let patch = encode_ocpatch_v1(&[DeltaOp::Insert(tgt_bytes.to_vec())])
        .unwrap_or_else(|e| panic!("encode: {e}"));
    fs::write(patch_dir.join("srx.ocpatch"), &patch).unwrap_or_else(|e| panic!("write patch: {e}"));
    let mut manifest = OcpatchManifest {
        version: "9.2.0".to_owned(),
        base_sha256: sha256_bytes(base_bytes),
        target_sha256: sha256_bytes(tgt_bytes),
        patch_sha256: sha256_bytes(&patch),
        target_len: tgt_bytes.len() as u64,
        compression: OcpatchCompression::Identity,
        ed25519_sig: [0u8; 64],
    };
    sign_ocpatch_manifest(&mut manifest, &sk);
    let bundle = srx_sandbox::OcpatchBundleManifest {
        schema_version: srx_sandbox::OCPATCH_BUNDLE_SCHEMA_VERSION,
        version: "9.2.0".to_owned(),
        target: "aarch64-apple-darwin".to_owned(),
        entries: vec![srx_sandbox::OcpatchBinaryEntry {
            rel_path: "bin/srx".to_owned(),
            patch_filename: "srx.ocpatch".to_owned(),
            manifest,
        }],
    };

    let padded_base = std::path::PathBuf::from(format!(" {}", base_root.display()));
    let traversal_base = base_root.join("..").join("base");
    let invisible_stage = root.join("stage\u{200B}");

    for (b, p, s) in [
        (
            padded_base.as_path(),
            patch_dir.as_path(),
            stage_root.as_path(),
        ),
        (
            traversal_base.as_path(),
            patch_dir.as_path(),
            stage_root.as_path(),
        ),
        (
            base_root.as_path(),
            patch_dir.as_path(),
            invisible_stage.as_path(),
        ),
    ] {
        assert!(matches!(
            srx_sandbox::apply_ocpatch_bundle_v1(
                &policy,
                &bundle,
                srx_sandbox::OcpatchFetchMode::OfflineFromDir,
                b,
                p,
                s,
                &IdentityDecompressor,
            ),
            Err(OcpatchError::InvalidPatch { .. })
        ));
    }

    #[cfg(unix)]
    {
        let link_parent =
            std::env::temp_dir().join(format!("srx-updater-link-parent-{}", std::process::id()));
        let _ = fs::remove_file(&link_parent);
        std::os::unix::fs::symlink(&root, &link_parent)
            .unwrap_or_else(|e| panic!("symlink parent: {e}"));
        let sym_base = link_parent.join("base");
        let sym_patch = link_parent.join("patch");
        let sym_stage = link_parent.join("stage");
        for (b, p, s) in [
            (
                sym_base.as_path(),
                patch_dir.as_path(),
                stage_root.as_path(),
            ),
            (
                base_root.as_path(),
                sym_patch.as_path(),
                stage_root.as_path(),
            ),
            (
                base_root.as_path(),
                patch_dir.as_path(),
                sym_stage.as_path(),
            ),
        ] {
            assert!(matches!(
                srx_sandbox::apply_ocpatch_bundle_v1(
                    &policy,
                    &bundle,
                    srx_sandbox::OcpatchFetchMode::OfflineFromDir,
                    b,
                    p,
                    s,
                    &IdentityDecompressor,
                ),
                Err(OcpatchError::InvalidPatch { .. })
            ));
        }
        let _ = fs::remove_file(&link_parent);
    }

    let _ = fs::remove_dir_all(&root);
}
