use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("cannot locate workspace root"))
}

const FROZEN_SYMBOLS: [&str; 8] = [
    "srx_abi_version",
    "srx_mobile_create",
    "srx_mobile_destroy",
    "srx_mobile_send_frame",
    "srx_mobile_poll_event",
    "srx_mobile_lifecycle",
    "srx_mobile_last_error",
    "srx_mobile_free_buf",
];

#[test]
fn native_shells_bind_all_eight_frozen_c_abi_symbols() {
    let root = repo_root();
    let header_path = root.join("crates/srx-mobile/include/srx_mobile.h");
    let apple_header_path = root.join("app/apple/Sources/CSrxMobile/include/srx_mobile.h");
    let swift_bridge_path = root.join("app/apple/Sources/SrxMobileKit/Bridge.swift");
    let jni_c_path = root.join("app/android/app/src/main/cpp/srx_jni.c");
    let kt_bridge_path =
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ffi/SrxMobileBridge.kt");

    let header =
        std::fs::read_to_string(&header_path).unwrap_or_else(|e| panic!("read header: {e}"));
    let apple_header = std::fs::read_to_string(&apple_header_path)
        .unwrap_or_else(|e| panic!("read apple header: {e}"));
    assert_eq!(
        header, apple_header,
        "app/apple/Sources/CSrxMobile/include/srx_mobile.h must match crates/srx-mobile/include/srx_mobile.h byte-for-byte"
    );

    let swift_bridge = std::fs::read_to_string(&swift_bridge_path)
        .unwrap_or_else(|e| panic!("read Bridge.swift: {e}"));
    let jni_c =
        std::fs::read_to_string(&jni_c_path).unwrap_or_else(|e| panic!("read srx_jni.c: {e}"));
    let kt_bridge = std::fs::read_to_string(&kt_bridge_path)
        .unwrap_or_else(|e| panic!("read SrxMobileBridge.kt: {e}"));

    for sym in FROZEN_SYMBOLS {
        assert!(
            header.contains(sym),
            "symbol {sym} missing from srx_mobile.h"
        );
        assert!(
            swift_bridge.contains(sym),
            "symbol {sym} missing from app/apple/Sources/SrxMobileKit/Bridge.swift"
        );
        assert!(
            jni_c.contains(sym),
            "symbol {sym} missing from app/android/app/src/main/cpp/srx_jni.c"
        );
        assert!(
            kt_bridge.contains(sym),
            "symbol {sym} missing from app/android/app/src/main/kotlin/dev/sharbh/app/ffi/SrxMobileBridge.kt"
        );
    }
}

fn extract_api_routes(source: &str) -> BTreeSet<String> {
    let mut routes = BTreeSet::new();
    let mut rest = source;
    while let Some(pos) = rest.find("/api/v1/") {
        let slice = &rest[pos..];
        let end = slice
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '/' || c == '-' || c == '_'))
            .unwrap_or(slice.len());
        let route = &slice[..end];
        if route.len() > "/api/v1/".len() {
            routes.insert(route.to_owned());
        }
        rest = &slice[end..];
    }
    routes
}

#[test]
fn native_gateway_routes_match_srx_relay_verbatim() {
    let root = repo_root();
    let swift_path = root.join("app/apple/Sources/SrxMobileKit/Gateway.swift");
    let kt_path = root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt");
    let relay_path = root.join("crates/srx-relay/src/gateway.rs");

    let swift =
        std::fs::read_to_string(&swift_path).unwrap_or_else(|e| panic!("read Gateway.swift: {e}"));
    let kt =
        std::fs::read_to_string(&kt_path).unwrap_or_else(|e| panic!("read GatewayClient.kt: {e}"));
    let relay = std::fs::read_to_string(&relay_path).unwrap_or_else(|e| panic!("read relay: {e}"));

    for (label, src) in [
        ("Gateway.swift", swift.as_str()),
        ("GatewayClient.kt", kt.as_str()),
    ] {
        let routes = extract_api_routes(src);
        assert!(
            routes.len() >= 20,
            "expected >= 20 gateway routes in {label}, found {}",
            routes.len()
        );
        for required_plugin_route in [
            "/api/v1/plugins",
            "/api/v1/plugins/explain",
            "/api/v1/plugins/slots",
            "/api/v1/plugins/enable",
            "/api/v1/plugins/disable",
            "/api/v1/plugins/remove",
            "/api/v1/plugins/revoke",
            "/api/v1/plugins/approve",
            "/api/v1/mesh/status",
            "/api/v1/mesh/peers",
            "/api/v1/mesh/enable",
            "/api/v1/mesh/disable",
            "/api/v1/mesh/pause",
            "/api/v1/identity/status",
            "/api/v1/identity/init",
            "/api/v1/identity/unlink",
            "/api/v1/identity/devices",
            "/api/v1/identity/devices/add",
            "/api/v1/identity/devices/revoke",
            "/api/v1/identity/link-tv",
            "/api/v1/identity/recovery/export",
            "/api/v1/identity/recovery/rotate",
            "/api/v1/identity/vault/purge",
            "/api/v1/identity/policy/apply",
            "/api/v1/identity/federation/bind",
            "/api/v1/identity/federation/list",
            "/api/v1/identity/federation/revoke",
            "/api/v1/identity/profiles",
            "/api/v1/identity/sync",
            "/api/v1/quota/summary",
            "/api/v1/auth/pool",
            "/api/v1/auth/pool/action",
            "/api/v1/tasks/summary",
            "/api/v1/workers/health",
            "/api/v1/workers/restart",
            "/api/v1/media/open",
            "/api/v1/files/read",
            "/api/v1/plugins/slot-action",
            "/api/v1/roam/plugins",
            "/api/v1/roam/plugins/toggle",
        ] {
            assert!(
                routes.contains(required_plugin_route),
                "plugin route {required_plugin_route} missing from {label}"
            );
        }
        for route in routes {
            assert!(
                relay.contains(&format!("\"{route}\"")),
                "route {route} in {label} missing from crates/srx-relay/src/gateway.rs"
            );
        }
    }
}

#[test]
fn native_themes_match_all_22_schema_v2_slugs() {
    let root = repo_root();
    let tokens_rs = std::fs::read_to_string(root.join("brand/generated/tokens.rs"))
        .unwrap_or_else(|e| panic!("read brand/generated/tokens.rs: {e}"));
    let swift_tokens =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Themes.swift"))
            .unwrap_or_else(|e| panic!("read Themes.swift: {e}"));
    let kt_tokens = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/theme/Tokens.kt"),
    )
    .unwrap_or_else(|e| panic!("read Tokens.kt: {e}"));

    let theme_id_pos = tokens_rs
        .find("pub enum ThemeId")
        .unwrap_or_else(|| panic!("missing ThemeId enum in tokens.rs"));
    let slug_start = tokens_rs[theme_id_pos..]
        .find("pub const fn slug(self)")
        .map(|offset| theme_id_pos + offset)
        .unwrap_or_else(|| panic!("missing ThemeId::slug in tokens.rs"));
    let slug_end = tokens_rs[slug_start..]
        .find("pub fn from_slug")
        .map(|offset| slug_start + offset)
        .unwrap_or_else(|| panic!("missing ThemeId::from_slug in tokens.rs"));

    let mut slugs = Vec::new();
    for line in tokens_rs[slug_start..slug_end].lines() {
        if let Some(after) = line.split("=> \"").nth(1)
            && let Some(slug) = after.split('"').next()
        {
            slugs.push(slug);
        }
    }
    assert_eq!(
        slugs.len(),
        24,
        "expected 24 schema v2 theme slugs, found {:?}",
        slugs
    );
    for slug in slugs {
        assert!(
            swift_tokens.contains(&format!("\"{slug}\"")),
            "theme slug '{slug}' missing from app/apple/Sources/SrxMobileKit/Themes.swift"
        );
        assert!(
            kt_tokens.contains(&format!("\"{slug}\"")),
            "theme slug '{slug}' missing from app/android/app/src/main/kotlin/dev/sharbh/app/theme/Tokens.kt"
        );
    }
}

#[test]
fn native_security_and_manifests_are_present_and_hardened() {
    let root = repo_root();

    // Confirm Flutter artifacts were removed from app/.
    for forbidden in [
        "app/pubspec.yaml",
        "app/analysis_options.yaml",
        "app/lib",
        "app/test",
        "app/web",
        "app/ios",
    ] {
        assert!(
            !root.join(forbidden).exists(),
            "forbidden Flutter path still exists: {forbidden}"
        );
    }

    // Apple manifests and security hooks.
    let apple_plist = std::fs::read_to_string(root.join("app/apple/Info.plist"))
        .unwrap_or_else(|e| panic!("read app/apple/Info.plist: {e}"));
    assert!(apple_plist.contains("NSFaceIDUsageDescription"));
    assert!(!apple_plist.contains("FLUTTER_"));

    let nse_plist = std::fs::read_to_string(root.join("app/apple/NSEInfo.plist"))
        .unwrap_or_else(|e| panic!("read app/apple/NSEInfo.plist: {e}"));
    assert!(nse_plist.contains("com.apple.usernotifications.service"));

    let apple_sec =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Security.swift"))
            .unwrap_or_else(|e| panic!("read Security.swift: {e}"));
    assert!(apple_sec.contains("kSecAttrTokenIDSecureEnclave"));
    assert!(apple_sec.contains("LAContext"));

    let nse_swift = std::fs::read_to_string(
        root.join("app/apple/Sources/SrxNotificationService/NotificationService.swift"),
    )
    .unwrap_or_else(|e| panic!("read NotificationService.swift: {e}"));
    assert!(nse_swift.contains("UNNotificationServiceExtension"));

    // Android manifests and security hooks.
    let gradle = std::fs::read_to_string(root.join("app/android/app/build.gradle.kts"))
        .unwrap_or_else(|e| panic!("read build.gradle.kts: {e}"));
    for required in [
        "minSdk = 26",
        "\"arm64-v8a\"",
        "\"x86_64\"",
        "useLegacyPackaging = false",
    ] {
        assert!(
            gradle.contains(required),
            "missing '{required}' in app/android/app/build.gradle.kts"
        );
    }
    assert!(
        !gradle.to_lowercase().contains("flutter"),
        "build.gradle.kts must not reference Flutter"
    );

    let android_manifest =
        std::fs::read_to_string(root.join("app/android/app/src/main/AndroidManifest.xml"))
            .unwrap_or_else(|e| panic!("read AndroidManifest.xml: {e}"));
    assert!(android_manifest.contains("android.software.leanback"));
    assert!(android_manifest.contains("android:usesCleartextTraffic=\"false\""));
    assert!(!android_manifest.contains("flutterEmbedding"));

    let android_sec = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/security/HardwareSecurity.kt"),
    )
    .unwrap_or_else(|e| panic!("read HardwareSecurity.kt: {e}"));
    assert!(android_sec.contains("StrongBox"));
    assert!(android_sec.contains("BiometricPrompt"));
}

#[test]
fn srx_mobile_cdylib_exports_only_the_eight_frozen_symbols() {
    let root = repo_root();
    let ffi_rs = std::fs::read_to_string(root.join("crates/srx-mobile/src/ffi.rs"))
        .unwrap_or_else(|e| panic!("read ffi.rs: {e}"));

    let expected: BTreeSet<&str> = FROZEN_SYMBOLS.into_iter().collect();

    let mut found = BTreeSet::new();
    for line in ffi_rs.lines() {
        let trimmed = line.trim();
        if let Some(after_fn) = trimmed
            .strip_prefix("pub extern \"C\" fn ")
            .or_else(|| trimmed.strip_prefix("pub unsafe extern \"C\" fn "))
            && let Some(sym) = after_fn.split('(').next()
        {
            found.insert(sym.trim());
        }
    }
    assert_eq!(
        found, expected,
        "srx-mobile C-ABI exports drifted from the frozen 8-symbol contract"
    );
}

#[test]
fn native_ui_wires_plugin_lifecycle_and_tv_kiosk_guard() {
    let root = repo_root();
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))
            .unwrap_or_else(|e| panic!("read Screens.swift: {e}"));
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));

    for token in [
        "listPlugins",
        "listPluginSlots",
        "approvePlugin",
        "enablePlugin",
        "disablePlugin",
        "revokePlugin",
        "removePlugin",
    ] {
        assert!(
            store_swift.contains(token),
            "Store.swift missing plugin symbol {token}"
        );
    }
    for token in [
        "store.plugins",
        "store.pluginsSafeMode",
        "store.approvePlugin",
        "Button(\"Approve\")",
        "Dormant",
        "PendingApproval",
        "!store.client.tvKiosk",
    ] {
        assert!(
            screens_swift.contains(token),
            "Screens.swift missing plugin UI guard/symbol {token}"
        );
    }
    for token in [
        "client.listPlugins()",
        "client.listPluginSlots()",
        "client.approvePlugin",
        "Text(\"Approve\")",
        "Dormant",
        "PendingApproval",
        "client.enablePlugin",
        "client.disablePlugin",
        "client.revokePlugin",
        "client.removePlugin",
        "!client.tvKiosk",
    ] {
        assert!(
            sharbh_kt.contains(token),
            "SharbhApp.kt missing plugin UI guard/symbol {token}"
        );
    }
}

#[test]
fn native_ui_wires_compute_mesh_and_tv_kiosk_guard() {
    let root = repo_root();
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))
            .unwrap_or_else(|e| panic!("read Screens.swift: {e}"));
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));

    for token in [
        "meshStatus",
        "meshPeers",
        "enableMesh",
        "disableMesh",
        "pauseMesh",
        "!client.tvKiosk",
    ] {
        assert!(
            store_swift.contains(token),
            "Store.swift missing compute-mesh symbol/guard {token}"
        );
    }
    for token in [
        "Section(\"Compute Mesh\")",
        "store.meshStatus",
        "store.meshPeers",
        "store.enableMesh()",
        "store.pauseMesh(",
        "store.disableMesh()",
        "!store.client.tvKiosk",
    ] {
        assert!(
            screens_swift.contains(token),
            "Screens.swift missing compute-mesh UI symbol/guard {token}"
        );
    }
    for token in [
        "client.meshStatus()",
        "client.meshPeers()",
        "client.enableMesh()",
        "client.pauseMesh(",
        "client.disableMesh()",
        "\"Compute Mesh\"",
        "!client.tvKiosk",
    ] {
        assert!(
            sharbh_kt.contains(token),
            "SharbhApp.kt missing compute-mesh UI symbol/guard {token}"
        );
    }
}

#[test]
fn native_ui_wires_sovereign_identity_and_tv_kiosk_guard() {
    let root = repo_root();
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))
            .unwrap_or_else(|e| panic!("read Screens.swift: {e}"));
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));

    for token in [
        "identityStatus",
        "identityDevices",
        "identityFederationBindings",
        "identityProfiles",
        "identityRotationChecklist",
        "initIdentity",
        "unlinkIdentity",
        "revokeIdentityDevice",
        "rotateIdentityRecovery",
        "revokeIdentityFederation",
        "listIdentityFederation",
        "listIdentityProfiles",
        "linkTvDevice",
        "syncIdentityVaults",
        "!client.tvKiosk",
    ] {
        assert!(
            store_swift.contains(token),
            "Store.swift missing identity symbol/guard {token}"
        );
    }
    for token in [
        "Section(\"Sovereign Identity\")",
        "store.identityStatus",
        "store.identityDevices",
        "store.identityFederationBindings",
        "store.identityProfiles",
        "store.identityRotationChecklist",
        "store.initIdentity()",
        "store.unlinkIdentity()",
        "store.revokeIdentityDevice(",
        "store.rotateIdentityRecovery(",
        "store.revokeIdentityFederation(",
        "store.linkTvDevice(",
        "store.syncIdentityVaults()",
        "\"Rotate Recovery Key\"",
        "\"Require X-Wing (v2)\"",
        "\"Federation Bindings\"",
        "\"Isolated Profiles\"",
        ".appearanceWallboard",
        "!store.client.tvKiosk",
    ] {
        assert!(
            screens_swift.contains(token),
            "Screens.swift missing identity UI symbol/guard {token}"
        );
    }
    for token in [
        "client.identityStatus()",
        "client.identityDevices()",
        "client.listIdentityFederation()",
        "client.listIdentityProfiles()",
        "client.initIdentity(",
        "client.unlinkIdentity()",
        "client.revokeIdentityDevice(",
        "client.rotateIdentityRecovery(",
        "client.revokeIdentityFederation(",
        "client.linkTvDevice(",
        "client.syncIdentityVaults()",
        "identityFederationBindings",
        "identityProfiles",
        "identityRotationChecklist",
        "\"Rotate Recovery Key\"",
        "\"Require X-Wing (v2)\"",
        "\"Federation Bindings\"",
        "\"Isolated Profiles\"",
        "IdentityVaultId.APPEARANCE_WALLBOARD",
        "\"Sovereign Identity\"",
        "!client.tvKiosk",
    ] {
        assert!(
            sharbh_kt.contains(token),
            "SharbhApp.kt missing identity UI symbol/guard {token}"
        );
    }
}

#[test]
fn native_identity_clients_use_serde_repr_wire_integers() {
    use srx_proto::identity::{
        IdDeviceAddReq, IdDeviceListResp, IdDeviceRecord, IdStatusResp, IdVaultSyncReq,
        IdVaultSyncResp, IdentityFailureCode, SignerRole, VaultEpochSummary, VaultId,
    };
    use srx_proto::policy::EgressTier;
    use srx_proto::surfaces::SurfaceKind;

    let status_json = serde_json::to_string(&IdStatusResp {
        active: true,
        srx_id: Some("srx-id-01".to_owned()),
        egress_tier: EgressTier::AirgapLocal,
        device_count: 1,
        revoked_count: 0,
        vault_epochs: vec![VaultEpochSummary {
            vault_id: VaultId::AppearanceWallboard,
            current_epoch: 1,
            envelope_ver: 1,
        }],
    })
    .unwrap_or_else(|e| panic!("serialize IdStatusResp: {e}"));
    assert!(
        status_json.contains("\"egress_tier\":0"),
        "expected integer egress_tier=0 in {status_json}"
    );
    assert!(
        status_json.contains("\"vault_id\":0"),
        "expected integer vault_id=0 in {status_json}"
    );

    let devices_json = serde_json::to_string(&IdDeviceListResp {
        srx_id: Some("srx-id-01".to_owned()),
        devices: vec![IdDeviceRecord {
            node_id_hex: "aa".to_owned(),
            device_label: "Phone".to_owned(),
            surface_kind: SurfaceKind::Mobile,
            vault_mask: 3,
            role: SignerRole::DeviceAdmin,
            revoked: false,
        }],
    })
    .unwrap_or_else(|e| panic!("serialize IdDeviceListResp: {e}"));
    assert!(
        devices_json.contains("\"surface_kind\":5"),
        "expected integer surface_kind=5 in {devices_json}"
    );
    assert!(
        devices_json.contains("\"role\":1"),
        "expected integer role=1 in {devices_json}"
    );

    let sync_resp_json = serde_json::to_string(&IdVaultSyncResp {
        ok: false,
        synced_vaults: Vec::new(),
        failure_code: Some(IdentityFailureCode::AirgapBlocked),
    })
    .unwrap_or_else(|e| panic!("serialize IdVaultSyncResp: {e}"));
    assert!(
        sync_resp_json.contains("\"failure_code\":5"),
        "expected integer failure_code=5 in {sync_resp_json}"
    );

    let add_req_json = serde_json::to_string(&IdDeviceAddReq {
        node_id_hex: "aa".to_owned(),
        device_label: "Phone".to_owned(),
        surface_kind: SurfaceKind::Mobile,
        vault_mask: Some(3),
    })
    .unwrap_or_else(|e| panic!("serialize IdDeviceAddReq: {e}"));
    assert!(
        add_req_json.contains("\"surface_kind\":5"),
        "expected integer surface_kind=5 in {add_req_json}"
    );

    let sync_req_json = serde_json::to_string(&IdVaultSyncReq {
        vault_id: Some(VaultId::Workspace),
        actor_surface: Some(SurfaceKind::Mobile),
        write_intent: true,
    })
    .unwrap_or_else(|e| panic!("serialize IdVaultSyncReq: {e}"));
    assert!(
        sync_req_json.contains("\"vault_id\":1"),
        "expected integer vault_id=1 in {sync_req_json}"
    );
    assert!(
        sync_req_json.contains("\"actor_surface\":5"),
        "expected integer actor_surface=5 in {sync_req_json}"
    );

    let root = repo_root();
    let models_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Models.swift"))
            .unwrap_or_else(|e| panic!("read Models.swift: {e}"));
    let gateway_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Gateway.swift"))
            .unwrap_or_else(|e| panic!("read Gateway.swift: {e}"));
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let tests_swift = std::fs::read_to_string(
        root.join("app/apple/Tests/SrxMobileKitTests/SrxMobileKitTests.swift"),
    )
    .unwrap_or_else(|e| panic!("read SrxMobileKitTests.swift: {e}"));

    let models_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/Models.kt"),
    )
    .unwrap_or_else(|e| panic!("read Models.kt: {e}"));
    let gateway_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayClient.kt: {e}"));
    let tests_kt = std::fs::read_to_string(
        root.join("app/android/app/src/test/kotlin/dev/sharbh/app/GatewayAndThemeTest.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayAndThemeTest.kt: {e}"));

    for enum_name in [
        "IdentityVaultId",
        "IdentityEgressTier",
        "IdentitySurfaceKind",
        "IdentitySignerRole",
        "IdentityFailureCode",
    ] {
        assert!(
            models_swift.contains(&format!("public enum {enum_name}: UInt8")),
            "Models.swift missing UInt8 wire enum {enum_name}"
        );
        assert!(
            models_kt.contains(&format!("enum class {enum_name}(val wire: Int")),
            "Models.kt missing Int wire enum {enum_name}"
        );
    }

    for (swift_case, kt_case, display) in [
        (
            "case securityPolicy = 2",
            "SECURITY_POLICY(2,",
            "SecurityPolicy",
        ),
        ("case secrets = 3", "SECRETS(3,", "Secrets"),
        (
            "case historyMemory = 4",
            "HISTORY_MEMORY(4,",
            "HistoryMemory",
        ),
        (
            "case approvalReceiptRequired = 6",
            "APPROVAL_RECEIPT_REQUIRED(6,",
            "ID_APPROVAL_RECEIPT_REQUIRED",
        ),
        (
            "case attestationRequired = 7",
            "ATTESTATION_REQUIRED(7,",
            "ID_ATTESTATION_REQUIRED",
        ),
        (
            "case secretLeakBlocked = 8",
            "SECRET_LEAK_BLOCKED(8,",
            "ID_SECRET_LEAK_BLOCKED",
        ),
        (
            "case purgedChunkRejected = 9",
            "PURGED_CHUNK_REJECTED(9,",
            "ID_PURGED_CHUNK_REJECTED",
        ),
        (
            "case envelopeDowngradeRejected = 10",
            "ENVELOPE_DOWNGRADE_REJECTED(10,",
            "ID_ENVELOPE_DOWNGRADE_REJECTED",
        ),
        (
            "case federationTokenInvalid = 11",
            "FEDERATION_TOKEN_INVALID(11,",
            "ID_FEDERATION_TOKEN_INVALID",
        ),
        (
            "case profileIsolationViolation = 12",
            "PROFILE_ISOLATION_VIOLATION(12,",
            "ID_PROFILE_ISOLATION_VIOLATION",
        ),
    ] {
        assert!(
            models_swift.contains(swift_case) && models_swift.contains(display),
            "Models.swift missing v0.3.0 wire case {swift_case} ({display})"
        );
        assert!(
            models_kt.contains(kt_case) && models_kt.contains(display),
            "Models.kt missing v0.3.0 wire case {kt_case} ({display})"
        );
    }

    for dto_name in [
        "IdentityRecoveryRotateResponse",
        "IdentityVaultPurgeChunkResponse",
        "IdentityPolicyApplyResponse",
        "FederatedAttestationRecordDto",
        "IdentityFederationBindResponse",
        "IdentityFederationListResponse",
        "IdentityFederationRevokeResponse",
        "IdentityProfileSummaryDto",
        "IdentityProfileListResponse",
    ] {
        assert!(
            models_swift.contains(&format!("public struct {dto_name}")),
            "Models.swift missing v0.3.0 response DTO {dto_name}"
        );
        assert!(
            models_kt.contains(&format!("data class {dto_name}")),
            "Models.kt missing v0.3.0 response DTO {dto_name}"
        );
    }

    assert!(
        !gateway_swift.contains("surfaceKind: String = \"Mobile\""),
        "Gateway.swift must not pass string Mobile for surface_kind"
    );
    assert!(
        !gateway_swift.contains("actorSurface: String? = \"Mobile\""),
        "Gateway.swift must not pass string Mobile for actor_surface"
    );
    assert!(
        !store_swift.contains("actorSurface: \"Mobile\""),
        "Store.swift must not pass string Mobile for actor_surface"
    );
    assert!(
        !gateway_kt.contains("surfaceKind: String = \"Mobile\""),
        "GatewayClient.kt must not pass string Mobile for surface_kind"
    );
    assert!(
        !gateway_kt.contains("actorSurface: String? = \"Mobile\""),
        "GatewayClient.kt must not pass string Mobile for actor_surface"
    );

    assert!(
        tests_swift.contains("func testSovereignIdentityWireDecodingEncodingAndTvKioskGuard()"),
        "SrxMobileKitTests.swift missing Sovereign Identity unit test"
    );
    assert!(
        tests_kt.contains("fun sovereignIdentityWireDecodingEncodingAndTvKioskGuard()"),
        "GatewayAndThemeTest.kt missing Sovereign Identity unit test"
    );
}

#[test]
fn android_main_activity_never_falls_back_to_unsigned_approval() {
    let root = repo_root();
    let main_activity = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/MainActivity.kt"),
    )
    .unwrap_or_else(|e| panic!("read MainActivity.kt: {e}"));
    assert!(
        !main_activity.contains("decideApproval(approvalId, true)"),
        "MainActivity.kt must fail closed and never send an unsigned approval"
    );
}

#[test]
fn postcard_outliner_tail_variants_preserve_order_and_scrub_drafts() {
    use srx_mobile::{MobileEvent, MobileRequest, MobileResponse};

    let grid_req = postcard::to_allocvec(&MobileRequest::ApplyTerminalGridPatch {
        session_id: [0u8; 16],
        rows: Vec::new(),
    })
    .unwrap_or_else(|e| panic!("grid req: {e}"));
    let outliner_req = postcard::to_allocvec(&MobileRequest::OutlinerFrame {
        frame: srx_kit::OutlinerFrameRequest {
            vault_root: "/vault".to_owned(),
            action: srx_kit::OutlinerFrameAction::OpenJournal,
            target: None,
            query_expr: None,
            include_unlinked: false,
            depth: 1,
            limit: 20,
        },
    })
    .unwrap_or_else(|e| panic!("outliner req: {e}"));
    let draft_req = postcard::to_allocvec(&MobileRequest::QueueOfflineOutlinerDraft {
        idempotency_key: srx_proto::IdempotencyKey([1u8; 16]),
        body: "- safe note".to_owned(),
        requires_approval: false,
        target_vault_id: None,
        target_rel_path: Some("journals/2026_12_26.md".to_owned()),
        capture_utc_date: Some("2026-12-26".to_owned()),
    })
    .unwrap_or_else(|e| panic!("outliner draft req: {e}"));
    assert_eq!(grid_req.first().copied(), Some(26u8));
    assert_eq!(outliner_req.first().copied(), Some(27u8));
    assert_eq!(draft_req.first().copied(), Some(28u8));

    let sse_resp = postcard::to_allocvec(&MobileResponse::SseChunkApplied {
        last_seq: 0,
        resync_required: false,
    })
    .unwrap_or_else(|e| panic!("sse resp: {e}"));
    let outliner_resp = postcard::to_allocvec(&MobileResponse::OutlinerFrameReply {
        response: srx_kit::OutlinerFrameResponse {
            graph_rev: 1,
            active_slug: None,
            rel_path: None,
            blocks_rendered: 0,
            backlink_count: 0,
            neighbor_count: 0,
            diagnostic: None,
        },
    })
    .unwrap_or_else(|e| panic!("outliner resp: {e}"));
    assert_eq!(sse_resp.first().copied(), Some(21u8));
    assert_eq!(outliner_resp.first().copied(), Some(22u8));

    let grid_ev = postcard::to_allocvec(&MobileEvent::TerminalGridPatch {
        session_id: [0u8; 16],
        rows: Vec::new(),
    })
    .unwrap_or_else(|e| panic!("grid ev: {e}"));
    let outliner_ev = postcard::to_allocvec(&MobileEvent::OutlinerUpdated {
        response: srx_kit::OutlinerFrameResponse {
            graph_rev: 1,
            active_slug: None,
            rel_path: None,
            blocks_rendered: 0,
            backlink_count: 0,
            neighbor_count: 0,
            diagnostic: None,
        },
    })
    .unwrap_or_else(|e| panic!("outliner ev: {e}"));
    assert_eq!(grid_ev.first().copied(), Some(7u8));
    assert_eq!(outliner_ev.first().copied(), Some(8u8));

    let mut q = srx_mobile::OfflineDraftQueue::new();
    assert!(
        q.enqueue_outliner(
            srx_proto::IdempotencyKey([2u8; 16]),
            "safe draft",
            false,
            None,
            Some("../escape.md".to_owned()),
            None,
        )
        .is_err()
    );
    assert!(
        q.enqueue_outliner(
            srx_proto::IdempotencyKey([3u8; 16]),
            "token ghp_1234567890abcdef1234567890abcdef1234",
            false,
            None,
            Some("journals/2026_12_26.md".to_owned()),
            None,
        )
        .is_err()
    );
    assert_eq!(
        q.enqueue_outliner(
            srx_proto::IdempotencyKey([4u8; 16]),
            "- Daily capture",
            false,
            None,
            Some("journals/2026_12_26.md".to_owned()),
            Some("2026-12-26".to_owned()),
        )
        .ok(),
        Some(1)
    );
}

#[test]
fn postcard_frozen_discriminants_match_golden_wire_bytes() {
    use srx_mobile::{
        EditorViewportDiff, LifecyclePhase, MobileAppearanceState, MobileEvent, MobileRequest,
        MobileResponse,
    };

    let ping = postcard::to_allocvec(&MobileRequest::Ping).unwrap_or_else(|e| panic!("ping: {e}"));
    let get_mesh = postcard::to_allocvec(&MobileRequest::GetMeshBanner)
        .unwrap_or_else(|e| panic!("get_mesh: {e}"));
    let get_app = postcard::to_allocvec(&MobileRequest::GetAppearance)
        .unwrap_or_else(|e| panic!("get_app: {e}"));
    let set_app = postcard::to_allocvec(&MobileRequest::SetAppearance {
        theme_slug: "sharbh-dark".to_owned(),
        cvd_safe: false,
        density_u8: 1,
        fidelity_u8: Some(2),
    })
    .unwrap_or_else(|e| panic!("set_app: {e}"));
    let list_themes = postcard::to_allocvec(&MobileRequest::ListThemes)
        .unwrap_or_else(|e| panic!("list_themes: {e}"));
    assert_eq!(ping, [0u8]);
    assert_eq!(get_mesh, [18u8]);
    assert_eq!(get_app, [19u8]);
    assert_eq!(set_app.first().copied(), Some(20u8));
    assert_eq!(list_themes, [21u8]);

    let pong = postcard::to_allocvec(&MobileResponse::Pong { abi_version: 1 })
        .unwrap_or_else(|e| panic!("pong: {e}"));
    let app_resp = postcard::to_allocvec(&MobileResponse::AppearanceSnapshot(
        MobileAppearanceState::default().snapshot(),
    ))
    .unwrap_or_else(|e| panic!("app_resp: {e}"));
    let cat_resp = postcard::to_allocvec(&MobileResponse::ThemeCatalog(
        MobileAppearanceState::theme_catalog(),
    ))
    .unwrap_or_else(|e| panic!("cat_resp: {e}"));
    assert_eq!(pong, [0u8, 1u8]);
    assert_eq!(app_resp.first().copied(), Some(16u8));
    assert_eq!(cat_resp.first().copied(), Some(17u8));

    let ev_lc = postcard::to_allocvec(&MobileEvent::LifecycleChanged {
        phase: LifecyclePhase::Foreground,
    })
    .unwrap_or_else(|e| panic!("ev_lc: {e}"));
    let ev_ap = postcard::to_allocvec(&MobileEvent::ApprovalReady {
        request_id: [0u8; 16],
    })
    .unwrap_or_else(|e| panic!("ev_ap: {e}"));
    let ev_vp = postcard::to_allocvec(&MobileEvent::EditorViewportUpdated {
        diff: EditorViewportDiff {
            doc_id: "doc-1".to_owned(),
            rev: 0,
            first_line: 0,
            lines: Vec::new(),
        },
    })
    .unwrap_or_else(|e| panic!("ev_vp: {e}"));
    let ev_nr = postcard::to_allocvec(&MobileEvent::NetworkResetRequired)
        .unwrap_or_else(|e| panic!("ev_nr: {e}"));
    let ev_sc = postcard::to_allocvec(&MobileEvent::SuspendedCleanly)
        .unwrap_or_else(|e| panic!("ev_sc: {e}"));
    assert_eq!(ev_lc.first().copied(), Some(0u8));
    assert_eq!(ev_ap.first().copied(), Some(1u8));
    assert_eq!(ev_vp.first().copied(), Some(2u8));
    assert_eq!(ev_nr, [3u8]);
    assert_eq!(ev_sc, [4u8]);
}

#[test]
fn native_ui_wires_quota_pool_and_tv_kiosk_guard() {
    let root = repo_root();
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))
            .unwrap_or_else(|e| panic!("read Screens.swift: {e}"));
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));
    let tests_swift = std::fs::read_to_string(
        root.join("app/apple/Tests/SrxMobileKitTests/SrxMobileKitTests.swift"),
    )
    .unwrap_or_else(|e| panic!("read SrxMobileKitTests.swift: {e}"));
    let tests_kt = std::fs::read_to_string(
        root.join("app/android/app/src/test/kotlin/dev/sharbh/app/GatewayAndThemeTest.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayAndThemeTest.kt: {e}"));
    let main_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/MainActivity.kt"),
    )
    .unwrap_or_else(|e| panic!("read MainActivity.kt: {e}"));
    let models_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Models.swift"))
            .unwrap_or_else(|e| panic!("read Models.swift: {e}"));
    let models_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/Models.kt"),
    )
    .unwrap_or_else(|e| panic!("read Models.kt: {e}"));
    let gateway_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Gateway.swift"))
            .unwrap_or_else(|e| panic!("read Gateway.swift: {e}"));
    let gateway_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayClient.kt: {e}"));

    for token in [
        "isWindowExpired",
        "isWindowActivelyExhausted",
        "effectiveAccountStatus",
        "toProvider",
        "selectActiveWindow",
    ] {
        assert!(
            models_swift.contains(token),
            "Models.swift missing quota parity token {token}"
        );
        assert!(
            models_kt.contains(token),
            "Models.kt missing quota parity token {token}"
        );
    }
    assert!(
        screens_swift.contains("isWindowExpired"),
        "Screens.swift missing isWindowExpired check"
    );
    assert!(
        sharbh_kt.contains("isWindowExpired"),
        "SharbhApp.kt missing isWindowExpired check"
    );
    assert!(
        screens_swift.contains("effectiveAccountStatus"),
        "Screens.swift missing effectiveAccountStatus check"
    );
    assert!(
        sharbh_kt.contains("effectiveAccountStatus"),
        "SharbhApp.kt missing effectiveAccountStatus check"
    );
    assert!(
        store_swift.contains("!resp.ok"),
        "Store.swift missing PoolActionResp !resp.ok rejection check"
    );
    assert!(
        sharbh_kt.contains("if (resp.ok)"),
        "SharbhApp.kt missing PoolActionResp resp.ok rejection check"
    );
    assert!(
        gateway_swift.contains("body[\"scope\"] = scope")
            && gateway_swift.contains("body[\"session_id\"] = sessionId"),
        "Gateway.swift missing scoped pool action fields"
    );
    assert!(
        gateway_kt.contains("body.put(\"scope\", scope)")
            && gateway_kt.contains("body.put(\"session_id\", sessionId)"),
        "GatewayClient.kt missing scoped pool action fields"
    );
    assert!(
        screens_swift.contains("\"pin_thread\"") && screens_swift.contains("\"next_turn\""),
        "Screens.swift missing scoped switch controls"
    );
    assert!(
        sharbh_kt.contains("\"pin_thread\"") && sharbh_kt.contains("\"next_turn\""),
        "SharbhApp.kt missing scoped switch controls"
    );
    for (name, src) in [("Models.swift", &models_swift), ("Models.kt", &models_kt)] {
        for token in [
            "PoolSessionOverrideDto",
            "session_overrides",
            "sessionOverrides",
        ] {
            assert!(src.contains(token), "{name} missing {token}");
        }
    }
    for (name, src) in [
        ("Screens.swift", &screens_swift),
        ("SharbhApp.kt", &sharbh_kt),
    ] {
        for token in [
            "\"unpin\"",
            "\"Unpin\"",
            "\"Pinned: This thread\"",
            "\"Queued: Next turn\"",
        ] {
            assert!(src.contains(token), "{name} missing {token}");
        }
    }
    let swift_detect = models_swift
        .find("func detectRotation(")
        .map(|i| &models_swift[i..])
        .unwrap_or("");
    assert!(
        swift_detect.contains("effectiveAccountStatus("),
        "Models.swift detectRotation must use effectiveAccountStatus"
    );
    let kt_detect = models_kt
        .find("fun detectRotation(")
        .map(|i| &models_kt[i..])
        .unwrap_or("");
    assert!(
        kt_detect.contains("effectiveAccountStatus("),
        "Models.kt detectRotation must use effectiveAccountStatus"
    );

    for token in [
        "refreshQuotaAndPool",
        "runPoolAction",
        "!client.tvKiosk",
        "quotaRotationNotice",
        "dismissQuotaRotationNotice",
        "pinBackRotatedQuotaAccount",
        "pauseRotatedQuotaAccount",
        "detectRotation",
    ] {
        assert!(
            store_swift.contains(token),
            "Store.swift missing quota/pool token {token}"
        );
    }
    for token in [
        "struct QuotaScreen",
        "struct FilesScreen",
        "store.quotaSummary",
        "store.poolStatus",
        "!store.client.tvKiosk",
        "store.quotaRotationNotice",
        "Pin Back",
        "\"Pause\"",
        "\"set_ring\"",
    ] {
        assert!(
            screens_swift.contains(token),
            "Screens.swift missing quota/pool token {token}"
        );
    }
    for token in ["quotaRefreshSeq", "MobileEvent.QuotaRevisionChanged"] {
        assert!(
            main_kt.contains(token),
            "MainActivity.kt missing quota/pool token {token}"
        );
    }
    for token in [
        "fun QuotaScreen",
        "fun FilesScreen",
        "client.fetchQuotaSummary()",
        "client.fetchPoolStatus()",
        "client.runPoolAction(",
        "!client.tvKiosk",
        "quotaRefreshSeq",
        "detectRotation",
        "Pin Back",
        "\"Pause\"",
        "\"set_ring\"",
    ] {
        assert!(
            sharbh_kt.contains(token),
            "SharbhApp.kt missing quota/pool token {token}"
        );
    }
    assert!(tests_swift.contains("func testQuotaPoolWireDecodingAndTvKioskGuard()"));
    assert!(tests_kt.contains("fun quotaPoolWireDecodingAndTvKioskGuard()"));

    let q_start = sharbh_kt
        .find("private fun QuotaScreen(")
        .unwrap_or_else(|| panic!("SharbhApp.kt missing private fun QuotaScreen("));
    let q_end = sharbh_kt[q_start..]
        .find("@Composable\nfun RoamParitySheetScreen")
        .map(|rel| q_start + rel)
        .unwrap_or_else(|| panic!("SharbhApp.kt missing RoamParitySheetScreen boundary"));
    let quota_fn = &sharbh_kt[q_start..q_end];
    assert!(
        quota_fn.contains("rememberCoroutineScope()"),
        "QuotaScreen must use rememberCoroutineScope() for pool actions"
    );
    let action_io = quota_fn
        .find("withContext(Dispatchers.IO)")
        .unwrap_or_else(|| panic!("QuotaScreen missing withContext(Dispatchers.IO)"));
    let action_pos = quota_fn
        .find("client.runPoolAction(")
        .unwrap_or_else(|| panic!("QuotaScreen missing client.runPoolAction("));
    assert!(
        action_io < action_pos,
        "QuotaScreen must dispatch client.runPoolAction on Dispatchers.IO"
    );
    let launched_start = quota_fn
        .find("LaunchedEffect(reloadTick, quotaRefreshSeq)")
        .unwrap_or_else(|| panic!("QuotaScreen missing LaunchedEffect"));
    let launched_body = &quota_fn[launched_start..];
    let launched_io = launched_body
        .find("withContext(Dispatchers.IO)")
        .unwrap_or_else(|| {
            panic!("QuotaScreen LaunchedEffect missing withContext(Dispatchers.IO)")
        });
    let fetch_q_pos = launched_body
        .find("client.fetchQuotaSummary()")
        .unwrap_or_else(|| panic!("QuotaScreen missing client.fetchQuotaSummary()"));
    let fetch_p_pos = launched_body
        .find("client.fetchPoolStatus()")
        .unwrap_or_else(|| panic!("QuotaScreen missing client.fetchPoolStatus()"));
    assert!(
        launched_io < fetch_q_pos && launched_io < fetch_p_pos,
        "QuotaScreen must fetch quota and pool on Dispatchers.IO"
    );

    let root_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/SharbhRootView.swift"))
            .unwrap_or_else(|e| panic!("read SharbhRootView.swift: {e}"));
    for token in [
        "struct TvWallboardView",
        "tvWallboardQuotaLine",
        "refreshQuotaAndPool",
    ] {
        assert!(
            root_swift.contains(token),
            "SharbhRootView.swift missing TV wallboard quota token {token}"
        );
    }
    assert!(tests_swift.contains("func testTvWallboardQuotaLineRespectsToggleAndExhaustion()"));
    assert!(tests_kt.contains("fun tvWallboardQuotaLineRespectsToggleAndExhaustion()"));

    let tv_start = sharbh_kt
        .find("private fun TvWallboardScreen(")
        .unwrap_or_else(|| panic!("SharbhApp.kt missing private fun TvWallboardScreen("));
    let tv_end = sharbh_kt[tv_start..]
        .find("private fun QuickCommandPaletteSheet(")
        .map(|rel| tv_start + rel)
        .unwrap_or_else(|| panic!("SharbhApp.kt missing QuickCommandPaletteSheet boundary"));
    let tv_fn = &sharbh_kt[tv_start..tv_end];
    for token in [
        "tvWallboardQuotaLine",
        "withContext(Dispatchers.IO)",
        "client.fetchQuotaSummary()",
        "client.fetchPoolStatus()",
    ] {
        assert!(
            tv_fn.contains(token),
            "TvWallboardScreen missing quota token {token}"
        );
    }
}

#[test]
#[allow(unsafe_code)]
fn phase4_sse_v2_tail_frames_burst_approval_retention_and_osc52_drop() {
    use srx_mobile::{
        MobileEvent, MobileRequest, MobileResponse, TerminalGridRow, srx_mobile_create,
        srx_mobile_destroy, srx_mobile_free_buf, srx_mobile_poll_event, srx_mobile_send_frame,
    };

    // 1. Tail-only postcard roundtrip.
    let req = MobileRequest::IngestSseChunk {
        chunk: b"id: 7\nevent: approval\ndata: {\"req\":\"ok\"}\n\n".to_vec(),
    };
    let req_bytes = postcard::to_allocvec(&req).unwrap_or_else(|e| panic!("enc req: {e}"));
    let resp_bytes = postcard::to_allocvec(&MobileResponse::SseChunkApplied {
        last_seq: 7,
        resync_required: false,
    })
    .unwrap_or_else(|e| panic!("enc resp: {e}"));
    assert_eq!(
        postcard::from_bytes::<MobileResponse>(&resp_bytes).ok(),
        Some(MobileResponse::SseChunkApplied {
            last_seq: 7,
            resync_required: false,
        })
    );

    // 2. Live C-ABI handle: ApprovalReady survives 10,000-chunk delta burst & OSC 52 dropped.
    let handle = srx_mobile_create();
    assert_ne!(handle, 0);
    let send = |bytes: &[u8]| -> MobileResponse {
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `bytes` and output pointers are valid and non-aliasing for this C-ABI call.
        let rc = unsafe {
            srx_mobile_send_frame(
                handle,
                bytes.as_ptr(),
                bytes.len(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `srx_mobile_send_frame` returned OK with a valid heap buffer of `out_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
        let resp: MobileResponse =
            postcard::from_bytes(slice).unwrap_or_else(|e| panic!("dec resp: {e}"));
        // SAFETY: Releases the exact buffer returned by `srx_mobile_send_frame` once.
        unsafe { srx_mobile_free_buf(out_ptr, out_len) };
        resp
    };
    let poll = || -> Option<MobileEvent> {
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: Output pointers are valid and non-aliasing for this C-ABI call.
        let rc = unsafe { srx_mobile_poll_event(handle, &mut out_ptr, &mut out_len) };
        assert_eq!(rc, 0);
        if out_ptr.is_null() || out_len == 0 {
            return None;
        }
        // SAFETY: `srx_mobile_poll_event` returned OK with a valid heap buffer of `out_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
        let ev: MobileEvent = postcard::from_bytes(slice).unwrap_or_else(|e| panic!("dec ev: {e}"));
        // SAFETY: Releases the exact buffer returned by `srx_mobile_poll_event` once.
        unsafe { srx_mobile_free_buf(out_ptr, out_len) };
        Some(ev)
    };

    assert_eq!(
        send(&req_bytes),
        MobileResponse::SseChunkApplied {
            last_seq: 7,
            resync_required: false,
        }
    );

    // Flood with 10,000 delta batches across 100 distinct sessions.
    for i in 0..10_000u64 {
        let chunk = format!(
            "id: {}\nevent: chat.node\ndata: {{\"s\":{},\"i\":{i}}}\n\n",
            8 + i,
            i % 100
        );
        let b = postcard::to_allocvec(&MobileRequest::IngestSseChunk {
            chunk: chunk.into_bytes(),
        })
        .unwrap_or_else(|e| panic!("enc delta: {e}"));
        let _ = send(&b);
    }

    // resync_required flag propagates.
    let resync_b = postcard::to_allocvec(&MobileRequest::IngestSseChunk {
        chunk: b"event: resync_required\ndata: {\"reason\":\"ring_overflow\"}\n\n".to_vec(),
    })
    .unwrap_or_else(|e| panic!("enc resync: {e}"));
    assert!(matches!(
        send(&resync_b),
        MobileResponse::SseChunkApplied {
            resync_required: true,
            ..
        }
    ));

    // OSC 52 BEL & ST sequences are dropped from TerminalGridPatch.
    let term_b = postcard::to_allocvec(&MobileRequest::ApplyTerminalGridPatch {
        session_id: [9u8; 16],
        rows: vec![
            TerminalGridRow {
                row: 0,
                text: "ok\x1b]52;c;ZXZpbA==\x07after".to_owned(),
            },
            TerminalGridRow {
                row: 1,
                text: "a\x1b]52;c;ZXZpbDI=\x1b\\b".to_owned(),
            },
        ],
    })
    .unwrap_or_else(|e| panic!("enc term: {e}"));
    let _ = send(&term_b);

    // First popped event MUST be ApprovalReady.
    assert!(matches!(poll(), Some(MobileEvent::ApprovalReady { .. })));

    let mut saw_clean_term = false;
    let mut delta_count = 0usize;
    while let Some(ev) = poll() {
        delta_count += 1;
        if let MobileEvent::TerminalGridPatch { rows, .. } = ev {
            assert_eq!(rows[0].text, "okafter");
            assert_eq!(rows[1].text, "ab");
            saw_clean_term = true;
        }
    }
    assert!(saw_clean_term);
    assert!(
        delta_count <= 64,
        "delta lane exceeded cap 64: {delta_count}"
    );

    srx_mobile_destroy(handle);

    // 3. Gateway route parity check.
    let gw = std::fs::read_to_string(repo_root().join("crates/srx-relay/src/gateway.rs"))
        .unwrap_or_else(|e| panic!("read gateway.rs: {e}"));
    for route in [
        "/api/v1/events/sse",
        "protocol",
        "/api/v1/files/list",
        "/api/v1/files/read",
        "/api/v1/media/blob",
        "/api/v1/approvals/device-check",
    ] {
        assert!(gw.contains(route), "gateway.rs missing route token {route}");
    }
}

#[test]
fn phase5_native_shells_wire_sse_v2_media_blob_and_lifecycle_hygiene() {
    let root = repo_root();
    let package_swift = std::fs::read_to_string(root.join("app/apple/Package.swift"))
        .unwrap_or_else(|e| panic!("read Package.swift: {e}"));
    for fw in ["PDFKit", "AVKit", "AVFoundation", "ImageIO"] {
        assert!(
            package_swift.contains(&format!(".linkedFramework(\"{fw}\")")),
            "Package.swift missing framework {fw}"
        );
    }

    let gradle = std::fs::read_to_string(root.join("app/android/app/build.gradle.kts"))
        .unwrap_or_else(|e| panic!("read build.gradle.kts: {e}"));
    for dep in [
        "io.coil-kt.coil3:coil-compose:3.0.4",
        "io.coil-kt.coil3:coil-svg:3.0.4",
        "io.coil-kt.coil3:coil-gif:3.0.4",
        "io.coil-kt.coil3:coil-network-okhttp:3.0.4",
        "androidx.media3:media3-exoplayer:1.5.1",
        "androidx.media3:media3-ui:1.5.1",
        "androidx.media3:media3-datasource-okhttp:1.5.1",
    ] {
        assert!(
            gradle.contains(dep),
            "build.gradle.kts missing pinned dependency {dep}"
        );
    }

    let gw_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Gateway.swift"))
            .unwrap_or_else(|e| panic!("read Gateway.swift: {e}"));
    let gw_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayClient.kt: {e}"));
    for (label, src) in [("Gateway.swift", &gw_swift), ("GatewayClient.kt", &gw_kt)] {
        for token in [
            "\"protocol\"",
            "\"v2\"",
            "Authorization",
            "Bearer ",
            "/api/v1/media/blob",
            "/api/v1/files/list",
            "/api/v1/files/read",
            "/api/v1/approvals/device-check",
        ] {
            assert!(src.contains(token), "{label} missing token {token}");
        }
    }
    assert!(
        !gw_kt.contains("requireMutable(") && !gw_kt.contains("requireWritable("),
        "GatewayClient.kt must unify write guards on ensureWritable()"
    );

    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    for token in [
        "ingestSseChunk",
        "wipeMediaTempFiles",
        "handleDeviceRevoked",
        "pauseActiveTerminalSocket",
        ".suspendNow",
        ".backgroundGrace",
    ] {
        assert!(
            store_swift.contains(token),
            "Store.swift missing lifecycle/SSE token {token}"
        );
    }

    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));
    assert!(
        !sharbh_kt.contains("Thread {"),
        "SharbhApp.kt must not spawn raw Thread instances"
    );
    for token in [
        "SrxMobileBridge.open()",
        "ModalNavigationDrawer",
        "Zone 0 Approval Beacon",
        "PreviewBrowserSheet",
        "MediaPreviewSheet",
        "PdfRenderer",
        "ExoPlayer",
        "AsyncImage",
        "BACKGROUND_GRACE",
        "SUSPEND_NOW",
    ] {
        assert!(
            sharbh_kt.contains(token),
            "SharbhApp.kt missing Phase 5 token {token}"
        );
    }

    let main_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/MainActivity.kt"),
    )
    .unwrap_or_else(|e| panic!("read MainActivity.kt: {e}"));
    for token in [
        "mediaTempStore.wipeAll()",
        "protocolV2 = true",
        "ingestSseChunk",
    ] {
        assert!(main_kt.contains(token), "MainActivity.kt missing {token}");
    }

    let bridge_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Bridge.swift"))
            .unwrap_or_else(|e| panic!("read Bridge.swift: {e}"));
    let bridge_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ffi/SrxMobileBridge.kt"),
    )
    .unwrap_or_else(|e| panic!("read SrxMobileBridge.kt: {e}"));
    for (label, src) in [
        ("Bridge.swift", &bridge_swift),
        ("SrxMobileBridge.kt", &bridge_kt),
    ] {
        for sym in [
            "ingestSseChunk",
            "applyTerminalGridPatch",
            "pollDecodedEvent",
            "SseChunkApplied",
        ] {
            assert!(src.contains(sym), "{label} missing tail codec {sym}");
        }
    }
}

#[test]
fn native_shells_surface_approval_thread_digest_and_risk_binding() {
    let root = repo_root();
    let models_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Models.swift"))
            .unwrap_or_else(|e| panic!("read Models.swift: {e}"));
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))
            .unwrap_or_else(|e| panic!("read Screens.swift: {e}"));
    let tests_swift = std::fs::read_to_string(
        root.join("app/apple/Tests/SrxMobileKitTests/SrxMobileKitTests.swift"),
    )
    .unwrap_or_else(|e| panic!("read SrxMobileKitTests.swift: {e}"));

    let models_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/Models.kt"),
    )
    .unwrap_or_else(|e| panic!("read Models.kt: {e}"));
    let app_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));
    let tests_kt = std::fs::read_to_string(
        root.join("app/android/app/src/test/kotlin/dev/sharbh/app/GatewayAndThemeTest.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayAndThemeTest.kt: {e}"));

    for (label, src) in [("Models.swift", &models_swift), ("Models.kt", &models_kt)] {
        for token in [
            "thread_id",
            "action_digest",
            "action_risk",
            "isNonReversible",
            "bindingSummary",
        ] {
            assert!(
                src.contains(token),
                "{label} missing approval binding token {token}"
            );
        }
    }
    for (label, src) in [("Screens.swift", &screens_swift), ("SharbhApp.kt", &app_kt)] {
        assert!(
            src.contains("bindingSummary"),
            "{label} missing bindingSummary render"
        );
        assert!(
            src.contains("NON-REVERSIBLE"),
            "{label} missing NON-REVERSIBLE badge render"
        );
    }
    assert!(
        tests_swift
            .contains("func testPendingApprovalRecordBindingDecodeAndNonReversibleSummary()"),
        "SrxMobileKitTests.swift missing approval binding test"
    );
    assert!(
        tests_kt.contains("fun pendingApprovalRecordBindingDecodeAndNonReversibleSummary()"),
        "GatewayAndThemeTest.kt missing approval binding test"
    );
}

#[test]
fn native_ui_wires_shell_tools_sheet_and_2x2_tv_wallboard() {
    let root = repo_root();
    let root_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/SharbhRootView.swift"))
            .unwrap_or_else(|e| panic!("read SharbhRootView.swift: {e}"));
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))
            .unwrap_or_else(|e| panic!("read Screens.swift: {e}"));
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let kt_gw = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayClient.kt: {e}"));
    let kt_ui = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));

    assert!(root_swift.contains("ShellToolsSheetView"));
    assert!(root_swift.contains("NormalizedTileGrid"));
    assert!(screens_swift.contains("struct ShellToolsSheetView"));
    assert!(screens_swift.contains("!store.client.tvKiosk"));
    assert!(screens_swift.contains("Restart Worker"));
    for token in [
        "refreshShellTools",
        "restartWorker",
        "openWorkspaceMedia",
        "invokePluginSlotAction",
        "!client.tvKiosk",
    ] {
        assert!(store_swift.contains(token), "Store.swift missing {token}");
    }

    for token in [
        "fetchBgTasksSummary",
        "fetchWorkerHealth",
        "restartWorker",
        "openWorkspaceMedia",
        "readWorkspaceFile",
        "invokePluginSlotAction",
    ] {
        assert!(kt_gw.contains(token), "GatewayClient.kt missing {token}");
    }
    for token in [
        "ShellToolsSheetScreen",
        "NormalizedTileGrid",
        "!client.tvKiosk",
        "Restart Worker",
    ] {
        assert!(kt_ui.contains(token), "SharbhApp.kt missing {token}");
    }
}

#[test]
fn mobile_appearance_dto_decodes_radius_fields_in_rust_postcard_order() {
    let root = repo_root();
    let swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Appearance.swift"))
            .unwrap_or_else(|e| panic!("read Appearance.swift: {e}"));
    let kotlin = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ffi/AppearanceBridge.kt"),
    )
    .unwrap_or_else(|e| panic!("read AppearanceBridge.kt: {e}"));

    let swift_needle = "fidelityU8: try decoder.readU8(),\n            cardRadiusPx: try decoder.readU16(),\n            controlRadiusPx: try decoder.readU16(),\n            innerRadiusPx: try decoder.readU16(),\n            badgeRadiusPx: try decoder.readU16(),\n            clampReason: try decoder.readOptionalString(),";
    assert!(
        swift.contains(swift_needle),
        "Appearance.swift must decode radius fields in exact Rust postcard order"
    );

    let kotlin_needle = "fidelityU8 = dec.readU8().toInt(),\n            cardRadiusPx = dec.readU16(),\n            controlRadiusPx = dec.readU16(),\n            innerRadiusPx = dec.readU16(),\n            badgeRadiusPx = dec.readU16(),\n            clampReason = dec.readOptionalString(),";
    assert!(
        kotlin.contains(kotlin_needle),
        "AppearanceBridge.kt must decode radius fields in exact Rust postcard order"
    );
}

#[test]
fn roam_postcard_tail_variants_and_mobile_surfaces_stay_aligned()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_mobile::{MobileEvent, MobileRequest, MobileResponse};
    let req_bytes = postcard::to_allocvec(&MobileRequest::RoamFrame {
        op: srx_proto::rpc_kind::CMD_ROAM_PLACE_LIST,
        payload_json: br#"{}"#.to_vec(),
    })?;
    let resp_bytes = postcard::to_allocvec(&MobileResponse::RoamFrameReply {
        op: srx_proto::rpc_kind::CMD_ROAM_PLACE_LIST,
        payload_json: br#"{"ok":true}"#.to_vec(),
    })?;
    let ev_delta = postcard::to_allocvec(&MobileEvent::RoamUpdated {
        place_count: 1,
        pending_inbox: 0,
    })?;
    let ev_ctrl = postcard::to_allocvec(&MobileEvent::RoamInboxRequestReady {
        request_id: "req-1".to_owned(),
        kind: 0,
    })?;
    assert!(req_bytes[0] > 0);
    assert!(resp_bytes[0] > 0);
    assert!(ev_delta[0] > 0);
    assert!(ev_ctrl[0] > ev_delta[0]);

    let root = repo_root();
    let h1 = std::fs::read(root.join("crates/srx-mobile/include/srx_mobile.h"))?;
    let h2 = std::fs::read(root.join("app/apple/Sources/CSrxMobile/include/srx_mobile.h"))?;
    assert_eq!(h1, h2, "srx_mobile.h copies must remain byte-identical");

    let swift_gw =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Gateway.swift"))?;
    let kt_gw = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )?;
    for needle in [
        "/api/v1/roam/places",
        "/api/v1/roam/inbox",
        "/api/v1/roam/invites",
        "/api/v1/roam/invites/revoke",
        "/api/v1/roam/invites/redeem",
        "/api/v1/roam/plugins",
        "/api/v1/roam/plugins/toggle",
        "/api/v1/roam/plugins/apply",
        "/api/v1/roam/steps",
        "/api/v1/roam/presence",
        "/api/v1/roam/docs",
        "/api/v1/roam/handoff",
        "/api/v1/roam/onboarding",
        "/api/v1/roam/canvas",
        "/api/v1/roam/search",
    ] {
        assert!(swift_gw.contains(needle), "Gateway.swift missing {needle}");
        assert!(kt_gw.contains(needle), "GatewayClient.kt missing {needle}");
    }
    for (label, src) in [
        ("Gateway.swift", swift_gw.as_str()),
        ("GatewayClient.kt", kt_gw.as_str()),
    ] {
        for needle in [
            "includeArchived",
            "includeConfigThings",
            "include_archived=1",
            "all=1",
            "roam_start_app",
            "roam_chat_mode_default",
            "roam_show_all_things",
            "roam_transcript_detail_level",
            "roam_text_zoom_pct",
            "roam_place_inherit_default",
            "roam_canvas_follow_enabled",
            "listRoamCanvasOps",
            "\"person\"",
        ] {
            assert!(src.contains(needle), "{label} missing Roam token {needle}");
        }
    }
    for (label, src, sigs) in [
        (
            "Gateway.swift",
            swift_gw.as_str(),
            [
                ("func revokeRoamInvite", "/api/v1/roam/invites/revoke"),
                ("func redeemRoamInvite", "/api/v1/roam/invites/redeem"),
                ("func createRoamInboxRequest", "/api/v1/roam/inbox/respond"),
                ("func handoffRoamSession", "/api/v1/roam/handoff"),
                ("func joinRoamPresence", "/api/v1/roam/presence"),
                ("func leaveRoamPresence", "/api/v1/roam/presence"),
                ("func markRoamRead", "/api/v1/roam/read-mark"),
                ("func createRoamPlace", "/api/v1/roam/places"),
                ("func archiveRoamPlace", "/api/v1/roam/places/archive"),
                ("func moveRoamPlace", "/api/v1/roam/places/move"),
                ("func setRoamRole", "/api/v1/roam/roles"),
                ("func upsertRoamThing", "/api/v1/roam/things"),
                ("func applyRoamPlugins", "/api/v1/roam/plugins/apply"),
                ("func syncRoamOnboarding", "/api/v1/roam/onboarding"),
                ("func canvasOp", "/api/v1/roam/canvas"),
            ],
        ),
        (
            "GatewayClient.kt",
            kt_gw.as_str(),
            [
                ("fun revokeRoamInvite", "/api/v1/roam/invites/revoke"),
                ("fun redeemRoamInvite", "/api/v1/roam/invites/redeem"),
                ("fun createRoamInboxRequest", "/api/v1/roam/inbox/respond"),
                ("fun handoffRoamSession", "/api/v1/roam/handoff"),
                ("fun joinRoamPresence", "/api/v1/roam/presence"),
                ("fun leaveRoamPresence", "/api/v1/roam/presence"),
                ("fun markRoamRead", "/api/v1/roam/read-mark"),
                ("fun createRoamPlace", "/api/v1/roam/places"),
                ("fun archiveRoamPlace", "/api/v1/roam/places/archive"),
                ("fun moveRoamPlace", "/api/v1/roam/places/move"),
                ("fun setRoamRole", "/api/v1/roam/roles"),
                ("fun upsertRoamThing", "/api/v1/roam/things"),
                ("fun applyRoamPlugins", "/api/v1/roam/plugins/apply"),
                ("fun syncRoamOnboarding", "/api/v1/roam/onboarding"),
                ("fun canvasOp", "/api/v1/roam/canvas"),
            ],
        ),
    ] {
        for (sig, route) in sigs {
            let start = src
                .find(sig)
                .unwrap_or_else(|| panic!("{label} missing {sig}"));
            let window = &src[start..src.len().min(start + 640)];
            let guard_pos = window
                .find("ensureWritable()")
                .unwrap_or_else(|| panic!("{label} {sig} missing ensureWritable()"));
            let route_pos = window
                .find(route)
                .unwrap_or_else(|| panic!("{label} {sig} missing route {route}"));
            assert!(
                guard_pos < route_pos,
                "{label} {sig} must call ensureWritable() before {route}"
            );
        }
    }
    Ok(())
}

#[test]
fn native_ui_wires_roam_plugins_and_inbox_with_tv_kiosk_guard()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))?;
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))?;
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )?;

    for token in [
        "roamPlugins",
        "roamPlaces",
        "roamInbox",
        "toggleRoamPlugin",
        "respondRoamInbox",
        "showArchivedRoamPlaces",
        "toggleShowArchivedRoamPlaces",
        "updateRoamSettings",
        "selectRoamPlace",
        "setRoamChatMode",
        "listRoamCanvasOps",
        "!client.tvKiosk",
    ] {
        assert!(
            store_swift.contains(token),
            "Store.swift missing Roam token {token}"
        );
    }
    let models_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Models.swift"))?;
    let models_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/Models.kt"),
    )?;
    assert!(
        models_swift.contains("RoamDocSummaryDto"),
        "Models.swift missing RoamDocSummaryDto"
    );
    assert!(
        models_kt.contains("RoamDocSummaryDto"),
        "Models.kt missing RoamDocSummaryDto"
    );
    assert!(
        !models_swift.contains("\"local-only\""),
        "Models.swift must use canonical disabled backup target"
    );
    assert!(
        !models_kt.contains("\"local-only\""),
        "Models.kt must use canonical disabled backup target"
    );
    assert!(
        models_swift.contains("copy.roamBackupTarget = baseline.roamBackupTarget"),
        "Models.swift must clamp roamBackupTarget to baseline for untrusted workspaces"
    );
    assert!(
        models_kt.contains("roamBackupTarget = roamBackupTarget,"),
        "Models.kt must clamp roamBackupTarget to baseline for untrusted workspaces"
    );
    assert!(
        !models_swift.contains("chatModeDefault: String = \"normal\""),
        "Models.swift must use canonical auto chat mode default"
    );
    assert!(
        !models_kt.contains("chatModeDefault: String = \"normal\""),
        "Models.kt must use canonical auto chat mode default"
    );
    assert!(
        sharbh_kt.contains("listRoamCanvasOps"),
        "SharbhApp.kt missing listRoamCanvasOps"
    );
    for token in [
        "store.roamPlugins",
        "store.toggleRoamPlugin",
        "store.applyRoamPlugins",
        "store.respondRoamInbox",
        "store.roamStepsInfo",
        "store.completeRoamOnboardingStep",
        "store.resetRoamOnboarding",
        "store.appendRoamCanvasNote",
        "showArchivedRoamPlaces",
        "toggleShowArchivedRoamPlaces",
        "All Docs",
        "roam.plugins",
        "roam.apps",
        "roam.places",
        "Roam Settings",
        "roamA2aEnabled",
        "roamWidgetsSandboxOnly",
        "roamBackupTarget",
        "!store.client.tvKiosk",
    ] {
        assert!(
            screens_swift.contains(token),
            "Screens.swift missing Roam token {token}"
        );
    }
    for token in [
        "client.fetchRoamPlugins()",
        "client.toggleRoamPlugin",
        "client.applyRoamPlugins",
        "client.respondRoamInbox",
        "client.fetchRoamStepsInfo",
        "client.syncRoamOnboarding",
        "client.canvasOp",
        "showArchivedPlaces",
        "roamShowAllThings",
        "roamTranscriptDetailLevel",
        "roamTextZoomPct",
        "roamPlaceInheritDefault",
        "roamCanvasFollowEnabled",
        "roamA2aEnabled",
        "roamWidgetsSandboxOnly",
        "roamBackupTarget",
        "All Docs",
        "roam.plugins",
        "roam.apps",
        "roam.places",
        "Dispatchers.IO",
        "!client.tvKiosk",
    ] {
        assert!(
            sharbh_kt.contains(token),
            "SharbhApp.kt missing Roam token {token}"
        );
    }
    Ok(())
}

#[test]
fn mobile_theme_picker_preserves_community_slugs_and_concentric_radii()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )?;
    let tests_kt = std::fs::read_to_string(
        root.join("app/android/app/src/test/kotlin/dev/sharbh/app/GatewayAndThemeTest.kt"),
    )?;
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))?;
    let tests_swift = std::fs::read_to_string(
        root.join("app/apple/Tests/SrxMobileKitTests/SrxMobileKitTests.swift"),
    )?;

    assert!(
        sharbh_kt.contains("nextSlug: String = appearance?.themeSlug ?: themeId.slug"),
        "SharbhApp.kt must preserve active community theme slugs when updating appearance"
    );
    assert!(
        sharbh_kt.contains("onThemeSlugChange(entry.slug)"),
        "SharbhApp.kt must pass raw entry.slug to keep all 40 community themes selectable"
    );
    assert!(
        sharbh_kt.contains("RoundedCornerShape(badgeCornerRadiusDp.dp)"),
        "SharbhApp.kt ThemePickerRow must use appearance badge radius"
    );
    assert!(
        !screens_swift.contains("Appearance (22 Schema v2 Themes)"),
        "Screens.swift must not keep stale 22-theme section header"
    );
    assert!(
        screens_swift.contains("Appearance (64 Built-In Themes)"),
        "Screens.swift PairScreen must advertise 64 built-in themes"
    );
    assert!(
        screens_swift.contains("CGFloat(store.appearance.badgeRadiusPx)"),
        "Screens.swift ThemePickerSheet must use appearance badge radius"
    );
    assert!(
        tests_swift.contains("XCTAssertEqual(SrxThemeId.allCases.count, 24)"),
        "SrxMobileKitTests.swift must assert 24 Vyuha themes"
    );
    assert!(
        tests_kt.contains("assertEquals(24, SrxThemeId.entries.size)"),
        "GatewayAndThemeTest.kt must assert 24 Vyuha themes"
    );
    Ok(())
}

#[test]
fn native_shells_guard_kiosk_restricted_identity_reads() {
    let root = repo_root();
    let swift_gw =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Gateway.swift"))
            .unwrap_or_else(|e| panic!("read Gateway.swift: {e}"));
    let kt_gw = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayClient.kt: {e}"));
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));

    for (label, src, sigs) in [
        (
            "Gateway.swift",
            swift_gw.as_str(),
            [
                ("func identityDevices", "/api/v1/identity/devices"),
                (
                    "func exportIdentityRecovery",
                    "/api/v1/identity/recovery/export",
                ),
                (
                    "func listIdentityFederation",
                    "/api/v1/identity/federation/list",
                ),
                ("func listIdentityProfiles", "/api/v1/identity/profiles"),
            ],
        ),
        (
            "GatewayClient.kt",
            kt_gw.as_str(),
            [
                ("fun identityDevices", "/api/v1/identity/devices"),
                (
                    "fun exportIdentityRecovery",
                    "/api/v1/identity/recovery/export",
                ),
                (
                    "fun listIdentityFederation",
                    "/api/v1/identity/federation/list",
                ),
                ("fun listIdentityProfiles", "/api/v1/identity/profiles"),
            ],
        ),
    ] {
        for (sig, route) in sigs {
            let start = src
                .find(sig)
                .unwrap_or_else(|| panic!("{label} missing {sig}"));
            let window = &src[start..src.len().min(start + 320)];
            let guard_pos = window
                .find("ensureWritable()")
                .unwrap_or_else(|| panic!("{label} {sig} missing ensureWritable() guard"));
            let route_pos = window
                .find(route)
                .unwrap_or_else(|| panic!("{label} {sig} missing route {route}"));
            assert!(
                guard_pos < route_pos,
                "{label} {sig} must call ensureWritable() before {route}"
            );
        }
    }

    let swift_refresh_start = store_swift
        .find("func refreshIdentity()")
        .unwrap_or_else(|| panic!("Store.swift missing refreshIdentity()"));
    let swift_refresh =
        &store_swift[swift_refresh_start..store_swift.len().min(swift_refresh_start + 900)];
    let swift_else = swift_refresh
        .find("} else {")
        .unwrap_or_else(|| panic!("Store.swift refreshIdentity() missing kiosk else branch"));
    assert!(
        swift_refresh[swift_else..].contains("identityDevices = []"),
        "Store.swift refreshIdentity() must clear identityDevices in kiosk mode"
    );
    assert!(
        swift_refresh[swift_else..].contains("identityRecoverySummary = nil"),
        "Store.swift refreshIdentity() must clear identityRecoverySummary in kiosk mode"
    );

    let kt_refresh_start = sharbh_kt
        .find("fun refreshIdentity()")
        .unwrap_or_else(|| panic!("SharbhApp.kt missing refreshIdentity()"));
    let kt_refresh = &sharbh_kt[kt_refresh_start..sharbh_kt.len().min(kt_refresh_start + 900)];
    let kt_else = kt_refresh
        .find("} else {")
        .unwrap_or_else(|| panic!("SharbhApp.kt refreshIdentity() missing kiosk else branch"));
    assert!(
        kt_refresh[kt_else..].contains("identityDevices = emptyList()"),
        "SharbhApp.kt refreshIdentity() must clear identityDevices in kiosk mode"
    );
    assert!(
        kt_refresh[kt_else..].contains("identityRecoverySummary = null"),
        "SharbhApp.kt refreshIdentity() must clear identityRecoverySummary in kiosk mode"
    );
}

#[test]
fn native_shells_guard_kiosk_restricted_roam_invite_reads() {
    let root = repo_root();
    let swift_gw =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Gateway.swift"))
            .unwrap_or_else(|e| panic!("read Gateway.swift: {e}"));
    let kt_gw = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )
    .unwrap_or_else(|e| panic!("read GatewayClient.kt: {e}"));
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))
            .unwrap_or_else(|e| panic!("read Store.swift: {e}"));
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));

    for (label, src, sig) in [
        ("Gateway.swift", swift_gw.as_str(), "func fetchRoamInvites"),
        ("GatewayClient.kt", kt_gw.as_str(), "fun fetchRoamInvites"),
    ] {
        let start = src
            .find(sig)
            .unwrap_or_else(|| panic!("{label} missing {sig}"));
        let window = &src[start..src.len().min(start + 240)];
        let guard_pos = window
            .find("ensureWritable()")
            .unwrap_or_else(|| panic!("{label} {sig} missing ensureWritable() guard"));
        let route_pos = window
            .find("/api/v1/roam/invites")
            .unwrap_or_else(|| panic!("{label} {sig} missing /api/v1/roam/invites"));
        assert!(
            guard_pos < route_pos,
            "{label} {sig} must call ensureWritable() before /api/v1/roam/invites"
        );
    }

    let swift_refresh_start = store_swift
        .find("public func refreshRoam()")
        .unwrap_or_else(|| panic!("Store.swift missing refreshRoam()"));
    let swift_refresh_tail = &store_swift[swift_refresh_start..];
    let swift_refresh_end = swift_refresh_tail
        .find("public func toggleRoamPlugin(")
        .unwrap_or_else(|| panic!("Store.swift missing toggleRoamPlugin("));
    let swift_refresh = &swift_refresh_tail[..swift_refresh_end];
    let swift_guard = swift_refresh
        .find("!client.tvKiosk")
        .unwrap_or_else(|| panic!("Store.swift refreshRoam() missing !client.tvKiosk guard"));
    let swift_fetch = swift_refresh
        .find("fetchRoamInvites()")
        .unwrap_or_else(|| panic!("Store.swift refreshRoam() missing fetchRoamInvites()"));
    assert!(
        swift_guard < swift_fetch,
        "Store.swift refreshRoam() must check !client.tvKiosk before fetchRoamInvites()"
    );
    assert!(
        swift_refresh.contains("roamInvites = []"),
        "Store.swift refreshRoam() must clear roamInvites in kiosk mode"
    );
    assert!(
        swift_refresh.contains("roamOnboarding = nil"),
        "Store.swift refreshRoam() must clear roamOnboarding in kiosk mode"
    );

    let swift_select_start = store_swift
        .find("public func selectRoamPlace(")
        .unwrap_or_else(|| panic!("Store.swift missing selectRoamPlace"));
    let swift_select =
        &store_swift[swift_select_start..store_swift.len().min(swift_select_start + 260)];
    assert!(
        swift_select.contains("listRoamCanvasOps("),
        "Store.swift selectRoamPlace must call kiosk-safe listRoamCanvasOps("
    );

    let kt_roam_start = sharbh_kt
        .find("fun RoamParitySheetScreen(")
        .unwrap_or_else(|| panic!("SharbhApp.kt missing RoamParitySheetScreen"));
    let kt_roam_tail = &sharbh_kt[kt_roam_start..];
    let kt_roam_end = kt_roam_tail
        .find("\n    Column(")
        .unwrap_or_else(|| panic!("SharbhApp.kt RoamParitySheetScreen missing Column("));
    let kt_roam = &kt_roam_tail[..kt_roam_end];
    let kt_guard = kt_roam.find("!client.tvKiosk").unwrap_or_else(|| {
        panic!("SharbhApp.kt RoamParitySheetScreen missing !client.tvKiosk guard")
    });
    let kt_fetch = kt_roam
        .find("fetchRoamInvites()")
        .unwrap_or_else(|| panic!("SharbhApp.kt RoamParitySheetScreen missing fetchRoamInvites()"));
    assert!(
        kt_guard < kt_fetch,
        "SharbhApp.kt RoamParitySheetScreen must check !client.tvKiosk before fetchRoamInvites()"
    );
    assert!(
        kt_roam.contains("invites = emptyList()"),
        "SharbhApp.kt RoamParitySheetScreen must clear invites in kiosk mode"
    );
    assert!(
        kt_roam.contains("onboarding = null"),
        "SharbhApp.kt RoamParitySheetScreen must clear onboarding in kiosk mode"
    );
}

#[test]
fn postcard_tail_discriminants_match_golden_wire_bytes() -> Result<(), Box<dyn std::error::Error>> {
    use srx_mobile::{
        MobileBgTasksSummary, MobileEvent, MobileMediaMeta, MobileRequest, MobileResponse,
        MobileWorkerHealth,
    };

    let req_cases: &[(u8, MobileRequest)] = &[
        (
            29,
            MobileRequest::SyncBgTasksSummary {
                summary: MobileBgTasksSummary::default(),
            },
        ),
        (30, MobileRequest::GetBgTasksSummary),
        (
            31,
            MobileRequest::SyncMediaMeta {
                meta: MobileMediaMeta::default(),
            },
        ),
        (32, MobileRequest::GetMediaMeta),
        (
            33,
            MobileRequest::SyncWorkerHealth {
                health: MobileWorkerHealth::default(),
            },
        ),
        (34, MobileRequest::GetWorkerHealth),
        (
            35,
            MobileRequest::SrsSummarySync {
                due_total: 0,
                shown_count: 0,
                lapsed_count: 0,
            },
        ),
        (36, MobileRequest::GetSrsSummary),
        (
            37,
            MobileRequest::RoamFrame {
                op: 0,
                payload_json: Vec::new(),
            },
        ),
        (
            38,
            MobileRequest::TerminalApplyReadV2 {
                resp: srx_proto::SessionReadV2Resp {
                    session_id: String::new(),
                    generation: 0,
                    next_seq: 0,
                    oldest_available_seq: 0,
                    truncated: false,
                    data_utf8: String::new(),
                    alive: false,
                    exit_code: None,
                },
            },
        ),
        (
            39,
            MobileRequest::SyncHostDiscovery {
                snapshot: srx_mobile::MobileHostDiscoverySnapshot::default(),
            },
        ),
        (40, MobileRequest::GetHostDiscovery),
    ];
    for (tag, req) in req_cases {
        let bytes = postcard::to_allocvec(req)?;
        assert_eq!(
            bytes.first().copied(),
            Some(*tag),
            "MobileRequest tag {tag}"
        );
    }

    let resp_cases: &[(u8, MobileResponse)] = &[
        (
            23,
            MobileResponse::BgTasksSummaryState {
                summary: MobileBgTasksSummary::default(),
            },
        ),
        (24, MobileResponse::MediaMetaState { meta: None }),
        (
            25,
            MobileResponse::WorkerHealthState {
                health: MobileWorkerHealth::default(),
            },
        ),
        (
            26,
            MobileResponse::SrsSummaryState {
                due_total: 0,
                shown_count: 0,
                lapsed_count: 0,
            },
        ),
        (
            27,
            MobileResponse::RoamFrameReply {
                op: 0,
                payload_json: Vec::new(),
            },
        ),
        (
            28,
            MobileResponse::TerminalReadV2State {
                update: String::new(),
                generation: None,
                next_seq: 0,
                speculative_utf8: String::new(),
                confirmed_utf8: String::new(),
                ctrl_latched: false,
                alt_latched: false,
                meta_latched: false,
            },
        ),
    ];
    for (tag, resp) in resp_cases {
        let bytes = postcard::to_allocvec(resp)?;
        assert_eq!(
            bytes.first().copied(),
            Some(*tag),
            "MobileResponse tag {tag}"
        );
    }

    let ev_cases: &[(u8, MobileEvent)] = &[
        (
            5,
            MobileEvent::QuotaRevisionChanged {
                revision: 0,
                alert_active: false,
            },
        ),
        (
            6,
            MobileEvent::SessionDeltaBatch {
                session_id: [0u8; 16],
                seq: 0,
                ops_json: Vec::new(),
            },
        ),
        (
            9,
            MobileEvent::BgTasksUpdated {
                active_count: 0,
                failed_count: 0,
            },
        ),
        (
            10,
            MobileEvent::WorkerHealthChanged {
                state: String::new(),
                crash_trips: 0,
            },
        ),
        (11, MobileEvent::SrsDueUpdated { due_total: 0 }),
        (
            12,
            MobileEvent::RoamUpdated {
                place_count: 0,
                pending_inbox: 0,
            },
        ),
        (
            13,
            MobileEvent::RoamInboxRequestReady {
                request_id: String::new(),
                kind: 0,
            },
        ),
        (
            14,
            MobileEvent::HostDiscoveryEpochChanged {
                discovery_epoch: 0,
                account_count: 0,
            },
        ),
    ];
    for (tag, ev) in ev_cases {
        let bytes = postcard::to_allocvec(ev)?;
        assert_eq!(bytes.first().copied(), Some(*tag), "MobileEvent tag {tag}");
    }
    Ok(())
}

#[test]
fn native_shells_use_unique_roam_ids_guard_archived_moves_and_badge_invites()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let models_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Models.swift"))?;
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))?;
    let models_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/Models.kt"),
    )?;
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )?;

    assert!(!screens_swift.contains(r"place-ios-\(store.roamPlaces.count + 1)"));
    assert!(!sharbh_kt.contains("place-and-${places.size + 1}"));

    for (name, src) in [("Models.swift", &models_swift), ("Models.kt", &models_kt)] {
        for token in ["expires_ns", "revoked_ns", "statusBadge", "isRedeemable"] {
            assert!(src.contains(token), "{name} missing {token}");
        }
    }

    assert!(screens_swift.contains("if !place.archived"));
    assert!(screens_swift.contains("if inv.isRedeemable(nowNs: nowNs)"));
    assert!(screens_swift.contains("if !inv.isRevoked"));
    assert!(
        screens_swift
            .contains("let t = inboxTitle.trimmingCharacters(in: .whitespacesAndNewlines)")
    );
    assert!(!screens_swift.contains(r"widget-ios-\(Int(Date().timeIntervalSince1970))"));
    assert!(
        screens_swift
            .contains("let s = handoffSummary.trimmingCharacters(in: .whitespacesAndNewlines)")
    );
    assert!(
        screens_swift
            .contains("let note = canvasNote.trimmingCharacters(in: .whitespacesAndNewlines)")
    );
    assert!(
        screens_swift
            .contains("let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)")
    );

    assert!(sharbh_kt.contains("if (!p.archived)"));
    assert!(sharbh_kt.contains("if (inv.isRedeemable(nowNs))"));
    assert!(sharbh_kt.contains("if (inv.revokedNs == null)"));

    Ok(())
}

#[test]
fn native_shells_wire_host_discovery_routes_postcard_tags_and_kiosk_guards()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_mobile::{MobileEvent, MobileRequest, MobileResponse};

    let root = repo_root();
    let gw_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Gateway.swift"))?;
    let gw_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/net/GatewayClient.kt"),
    )?;
    let bridge_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Bridge.swift"))?;
    let bridge_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ffi/SrxMobileBridge.kt"),
    )?;
    let store_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileKit/Store.swift"))?;
    let screens_swift =
        std::fs::read_to_string(root.join("app/apple/Sources/SrxMobileUI/Screens.swift"))?;
    let main_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/MainActivity.kt"),
    )?;
    let sharbh_kt = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )?;

    for (label, src, sig, route) in [
        (
            "Gateway.swift",
            &gw_swift,
            "func fetchHostDiscoveryStatus()",
            "/api/v1/host-discovery/status",
        ),
        (
            "Gateway.swift",
            &gw_swift,
            "func rescanHostDiscovery()",
            "/api/v1/host-discovery/rescan",
        ),
        (
            "Gateway.swift",
            &gw_swift,
            "func explainConfig(",
            "/api/v1/config/explain",
        ),
        (
            "Gateway.swift",
            &gw_swift,
            "func fetchHostUsageRollup()",
            "/api/v1/host-discovery/usage",
        ),
        (
            "Gateway.swift",
            &gw_swift,
            "func rescanHostUsageRollup()",
            "/api/v1/host-discovery/usage/rescan",
        ),
        (
            "GatewayClient.kt",
            &gw_kt,
            "fun fetchHostDiscoveryStatus()",
            "/api/v1/host-discovery/status",
        ),
        (
            "GatewayClient.kt",
            &gw_kt,
            "fun rescanHostDiscovery()",
            "/api/v1/host-discovery/rescan",
        ),
        (
            "GatewayClient.kt",
            &gw_kt,
            "fun explainConfig(",
            "/api/v1/config/explain",
        ),
        (
            "GatewayClient.kt",
            &gw_kt,
            "fun fetchHostUsageRollup()",
            "/api/v1/host-discovery/usage",
        ),
        (
            "GatewayClient.kt",
            &gw_kt,
            "fun rescanHostUsageRollup()",
            "/api/v1/host-discovery/usage/rescan",
        ),
    ] {
        let start = src
            .find(sig)
            .ok_or_else(|| format!("{label} missing {sig}"))?;
        let window = &src[start..src.len().min(start + 512)];
        let guard_pos = window
            .find("ensureWritable()")
            .ok_or_else(|| format!("{label} {sig} missing ensureWritable()"))?;
        let route_pos = window
            .find(route)
            .ok_or_else(|| format!("{label} {sig} missing {route}"))?;
        assert!(
            guard_pos < route_pos,
            "{label} {sig} must call ensureWritable() before {route}"
        );
    }

    let req_sync_tag = postcard::to_allocvec(&MobileRequest::SyncHostDiscovery {
        snapshot: srx_mobile::MobileHostDiscoverySnapshot::default(),
    })?[0];
    let req_get_tag = postcard::to_allocvec(&MobileRequest::GetHostDiscovery)?[0];
    let resp_upd_tag = postcard::to_allocvec(&MobileResponse::HostDiscoveryUpdated {
        discovery_epoch: 0,
        account_count: 0,
    })?[0];
    let resp_state_tag = postcard::to_allocvec(&MobileResponse::HostDiscoveryState {
        snapshot: srx_mobile::MobileHostDiscoverySnapshot::default(),
    })?[0];
    let ev_tag = postcard::to_allocvec(&MobileEvent::HostDiscoveryEpochChanged {
        discovery_epoch: 0,
        account_count: 0,
    })?[0];
    assert_eq!(
        (
            req_sync_tag,
            req_get_tag,
            resp_upd_tag,
            resp_state_tag,
            ev_tag
        ),
        (39, 40, 29, 30, 14)
    );

    for token in [
        "reqSyncHostDiscovery: UInt64 = 39",
        "reqGetHostDiscovery: UInt64 = 40",
        "respHostDiscoveryUpdated: UInt64 = 29",
        "respHostDiscoveryState: UInt64 = 30",
        "evHostDiscoveryEpochChanged: UInt64 = 14",
    ] {
        assert!(bridge_swift.contains(token), "Bridge.swift missing {token}");
    }
    for token in [
        "REQ_SYNC_HOST_DISCOVERY: ULong = 39UL",
        "REQ_GET_HOST_DISCOVERY: ULong = 40UL",
        "RESP_HOST_DISCOVERY_UPDATED: ULong = 29UL",
        "RESP_HOST_DISCOVERY_STATE: ULong = 30UL",
        "EV_HOST_DISCOVERY_EPOCH_CHANGED: ULong = 14UL",
    ] {
        assert!(
            bridge_kt.contains(token),
            "SrxMobileBridge.kt missing {token}"
        );
    }

    assert!(store_swift.contains("guard !client.tvKiosk else {"));
    assert!(store_swift.contains("hostDiscovery = nil"));
    assert!(store_swift.contains("hostUsageRollup = nil"));
    assert!(store_swift.contains("shouldRefreshUsageRollupForSseEvent"));
    assert!(store_swift.contains("\"host_usage_rollup.updated\""));
    assert!(store_swift.contains("case .hostDiscoveryEpochChanged:"));
    assert!(screens_swift.contains("if !store.client.tvKiosk, let hd = store.hostDiscovery"));
    assert!(screens_swift.contains("if !store.client.tvKiosk, let ur = store.hostUsageRollup"));
    assert!(gw_kt.contains("shouldRefreshUsageRollupForSseEvent"));
    assert!(main_kt.contains("shouldRefreshUsageRollupForSseEvent"));
    assert!(main_kt.contains("is MobileEvent.HostDiscoveryEpochChanged"));
    assert!(main_kt.contains("if (!client.tvKiosk)"));
    assert!(sharbh_kt.contains("val hd = if (client.tvKiosk) null else hostDiscovery"));
    assert!(sharbh_kt.contains("val ur = if (client.tvKiosk) null else hostUsageRollup"));

    Ok(())
}
