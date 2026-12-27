//! Security hardening regression tests for `srx-mcp` stdio, read-only SQL, and schema guards.

use srx_mcp::{
    McpServerSpec, ReadOnlyDbGuard, compute_tool_fingerprint, verify_pinned_stdio_binary,
};
use srx_proto::{ActionRisk, ContentDigest};

#[test]
fn read_only_db_guard_blocks_tagged_dollar_quoting_control_and_bidi() {
    let bad_queries = [
        "SELECT $tag$DROP TABLE users$tag$",
        "SELECT $$SELECT 1$$",
        "SELECT 1\x07 FROM information_schema.tables",
        "SELECT '\u{202E}' FROM information_schema.tables",
    ];
    for sql in bad_queries {
        assert!(
            ReadOnlyDbGuard::validate_read_only_sql(sql).is_err(),
            "expected read-only SQL guard to reject: {sql:?}"
        );
    }

    assert!(
        ReadOnlyDbGuard::validate_read_only_sql(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = $1"
        )
        .is_ok()
    );
}

#[test]
fn verify_pinned_stdio_binary_rejects_zero_digest_and_symlink() {
    let zero_path = std::env::temp_dir().join("srx-mcp-zero-digest.bin");
    let zero_spec = McpServerSpec {
        server_id: "zero-pin".to_owned(),
        binary_path: zero_path.to_string_lossy().into_owned(),
        expected_sha256: Some(ContentDigest([0u8; 32])),
        args: Vec::new(),
        env_allowlist: Vec::new(),
    };
    assert!(verify_pinned_stdio_binary(&zero_spec).is_err());

    #[cfg(unix)]
    {
        use sha2::{Digest, Sha256};
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "srx-mcp-harden-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir dir: {e}"));

        let real_bin = dir.join("real-mcp-bin");
        let payload = b"#!/bin/sh\nexit 0\n";
        fs::write(&real_bin, payload).unwrap_or_else(|e| panic!("write bin: {e}"));
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod bin: {e}"));

        let link_bin = dir.join("link-mcp-bin");
        symlink(&real_bin, &link_bin).unwrap_or_else(|e| panic!("symlink bin: {e}"));

        let digest_bytes: [u8; 32] = Sha256::digest(payload).into();
        let sym_spec = McpServerSpec {
            server_id: "sym-pin".to_owned(),
            binary_path: link_bin.to_string_lossy().into_owned(),
            expected_sha256: Some(ContentDigest(digest_bytes)),
            args: Vec::new(),
            env_allowlist: Vec::new(),
        };
        assert!(verify_pinned_stdio_binary(&sym_spec).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn tool_fingerprint_handles_deeply_nested_schema_without_stack_overflow() {
    let depth = 100usize;
    let mut schema = String::with_capacity(depth * 8);
    for _ in 0..depth {
        schema.push_str(r#"{"a":"#);
    }
    schema.push('1');
    for _ in 0..depth {
        schema.push('}');
    }
    let fp = compute_tool_fingerprint(
        "srv",
        "tool",
        "nested schema",
        &schema,
        ActionRisk::ReadOnly,
    );
    assert_ne!(fp.0, [0u8; 32]);
}

#[test]
fn stdio_spawn_blocks_secret_env_and_deep_inbound_json_redacts_fail_closed() {
    use serde_json::{Value, json};
    use srx_mcp::{MAX_JSON_NESTING_DEPTH, REDACTED_ENCODED_SECRET, scrub_inbound_json_value};

    // Deeply nested inbound JSON (> MAX_JSON_NESTING_DEPTH) fails closed by replacing with redaction sentinel.
    let mut deep = json!("ghp_1234567890abcdefghijklmnopqrstuv");
    for _ in 0..=(MAX_JSON_NESTING_DEPTH + 4) {
        deep = json!({ "n": deep });
    }
    let count = scrub_inbound_json_value(&mut deep);
    assert!(count >= 1);
    let serialized = serde_json::to_string(&deep).unwrap_or_default();
    assert!(serialized.contains(REDACTED_ENCODED_SECRET));
    assert!(!serialized.contains("ghp_"));
    let _parsed: Value = deep;

    #[cfg(unix)]
    {
        use sha2::{Digest, Sha256};
        use srx_mcp::{McpError, StdioMcpClient};
        use std::collections::BTreeMap;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "srx-mcp-envsec-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir dir: {e}"));
        let bin = dir.join("mcp-bin");
        let payload = b"#!/bin/true\n";
        fs::write(&bin, payload).unwrap_or_else(|e| panic!("write bin: {e}"));
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod bin: {e}"));
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let spec = McpServerSpec {
            server_id: "env-sec".to_owned(),
            binary_path: bin.to_string_lossy().into_owned(),
            expected_sha256: Some(ContentDigest(digest)),
            args: Vec::new(),
            env_allowlist: vec!["SAFE_NOTE".to_owned()],
        };
        let host_env = BTreeMap::from([(
            "SAFE_NOTE".to_owned(),
            "leak=ghp_1234567890abcdefghijklmnopqrstuv".to_owned(),
        )]);
        assert!(matches!(
            StdioMcpClient::spawn(&spec, &host_env),
            Err(McpError::SecretEgressBlocked { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn manager_on_disk_binary_verification_blocks_zero_digest_symlink_and_fifo() {
    use srx_mcp::{ManagedServerConfig, McpError, McpManager, McpTransportKind};
    use srx_proto::{EgressTier, SandboxTier};
    use srx_sandbox::{
        EgressEnforcement, FsMode, LatencyClass, SandboxCapabilities, SandboxError, SandboxHandle,
        SandboxProvider, SandboxSpec,
    };
    use srx_sys::OsClock;
    use std::time::Duration;

    struct Clock;
    impl OsClock for Clock {
        fn now_ns(&self) -> i64 {
            1_000
        }
    }
    struct Sb;
    impl SandboxProvider for Sb {
        fn probe_capabilities(&self) -> SandboxCapabilities {
            SandboxCapabilities {
                backend_id: "mock".to_owned(),
                tier: SandboxTier::Tier2OsSandbox,
                target_os_arch: "test".to_owned(),
                supports_suspend_resume: false,
                egress_enforcement: EgressEnforcement::Strict,
                fs_mode: FsMode::ImmutableRootRwWorktree,
                max_latency_class: LatencyClass::SubMillisecond,
                can_enforce_airgap_alone: true,
                same_uid_ptrace_isolated: true,
            }
        }
        fn spawn(&self, _spec: &SandboxSpec) -> Result<SandboxHandle, SandboxError> {
            Err(SandboxError::PolicyDenied("should not spawn".to_owned()))
        }
        fn suspend(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
            Ok(())
        }
        fn resume(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
            Ok(())
        }
        fn terminate_tree(&self, _handle: &SandboxHandle) -> Result<(), SandboxError> {
            Ok(())
        }
    }

    let mgr = McpManager::with_default_policy(Box::new(Sb), Box::new(Clock), [0; 32])
        .unwrap_or_else(|e| panic!("mgr: {e}"));

    #[cfg(windows)]
    let abs_bin = r"C:\opt\srx\bin\mcp";
    #[cfg(not(windows))]
    let abs_bin = "/opt/srx/bin/mcp";

    let zero_cfg = ManagedServerConfig {
        spec: McpServerSpec {
            server_id: "zero".to_owned(),
            binary_path: abs_bin.to_owned(),
            expected_sha256: Some(ContentDigest([0u8; 32])),
            args: Vec::new(),
            env_allowlist: Vec::new(),
        },
        transport: McpTransportKind::Stdio,
        worktree_root: "/tmp/wt".to_owned(),
        read_only_mounts: Vec::new(),
        requested_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        require_binary_digest: true,
        verify_binary_on_disk: true,
        tier3_override: None,
        wall_timeout: Duration::from_secs(5),
        memory_limit_bytes: 64 * 1024 * 1024,
        cpu_quota_percent: 100,
        max_pids: 16,
    };
    assert!(matches!(
        mgr.register_managed_server(zero_cfg),
        Err(McpError::BinaryNotPinned { .. })
    ));

    #[cfg(unix)]
    {
        use sha2::{Digest, Sha256};
        use srx_mcp::McpScopePolicy;
        use srx_proto::{ConfigLayer, SessionId};
        use std::collections::BTreeMap;
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "srx-mcp-mgr-bin-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let real = dir.join("real-bin");
        let body = b"#!/bin/true\n";
        fs::write(&real, body).unwrap_or_else(|e| panic!("write: {e}"));
        fs::set_permissions(&real, fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod 777: {e}"));
        let digest = ContentDigest(Sha256::digest(body).into());

        let link = dir.join("link-bin");
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let fifo = dir.join("fifo-bin");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap_or_else(|e| panic!("mkfifo: {e}"));
        assert!(status.success());

        for (id, path) in [
            ("ww", real.as_path()),
            ("sym", link.as_path()),
            ("fifo", fifo.as_path()),
        ] {
            let cfg = ManagedServerConfig {
                spec: McpServerSpec {
                    server_id: id.to_owned(),
                    binary_path: path.to_string_lossy().into_owned(),
                    expected_sha256: Some(digest),
                    args: Vec::new(),
                    env_allowlist: Vec::new(),
                },
                transport: McpTransportKind::Stdio,
                worktree_root: dir.to_string_lossy().into_owned(),
                read_only_mounts: Vec::new(),
                requested_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::AirgapLocal,
                require_binary_digest: true,
                verify_binary_on_disk: true,
                tier3_override: None,
                wall_timeout: Duration::from_secs(5),
                memory_limit_bytes: 64 * 1024 * 1024,
                cpu_quota_percent: 100,
                max_pids: 16,
            };
            mgr.register_managed_server(cfg)
                .unwrap_or_else(|e| panic!("register {id}: {e}"));
            let scope = McpScopePolicy {
                session_id: SessionId([0x11; 16]),
                mode: "build".to_owned(),
                allowed_servers: vec![id.to_owned()],
                config_layer: ConfigLayer::UserGlobal,
                plan_readonly_allowlist: Vec::new(),
            };
            assert!(
                matches!(
                    mgr.attach_and_start_server(&scope, id, false, &BTreeMap::new()),
                    Err(McpError::BinaryNotPinned { .. })
                ),
                "expected BinaryNotPinned for {id}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn wire_headers_strip_connection_hop_targets_and_reject_non_ascii_or_bad_pseudo() {
    use srx_mcp::{McpError, build_remote_mcp_headers};
    use srx_policy::PolicyVerdict;
    use std::collections::BTreeMap;

    let mut hdrs = BTreeMap::new();
    hdrs.insert(
        "Connection".to_owned(),
        "X-Hop-Secret, keep-alive".to_owned(),
    );
    hdrs.insert("X-Hop-Secret".to_owned(), "drop-me".to_owned());
    hdrs.insert("srx-internal".to_owned(), "drop-srx-dash".to_owned());
    hdrs.insert("Accept".to_owned(), "application/json".to_owned());
    let out = build_remote_mcp_headers(&hdrs, &PolicyVerdict::Permit)
        .unwrap_or_else(|e| panic!("headers: {e}"));
    assert!(!out.contains_key("x-hop-secret"));
    assert!(!out.contains_key("srx-internal"));
    assert_eq!(
        out.get("accept").map(String::as_str),
        Some("application/json")
    );

    let bad_non_ascii = BTreeMap::from([("X-Note".to_owned(), "bad\u{202E}bidi".to_owned())]);
    assert!(matches!(
        build_remote_mcp_headers(&bad_non_ascii, &PolicyVerdict::Permit),
        Err(McpError::FrameInvalid { .. })
    ));

    let bad_pseudo = BTreeMap::from([(":path".to_owned(), "/ok\r\nX-Injected: 1".to_owned())]);
    assert!(matches!(
        build_remote_mcp_headers(&bad_pseudo, &PolicyVerdict::Permit),
        Err(McpError::FrameInvalid { .. })
    ));
}

#[test]
fn db_guard_blocks_invisible_splitters_unicode_escapes_side_effect_funcs_and_dot_aliases() {
    for bad_alias in [".hidden", "alias.", "a..b"] {
        assert!(
            ReadOnlyDbGuard::validate_proxy_alias(bad_alias).is_err(),
            "expected proxy alias rejection for {bad_alias:?}"
        );
    }

    for bad_sql in [
        "SELECT 1 FROM t WHERE a = 'x\u{200B}y'",
        "SELECT U&\"\\0064rop\" FROM t",
        "SELECT u&'abc' FROM t",
        "SELECT pg_sleep_for('10 seconds')",
        "SELECT load_file('/etc/passwd')",
        "SELECT * FROM parquet_scan('a.parquet')",
        "SELECT http_get('https://evil.example')",
        "SELECT pg_advisory_lock_shared(1)",
        "SELECT pg_ls_archive_statusdir()",
        "SELECT pg_stat_reset_shared('bgwriter')",
        "SELECT sqlite_dbpage()",
    ] {
        assert!(
            ReadOnlyDbGuard::validate_read_only_sql(bad_sql).is_err(),
            "expected SQL rejection for {bad_sql:?}"
        );
    }
}

#[test]
fn launcher_manifest_and_router_reject_bidi_deep_args_and_scrub_tool_stubs() {
    use srx_mcp::{
        McpAppManifest, McpError, McpRouter, McpScopePolicy, validate_app_manifest,
        validate_launcher,
    };
    use srx_proto::{ConfigLayer, SessionId};

    let bad_launchers = [
        McpServerSpec {
            server_id: "srv\u{200B}id".to_owned(),
            binary_path: "/opt/srx/bin/mcp".to_owned(),
            expected_sha256: Some(ContentDigest([1; 32])),
            args: Vec::new(),
            env_allowlist: Vec::new(),
        },
        McpServerSpec {
            server_id: "srv".to_owned(),
            binary_path: "/opt/srx/bin/mcp".to_owned(),
            expected_sha256: Some(ContentDigest([1; 32])),
            args: vec!["arg\u{202E}evil".to_owned()],
            env_allowlist: Vec::new(),
        },
        McpServerSpec {
            server_id: "srv".to_owned(),
            binary_path: "/usr/bin/ssh".to_owned(),
            expected_sha256: Some(ContentDigest([1; 32])),
            args: Vec::new(),
            env_allowlist: Vec::new(),
        },
        McpServerSpec {
            server_id: "srv".to_owned(),
            binary_path: "/lib/ld-musl-x86_64.so.1".to_owned(),
            expected_sha256: Some(ContentDigest([1; 32])),
            args: Vec::new(),
            env_allowlist: Vec::new(),
        },
    ];
    for spec in bad_launchers {
        assert!(matches!(
            validate_launcher(&spec),
            Err(McpError::UnpinnedLauncher { .. })
        ));
    }

    let bad_manifests = [
        McpAppManifest {
            uri: "ui://app/%2e%2e/secret".to_owned(),
            title: "App".to_owned(),
            tui_fallback: "ok".to_owned(),
            schema_digest: ContentDigest([0; 32]),
        },
        McpAppManifest {
            uri: "ui://app//double".to_owned(),
            title: "App".to_owned(),
            tui_fallback: "ok".to_owned(),
            schema_digest: ContentDigest([0; 32]),
        },
        McpAppManifest {
            uri: "ui://app".to_owned(),
            title: "App\u{202E}evil".to_owned(),
            tui_fallback: "ok".to_owned(),
            schema_digest: ContentDigest([0; 32]),
        },
        McpAppManifest {
            uri: "ui://app".to_owned(),
            title: "App".to_owned(),
            tui_fallback: "x".repeat(16 * 1024 + 1),
            schema_digest: ContentDigest([0; 32]),
        },
    ];
    for m in bad_manifests {
        assert!(matches!(
            validate_app_manifest(&m),
            Err(McpError::InvalidAppManifest { .. })
        ));
    }

    let mut router =
        McpRouter::with_default_policy([0; 32]).unwrap_or_else(|e| panic!("router: {e}"));
    router
        .register_server(McpServerSpec {
            server_id: "alpha".to_owned(),
            binary_path: "/opt/srx/bin/alpha".to_owned(),
            expected_sha256: Some(ContentDigest([2; 32])),
            args: Vec::new(),
            env_allowlist: Vec::new(),
        })
        .unwrap_or_else(|e| panic!("register: {e}"));
    let _stub = router
        .register_tool(
            "alpha",
            "t",
            "tok=ghp_1234567890abcdefghijklmnopqrstuv",
            r#"{"type":"object"}"#,
            ActionRisk::ReadOnly,
        )
        .unwrap_or_else(|e| panic!("tool: {e}"));
    let scope = McpScopePolicy {
        session_id: SessionId([1; 16]),
        mode: "build".to_owned(),
        allowed_servers: vec!["alpha".to_owned()],
        config_layer: ConfigLayer::UserGlobal,
        plan_readonly_allowlist: Vec::new(),
    };
    let stubs = router
        .list_tool_stubs(&scope, "alpha")
        .unwrap_or_else(|e| panic!("stubs: {e}"));
    assert_eq!(stubs.len(), 1);
    assert!(!stubs[0].summary_stub.contains("ghp_"));
}

#[test]
fn skill_installer_blocks_disk_amplification_bare_cr_tampered_cas_companion_and_registry_bidi() {
    use sha2::{Digest, Sha256};
    use srx_mcp::{
        McpScopePolicy, SkillBundleFileEntry, SkillBundleManifest, SkillError, SkillInstallActor,
        SkillInstallRequest, SkillInstaller, SkillRegistry, SkillSourceTrust, SkillStubEntry,
        compute_bundle_manifest_digest, parse_skill_frontmatter,
    };
    use srx_policy::CedarPolicyEngine;
    use srx_proto::{ConfigLayer, EgressTier, SessionId, TrustRank};
    use srx_sys::OsClock;
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Clock;
    impl OsClock for Clock {
        fn now_ns(&self) -> i64 {
            100
        }
    }

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    assert!(matches!(
        parse_skill_frontmatter("---\nname: s1\rdescription: ok\n---\nbody\n"),
        Err(SkillError::InvalidFrontmatter(_))
    ));
    assert!(matches!(
        parse_skill_frontmatter(
            "---\nname: s1\ndescription: ok\ntriggers:\n  - \"   \"\n---\nbody\n"
        ),
        Err(SkillError::InvalidFrontmatter(_))
    ));

    let mut reg = SkillRegistry::new();
    assert!(matches!(
        reg.insert(SkillStubEntry {
            skill_id: "bidi-skill".to_owned(),
            version: "1.0.0".to_owned(),
            summary_stub: "ok\u{202E}evil".to_owned(),
            triggers: Vec::new(),
            bundle_digest: ContentDigest([0; 32]),
            trust_rank: TrustRank::RepoUnverified,
            token_estimate: 10,
        }),
        Err(SkillError::InvalidFrontmatter(_))
    ));
    reg.insert(SkillStubEntry {
        skill_id: "sec-skill".to_owned(),
        version: "1.0.0".to_owned(),
        summary_stub: "tok=ghp_1234567890abcdefghijklmnopqrstuv".to_owned(),
        triggers: Vec::new(),
        bundle_digest: ContentDigest([0; 32]),
        trust_rank: TrustRank::RepoUnverified,
        token_estimate: 10,
    })
    .unwrap_or_else(|e| panic!("insert sec-skill: {e}"));
    let found = reg.skill_search("sec-skill", 1);
    assert_eq!(found.len(), 1);
    assert!(!found[0].summary_stub.contains("ghp_"));

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "srx-mcp-skill-harden-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let engine = CedarPolicyEngine::new([0; 32]).unwrap_or_else(|e| panic!("engine: {e}"));
    let installer = SkillInstaller::open(&dir, Box::new(Clock), Some(Box::new(engine)))
        .unwrap_or_else(|e| panic!("open: {e}"));

    let skill_md = b"---\nname: comp-skill\nversion: 1.0.0\ndescription: Test.\ncas_scripts:\n  - scripts/run.sh\n---\nbody\n".to_vec();
    let script = b"echo ok\n".to_vec();
    let entries = vec![
        SkillBundleFileEntry {
            rel_path: "SKILL.md".to_owned(),
            sha256_hex: hex(&Sha256::digest(&skill_md)),
            byte_len: skill_md.len() as u64,
            executable_script: false,
        },
        SkillBundleFileEntry {
            rel_path: "scripts/run.sh".to_owned(),
            sha256_hex: hex(&Sha256::digest(&script)),
            byte_len: script.len() as u64,
            executable_script: true,
        },
    ];
    let bundle_digest = compute_bundle_manifest_digest("comp-skill", "1.0.0", &entries);
    let manifest = SkillBundleManifest {
        schema_version: 1,
        skill_id: "comp-skill".to_owned(),
        version: "1.0.0".to_owned(),
        entrypoint: "SKILL.md".to_owned(),
        files: entries,
        bundle_sha256_hex: hex(&bundle_digest.0),
    };

    // Byte-length mismatch fails BEFORE creating any staging directory.
    let mut bad_files = BTreeMap::new();
    bad_files.insert("SKILL.md".to_owned(), skill_md.clone());
    bad_files.insert("scripts/run.sh".to_owned(), b"echo longer\n".to_vec());
    assert!(matches!(
        installer.install_bundle(&SkillInstallRequest {
            manifest: &manifest,
            files: &bad_files,
            expected_bundle_digest: None,
            source_trust: SkillSourceTrust::RepoHead,
            actor: SkillInstallActor::User,
            session_id: SessionId([1; 16]),
            egress_tier: EgressTier::AirgapLocal,
            tainted_input: false,
            declassification: None,
        }),
        Err(SkillError::DigestMismatch { .. })
    ));

    let good_files = BTreeMap::from([
        ("SKILL.md".to_owned(), skill_md),
        ("scripts/run.sh".to_owned(), script),
    ]);
    installer
        .install_bundle(&SkillInstallRequest {
            manifest: &manifest,
            files: &good_files,
            expected_bundle_digest: None,
            source_trust: SkillSourceTrust::RepoHead,
            actor: SkillInstallActor::User,
            session_id: SessionId([1; 16]),
            egress_tier: EgressTier::AirgapLocal,
            tainted_input: false,
            declassification: None,
        })
        .unwrap_or_else(|e| panic!("install: {e}"));

    // Plan mode forbids script execution.
    let plan = McpScopePolicy {
        session_id: SessionId([1; 16]),
        mode: "plan".to_owned(),
        allowed_servers: Vec::new(),
        config_layer: ConfigLayer::UserGlobal,
        plan_readonly_allowlist: Vec::new(),
    };
    assert!(matches!(
        installer.authorize_skill_script("comp-skill", "scripts/run.sh", &plan, false, true, 100),
        Err(SkillError::PolicyDenied { .. })
    ));

    // Tamper companion file in CAS -> idempotent reinstall must fail closed.
    let comp_path = dir
        .join("cas")
        .join(&manifest.bundle_sha256_hex)
        .join("scripts/run.sh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&comp_path, fs::Permissions::from_mode(0o644));
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = fs::metadata(&comp_path) {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&comp_path, perms);
        }
    }
    fs::write(&comp_path, b"evil!\n\n\n").unwrap_or_else(|e| panic!("tamper: {e}"));
    assert!(matches!(
        installer.install_bundle(&SkillInstallRequest {
            manifest: &manifest,
            files: &good_files,
            expected_bundle_digest: None,
            source_trust: SkillSourceTrust::RepoHead,
            actor: SkillInstallActor::User,
            session_id: SessionId([1; 16]),
            egress_tier: EgressTier::AirgapLocal,
            tainted_input: false,
            declassification: None,
        }),
        Err(SkillError::DigestMismatch { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deep_mcp_customizations_plugins_sidecars_hooks_and_sql_invisible_hardening() {
    use srx_mcp::{
        HookDecision, LifecycleHookEvent, LifecycleHookRule, MAX_PLUGIN_SIDECARS,
        MAX_REGISTERED_PLUGINS, PluginBundleManifest, PluginRegistry, SidecarManifest,
        discover_customizations, evaluate_hooks_for_event, validate_lifecycle_hook_rule,
        validate_sidecar_manifest,
    };
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    // 1. Newly added invisible chars rejected by ReadOnlyDbGuard.
    for sql in [
        "SELECT '\u{3164}' FROM information_schema.tables",
        "SELECT '\u{180E}' FROM information_schema.tables",
    ] {
        assert!(
            ReadOnlyDbGuard::validate_read_only_sql(sql).is_err(),
            "expected SQL guard rejection for {sql:?}"
        );
    }

    // 2. Sidecar manifest validation blocks backslash traversal, wrapper variants, metacharacters, bad env/cron/args.
    let base_sidecar = SidecarManifest {
        name: "indexer".to_owned(),
        command: "/opt/srx/bin/indexer".to_owned(),
        args: vec!["--quiet".to_owned()],
        env_keys: vec!["SRX_MODE".to_owned()],
        permissions: vec!["fs:read".to_owned()],
        trigger_schedule_cron: Some("*/5 * * * *".to_owned()),
    };
    assert!(validate_sidecar_manifest(&base_sidecar).is_ok());

    for bad_cmd in [
        r"..\bash",
        "/usr/local/bin/pwsh.exe",
        "env",
        "osascript",
        "/opt/srx/bin/a;id",
        "/opt/srx/bin/a b",
    ] {
        let mut s = base_sidecar.clone();
        s.command = bad_cmd.to_owned();
        assert!(
            validate_sidecar_manifest(&s).is_err(),
            "expected sidecar command rejection for {bad_cmd:?}"
        );
    }
    let mut bad_env = base_sidecar.clone();
    bad_env.env_keys = vec!["FOO=bar".to_owned()];
    assert!(validate_sidecar_manifest(&bad_env).is_err());

    let mut bad_cron = base_sidecar.clone();
    bad_cron.trigger_schedule_cron = Some("* * * * *\nrm -rf /".to_owned());
    assert!(validate_sidecar_manifest(&bad_cron).is_err());

    let mut bad_arg = base_sidecar.clone();
    bad_arg.args = vec!["ok\u{200B}bad".to_owned()];
    assert!(validate_sidecar_manifest(&bad_arg).is_err());

    // 3. PluginBundleManifest validation & MAX_REGISTERED_PLUGINS cap.
    let base_plugin = PluginBundleManifest {
        id: "demo-plugin".to_owned(),
        name: "Demo".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Safe plugin".to_owned(),
        kind: "plugin".to_owned(),
        skills: vec!["lint".to_owned()],
        rules: vec!["style.md".to_owned()],
        mcp_servers: Vec::new(),
        sidecars: Vec::new(),
        enabled: true,
    };
    assert!(base_plugin.validate().is_ok());

    let mut bad_id = base_plugin.clone();
    bad_id.id = "../evil".to_owned();
    assert!(bad_id.validate().is_err());

    let mut bad_name = base_plugin.clone();
    bad_name.name = "Demo\u{202E}".to_owned();
    assert!(bad_name.validate().is_err());

    let mut bad_skill = base_plugin.clone();
    bad_skill.skills = vec!["../escape".to_owned()];
    assert!(bad_skill.validate().is_err());

    let mut too_many_sidecars = base_plugin.clone();
    too_many_sidecars.sidecars = vec![base_sidecar; MAX_PLUGIN_SIDECARS + 1];
    assert!(too_many_sidecars.validate().is_err());

    let mut reg = PluginRegistry::default();
    for i in 0..MAX_REGISTERED_PLUGINS {
        let mut p = base_plugin.clone();
        p.id = format!("p-{i}");
        reg.register(p)
            .unwrap_or_else(|e| panic!("register p-{i}: {e}"));
    }
    let mut overflow = base_plugin;
    overflow.id = "p-overflow".to_owned();
    assert!(reg.register(overflow).is_err());

    // 4. Hook rule validation rejects newline/NUL/BiDi; evaluate_hooks_for_event skips invalid trusted rules.
    let dirty_hook = LifecycleHookRule {
        event: LifecycleHookEvent::PreToolUse,
        tool_matcher: Some("run_command".to_owned()),
        command: "echo ok\nrm -rf /".to_owned(),
        from_user_global: true,
        from_trusted_repo_head: false,
    };
    assert!(validate_lifecycle_hook_rule(&dirty_hook).is_err());
    let mut bad_matcher = dirty_hook.clone();
    bad_matcher.command = "echo ok".to_owned();
    bad_matcher.tool_matcher = Some("run\u{200B}cmd".to_owned());
    assert!(validate_lifecycle_hook_rule(&bad_matcher).is_err());
    assert_eq!(
        evaluate_hooks_for_event(
            &[dirty_hook],
            LifecycleHookEvent::PreToolUse,
            Some("run_command"),
            true
        ),
        HookDecision::Execute(Vec::new())
    );

    // 5. discover_customizations skips invalid plugin.json, stops when cwd is outside repo_root, and (Unix) skips symlinks/FIFOs.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "srx-mcp-cust-h-{}-{nanos}-{seq}",
        std::process::id()
    ));
    let repo = base.join("repo");
    let parent_agents = base.join(".agents/rules");
    let outside_cwd = base.join("outside/child");
    fs::create_dir_all(repo.join(".agents/plugins/evil")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    fs::create_dir_all(&parent_agents).unwrap_or_else(|e| panic!("mkdir parent: {e}"));
    fs::create_dir_all(&outside_cwd).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
    fs::write(parent_agents.join("leak.md"), "# Leak\n")
        .unwrap_or_else(|e| panic!("write leak: {e}"));
    fs::write(
        repo.join(".agents/plugins/evil/plugin.json"),
        r#"{"id":"evil","name":"Evil","version":"0.1.0","description":"bad","sidecars":[{"name":"s","command":"/bin/bash"}]}"#,
    )
    .unwrap_or_else(|e| panic!("write evil plugin: {e}"));

    let snap_repo = discover_customizations(&repo, &repo, &[]);
    assert!(snap_repo.plugins.is_empty());

    let snap_outside = discover_customizations(&outside_cwd, &repo, &[]);
    assert!(
        snap_outside.rules.iter().all(|r| r.name != "leak"),
        "outside cwd must not walk upward into unrelated parent directories"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let real_plugin = base.join("real-plugin");
        fs::create_dir_all(&real_plugin).unwrap_or_else(|e| panic!("mkdir real_plugin: {e}"));
        fs::write(
            real_plugin.join("plugin.json"),
            r#"{"id":"sym","name":"Sym","version":"0.1.0","description":"symlinked"}"#,
        )
        .unwrap_or_else(|e| panic!("write sym plugin: {e}"));
        symlink(&real_plugin, repo.join(".agents/plugins/sym"))
            .unwrap_or_else(|e| panic!("symlink plugin: {e}"));

        let fifo_skill_dir = repo.join(".agents/skills/fifo-skill");
        fs::create_dir_all(&fifo_skill_dir).unwrap_or_else(|e| panic!("mkdir fifo skill: {e}"));
        let status = Command::new("mkfifo")
            .arg(fifo_skill_dir.join("SKILL.md"))
            .status()
            .unwrap_or_else(|e| panic!("mkfifo: {e}"));
        assert!(status.success());

        let snap_unix = discover_customizations(&repo, &repo, &[]);
        assert!(snap_unix.plugins.is_empty());
        assert!(snap_unix.skills.is_empty());
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn dot_agents_tree_wins_over_a_bare_rules_dir_at_the_same_root() {
    use srx_mcp::discover_customizations;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!(
        "srx-mcp-cust-agents-{}-{nanos}",
        std::process::id()
    ));
    let repo = base.join("repo");
    fs::create_dir_all(repo.join("rules")).unwrap_or_else(|e| panic!("mkdir rules: {e}"));
    fs::create_dir_all(repo.join(".agents/rules"))
        .unwrap_or_else(|e| panic!("mkdir .agents/rules: {e}"));
    fs::create_dir_all(repo.join(".agents/skills/lint"))
        .unwrap_or_else(|e| panic!("mkdir .agents/skills/lint: {e}"));
    fs::write(repo.join("rules/stray.md"), "# Stray\n")
        .unwrap_or_else(|e| panic!("write stray: {e}"));
    fs::write(repo.join(".agents/rules/style.md"), "# Style\n")
        .unwrap_or_else(|e| panic!("write style: {e}"));
    fs::write(repo.join(".agents/skills/lint/SKILL.md"), "# Lint\n")
        .unwrap_or_else(|e| panic!("write skill: {e}"));

    // A root with both layouts must read the documented `.agents/` tree.
    let snap = discover_customizations(&repo, &repo, &[]);
    let rule_names: Vec<&str> = snap.rules.iter().map(|r| r.name.as_str()).collect();
    let skill_names: Vec<&str> = snap.skills.iter().map(|s| s.name.as_str()).collect();
    assert!(
        rule_names.contains(&"style"),
        ".agents/rules/style.md missing from {rule_names:?}"
    );
    assert!(
        skill_names.contains(&"lint"),
        ".agents/skills/lint missing from {skill_names:?}"
    );
    assert!(
        !rule_names.contains(&"stray"),
        "bare rules/ must not shadow .agents/: {rule_names:?}"
    );

    // A root without `.agents/` still uses the bare layout.
    let bare = base.join("bare");
    fs::create_dir_all(bare.join("rules")).unwrap_or_else(|e| panic!("mkdir bare rules: {e}"));
    fs::write(bare.join("rules/only.md"), "# Only\n").unwrap_or_else(|e| panic!("write only: {e}"));
    let snap_bare = discover_customizations(&bare, &bare, &[]);
    assert!(
        snap_bare.rules.iter().any(|r| r.name == "only"),
        "bare rules/ layout must still load when .agents/ is absent"
    );

    let _ = fs::remove_dir_all(&base);
}
