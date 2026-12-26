#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Hardening integration tests for `srx-remote` SSH, WSL, OAuth, layout, cloud, and dispatch guards.

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use srx_policy::LinearSecretMatcher;
use srx_proto::{ConfigLayer, EgressTier, ProtoVersion, Sha256Digest};
use srx_remote::{
    CloudLeaseManager, CloudVmApproval, EnvironmentRecipe, FederatedDispatchRouter,
    FederatedHostSpec, HostOAuthBroker, HostOAuthBrokerConfig, MAX_CLOUD_TTL_SECS,
    MAX_LAYOUT_JSON_BYTES, MAX_OAUTH_STATE_TTL_SECS, ManagedRemoteServer, RemoteError,
    RemoteServerPlan, TransactionalSshActivator, WslAuthChallenge, WslDistroSpec,
    WslTransportBinding, compute_pkce_s256_challenge, parse_environment_recipes,
    sanitize_and_validate_layout, sign_remote_server_plan, sign_wsl_challenge,
    verify_wsl_challenge, verify_wsl_launch,
};
use srx_store::KernelStore;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn sha256(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(fut).poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediate future completion"),
    }
}

#[test]
fn ssh_rejects_cross_target_staged_ref_traversal_zero_key_and_restores_previous_ref() {
    let sk = SigningKey::from_bytes(&[0x51; 32]);
    let host_ver = ProtoVersion { major: 1, minor: 2 };
    let act = TransactionalSshActivator::new(
        sk.verifying_key().to_bytes(),
        host_ver,
        "releases/v1",
        1_000,
    );

    assert!(matches!(
        act.upload_candidate_bytes("../escape", b"bin".to_vec()),
        Err(RemoteError::InvalidInput(_))
    ));
    assert!(matches!(
        act.upload_candidate_bytes("target-a", Vec::new()),
        Err(RemoteError::InvalidInput(_))
    ));

    let bin_a = b"srxd-target-a";
    let bin_b = b"srxd-target-b";
    act.upload_candidate_bytes("target-a", bin_a.to_vec())
        .unwrap_or_else(|e| panic!("upload a: {e}"));
    act.upload_candidate_bytes("target-b", bin_b.to_vec())
        .unwrap_or_else(|e| panic!("upload b: {e}"));

    let plan_a = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            target_id: "target-a".to_owned(),
            binary_sha256: sha256(bin_a),
            ed25519_sig: [0u8; 64],
            min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
            release_epoch_ns: 2_000,
            health_timeout_ms: 5_000,
        },
    );
    let plan_b = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            target_id: "target-b".to_owned(),
            binary_sha256: sha256(bin_b),
            ed25519_sig: [0u8; 64],
            min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
            release_epoch_ns: 2_000,
            health_timeout_ms: 5_000,
        },
    );
    let staged_a =
        poll_ready(act.stage_and_verify(&plan_a)).unwrap_or_else(|e| panic!("stage a: {e}"));
    assert!(matches!(
        poll_ready(act.activate_with_rollback(&plan_b, &staged_a)),
        Err(RemoteError::InvalidInput(_))
    ));

    let zero_digest_plan = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            binary_sha256: Sha256Digest([0u8; 32]),
            ..plan_a.clone()
        },
    );
    assert!(matches!(
        poll_ready(act.stage_and_verify(&zero_digest_plan)),
        Err(RemoteError::InvalidInput(_))
    ));

    let zero_key_act = TransactionalSshActivator::new([0u8; 32], host_ver, "releases/v1", 1_000);
    assert!(matches!(
        poll_ready(zero_key_act.stage_and_verify(&plan_a)),
        Err(RemoteError::SignatureInvalid(_))
    ));

    act.set_health_probe_outcome(false)
        .unwrap_or_else(|e| panic!("set probe: {e}"));
    assert!(matches!(
        poll_ready(act.activate_with_rollback(&plan_a, &staged_a)),
        Err(RemoteError::HealthProbeFailed(_))
    ));
    assert_eq!(act.active_ref(), Ok("releases/v1".to_owned()));
    assert_eq!(act.active_epoch_ns(), Ok(1_000));
}

#[test]
fn wsl_rejects_zero_nonce_short_secret_relative_or_traversal_path_and_zero_digest() {
    let bin = b"srx-wsl-relay-fixture";
    let digest = sha256(bin);
    let rel_spec = WslDistroSpec {
        name: "Ubuntu".to_owned(),
        relay_binary_path: "relative/srx-wsl".into(),
        expected_sha256: digest,
        binding: WslTransportBinding::Vsock { cid: 2, port: 7842 },
        run_login_shell_profile: false,
    };
    assert!(matches!(
        verify_wsl_launch(&rel_spec, bin),
        Err(RemoteError::InvalidInput(_))
    ));

    let trav_spec = WslDistroSpec {
        relay_binary_path: "/usr/local/../bin/srx-wsl".into(),
        ..rel_spec.clone()
    };
    assert!(matches!(
        verify_wsl_launch(&trav_spec, bin),
        Err(RemoteError::InvalidInput(_))
    ));

    let zero_digest_spec = WslDistroSpec {
        relay_binary_path: "/usr/local/bin/srx-wsl".into(),
        expected_sha256: Sha256Digest([0u8; 32]),
        ..rel_spec
    };
    assert!(matches!(
        verify_wsl_launch(&zero_digest_spec, bin),
        Err(RemoteError::InvalidInput(_))
    ));

    let sk = SigningKey::from_bytes(&[0x61; 32]);
    let zero_nonce = WslAuthChallenge {
        nonce: [0u8; 32],
        cid: 2,
        port: 7842,
    };
    assert!(matches!(
        sign_wsl_challenge(&sk, b"0123456789abcdef", &zero_nonce),
        Err(RemoteError::InvalidInput(_))
    ));

    let ch = WslAuthChallenge {
        nonce: [0x22; 32],
        cid: 2,
        port: 7842,
    };
    assert!(matches!(
        sign_wsl_challenge(&sk, b"too-short", &ch),
        Err(RemoteError::InvalidInput(_))
    ));
    let valid_resp = sign_wsl_challenge(&sk, b"0123456789abcdef", &ch)
        .unwrap_or_else(|e| panic!("sign wsl: {e}"));
    assert!(matches!(
        verify_wsl_challenge(
            &sk.verifying_key(),
            b"0123456789abcdef",
            &zero_nonce,
            &valid_resp
        ),
        Err(RemoteError::InvalidInput(_))
    ));
}

#[test]
fn oauth_prunes_expired_pending_sessions_and_rejects_bad_challenge_host_or_clock_skew() {
    let bad_ttl = HostOAuthBrokerConfig {
        bind_addr: "127.0.0.1:48081"
            .parse()
            .unwrap_or_else(|e| panic!("addr: {e}")),
        state_ttl_secs: MAX_OAUTH_STATE_TTL_SECS + 1,
        max_pending_states: 1,
    };
    assert!(matches!(
        HostOAuthBroker::new(bad_ttl),
        Err(RemoteError::InvalidInput(_))
    ));

    let mut broker = HostOAuthBroker::new(HostOAuthBrokerConfig {
        bind_addr: "127.0.0.1:48082"
            .parse()
            .unwrap_or_else(|e| panic!("addr: {e}")),
        state_ttl_secs: 60,
        max_pending_states: 1,
    })
    .unwrap_or_else(|e| panic!("broker: {e}"));
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge =
        compute_pkce_s256_challenge(verifier).unwrap_or_else(|e| panic!("challenge: {e}"));

    assert!(matches!(
        broker.begin_session("bad-ch", "not-a-valid-s256", "github.com", 100),
        Err(RemoteError::InvalidInput(_))
    ));
    assert!(matches!(
        broker.begin_session("bad-host", &challenge, "evil.com/path", 100),
        Err(RemoteError::InvalidInput(_))
    ));

    broker
        .begin_session("s1", &challenge, "github.com", 100)
        .unwrap_or_else(|e| panic!("begin s1: {e}"));
    assert!(matches!(
        broker.begin_session("s2", &challenge, "github.com", 120),
        Err(RemoteError::InvalidInput(_))
    ));
    // Past s1 expiry (160), s1 is pruned and s2 succeeds.
    broker
        .begin_session("s2", &challenge, "github.com", 200)
        .unwrap_or_else(|e| panic!("begin s2 after prune: {e}"));
    // Clock skew (now_secs < issued_secs) rejected as StateExpired.
    assert!(matches!(
        broker.complete_exchange("s2", verifier, 150),
        Err(RemoteError::StateExpired)
    ));
}

#[test]
fn layout_cloud_and_dispatch_enforce_size_duplicate_dangling_active_and_transport_guards() {
    let matcher = LinearSecretMatcher::new();
    let oversized = format!(
        "{{\"schema_version\":1,\"host_id\":\"h\",\"workspace_name\":\"{}\",\"panes\":[]}}",
        "x".repeat(MAX_LAYOUT_JSON_BYTES)
    );
    assert!(matches!(
        sanitize_and_validate_layout(&oversized, &matcher),
        Err(RemoteError::InvalidInput(_))
    ));

    let dup_panes = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "sharbh",
        "captured_ns": 100,
        "panes": [
            {"pane_id": "p1", "title": "A", "weight_pct": 50},
            {"pane_id": "p1", "title": "B", "weight_pct": 50}
        ]
    }"#;
    assert!(matches!(
        sanitize_and_validate_layout(dup_panes, &matcher),
        Err(RemoteError::InvalidInput(_))
    ));

    let dangling_active = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "sharbh",
        "active_pane_id": "missing",
        "captured_ns": 100,
        "panes": [{"pane_id": "p1", "title": "A", "weight_pct": 100}]
    }"#;
    assert!(matches!(
        sanitize_and_validate_layout(dangling_active, &matcher),
        Err(RemoteError::InvalidInput(_))
    ));

    for key in ["exec", "authorization"] {
        let bad_key = format!(
            "{{\"schema_version\":1,\"host_id\":\"h\",\"workspace_name\":\"w\",\"captured_ns\":1,\"panes\":[{{\"pane_id\":\"p1\",\"title\":\"A\",\"weight_pct\":100,\"{key}\":\"x\"}}]}}"
        );
        assert!(matches!(
            sanitize_and_validate_layout(&bad_key, &matcher),
            Err(RemoteError::SecretRejected(_))
        ));
    }

    let bad_ttl_toml = format!(
        "[environment_recipes.big]\nprovider=\"hetzner\"\nregion=\"eu\"\nimage=\"u24\"\ncpu_cores=2\nmemory_mib=512\ndefault_ttl_secs={}\nmax_spend_micro_usd=100\n",
        MAX_CLOUD_TTL_SECS + 1
    );
    assert!(matches!(
        parse_environment_recipes(&bad_ttl_toml, ConfigLayer::TrustedRepoHead),
        Err(RemoteError::InvalidInput(_))
    ));

    let store = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("db: {e}"));
    let mgr = CloudLeaseManager::new(&store);
    let zero_spend = EnvironmentRecipe {
        name: "zero".to_owned(),
        provider: "hetzner".to_owned(),
        region: "eu".to_owned(),
        image: "u24".to_owned(),
        cpu_cores: 2,
        memory_mib: 512,
        default_ttl_secs: 60,
        max_spend_micro_usd: 0,
    };
    assert!(matches!(
        mgr.provision_lease(
            &zero_spend,
            CloudVmApproval {
                user_global_opt_in: true,
                operator_approved_cost_micro_usd: 1_000,
                operator_approved_ttl_secs: 120,
            },
            "tok-zero",
            100,
        ),
        Err(RemoteError::InvalidInput(_))
    ));

    let mut router = FederatedDispatchRouter::new();
    assert!(matches!(
        router.register_host(FederatedHostSpec {
            host_id: "legacy".to_owned(),
            transport: "telnet".to_owned(),
            healthy: true,
            egress_required: EgressTier::LanVpnMesh,
        }),
        Err(RemoteError::InvalidInput(_))
    ));
}

#[test]
fn ssh_prunes_stale_staged_refs_caps_pending_refs_and_rejects_flag_or_bidi_target() {
    use srx_remote::MAX_STAGED_REFS;

    let sk = SigningKey::from_bytes(&[0x71; 32]);
    let host_ver = ProtoVersion { major: 1, minor: 2 };
    let act =
        TransactionalSshActivator::new(sk.verifying_key().to_bytes(), host_ver, "releases/v1", 10);

    for bad_target in ["-oProxyCommand=x", "prod\u{202E}1", "a;b"] {
        assert!(
            matches!(
                act.upload_candidate_bytes(bad_target, b"bin".to_vec()),
                Err(RemoteError::InvalidInput(_))
            ),
            "expected reject for target_id={bad_target:?}"
        );
    }

    let bin = b"srxd-cap-bin";
    act.upload_candidate_bytes("t1", bin.to_vec())
        .unwrap_or_else(|e| panic!("upload t1: {e}"));
    let digest = sha256(bin);
    let mut last_ref = String::new();
    let mut last_plan = None;
    for i in 1..=MAX_STAGED_REFS {
        let plan = sign_remote_server_plan(
            &sk,
            RemoteServerPlan {
                target_id: "t1".to_owned(),
                binary_sha256: digest,
                ed25519_sig: [0u8; 64],
                min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
                release_epoch_ns: 10 + i as i64,
                health_timeout_ms: 1_000,
            },
        );
        last_ref =
            poll_ready(act.stage_and_verify(&plan)).unwrap_or_else(|e| panic!("stage {i}: {e}"));
        last_plan = Some(plan);
    }
    let overflow_plan = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            target_id: "t1".to_owned(),
            binary_sha256: digest,
            ed25519_sig: [0u8; 64],
            min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
            release_epoch_ns: 10 + MAX_STAGED_REFS as i64 + 1,
            health_timeout_ms: 1_000,
        },
    );
    assert!(matches!(
        poll_ready(act.stage_and_verify(&overflow_plan)),
        Err(RemoteError::InvalidInput(_))
    ));
    // Activating the newest plan prunes all older refs, making room for overflow_plan.
    let latest = last_plan.unwrap_or_else(|| panic!("missing last_plan"));
    poll_ready(act.activate_with_rollback(&latest, &last_ref))
        .unwrap_or_else(|e| panic!("activate latest: {e}"));
    assert!(poll_ready(act.stage_and_verify(&overflow_plan)).is_ok());
}

#[test]
fn wsl_blocks_vmaddr_any_zero_secret_bad_paths_and_flag_distro() {
    let bin = b"srx-wsl-relay-fixture";
    let digest = sha256(bin);
    assert!(matches!(
        WslTransportBinding::Vsock {
            cid: u32::MAX,
            port: 7842
        }
        .validate_binding(),
        Err(RemoteError::VsockRequired(_))
    ));
    assert!(matches!(
        WslTransportBinding::Vsock {
            cid: 2,
            port: u32::MAX
        }
        .validate_binding(),
        Err(RemoteError::VsockRequired(_))
    ));
    for (name, path) in [
        ("-d", "/usr/local/bin/srx-wsl"),
        ("Ubuntu", "/"),
        ("Ubuntu", "/usr/local/bin/"),
        ("Ubuntu", "/usr/local/bin/srx\u{202E}wsl"),
    ] {
        let spec = WslDistroSpec {
            name: name.to_owned(),
            relay_binary_path: path.into(),
            expected_sha256: digest,
            binding: WslTransportBinding::Vsock { cid: 2, port: 7842 },
            run_login_shell_profile: false,
        };
        assert!(
            matches!(
                verify_wsl_launch(&spec, bin),
                Err(RemoteError::InvalidInput(_))
            ),
            "expected reject for ({name:?}, {path:?})"
        );
    }
    let sk = SigningKey::from_bytes(&[0x62; 32]);
    let ch = WslAuthChallenge {
        nonce: [0x33; 32],
        cid: 2,
        port: 7842,
    };
    assert!(matches!(
        sign_wsl_challenge(&sk, &[0u8; 32], &ch),
        Err(RemoteError::InvalidInput(_))
    ));
    assert!(matches!(
        sign_wsl_challenge(
            &sk,
            b"0123456789abcdef",
            &WslAuthChallenge {
                cid: u32::MAX,
                ..ch.clone()
            }
        ),
        Err(RemoteError::VsockRequired(_))
    ));
}

#[test]
fn oauth_layout_cloud_and_dispatch_block_bidi_normalized_secrets_and_cli_flags() {
    let mut broker = HostOAuthBroker::new(HostOAuthBrokerConfig {
        bind_addr: "127.0.0.1:48083"
            .parse()
            .unwrap_or_else(|e| panic!("addr: {e}")),
        state_ttl_secs: 60,
        max_pending_states: 4,
    })
    .unwrap_or_else(|e| panic!("broker: {e}"));
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge =
        compute_pkce_s256_challenge(verifier).unwrap_or_else(|e| panic!("challenge: {e}"));
    for bad_host in [
        "evil.com:8443",
        "-bad.com",
        ".bad.com",
        "bad.com.",
        "bad..com",
        "bad\u{202E}.com",
        "bad%00.com",
    ] {
        assert!(
            matches!(
                broker.begin_session("ok-state", &challenge, bad_host, 100),
                Err(RemoteError::InvalidInput(_))
            ),
            "expected reject for provider_host={bad_host:?}"
        );
    }
    assert!(matches!(
        broker.complete_exchange("bad\u{202E}state", verifier, 100),
        Err(RemoteError::InvalidInput(_))
    ));

    let matcher = LinearSecretMatcher::new();
    for key in [
        "api-key",
        "apiKey",
        "auth_token",
        "private-key",
        "client_secret",
    ] {
        let json = format!(
            "{{\"schema_version\":1,\"host_id\":\"h\",\"workspace_name\":\"w\",\"captured_ns\":1,\"panes\":[{{\"pane_id\":\"p1\",\"title\":\"A\",\"weight_pct\":100,\"{key}\":\"x\"}}]}}"
        );
        assert!(
            matches!(
                sanitize_and_validate_layout(&json, &matcher),
                Err(RemoteError::SecretRejected(_))
            ),
            "expected SecretRejected for key={key}"
        );
    }
    let bidi_json = "{\"schema_version\":1,\"host_id\":\"h\u{202E}\",\"workspace_name\":\"w\",\"captured_ns\":1,\"panes\":[]}";
    assert!(matches!(
        sanitize_and_validate_layout(bidi_json, &matcher),
        Err(RemoteError::InvalidInput(_))
    ));

    let oci_toml = "[environment_recipes.dev]\nprovider=\"hetzner\"\nregion=\"eu-central\"\nimage=\"ghcr.io/sharbh/dev:v1\"\ncpu_cores=2\nmemory_mib=512\ndefault_ttl_secs=60\nmax_spend_micro_usd=100\n";
    assert!(parse_environment_recipes(oci_toml, ConfigLayer::TrustedRepoHead).is_ok());
    let bad_img_toml = "[environment_recipes.dev]\nprovider=\"hetzner\"\nregion=\"eu-central\"\nimage=\"--privileged\"\ncpu_cores=2\nmemory_mib=512\ndefault_ttl_secs=60\nmax_spend_micro_usd=100\n";
    assert!(matches!(
        parse_environment_recipes(bad_img_toml, ConfigLayer::TrustedRepoHead),
        Err(RemoteError::InvalidInput(_))
    ));

    let mut router = FederatedDispatchRouter::new();
    for bad_id in ["-oProxyCommand=x", "host;rm", "host\u{202E}1"] {
        assert!(matches!(
            router.register_host(FederatedHostSpec {
                host_id: bad_id.to_owned(),
                transport: "ssh".to_owned(),
                healthy: true,
                egress_required: EgressTier::LanVpnMesh,
            }),
            Err(RemoteError::InvalidInput(_))
        ));
    }
}

#[test]
fn remote_pass2_unicode_escape_layout_oauth_dns_ssh_cloud_wsl_hardening() {
    use srx_remote::{MAX_HEALTH_TIMEOUT_MS, MAX_WSL_PATH_BYTES};

    let matcher = LinearSecretMatcher::new();
    // JSON \u0061-escaped ghp_ secret must be caught post-deserialization.
    let escaped_secret = "ghp_\\u0061bcdefghijklmnopqrstuvwxyz0123456789";
    let title_json = format!(
        "{{\"schema_version\":1,\"host_id\":\"h\",\"workspace_name\":\"w\",\"captured_ns\":1,\"panes\":[{{\"pane_id\":\"p1\",\"title\":\"{escaped_secret}\",\"weight_pct\":100}}]}}"
    );
    assert!(matches!(
        sanitize_and_validate_layout(&title_json, &matcher),
        Err(RemoteError::SecretRejected(_))
    ));
    let ws_json = format!(
        "{{\"schema_version\":1,\"host_id\":\"h\",\"workspace_name\":\"{escaped_secret}\",\"captured_ns\":1,\"panes\":[]}}"
    );
    assert!(matches!(
        sanitize_and_validate_layout(&ws_json, &matcher),
        Err(RemoteError::SecretRejected(_))
    ));

    // U+3164 and U+E0001 rejected in layout and OAuth.
    for bad in [
        "{\"schema_version\":1,\"host_id\":\"h\u{3164}\",\"workspace_name\":\"w\",\"captured_ns\":1,\"panes\":[]}",
        "{\"schema_version\":1,\"host_id\":\"h\u{E0001}\",\"workspace_name\":\"w\",\"captured_ns\":1,\"panes\":[]}",
    ] {
        assert!(matches!(
            sanitize_and_validate_layout(bad, &matcher),
            Err(RemoteError::InvalidInput(_))
        ));
    }

    let mut broker = HostOAuthBroker::new(HostOAuthBrokerConfig {
        bind_addr: "127.0.0.1:48084"
            .parse()
            .unwrap_or_else(|e| panic!("addr: {e}")),
        state_ttl_secs: 60,
        max_pending_states: 4,
    })
    .unwrap_or_else(|e| panic!("broker: {e}"));
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge =
        compute_pkce_s256_challenge(verifier).unwrap_or_else(|e| panic!("challenge: {e}"));
    for bad_host in [
        "0.0.0.0",
        "127.0.0.1",
        "evil.123",
        "bad-.com",
        "evil$host",
        "a\u{3164}.com",
        "a\u{E0001}.com",
    ] {
        assert!(
            matches!(
                broker.begin_session("ok-st", &challenge, bad_host, 100),
                Err(RemoteError::InvalidInput(_))
            ),
            "expected OAuth host reject for {bad_host:?}"
        );
    }

    // SSH health_timeout_ms > MAX_HEALTH_TIMEOUT_MS rejected.
    let sk = SigningKey::from_bytes(&[0x72; 32]);
    let act = TransactionalSshActivator::new(
        sk.verifying_key().to_bytes(),
        ProtoVersion { major: 1, minor: 2 },
        "releases/v1",
        10,
    );
    let bin = b"srxd-timeout-bin";
    let plan = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            target_id: "t1".to_owned(),
            binary_sha256: sha256(bin),
            ed25519_sig: [0u8; 64],
            min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
            release_epoch_ns: 20,
            health_timeout_ms: MAX_HEALTH_TIMEOUT_MS + 1,
        },
    );
    assert!(matches!(
        poll_ready(act.stage_and_verify(&plan)),
        Err(RemoteError::InvalidInput(_))
    ));

    // Cloud recipe rejects ?/# in image and operator_approved_ttl_secs > MAX_CLOUD_TTL_SECS.
    for bad_img in ["ubuntu:24.04?x=1", "ubuntu:24.04#frag"] {
        let toml = format!(
            "[environment_recipes.dev]\nprovider=\"hetzner\"\nregion=\"eu\"\nimage=\"{bad_img}\"\ncpu_cores=2\nmemory_mib=512\ndefault_ttl_secs=60\nmax_spend_micro_usd=100\n"
        );
        assert!(matches!(
            parse_environment_recipes(&toml, ConfigLayer::TrustedRepoHead),
            Err(RemoteError::InvalidInput(_))
        ));
    }
    let store = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("db: {e}"));
    let mgr = CloudLeaseManager::new(&store);
    let ok_recipe = EnvironmentRecipe {
        name: "dev".to_owned(),
        provider: "hetzner".to_owned(),
        region: "eu".to_owned(),
        image: "ubuntu:24.04".to_owned(),
        cpu_cores: 2,
        memory_mib: 512,
        default_ttl_secs: 60,
        max_spend_micro_usd: 100,
    };
    assert!(matches!(
        mgr.provision_lease(
            &ok_recipe,
            CloudVmApproval {
                user_global_opt_in: true,
                operator_approved_cost_micro_usd: 100,
                operator_approved_ttl_secs: MAX_CLOUD_TTL_SECS + 1,
            },
            "tok-ttl",
            100,
        ),
        Err(RemoteError::ApprovalRequired(_))
    ));

    // WSL rejects '.', '//', untrimmed, and > MAX_WSL_PATH_BYTES paths.
    let wsl_bin = b"srx-wsl-bin";
    let wsl_digest = sha256(wsl_bin);
    let long_path = format!("/{}", "a".repeat(MAX_WSL_PATH_BYTES));
    for bad_path in [
        "/usr/./bin/srx-wsl",
        "/usr//bin/srx-wsl",
        " /usr/bin/srx-wsl",
        long_path.as_str(),
    ] {
        let spec = WslDistroSpec {
            name: "Ubuntu".to_owned(),
            relay_binary_path: bad_path.into(),
            expected_sha256: wsl_digest,
            binding: WslTransportBinding::Vsock { cid: 2, port: 7842 },
            run_login_shell_profile: false,
        };
        assert!(
            matches!(
                verify_wsl_launch(&spec, wsl_bin),
                Err(RemoteError::InvalidInput(_))
            ),
            "expected WSL path reject for len={}",
            bad_path.len()
        );
    }
}
