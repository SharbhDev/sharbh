#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `srx-remote` (`FF-110..113`, `FF-118`, `FF-122`, `TC-32..34`).

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use srx_policy::LinearSecretMatcher;
use srx_proto::{ConfigLayer, EgressTier, ProtoVersion, Sha256Digest};
use srx_remote::{
    CloudLeaseManager, CloudVmApproval, FederatedDispatchRouter, FederatedHostSpec,
    HostOAuthBroker, HostOAuthBrokerConfig, ManagedRemoteServer, RemoteError, RemoteServerPlan,
    TransactionalSshActivator, WslAuthChallenge, WslDistroSpec, WslTransportBinding,
    compute_pkce_s256_challenge, parse_environment_recipes, sanitize_and_validate_layout,
    sign_remote_server_plan, sign_wsl_challenge, verify_wsl_challenge, verify_wsl_launch,
};
use srx_store::KernelStore;
use uuid::Uuid;

fn sha256(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

#[test]
fn tc_32_wsl_vsock_digest_profile_and_mutual_auth() -> Result<(), Box<dyn std::error::Error>> {
    let bin = b"srx-wsl-relay-binary-v1";
    let digest = sha256(bin);

    // Block login shell profile.
    let profile_spec = WslDistroSpec {
        name: "Ubuntu-24.04".to_owned(),
        relay_binary_path: "/usr/local/bin/srx-wsl".into(),
        expected_sha256: digest,
        binding: WslTransportBinding::Vsock { cid: 2, port: 7842 },
        run_login_shell_profile: true,
    };
    assert!(matches!(
        verify_wsl_launch(&profile_spec, bin),
        Err(RemoteError::ShellProfileBlocked)
    ));

    // Reject unauthenticated TCP loopback bind.
    let tcp_spec = WslDistroSpec {
        binding: WslTransportBinding::TcpLoopback(7842),
        run_login_shell_profile: false,
        ..profile_spec.clone()
    };
    assert!(matches!(
        verify_wsl_launch(&tcp_spec, bin),
        Err(RemoteError::VsockRequired(_))
    ));

    // Reject tampered guest relay digest.
    let ok_spec = WslDistroSpec {
        run_login_shell_profile: false,
        ..profile_spec
    };
    assert!(matches!(
        verify_wsl_launch(&ok_spec, b"tampered-binary"),
        Err(RemoteError::DigestMismatch(_))
    ));
    assert_eq!(verify_wsl_launch(&ok_spec, bin)?, (2, 7842));

    // Mutual Ed25519 + HMAC challenge-response.
    let sk = SigningKey::from_bytes(&[0x31; 32]);
    let secret = b"vsock-shared-secret";
    let ch = WslAuthChallenge {
        nonce: [0x99; 32],
        cid: 2,
        port: 7842,
    };
    let resp = sign_wsl_challenge(&sk, secret, &ch)?;
    verify_wsl_challenge(&sk.verifying_key(), secret, &ch, &resp)?;

    let mut bad_hmac = resp.clone();
    bad_hmac.hmac_sha256[0] ^= 0xff;
    assert!(matches!(
        verify_wsl_challenge(&sk.verifying_key(), secret, &ch, &bad_hmac),
        Err(RemoteError::SignatureInvalid(_))
    ));
    let mut bad_sig = resp;
    bad_sig.ed25519_sig[0] ^= 0xff;
    assert!(matches!(
        verify_wsl_challenge(&sk.verifying_key(), secret, &ch, &bad_sig),
        Err(RemoteError::SignatureInvalid(_))
    ));
    Ok(())
}

#[test]
fn tc_33_transactional_ssh_activation_downgrade_and_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x41; 32]);
    let host_ver = ProtoVersion { major: 1, minor: 2 };
    let act = TransactionalSshActivator::new(
        sk.verifying_key().to_bytes(),
        host_ver,
        "releases/v1",
        1_000,
    );

    let bin_v2 = b"srxd-v2-release";
    act.upload_candidate_bytes("prod-1", bin_v2.to_vec())?;

    // Reject epoch downgrade.
    let downgrade = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            target_id: "prod-1".to_owned(),
            binary_sha256: sha256(bin_v2),
            ed25519_sig: [0u8; 64],
            min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
            release_epoch_ns: 999,
            health_timeout_ms: 5_000,
        },
    );
    let err = pollster_block(act.stage_and_verify(&downgrade));
    assert!(matches!(err, Err(RemoteError::DowngradeRejected { .. })));

    // Reject protocol version newer than host.
    let too_new = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            min_protocol_ver: ProtoVersion { major: 2, minor: 0 },
            release_epoch_ns: 2_000,
            ..downgrade.clone()
        },
    );
    let err = pollster_block(act.stage_and_verify(&too_new));
    assert!(matches!(err, Err(RemoteError::ProtocolTooOld { .. })));

    // Valid stage, but failing health probe must roll back atomically.
    let valid_v2 = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            release_epoch_ns: 2_000,
            ..downgrade
        },
    );
    let staged = pollster_block(act.stage_and_verify(&valid_v2))?;
    act.set_health_probe_outcome(false)?;
    let probe_err = pollster_block(act.activate_with_rollback(&valid_v2, &staged));
    assert!(matches!(probe_err, Err(RemoteError::HealthProbeFailed(_))));
    assert_eq!(act.active_ref()?, "releases/v1");
    assert_eq!(act.active_epoch_ns()?, 1_000);

    // Passing health probe commits atomically.
    act.set_health_probe_outcome(true)?;
    pollster_block(act.activate_with_rollback(&valid_v2, &staged))?;
    assert_eq!(act.active_ref()?, staged);
    assert_eq!(act.active_epoch_ns()?, 2_000);
    Ok(())
}

/// Minimal zero-dep poll helper for synchronous `Ready` futures in tests.
fn pollster_block<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut pinned = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediate future completion"),
    }
}

#[test]
fn ff_112_cloud_vm_recipes_opt_in_and_lease_reap() -> Result<(), Box<dyn std::error::Error>> {
    let toml_src = r#"
[environment_recipes.devbox]
provider = "hetzner"
region = "eu-central"
image = "ubuntu-24.04"
cpu_cores = 4
memory_mib = 8192
default_ttl_secs = 3600
max_spend_micro_usd = 500000
"#;
    assert!(matches!(
        parse_environment_recipes(toml_src, ConfigLayer::Cli),
        Err(RemoteError::UntrustedConfigLayer(_))
    ));
    let recipes = parse_environment_recipes(toml_src, ConfigLayer::TrustedRepoHead)?;
    assert_eq!(recipes.len(), 1);
    let recipe = &recipes[0];

    let store = KernelStore::open_in_memory()?;
    let mgr = CloudLeaseManager::new(&store);

    // Requires UserGlobal opt-in and sufficient cost/TTL approval.
    assert!(matches!(
        mgr.provision_lease(
            recipe,
            CloudVmApproval {
                user_global_opt_in: false,
                operator_approved_cost_micro_usd: 1_000_000,
                operator_approved_ttl_secs: 7_200,
            },
            "tok-1",
            1_000
        ),
        Err(RemoteError::OptInRequired)
    ));
    assert!(matches!(
        mgr.provision_lease(
            recipe,
            CloudVmApproval {
                user_global_opt_in: true,
                operator_approved_cost_micro_usd: 100,
                operator_approved_ttl_secs: 7_200,
            },
            "tok-2",
            1_000
        ),
        Err(RemoteError::ApprovalRequired(_))
    ));

    let lease = mgr.provision_lease(
        recipe,
        CloudVmApproval {
            user_global_opt_in: true,
            operator_approved_cost_micro_usd: 500_000,
            operator_approved_ttl_secs: 3_600,
        },
        "tok-3",
        1_000,
    )?;
    assert!(mgr.activate_lease(lease.lease_id, "vm-123")?);
    assert_eq!(store.list_active_cloud_leases()?.len(), 1);

    let reaped = mgr.reap_expired_leases(lease.expires_ns)?;
    assert_eq!(reaped, vec![lease.lease_id]);
    assert!(store.list_active_cloud_leases()?.is_empty());
    Ok(())
}

#[test]
fn tc_34_layout_snapshot_rejects_commands_and_secrets() -> Result<(), Box<dyn std::error::Error>> {
    let matcher = LinearSecretMatcher::new();
    let bad_cmd = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "sharbh",
        "panes": [{"pane_id": "p1", "title": "Term", "weight_pct": 100, "command": "rm -rf /"}]
    }"#;
    assert!(matches!(
        sanitize_and_validate_layout(bad_cmd, &matcher),
        Err(RemoteError::SecretRejected(_))
    ));

    let bad_secret = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "ghp_1234567890abcdefghijklmnop",
        "panes": []
    }"#;
    assert!(matches!(
        sanitize_and_validate_layout(bad_secret, &matcher),
        Err(RemoteError::SecretRejected(_))
    ));

    let ok = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "sharbh",
        "active_pane_id": "p1",
        "captured_ns": 100,
        "panes": [{
            "pane_id": "p1",
            "title": "Editor",
            "weight_pct": 60,
            "split": "horizontal",
            "children": [{"pane_id": "p2", "title": "Terminal", "weight_pct": 40}]
        }]
    }"#;
    let snap = sanitize_and_validate_layout(ok, &matcher)?;
    assert_eq!(snap.panes.len(), 1);
    assert_eq!(snap.panes[0].children.len(), 1);
    Ok(())
}

#[test]
fn ff_118_and_ff_122_pkce_broker_and_federated_dispatch() -> Result<(), Box<dyn std::error::Error>>
{
    let bad_cfg = HostOAuthBrokerConfig {
        bind_addr: "0.0.0.0:8080".parse()?,
        state_ttl_secs: 120,
        max_pending_states: 16,
    };
    assert!(matches!(
        HostOAuthBroker::new(bad_cfg),
        Err(RemoteError::LoopbackRequired(_))
    ));

    let mut broker = HostOAuthBroker::new(HostOAuthBrokerConfig {
        bind_addr: "127.0.0.1:48080".parse()?,
        state_ttl_secs: 120,
        max_pending_states: 16,
    })?;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = compute_pkce_s256_challenge(verifier)?;
    assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");

    broker.begin_session("st-1", &challenge, "github.com", 1_000)?;
    assert_eq!(
        broker.complete_exchange("st-1", verifier, 1_050)?,
        "github.com"
    );
    // Replay rejected.
    assert!(matches!(
        broker.complete_exchange("st-1", verifier, 1_051),
        Err(RemoteError::NonceReplayed)
    ));

    // Wrong verifier rejected and state consumed.
    broker.begin_session("st-2", &challenge, "github.com", 1_000)?;
    assert!(matches!(
        broker.complete_exchange("st-2", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1_010),
        Err(RemoteError::PkceMismatch)
    ));

    // Expired state rejected.
    broker.begin_session("st-3", &challenge, "github.com", 1_000)?;
    assert!(matches!(
        broker.complete_exchange("st-3", verifier, 2_000),
        Err(RemoteError::StateExpired)
    ));

    // Federated dispatch routing (--on <server>).
    let mut router = FederatedDispatchRouter::new();
    router.register_host(FederatedHostSpec {
        host_id: "gpu-box-1".to_owned(),
        transport: "ssh".to_owned(),
        healthy: true,
        egress_required: EgressTier::LanVpnMesh,
    })?;
    router.register_host(FederatedHostSpec {
        host_id: "down-box".to_owned(),
        transport: "ssh".to_owned(),
        healthy: false,
        egress_required: EgressTier::LanVpnMesh,
    })?;

    let tid = Uuid::now_v7();
    assert!(matches!(
        router.route_dispatch(tid, "gpu-box-1", EgressTier::AirgapLocal, 100),
        Err(RemoteError::AirgapBlocked(_))
    ));
    assert!(matches!(
        router.route_dispatch(tid, "down-box", EgressTier::LanVpnMesh, 100),
        Err(RemoteError::HostNotFound(_))
    ));
    assert!(matches!(
        router.route_dispatch(tid, "missing", EgressTier::LanVpnMesh, 100),
        Err(RemoteError::HostNotFound(_))
    ));
    let assigned = router.route_dispatch(tid, "gpu-box-1", EgressTier::LanVpnMesh, 100)?;
    assert_eq!(assigned.target_host_id, "gpu-box-1");
    assert_eq!(assigned.task_id, tid);
    Ok(())
}
