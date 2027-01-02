#![forbid(unsafe_code)]

//! End-to-end tests for `EXT_CAP_XR_PEER_V1` handshake negotiation, `Lane::Review` routing,
//! read-only `PNXR` scene projection, and stage-only `inv-4`/`inv-8` proposal queueing in `srxd`.

use srx_proto::{
    EXT_CAP_XR_PEER_V1, RpcEnvelope, SocketPlane, XR_FRAME_HEADER_BYTES, XrIntentListReqV1,
    XrIntentListRespV1, XrIntentProposalV1, XrIntentStageReqV1, XrIntentStageRespV1,
    XrProposalMode, XrSceneDeltaGetReqV1, XrSceneDeltaGetRespV1, XrSceneDeltaV1, decode_cap_ext_v2,
    encode_cap_ext_v2, rpc_kind,
};
use srxd::rpc_lanes::Lane;
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonError, DaemonRuntime};
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn open_temp_daemon() -> Result<(DaemonRuntime, PathBuf), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srxd-xr-peer-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let ws = dir.join("demo-ws");
    std::fs::create_dir_all(&ws)?;
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(dir.clone(), ws))?;
    Ok((rt, dir))
}

fn call_with_caps<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    rt: &DaemonRuntime,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    caps: &[String],
) -> Result<Resp, DaemonError> {
    let env = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind,
        body_bytes: serde_json::to_vec(req).map_err(|e| DaemonError::BadRequest(e.to_string()))?,
        ext_bytes: Vec::new(),
    };
    let (bytes, _) = rt.handle_rpc_with_caps(plane, &env, caps)?;
    serde_json::from_slice(&bytes).map_err(|e| DaemonError::Store(e.to_string()))
}

#[test]
fn xr_peer_cap_negotiation_and_lane_review_routing() -> TestResult {
    assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_XR_PEER_V1));
    let encoded = encode_cap_ext_v2(&[EXT_CAP_XR_PEER_V1, "unknown_future_cap_v9"])?;
    let requested = decode_cap_ext_v2(&encoded)?;
    let negotiated: Vec<String> = requested
        .into_iter()
        .filter(|tok| DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&tok.as_str()))
        .collect();
    assert_eq!(negotiated, vec![EXT_CAP_XR_PEER_V1.to_owned()]);

    assert_eq!(
        Lane::for_kind(rpc_kind::CMD_XR_SCENE_DELTA_GET),
        Lane::Review
    );
    assert_eq!(Lane::for_kind(rpc_kind::CMD_XR_INTENT_STAGE), Lane::Review);
    assert_eq!(Lane::for_kind(rpc_kind::CMD_XR_INTENT_LIST), Lane::Review);
    Ok(())
}

#[test]
fn xr_peer_rpc_enforces_cap_plane_scene_bounds_and_stage_only_inv4_inv8() -> TestResult {
    let (rt, dir) = open_temp_daemon()?;
    let caps = vec![EXT_CAP_XR_PEER_V1.to_owned()];

    // Missing EXT_CAP_XR_PEER_V1 fails closed on every opcode.
    assert!(matches!(
        call_with_caps::<_, XrSceneDeltaGetRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_XR_SCENE_DELTA_GET,
            &XrSceneDeltaGetReqV1::default(),
            &[],
        ),
        Err(DaemonError::BadRequest(_))
    ));
    let valid_stage = XrIntentProposalV1 {
        proposal_id: 42,
        target_node_id: 1,
        mode: XrProposalMode::Stage,
        biometric_step_up_required: true,
        prompt: "\x1B[31mscale api 10x\x1B[0m\u{202E}".to_owned(),
    }
    .sanitize_and_encode()?;
    assert!(matches!(
        call_with_caps::<_, XrIntentStageRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_XR_INTENT_STAGE,
            &XrIntentStageReqV1 {
                pnxr_frame: valid_stage.clone(),
            },
            &[],
        ),
        Err(DaemonError::BadRequest(_))
    ));
    assert!(matches!(
        call_with_caps::<_, XrIntentListRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_XR_INTENT_LIST,
            &XrIntentListReqV1::default(),
            &[],
        ),
        Err(DaemonError::BadRequest(_))
    ));

    // Worker plane is denied on every opcode.
    assert!(matches!(
        call_with_caps::<_, XrSceneDeltaGetRespV1>(
            &rt,
            SocketPlane::Worker,
            rpc_kind::CMD_XR_SCENE_DELTA_GET,
            &XrSceneDeltaGetReqV1::default(),
            &caps,
        ),
        Err(DaemonError::UnauthorizedPlane(_))
    ));
    assert!(matches!(
        call_with_caps::<_, XrIntentStageRespV1>(
            &rt,
            SocketPlane::Worker,
            rpc_kind::CMD_XR_INTENT_STAGE,
            &XrIntentStageReqV1 {
                pnxr_frame: valid_stage.clone(),
            },
            &caps,
        ),
        Err(DaemonError::UnauthorizedPlane(_))
    ));
    assert!(matches!(
        call_with_caps::<_, XrIntentListRespV1>(
            &rt,
            SocketPlane::Worker,
            rpc_kind::CMD_XR_INTENT_LIST,
            &XrIntentListReqV1::default(),
            &caps,
        ),
        Err(DaemonError::UnauthorizedPlane(_))
    ));

    // Read-only PNXR scene snapshot returns monotonic epochs and rejects tier > F4.
    let s1: XrSceneDeltaGetRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_XR_SCENE_DELTA_GET,
        &XrSceneDeltaGetReqV1 {
            fidelity_tier: 2,
            sealed_safety: true,
        },
        &caps,
    )?;
    let s2: XrSceneDeltaGetRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_XR_SCENE_DELTA_GET,
        &XrSceneDeltaGetReqV1 {
            fidelity_tier: 0,
            sealed_safety: false,
        },
        &caps,
    )?;
    assert_eq!(s1.epoch, 1);
    assert_eq!(s2.epoch, 2);
    let d1 = XrSceneDeltaV1::decode(&s1.pnxr_frame)?;
    assert_eq!(d1.epoch, 1);
    assert_eq!(d1.fidelity_tier, 2);
    assert!(d1.sealed_safety);
    assert_eq!(d1.nodes.len(), 1);
    assert_eq!(d1.nodes[0].label, "demo-ws");
    assert!(matches!(
        call_with_caps::<_, XrSceneDeltaGetRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_XR_SCENE_DELTA_GET,
            &XrSceneDeltaGetReqV1 {
                fidelity_tier: 5,
                sealed_safety: false,
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));

    // Valid stage proposal scrubs hostile text, queues in Lane::Review, never executes.
    let staged: XrIntentStageRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_XR_INTENT_STAGE,
        &XrIntentStageReqV1 {
            pnxr_frame: valid_stage.clone(),
        },
        &caps,
    )?;
    assert_eq!(staged.proposal_id, 42);
    assert_eq!(staged.target_node_id, 1);
    assert_eq!(staged.staged_prompt, "scale api 10x");
    assert_eq!(staged.lane, "review");
    assert!(!staged.executed);
    assert!(staged.biometric_step_up_required);

    // Duplicate proposal_id rejected.
    assert!(matches!(
        call_with_caps::<_, XrIntentStageRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_XR_INTENT_STAGE,
            &XrIntentStageReqV1 {
                pnxr_frame: valid_stage.clone(),
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));

    // Tampered Confirm/Apply (inv-4) and missing biometric (inv-8) denied with Policy error.
    let mode_offset = XR_FRAME_HEADER_BYTES + 8 + 4;
    for raw_mode in [1u8, 2u8] {
        let mut tampered = valid_stage.clone();
        tampered[mode_offset] = raw_mode;
        assert!(matches!(
            call_with_caps::<_, XrIntentStageRespV1>(
                &rt,
                SocketPlane::Client,
                rpc_kind::CMD_XR_INTENT_STAGE,
                &XrIntentStageReqV1 {
                    pnxr_frame: tampered,
                },
                &caps,
            ),
            Err(DaemonError::Policy(_))
        ));
    }
    let mut no_bio = valid_stage;
    no_bio[mode_offset + 1] = 0;
    assert!(matches!(
        call_with_caps::<_, XrIntentStageRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_XR_INTENT_STAGE,
            &XrIntentStageReqV1 { pnxr_frame: no_bio },
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Queue contains only the single valid staged proposal.
    let listed: XrIntentListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_XR_INTENT_LIST,
        &XrIntentListReqV1::default(),
        &caps,
    )?;
    assert_eq!(listed.proposals.len(), 1);
    assert_eq!(listed.proposals[0].proposal_id, 42);
    assert_eq!(listed.proposals[0].prompt, "scale api 10x");
    assert!(listed.proposals[0].biometric_step_up_required);

    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
