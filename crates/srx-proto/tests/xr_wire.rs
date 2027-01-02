//! Wire parity and fail-closed tests for `EXT_CAP_XR_PEER_V1` and `PNXR` v1 (`Prangri ADR-0021`).

use srx_proto::{
    EXT_CAP_EVOLUTION_V1, EXT_CAP_HAVO_V1, EXT_CAP_XR_PEER_V1, MAX_XR_COORD_Q16, MAX_XR_EDGES,
    MAX_XR_FRAME_BYTES, MAX_XR_NODES, XR_FRAME_HEADER_BYTES, XR_FRAME_MAGIC, XR_FRAME_VERSION,
    XR_TAINT_OVERLAY_TAG, XrError, XrFrameKind, XrIntentProposalV1, XrProposalMode, XrSceneDeltaV1,
    XrSceneEdgeV1, XrSceneNodeV1, decode_cap_ext_v2, encode_cap_ext_v2,
};

fn sample_node(node_id: u32, label: &str, metric_label: &str) -> XrSceneNodeV1 {
    XrSceneNodeV1 {
        node_id,
        label: label.to_owned(),
        metric_label: metric_label.to_owned(),
        pos_q16: [65_536, -65_536, 0],
        taint_tag: XR_TAINT_OVERLAY_TAG,
        sealed_safety: true,
    }
}

#[test]
fn ext_cap_xr_peer_v1_roundtrips_with_zero_primary_cap_bits()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(EXT_CAP_XR_PEER_V1, "xr_peer_v1");
    let tokens = [EXT_CAP_HAVO_V1, EXT_CAP_EVOLUTION_V1, EXT_CAP_XR_PEER_V1];
    let encoded = encode_cap_ext_v2(&tokens)?;
    let decoded = decode_cap_ext_v2(&encoded)?;
    assert_eq!(
        decoded,
        vec![
            "havo_v1".to_owned(),
            "evolution_v1".to_owned(),
            "xr_peer_v1".to_owned(),
        ]
    );
    Ok(())
}

#[test]
fn pnxr_golden_bytes_match_prangri_adr_0021() -> Result<(), Box<dyn std::error::Error>> {
    let delta = XrSceneDeltaV1 {
        epoch: 7,
        fidelity_tier: 2,
        sealed_safety: true,
        nodes: vec![
            sample_node(1, "api", "12ms"),
            XrSceneNodeV1 {
                node_id: 2,
                label: "db".to_owned(),
                metric_label: String::new(),
                pos_q16: [0, 0, 131_072],
                taint_tag: 0,
                sealed_safety: false,
            },
        ],
        edges: vec![XrSceneEdgeV1 {
            from_node: 1,
            to_node: 2,
            weight_bps: 7_500,
        }],
    };
    let bytes = delta.sanitize_and_encode()?;

    let mut expected = Vec::new();
    expected.extend_from_slice(&XR_FRAME_MAGIC);
    expected.extend_from_slice(&XR_FRAME_VERSION.to_le_bytes());
    expected.push(XrFrameKind::SceneDelta as u8);
    expected.push(0);
    expected.extend_from_slice(&7u64.to_le_bytes());
    expected.push(2);
    expected.push(1);
    expected.extend_from_slice(&2u16.to_le_bytes());
    expected.extend_from_slice(&1u16.to_le_bytes());
    // node 1
    expected.extend_from_slice(&1u32.to_le_bytes());
    expected.extend_from_slice(&65_536i32.to_le_bytes());
    expected.extend_from_slice(&(-65_536i32).to_le_bytes());
    expected.extend_from_slice(&0i32.to_le_bytes());
    expected.extend_from_slice(&XR_TAINT_OVERLAY_TAG.to_le_bytes());
    expected.push(1);
    expected.extend_from_slice(&3u16.to_le_bytes());
    expected.extend_from_slice(b"api");
    expected.extend_from_slice(&4u16.to_le_bytes());
    expected.extend_from_slice(b"12ms");
    // node 2
    expected.extend_from_slice(&2u32.to_le_bytes());
    expected.extend_from_slice(&0i32.to_le_bytes());
    expected.extend_from_slice(&0i32.to_le_bytes());
    expected.extend_from_slice(&131_072i32.to_le_bytes());
    expected.extend_from_slice(&0u16.to_le_bytes());
    expected.push(0);
    expected.extend_from_slice(&2u16.to_le_bytes());
    expected.extend_from_slice(b"db");
    expected.extend_from_slice(&0u16.to_le_bytes());
    // edge 1->2
    expected.extend_from_slice(&1u32.to_le_bytes());
    expected.extend_from_slice(&2u32.to_le_bytes());
    expected.extend_from_slice(&7_500u16.to_le_bytes());

    assert_eq!(bytes, expected);
    assert_eq!(XrSceneDeltaV1::decode(&bytes)?, delta);

    let proposal = XrIntentProposalV1 {
        proposal_id: 9,
        target_node_id: 1,
        mode: XrProposalMode::Stage,
        biometric_step_up_required: true,
        prompt: "scale 10x".to_owned(),
    };
    let p_bytes = proposal.sanitize_and_encode()?;

    let mut p_expected = Vec::new();
    p_expected.extend_from_slice(&XR_FRAME_MAGIC);
    p_expected.extend_from_slice(&XR_FRAME_VERSION.to_le_bytes());
    p_expected.push(XrFrameKind::IntentProposal as u8);
    p_expected.push(0);
    p_expected.extend_from_slice(&9u64.to_le_bytes());
    p_expected.extend_from_slice(&1u32.to_le_bytes());
    p_expected.push(0);
    p_expected.push(1);
    p_expected.extend_from_slice(&9u16.to_le_bytes());
    p_expected.extend_from_slice(b"scale 10x");

    assert_eq!(p_bytes, p_expected);
    assert_eq!(XrIntentProposalV1::decode(&p_bytes)?, proposal);
    Ok(())
}

#[test]
fn scrubs_ansi_c1_osc_c0_bidi_variation_selector_and_unicode_tags() -> Result<(), XrError> {
    let hostile = " \x1B[31mapi\x1B[0m\u{009B}1m\x1B]0;evil\x07\x00\u{202E}\u{FE0F}\u{E0041}-gw ";
    let delta = XrSceneDeltaV1 {
        epoch: 1,
        fidelity_tier: 0,
        sealed_safety: true,
        nodes: vec![sample_node(1, hostile, "\x1B]2;title\x1B\\42ms\u{200B}")],
        edges: Vec::new(),
    };
    let bytes = delta.sanitize_and_encode()?;
    let decoded = XrSceneDeltaV1::decode(&bytes)?;
    assert_eq!(decoded.nodes[0].label, "api-gw");
    assert_eq!(decoded.nodes[0].metric_label, "42ms");

    let proposal = XrIntentProposalV1 {
        proposal_id: 2,
        target_node_id: 1,
        mode: XrProposalMode::Stage,
        biometric_step_up_required: true,
        prompt: hostile.to_owned(),
    };
    let p_bytes = proposal.sanitize_and_encode()?;
    let p_decoded = XrIntentProposalV1::decode(&p_bytes)?;
    assert_eq!(p_decoded.prompt, "api-gw");
    Ok(())
}

#[test]
fn scene_delta_rejects_bounds_taint_and_header_violations() -> Result<(), XrError> {
    // > 256 nodes
    let too_many_nodes = XrSceneDeltaV1 {
        epoch: 1,
        fidelity_tier: 0,
        sealed_safety: false,
        nodes: (1..=(MAX_XR_NODES as u32 + 1))
            .map(|id| sample_node(id, "n", ""))
            .collect(),
        edges: Vec::new(),
    };
    assert_eq!(
        too_many_nodes.sanitize_and_encode(),
        Err(XrError::TooManyNodes)
    );

    // > 512 edges
    let too_many_edges = XrSceneDeltaV1 {
        epoch: 1,
        fidelity_tier: 0,
        sealed_safety: false,
        nodes: vec![sample_node(1, "n", "")],
        edges: (0..=MAX_XR_EDGES)
            .map(|_| XrSceneEdgeV1 {
                from_node: 1,
                to_node: 1,
                weight_bps: 100,
            })
            .collect(),
    };
    assert_eq!(
        too_many_edges.sanitize_and_encode(),
        Err(XrError::TooManyEdges)
    );

    // dangling edge endpoint
    let dangling = XrSceneDeltaV1 {
        epoch: 1,
        fidelity_tier: 0,
        sealed_safety: false,
        nodes: vec![sample_node(1, "n", "")],
        edges: vec![XrSceneEdgeV1 {
            from_node: 1,
            to_node: 99,
            weight_bps: 100,
        }],
    };
    assert_eq!(dangling.sanitize_and_encode(), Err(XrError::InvalidNodeId));

    // duplicate node_id
    let dup = XrSceneDeltaV1 {
        epoch: 1,
        fidelity_tier: 0,
        sealed_safety: false,
        nodes: vec![sample_node(1, "a", ""), sample_node(1, "b", "")],
        edges: Vec::new(),
    };
    assert_eq!(dup.sanitize_and_encode(), Err(XrError::DuplicateNodeId));

    // node_id == 0
    let zero_node = XrSceneDeltaV1 {
        epoch: 1,
        fidelity_tier: 0,
        sealed_safety: false,
        nodes: vec![sample_node(0, "a", "")],
        edges: Vec::new(),
    };
    assert_eq!(zero_node.sanitize_and_encode(), Err(XrError::InvalidNodeId));

    // epoch == 0
    let zero_epoch = XrSceneDeltaV1 {
        epoch: 0,
        fidelity_tier: 0,
        sealed_safety: false,
        nodes: Vec::new(),
        edges: Vec::new(),
    };
    assert_eq!(zero_epoch.sanitize_and_encode(), Err(XrError::InvalidEpoch));

    // out-of-range coord
    let mut bad_coord = sample_node(1, "a", "");
    bad_coord.pos_q16[0] = MAX_XR_COORD_Q16 + 1;
    assert_eq!(
        XrSceneDeltaV1 {
            epoch: 1,
            fidelity_tier: 0,
            sealed_safety: false,
            nodes: vec![bad_coord],
            edges: Vec::new(),
        }
        .sanitize_and_encode(),
        Err(XrError::CoordinateOutOfRange)
    );

    // invalid taint tag
    let mut bad_taint = sample_node(1, "a", "");
    bad_taint.taint_tag = 0x0007;
    assert_eq!(
        XrSceneDeltaV1 {
            epoch: 1,
            fidelity_tier: 0,
            sealed_safety: false,
            nodes: vec![bad_taint],
            edges: Vec::new(),
        }
        .sanitize_and_encode(),
        Err(XrError::InvalidTaintTag)
    );

    // fidelity_tier == 5
    assert_eq!(
        XrSceneDeltaV1 {
            epoch: 1,
            fidelity_tier: 5,
            sealed_safety: false,
            nodes: Vec::new(),
            edges: Vec::new(),
        }
        .sanitize_and_encode(),
        Err(XrError::InvalidFidelityTier)
    );

    // weight_bps == 10_001
    assert_eq!(
        XrSceneDeltaV1 {
            epoch: 1,
            fidelity_tier: 0,
            sealed_safety: false,
            nodes: vec![sample_node(1, "a", "")],
            edges: vec![XrSceneEdgeV1 {
                from_node: 1,
                to_node: 1,
                weight_bps: 10_001,
            }],
        }
        .sanitize_and_encode(),
        Err(XrError::InvalidEdgeWeight)
    );

    // > 64 KiB frame rejected on decode
    assert_eq!(
        XrSceneDeltaV1::decode(&vec![0u8; MAX_XR_FRAME_BYTES + 1]),
        Err(XrError::FrameTooLarge)
    );

    // valid frame mutated for bad magic/version/kind/reserved/trailing/truncated
    let valid = XrSceneDeltaV1 {
        epoch: 1,
        fidelity_tier: 0,
        sealed_safety: false,
        nodes: vec![sample_node(1, "a", "")],
        edges: Vec::new(),
    }
    .sanitize_and_encode()?;

    let mut bad_magic = valid.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        XrSceneDeltaV1::decode(&bad_magic),
        Err(XrError::InvalidMagic)
    );

    let mut bad_ver = valid.clone();
    bad_ver[4] = 2;
    assert_eq!(
        XrSceneDeltaV1::decode(&bad_ver),
        Err(XrError::UnsupportedVersion)
    );

    let mut bad_kind = valid.clone();
    bad_kind[6] = 9;
    assert_eq!(
        XrSceneDeltaV1::decode(&bad_kind),
        Err(XrError::UnknownFrameKind)
    );

    let mut bad_reserved = valid.clone();
    bad_reserved[7] = 1;
    assert_eq!(
        XrSceneDeltaV1::decode(&bad_reserved),
        Err(XrError::UnknownFrameKind)
    );

    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(
        XrSceneDeltaV1::decode(&trailing),
        Err(XrError::TrailingBytes)
    );

    assert_eq!(
        XrSceneDeltaV1::decode(&valid[..valid.len() - 1]),
        Err(XrError::TruncatedFrame)
    );
    Ok(())
}

#[test]
fn intent_proposal_enforces_inv4_and_inv8_on_encode_and_decode() -> Result<(), XrError> {
    for forbidden_mode in [XrProposalMode::Confirm, XrProposalMode::Apply] {
        let bad = XrIntentProposalV1 {
            proposal_id: 1,
            target_node_id: 1,
            mode: forbidden_mode,
            biometric_step_up_required: true,
            prompt: "deploy".to_owned(),
        };
        assert_eq!(
            bad.sanitize_and_encode(),
            Err(XrError::VoiceMutationForbidden)
        );
    }

    let no_bio = XrIntentProposalV1 {
        proposal_id: 1,
        target_node_id: 1,
        mode: XrProposalMode::Stage,
        biometric_step_up_required: false,
        prompt: "deploy".to_owned(),
    };
    assert_eq!(
        no_bio.sanitize_and_encode(),
        Err(XrError::BiometricStepUpRequired)
    );

    let valid = XrIntentProposalV1 {
        proposal_id: 4,
        target_node_id: 2,
        mode: XrProposalMode::Stage,
        biometric_step_up_required: true,
        prompt: "investigate latency".to_owned(),
    }
    .sanitize_and_encode()?;

    // mode offset = header(8) + proposal_id(8) + target_node_id(4) = 20
    let mode_offset = XR_FRAME_HEADER_BYTES + 8 + 4;
    let bio_offset = mode_offset + 1;

    for raw_mode in [1u8, 2u8] {
        let mut tampered = valid.clone();
        tampered[mode_offset] = raw_mode;
        assert_eq!(
            XrIntentProposalV1::decode(&tampered),
            Err(XrError::VoiceMutationForbidden)
        );
    }

    let mut unknown_mode = valid.clone();
    unknown_mode[mode_offset] = 7;
    assert_eq!(
        XrIntentProposalV1::decode(&unknown_mode),
        Err(XrError::UnknownProposalMode)
    );

    let mut tampered_bio = valid;
    tampered_bio[bio_offset] = 0;
    assert_eq!(
        XrIntentProposalV1::decode(&tampered_bio),
        Err(XrError::BiometricStepUpRequired)
    );
    Ok(())
}

#[test]
fn xr_peer_opcodes_are_disjoint_from_neighbor_ranges() {
    use srx_proto::rpc_kind;

    let xr_ops = [
        rpc_kind::CMD_XR_SCENE_DELTA_GET,
        rpc_kind::CMD_XR_INTENT_STAGE,
        rpc_kind::CMD_XR_INTENT_LIST,
    ];
    assert_eq!(xr_ops, [0x0A30, 0x0A31, 0x0A32]);
    assert_eq!(rpc_kind::XR_PEER_RANGE_START, 0x0A30);
    assert_eq!(rpc_kind::XR_PEER_RANGE_END, 0x0A32);
    for op in xr_ops {
        assert_ne!(op, rpc_kind::VOICE_START);
        assert_ne!(op, rpc_kind::CMD_MESH_ENABLE);
        assert!(!(rpc_kind::HAVO_RANGE_START..=rpc_kind::ENVELOPE_RANGE_END).contains(&op));
    }
}
