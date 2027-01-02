//! Daemon-side `xr_peer_v1` handshake gate, read-only `PNXR` scene projection,
//! and stage-only `Lane::Review` intent queue (`Prangri ADR-0021`, `P-06 §4`).
//!
//! Zero 3D canvas code, zero OS XR SDK dependencies, and zero direct mutations:
//! every decoded `XrIntentProposalV1` queues strictly for human review with
//! `biometric_step_up_required = true` (`inv-4-voice-only-mutation` + `inv-8`).

use crate::{DaemonError, DaemonRuntime};
use srx_proto::{
    EXT_CAP_XR_PEER_V1, MAX_XR_FIDELITY_TIER, SocketPlane, XrError, XrIntentListRespV1,
    XrIntentProposalV1, XrIntentStageReqV1, XrIntentStageRespV1, XrSceneDeltaGetReqV1,
    XrSceneDeltaGetRespV1, XrSceneDeltaV1, XrSceneNodeV1, XrStagedProposalSummaryV1, rpc_kind,
};
use std::sync::atomic::Ordering;

/// Maximum number of unreviewed `xr_peer_v1` proposals held in `Lane::Review`.
pub const MAX_STAGED_XR_PROPOSALS: usize = 64;

/// Verifies that the peer negotiated [`EXT_CAP_XR_PEER_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_xr_peer_cap(negotiated_ext_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_ext_caps
        .iter()
        .any(|tok| tok == EXT_CAP_XR_PEER_V1)
    {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_XR_PEER_V1}'"
    )))
}

fn reject_worker_plane(plane: SocketPlane, kind: u16) -> Result<(), DaemonError> {
    if matches!(plane, SocketPlane::Worker) {
        return Err(DaemonError::UnauthorizedPlane(kind));
    }
    Ok(())
}

impl DaemonRuntime {
    /// Handles `CMD_XR_SCENE_DELTA_GET` (`0x0A30`, `Lane::Review`, read-only).
    pub fn handle_xr_scene_delta_get(
        &self,
        plane: SocketPlane,
        req: &XrSceneDeltaGetReqV1,
    ) -> Result<XrSceneDeltaGetRespV1, DaemonError> {
        reject_worker_plane(plane, rpc_kind::CMD_XR_SCENE_DELTA_GET)?;
        if req.fidelity_tier > MAX_XR_FIDELITY_TIER {
            return Err(DaemonError::BadRequest(
                XrError::InvalidFidelityTier.to_string(),
            ));
        }
        let epoch = self.xr_scene_epoch.fetch_add(1, Ordering::Relaxed) + 1;
        let label = self
            .config
            .workspace_root
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("workspace")
            .to_owned();
        let delta = XrSceneDeltaV1 {
            epoch,
            fidelity_tier: req.fidelity_tier,
            sealed_safety: req.sealed_safety,
            nodes: vec![XrSceneNodeV1 {
                node_id: 1,
                label,
                metric_label: "readonly".to_owned(),
                pos_q16: [0, 0, 0],
                taint_tag: 0,
                sealed_safety: req.sealed_safety,
            }],
            edges: Vec::new(),
        };
        let pnxr_frame = delta
            .sanitize_and_encode()
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        Ok(XrSceneDeltaGetRespV1 { epoch, pnxr_frame })
    }

    /// Handles `CMD_XR_INTENT_STAGE` (`0x0A31`, `Lane::Review`, stage-only).
    pub fn handle_xr_intent_stage(
        &self,
        plane: SocketPlane,
        req: &XrIntentStageReqV1,
    ) -> Result<XrIntentStageRespV1, DaemonError> {
        reject_worker_plane(plane, rpc_kind::CMD_XR_INTENT_STAGE)?;
        let proposal = XrIntentProposalV1::decode(&req.pnxr_frame).map_err(|err| match err {
            XrError::VoiceMutationForbidden | XrError::BiometricStepUpRequired => {
                DaemonError::Policy(err.to_string())
            }
            other => DaemonError::BadRequest(other.to_string()),
        })?;
        let mut queue = self
            .xr_staged_proposals
            .lock()
            .map_err(|_| DaemonError::Store("xr staging queue lock poisoned".to_owned()))?;
        if queue.iter().any(|p| p.proposal_id == proposal.proposal_id) {
            return Err(DaemonError::BadRequest(
                "duplicate xr proposal_id".to_owned(),
            ));
        }
        if queue.len() >= MAX_STAGED_XR_PROPOSALS {
            return Err(DaemonError::BadRequest(
                "xr review staging queue is full".to_owned(),
            ));
        }
        let resp = XrIntentStageRespV1 {
            proposal_id: proposal.proposal_id,
            target_node_id: proposal.target_node_id,
            staged_prompt: proposal.prompt.clone(),
            lane: "review".to_owned(),
            executed: false,
            biometric_step_up_required: true,
        };
        queue.push_back(proposal);
        Ok(resp)
    }

    /// Handles `CMD_XR_INTENT_LIST` (`0x0A32`, `Lane::Review`, read-only).
    pub fn handle_xr_intent_list(
        &self,
        plane: SocketPlane,
    ) -> Result<XrIntentListRespV1, DaemonError> {
        reject_worker_plane(plane, rpc_kind::CMD_XR_INTENT_LIST)?;
        let queue = self
            .xr_staged_proposals
            .lock()
            .map_err(|_| DaemonError::Store("xr staging queue lock poisoned".to_owned()))?;
        let proposals = queue
            .iter()
            .map(|p| XrStagedProposalSummaryV1 {
                proposal_id: p.proposal_id,
                target_node_id: p.target_node_id,
                prompt: p.prompt.clone(),
                biometric_step_up_required: p.biometric_step_up_required,
            })
            .collect();
        Ok(XrIntentListRespV1 { proposals })
    }
}
