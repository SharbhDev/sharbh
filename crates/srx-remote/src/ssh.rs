//! Transactional managed remote `srxd` activation and rollback (`FF-111`, `TC-33`,
//! `specs/compute.md` §6.2).

use crate::{RemoteError, hex_encode, sha256_bytes, validate_cli_identifier, validate_short_id};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use srx_proto::{ProtoVersion, Sha256Digest};
use std::collections::BTreeMap;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

const REMOTE_SRXD_DOMAIN: &[u8] = b"SRX-REMOTE-SRXD-V1\0";
/// Maximum staged remote `srxd` binary payload size (`128 MiB`).
pub const MAX_STAGED_BINARY_BYTES: usize = 128 * 1024 * 1024;
/// Maximum distinct staging targets tracked simultaneously.
pub const MAX_STAGED_TARGETS: usize = 64;
/// Maximum pending staged artifact refs tracked simultaneously.
pub const MAX_STAGED_REFS: usize = 256;
/// Maximum allowed health probe timeout in milliseconds (`10 min`).
pub const MAX_HEALTH_TIMEOUT_MS: u64 = 600_000;

fn validate_target_id(target_id: &str) -> Result<(), RemoteError> {
    validate_cli_identifier("target_id", target_id, 128)
}

/// Signed upgrade plan uploaded to a versioned remote staging path (`specs/compute.md` §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteServerPlan {
    pub target_id: String,
    pub binary_sha256: Sha256Digest,
    #[serde(with = "srx_proto::codec::fixed_bytes_64")]
    pub ed25519_sig: [u8; 64],
    pub min_protocol_ver: ProtoVersion,
    pub release_epoch_ns: i64,
    pub health_timeout_ms: u64,
}

fn plan_signing_bytes(plan: &RemoteServerPlan) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96 + plan.target_id.len());
    buf.extend_from_slice(REMOTE_SRXD_DOMAIN);
    buf.extend_from_slice(&(plan.target_id.len() as u64).to_le_bytes());
    buf.extend_from_slice(plan.target_id.as_bytes());
    buf.extend_from_slice(&plan.binary_sha256.0);
    buf.extend_from_slice(&plan.min_protocol_ver.major.to_le_bytes());
    buf.extend_from_slice(&plan.min_protocol_ver.minor.to_le_bytes());
    buf.extend_from_slice(&plan.release_epoch_ns.to_le_bytes());
    buf.extend_from_slice(&plan.health_timeout_ms.to_le_bytes());
    buf
}

/// Signs a [`RemoteServerPlan`] with the release Ed25519 signing key.
pub fn sign_remote_server_plan(
    signing_key: &SigningKey,
    mut plan: RemoteServerPlan,
) -> RemoteServerPlan {
    plan.ed25519_sig = signing_key.sign(&plan_signing_bytes(&plan)).to_bytes();
    plan
}

/// Normative transactional SSH activation trait (`specs/compute.md` §6.2).
#[async_trait]
pub trait ManagedRemoteServer: Send + Sync {
    async fn stage_and_verify(&self, plan: &RemoteServerPlan) -> Result<String, RemoteError>;
    async fn activate_with_rollback(
        &self,
        plan: &RemoteServerPlan,
        staged_ref: &str,
    ) -> Result<(), RemoteError>;
}

struct StagedArtifact {
    target_id: String,
    binary_sha256: [u8; 32],
    release_epoch_ns: i64,
}

struct ActivatorState {
    active_ref: String,
    previous_ref: Option<String>,
    active_epoch_ns: i64,
    staged_bytes: BTreeMap<String, Vec<u8>>,
    staged_refs: BTreeMap<String, StagedArtifact>,
    probe_should_pass: bool,
}

/// In-memory transactional SSH activator verifying digest, signature, protocol floor,
/// monotonic `release_epoch_ns`, and atomic symlink rollback on health-probe fault.
pub struct TransactionalSshActivator {
    verifying_key: [u8; 32],
    host_protocol_ver: ProtoVersion,
    state: Mutex<ActivatorState>,
}

impl TransactionalSshActivator {
    pub fn new(
        verifying_key: [u8; 32],
        host_protocol_ver: ProtoVersion,
        initial_ref: impl Into<String>,
        initial_epoch_ns: i64,
    ) -> Self {
        Self {
            verifying_key,
            host_protocol_ver,
            state: Mutex::new(ActivatorState {
                active_ref: initial_ref.into(),
                previous_ref: None,
                active_epoch_ns: initial_epoch_ns,
                staged_bytes: BTreeMap::new(),
                staged_refs: BTreeMap::new(),
                probe_should_pass: true,
            }),
        }
    }

    /// Uploads candidate binary bytes to staging for subsequent `stage_and_verify`.
    pub fn upload_candidate_bytes(
        &self,
        target_id: &str,
        bytes: Vec<u8>,
    ) -> Result<(), RemoteError> {
        validate_target_id(target_id)?;
        if bytes.is_empty() || bytes.len() > MAX_STAGED_BINARY_BYTES {
            return Err(RemoteError::InvalidInput(format!(
                "staged binary size must be 1..={MAX_STAGED_BINARY_BYTES} bytes"
            )));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| RemoteError::Storage("activator mutex poisoned".to_owned()))?;
        if !st.staged_bytes.contains_key(target_id) && st.staged_bytes.len() >= MAX_STAGED_TARGETS {
            return Err(RemoteError::InvalidInput(format!(
                "maximum staged targets ({MAX_STAGED_TARGETS}) reached"
            )));
        }
        st.staged_bytes.insert(target_id.to_owned(), bytes);
        Ok(())
    }

    /// Controls deterministic health-probe outcome for rollback tests (`TC-33`).
    pub fn set_health_probe_outcome(&self, pass: bool) -> Result<(), RemoteError> {
        self.state
            .lock()
            .map_err(|_| RemoteError::Storage("activator mutex poisoned".to_owned()))?
            .probe_should_pass = pass;
        Ok(())
    }

    pub fn active_ref(&self) -> Result<String, RemoteError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| RemoteError::Storage("activator mutex poisoned".to_owned()))?
            .active_ref
            .clone())
    }

    pub fn active_epoch_ns(&self) -> Result<i64, RemoteError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| RemoteError::Storage("activator mutex poisoned".to_owned()))?
            .active_epoch_ns)
    }

    fn verify_plan(
        &self,
        plan: &RemoteServerPlan,
        active_epoch_ns: i64,
    ) -> Result<(), RemoteError> {
        validate_target_id(&plan.target_id)?;
        if plan.binary_sha256.0 == [0u8; 32] {
            return Err(RemoteError::InvalidInput(
                "binary_sha256 must not be all-zero".to_owned(),
            ));
        }
        if plan.health_timeout_ms == 0 || plan.health_timeout_ms > MAX_HEALTH_TIMEOUT_MS {
            return Err(RemoteError::InvalidInput(format!(
                "health_timeout_ms must be within 1..={MAX_HEALTH_TIMEOUT_MS}"
            )));
        }
        let req_ver = (plan.min_protocol_ver.major, plan.min_protocol_ver.minor);
        let host_ver = (self.host_protocol_ver.major, self.host_protocol_ver.minor);
        if req_ver.0 != host_ver.0 || req_ver.1 > host_ver.1 {
            return Err(RemoteError::ProtocolTooOld {
                required: format!("{}.{}", req_ver.0, req_ver.1),
                host: format!("{}.{}", host_ver.0, host_ver.1),
            });
        }
        if plan.release_epoch_ns <= 0 || plan.release_epoch_ns <= active_epoch_ns {
            return Err(RemoteError::DowngradeRejected {
                active_epoch_ns,
                candidate_epoch_ns: plan.release_epoch_ns,
            });
        }
        if bool::from(self.verifying_key.ct_eq(&[0u8; 32])) {
            return Err(RemoteError::SignatureInvalid(
                "verifying key must not be all-zero".to_owned(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&self.verifying_key)
            .map_err(|_| RemoteError::SignatureInvalid("invalid verifying key".to_owned()))?;
        let sig = Signature::from_bytes(&plan.ed25519_sig);
        vk.verify_strict(&plan_signing_bytes(plan), &sig)
            .map_err(|_| {
                RemoteError::SignatureInvalid("RemoteServerPlan signature invalid".to_owned())
            })
    }
}

#[async_trait]
impl ManagedRemoteServer for TransactionalSshActivator {
    async fn stage_and_verify(&self, plan: &RemoteServerPlan) -> Result<String, RemoteError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| RemoteError::Storage("activator mutex poisoned".to_owned()))?;
        self.verify_plan(plan, st.active_epoch_ns)?;
        let candidate = st.staged_bytes.get(&plan.target_id).ok_or_else(|| {
            RemoteError::InvalidInput(format!("no staged binary for '{}'", plan.target_id))
        })?;
        let actual_digest = sha256_bytes(candidate);
        if !bool::from(actual_digest.ct_eq(&plan.binary_sha256.0)) {
            return Err(RemoteError::DigestMismatch(format!(
                "staged binary digest mismatch for '{}'",
                plan.target_id
            )));
        }
        let active_epoch = st.active_epoch_ns;
        st.staged_refs
            .retain(|_, a| a.release_epoch_ns > active_epoch);
        let staged_ref = format!(
            "staging/{}/{}-{}",
            plan.target_id,
            plan.release_epoch_ns,
            &hex_encode(&actual_digest)[..12]
        );
        if !st.staged_refs.contains_key(&staged_ref) && st.staged_refs.len() >= MAX_STAGED_REFS {
            return Err(RemoteError::InvalidInput(format!(
                "maximum staged refs ({MAX_STAGED_REFS}) reached"
            )));
        }
        st.staged_refs.insert(
            staged_ref.clone(),
            StagedArtifact {
                target_id: plan.target_id.clone(),
                binary_sha256: actual_digest,
                release_epoch_ns: plan.release_epoch_ns,
            },
        );
        Ok(staged_ref)
    }

    async fn activate_with_rollback(
        &self,
        plan: &RemoteServerPlan,
        staged_ref: &str,
    ) -> Result<(), RemoteError> {
        validate_short_id("staged_ref", staged_ref, 256)?;
        let mut st = self
            .state
            .lock()
            .map_err(|_| RemoteError::Storage("activator mutex poisoned".to_owned()))?;
        self.verify_plan(plan, st.active_epoch_ns)?;
        let Some(staged) = st.staged_refs.get(staged_ref) else {
            return Err(RemoteError::InvalidInput(format!(
                "unknown staged_ref '{staged_ref}'"
            )));
        };
        if staged.target_id != plan.target_id {
            return Err(RemoteError::InvalidInput(format!(
                "staged_ref '{staged_ref}' belongs to '{}', not '{}'",
                staged.target_id, plan.target_id
            )));
        }
        if !bool::from(staged.binary_sha256.ct_eq(&plan.binary_sha256.0)) {
            return Err(RemoteError::DigestMismatch(format!(
                "staged_ref '{staged_ref}' digest does not match plan"
            )));
        }
        if staged.release_epoch_ns != plan.release_epoch_ns {
            return Err(RemoteError::DowngradeRejected {
                active_epoch_ns: st.active_epoch_ns,
                candidate_epoch_ns: staged.release_epoch_ns,
            });
        }

        // Atomic symlink switch.
        let prior_ref = st.active_ref.clone();
        let prior_epoch = st.active_epoch_ns;
        let prior_prev = st.previous_ref.clone();
        st.previous_ref = Some(prior_ref.clone());
        st.active_ref = staged_ref.to_owned();
        st.active_epoch_ns = plan.release_epoch_ns;

        // Run health probe; roll back atomically on failure.
        if !st.probe_should_pass {
            st.active_ref = prior_ref;
            st.active_epoch_ns = prior_epoch;
            st.previous_ref = prior_prev;
            return Err(RemoteError::HealthProbeFailed(format!(
                "probe failed for '{staged_ref}' within {} ms",
                plan.health_timeout_ms
            )));
        }
        let new_epoch = st.active_epoch_ns;
        st.staged_refs.retain(|_, a| a.release_epoch_ns > new_epoch);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn verify_plan_rejects_excessive_timeout_non_positive_epoch_and_major_mismatch() {
        let sk = test_key();
        let vk = sk.verifying_key().to_bytes();
        let act =
            TransactionalSshActivator::new(vk, ProtoVersion { major: 2, minor: 0 }, "v0", -10);
        let digest = Sha256Digest(sha256_bytes(b"bin"));

        let bad_timeout = sign_remote_server_plan(
            &sk,
            RemoteServerPlan {
                target_id: "node-1".to_owned(),
                binary_sha256: digest,
                ed25519_sig: [0u8; 64],
                min_protocol_ver: ProtoVersion { major: 2, minor: 0 },
                release_epoch_ns: 100,
                health_timeout_ms: MAX_HEALTH_TIMEOUT_MS + 1,
            },
        );
        assert!(matches!(
            act.verify_plan(&bad_timeout, -10),
            Err(RemoteError::InvalidInput(_))
        ));

        let neg_epoch = sign_remote_server_plan(
            &sk,
            RemoteServerPlan {
                target_id: "node-1".to_owned(),
                binary_sha256: digest,
                ed25519_sig: [0u8; 64],
                min_protocol_ver: ProtoVersion { major: 2, minor: 0 },
                release_epoch_ns: -5,
                health_timeout_ms: 1_000,
            },
        );
        assert!(matches!(
            act.verify_plan(&neg_epoch, -10),
            Err(RemoteError::DowngradeRejected { .. })
        ));

        let major_mismatch = sign_remote_server_plan(
            &sk,
            RemoteServerPlan {
                target_id: "node-1".to_owned(),
                binary_sha256: digest,
                ed25519_sig: [0u8; 64],
                min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
                release_epoch_ns: 100,
                health_timeout_ms: 1_000,
            },
        );
        assert!(matches!(
            act.verify_plan(&major_mismatch, -10),
            Err(RemoteError::ProtocolTooOld { .. })
        ));
    }
}
