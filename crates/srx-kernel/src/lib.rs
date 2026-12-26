#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure in-memory control-plane contracts, RFC 8785 JCS, config resolver, and `PlanEngine`.

mod audit;
mod breaker;
mod broker;
mod config;
mod dag;
mod jcs;
mod lease;
mod mdm;
mod plan;
mod plugin;
mod report;
mod swarm;
mod sync_queue;
mod t3_import;
mod tasks;

pub(crate) const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

use serde::{Deserialize, Serialize};
use uuid::Uuid;

// Canonical shared contracts re-exported from srx-proto and srx-policy.
pub use srx_policy::{
    LinearSecretMatcher, PolicyEngine, PolicyVerdict, ReportPolicyError, SecretMatcher,
};
pub use srx_proto::{
    ApprovalReceipt, AutonomyMode, ByteOffset, ChangeId, CharOffset, ConfigLayer, ConflictPolicy,
    ContentDigest, DonorProfile, EgressTier, IdempotencyKey, IncidentAlert, LeaseOrigin,
    MeshPrivateScope, OfflineMutationKind, Oid, ProximityPosture, RepoHashAlgo, ReportDraft,
    ReportKind, ReportReceipt, ReportSymptomKind, ReportValidationResult, SandboxTier, SessionId,
    SessionTierOverride, Sha256Digest, Sha384Digest, SpanId, SurfaceKind, TraceContext, TraceId,
    TrustRank, Utf16UnitOffset,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaskId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CampaignId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LeaseId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkerId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CheckpointId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutboxSeq(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Generation(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MicroUsd(pub u64);

pub use audit::*;
pub use breaker::*;
pub use broker::*;
pub use config::*;
pub use dag::*;
pub use jcs::{MAX_JCS_DEPTH, canonicalize_json_str, to_jcs};
pub use lease::*;
pub use mdm::*;
pub use plan::*;
pub use plugin::*;
pub use report::*;
pub use swarm::*;
pub use sync_queue::*;
pub use t3_import::*;
pub use tasks::*;

#[cfg(test)]
mod invisible_format_tests {
    use super::is_invisible_format;

    #[test]
    fn blocks_hangul_filler_and_invisible_confusables() {
        assert!(is_invisible_format('\u{3164}'));
        assert!(is_invisible_format('\u{115F}'));
        assert!(is_invisible_format('\u{1160}'));
        assert!(is_invisible_format('\u{FFA0}'));
        assert!(is_invisible_format('\u{202E}'));
        assert!(!is_invisible_format('a'));
        assert!(!is_invisible_format(' '));
    }
}
