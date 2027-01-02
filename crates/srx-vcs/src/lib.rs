#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! VCS facade: isolated `gix` reader, hardened `git` writer, `ghost-odb`, CoW worktrees,
//! `PlainFolder` guard, `.worktreeinclude` runner, and `RefineryQueue`.

#[cfg(feature = "runtime")]
mod audit;
#[cfg(feature = "runtime")]
mod blame;
#[cfg(feature = "runtime")]
mod bootstrap;
#[cfg(feature = "runtime")]
mod contract_saga;
#[cfg(feature = "runtime")]
mod cow;
#[cfg(feature = "runtime")]
mod delta;
#[cfg(feature = "runtime")]
mod ghost;
#[cfg(feature = "runtime")]
mod git_writer;
#[cfg(feature = "runtime")]
mod gix_reader;
mod hunk;
#[cfg(feature = "runtime")]
mod refinery;
#[cfg(feature = "runtime")]
mod reftable;
#[cfg(feature = "runtime")]
mod runner;
#[cfg(feature = "runtime")]
mod schema;
pub use shakh::swimlane;
mod types;

#[cfg(feature = "runtime")]
pub use audit::{ConfigAudit, ConfigAuditFinding, ConfigAuditReport, ConfigAuditSeverity};
#[cfg(feature = "runtime")]
pub use blame::{
    AiBlameStore, InMemoryAiBlameIndex, compute_patch_hash, compute_prompt_digest,
    extract_change_id_from_message,
};
#[cfg(feature = "runtime")]
pub use bootstrap::{PlainFolderGuard, SafeWorktreeBootstrapRunner, WorkspaceKind};
#[cfg(feature = "runtime")]
pub use contract_saga::{
    CompensatingRevertPlan, PartialFailureRecovery, advance_ref_cas, plan_compensating_revert,
    prepare_staging_ref, read_ref_oid, recover_after_partial_failure, staging_ref_for_batch,
    validate_contract_dag, verify_compensating_revert_on_staging,
};
#[cfg(feature = "runtime")]
pub use cow::{
    CowFailure, CowProbeError, CowStrategyBackend, NativeCowStrategyBackend, StagingCleanup,
    StagingCleanupReport, WorktreeProvisionOptions,
};
#[cfg(feature = "runtime")]
pub use delta::{
    AnchoredReviewComment, DeltaAcpEvent, DeltaAuthorKind, DeltaLog, DeltaOp, DeltaOpInput,
    DeltaVirtualWorktree, MAX_ANCHORED_COMMENTS, MAX_DELTA_OPS, MAX_DELTA_SUMMARY_BYTES,
    MAX_VIRTUAL_WORKTREES, build_self_hosted_thread_link,
};
#[cfg(feature = "runtime")]
pub use ghost::{
    GhostGcReport, GhostLedgerEntry, GhostOdbConfig, GhostOdbManager, GhostPhase,
    GhostRollbackReport, MAX_GHOST_UNTRACKED_FILE_BYTES, validate_ghost_worktree_root,
};
#[cfg(feature = "runtime")]
pub use git_writer::{HardenedGitWriter, clone_worktree_cow};
#[cfg(feature = "runtime")]
pub use gix_reader::{GixVcsReader, scan_range_metrics};
#[cfg(feature = "runtime")]
pub use hunk::group_hunks_deterministically;
pub use hunk::{
    ChangedFileHunks, GitCommitDraft, GitStashEntry, GutterDiffHunk, GutterHunkKind,
    HostingProvider, LineBlameAnnotation, MAX_GUTTER_DIFF_LINES, MAX_REL_PATH_BYTES,
    build_hosting_permalink, build_hunk_stage_patch, build_line_stage_patch, compute_gutter_hunks,
    compute_symbol_fingerprint, revert_hunk_in_text,
};
#[cfg(feature = "runtime")]
pub use refinery::{
    ConflictResolutionAction, InMemoryTasteDiffFeed, LocalRefineryQueue, MAX_REFINERY_QUEUE_ITEMS,
    MIN_MERGE_TREE_GIT_VERSION, MergeTreeOutcome, RefineryRecoveryPlan, TIER0_GIT_PROBE_TIMEOUT,
    Tier0IntentOverlap, evaluate_tier0_conflicts, supports_git_merge_tree_write_tree,
    tier01_leaf_conflicts_total, tier2_conflicts_from_merge_outcome,
};
#[cfg(feature = "runtime")]
pub use reftable::{
    MAX_REFTABLE_BYTES, MAX_REFTABLE_REFS, MAX_REFTABLE_TABLES, MAX_SYMREF_DEPTH, REFTABLE_MAGIC,
    ReftableHeader, ReftableRefRecord, ReftableSelfCheckReport, ReftableStack, ReftableTable,
    ReftableValue, ReftableVersion, parse_reftable_bytes, verify_git3_reftable_roundtrip,
};
#[cfg(feature = "runtime")]
pub use runner::{
    DEFAULT_MAX_STDERR_BYTES, DEFAULT_MAX_STDOUT_BYTES, GitCapabilities, GitVersion,
    HardenedGitRunner, MAX_REF_NAME_BYTES, MAX_STDERR_TAIL_BYTES, RetryPolicy,
    format_windows_long_path, oid_to_hex, parse_git_version, parse_oid_hex,
    retry_on_sharing_violation, to_windows_long_path, validate_no_flag_prefix, validate_ref_name,
    validate_remote_url, validate_single_segment, zero_oid_hex,
};
#[cfg(feature = "runtime")]
pub use schema::{validate_canonical_oid, validate_sql_oid_check, validate_uuid16};
pub use swimlane::{
    ConflictChoice, MergeRegion, MergeViewError, SwimlaneCommit, SwimlaneEdge, SwimlaneEdgeKind,
    SwimlaneGraph, SwimlaneRow, ThreeWayMergeView,
};
pub use types::*;
