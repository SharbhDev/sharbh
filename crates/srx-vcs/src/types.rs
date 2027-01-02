//! Normative `srx-vcs` traits and types aligned with `specs/collab.md` §2.1.

use serde::{Deserialize, Serialize};
#[cfg(feature = "runtime")]
use srx_proto::{ChangeId, IdempotencyKey, Oid, RepoHashAlgo};
#[cfg(feature = "runtime")]
use std::path::Path;
use thiserror::Error;

/// Deterministic nanosecond clock injected by host runtimes (zero direct `SystemTime::now()`).
pub trait EngineClock: Send + Sync {
    fn now_ns(&self) -> i64;
}

/// Fixed nanosecond clock for deterministic tests and pure headless hosts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FixedClock(pub i64);

impl EngineClock for FixedClock {
    fn now_ns(&self) -> i64 {
        self.0
    }
}

/// Wall-clock [`EngineClock`] backed by `srx_sys::SystemClock`.
#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemVcsClock;

#[cfg(feature = "runtime")]
impl EngineClock for SystemVcsClock {
    fn now_ns(&self) -> i64 {
        use srx_sys::OsClock;
        srx_sys::SystemClock.now_ns()
    }
}

/// Supported storage backends for repository references.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefBackend {
    Files,
    Reftable,
}

/// Strategy that creates an isolated task worktree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorktreeStrategy {
    Clonefile,
    Ficlone,
    RefsCow,
    SparseCheckout,
    StandardWorktree,
}

/// Link mode for one `.worktreeinclude` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootstrapLinkKind {
    Copy,
    Symlink,
}

/// Single entry in `.worktreeinclude`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapEntry {
    pub relative_path: String,
    pub link_kind: BootstrapLinkKind,
    pub sandbox_template: bool,
}

/// Declarative bootstrap manifest for worktrees, read from committed Git `HEAD`.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeBootstrapSpec {
    pub head_oid: Oid,
    pub manifest_path: String,
    pub entries: Vec<BootstrapEntry>,
}

/// Provenance author class for AI blame spans and diff decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorKind {
    Human,
    Agent,
    Mixed,
}

/// Line-level AI provenance record that stores digests only.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiBlameSpan {
    pub change_id: ChangeId,
    pub commit_oid: Oid,
    pub file_path: String,
    pub line_start: u32,
    pub line_end: u32,
    pub author_kind: AuthorKind,
    pub model_id: Option<String>,
    pub session_id: Option<[u8; 16]>,
    pub turn_seq: Option<u32>,
    pub prompt_digest: Option<[u8; 32]>,
    pub patch_hash: [u8; 32],
    pub verification_tier: Option<String>,
}

/// Shadow checkpoint commit that stays outside main branch history.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GhostCommit {
    pub change_id: ChangeId,
    pub checkpoint_id: String,
    pub base_oid: Oid,
    pub tree_oid: Oid,
    pub shadow_ref: String,
    pub created_ns: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_files: Vec<String>,
}

/// Lifecycle state for a `Refinery` merge-queue item or batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefineryState {
    Queued,
    Batched,
    Rebasing,
    Verifying,
    Bisecting,
    ConflictWaiting,
    ReadyToLand,
    Landed,
    Rejected,
}

/// Entry inside the sequential `Refinery` local merge queue.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefineryItem {
    pub queue_id: u64,
    pub idempotency_key: IdempotencyKey,
    pub change_id: ChangeId,
    pub head_oid: Oid,
    pub target_branch: String,
    pub required_lanes: Vec<String>,
    pub state: RefineryState,
}

/// Adaptive-batch `Refinery` execution record.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefineryBatch {
    pub batch_id: u64,
    pub item_ids: Vec<u64>,
    pub head_oid: Oid,
    pub bisect_depth: u8,
    pub state: RefineryState,
}

/// Accepted or rejected diff decision kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffDecision {
    Accepted,
    Rejected,
    EditedBeforeAccept,
}

/// Accepted or rejected diff event for `.srx/taste.md` extraction.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TasteDiffEvent {
    pub event_id: String,
    pub change_id: ChangeId,
    pub repo_id: String,
    pub decision: DiffDecision,
    pub file_path: String,
    pub unified_hunk: String,
    pub reason_code: Option<String>,
    pub reviewer_kind: AuthorKind,
    pub decided_ns: i64,
}

/// Resource limits for bounded revision-range secret scanning (`SRX-ASSURE-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeScanBudget {
    pub max_commits: u32,
    pub max_blobs: u32,
    pub max_total_bytes: u64,
    pub max_single_blob_bytes: u64,
    pub max_wall_ms: u64,
    pub chunk_bytes: usize,
    pub overlap_bytes: usize,
}

impl Default for RangeScanBudget {
    fn default() -> Self {
        Self {
            max_commits: 1_000,
            max_blobs: 10_000,
            max_total_bytes: 64 * 1024 * 1024,
            max_single_blob_bytes: 8 * 1024 * 1024,
            max_wall_ms: 10_000,
            chunk_bytes: 64 * 1024,
            overlap_bytes: 4 * 1024,
        }
    }
}

/// Reason a bounded revision-range secret scan stopped early.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RangeScanCap {
    MaxCommits,
    MaxBlobs,
    MaxTotalBytes,
    MaxSingleBlobBytes,
    MaxWallMs,
    BaseMissingOrShallow,
}

/// Secret finding metadata emitted by [`VcsReader::scan_range_secrets`] (zero plaintext, `K-INV-12`).
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRangeHit {
    pub commit_oid: Oid,
    pub blob_oid: Oid,
    pub path_redacted: String,
    pub rule_id: String,
    pub byte_offset: u64,
}

/// Outcome of [`VcsReader::scan_range_secrets`].
#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RangeScanOutcome {
    Clean,
    Hits(Vec<SecretRangeHit>),
    ResourceExhausted {
        cap: RangeScanCap,
        scanned_blobs: u32,
        scanned_bytes: u64,
    },
}

/// Read-only VCS backend that uses `gix` (`default-features = false`).
#[cfg(feature = "runtime")]
pub trait VcsReader: Send + Sync {
    fn repo_algo(&self) -> Result<RepoHashAlgo, VcsError>;
    fn ref_backend(&self) -> Result<RefBackend, VcsError>;
    fn resolve_ref(&self, ref_name: &str) -> Result<Option<Oid>, VcsError>;
    fn read_blob(&self, oid: &Oid, max_bytes: usize) -> Result<Vec<u8>, VcsError>;
    fn diff_trees(&self, base: &Oid, head: &Oid) -> Result<Vec<u8>, VcsError>;
    fn blame_ai(&self, path: &str, commit: &Oid) -> Result<Vec<AiBlameSpan>, VcsError>;
    fn scan_range_secrets(
        &self,
        base: &Oid,
        head: &Oid,
        budget: &RangeScanBudget,
    ) -> Result<RangeScanOutcome, VcsError>;
}

/// Out-of-process write authority that uses hardened `git` calls.
#[cfg(feature = "runtime")]
pub trait VcsWriter: Send + Sync {
    fn init_repo(&self, path: &Path, algo: RepoHashAlgo, reftable: bool) -> Result<(), VcsError>;
    fn probe_remote_algo(&self, remote_url: &str) -> Result<RepoHashAlgo, VcsError>;
    fn create_worktree(
        &self,
        id: &ChangeId,
        base: &Oid,
        dst: &Path,
    ) -> Result<WorktreeStrategy, VcsError>;
    fn write_ghost_commit(
        &self,
        worktree: &Path,
        change_id: &ChangeId,
        checkpoint_id: &str,
    ) -> Result<GhostCommit, VcsError>;
    fn promote_ghost_commit(&self, ghost: &GhostCommit, branch: &str) -> Result<Oid, VcsError>;
    fn garbage_collect_ghosts(&self, keep_ids: &[String]) -> Result<u64, VcsError>;
    fn update_ref_cas(&self, ref_name: &str, old: Option<&Oid>, new: &Oid) -> Result<(), VcsError>;
    fn drop_worktree(&self, path: &Path) -> Result<(), VcsError>;
}

/// Contract for a sequential or adaptive-batch local merge queue.
#[cfg(feature = "runtime")]
pub trait RefineryQueue: Send + Sync {
    fn enqueue(&self, item: RefineryItem) -> Result<u64, VcsError>;
    fn step_next(&self) -> Result<Option<RefineryItem>, VcsError>;
    fn claim_batch(&self, max_batch: usize) -> Result<Option<RefineryBatch>, VcsError>;
    fn record_batch_state(&self, batch_id: u64, state: RefineryState) -> Result<(), VcsError>;
    fn record_decision(&self, event: TasteDiffEvent) -> Result<(), VcsError>;
}

/// Append-only diff feed that `srx-dream` reads.
#[cfg(feature = "runtime")]
pub trait TasteDiffFeed: Send + Sync {
    fn append(&self, event: &TasteDiffEvent) -> Result<(), VcsError>;
    fn read_since(&self, cursor: u64, limit: usize) -> Result<Vec<TasteDiffEvent>, VcsError>;
}

/// Atomic `.worktreeinclude` runner that runs inside `worktree add`.
#[cfg(feature = "runtime")]
pub trait WorktreeBootstrapRunner: Send + Sync {
    fn read_from_head(&self, head_oid: &Oid) -> Result<Option<WorktreeBootstrapSpec>, VcsError>;
    fn validate_spec(&self, spec: &WorktreeBootstrapSpec) -> Result<(), VcsError>;
    fn apply_atomic(&self, worktree: &Path, spec: &WorktreeBootstrapSpec) -> Result<(), VcsError>;
}

/// Structured error that `srx-vcs` returns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum VcsError {
    #[cfg(feature = "runtime")]
    #[error("hash algorithm mismatch for repository: expected {expected:?}, found {found:?}")]
    HashAlgoMismatch {
        expected: RepoHashAlgo,
        found: RepoHashAlgo,
    },
    #[error("unsafe git configuration blocked: {key}")]
    UnsafeConfigBlocked { key: String },
    #[error("untrusted hook execution denied")]
    HookExecutionDenied,
    #[error("required external binary missing: {name}")]
    BinaryMissing { name: String },
    #[error("ref CAS conflict on {ref_name}")]
    RefCasConflict { ref_name: String },
    #[error("CoW worktree clone exhausted: {reason}")]
    CowFallbackExhausted { reason: String },
    #[error("bootstrap path rejected ({path}): {reason}")]
    BootstrapPathRejected { path: String, reason: String },
    #[error("bootstrap secret file rejected: {path}")]
    BootstrapSecretRejected { path: String },
    #[error("VCS subprocess failed (exit {exit_code}): {stderr_tail}")]
    SubprocessFailed { exit_code: i32, stderr_tail: String },
    #[error("VCS operation timed out after {0} ms")]
    Timeout(u64),
    #[error("VCS I/O error: {0}")]
    Io(String),
}
