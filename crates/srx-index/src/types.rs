//! Core `srx-index` types, `SearchIndex`, `LspPool`, and `CodeGraph` contracts (`specs/agent.md`).

#[cfg(feature = "store")]
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use srx_proto::{ContentDigest, Oid, TrustRank};
use thiserror::Error;

/// Current `srx-index.db` schema version stamped in `index_meta`.
pub const INDEX_SCHEMA_VERSION: u32 = 3;
/// Reciprocal Rank Fusion constant (`k = 60`).
pub const RRF_K: f32 = 60.0;
/// Maximum inline token budget for `CodeGraph` responses before `CAS` overflow.
pub const CODE_GRAPH_MAX_INLINE_TOKENS: usize = 1_500;
/// Default LRU language-server memory pool budget (`400 MiB`).
pub const DEFAULT_LSP_BUDGET_BYTES: u64 = 400 * 1024 * 1024;
/// Hard ceiling for LRU language-server memory pool budget (`2 GiB`).
pub const MAX_LSP_BUDGET_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum byte size accepted for one indexed blob or transcript body (`4 MiB`).
pub const MAX_INDEX_BLOB_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte size accepted for one CAS blob (`4 MiB`, `V-AGT-02`).
pub const MAX_CAS_BLOB_BYTES: usize = MAX_INDEX_BLOB_BYTES;
/// Maximum result limit accepted by search queries.
pub const MAX_SEARCH_LIMIT: usize = 1_000;
/// Maximum node count visited during `Codemap` and `CodeGraph` traversals.
pub const MAX_GRAPH_TRAVERSAL_NODES: usize = 10_000;
/// Maximum tracked entries inside [`crate::DefaultLspPool`].
pub const MAX_LSP_ENTRIES: usize = 1_024;
/// Default minimum cosine similarity floor applied before RRF fusion (`V-IDX-07`).
pub const DEFAULT_MIN_VECTOR_COSINE: f32 = 0.25;
/// Line-count threshold above which `read_file_skeleton_first` emits a skeleton (`V-IDX-11`).
pub const SKELETON_LINE_THRESHOLD: usize = 200;

/// Canonical durable fact replayed into `srx-index.db` during CQRS rebuild (`V-IDX-08`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalFact {
    pub key: String,
    pub text: String,
    pub trust_rank: TrustRank,
    pub event_ns: i64,
}

impl CanonicalFact {
    /// Builds a derived fact clamped to `min(prompt_input_ranks)` (`SRX-ASSURE-04`).
    pub fn from_derived(
        key: String,
        text: String,
        proposed_rank: TrustRank,
        prompt_input_ranks: &[TrustRank],
        event_ns: i64,
    ) -> Self {
        let ceiling = TrustRank::propagate_min(prompt_input_ranks);
        Self {
            key,
            text,
            trust_rank: TrustRank::clamp_non_amplifying(proposed_rank, ceiling),
            event_ns,
        }
    }

    /// Rejects facts whose `trust_rank` exceeds `min(prompt_input_ranks)` (`SRX-ASSURE-04`).
    pub fn check_non_amplifying(&self, prompt_input_ranks: &[TrustRank]) -> Result<(), IndexError> {
        let ceiling = TrustRank::propagate_min(prompt_input_ranks);
        if TrustRank::is_amplification(self.trust_rank, ceiling) {
            return Err(IndexError::InvalidInput(format!(
                "canonical fact trust rank {:?} exceeds input minimum {:?}",
                self.trust_rank, ceiling
            )));
        }
        Ok(())
    }
}

/// Output emitted by skeleton-first reads (`V-IDX-11`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkeletonReadResult {
    pub content: String,
    pub is_skeleton: bool,
    pub total_lines: usize,
}

/// Ranked search result fused from SQLite FTS5 and vector similarity (`RRF k=60`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchHit {
    pub file_id: String,
    pub symbol_id: Option<String>,
    pub line_start: u32,
    pub line_end: u32,
    pub snippet: String,
    pub rrf_score: f32,
    pub trust_rank: TrustRank,
}

/// Ranked symbol entry returned by `build_codemap`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodemapNode {
    pub symbol_id: String,
    pub kind: String,
    pub file_id: String,
    pub line: u32,
    pub pagerank: f32,
}

/// Completeness stamp attached to every `CodeGraph` response (`V-IDX-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GraphCompleteness {
    Complete,
    Partial,
    Stale,
}

/// Read-only `CodeGraph` query kind registered lazily via `mcp_search`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodeGraphQueryKind {
    GraphStatus,
    GraphSymbol,
    GraphNeighbors,
    GraphPath,
    GraphReachability,
}

/// Request sent to [`SearchIndex::query_code_graph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeGraphRequest {
    pub kind: CodeGraphQueryKind,
    pub symbol: Option<String>,
    pub target: Option<String>,
    pub max_depth: u8,
    pub expected_tree_oid: Option<Oid>,
}

/// Read-only `CodeGraph` response stamped with tree OID, completeness, and overflow flag (`V-IDX-06`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeGraphResponse {
    pub indexed_tree_oid: Oid,
    pub completeness: GraphCompleteness,
    pub inline_token_estimate: usize,
    pub cas_overflow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_overflow_digest: Option<ContentDigest>,
    /// Always `true` when an unindexed symbol is queried for reachability (`V-IDX-06`).
    pub reachability_unknown: bool,
    pub nodes: Vec<CodemapNode>,
    pub edges: Vec<(String, String, String)>,
}

/// Opt-in local transcript record stored with `TrustRank::UntrustedExternal` (`W-14`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranscriptImportRecord {
    pub source_tool: String,
    pub session_key: String,
    pub turn_index: u32,
    pub body: String,
    pub imported_ns: i64,
}

/// Hybrid FTS5 and vector index fused via `RRF k=60`.
#[cfg(feature = "store")]
#[async_trait]
pub trait SearchIndex: Send + Sync + 'static {
    async fn index_blob(
        &self,
        key: &str,
        text: &str,
        trust_rank: TrustRank,
        event_ns: i64,
    ) -> Result<(), IndexError>;

    async fn search_rrf(
        &self,
        query: &str,
        limit: usize,
        min_score: f32,
    ) -> Result<Vec<SearchHit>, IndexError>;

    async fn build_codemap(
        &self,
        root_symbol: &str,
        depth: u8,
    ) -> Result<Vec<CodemapNode>, IndexError>;

    async fn query_code_graph(
        &self,
        req: &CodeGraphRequest,
    ) -> Result<CodeGraphResponse, IndexError>;

    async fn verify_schema_stamp(&self) -> Result<bool, IndexError>;

    async fn rebuild_all(&self) -> Result<(), IndexError>;
}

/// Lossless content-addressed byte-span store (`P-10`, `V-AGT-02`, `specs/agent.md`).
#[cfg(feature = "store")]
#[async_trait]
pub trait CasSpanStore: Send + Sync + 'static {
    async fn put_cas_blob(&self, bytes: &[u8]) -> Result<ContentDigest, IndexError>;

    async fn read_cas_span(
        &self,
        digest: ContentDigest,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, IndexError>;

    async fn cas_blob_len(&self, digest: ContentDigest) -> Result<u64, IndexError>;
}

/// LRU manager for per-worktree language server processes.
#[cfg(feature = "store")]
#[async_trait]
pub trait LspPool: Send + Sync + 'static {
    async fn touch(&self, language: &str, worktree_id: &str) -> Result<(), IndexError>;
    async fn evict_lru_to_budget(&self, max_bytes: u64) -> Result<u32, IndexError>;
    fn total_rss_bytes(&self) -> u64;
}

/// Errors emitted by `srx-index`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IndexError {
    #[error("index schema mismatch; rebuild required")]
    SchemaMismatch,
    #[error("sqlite failure: {detail}")]
    Storage { detail: String },
    #[error("lsp budget exceeded")]
    LspBudgetExceeded,
    #[error("secret detected in transcript import; redacted write aborted")]
    SecretBlocked,
    #[error("invalid index input: {0}")]
    InvalidInput(String),
    #[error("cas blob not found")]
    CasNotFound,
    #[error("cas span offset {offset} exceeds blob length {blob_len}")]
    CasSpanOutOfBounds { offset: u64, blob_len: u64 },
    #[error("cas blob digest mismatch; stored bytes corrupted")]
    CasIntegrityMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srx_assure_04_canonical_fact_clamps_and_rejects_amplification() -> Result<(), IndexError> {
        let clamped = CanonicalFact::from_derived(
            "fact-1".to_owned(),
            "derived memory".to_owned(),
            TrustRank::OperatorSigned,
            &[TrustRank::VerifiedArtifact, TrustRank::RepoUnverified],
            100,
        );
        assert_eq!(clamped.trust_rank, TrustRank::RepoUnverified);
        clamped.check_non_amplifying(&[TrustRank::RepoUnverified])?;

        let empty = CanonicalFact::from_derived(
            "fact-2".to_owned(),
            "empty provenance".to_owned(),
            TrustRank::VerifiedArtifact,
            &[],
            200,
        );
        assert_eq!(empty.trust_rank, TrustRank::UntrustedExternal);

        let elevated = CanonicalFact {
            key: "fact-3".to_owned(),
            text: "elevated".to_owned(),
            trust_rank: TrustRank::OperatorSigned,
            event_ns: 300,
        };
        assert!(
            elevated
                .check_non_amplifying(&[TrustRank::ToolOutput])
                .is_err()
        );
        Ok(())
    }
}
