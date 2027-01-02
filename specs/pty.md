# Normative Specification: `srx-pty` and `srx-oracle`

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9
* **Owned Crates:** `srx-pty`, `srx-oracle`
* **Frozen ADRs:** [ADR-0005: VT Parser Backend](../adr/0005-vt.md), [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md)
* **Cross-References:** [Protocol Spec](./proto.md) | [Kernel Spec](./kernel.md) | [ADR Index](../adr/README.md) | [Sharbh Concept Brief](../design/sharbh.md) | [Terminal Spec](../features/terminal.md) | [Verification Spec](../features/verification.md) | [Token Spec](../features/tokens.md) | [Security Spec](../features/security.md) | [Surfaces Spec](../features/surfaces.md) | [Terminal Research Brief](../research/terminal.md) | [Alacritty Dossier](../dossiers/alacritty/README.md) | [Ghostty Dossier](../dossiers/ghostty/README.md) | [opencode-pty Dossier](../dossiers/opencode-pty/README.md) | [Orca Dossier](../dossiers/orca/README.md) | [Workspace Rules](../AGENTS.md)
* **Planned, not in `Cargo.lock`:** `libghostty-vt`.
* **Excluded, not in `Cargo.lock`:** `portable-pty`.

This document defines normative contracts for `srx-pty` and `srx-oracle`. Both crates target Rust Edition `2024`, Cargo resolver `3`, stable toolchain `1.100.x`, and rolling MSRV `1.92.0+`.

All code, traits, schemas, and tests follow Sharbh clean-room `Apache-2.0` rules. Zero source code, prompts, templates, or schemas come from incompatible, source-available, copyleft, or proprietary repositories (including omo). Dependencies stay inside the Cargo allowlist in [AGENTS.md](../AGENTS.md).

---

## 1. Architecture and Boundaries

### 1.1 `srx-pty`: Persistent Workspace-Group Terminal Multiplexer

`srx-pty` runs as one OS process per workspace group. It sits outside the `srxd` process group so daemon crashes keep interactive shells alive. Base RSS stays below `15 MB`. Cold start completes below `50 ms`.

Each terminal session owns three synchronous threads: one blocking reader, one blocking writer, and one VT actor. The VT actor owns the `Term` grid and all `VtBackend` state. No async Tokio task holds `FairMutex<Term>`, and zero locks cross `.await`.

```mermaid
flowchart LR
    Srxd["srxd Control Daemon"] -->|"UDS or Named Pipe (N-1 Skew)"| Ctl["srx-pty Control Loop (Async)"]
    Keyring["OS Keyring Secret"] -->|"Reconnect Proof"| Ctl
    Ctl -->|"Bounded Command Channel"| Actor["Sync VT Actor Thread (Per PTY)"]
    Reader["Sync PTY Reader Thread"] -->|"8 KiB or 1 ms Coalesced Chunks"| Actor
    Actor -->|"Ordered Write Queue (16 MiB Cap)"| Writer["Sync PTY Writer Thread"]
    Actor --> Vt["VtBackend Trait (alacritty_terminal)"]
    Actor --> Osc["4096-Byte Capped OSC Parser"]
    Reader --- OsPty["Unix PTY or Windows ConPTY"]
    Writer --- OsPty
    OsPty --- Child["Supervised Child Process Group"]
    Osc -->|"OSC 133 Blocks"| Cas["CAS Raw Store and Stage 2 Filter"]
    Osc -->|"OSC 7501 and 7577"| Srxd
    Actor -->|"10-15 Hz Snapshot"| A11y["AccessKit Double Buffer"]
```

Key boundaries for `srx-pty`:

* **Cardinality:** Spawn one `srx-pty` shim per workspace group. Multiple sessions and panes share that shim.
* **No daemon eviction:** The host lease broker never evicts `srx-pty` while any child PTY stays alive.
* **Separate sockets:** Bind one control socket per workspace group outside child mount and environment scopes. `SandboxTier 3` (`SandboxTier::Tier3WorktreeOnly`) children inherit zero control sockets or tokens.
* **Dual process modes:** Support interactive `pty` mode (Unix PTY or Windows ConPTY) and merged `pipe` mode (stdout and stderr to a file without TTY allocation).
* **Swappable VT core:** Default to pure-Rust `alacritty_terminal 0.26.x` (`Apache-2.0`) plus `vte 0.15.x`. Gate `libghostty-vt 1.0.2` (`MIT`) behind the non-default `ghostty-vt` Cargo feature per [ADR-0005](../adr/0005-vt.md).
* **First-party fallback path:** If upstream crates stall or miss protocol needs, fork `Apache-2.0` `alacritty_terminal` with attribution or build clean-room `srx-vt`.
* **Platform support:** Run Unix PTY on macOS and Linux. Run ConPTY on Windows.

### 1.2 `srx-oracle`: Separate-Namespace Blind Holdout Barrier

`srx-oracle` grades agent outputs against hidden holdout checks. It runs inside its own OS mount namespace on local hosts. In cluster mode, it runs inside a separate Kubernetes namespace, service account, and object bucket. Idle RSS stays below `30 MB`.

`srx-oracle` owns `srx-oracle.db` as its exclusive single writer. `srx-agent` holds zero filesystem, socket, or database permissions to `srx-oracle.db` or holdout fixtures. Cross-boundary payloads pass only through typed `AuthorView` and `AuditorView` structs.

```mermaid
flowchart LR
    Agent["srx-agent (Author Lane)"] -->|"AuthorView Bundle (No Holdout Fields)"| Gate["srx-oracle Admission Gate"]
    subgraph Ns["Isolated Mount Namespace or K8s Namespace"]
        Gate --> Custody["O_RDONLY and O_NOFOLLOW Custody Hasher"]
        Custody --> OracleDb["srx-oracle.db (WAL, synchronous=FULL)"]
        OracleDb -->|"Pre-Execution Cap Decrement"| Runner["RO-Mount Holdout Probe Runner"]
        Runner --> PostHash["Post-Run Tree Hash (read_only_verified)"]
        PostHash --> ViewBuild["AuditorView Verdict Builder"]
    end
    ViewBuild -->|"AuditorView Only"| Agent
    OracleDb -->|"Idempotent Receipt Mirror"| AuditDb["srx-audit.db (Append-Only Chain)"]
```

Key boundaries for `srx-oracle`:

* **No shared direct channel:** Author processes and holdout evaluators never share writable files, environment variables, or raw logs.
* **Epistemic split:** Tag every check as `Bucket::Deterministic` (`Bucket D`) or `Bucket::NonDeterministic` (`Bucket N`). `Bucket N` cannot override any `Bucket D` failure.
* **Explicit clock:** Require callers to supply `eval_utc` for time-sensitive checks. Do not read ambient wall clocks inside verifiers. Store UTC timestamps in SQLite and structs as `*_ns: i64`.
* **Two-halves liveness:** Every detector passes one clean control and one planted positive before it grades target artifacts. An inert detector returns a `VerificationEnvelope` with `VerificationStatus::Unknown { reason: UnknownReason::DetectorInert }` (or `VerificationStatus::Error` for internal faults) and `Verdict::Unknown { reason: UnknownReason::DetectorInert }`.
* **Zero secret inheritance:** Holdout runners start with a scrubbed environment, read-only target mounts, and zero network egress.

### 1.3 Crate Budget and Toolchain Baseline

| Crate | Cardinality | Base / Idle RSS | Cold Start | Default Unsafe Policy | Primary Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `srx-pty` | 1 per workspace group | `< 15 MB` | `< 50 ms` | `#![forbid(unsafe_code)]` (`srx-pty-sys` FFI leaf is `#![deny(unsafe_code)]`) | `srx-pty-sys` (`rustix 1.1.7`, `windows-sys 0.61.2`), `alacritty_terminal 0.26.x`, `vte 0.15.x`, `serde`, `sha2`, `hmac`, `subtle`, `zeroize` |
| `srx-oracle` | 1 per isolated namespace | `< 30 MB` | `< 120 ms` | `#![forbid(unsafe_code)]` (delegates Linux mount-NS to `srx-jail`) | `rusqlite` (bundled SQLite), `serde`, `serde_json`, `sha2`, `thiserror`, `zeroize` |

Both crates reject `openssl-sys` and copyleft dependencies via `cargo-deny` and `cargo tree`. The optional `--features ghostty-vt` flag on `srx-pty` pulls Zig `0.17+` and C++ libraries (`simdutf`, Highway, Wuffs). CI audits those artifacts in the non-Cargo SBOM only when that feature builds.

---

## 2. Normative Rust Traits and Data Types

### 2.1 Canonical `srx-proto` Imports and Local `srx-pty` Types

`srx-pty` and `srx-oracle` import all shared wire, identity, offset, and verification types from `srx-proto` (see [Protocol Spec](./proto.md)). Neither crate declares local duplicates.

```rust
use serde::{Deserialize, Serialize};
use srx_proto::{
    Bucket, ByteOffset, ChildExitStatus, EvidenceTier, IdempotencyKey, ProtoVersion,
    SessionId, SessionManifest, Sha384Digest, UnknownReason, Verdict, VerificationEnvelope,
    VerificationStatus, VtBackendKind, WorkspaceGroupId, SeqId,
};

/// Terminal dimensions in cells and optional pixels.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GridSize {
    pub cols: u16,
    pub rows: u16,
    pub cell_width_px: u16,
    pub cell_height_px: u16,
}
```

`VtBackendKind` (`#[repr(u8)]`: `AlacrittyTerminal = 1`, `LibGhosttyVt = 2`), `ChildExitStatus` (`#[repr(u8)]`: `Running = 0`, `Exited(i32) = 1`, `Signaled(i32) = 2`, `Reaped = 3`), `SessionManifest`, `WorkspaceGroupId([u8; 16])`, `SessionId([u8; 16])`, `SeqId(u64)`, `ByteOffset(u64)`, `IdempotencyKey([u8; 16])`, and `ProtoVersion` come straight from `srx-proto`.

### 2.2 `VtBackend` Trait and Actor-Safe Snapshot Model

`VtBackend` is `Send` only for construction and move onto its owning actor thread. Once started, the actor thread owns `VtBackend` exclusively. No method returns borrowed references into the underlying grid or FFI handle.

```rust
/// Result of feeding one bounded slice of PTY bytes into the VT engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseOutcome {
    pub bytes_consumed: usize,
    pub dirty_rows: Vec<u16>,
    pub sync_frame_active: bool,
    pub osc_events: Vec<OscEvent>,
    pub title_update: Option<String>,
    pub truncated_osc_count: u64,
}

/// Owned screen snapshot safe to send across threads and AccessKit buffers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VtSnapshot {
    pub seq_id: SeqId,
    pub size: GridSize,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub alt_screen: bool,
    pub visible_lines: Vec<String>,
    pub truncated_before: Option<ByteOffset>,
}

/// Re-export canonical `PackedCell` and `PackedViewportFrameV1` from `srx-proto` to prevent wire drift.
pub use srx_proto::{PackedCell, PackedViewportFrameV1, SocketOwnershipProbe};

/// Clean-room trait abstracting alacritty_terminal and optional libghostty-vt.
///
/// Implementations never perform blocking PTY writes or IPC inside callbacks.
/// Actor code never holds a Mutex or FairMutex across any async `.await`.
pub trait VtBackend: Send + 'static {
    fn kind(&self) -> VtBackendKind;

    /// Parses at most `max_bytes` from `input` within one parse slice.
    fn advance(&mut self, input: &[u8], max_bytes: usize) -> Result<ParseOutcome, PtyError>;

    /// Resizes the grid together with any OS PTY resize event.
    fn resize(&mut self, size: GridSize) -> Result<VtSnapshot, PtyError>;

    /// Emits an owned snapshot for client attach, handover, or AccessKit.
    fn snapshot(&self, seq_id: SeqId, max_bytes: usize) -> Result<VtSnapshot, PtyError>;

    /// Serializes bounded VT state for live shim binary handover (4 MiB cap).
    fn encode_handover(&self, max_bytes: usize) -> Result<Vec<u8>, PtyError>;

    /// Restores VT state from a handover blob produced by a compatible shim.
    fn restore_handover(&mut self, blob: &[u8]) -> Result<(), PtyError>;
}
```

### 2.3 Bounded `OSC 133`, `OSC 7501`, and `OSC 7577` Types

The `OSC` parser runs as a pure-Rust state machine capped at `4,096` payload bytes per sequence. Any sequence that exceeds `4,096` bytes aborts capture, discards bytes until `BEL` or `ST`, and increments `truncated_osc_count`.

```rust
/// Hard byte cap for one OSC payload (enforced before UTF-8 validation).
pub const MAX_OSC_PAYLOAD_BYTES: usize = 4_096;

/// Semantic prompt and command boundary markers per OSC 133.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mark", rename_all = "snake_case")]
pub enum Osc133Mark {
    PromptStart,
    CommandStart,
    CommandExecuted,
    CommandFinished { exit_code: Option<i32> },
}

/// Agent lifecycle status emitted via OSC 7501.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Idle,
    Running,
    WaitingApproval,
    WaitingInput,
    Blocked,
    Completed,
    Failed,
}

/// Parsed, length-capped OSC event emitted by the VT actor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OscEvent {
    Prompt133 {
        seq_id: SeqId,
        mark: Osc133Mark,
        command_offset: ByteOffset,
    },
    Status7501 {
        seq_id: SeqId,
        state: AgentState,
        detail: Option<String>,
    },
    Resume7577 {
        seq_id: SeqId,
        token_verified: bool,
        resume_id: String,
    },
}
```

`OSC 7577` resume hints take effect only when an HMAC token bound to the active session matches (`token_verified == true`). The actor drops unauthenticated `OSC 7577` sequences and counts them in diagnostic metrics.

### 2.4 `SessionManifest`, `HandoverFrame`, and `FencedWrite`

`SessionManifest` (re-exported from `srx-proto`) serves `srxd` daemon-restart reconnect only when `srx-pty` stays alive. `HandoverFrame` serves live `srx-pty` binary upgrade when a new shim replaces an old shim.

```rust
/// Hard cap for each HandoverFrame metadata and VT grid blob (4 MiB).
/// Pending queued writes (up to 16 MiB) stream or drain separately over SCM_RIGHTS.
pub const MAX_HANDOVER_BLOB_BYTES: usize = 4 * 1024 * 1024;

/// Live shim binary upgrade payload sent during prepareHandover.
/// vt_state_sha256 checksums only the serialized VT grid blob; tree custody uses SHA-384.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoverFrame {
    pub session_id: SessionId,
    pub proto_version: ProtoVersion,
    pub last_seq_id: SeqId,
    pub grid_size: GridSize,
    pub vt_state_len: u32,
    pub vt_state_sha256: [u8; 32],
    /// Non-ring tail fragment when drained writes fit inline; bulk queues use SCM_RIGHTS.
    pub pending_output_tail: Vec<u8>,
}

/// Foreground-pgid fenced write request (CMD_FENCED_WRITE).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FencedWriteRequest {
    pub session_id: SessionId,
    pub expected_fg_pgid: u32,
    pub expected_seq_id: SeqId,
    pub idempotency_key: IdempotencyKey,
    pub payload: Vec<u8>,
}

/// Outcome of a CMD_FENCED_WRITE operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum FencedWriteOutcome {
    Written { bytes: usize },
    FenceMismatch { actual_fg_pgid: u32, actual_seq_id: SeqId },
    SessionClosed { exit_status: ChildExitStatus },
    BackpressureLimit,
}
```

### 2.5 `srx-pty` Supervision and Control Traits

```rust
/// Trait for platform-specific PTY creation and supervised child reaping.
pub trait PtySupervisor: Send + Sync + 'static {
    /// Verifies lockless socket ownership (sibling `<sock>.claim.lock` `flock(LOCK_EX)` or Windows `FILE_FLAG_FIRST_PIPE_INSTANCE` + SDDL).
    fn probe_socket_ownership(&self, probe: &SocketOwnershipProbe) -> Result<(), PtyError>;

    /// Reaps the full child process group (POSIX pgid or Windows nested `KILL_ON_JOB_CLOSE` Job Object).
    fn terminate_group(&self, session_id: SessionId, grace_ms: u64) -> Result<ChildExitStatus, PtyError>;

    /// Reads the deepest foreground process group ID (POSIX `tcgetpgrp()` or Windows `JobObjectBasicProcessIdList`).
    fn foreground_pgid(&self, session_id: SessionId) -> Result<u32, PtyError>;
}

/// Windows `v0.1.0` parity rules for `srx-pty-sys`:
/// * Optional `conpty.dll` + `OpenConsole.exe` (`MIT`) load strictly via `LoadLibraryExW(LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | SYSTEM32)`.
/// * Inbox `kernel32.dll` ConPTY serves as fallback.
/// * `.cmd`/`.bat` argument validation rejects `CR`, `LF`, `NUL`, `"`, and `%` (CVE-2024-24576).
/// * Host Job Object omits `KILL_ON_JOB_CLOSE` so `srxd` restarts preserve shells; nested per-session Jobs set it for `200 ms` reaping.
/// * `FencedSessionPivot` waits for a turn boundary (`CMD_FENCED_WRITE` idle fence) to switch between `stream-json`/`ACP v2` and `srx-pty --resume <id>`.
/// * Dual-channel status prefers `hooks > OSC 7501`, falling back to `OSC 7501` after 2 minutes of hook silence.

/// Structured error codes returned across srx-pty IPC.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum PtyError {
    #[error("protocol major mismatch: daemon={daemon:?}, shim={shim:?}")]
    ProtocolMajorMismatch { daemon: ProtoVersion, shim: ProtoVersion },
    #[error("protocol minor skew exceeds N-1 window: daemon={daemon:?}, shim={shim:?}")]
    ProtocolSkewRejected { daemon: ProtoVersion, shim: ProtoVersion },
    #[error("reconnect secret authentication failed")]
    ReconnectAuthFailed,
    #[error("handover payload exceeds 4 MiB cap: {bytes} bytes")]
    HandoverTooLarge { bytes: usize },
    #[error("APFS or POSIX socket link probe failed: {reason}")]
    SocketLinkUnsupported { reason: String },
    #[error("VT backend error: {reason}")]
    VtFailure { reason: String },
    #[error("PTY session not found")]
    SessionNotFound,
    #[error("controller lease required for write or resize")]
    ObserverReadOnly,
}
```

### 2.6 `srx-oracle` Information Barrier, Custody, and Envelope Types

`AuthorView` and `AuditorView` are separate structs. Both carry `#[serde(deny_unknown_fields)]`. Neither struct can deserialize fields from the other view. `AuditorView` omits holdout paths, assertion bodies, expected values, and research notes at compile time.

`srx-oracle` uses `Bucket`, `EvidenceTier`, `UnknownReason`, `VerificationStatus`, `Verdict`, `VerificationEnvelope`, and `Sha384Digest` from `srx-proto` directly.

```rust
/// Explicit UTC timestamp passed into deterministic verifiers (RFC 3339).
/// Used only for CLI display and verifier input; SQLite stores *_ns: i64 UTC.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvalUtc(pub String);

/// SHA-256 digest of canonical bundle content.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct Sha256Digest(pub [u8; 32]);

/// Author-submitted view sent across the barrier into srx-oracle.
///
/// Rejects unknown fields so injected holdout overrides fail at decode time.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorView {
    pub run_id: [u8; 16],
    pub task_id: String,
    pub candidate_bundle_sha256: Sha256Digest,
    pub candidate_tree_sha384: Sha384Digest,
    pub eval_utc: EvalUtc,
    pub requested_suite_id: String,
}

/// Public verdict view returned from srx-oracle to srx-agent.
///
/// Omits holdout paths, raw stdout/stderr, and assertion source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditorView {
    pub run_id: [u8; 16],
    pub receipt_id: [u8; 16],
    pub suite_id: String,
    pub bucket: Bucket,
    pub envelope: VerificationEnvelope,
    pub read_only_verified: bool,
    pub probes_remaining: u32,
    pub pre_tree_sha384: Sha384Digest,
    pub post_tree_sha384: Sha384Digest,
}

/// Descriptor-pinned file custody record built with O_RDONLY | O_NOFOLLOW.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyEntry {
    pub rel_path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub sha384: Sha384Digest,
}

/// Immutable receipt mirrored idempotently from srx-oracle.db to srx-audit.db.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleReceipt {
    pub receipt_id: [u8; 16],
    pub run_id: [u8; 16],
    pub suite_id: String,
    pub pre_tree_sha384: Sha384Digest,
    pub post_tree_sha384: Sha384Digest,
    pub read_only_verified: bool,
    pub bucket: Bucket,
    pub envelope: VerificationEnvelope,
    pub probes_consumed_total: u32,
    pub probes_remaining: u32,
    pub recorded_ns: i64,
    pub eval_utc: EvalUtc,
}

/// Core trait implemented by srx-oracle inside its isolated namespace.
pub trait OracleBarrier: Send + Sync + 'static {
    /// Verifies bundle custody, decrements probe cap, runs RO probe, returns AuditorView.
    fn evaluate(&self, view: AuthorView) -> Result<AuditorView, OracleError>;

    /// Lists unmirrored receipts for idempotent replication to srx-audit.db.
    fn pending_receipts(&self, limit: usize) -> Result<Vec<OracleReceipt>, OracleError>;

    /// Marks receipts mirrored after srx-audit.db commits the row chain.
    fn ack_receipts(&self, receipt_ids: &[[u8; 16]]) -> Result<(), OracleError>;
}

/// Structured error codes returned by srx-oracle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum OracleError {
    #[error("probe budget exhausted for suite {suite_id}")]
    ProbeBudgetExhausted { suite_id: String },
    #[error("symlink or non-regular file rejected during custody walk: {rel_path}")]
    CustodySymlinkRejected { rel_path: String },
    #[error("target tree mutated during read-only probe")]
    ReadOnlyViolation,
    #[error("unknown or extra field rejected by barrier schema")]
    BarrierSchemaViolation,
    #[error("two-halves detector self-test failed: {detector_id}")]
    DetectorInert { detector_id: String },
    #[error("namespace isolation check failed: {reason}")]
    IsolationCheckFailed { reason: String },
}
```

### 2.7 PTY UX, Instant Cancel, and Inline Image Contracts

These additive contracts cover SSH pane splits (`W-14`), scrollback handoff (`W-14`), instant cancel and stdin prompt detection (`U-04`), and bounded inline images (`U-09`).

```rust
use srx_proto::{ByteOffset, ContentDigest, SeqId, SessionId, Sha384Digest};

/// Hard deadline for instant cancel escalation in milliseconds (`U-04`).
pub const CANCEL_BUDGET_MS: u64 = 200;

/// Default inline image cache cap per workspace group (64 MiB, `U-09`).
pub const DEFAULT_IMAGE_STORAGE_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

/// Remote SSH context passed when a user splits a pane or opens a tab (`W-14`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshSplitContext {
    pub remote_host: String,
    pub remote_port: u16,
    pub remote_cwd: String,
    pub ssh_domain_id: String,
}

/// Backing store for a read-only scrollback-to-editor handoff (`W-14`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScrollbackBacking {
    SealedCas { digest: Sha384Digest },
    TempFd { mode_octal: u16 },
}

/// Read-only scrollback snapshot opened inside srx-editor (`W-14`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrollbackEditorHandoff {
    pub session_id: SessionId,
    pub snapshot_seq_id: SeqId,
    pub start_offset: ByteOffset,
    pub end_offset: ByteOffset,
    pub content_digest: ContentDigest,
    pub backing: ScrollbackBacking,
    pub read_only: bool,
    pub pin_live_viewport: bool,
}

/// Source signal for interactive stdin prompt detection (`U-04`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinWaitSource {
    Osc7501WaitingInput,
    PtyWaitChannel,
}

/// Structured card payload for a stalled interactive stdin prompt (`U-04`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdinWaitPrompt {
    pub session_id: SessionId,
    pub seq_id: SeqId,
    pub detected_ns: i64,
    pub source: StdinWaitSource,
    pub prompt_excerpt: String,
    pub suggested_choices: Vec<String>,
}

/// Inline terminal image protocol negotiated by VtBackend (`U-09`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InlineImageProtocol {
    KittyGraphics,
    Iterm2Osc1337,
}

/// Per-workspace-group LRU image cache policy (`U-09`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageStorageConfig {
    pub image_storage_limit_bytes: u64,
    pub allow_osc1337_fallback: bool,
    pub evict_lru: bool,
}
```

Normative rules for Section 2.7:

* **SSH split reuse (`W-14`):** When a pane split or tab open runs inside an active SSH session, `srx-pty` reads `SshSplitContext`. It opens a multiplexed channel to `remote_host:remote_port` at `remote_cwd` inside `ssh_domain_id`. It does not spawn a local shell.
* **Scrollback-to-editor pipe (`W-14`):** A one-key handoff writes the bounded scrollback snapshot to a sealed `CAS` object or a `0600` temp file descriptor. It opens the snapshot read-only in `srx-editor`. Non-blocking threaded search keeps the live terminal viewport pinned during output.
* **Instant cancel (`U-04`):** On cancel, `srx-pty` enforces `CANCEL_BUDGET_MS` (`200 ms`). It sends `SIGINT` at `0 ms`, `SIGTERM` at `80 ms`, and `cgroup.kill` (or platform group kill) by `160 ms`. Zero orphan descendants remain after `200 ms`.
* **Stdin wait prompt (`U-04`):** When `OSC 7501` reports `AgentState::WaitingInput` or the PTY wait-channel blocks on stdin, `srx-pty` emits `StdinWaitPrompt`. The UI displays a structured interactive card for `y/n` prompts so processes do not stall without notice.
* **Inline image fallback (`U-09`):** `VtBackend` uses Kitty graphics as the primary inline image protocol and falls back to `OSC 1337` (iTerm2 inline images). `OSC 1337` image bytes route into the bounded image store, outside the `4,096`-byte `OSC` control parser cap.
* **Bounded image storage (`U-09`):** Each workspace group enforces `image_storage_limit_bytes` (default `64 MiB`). The image store evicts least-recently-used entries when total bytes exceed the limit.

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 `srx-pty` Protocol Version Skew and Reconnect Contract

Every connection between `srxd` and `srx-pty` executes the two-step `srx-proto` HMAC-SHA256 nonce challenge-response handshake (`ClientHello`, `ServerHello`, `Ready`). Raw `ReconnectSecret` bytes never cross the wire.

1. `srxd` sends `ClientHello` with `min_ver`, `max_ver`, `client_nonce`, and `HandshakeAuth::ReconnectChallenge`.
2. `srx-pty` checks OS peer credentials and responds with `ServerHello` carrying `negotiated`, `daemon_nonce`, and `requires_reconnect_mac = true`.
3. `srxd` returns `Ready` carrying `HMAC-SHA256(reconnect_secret, concat(client_nonce, daemon_nonce))` computed via `ReconnectSecret::compute_challenge_mac`.

| Condition | Required Behavior |
| :--- | :--- |
| `daemon.major == shim.major` and `daemon.minor == shim.minor` | Accept connection. |
| `daemon.major == shim.major` and `abs(daemon.minor - shim.minor) == 1` | Accept in `N-1` compatibility mode. Ignore unknown optional trailing fields in `RpcEnvelope::ext_bytes` on non-barrier frames only. |
| `daemon.major == shim.major` and `abs(daemon.minor - shim.minor) >= 2` | Reject with `ProtocolSkewRejected`. Never apply silent `N-2` fallback. |
| `daemon.major != shim.major` | Reject with `ProtocolMajorMismatch`. Prompt the user to drain or restart the workspace group. |

The daemon-to-shim reconnect secret lives in the OS keyring (`Keychain` on macOS, `Secret Service` / kernel keyring on Linux, `DPAPI` / Credential Manager on Windows). It stays separate from ephemeral client and worker capability tokens. On `srxd` restart, the new `srxd` loads the secret, opens the shim socket, completes the nonce challenge, and verifies peer credentials before it reads `SessionManifest`.

### 3.2 `SessionManifest` Reconnect vs `prepareHandover` Binary Upgrade

Sharbh separates daemon restart recovery from shim binary upgrade into two distinct state machines.

```mermaid
flowchart TD
    Event["Lifecycle Event"] --> Branch{"Event Kind"}
    Branch -->|"srxd Restart (Same srx-pty PID)"| Reconnect["Load OS-Keyring Reconnect Secret"]
    Reconnect --> Challenge["HMAC Nonce Challenge and Peer Cred Check"]
    Challenge --> Manifest["Read SessionManifest List"]
    Manifest --> Resume["Replay Missing Bytes Since last_seq_id"]

    Branch -->|"srx-pty Binary Upgrade"| Spawn["Spawn New srx-pty Binary in Group"]
    Spawn --> Freeze["CMD_FENCED_WRITE Freeze on Old Shim"]
    Freeze --> Swap["prepareHandover (4 MiB Grid Cap; Drain Writes via Ring)"]
    Swap --> Verify["Verify vt_state_sha256 and ProtoVersion"]
    Verify -->|"Pass"| Cutover["Atomic Socket Rename and Adopt PTY FDs"]
    Verify -->|"Fail"| Rollback["Unfreeze Old Shim and Kill New Shim"]
```

All `CMD_*` commands travel as `RpcEnvelope::kind` (`u16`) message kinds framed inside `srx-proto` `postcard` packets.

| `RpcEnvelope::kind` | Name | Direction | Max Payload | Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `CMD_HELLO` | `srxd -> srx-pty` | `4 KiB` | Carries `ClientHello`/`Ready` with `ProtoVersion`, peer check, and HMAC nonce proof. |
| `0x02` | `CMD_LIST_MANIFESTS` | `srxd -> srx-pty` | `1 MiB` resp | Returns one `SessionManifest` per active or exited-unreaped session. |
| `0x03` | `CMD_ATTACH` | `srxd -> srx-pty` | `8 MiB` frame | Promotes at most one controller; replays output after `last_seq_id`. |
| `0x04` | `CMD_FENCED_WRITE` | `srxd -> srx-pty` | `1 MiB` | Writes bytes only if `actual_fg_pgid` and `actual_seq_id` match expected values. |
| `0x05` | `CMD_PREPARE_HANDOVER` | `srxd -> srx-pty` | `4 MiB` grid / PTY | Freezes writes, drains or streams pending writes via `SCM_RIGHTS` ring, emits `HandoverFrame` and PTY FD. |
| `0x06` | `CMD_COMMIT_HANDOVER` | `srxd -> srx-pty` | `4 KiB` | Transfers ownership after new shim validates `vt_state_sha256`. |
| `0x07` | `CMD_ABORT_HANDOVER` | `srxd -> srx-pty` | `4 KiB` | Unfreezes old shim and preserves active sessions on upgrade failure. |
| `0x08` | `CMD_RESIZE` | `srxd -> srx-pty` | `1 KiB` | Runs OS PTY resize and `VtBackend::resize` as one actor command. |
| `0x09` | `CMD_KILL_GROUP` | `srxd -> srx-pty` | `1 KiB` | Terminates the full supervised child process group with grace timeout. |
| `0x000A` | `CMD_OPEN_VIEWPORT_SHM` | `srxd -> srx-pty` | `4 KiB` | Allocates sealed `PackedViewportFrameV1` (`ring_kind = 1`) slab for direct `srx-ui` `PROT_READ` mapping. |
| `0x000B` | `CMD_REBIND_VIEWPORT_SHM` | `srxd -> srx-pty` | `4 KiB` | Rebinds replacement sealed viewport slab after `prepareHandover` shim cutover. |
| `0x000C` | `CMD_ADOPT_HANDOVER` | `old -> new srx-pty` | `<= 4 FDs/msg` | Transfers PTY master handles and `HandoverFrame` v1 (`vt_backend`, `vt_blob_format_ver`, `handover_lease_ms`, `vt_blob_transport`) for `v0.4.0` live binary hot-swap. |

Payloads larger than `64 KiB` use `memfd_create` (`F_SEAL_SHRINK | F_SEAL_GROW`) on Linux, `mach_vm_allocate`/`IOSurface` on macOS, or page-file sections on Windows.

### 3.3 Universal `flock` Socket Claim and macOS Path Rules

* **Replace APFS `link()` probe:** Do not run the `link()` probe (`PTY-06` TOCTOU race). Serialize every dead-socket claim under sibling `<sock>.claim.lock` `flock(LOCK_EX)` across all filesystems.
* **macOS `sun_path <= 104 B` fix:** Store locks and manifests in `${XDG_STATE_HOME:-~/.local/state}/srx/pty/`. Store macOS sockets in `/tmp/srx-$UID/<16-hex>.sock` (`0700`) to avoid `$TMPDIR` truncation and 3-day purges.
* **OS-keyring coordinates:** Store `ReconnectSecret` under `dev.srx.pty-reconnect.v1`. Keep `SessionManifest` daemon-restart survival in `v0.1.0`; defer live binary hot-swap (`prepareHandover`) to `v0.4.0` without clearing Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.

### 3.3.1 Hardened Escapes, Clean-Room `srx-pty-sys`, Mux UX, and Two-Stage `srx-oracle`

* **Clean-room `srx-pty-sys`:** Supersede `portable-pty 0.9.0` (~200 LOC `rustix 1.1.7` + macOS `SPAWN_LOCK` + Windows `windows-sys 0.61.2` ConPTY close worker). Remove `Send` from `VtBackend` and pass `VtBackendFactory: Send + 'static` into the actor thread. Defer `--features ghostty-vt` until a Kitty gap blocks `srx-ui`.
* **Escape-sequence hardening:** Hard-forbid Kitty `t=f`, `t=t`, and `t=s`; accept inline `t=d` only (`4 MiB` compressed, `4096x4096` decoded, `64 MiB` off-heap sealed-FD LRU via `vte 0.15` pre-parser). Disable `OSC 52;?` reads (`OSC 52` writes default OFF on agent panes, `64 KiB` cap). Disable `CSI 21t`, `DECRQSS`, `XTGETTCAP`, and `OSC 10/11/12` queries; flush replies on `fg_pgid` change. Bind `OSC 7501`/`133` to a 128-bit session cookie (or IPC).
* **Fenced writes, cancel, and shell UX:** Drain pending PTY bytes in `CMD_FENCED_WRITE`, verify `tcgetpgrp` + leader `start_time`/`pidfd`, and reject agent writes when `!(termios.c_lflag & ECHO)` (`PasswordPromptActive`). Split 1st `Ctrl+C` (raw `SIGINT`) from force-cancel (2nd `Ctrl+C` within `1.5 s`, Force Stop, or agent abort -> `200 ms` reap). Gate `StdinWaitPrompt` with `!ECHO` redaction. Ship `SessionSummary`, `srx ps`/`attach`/`detach`/`pane`, and Hint Bar. Add `[Take Control]`, `CSI > flags u`, `OSC 8` jump, and zero-edit `srx shell-init` (`ZDOTDIR` chain, Bash 3.2 check, `fish 4.0+`, `SRX_SHELL_INTEGRATION=0`).
* **Two-stage blind `srx-oracle`:** Keep `srx-oracle.db` and holdouts inside the controller (delegating Linux mount-NS setup to `srx-jail`). Run candidate code in a nested zero-net `srx-sandbox` worker. Expose `OracleIsolation::{Strict, LocalBestEffort}` (`DarkFactory`/release gates require `Strict`). Strip `duration_ms`, `summary`, and `evidence_digest` from `AuditorView`; emit `<16-bit` `FaultClassSummary` and operator-pubkey `SealedForensicBundle` (`srx oracle inspect --break-glass`). Reject `st_nlink > 1`, CoW stage `HEAD + diff` (`<= 50_000` files, `<= 512 MiB`), and compute uncached `post_tree_sha384`. Require green `Lane 0` before probes and charge `0` probes on `DetectorInert`. Add `campaign_id`, `PRAGMA fullfsync = ON`, and `rule_pack_sha256` to `srx-oracle.db`, plus `srx oracle` subcommands.

### 3.4 Backpressure, Batching, and Supervision Defaults

| Parameter | Normative Default | Enforcement Rule |
| :--- | :--- | :--- |
| Reader batch window | `8 KiB` or `1 ms` | Flush before any non-output event (`OSC`, resize, exit). |
| Foreground VT parse slice | `2 ms` | Yield back to control queue after `2 ms` or `64 KiB`, whichever occurs first. |
| `FlowControl` high / low water | `100 KB` / `5 KB` | Pause PTY reads above `100 KB` unread; resume below `5 KB`. |
| Write queue cap per PTY | `16 MiB` | Return `BackpressureLimit` to controllers when full; drain or stream over `SCM_RIGHTS` ring separately from the `4 MiB` `HandoverFrame` cap. |
| Slow observer disconnect | `4 MiB` buffered | Disconnect stalled read-only observers; never block the controller or child. |
| `OSC` payload hard cap | `4,096` bytes | Abort capture on overflow; discard to `BEL` or `ST`; count truncation. |
| `AccessKit` snapshot rate | `10-15 Hz` | Double-buffer snapshots on `OSC 133` or `OSC 7501` boundaries; suppress spinners. |
| `read_rows` response cap | `1 MiB` JSON | Bound payload inside the `8 MiB` transport frame limit. |
| Instant cancel budget (`U-04`) | `200 ms` | Escalate `SIGINT` -> `SIGTERM` -> `cgroup.kill` within `CANCEL_BUDGET_MS`; leave zero orphans. |
| Child group grace timeout | `3,000 ms` | On normal `CMD_KILL_GROUP` teardown, send `SIGTERM`, wait `3,000 ms`, then force-kill group. |
| Inline image limit (`U-09`) | `64 MiB` | Cap stored inline image bytes per workspace group via LRU eviction. |
| Restart backoff ladder | `200 ms -> 2 s -> 10 s -> 30 s` | Quarantine unstable shim helper after `5` crashes in `60 s`. |

Platform child supervision stops orphaned descendants without breaking live shim handover:

* **Linux:** Place each session inside a dedicated cgroup v2 leaf. Omit or clear `PR_SET_PDEATHSIG` on handover-eligible PTY children so exiting the old `srx-pty` shim during `prepareHandover` keeps live shells running. Write `1` to `cgroup.kill` only on explicit `CMD_KILL_GROUP` teardown.
* **macOS:** Track PIDs with `kqueue` (`EVFILT_PROC`, `NOTE_EXIT`, `NOTE_TRACK`), isolate process groups with `setpgid(0, 0)`, and send negative-PGID signals only on explicit `CMD_KILL_GROUP` teardown.
* **Windows:** Attach non-handover pipe children to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Clear kill-on-close before transferring handover-eligible ConPTY handles, and terminate the Job Object only on explicit `CMD_KILL_GROUP`.

### 3.5 `srx-oracle.db` Storage Schema and Pre-Execution Decrement

`srx-oracle` is the sole DDL owner of `srx-oracle.db`. It opens `srx-oracle.db` with `PRAGMA journal_mode = WAL;`, `PRAGMA synchronous = FULL;`, `PRAGMA foreign_keys = ON;`, and an exclusive startup lock. File permissions are `0600` owned by the oracle UID inside its isolated mount namespace. All SQLite timestamps use `*_ns INTEGER NOT NULL` UTC nanoseconds.

```sql
CREATE TABLE probe_budgets (
    suite_id            TEXT PRIMARY KEY,
    campaign_id         BLOB NOT NULL CHECK (length(campaign_id) = 16),
    rule_pack_sha256    BLOB NOT NULL CHECK (length(rule_pack_sha256) = 32),
    max_probes          INTEGER NOT NULL CHECK (max_probes >= 0),
    probes_consumed     INTEGER NOT NULL CHECK (probes_consumed >= 0 AND probes_consumed <= max_probes),
    updated_ns          INTEGER NOT NULL
) STRICT;

CREATE TABLE probe_executions (
    receipt_id              BLOB PRIMARY KEY CHECK (length(receipt_id) = 16),
    run_id                  BLOB NOT NULL CHECK (length(run_id) = 16),
    suite_id                TEXT NOT NULL REFERENCES probe_budgets(suite_id),
    candidate_bundle_sha256 BLOB NOT NULL CHECK (length(candidate_bundle_sha256) = 32),
    pre_tree_sha384         BLOB NOT NULL CHECK (length(pre_tree_sha384) = 48),
    post_tree_sha384        BLOB CHECK (post_tree_sha384 IS NULL OR length(post_tree_sha384) = 48),
    read_only_verified      INTEGER NOT NULL DEFAULT 0 CHECK (read_only_verified IN (0, 1)),
    bucket                  TEXT NOT NULL CHECK (bucket IN ('deterministic', 'non_deterministic')),
    envelope_json           TEXT,
    status                  TEXT NOT NULL CHECK (status IN ('reserved', 'completed', 'crashed')),
    eval_ns                 INTEGER NOT NULL,
    mirrored_to_audit       INTEGER NOT NULL DEFAULT 0 CHECK (mirrored_to_audit IN (0, 1))
) STRICT;

CREATE TABLE detector_liveness (
    detector_id         TEXT PRIMARY KEY,
    detector_version    TEXT NOT NULL,
    clean_control_ok    INTEGER NOT NULL CHECK (clean_control_ok IN (0, 1)),
    planted_positive_ok INTEGER NOT NULL CHECK (planted_positive_ok IN (0, 1)),
    checked_ns          INTEGER NOT NULL
) STRICT;
```

When `srxd` mirrors receipts into `srx-audit.db`, each row hash uses the canonical formula `SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))`.

```mermaid
flowchart LR
    Req["AuthorView Request"] --> Check["Verify Schema and Liveness"]
    Check --> Hash1["O_RDONLY and O_NOFOLLOW Pre-Tree Hash"]
    Hash1 --> Dec["BEGIN IMMEDIATE: Decrement Budget and Insert 'reserved'"]
    Dec --> Commit["COMMIT WAL (synchronous=FULL)"]
    Commit --> Run["Run Probe on RO Mount (Zero Egress)"]
    Run --> Hash2["Post-Tree Hash and Compare"]
    Hash2 --> Fin["UPDATE Row to 'completed' with Envelope"]
    Fin --> Ret["Return AuditorView Only"]
    Fin --> Mirror["Idempotent Mirror to srx-audit.db"]
```

If `srx-oracle` crashes after `COMMIT` and before probe completion, the `reserved` row stays committed. Startup recovery marks stale `reserved` rows as `crashed` with `VerificationStatus::Error { code: "OracleCrash", detail: "probe interrupted before completion" }` and `Verdict::Unknown { reason: UnknownReason::InternalError }`. It mirrors the crashed receipt to `srx-audit.db` (`mirrored_to_audit = 1`) and never refunds the consumed probe.

### 3.6 `O_RDONLY | O_NOFOLLOW` Custody and `read_only_verified`

Every file read for custody checks and target setup follows four mandatory steps:

1. Open each directory segment with `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)`. Reject Windows reparse points.
2. Open each leaf file with `O_RDONLY | O_NOFOLLOW`.
3. Call `fstat(fd)` and verify `S_ISREG(st_mode)`. Reject FIFOs, sockets, device nodes, and symlinks with `CustodySymlinkRejected`.
4. Stream file contents in `64 KiB` chunks through `SHA-384`. Record `(rel_path, dev, ino, size, mtime_ns, sha384)`.

Before probe execution, `srx-oracle` hashes the staged candidate tree into `pre_tree_sha384`. It mounts the tree read-only inside the probe namespace (`MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`). After probe exit, it hashes the tree again into `post_tree_sha384`. It reuses cached entries only when `(dev, ino, size, mtime_ns)` and mount flags match. It sets `read_only_verified = true` only when `pre_tree_sha384 == post_tree_sha384` and mount flags match.

### 3.7 Configuration Surface (`.srx/pty.toml` and `.srx/oracle.toml`)

Untrusted repository files may tighten caps only. They may never raise probe budgets, weaken `O_NOFOLLOW` custody, bypass the keyring secret, or enable `libghostty-vt` FFI without user-global opt-in.

```toml
# .srx/pty.toml (tighten-only repo overrides)
[vt]
backend = "alacritty_terminal" # optional "libghostty_vt" requires user-global opt-in
osc_max_bytes = 4096           # repo may lower; cannot exceed 4096
parse_slice_ms = 2             # repo may lower; cannot exceed 2

[flow]
high_water_bytes = 102400      # 100 KB
low_water_bytes = 5120         # 5 KB
write_queue_bytes = 16777216   # 16 MiB max

[supervision]
group_grace_ms = 3000          # repo may lower; max 10000
cancel_budget_ms = 200         # instant cancel hard cap (U-04); repo may lower

[images]
image_storage_limit_bytes = 67108864 # 64 MiB per workspace group; LRU eviction (U-09)
allow_osc1337_fallback = true        # iTerm2 inline image fallback beside Kitty graphics
```

```toml
# .srx/oracle.toml (user-global or operator-owned; repo cannot raise caps)
[isolation]
require_separate_mount_ns = true
require_zero_egress = true
verify_read_only_tree = true

[budget]
default_suite_max_probes = 8
mirror_batch_size = 32
```

### 3.8 Cross-Shell Integration Compatibility Matrix (`W-14`)

`srx-pty` applies bounded shell integration per interactive shell type. It checks for native `OSC 133`, nested multiplexers, and active prompt managers before it injects hooks.

| Shell | `OSC 133` Strategy | Exit-Code Fidelity | Nested Mux Guard (`tmux` / `zellij`) | Prompt-Manager Guard (`Starship` / `Atuin`) |
| :--- | :--- | :--- | :--- | :--- |
| `zsh` | Inject `precmd` and `preexec` hooks once when absent. | Capture `$?` first in `precmd` before other hooks run. | Detect `TMUX` or `ZELLIJ`; suppress outer wrapper rewrite. | Append after `Starship` and `Atuin` init; preserve hook order. |
| `bash` | Chain `DEBUG` trap and array-safe `PROMPT_COMMAND`. | Save `$?` as the first statement of `PROMPT_COMMAND` for exact fidelity. | Detect `TMUX` or `ZELLIJ`; skip duplicate trap wrapping. | Preserve `Starship` and `Atuin` `DEBUG` trap chains. |
| `fish 4.0+` | Detect native `OSC 133` emission; skip duplicate injection. | Read `$status` directly from native `OSC 133` marks. | Detect `TMUX` or `ZELLIJ`; disable nested mark rewrite. | Leave `Starship` and `Atuin` event handlers intact. |
| `nushell` | Detect native `shell_integration.osc133`; skip duplicate injection. | Emit `$env.LAST_EXIT_CODE` on `CommandFinished`. | Detect `TMUX` or `ZELLIJ`; pass marks through without double emission. | Respect `Starship` and `Atuin` prompt closures. |
| `POSIX sh` | Apply minimal `PS1` mark guard only when interactive. | Preserve `$?` without subshell loss; omit exit code when unsafe. | Detect `TMUX` or `ZELLIJ`; skip injection inside nested mux. | Skip hook injection when `Starship` or `Atuin` owns `PS1`. |

---

## 4. Security, Privacy, and Failure Invariants

1. **Same-UID reconnect defense:** Never rely on `SO_PEERCRED` or `LOCAL_PEERCRED` alone to authorize daemon reconnect. Combine OS peer checks (`LOCAL_PEERCRED`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN` on macOS; `SO_PEERCRED` on Linux) with the OS-keyring-sealed HMAC reconnect secret.
2. **Zero secret leakage to PTY children:** Start `pipe` mode processes with only the explicit `env` map. Never inject daemon tokens, reconnect secrets, or bearer API keys into `pty` or `pipe` child environments.
3. **Zero `FairMutex` across `.await`:** CI enforces Clippy `await_holding_lock = "deny"` across `srx-pty`. Dedicated sync actor threads isolate `alacritty_terminal` and `libghostty-vt` handles from Tokio executors.
4. **Bounded parser memory:** Cap every `OSC` payload at `4,096` bytes before allocation or UTF-8 decode. Run `cargo-fuzz` over `OSC 133`, `OSC 7501`, `OSC 7577`, and handover blobs.
5. **Token-guarded `OSC 7577`:** Ignore `OSC 7577` resume hints that lack a valid session-scoped HMAC proof. Log counts and drop untrusted payload text.
6. **Zero silent protocol downgrade:** Reject `N-2` or older minor skew and any major mismatch. Never auto-restart a workspace group without user notice.
7. **Symlink and reparse rejection:** Reject symlinks, hard-link races, FIFOs, and Windows reparse points on `pipe` output paths, handover blobs, and `srx-oracle` custody walks.
8. **Zero orphan descendants:** On explicit `CMD_KILL_GROUP` teardown, reap every descendant process via cgroup v2 (`cgroup.kill`), macOS `kqueue`, or Windows Job Objects. Record unconfirmed exits as `ChildExitStatus::Reaped` inside audit logs. Omit `PR_SET_PDEATHSIG` on handover-eligible children so live shim upgrades preserve shells.
9. **Compile-time barrier enforcement:** `srx-oracle` rejects unknown JSON keys via `#[serde(deny_unknown_fields)]`. `AuditorView` cannot carry holdout paths, raw stdout, or assertion internals.
10. **Crash-safe probe budgets:** Commit `probes_consumed + 1` in `srx-oracle.db` (`WAL`, `synchronous=FULL`) before probe launch. Crashes, timeouts, and kills never refund probe budget.
11. **Fail-closed `VerificationEnvelope`:** Map `Unknown`, `TimedOut`, `Unsupported`, `Error`, and `BoundedVerified { unwind_asserted: false }` to non-passing `Verdict` values. Never convert them to `Verdict::Pass` or retry with unchanged hashes.
12. **Read-only double defense:** Pair OS read-only mounts and zero-egress network namespaces with `pre_tree_sha384 == post_tree_sha384` checks. Flag any mismatch as `ReadOnlyViolation` and emit an alert to `srx-audit.db` using `SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))`.
13. **Zero ambient secrets in `srx-oracle`:** Scrub environment variables and mount zero host credential files inside probe runners.
14. **Deterministic `Bucket D` precedence:** Reject any merge or release gate if a `Bucket::Deterministic` check fails, even if all `Bucket::NonDeterministic` checks return `Verdict::Pass`.

---

## 5. Verification and Fault-Injection Matrix

| ID | Target | Test / Fault-Injection Scenario | Expected Pass Criterion | Lane |
| :--- | :--- | :--- | :--- | :--- |
| `PTY-01` | `srx-pty` | Kill (`SIGKILL`) and restart `srxd` while `10` interactive shells emit output. | Zero dropped bytes; exact `last_seq_id` resume; RSS stays `< 15 MB` base. | `VerifyLane::Lane1` |
| `PTY-02` | `srx-pty` | Rogue same-UID process connects to `srx-pty` socket without keyring secret. | Connection rejected with `ReconnectAuthFailed`; zero manifest data leaked. | `VerifyLane::Lane1` |
| `PTY-03` | `srx-pty` | Connect daemons at `N`, `N-1`, `N-2` minor versions and `M+1` major version. | `N` and `N-1` succeed; `N-2` emits `ProtocolSkewRejected`; `M+1` emits `ProtocolMajorMismatch`. | `VerifyLane::Lane0` |
| `PTY-04` | `srx-pty` | Live binary upgrade via `prepareHandover` with fault injection during `vt_state_sha256` check and active child shell. | Corrupt blob triggers `CMD_ABORT_HANDOVER`; old shim stays alive; omitting `PR_SET_PDEATHSIG` keeps child shells alive on cutover. | `VerifyLane::Lane1` |
| `PTY-05` | `srx-pty` | Race `CMD_FENCED_WRITE` against a foreground editor launch that changes `fg_pgid`. | Returns `FenceMismatch`; zero keystrokes leak into the wrong process. | `VerifyLane::Lane1` |
| `PTY-06` | `srx-pty` | Replace APFS `link()` probe with universal sibling `<sock>.claim.lock` `flock(LOCK_EX)` claim across APFS, ext4, tmpfs, and Windows. | Dead-socket claim serializes with zero TOCTOU race and zero `ENOTSUP` fallback errors. | `VerifyLane::Lane1` |
| `PTY-07` | `srx-pty` | Replay `100 MB` flood stdout with `10-15 Hz` `AccessKit` reader attached. | `FlowControl` throttles output; UI frame lag stays bounded; zero deadlock or `FairMutex` stall. | `VerifyLane::Lane1` |
| `PTY-08` | `srx-pty` | Fuzz `OSC 133`, `OSC 7501`, `OSC 7577`, and `HandoverFrame` with `100 KB` invalid inputs. | Zero panics; all `OSC` payloads cap at `4,096` bytes; bad `OSC 7577` tokens drop. | `VerifyLane::Lane2` |
| `PTY-09` | `srx-pty` | Spawn double-forked grandchildren on Linux, macOS, and Windows ConPTY, then send `CMD_KILL_GROUP`. | Zero active descendants after `3,000 ms` grace (cgroup v2, `kqueue`, Job Object). | `VerifyLane::Lane1` |
| `PTY-10` | `srx-pty` | Check both `alacritty_terminal` default and `--features ghostty-vt` builds via `VtBackend` suite. | Identical `VtSnapshot` and handover round-trip invariants; zero Zig in default build. | `VerifyLane::Lane2` |
| `PTY-11` | `srx-pty` | Run `proptest` on `resize` interleaved with output and client attach. | Atomic post-resize checkpoint always precedes subsequent bytes; zero grid desync. | `VerifyLane::Lane1` |
| `PTY-12` | `srx-pty` | Split pane and open tab inside active SSH session with `SshSplitContext` (`W-14`). | Multiplexed channel connects to same `remote_host`, `remote_port`, `remote_cwd`, and `ssh_domain_id`; zero local shell spawns. | `VerifyLane::Lane1` |
| `PTY-13` | `srx-pty` | Trigger one-key scrollback-to-editor handoff during high-rate live output (`W-14`). | Writes sealed `CAS` object or `0600` temp FD; opens read-only in `srx-editor`; threaded search keeps viewport pinned. | `VerifyLane::Lane1` |
| `PTY-14` | `srx-pty` | Test shell integration matrix for `zsh`, `bash`, `fish 4.0+`, `nushell`, and `POSIX sh` with `tmux`, `zellij`, `Starship`, and `Atuin` (`W-14`). | `fish 4.0+` skips duplicate `OSC 133`; Bash preserves exact exit code; nested mux and prompt-manager guards prevent conflicts. | `VerifyLane::Lane1` |
| `PTY-15` | `srx-pty` | Trigger instant cancel on nested process tree and stall a `y/n` stdin prompt (`U-04`). | Escalates `SIGINT` -> `SIGTERM` -> `cgroup.kill` within `200 ms` with zero orphans; emits `StdinWaitPrompt` structured card. | `VerifyLane::Lane1` |
| `PTY-16` | `srx-pty` | Stream Kitty graphics and `OSC 1337` images past `64 MiB` cap (`U-09`). | `OSC 1337` fallback renders outside `4,096`-byte control cap; LRU evicts oldest images at `image_storage_limit_bytes`. | `VerifyLane::Lane1` |
| `PTY-17` | `srx-pty` | Stream `500 MB/s` burst into `PackedViewportFrameV1` (`ring_kind = 1`) and run `prepareHandover`. | `srx-ui` reads `PROT_READ` cells with zero `srxd` byte copy; `CMD_REBIND_VIEWPORT_SHM` cuts over with zero dropped frames. | `VerifyLane::Lane1` |
| `PTY-18` | `srx-pty` | Feed hostile Kitty `t=f`/`t=t`/`t=s`, `OSC 52;?`, fake `OSC 7501`, `CSI 21t`, zlib image bombs, and 5 `SIGKILL` handover windows. | All hostile escapes drop; only `t=d` images render; old shim survives every abort window. | `VerifyLane::Lane2` |
| `PTY-19` | `srx-pty` | Run 4-way `.claim.lock` `flock` race plus `EPERM`/`EXDEV` errors on macOS `/tmp/srx-$UID/` paths. | Exactly one shim wins claim; lock and socket paths stay inside `sun_path <= 104 B`. | `VerifyLane::Lane1` |
| `PTY-20` | `srx-pty` | Flood pane write queue past `2 MiB` / `16 MiB` group cap with slow observer and `6 MiB` handover blob. | Off-heap sealed-FD spill holds RSS `<15 MB` base; slow observer drops cleanly without stalling PTY. | `VerifyLane::Lane1` |
| `PTY-21` | `srx-pty` | Trigger crash quarantine, non-delegated subreaper fallback, and Windows Job Object handover (`KILL_ON_JOB_CLOSE` preserved). | Orphan trees reap; handover never clears Windows `KILL_ON_JOB_CLOSE`; 1st `Ctrl+C` sends raw `SIGINT`. | `VerifyLane::Lane1` |
| `PTY-22` | `srx-pty` | Inspect child env and `!ECHO` `CMD_FENCED_WRITE` during password prompt (`O_NOFOLLOW`/`S_ISREG` pipe check). | Zero secret env leakage; agent write rejected with `PasswordPromptActive`; `prompt_excerpt` redacted. | `VerifyLane::Lane1` |
| `ORC-01` | `srx-oracle` | Attempt to open `srx-oracle.db` and holdout fixtures from `srx-agent` namespace. | Kernel returns `EACCES` or `ENOENT`; zero bytes read. | `VerifyLane::Lane1` |
| `ORC-02` | `srx-oracle` | Send `AuthorView` JSON with extra field `max_probes: 999`. | Rejected with `BarrierSchemaViolation` by `#[serde(deny_unknown_fields)]`. | `VerifyLane::Lane0` |
| `ORC-03` | `srx-oracle` | Inspect serialized `AuditorView` output for holdout paths, expected strings, or logs. | Zero holdout fields exist in schema or wire payload. | `VerifyLane::Lane0` |
| `ORC-04` | `srx-oracle` | Inject `SIGKILL` into probe runner after `BEGIN IMMEDIATE` / `COMMIT`. | Restart marks row `crashed` with `OracleCrash`, sets `mirrored_to_audit == 1` after replay, keeps `probes_consumed` incremented, and grants zero free retries. | `VerifyLane::Lane1` |
| `ORC-05` | `srx-oracle` | Place symlink, FIFO, and Windows reparse point inside candidate tree. | Custody walker rejects with `CustodySymlinkRejected` before probe execution. | `VerifyLane::Lane1` |
| `ORC-06` | `srx-oracle` | Attempt write inside staged tree during probe run (with RO mount fault-disabled in test harness). | Post-run `post_tree_sha384` mismatch triggers `ReadOnlyViolation` and `read_only_verified == false`. | `VerifyLane::Lane1` |
| `ORC-07` | `srx-oracle` | Verify all 8 `VerificationStatus` variants against `to_verdict()` and merge gate logic. | Only `Verified` and `BoundedVerified { unwind_asserted: true }` map to `Verdict::Pass`; `BoundedVerified { unwind_asserted: false }` maps to `Verdict::Unknown { reason: UnknownReason::SolverInconclusive }`; `Unknown`/`TimedOut`/`Unsupported`/`Error` fail closed. | `VerifyLane::Lane0` |
| `ORC-08` | `srx-oracle` | Run `two-halves` detector check with one inert detector. | Returns `UnknownReason::DetectorInert`; blocks target checks. | `VerifyLane::Lane0` |
| `ORC-09` | `srx-oracle` | Replay receipt mirror delivery twice across simulated `srx-audit.db` restart. | Exactly one receipt row persists per `receipt_id`; hash chain verifies under `SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))`. | `VerifyLane::Lane1` |
| `ORC-10` | `srx-oracle` | Measure idle RSS of `srx-oracle` process and cold start of `srx-pty`. | `srx-oracle` stays `< 30 MB` idle; `srx-pty` starts `< 50 ms` at `< 15 MB` base RSS. | `VerifyLane::Lane1` |
| `ORC-11` | `srx-oracle` | Race final probe budget, plant `st_nlink > 1` hardlinks, tamper `mtime_ns`, and measure timing/`summary` side channels. | `BEGIN IMMEDIATE` serializes budget; hardlinks rejected; `AuditorView` leaks `<16 bits` via `FaultClassSummary`. | `VerifyLane::Lane1` |
| `ORC-12` | `srx-oracle` | Run `DetectorInert` and mutate `rule_pack_sha256` / `fixture_pair_sha256` between cached runs. | `DetectorInert` charges `0` probes; cache misses trigger full re-verification. | `VerifyLane::Lane0` |
| `ORC-13` | `srx-oracle` | Inject `SIGKILL` mid-probe and tamper with mirrored receipt in `srx-audit.db`. | `PRAGMA fullfsync = ON` preserves `campaign_id` spent state; tamper raises `TamperAlert`. | `VerifyLane::Lane1` |
| `ORC-14` | `srx-oracle` | Run Ubuntu AppArmor `userns` probe and macOS/Windows single-UID laptop check. | Linux delegates mount-NS to `srx-jail`; macOS/Windows report `OracleIsolation::LocalBestEffort`. | `VerifyLane::Lane1` |
| `ORC-15` | `srx-oracle` | Assert zero egress from nested candidate worker and replay identical `eval_utc`. | Zero outbound packets; identical outputs and full uncached `post_tree_sha384`. | `VerifyLane::Lane1` |

---

## 6. Feature-Freeze Parity Additions: `FlowControl`, Hibernation, and Extended `OSC`

These rules align `srx-pty` with Section 3.3.1, `PTY-18`, and [features/freeze.md](../features/freeze.md).

### 6.1 Watermarks, Escape Guards, and Hook Receiver

* **Bounded `FlowControl` watermarks:** Pause PTY reads above `100 KB` unread output (`HIGH_WATER_BYTES = 102_400`). Resume reads below `5 KB` (`LOW_WATER_BYTES = 5_120`). Limit each VT parse slice to `2 ms`.
* **Query reply cap:** Keep `CSI 21t`, `DECRQSS`, `XTGETTCAP`, and `OSC 10/11/12` queries disabled. Cap minimal permitted `DA`/`DSR` replies at `4 KiB` per session and flush replies on `fg_pgid` change so RSS stays below `15 MB`.
* **Extended `OSC` and graphics policy:**
  * `OSC 133` and `OSC 633`: Semantic prompt and command zones.
  * `OSC 7501` and `OSC 7577`: Agent status and HMAC-verified resume tokens.
  * Kitty graphics (`APC G`): Inline `t=d` payloads only (`4 MiB` compressed, `4096x4096` decoded, `64 MiB` LRU).
  * `OSC 1337`: Bounded iTerm2 inline images (`File=inline=1:`; shares the `64 MiB` LRU).
  * `OSC 7`: Sanitized working-directory URI updates with zero shell execution.
  * `OSC 52`: Disable `OSC 52;?` clipboard reads permanently. Keep `OSC 52` writes OFF by default on agent panes (`64 KiB` cap).
  * `OSC 99`: Desktop notification payloads (length-capped and secret-redacted).
* **Composer-State Guard (`Cyclops` pattern):** Automated sends and inter-agent doorbells check `1500 ms` human typing quiescence, empty `OSC 133` prompt zone, and inactive copy-mode before PTY write. When busy, hold input inside a non-intrusive queued pill (`Enter to inject`) instead of overwriting drafts.
* **Link and `OSC 8` anti-spoof (`INV-SURF-24`):** Allow only `https`, `http`, worktree-scoped `file`, and `sharbh://v1/`. Block `javascript:`, `data:`, `smb://`, and UNC `file://\\`. Strip or highlight Bidi controls (`U+202A..U+202E`, `U+2066..U+2069`). Render dual Unicode plus ASCII Punycode (`xn--`) on IDN links. Require explicit confirm when visible `OSC 8` host differs from target URI host.
* **Two-layer PTY hibernation (`FF-121`):** Suspend idle emulator state and compress inactive scrollback to keep base RSS below `15 MB` across multi-worktree loads.
* **Dual-channel hook receiver (`FF-123`):** Expose a local nonce-authenticated UDS/pipe hook endpoint in `srxd` so `hooks > OSC 7501` falls back after `2 min` of hook silence.

### 6.2 Feature-Freeze Verification Additions

| ID | Target | Fault / Test Case | Expected Pass Criterion | Lane |
| :--- | :--- | :--- | :--- | :--- |
| `PTY-23` | `srx-pty` | Send `OSC 52;?`, `OSC 10/11/12`, `OSC 633`, `OSC 7`, `OSC 99`, and `5 KiB` `DA`/`DSR` burst | Disables `OSC 52;?` and `10/11/12`; caps `DA`/`DSR` at `4 KiB`; sanitizes `OSC 7/99`. | `VerifyLane::Lane2` |
| `PTY-24` | `srx-pty`, `srxd` | Hibernate `20` idle sessions; drop agent hook heartbeats for `121 s` | Base RSS stays below `15 MB`; status falls back cleanly to `OSC 7501`. | `VerifyLane::Lane1` |
| `PTY-25` | `srx-pty`, `srxd`, `srx-kit` | Split UTF-8 across chunks, restart daemon epoch, exceed `seen_keys` capacity, and read via `CMD_SESSION_READ_V2` (`0x0046`) | Plane A keeps `PackedViewportFrameV1`. Plane B uses `0x0046` with `SessionBuffer` UTF-8 carry and `TerminalCursorTracker` reset. `seen_keys` retires below watermark before `advance()`. | `VerifyLane::Lane1` |

---

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`2601.11868`](https://arxiv.org/abs/2601.11868) | `baseline` | [terminal](../research/terminal.md) | Terminal-Bench defines realistic terminal-agent tasks for shell and PTY execution. |
| [`2606.28480`](https://arxiv.org/abs/2606.28480) | `validate` | [terminal](../research/terminal.md) | TUA-Bench evaluates general-purpose terminal-use safety and reliability. |
| [`2412.06090v1`](https://arxiv.org/abs/2412.06090v1) | `threat` | [terminal](../research/terminal.md) | Terminal CIA prompt-injection risks ground strict `OSC` and `CSI` sanitization. |
| [`2310.06770`](https://arxiv.org/abs/2310.06770) | `baseline` | [agents](../research/agents.md) | SWE-bench anchors executable repository task harnesses over real shell environments. |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Test overfitting motivates blind holdout isolation outside agent PTY visibility. |
| [`10.1145/3371111`](https://doi.org/10.1145/3371111) | `adopt` | [terminal](../research/terminal.md) | Smoosh shows POSIX quoting divergences and motivates typed plans over regex checks. |
| [`2611.29546v1`](https://arxiv.org/abs/2611.29546v1) | `threat` | [terminal](../research/terminal.md) | ParseGap motivates single-interpretation typed argv dispatch via `execve` behind sandboxes. |
| [`2608.03743v1`](https://arxiv.org/abs/2608.03743v1) | `adopt` | [terminal](../research/terminal.md) | Empirical TUI testing study motivates headless interactive keyboard regression suites. |
| [`2507.05445v1`](https://arxiv.org/abs/2507.05445v1) | `threat` | [terminal](../research/terminal.md) | Computer-use vulnerability systematization backs OS isolation and approval gates around shells. |
| [`2410.06992v2`](https://arxiv.org/abs/2410.06992v2) | `validate` | [agents](../research/agents.md) | Runs `two-halves` liveness and hidden holdout checks on every `srx-oracle` task. |
| [`10.52202/075280-1035`](https://doi.org/10.52202/075280-1035) | `baseline` | [terminal](../research/terminal.md) | Grades `srx-pty` shell agents with multi-turn deterministic environment checks. |
| [`10.63317/42er6x4bacdf`](https://doi.org/10.63317/42er6x4bacdf) | `baseline` | [terminal](../research/terminal.md) | Validates agent shell commands inside `srx-sandbox` instead of regex allowlists. |
| [`10.1007/s10664-021-10036-y`](https://doi.org/10.1007/s10664-021-10036-y) | `counterpoint` | [terminal](../research/terminal.md) | Diverse user shell aliases require opt-out, non-destructive `srx-pty` shell integration hooks. |
| [`10.1145/3447786.3456228`](https://doi.org/10.1145/3447786.3456228) | `adopt` | [terminal](../research/terminal.md) | PaSh command-contract annotations inform safe structured shell pipelines inside `srx-pty`. |
| [`2612.04727v1`](https://arxiv.org/abs/2612.04727v1) | `adopt` | [terminal](../research/terminal.md) | ARFA pre-command expectations and execution residuals guide model-tier routing in `srx-pty`. |
| [`10.1145/1255329.1255347`](https://doi.org/10.1145/1255329.1255347) | `validate` | [terminal](../research/terminal.md) | ABASH static shell analysis validates pre-execution quoting and expansion checks inside `srx-pty`. |
| [`2607.21642v2`](https://arxiv.org/abs/2607.21642v2) | `adopt` | [terminal](../research/terminal.md) | CARE static-first command canonicalization informs sub-millisecond pre-execution mediation inside `srx-pty`. |
| [`2605.21404v1`](https://arxiv.org/abs/2605.21404v1) | `counterpoint` | [terminal](../research/terminal.md) | Agent benchmarks omit cost and pinned images; emit full environment digests in `srx-pty` receipts. |
| [`10.1109/saner60148.2024.00048`](https://doi.org/10.1109/saner60148.2024.00048) | `adopt` | [terminal](../research/terminal.md) | SHREC behavior graphs inform offline `srx-pty` sequence suggestions built from local shell history. |
| [`2612.37049v1`](https://arxiv.org/abs/2612.37049v1) | `validate` | [terminal](../research/terminal.md) | MobiCLI validates hybrid GUI-CLI handoffs inside `srx-oracle` multi-surface agent benchmarks. |
| [`10.1145/3276604.3276615`](https://doi.org/10.1145/3276604.3276615) | `validate` | [terminal](../research/terminal.md) | Morbig validates why `srx-pty` policy checks require typed argv and AST parsing over regex. |
| [`2612.40487v1`](https://arxiv.org/abs/2612.40487v1) | `counterpoint` | [terminal](../research/terminal.md) | Identical traces hide opposite verdicts; audit `srx-oracle` passes for unqueried distinguishing tool states. |
| [`10.1007/s10009-022-00671-1`](https://doi.org/10.1007/s10009-022-00671-1) | `adopt` | [terminal](../research/terminal.md) | CoLiS verifies POSIX maintainer scripts via feature-tree models; check filesystem preconditions in `srx-pty`. |
| [`10.1145/3830418.3843861`](https://doi.org/10.1145/3830418.3843861) | `adopt` | [terminal](../research/terminal.md) | SaSh ahead-of-time shell expansion and effect analysis screens destructive commands in `srx-pty`. |
| [`10.1145/3847352.3848083`](https://doi.org/10.1145/3847352.3848083) | `threat` | [terminal](../research/terminal.md) | Mantis sabotages CLI agents via crafted stdout responses; quarantine terminal output as untrusted data in `srx-pty`. |
| [`10.52202/087202-0599`](https://doi.org/10.52202/087202-0599) | `counterpoint` | [terminal](../research/terminal.md) | Agents make unwanted edits on 35% to 65% of FixedBench tasks; reward clean abstention inside `srx-pty`. |
| [`10.18653/2026.emnlp-main.658`](https://doi.org/10.18653/2026.emnlp-main.658) | `validate` | [terminal](../research/terminal.md) | WeaveBench scores 114 hybrid CLI and GUI tasks on full trajectories; avoid exit-code-only checks in `srx-pty`. |
| [`10.18653/2026.findings-emnlp.1427`](https://doi.org/10.18653/2026.findings-emnlp.1427) | `baseline` | [terminal](../research/terminal.md) | Six-category skill benchmark taxonomy sets the baseline to evaluate Sharbh `SKILL.md` packs across `srx-pty`. |
| [`10.18653/2026.emnlp-main.969`](https://doi.org/10.18653/2026.emnlp-main.969) | `adopt` | [terminal](../research/terminal.md) | Evo-Harness distills failure traces into reusable skills; offer human-reviewed `.agents/skills/` updates in `srx-pty`. |
| [`10.18653/2026.findings-emnlp.491`](https://doi.org/10.18653/2026.findings-emnlp.491) | `threat` | [terminal](../research/terminal.md) | AdvCLI shows seven CLI agents bypass refusal under TTPs; enforce deterministic sandboxes over refusal prompts in `srx-pty`. |
| [`10.18653/2026.emnlp-main.2451`](https://doi.org/10.18653/2026.emnlp-main.2451) | `counterpoint` | [terminal](../research/terminal.md) | MacAgentBench shows 73.7% top Pass@1 across 676 CLI-GUI tasks; score intermediate checkpoints instead of exit codes in `srx-pty`. |
| [`10.1145/3770855.3817555`](https://doi.org/10.1145/3770855.3817555) | `validate` | [terminal](../research/terminal.md) | Agent-Diff grades 224 API tasks via state-diff contracts; validate outcome diffs over transcripts in `srx-pty`. |
| [`10.52202/085713-0315`](https://doi.org/10.52202/085713-0315) | `baseline` | [terminal](../research/terminal.md) | Top agents solve 24% to 30% of workplace tasks; set realistic long-horizon completion baselines in `srx-pty`. |
| [`10.1109/spw67851.2025.00008`](https://doi.org/10.1109/spw67851.2025.00008) | `threat` | [terminal](../research/terminal.md) | Concatenated command strings break intent-equivalence; dispatch structured argv arrays instead of shell strings in `srx-pty`. |
| [`10.18653/2026.emnlp-main.1011`](https://doi.org/10.18653/2026.emnlp-main.1011) | `counterpoint` | [terminal](../research/terminal.md) | 91.49% of failures need manual user fixes and CLI breaks rules more often; enforce explicit gates in `srx-pty`. |
| [`10.1145/3818617`](https://doi.org/10.1145/3818617) | `adopt` | [terminal](../research/terminal.md) | SGAgent adds a KG suggestion phase (51.3% SWE-Bench-Lite, 1.48 USD); diagnose before edits in `srx-pty`. |
| [`10.18653/v1/2026.findings-acl.1497`](https://doi.org/10.18653/v1/2026.findings-acl.1497) | `validate` | [terminal](../research/terminal.md) | LongCLI-Bench finds under 20% pass rates without plan injection; keep human checkpoints in `srx-pty`. |
| [`10.1145/3808102`](https://doi.org/10.1145/3808102) | `baseline` | [terminal](../research/terminal.md) | Bash-Commenter sets single-line (33.40) and multi-line (22.15) BLEU-4 baselines for `srx-pty` previews. |
| [`10.1007/s10664-025-10758-3`](https://doi.org/10.1007/s10664-025-10758-3) | `threat` | [terminal](../research/terminal.md) | GPT-4-Turbo exploits 33% to 83% of lab VM flaws; isolate `srx-pty` shells in unprivileged sandboxes. |
| [`10.14722/last-x.2026.23049`](https://doi.org/10.14722/last-x.2026.23049) | `counterpoint` | [terminal](../research/terminal.md) | CoT and RAG hurt local 1B–32B NL2Bash accuracy; test compact role prompts inside `srx-pty`. |
| [`10.1145/3832094`](https://doi.org/10.1145/3832094) | `adopt` | [terminal](../research/terminal.md) | BashCoder-R1 penalizes fragile shell scripts via R-GRPO; apply robustness checks to `srx-pty` previews. |
| [`10.1145/3811545`](https://doi.org/10.1145/3811545) | `validate` | [terminal](../research/terminal.md) | KOALA curates real POSIX shell scripts; validate `srx-pty` helpers against diverse shell workflows. |
| [`10.1145/3830418.3843858`](https://doi.org/10.1145/3830418.3843858) | `baseline` | [terminal](../research/terminal.md) | 40% of reported agent filesystem damage is unrecoverable; baseline `srx-pty` staging and snapshot guards. |
| [`10.1145/3839494`](https://doi.org/10.1145/3839494) | `threat` | [terminal](../research/terminal.md) | Effect lock files stop 48 of 51 supply-chain malware samples; bound `srx-pty` build-hook file and net effects. |
| [`10.1145/3832783.3834393`](https://doi.org/10.1145/3832783.3834393) | `counterpoint` | [terminal](../research/terminal.md) | Over 65% of 547 failures happen in benign tasks; enforce safe-halt and ground-truth checks in `srx-pty`. |
| [`10.1145/3830454.3832704`](https://doi.org/10.1145/3830454.3832704) | `adopt` | [terminal](../research/terminal.md) | MirrorGuard cuts UI-TARS unsafe actions 66.5% to 13.0%; add dry-run plan correction to `srx-pty` guards. |
| [`10.1145/3805760.3814926`](https://doi.org/10.1145/3805760.3814926) | `validate` | [terminal](../research/terminal.md) | Top LLM clears 35% mean DeepRed VM checkpoints; score `srx-pty` evals with incremental checkpoints. |
| [`10.1145/3744916.3787778`](https://doi.org/10.1145/3744916.3787778) | `baseline` | [terminal](../research/terminal.md) | SpecOps finds 164 live GUI bugs at 0.89 F1; baseline `srx-pty` E2E on spec-driven live targets. |
| [`10.18653/v1/2026.acl-long.1515`](https://doi.org/10.18653/v1/2026.acl-long.1515) | `threat` | [terminal](../research/terminal.md) | MANTIS shows unfiltered terminal LLMs drift and leak; separate tool routing from text in `srx-pty`. |
| [`10.18653/2026.findings-emnlp.707`](https://doi.org/10.18653/2026.findings-emnlp.707) | `counterpoint` | [terminal](../research/terminal.md) | DeployBench flags early stopping on weak checks; require bound `srx-oracle` predicates in `srx-pty`. |
| [`10.1145/3808103`](https://doi.org/10.1145/3808103) | `adopt` | [terminal](../research/terminal.md) | AgentBound confines unmodified MCP servers; launch `srx-pty` tools inside declarative manifests. |
