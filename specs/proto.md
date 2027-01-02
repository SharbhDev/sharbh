# Normative Specification: Protocol, IPC, and WIT Contracts (`srx-proto`, `srx-wit`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9
* **Owned Crates:** `srx-proto`, `srx-proto-sys`, `srx-wit`
* **Frozen ADRs:** [ADR-0004: Text Buffer Line](../adr/0004-buffer.md) | [ADR-0006: Agent Runtime and Transport](../adr/0006-transport.md) | [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md) | [ADR-0011: Local-First Hybrid LLM Inference](../adr/0011-inference.md) | [ADR-0029: Pure-Rust PTC (Code Mode)](../adr/0029-ptc.md) | [ADR-0035: Live Multi-Protocol Runtime](../adr/0035-protocols.md)
* **Cross-References:** [ADR Index](../adr/README.md) | [Sharbh Concept Brief](../design/sharbh.md) | [Compute Spec](../features/compute.md) | [Defaults Spec](../features/defaults.md) | [Security Spec](../features/security.md) | [Terminal Spec](../features/terminal.md) | [VCS Spec](../features/vcs.md) | [Verification Spec](../features/verification.md) | [WASM/WASI Dossier](../dossiers/wasm-wasi/README.md)
* **Planned, not in `Cargo.lock`:** `ast-grep-core`, `async-nats`, `harper-core`, `k8s-openapi`, `kube`, `sqlite-vec`.
* **Excluded, not in `Cargo.lock`:** `opencode-ai`.

This document defines the wire protocol, typed contracts, peer authentication, and `WASI 0.3` WIT interfaces for `srx-proto` and `srx-wit`.

Every Sharbh daemon, worker, CLI, GUI, TUI, and extension imports these shared types.

---

## 1. Architecture and Boundaries

`srx-proto` defines pure-Rust data contracts, framed RPC codecs, and trait boundaries under Rust Edition `2024` and Cargo resolver `3`. The workspace targets stable Rust `1.100.x` with a rolling MSRV of `1.92.0+`.

`srx-wit` defines versioned `WASI 0.3` Interface Types (WIT) packages shared between `srx-wasm` (`wasmtime 52.0.x`) and optional `wasmCloud` hosts.

```mermaid
flowchart LR
    Clients["Clients: srx, srx-tui, srx-ui, srx-web, srx-mobile (Universal and TV)"] --> Proto["srx-proto (Framing, Envelopes, Peer Auth, Offset Types)"]
    Workers["Workers: srx-pty, srx-agent, srx-verify, srx-oracle, srx-remote"] --> Proto
    Daemon["srxd (Immutable Control Plane)"] --> Proto
    Proto --> Uds["Unix Domain Socket (client, worker, admin) or Named Pipe"]
    Proto --> Ring["SCM_RIGHTS Sealed SHM Ring (Payloads over 64 KiB)"]
    Wasm["srx-wasm (wasmtime 52.0.x)"] --> Wit["srx-wit (WASI 0.3 async future and stream)"]
    Cloud["Optional wasmCloud Host"] --> Wit
    Wit --> Proto
```

### 1.1 Resource and Latency Budgets

`srx-proto` runs inside `srxd`, `srx-pty`, and every client or worker binary. Its overhead stays small so a 16 GB laptop runs Sharbh offline.

| Metric | Budget | Scope | Enforcement |
| :--- | :--- | :--- | :--- |
| Static heap per connection | `<= 128 KiB` | Control frame ring and codec scratch | Unit test + allocator count |
| Inline frame cap | `<= 64 KiB` | Inline `postcard` payload before SHM handoff | Frame decoder hard reject |
| Unauthenticated handshake cap | `<= 4 KiB` | `ClientHello` / `ServerHello` / `Reject` / `Ready` | Frame decoder hard reject |
| Absolute control frame cap | `<= 16 MiB` | Hard ceiling for authenticated bulk metadata | Frame decoder hard reject |
| SHM ring slot default | `4 MiB` | Zero-copy `SCM_RIGHTS` ring for PTY and diffs | `RingConfig::default()` |
| Encode/decode latency (p99) | `<= 25 us` | `1 KiB` RPC envelope on Apple M1 / x86_64 | Criterion benchmark gate |
| Handshake latency (p99) | `<= 2 ms` | Peer credential check plus version negotiation | Integration benchmark |
| `srxd` idle RSS contribution | `<= 2 MiB` | Total `srx-proto` allocations in idle `srxd` | `srx diag top` ceiling |
| `srx-wit` schema parse cost | `0 B` idle | Compiled ahead into `srx-wasm` bindings | Lazy worker invariant |

### 1.2 Compile-Time Dependency Wall

`srx-proto` is a leaf contract crate. It MUST depend only on allowlisted permissive crates (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense`, `CC0-1.0`, `Apache-2.0 WITH LLVM-exception`).

| Forbidden Category | Blocked Crates | Verification Gate |
| :--- | :--- | :--- |
| LLM SDKs and HTTP clients | `opencode-ai`, `async-openai`, `reqwest`, `hyper`, `openssl-sys` | `cargo tree -p srx-proto` |
| Kubernetes and cluster buses | `kube`, `k8s-openapi`, `async-nats`, `spiffe`, `tonic` | `cargo tree -p srx-proto` |
| UI and terminal renderers | `gpui`, `ratatui`, `alacritty_terminal`, `accesskit`, `wgpu` | `cargo tree -p srx-proto` |
| Databases and search | `rusqlite`, `libsqlite3-sys`, `duckdb`, `tantivy`, `sqlite-vec` | `cargo tree -p srx-proto` |
| Copyleft or source-available | Any crate outside the `AGENTS.md` allowlist | `cargo-deny check licenses` |

Allowed runtime dependencies in `srx-proto`: `serde`, `serde_repr` (`MIT OR Apache-2.0`), `postcard`, `bytes`, `thiserror`, `bitflags`, `blake3`, `sha2`, `hmac`, `subtle` (`BSD-3-Clause`), and `zeroize`. Pure-Rust lookup tables inside `codec.rs` compute `payload_crc32c` and `header_crc32` with zero external CRC crates. Platform wrappers stay optional (`rustix` on Unix, `windows-sys` on Windows). Feature flag `std` stays default-on; modules `types` and `codec` compile under `no_std` + `alloc` for `wasm32` clients and guest adapters. Module `ipc` (`rustix`, `windows-sys`, `LocalIpcTransport`) requires `std`. All unit `#[repr(u8)]` enums derive `serde_repr::Serialize_repr` and `Deserialize_repr` because `postcard` ignores `#[repr(u8)]` alone. All cross-target wire fields use fixed-width `u32` or `u64`, never `usize`.

### 1.3 Clean-Room Provenance

Sharbh defines every type, enum variant, and wire field in `srx-proto` and `srx-wit` from public specifications and first-principles analysis. Zero code, prompts, templates, or schemas come from incompatible, source-available, copyleft, or proprietary repositories (including omo).

### 1.4 Cross-Document Name Alignment

`AdeSpanEvent` keeps its canonical name across [Compute Spec](../features/compute.md), [Orchestration Spec](../features/orchestration.md), and [Sharbh Concept Brief](../design/sharbh.md) (`ADE` means Agentic Development Environment). `srx-proto` does not rename `AdeSpanEvent` in protocol major version `1`.

---

## 2. Normative Rust Traits and Data Types

All core modules in `srx-proto` compile with `#![forbid(unsafe_code)]`, `#![forbid(rust_2018_idioms)]`, and strict `clippy::await_holding_lock = "deny"`. Platform credential and FD calls use safe wrappers in `rustix` (Unix) or isolated, audited `#![deny(unsafe_code)]` `srx-proto-sys` leaves on Windows.

All persisted or cross-boundary structs derive `#[serde(deny_unknown_fields)]` when decoded from JSON or TOML. Wire frames use positional binary `postcard` encoding keyed to `proto_major` and `proto_minor`.

### 2.1 Protocol Version, Sockets, and Error Enums

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current wire protocol major version.
pub const PROTO_MAJOR: u16 = 1;

/// Current wire protocol minor version.
pub const PROTO_MINOR: u16 = 1;

/// Frame magic bytes ("SRX\x01").
pub const FRAME_MAGIC: [u8; 4] = [b'S', b'R', b'X', 0x01];

/// Threshold above which payloads move to an SCM_RIGHTS ring.
pub const INLINE_PAYLOAD_CAP: usize = 64 * 1024;

/// Hard cap for any unauthenticated handshake frame.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 4 * 1024;

/// Absolute cap for any single authenticated framed control message.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Socket plane selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum SocketPlane {
    Client = 1,
    Worker = 2,
    Admin = 3,
}

/// Wire protocol version tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtoVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtoVersion {
    pub const CURRENT: Self = Self {
        major: PROTO_MAJOR,
        minor: PROTO_MINOR,
    };

    /// Returns true when the peer satisfies the N-1 minor skew rule.
    pub const fn is_compatible_with(self, local: Self) -> bool {
        if self.major != local.major {
            return false;
        }
        let diff = self.minor.abs_diff(local.minor);
        diff <= 1
    }
}

/// Protocol and framing error enum.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtoError {
    #[error("invalid frame magic")]
    InvalidMagic,
    #[error("unsupported frame header version: {0}")]
    UnsupportedHeaderVersion(u8),
    #[error("frame length {len} exceeds cap {cap}")]
    FrameTooLarge { len: usize, cap: usize },
    #[error("header crc32 mismatch: expected {expected:#x}, got {actual:#x}")]
    HeaderChecksumMismatch { expected: u32, actual: u32 },
    #[error("payload crc32c mismatch: expected {expected:#x}, got {actual:#x}")]
    PayloadChecksumMismatch { expected: u32, actual: u32 },
    #[error("incompatible protocol version: peer {peer:?}, local {local:?}")]
    VersionMismatch {
        peer: ProtoVersion,
        local: ProtoVersion,
    },
    #[error("peer authentication failed: {reason}")]
    PeerAuthFailed { reason: &'static str },
    #[error("capability token invalid or expired")]
    InvalidToken,
    #[error("token plane mismatch: expected {expected:?}, got {actual:?}")]
    PlaneMismatch {
        expected: SocketPlane,
        actual: SocketPlane,
    },
    #[error("fd count {count} exceeds limit {limit}")]
    TooManyFds { count: usize, limit: usize },
    #[error("postcard codec failure: {0}")]
    Codec(String),
    #[error("idempotency key conflict for request digest")]
    IdempotencyConflict,
    #[error("unknown field rejected by strict schema")]
    UnknownField,
    #[error("unsupported required extension tag: {0}")]
    UnsupportedExtension(u16),
    #[error("stream or ring would block due to back-pressure")]
    WouldBlock,
    #[error("non-canonical OID padding bytes rejected")]
    NonCanonicalOid,
    #[error("sequence violation: expected {expected}, got {actual}")]
    SequenceViolation { expected: u64, actual: u64 },
    #[error("io failure: {0}")]
    Io(String),
}
```

### 2.2 Typed Offset Newtypes (ADR-0004)

No raw `usize` crosses module or wire boundaries between `ropey`, `Tree-sitter`, `ast-grep-core`, and `LSP` (see [ADR-0004](../adr/0004-buffer.md)).

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// UTF-8 byte offset from the start of a text buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ByteOffset(pub u64);

/// Unicode scalar value (char) offset from the start of a text buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct CharOffset(pub u64);

/// UTF-16 code-unit offset for LSP position interoperability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Utf16UnitOffset(pub u64);

/// Monotonic buffer revision counter for compare-and-swap edits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct BufferRev(pub u64);

/// Typed coordinate span within one buffer revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteSpan {
    pub start: ByteOffset,
    pub end: ByteOffset,
    pub rev: BufferRev,
}

impl ByteSpan {
    pub const fn is_valid(self) -> bool {
        self.start.0 <= self.end.0
    }
}
```

`srx-proto` intentionally omits `From<usize>` and `From<ByteOffset> for CharOffset`. Callers MUST convert offsets through `TextBuffer` coordinate methods in `srx-editor`.

### 2.3 Dual Git 3.0 Object Identifiers and `ChangeId`

`srx-vcs` supports `SHA-1` and `SHA-256` repositories (see [VCS Spec](../features/vcs.md)).

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Git object hash algorithm tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum RepoHashAlgo {
    Sha1 = 1,
    Sha256 = 2,
}

impl RepoHashAlgo {
    /// Returns the exact digest length in bytes.
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// Algorithm-tagged Git object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oid {
    pub algo: RepoHashAlgo,
    /// Raw digest bytes. Bytes past algo.byte_len() MUST be zero.
    pub bytes: [u8; 32],
}

impl Oid {
    /// Constructs an Oid after checking slice length.
    pub fn from_slice(algo: RepoHashAlgo, raw: &[u8]) -> Option<Self> {
        if raw.len() != algo.byte_len() {
            return None;
        }
        let mut bytes = [0u8; 32];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self { algo, bytes })
    }

    /// Returns the active digest slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.algo.byte_len()]
    }

    /// Returns true if trailing padding bytes are zero.
    pub fn is_canonical(&self) -> bool {
        self.bytes[self.algo.byte_len()..].iter().all(|b| *b == 0)
    }
}

/// Rebase-stable logical change identifier (128-bit opaque value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ChangeId(pub [u8; 16]);

/// Opaque session identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct SessionId(pub [u8; 16]);

/// Opaque workspace-group identifier shared by srxd and srx-pty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct WorkspaceGroupId(pub [u8; 16]);

/// Strictly monotonic stream or PTY output sequence identifier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct SeqId(pub u64);

/// Opaque request idempotency key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct IdempotencyKey(pub [u8; 16]);

/// BLAKE3 digest of a canonical payload or CAS artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ContentDigest(pub [u8; 32]);

/// SHA-384 digest for descriptor-pinned tree and file custody records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Sha384Digest(pub [u8; 48]);

/// Normalized child process exit state for PTY supervision.
/// Explicit wire codec encodes `(tag: u8, code: i32)` for deterministic cross-target framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChildExitStatus {
    Running,
    Exited(i32),
    Signaled(i32),
    Reaped,
}

impl ChildExitStatus {
    pub const fn to_wire(self) -> (u8, i32) {
        match self {
            Self::Running => (0, 0),
            Self::Exited(code) => (1, code),
            Self::Signaled(sig) => (2, sig),
            Self::Reaped => (3, 0),
        }
    }

    pub const fn from_wire(tag: u8, code: i32) -> Option<Self> {
        match tag {
            0 => Some(Self::Running),
            1 => Some(Self::Exited(code)),
            2 => Some(Self::Signaled(code)),
            3 => Some(Self::Reaped),
            _ => None,
        }
    }
}
```

### 2.4 Peer Identity, Capabilities, and IPC Traits

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

/// Platform-specific peer authentication evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PeerEvidence {
    /// Linux SO_PEERCRED values.
    Linux { pid: u32, uid: u32, gid: u32 },
    /// macOS LOCAL_PEERCRED, LOCAL_PEERPID, and LOCAL_PEERTOKEN values.
    MacOs {
        pid: u32,
        uid: u32,
        gid: u32,
        audit_token: [u32; 8],
    },
    /// Windows Named Pipe client PID and token SID bytes.
    Windows { pid: u32, user_sid: Vec<u8> },
}

/// Ephemeral 256-bit capability token delivered only via inherited FD.
#[derive(ZeroizeOnDrop)]
pub struct CapabilityToken([u8; 32]);

impl CapabilityToken {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Constant-time comparison using subtle::ConstantTimeEq.
    pub fn ct_eq(&self, other: &[u8; 32]) -> bool {
        bool::from(self.0.ct_eq(other))
    }
}

/// Sealed OS-keyring daemon-to-shim reconnect secret.
#[derive(ZeroizeOnDrop)]
pub struct ReconnectSecret([u8; 32]);

impl ReconnectSecret {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes HMAC-SHA256 proof over client_nonce || daemon_nonce.
    pub fn compute_challenge_mac(
        &self,
        client_nonce: &[u8; 32],
        daemon_nonce: &[u8; 32],
    ) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0)
            .expect("HMAC accepts 32-byte key");
        mac.update(client_nonce);
        mac.update(daemon_nonce);
        mac.finalize().into_bytes().into()
    }
}

// OwnedIpcHandle lives in srx_proto::ipc behind #[cfg(feature = "std")].
#[cfg(all(feature = "std", unix))]
pub type OwnedIpcHandle = std::os::fd::OwnedFd;
#[cfg(all(feature = "std", windows))]
pub type OwnedIpcHandle = std::os::windows::io::OwnedHandle;

/// Authentication method presented during handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HandshakeAuth {
    /// Ephemeral capability token delivered over inherited socketpair FD.
    CapabilityTokenDigest([u8; 32]),
    /// Request a daemon challenge nonce for ReconnectSecret proof.
    ReconnectChallenge,
    /// Same-UID peer-credential-only check for Client/Admin sockets.
    OsPeerCredOnly,
}

/// Initial unauthenticated client or worker greeting (<= 4 KiB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    pub min_ver: ProtoVersion,
    pub max_ver: ProtoVersion,
    pub plane: SocketPlane,
    pub client_nonce: [u8; 32],
    pub client_caps: u64,
    pub auth: HandshakeAuth,
}

/// Daemon greeting or challenge response (<= 4 KiB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHello {
    pub negotiated: ProtoVersion,
    pub daemon_nonce: [u8; 32],
    pub requires_reconnect_mac: bool,
    pub session_caps: u64,
}

/// Explicit handshake rejection sent before socket close.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reject {
    pub code: u16,
    pub detail: String,
}

/// Final handshake confirmation. Raw ReconnectSecret never crosses the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub negotiated: ProtoVersion,
    /// HMAC-SHA256(reconnect_secret, client_nonce || daemon_nonce) when reconnecting.
    pub reconnect_mac: Option<[u8; 32]>,
}

/// Version-enveloped RPC payload preserving N-1 positional postcard skew.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcEnvelope {
    pub proto_version: ProtoVersion,
    /// Stable message kind identifier (e.g., CMD_FENCED_WRITE, VERIFY_RUN).
    pub kind: u16,
    /// Positional postcard bytes for proto_major.0 baseline fields.
    pub body_bytes: Vec<u8>,
    /// Optional trailing extension sub-record decoded only when minor >= 1.
    pub ext_bytes: Vec<u8>,
}

/// Immutable UUIDv7 identifier for Git-native `plan/` items (distinct from execution `TaskId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(transparent)]
pub struct PlanItemId(pub [u8; 16]);

/// Wire enums `PlanKind`, `PlanStatus`, and `PlanPriority` encode as `u8` via `serde_repr`.
/// `srx-kernel` maps lowercase TOML strings to these enums through an internal TOML DTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum PlanKind {
    Epic = 1,
    Task = 2,
    Bug = 3,
    Chore = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum PlanStatus {
    Backlog = 0,
    Todo = 1,
    InProgress = 2,
    InReview = 3,
    Blocked = 4,
    Done = 5,
    Cancelled = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum PlanPriority {
    P0 = 0,
    P1 = 1,
    P2 = 2,
    P3 = 3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanItemSummary {
    pub schema_version: u16,
    pub id: PlanItemId,
    pub key: String,
    pub kind: PlanKind,
    pub title: String,
    pub git_status: PlanStatus,
    pub priority: PlanPriority,
    pub epic: Option<String>,
    pub depends_on: Vec<String>,
    pub labels: Vec<String>,
    pub frontmatter_sha256: Sha256Digest,
    pub content_blake3: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanEdge {
    pub from: PlanItemId,
    pub to: PlanItemId,
    pub cycle_conflict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanDiagnostic {
    pub key_or_path: String,
    pub code: String,
    pub line: u32,
    pub col: u32,
    pub message: String,
}

/// Closed mutable scalar fields for `PlanOp::SetScalarField` (`id`, `key`, and `schema_version` stay immutable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum PlanScalarField {
    Title = 1,
    Status = 2,
    Priority = 3,
    Epic = 4,
    Labels = 5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PlanOp {
    CreateTask { id: PlanItemId, key: String, kind: PlanKind, title: String },
    SetScalarField { id: PlanItemId, field: PlanScalarField, value_json: String },
    AddDep { id: PlanItemId, blocker: PlanItemId },
    RemoveDep { id: PlanItemId, blocker: PlanItemId },
    PatchBody { id: PlanItemId, body_diff: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanMutateRequest {
    pub expected_blake3: ContentDigest,
    pub op: PlanOp,
}

/// Atomic multi-entry read-only planning proposal (`rpc_kind::PLAN_PROPOSE = 0x0133`, `CapFlags::PLAN_V1`).
/// `PlanOp::CreateTask` carries optional metadata and `body_cas: Option<ContentDigest>` to stay under
/// `INLINE_PAYLOAD_CAP = 64 KiB`. `CapFlags::SWARM_V1 = 1 << 16` stays reserved for `v0.2.0` extensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanProposalEntry {
    pub expected_blake3: Option<ContentDigest>,
    pub op: PlanOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanProposalBatch {
    pub entries: Vec<PlanProposalEntry>,
    pub tainted_sources: Vec<ContentDigest>,
    pub bundle_blake3: ContentDigest,
}
// `no_std` TLV extension tags inside `crates/srx-proto/src/codec.rs`:
// `0x0010` trace_id (16 B), `0x0011` parent_span_id (8 B),
// `0x0012` campaign_id (16 B), `0x0013` run_id (16 B).
// Mark `NodeKind` `#[non_exhaustive]` before the `v0.1.0` freeze.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanOverlayMismatch {
    pub plan_item_id: PlanItemId,
    pub expected_frontmatter_sha256: Sha256Digest,
    pub expected_content_blake3: ContentDigest,
    pub actual_content_blake3: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectivePlanBadge {
    pub id: PlanItemId,
    pub git_status: PlanStatus,
    pub live_overlay_state: Option<String>,
    pub overlay_mismatch: bool,
}

/// Authenticated peer context produced by handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerContext {
    pub plane: SocketPlane,
    pub evidence: PeerEvidence,
    pub negotiated: ProtoVersion,
    pub peer_id: String,
    pub same_uid_residual_risk: bool,
}

/// Shared memory ring descriptor passed over SCM_RIGHTS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShmRingDesc {
    pub ring_id: u64,
    /// 0 = ByteStreamRing, 1 = DoubleBufferedViewportV1, 2 = ReadOnlyBulkBlob.
    pub ring_kind: u8,
    pub byte_len: u64,
    pub slot_count: u32,
    pub slot_bytes: u32,
    pub sealed_flags: u32,
}

/// Local IPC transport trait implemented by Unix UDS and Windows Named Pipes.
pub trait LocalIpcTransport: Send + Sync {
    type Stream;

    /// Validates OS peer credentials and returns structured evidence.
    fn query_peer_evidence(&self, stream: &Self::Stream) -> Result<PeerEvidence, ProtoError>;

    /// Sends one framed payload and optional ancillary handles.
    #[cfg(feature = "std")]
    fn send_frame(
        &self,
        stream: &Self::Stream,
        frame: &[u8],
        handles: &[OwnedIpcHandle],
    ) -> Result<(), ProtoError>;

    /// Receives one framed payload and any ancillary handles within cap.
    #[cfg(feature = "std")]
    fn recv_frame(
        &self,
        stream: &Self::Stream,
        cap: usize,
    ) -> Result<(Vec<u8>, Vec<OwnedIpcHandle>), ProtoError>;
}

/// Verifier trait separating OS credential lookup from token policy.
pub trait PeerAuthenticator: Send + Sync {
    fn authenticate(
        &self,
        plane: SocketPlane,
        evidence: &PeerEvidence,
        presented_token: &[u8; 32],
    ) -> Result<PeerContext, ProtoError>;
}
```

`CapabilityToken` and `ReconnectSecret` intentionally omit `Debug`, `Display`, `Clone`, and `Serialize` derives so secrets cannot leak into logs or disk snapshots.

### 2.5 Security Axes, Policy Primitives, and Normative Envelopes

#### Security Axes and Policy Primitives

`srx-proto` defines these canonical policy and tier types once. `srx-policy`, `srx-kernel`, `srx-sandbox`, `srx-verify`, and `srx-agent` re-export them instead of declaring duplicates.

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Session autonomy axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum AutonomyMode {
    Manual = 0,
    PairXp = 1,
    SupervisedWave = 2,
    DarkFactory = 3,
}

/// OS sandbox isolation axis (distinct from VerifyLane).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum SandboxTier {
    Tier1MicroVm = 1,
    Tier2OsSandbox = 2,
    Tier3WorktreeOnly = 3,
}

/// Outbound network egress axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum EgressTier {
    AirgapLocal = 0,
    LanVpnMesh = 1,
    InternetRelay = 2,
}

/// Verification execution lane (distinct from SandboxTier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum VerifyLane {
    /// Under 200 ms: cargo check, ast-grep-core, srx-lint.
    Lane0 = 0,
    /// Seconds: proptest, turmoil, Miri, Z3, Kani.
    Lane1 = 1,
    /// Async merge/burst: Verus, Lean 4, VVAH, Strix, cargo-fuzz.
    Lane2 = 2,
}

/// Source trust lattice (ascending trust).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum TrustRank {
    UntrustedExternal = 0,
    RepoUnverified = 1,
    ToolOutput = 2,
    VerifiedArtifact = 3,
    OperatorSigned = 4,
}

/// Tool or action risk classification (ascending risk).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ActionRisk {
    ReadOnly = 0,
    LocalReversible = 1,
    LocalStateWrite = 2,
    NetworkRead = 3,
    ExternalMutation = 4,
    DestructiveOrPrivilege = 5,
}

/// Signed receipt permitting one tainted datum to cross a higher-risk boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclassificationReceipt {
    pub receipt_id: [u8; 16],
    pub source_digest: ContentDigest,
    pub destination_scope: String,
    pub action_risk: ActionRisk,
    pub approved_by: String,
    pub expires_ns: i64,
    pub signature: [u8; 64],
}

/// Signed per-session override allowing DarkFactory paired with SandboxTier 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionTierOverride {
    pub override_id: [u8; 16],
    pub session_id: SessionId,
    pub approved_by: String,
    pub expires_ns: i64,
    pub signature: [u8; 64],
}
```

#### `VerificationEnvelope`

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Bucket separation between deterministic and probabilistic checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum Bucket {
    /// Deterministic proof, AST, crypto, ledger, or replay check.
    Deterministic = 1,
    /// Probabilistic heuristic or LLM-based check.
    NonDeterministic = 2,
}

/// Ascending evidence strength tier (0 weakest, 4 strongest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum EvidenceTier {
    /// No check ran yet.
    Unverified = 0,
    /// Advisory heuristic or LLM review (Bucket N only).
    Heuristic = 1,
    /// Dynamic unit, property, or integration test pass.
    DynamicTest = 2,
    /// Bounded static check, fuzz campaign, or SMT solver check.
    BoundedProof = 3,
    /// Unbounded machine-checked proof or cryptographic attestation.
    FormalProof = 4,
}

/// Ordered finding severity and assurance rank (0 strongest, 5 weakest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum AssuranceRank {
    /// Rank 0: reproduced exploit or PoC (blocking eligible).
    VerifiedExploit = 0,
    /// Rank 1: deductive proof, SMT unsat, or bounded check with unwind pass.
    DeterministicProof = 1,
    /// Rank 2: unverified finding or Bucket N output (capped at Hold).
    UnverifiedCandidate = 2,
    /// Rank 3: unsupported target, missing tool, or stale snapshot (capped at Hold).
    CoverageGap = 3,
    /// Rank 4: clean run strictly inside executed scope.
    ScopedExecutedClean = 4,
    /// Rank 5: quarantined prototype telemetry (no verdict mutation).
    ExperimentalPrototype = 5,
}

/// Closed disposition lattice ordered from strictest to weakest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum Disposition {
    Block = 0,
    Hold = 1,
    ShipEligible = 2,
    Ship = 3,
}

/// Structured reason for an Unknown verdict (unified superset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum UnknownReason {
    TimedOut = 1,
    ResourceExhausted = 2,
    Cancelled = 3,
    Skipped = 4,
    NotApplicable = 5,
    SolverInconclusive = 6,
    AvailabilityHold = 7,
    DetectorInert = 8,
    TreeMutated = 9,
    InternalError = 10,
}

/// Canonical eight-variant verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VerificationStatus {
    Verified,
    BoundedVerified { bound: u64, unwind_asserted: bool },
    CounterexampleFound,
    Violated,
    Unknown { reason: UnknownReason },
    TimedOut,
    Unsupported { reason: String },
    Error { code: String, detail: String },
}

/// Canonical four-variant decision verdict derived from VerificationStatus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Verdict {
    Pass,
    Fail,
    Unknown { reason: UnknownReason },
    Unsupported,
}

impl VerificationStatus {
    /// Deterministic mapping to Verdict. Only Verified and unwind-asserted BoundedVerified pass.
    pub const fn to_verdict(&self) -> Verdict {
        match self {
            Self::Verified => Verdict::Pass,
            Self::BoundedVerified { unwind_asserted: true, .. } => Verdict::Pass,
            Self::BoundedVerified { unwind_asserted: false, .. } => {
                Verdict::Unknown { reason: UnknownReason::SolverInconclusive }
            }
            Self::CounterexampleFound | Self::Violated => Verdict::Fail,
            Self::Unknown { reason } => Verdict::Unknown { reason: *reason },
            Self::TimedOut => Verdict::Unknown { reason: UnknownReason::TimedOut },
            Self::Unsupported { .. } => Verdict::Unsupported,
            Self::Error { .. } => Verdict::Unknown { reason: UnknownReason::InternalError },
        }
    }
}

/// Single canonical envelope returned by srx-verify and srx-oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationEnvelope {
    pub schema_version: ProtoVersion,
    pub envelope_id: [u8; 16],
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub pre_tree_sha384: Sha384Digest,
    pub post_tree_sha384: Sha384Digest,
    pub bucket: Bucket,
    pub tier: EvidenceTier,
    pub status: VerificationStatus,
    pub verdict: Verdict,
    pub verifier_id: String,
    pub tool_version: String,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub evidence_digest: ContentDigest,
    pub read_only_verified: bool,
    pub summary: String,
}

impl VerificationEnvelope {
    /// Returns true only for an explicit Pass verdict with intact read-only custody.
    pub const fn is_pass(&self) -> bool {
        matches!(self.verdict, Verdict::Pass) && self.read_only_verified
    }

    /// Returns true only when `self` may supersede `prior` on the same (change_id, tree_oid).
    pub fn may_override(&self, prior: &Self) -> bool {
        if self.change_id != prior.change_id || self.tree_oid != prior.tree_oid {
            return false;
        }
        // Bucket N never overrides a Bucket D Fail or Unknown result.
        if matches!(prior.bucket, Bucket::Deterministic)
            && matches!(prior.verdict, Verdict::Fail | Verdict::Unknown { .. })
            && matches!(self.bucket, Bucket::NonDeterministic)
        {
            return false;
        }
        // Weaker EvidenceTier Pass never overrides a stronger EvidenceTier Fail.
        if matches!(prior.verdict, Verdict::Fail)
            && matches!(self.verdict, Verdict::Pass)
            && self.tier < prior.tier
        {
            return false;
        }
        true
    }
}
```

Mapping table from `VerificationStatus` to `Verdict`:

| `VerificationStatus` | `srx-proto` `Verdict` | Maps to `Pass`? |
| :--- | :--- | :--- |
| `Verified` | `Verdict::Pass` | Yes (when `read_only_verified == true`) |
| `BoundedVerified { unwind_asserted: true }` | `Verdict::Pass` | Yes (when `read_only_verified == true`) |
| `BoundedVerified { unwind_asserted: false }` | `Verdict::Unknown { SolverInconclusive }` | No |
| `CounterexampleFound`, `Violated` | `Verdict::Fail` | No |
| `Unknown { reason }` | `Verdict::Unknown { reason }` | No |
| `TimedOut` | `Verdict::Unknown { TimedOut }` | No |
| `Unsupported { .. }` | `Verdict::Unsupported` | No |
| `Error { .. }` | `Verdict::Unknown { InternalError }` | No |

#### `AdeSpanEvent`

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Active-span duration bucket for receipt and telemetry accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum SpanBucket {
    Llm = 1,
    RemoteCompute = 2,
    Queue = 3,
    HumanWait = 4,
    LocalTool = 5,
    OfflineTransferIo = 6,
    ProximityRadio = 7,
    MeshOffload = 8,
}

/// Typed internal telemetry span mapped by srx-telemetry only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdeSpanEvent {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub change_id: Option<ChangeId>,
    pub session_id: SessionId,
    pub bucket: SpanBucket,
    pub operation: String,
    pub start_unix_ns: i64,
    pub end_unix_ns: i64,
    pub status_ok: bool,
    pub dropped_spans_total: u64,
    /// Structured attributes; prompt and tool args stay off by default.
    pub attrs: Vec<(String, String)>,
}
```

#### `SessionManifest`

`SessionManifest` survives `srxd` restarts and does not interrupt `srx-pty` processes (see [Terminal Spec](../features/terminal.md)).

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Active VT parser backend identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum VtBackendKind {
    AlacrittyTerminal = 1,
    LibGhosttyVt = 2,
}

/// Durable reconnect descriptor emitted by srxd and srx-pty.
/// Reserved for PTY reconnect; /teleport uses canonical TransferManifest in srx-proto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionManifest {
    pub session_id: SessionId,
    pub workspace_group_id: WorkspaceGroupId,
    pub shim_pid: u32,
    pub ctl_sock: String,
    pub vt_backend: VtBackendKind,
    pub vt_blob_format_ver: u16,
    pub last_seq_id: SeqId,
    pub child_exit_status: (u8, i32),
    pub proto_version: ProtoVersion,
}

/// Canonical SHA-256 digest newtype shared across crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Sha256Digest(pub [u8; 32]);

/// Canonical opaque resource lease identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct LeaseId(pub [u8; 16]);

/// Duplicate u64 wrapper removed; canonical OwnedIpcHandle lives in srx_proto::ipc.
/// Fixed-length arrays above 32 bytes use zero-dependency `crate::codec::fixed_bytes_48`
/// and `crate::codec::fixed_bytes_64` serde helpers (raw bytes in postcard, lowercase hex in JSON).

/// Canonical client surface identifier. Cluster nodes use a separate PeerRole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum SurfaceKind {
    Cli = 1,
    Tui = 2,
    DesktopGui = 3,
    Web = 4,
    Mobile = 5,
    Tablet = 6,
    TvKiosk = 7,
}

/// Paired peer role bound immutably at pairing time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum PeerRole {
    Operator = 1,
    Collaborator = 2,
    Observer = 3,
    KioskViewer = 4,
    ClusterNode = 5,
}

/// Hardware-backed biometric or enclave signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HardwareSig {
    /// Mandatory default for Apple Secure Enclave and Android StrongBox (secp256r1).
    EcdsaP256Der(Vec<u8>),
    /// Desktop software or hardware Ed25519 key (never claims mobile enclave custody).
    Ed25519(#[serde(with = "crate::codec::fixed_bytes_64")] [u8; 64]),
}

/// Canonical approval decision enum across Desktop, Web, Mobile, and Tablet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ApprovalDecision {
    ApproveOnce,
    AllowForSession { grant_scope: String, ttl_s: u32 },
    Deny,
    DenyWithSteer { note: String },
    DeferToDesktop,
    SelectOption { option_idx: u8 },
    WaiveAvailabilityHold { reason: String },
}

/// Canonical approval prompt payload pushed by srxd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCard {
    pub request_id: [u8; 16],
    pub session_id: SessionId,
    pub worktree_label: String,
    pub agent_label: String,
    pub action_digest: ContentDigest,
    pub challenge_nonce: [u8; 32],
    pub card_display_digest: Sha256Digest,
    pub determining_policy_ids: Vec<String>,
    pub scope_summary: String,
    pub command_preview: String,
    pub diff_hunks: Vec<String>,
    pub impacted_file_count: u32,
    pub impacted_symbol_count: u32,
    pub top_impacted_paths: Vec<String>,
    pub action_risk: u8,
    pub reversible: bool,
    pub tainted: bool,
    pub session_scope_eligible: bool,
    pub prompt_options: Vec<String>,
    pub arming_deadzone_ms: u32,
    pub expires_ns: i64,
}

/// Signed human approval receipt verified before Cedar evaluation.
/// Plan and wave approvals bind `action_digest` (BLAKE3) and `card_display_digest` (Sha256Digest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalReceipt {
    pub receipt_id: [u8; 16],
    pub host_node_id: [u8; 32],
    pub device_id: [u8; 16],
    pub session_id: SessionId,
    pub request_id: [u8; 16],
    pub challenge_nonce: [u8; 32],
    pub card_display_digest: Sha256Digest,
    pub action_digest: ContentDigest,
    pub decision: ApprovalDecision,
    pub expires_ns: i64,
    /// Signs SHA-256("srx.bio.v1" || canonical receipt fields).
    pub signature: HardwareSig,
}

/// Unified signed handoff and teleport manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferManifest {
    pub schema_ver: u16,
    pub manifest_id: [u8; 16],
    pub transfer_nonce: [u8; 32],
    pub fencing_epoch: u64,
    pub session_id: SessionId,
    pub source_node_id: [u8; 32],
    pub target_node_id: [u8; 32],
    pub source_surface: SurfaceKind,
    pub target_surface: SurfaceKind,
    pub repo_id: String,
    pub change_id: ChangeId,
    pub ghost_commit_oid: Option<Oid>,
    pub state_bundle_digest: Option<ContentDigest>,
    pub crdt_version: Vec<u8>,
    pub pty_last_seq_id: SeqId,
    pub autonomy_mode: u8,
    pub sandbox_tier: u8,
    pub egress_tier: u8,
    pub tainted_by_untrusted_read: bool,
    pub viewport_char_offset: Option<CharOffset>,
    pub viewport_buffer_rev: Option<BufferRev>,
    pub expires_ns: i64,
    pub signature: Vec<u8>,
    pub ext_bytes: Vec<u8>,
}

/// Canonical QR pairing ticket (45-60 s TTL, never shown on public TV walls).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingTicket {
    pub ticket_id: [u8; 16],
    pub host_node_id: [u8; 32],
    pub intended_surface: SurfaceKind,
    pub max_role: PeerRole,
    pub lan_hint: Option<String>,
    pub relay_hint: Option<String>,
    pub nonce: [u8; 32],
    pub expires_ns: i64,
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub host_sig: [u8; 64],
}

/// Opaque single-use TV step-up claim pointer (zero authority without paired Operator key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpChallenge {
    pub host_id_prefix: [u8; 8],
    pub request_id: [u8; 16],
    pub challenge_id: [u8; 16],
    pub match_code: String,
    pub expires_ns: i64,
}

/// Canonical MCP App widget manifest shared across all hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAppManifest {
    pub mcp_server_id: String,
    pub widget_uri: String,
    pub title: String,
    pub max_payload_bytes: u32,
    pub requires_iframe: bool,
    pub fallback_schema_ver: u16,
}

/// Fixed 16-byte GPU terminal cell inside `PackedViewportFrameV1` (canonical across `srx-proto` and `srx-pty`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedCell {
    pub codepoint_or_pool_idx: u32,
    pub fg: u32,
    pub bg: u32,
    pub attrs_flags: u32,
}

/// Canonical double-buffered SHM viewport header (`ring_kind = 1`).
/// Unix passes sealed FDs (`memfd_create` + `F_SEAL_SEAL` / `shm_open` / `IOSurface`) via `SCM_RIGHTS`.
/// Windows uses `CreateFileMappingW` + `DuplicateHandle(FILE_MAP_READ)` into the verified client PID.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedViewportFrameV1 {
    pub magic: u32,
    pub version: u16,
    pub cols: u16,
    pub rows: u16,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor_style: u8,
    pub flags: u8,
    pub active_slot_gen: u64,
    pub sync_frame_gen: u64,
    pub palette_gen: u32,
    pub grapheme_pool_off: u32,
    pub image_count: u32,
    pub dirty_row_bitmap_len: u32,
}

/// Cross-platform socket or pipe ownership probe replacing Unix-only `OwnedDirRef { dev, ino }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketOwnershipProbe {
    UnixDir { dev: u64, ino: u64 },
    WindowsPipe { instance_id: u64, owner_sid_sha256: [u8; 32] },
}

/// Three-tier execution badge for native vs external BYO CLI agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ByoExecutionTier {
    /// Default `srx-agent`: full per-tool `Cedar` gate and zero ambient secrets.
    NativeCedar = 1,
    /// API-key CLI confined in `srx-sandbox` behind loopback `ScopedReverseProxy`.
    ByoProxyInjected = 2,
    /// Explicit operator opt-in for OAuth subscription CLI inside `srx-sandbox`.
    ByoOAuthEscrow = 3,
}

/// Workspace isolation mode (`PlainFolder` disables `TrustedRepoHead` permanently).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum WorkspaceKind {
    GitWorktree = 1,
    PlainFolder = 2,
}

/// Worker process lifecycle state (distinct from task DAG `Settled` outcome).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum WorkerLifecycle {
    Active = 1,
    EndedResumable = 2,
    DestroyedConfirmed = 3,
}

/// Canonical incident alert payload emitted by telemetry and webhook ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentAlert {
    pub alert_id: [u8; 16],
    pub source_system: String,
    pub severity: u8,
    pub service_name: String,
    pub fingerprint: Sha256Digest,
    pub summary_redacted: String,
    pub cas_ref: Option<ContentDigest>,
    pub received_ns: i64,
}

/// Canonical offline conflict policy for external non-CRDT forge sync_queue entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ConflictPolicy {
    Ours = 1,
    Theirs = 2,
    BranchIsolate = 3,
    PromptHuman = 4,
}

/// Canonical offline mutation kind stored in sync_queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum OfflineMutationKind {
    IssueComment = 1,
    ReviewComment = 2,
    DocPatch = 3,
    SafeApprovalDecision = 4,
    ForgeMetadata = 5,
}

/// Canonical resource grant issued by srxd ResourceLeaseBroker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGrant {
    pub grant_id: LeaseId,
    pub owner_worker: String,
    pub cpu_mb: u32,
    pub vram_mb: u32,
    pub priority: u8,
    pub expires_ns: i64,
}

/// Canonical voice vocabulary packet exported by srx-index for active dictation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceVocab {
    pub terms: Vec<String>,
    pub aliases: Vec<(String, String)>,
    pub max_terms: u32,
}

/// Canonical filtered DevTools capture summary emitted by srx-debug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevToolsCaptureSummary {
    pub capture_id: [u8; 16],
    pub console_error_count: u32,
    pub network_failure_count: u32,
    pub cas_ref: Option<ContentDigest>,
    pub captured_ns: i64,
}

/// Canonical config precedence layer lattice (OrgMdm = 4 is the immutable ceiling).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ConfigLayer {
    BuiltIn = 0,
    UserGlobal = 1,
    TrustedRepoHead = 2,
    Cli = 3,
    OrgMdm = 4,
}

/// Cross-device sync scope classification (`design/settings.md`, separate from `ConfigLayer`).
pub enum ConfigSyncScope {
    LocalOnly,
    AppearanceWallboard,
    Workspace,
    SensitiveVault,
}

/// Canonical built-in agent execution mode (Plan and Explore stay read-only in Cedar).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
#[non_exhaustive]
pub enum AgentMode {
    Build = 0,
    Plan = 1,
    General = 2,
    Explore = 3,
}

/// Typed tab reference resolved strictly within one workspace UUIDv7 scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabRef {
    pub workspace_id: [u8; 16],
    pub tab_id: [u8; 16],
}

/// Canonical three-value tool output envelope (unpersisted bulk, durable summary, metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolOutputEnvelope {
    pub ephemeral_cas: Option<ContentDigest>,
    pub durable_summary: String,
    pub metadata_jcs: String,
}

/// Hard envelope ceiling for E2E-encrypted mobile push boxes.
pub const MAX_PUSH_BOX_BYTES: usize = 2_600;

/// Push payload kind encoded inside ciphertext (opaque to srx-relay).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
#[non_exhaustive]
pub enum PushEventKind {
    Permission = 1,
    Form = 2,
    Turn = 3,
    Plugin = 4,
    Clear = 5,
}

/// Authenticated E2E-encrypted push box (`X25519 + HKDF-SHA256("srx.push.v1") + ChaCha20-Poly1305`).
/// AAD = `version || box_id || sender_node_id || device_id || expires_ns` (total <= 2,600 B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedPushBox {
    pub version: u8,
    pub box_id: [u8; 16],
    pub device_id: [u8; 16],
    pub sender_node_id: [u8; 32],
    pub sender_ephemeral_x25519: [u8; 32],
    pub nonce: [u8; 12],
    pub expires_ns: i64,
    pub ciphertext: Vec<u8>,
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub ed25519_sig: [u8; 64],
}

/// Shared local-default trait boundary aliases re-exported for cross-crate uniformity.
pub trait Principal: Send + Sync {
    fn principal_id(&self) -> &str;
    fn peer_role(&self) -> PeerRole;
}

pub trait TelemetrySink: Send + Sync {
    fn emit_redacted(&self, event_name: &str, cas_ref: Option<ContentDigest>);
}

pub trait ArtifactSigner: Send + Sync {
    fn sign_digest(&self, namespace: &str, digest: &[u8]) -> Result<Vec<u8>, ProtoError>;
}
```

#### `ComputeReceipt`

`ComputeReceipt` records provenance for every local, SSH, cloud VM, or cluster execution (see [Compute Spec](../features/compute.md)).

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Route class for compute dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ComputeClass {
    Build = 1,
    Container = 2,
    Test = 3,
    Eval = 4,
    Gpu = 5,
    Dev = 6,
}

/// Target kind for compute execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum TargetKind {
    Local = 1,
    Ssh = 2,
    K8s = 3,
    EvalRunner = 4,
    CloudVm = 5,
    MeshPeer = 6,
}

/// Native platform descriptor. Emulation never substitutes silently.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformTag {
    pub os: String,
    pub arch: String,
}

/// Millisecond totals partitioned by active-span bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveSpanBuckets {
    pub llm_ms: u64,
    pub remote_compute_ms: u64,
    pub queue_ms: u64,
    pub human_wait_ms: u64,
    pub local_tool_ms: u64,
}

/// Immutable execution receipt written to srx-audit.db.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeReceipt {
    pub receipt_id: [u8; 16],
    pub idempotency_key: IdempotencyKey,
    pub request_digest: ContentDigest,
    pub change_id: ChangeId,
    pub class: ComputeClass,
    pub target_id: String,
    pub target_kind: TargetKind,
    pub platform: PlatformTag,
    pub input_digest: ContentDigest,
    pub output_digest: Option<ContentDigest>,
    pub exit_code: Option<i32>,
    pub availability_hold: bool,
    pub duration_ms: u64,
    pub span_buckets: ActiveSpanBuckets,
    pub cost_micro_usd: u64,
}
```

#### `DistillationRecord`

`DistillationRecord` enforces privacy and license gates before local JSONL export (see [Sharbh Concept Brief](../design/sharbh.md)).

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Scrub status gate for trace distillation exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ScrubStatus {
    Clean = 1,
    SecretDetected = 2,
    PiiDetected = 3,
    HoldoutDerived = 4,
}

/// Model provenance attached to each distilled trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceModelMeta {
    pub provider: String,
    pub model_id: String,
    pub weights_license: String,
    pub distillation_permitted: bool,
}

/// Gated local distillation JSONL record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistillationRecord {
    pub schema_version: ProtoVersion,
    pub export_id: [u8; 16],
    pub trace_id: [u8; 16],
    pub span_ids: Vec<[u8; 8]>,
    pub change_id: ChangeId,
    pub repo_id: String,
    pub base_commit_oid: Oid,
    pub task_format: String,
    pub payload_digest: ContentDigest,
    pub outcome: Verdict,
    pub verifier_evidence: Vec<ContentDigest>,
    pub source_model: SourceModelMeta,
    pub repo_license_spdx: String,
    pub taint_labels: Vec<String>,
    pub scrub_pipeline_version: String,
    pub scrub_status: ScrubStatus,
    pub human_consent_actor: Option<String>,
}

/// Kind of structured ADE report submitted via `/report` or `srx report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ReportKind {
    Bug = 1,
    Feature = 2,
}

/// Closed symptom taxonomy for bug reports (`sharbh.report/v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)]
#[repr(u8)]
pub enum ReportSymptomKind {
    Crash = 1,
    WrongResult = 2,
    Regression = 3,
    DocOrSpecDefect = 4,
    SecurityPolicy = 5,
}

/// Validated draft submitted through `/report` (aliases `/bug`, `/feature`) or `srx report`.
/// Bounds: `title <= 200` chars (single line), `rendered_body <= 65_536` chars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportDraft {
    pub schema_version: ProtoVersion,
    pub kind: ReportKind,
    pub surface: SurfaceKind,
    pub symptom_kind: Option<ReportSymptomKind>,
    pub title: String,
    pub rendered_body: String,
    pub crate_scope: Option<String>,
    pub labels: Vec<String>,
}

/// Result of local `K-INV-12` secret scanning, path redaction, and digest binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportValidationResult {
    pub scrub_status: ScrubStatus,
    pub body_sha256: Sha256Digest,
    pub redaction_count: u32,
    pub warnings: Vec<String>,
}

/// Receipt returned after offline bundle export or `ForgeProvider::create_issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportReceipt {
    pub kind: ReportKind,
    pub confirmed_body_sha256: Sha256Digest,
    pub issue_url: Option<String>,
    pub offline_bundle_path: Option<String>,
}
```

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 Binary Frame Header (Little-Endian)

Every message on Unix Domain Sockets and Windows Named Pipes uses a fixed 28-byte header followed by a `postcard` payload. No dynamic framing delimiters appear on the wire.

| Byte Offset | Width | Field | Type | Rule |
| :--- | :--- | :--- | :--- | :--- |
| `0..4` | 4 B | `magic` | `[u8; 4]` | Exact bytes `0x53, 0x52, 0x58, 0x01` (`"SRX\x01"`). |
| `4` | 1 B | `hdr_ver` | `u8` | Header format version. Current value is `1`. |
| `5` | 1 B | `plane` | `u8` | `1` = `Client`, `2` = `Worker`, `3` = `Admin`. |
| `6..8` | 2 B | `flags` | `u16` | Bit `0`: `HAS_FD`; Bit `1`: `RESPONSE`; Bit `2`: `ERROR`; Bit `3`: `SHM_REF`; Bits `4..15`: zero. |
| `8..12` | 4 B | `payload_len` | `u32` | Byte length of `postcard` body. MUST NOT exceed `MAX_FRAME_BYTES`. |
| `12..20` | 8 B | `seq_id` | `u64` | Strictly monotonic sequence ID per stream direction. |
| `20..24` | 4 B | `payload_crc32c` | `u32` | CRC32C checksum over bytes `28..(28 + payload_len)`. |
| `24..28` | 4 B | `header_crc32` | `u32` | IEEE CRC32 checksum over bytes `0..24`. |
| `28..` | `payload_len` B | `payload` | `postcard` | Serialized `RpcEnvelope`. Payloads over `64 KiB` carry `SHM_REF` and `ShmRingDesc`. |

Decoder rules:

1. Validate `magic`, `hdr_ver`, reserved zero `flags`, and `header_crc32` before any heap allocation.
2. Reject `payload_len > MAX_FRAME_BYTES` immediately with `ProtoError::FrameTooLarge`.
3. Reject unauthenticated handshake frames with `payload_len > MAX_HANDSHAKE_FRAME_BYTES` (`4 KiB`) before allocation.
4. Reject `payload_len > INLINE_PAYLOAD_CAP` when `SHM_REF` is absent on authenticated streams.
5. Verify `payload_crc32c` before `postcard::from_bytes`.
6. Track `seq_id` per stream and drop duplicate or reordered frames with `ProtoError::SequenceViolation`.

### 3.2 Socket Planes and Transport Paths

| Platform | Transport | `Client` | `Worker` | `Admin` |
| :--- | :--- | :--- | :--- | :--- |
| Linux | Unix Domain Socket (`AF_UNIX`) | `$XDG_RUNTIME_DIR/srx/client.sock` (`0600`) | `state_dir/worker.sock` (`0600`); `srx-verify` uses anonymous `socketpair` | `$XDG_RUNTIME_DIR/srx/admin.sock` (`0600`) |
| macOS | Unix Domain Socket (`AF_UNIX`) | `$TMPDIR/srx-$UID/client.sock` (`0600`) | `state_dir/worker.sock` (`0600`); `srx-verify` uses anonymous `socketpair` | `$TMPDIR/srx-$UID/admin.sock` (`0600`) |
| Windows | Named Pipe | `\\.\pipe\srx-client-<sid>` (DACL current user) | Inherited duplicate handle | `\\.\pipe\srx-admin-<sid>` (DACL current user) |

Parent directories MUST carry mode `0700` on Unix and owner-only DACLs on Windows. Symlinked socket paths fail closed via `O_NOFOLLOW` or `lstat` checks before bind or connect.

### 3.3 Handshake, Version Negotiation, and `N-1` Skew

| Step | Sender | Message | Rule |
| :--- | :--- | :--- | :--- |
| 1 | Client or Worker | `ClientHello` | Carries `min_ver`, `max_ver`, `plane`, `client_nonce: [u8; 32]`, `client_caps: u64`, and `HandshakeAuth`. Raw `ReconnectSecret` never crosses the wire. |
| 2 | `srxd` | OS Peer Check | Reads `SO_PEERCRED` (Linux), `LOCAL_PEERCRED` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` (macOS), or Named Pipe token (Windows). |
| 3 | `srxd` | Version Select | Picks highest `v` in intersection where `v.major == local.major` and `|v.minor - local.minor| <= 1`. |
| 4 | `srxd` | `ServerHello` or `Reject` | On success, returns `negotiated: ProtoVersion`, `daemon_nonce: [u8; 32]`, `requires_reconnect_mac`, and `client_caps & session_caps`. On mismatch, returns numeric `Reject` and closes socket. |
| 5 | Client or Worker | `Ready` | Confirms `negotiated` version and sends `reconnect_mac` (`HMAC-SHA256(secret, client_nonce \|\| daemon_nonce)`) when reconnecting. No RPC executes before step 5 finishes. |

Capability bits in `client_caps` and `session_caps`:

* Bit `0`: `CAP_EXT_TLV_V1` (mandatory baseline)
* Bit `1`: `CAP_SHM_VIEWPORT_V1` (`srx-pty` double-buffered GPU cells)
* Bit `2`: `CAP_THREAD_RAIL_V1` (workspace/worktree/thread rail and pin order)
* Bit `3`: `CAP_PROVENANCE_V1` (`ChangeId` edit-to-prompt lookup)
* Bit `4`: `CAP_MULTIBUFFER_DIFF_V1` (diff stream, annotations, and `UndoToast`)
* Bit `5`: `CAP_MCP_APPS_HOST_V1` (`ui://` widget bridge)
* Bit `6`: `CAP_DRIVE_CONTROL_V1` (valid on opt-in `--drive-sock` only; `srxd` rejects it)
* Bit `7`: `CAP_COLLAB_PRESENCE_V1` (room presence and cursor-follow)
* Bit `8`: `CAP_VOICE_DRAFT_V1` (push-to-talk draft transcript streaming)
* Bit `9`: `CAP_MOBILE_APPROVAL_V1` (hardware P-256 `ApprovalReceipt` submission)
* Bit `10`: `CAP_STYLUS_MARKUP_V1` (CRDT/AST `SemanticAnchor` ink batches)
* Bit `11`: `CAP_WEB_SHARE_READONLY_V1` (zero-URL-secret `/r/<slug>` guest views)
* Bit `12`: `CAP_TV_WALLBOARD_V1` (read-only `TvSanitizedView` stream)
* Bit `13`: `CAP_PIN_ORDER_V1` (`srx:pins:v1` cross-surface pin sync)
* Bit `14`: `CAP_WEB_TRANSPORT_V1` (HTTP/3 `WebTransport` with `WSS` fallback)
* Bit `15`: `CAP_PLAN_V1` (Git-native `plan/` Markdown + Mermaid project management)
* Bit `16`: `SWARM_V1` (multi-agent swarm coordination and `--council` firewall, live in `version.rs`)
* Bit `17`: `PQC_ENVELOPE_V2` (Track A hybrid PQC envelope, [ADR-0010](../adr/0010-pqc.md), live in `version.rs`)
* Bit `18`: `PLUGIN_V1` (unified `plugin.toml` ecosystem, `UiSlotTree`, and `0x0F00..=0x0FFF` RPCs, [ADR-0015](../adr/0015-plugin.md))
* Bit `19`: `BLOB_SWARM_V1` (content-verified blob and BitTorrent distribution, [ADR-0016](../adr/0016-blobs.md), live in `version.rs`)
* Bit `20`: `MARKET_V1` (federated Hub catalog search and display-shard RPCs `0x0F80..=0x0F9F`, [marketplace.md](../design/marketplace.md), `FF-173`)
* Bit `21`: `AIRGAP_BUNDLE_V1` (zero-RF offline transfer bundles, [ADR-0017](../adr/0017-airgap.md), `FF-195`, live in `version.rs`)
* Bit `22`: `PROXIMITY_V1` (orthogonal BLE 5 proximity mesh, [ADR-0018](../adr/0018-proximity.md), `FF-200`, live in `version.rs`)

`RpcEnvelope::ext_bytes` TLV layout:

* Repeated entries encode `(tag: u16 LE, flags: u8, len: u32 LE, value: [u8; len])`.
* Bit `0` (`0x01`) sets `MUST_UNDERSTAND`. Unknown tags with bit `0 == 0` skip safely. Unknown tags with bit `0 == 1` return `ProtoError::UnsupportedExtension(tag)` (`Reject` code `1014`).
* Trace context propagates optional `trace_id` (`16 B`) and `span_id` (`8 B`) in non-critical TLV `EXT_TAG_TRACE_CTX` (`0x0001`, `TraceId([u8; 16])` then `SpanId([u8; 8])`).
* Request correlation uses non-critical TLV `EXT_TAG_REQ_ID` (`0x0002`, 8 raw LE bytes for `u64`).
* Offline depot identification uses non-critical TLV `EXT_TAG_OFFLINE_DEPOT_ID` (`0x0003`, [ADR-0017](../adr/0017-airgap.md)).
* Proximity session correlation uses non-critical TLV `EXT_TAG_PROXIMITY_SESSION` (`0x0004`, [ADR-0018](../adr/0018-proximity.md)).
* Compute-mesh job correlation uses non-critical TLV `EXT_TAG_MESH_JOB_CTX` (`0x0005`, [design/mesh.md](../design/mesh.md)).
* `srx_proto::policy` defines air-gap types `IpEgress`, `ExportScanClass`, `QuarantineLane`, `HostRadioAdvisory`, `AirgapExportReceipt` (`#[serde(with = "crate::codec::fixed_bytes_48")]` with `validate_timing`), and `ProximityPosture::{Disabled = 0, PairedTeamDtn = 1, CarrierRelay = 2}`.
* `SpanBucket::ProximityRadio = 7` tracks proximity radio spans and `SpanBucket::MeshOffload = 8` tracks compute-mesh offload spans alongside `OfflineTransferIo = 6`.
* `CapFlags::MORPH_FIDELITY_V1` (`1 << 23`), `CapFlags::COMPUTE_MESH_V1` (`1 << 24`), and `CapFlags::PIPELINE_INFER_V1` (`1 << 25`) extend capability negotiation. `DaemonRuntime::handshake` intersects `hello.client_caps` with `DAEMON_SUPPORTED_CAPS.bits()` instead of client flag echo.
* `HoldReason` defines `14` variants (`HOLD_EXIT_CODE = 75`), with `DonorPreempted`, `DonorCooldown`, `RelayCapExceeded`, and `DirtyWorktree`.
* `srx_proto::mesh` defines `#![no_std]` mesh constants and DTOs (`WORKER_ID_MESH_NET_BYTES`, `MESH_ALPN = b"sharbh/mesh/1"`, `MESH_FRAME_MAGIC = *b"SRXM"`, `MeshFrameKind`, `MeshTrustTier`, `LeaseOrigin`, `DonorProfile`, `MeshPrivateScope`, `CapacityProbeReq`/`Resp`, `TryReserveReq`/`Resp`, `ToolchainCapabilityManifest`, `MeshHopTrailer` `<= 256 B`, and `MeshPeerTrustUpdateReq`). `PairCreateReq` stays unchanged; peer trust updates use `CMD_MESH_UPDATE_PEER_TRUST` (`0x0B0E`).
* Phase 1.5 adds `MeshFrameKind::SpecDraftVerify = 0x07` (`MAX_SPEC_DRAFT_FRAME_BYTES = 64 KiB`), `SpecDraftBatchReq`, `SpecVerifyBatchResp`, and `TokenFrontierSnapshot`.
* Phase 2 adds `TENSOR_ALPN = b"sharbh/tensor/1"`, `MAX_PIPELINE_RTT_US = 2_000`, and `MIN_PIPELINE_BW_MBPS = 5_000`. It also defines `WiredLinkMetrics`, `PipelineStagePlan`, `ActivationQuantHeader`, and `TensorShardDescriptor`.
* `FrameFlags::WORKER_LARGE_INLINE` (`1 << 7`) allows inline `SocketPlane::Worker` frames up to `MAX_FRAME_BYTES` (`16 MiB`) with `handshake == false`.
* `#![no_std]` handshake and worker codec helpers: `ServerHandshakeReply`, `encode_handshake_msg`, `decode_handshake_msg`, `encode_worker_frame`, `decode_worker_frame_header`, and `decode_worker_frame`.
* `srx_proto::llm` defines shared identity and enum types (`AccountHandle`, `BlobDigest`, `CacheRetention`, `CacheMissReason`, `ModelIntent`, `PressureLevel`, `LeaseState`, `LlmEngineMode`, `StandardProfile`, `WORKER_ID_*_BYTES`) and strict `#[serde(deny_unknown_fields)]` RPC/audit DTOs (`MemoryPressureSample`, `ResourceRequestDto`, `ResourceGrantDto`, `LlmUsage`, `StreamChunk`, `LlmInferRequest`, `LlmInferChunk`, `LlmStatusResponse`, `RouteExplainRequest`, `RouteExplainResponse`, `ModelImportRequest`, `ModelImportResponse`, `ResetQuarantineRequest`, `RollbackRequest`, `DoctorLocalResponse`, `SpawnLlamaResp`, `HeadroomReport`, `ErrorPayload`, `RouteDecisionDto`, `WorkerHealthDto`, `ComputeReceiptDto`). Additive optional fields (`LlmInferRequest.prefix_hash`, plus `kv_backend`, `kv_quant`, and `kv_cache_bytes` on `HeadroomReport` and `LlmStatusResponse`) omit `None` on serialization for backward compatibility.

Partitioned `RpcEnvelope::kind: u16` ranges:

| Range | Domain / Owner | Reserved Notable IDs |
| :--- | :--- | :--- |
| `0x0000..=0x00FF` | Handshake and `srx-pty` control | `0x0001..=0x0009` `CMD_*`; `0x000A` `CMD_OPEN_VIEWPORT_SHM`; `0x000B` `CMD_REBIND_VIEWPORT_SHM`; `0x000C` `CMD_ADOPT_HANDOVER`; `0x0010..=0x005F` `daemon_rpc.rs`; `0x0076` `CMD_AUDIT_EXPORT`; `0x0077` `CMD_DIAG_BUNDLE`; `0x00B0..=0x00B2` `CMD_EDITOR_*`; `0x00B3..=0x00B6` `CMD_ORG_*` (`SEAM-03`, §3.3.2); `0x00B7` `CMD_POLICY_BUNDLE_RELOAD` (§3.3.2); `0x00C2..=0x00CA` workspace/browser/media; `0x00CE` `CMD_EVENTS_SUBSCRIBE`; `0x00D8` `CMD_MEDIA_RENDER_PREVIEW`; `0x00EF..=0x00F0` `CMD_DESIGN_*`; `0x00F3` `CMD_CHAT_BACKEND_LIST`; `0x00F4..=0x00F6` `CMD_PALETTE_*` / `CMD_DEEP_LINK_DISPATCH`; `0x00F7..=0x00FC` host editor daily-loop RPCs |
| `0x0100..=0x01FF` | Kernel, Task DAG, leases, inbox, plan | `0x0110..=0x0113` `PROJECT_*` / `ACTIVITY_*`; `0x0120` `TAB_REF_RESOLVE`; `0x0130..=0x013F` `PLAN_*` (`LIST`, `GET`, `MUTATE`, `PROPOSE`, `DISPATCH`, `SYNC`, `DELTA`) |
| `0x0200..=0x02FF` | Policy, receipts, sandbox, proxy | `0x0210..=0x0217` `PreviewProxy` and `SessionGrant`; `0x0220..=0x022F` reserved `H2` planned (`SEAM-03` receipt types); `ApprovalReceipt`, `DeclassificationReceipt`, `SessionTierOverride` |
| `0x0300..=0x03FF` | Agent loop, turns, `CAS`, LLM, MCP, PTC | `/context` and `read_cas_span`; `0x0310..=0x0313` `CMD_LEASE_*` / `CMD_PRESSURE_UPDATE`; `0x0314..=0x031E` `CMD_LLM_POOL_SYNC` / `CMD_AUDIT_ENVELOPE` / `CMD_BUILD_STATE` / `CMD_LLM_*`; `0x031F..=0x0323` `CMD_WORKER_*`; `0x0324..=0x0328` `CMD_SUP_*` / `CMD_LLM_CANCEL`; `0x0330..=0x0339` `CMD_PTC_*` / `CMD_MCP_SEARCH` |
| `0x0400..=0x04FF` | VCS, worktrees, provenance | `0x0410..=0x0411` `PROVENANCE_*`; `0x0412..=0x0414` `VCS_TIMELINE_*`; `0x0420..=0x0421` `VCS_STACK_*`; `0x0430..=0x0431` `REFINERY_*` |
| `0x0500..=0x05FF` | Editor, diff review, annotations | `0x0501..=0x0505` `DIFF_*` |
| `0x0600..=0x06FF` | Thread rail, pin order, subagents | `0x0601..=0x0604` `THREAD_*` |
| `0x0700..=0x07FF` | PTY viewport data plane | `0x0701..=0x0704` `PTY_*` |
| `0x0800..=0x08FF` | Index, search, SCIP/LSP, `CodeGraph` | `srx-index` queries |
| `0x0900..=0x09FF` | Verify and oracle | `srx-verify` and `srx-oracle` |
| `0x0A00..=0x0AFF` | Collab, CRDT, voice, `TransferManifest`, offline depot, proximity | `0x0A01..=0x0A06` `COLLAB_*`; `0x0A02..=0x0A08` `CMD_BUNDLE_EXPORT`..`CMD_DOCTOR_AIRGAP` ([ADR-0017](../adr/0017-airgap.md)); `0x0A09..=0x0A0E` `CMD_PROXIMITY_*` ([ADR-0018](../adr/0018-proximity.md), clear of `0x0A10..=0x0A1A` blobs); `0x0A20..=0x0A24` `VOICE_*` |
| `0x0B00..=0x0BFF` | Remote, cluster, telemetry, debug, dream | `0x0B00..=0x0B0F` `CMD_MESH_*` (`CMD_MESH_ENABLE`..`CMD_MESH_HEARTBEAT`, [design/mesh.md](../design/mesh.md)); `0x0BE0..=0x0BEF` `srx-dream` (`/taste`, `v0.2.0`) |
| `0x0C00..=0x0CFF` | `MCP Apps` and `srx-design` | `ui://` bridge and preview |
| `0x0D00..=0x0DFF` | Multi-surface pair, approval, TV, share, push | `0x0D01..03` `PAIR_*`; `0x0D10..12` `APPROVAL_*`; `0x0D20..22` `HANDOFF_*`; `0x0D30..31` `STYLUS_*`; `0x0D40..43` `WEB_SHARE_*`; `0x0D50..53` `TV_*`; `0x0D60..63` `PUSH_*` |
| `0x0E00..=0x0EFF` | `srx-drive` headless test control | `--drive-sock` only; `srxd` rejects this range |
| `0x0F00..=0x0FFF` | Unified plugin ecosystem (`ADR-0015`) | Plugin lifecycle, approval, `UiSlotTree`, and local state push (separate from `PushEventKind::Plugin = 4`, which stays strictly `<= 2,600 B` E2E mobile push box); subrange `0x0F80..=0x0F9F` reserved for `FF-173` marketplace catalog RPCs (`MARKET_SEARCH`, `MARKET_SHARD_LIST`) |

Split version skew contract:

* Hold `ProtoVersion { major: 1, minor: 0 }` across `v0.1.0..=v0.4.0`. Add compatible fields inside `ext_bytes` TLV.
* **Local UDS and Named Pipe workers (`N-1`):** Same `proto_major` with `|peer.minor - local.minor| <= 1` negotiates the lower `minor`. `|peer.minor - local.minor| >= 2` returns `ProtoError::VersionMismatch`.
* **Remote App Store and MDM surfaces (`N-4` `CompatMode`):** Mobile, tablet, and TV clients within `|peer.minor - local.minor| <= 4` stay active for core approval, status, and revocation RPCs. New enum variants on `N-4`-facing messages carry optional `ext_bytes` TLV extensions so older decoders skip unknown non-critical tags instead of failing closed.
* Any `proto_major` mismatch closes the connection and emits a drain-or-restart operator notice.

### 3.3.1 Enterprise Audit and Strict-Allowlist Diagnostics (`daemon_rpc.rs`)

Two `Apache-2.0` control-plane RPCs expose tamper-evident audit exports and zero-leakage diagnostics with zero license checks:

* **`CMD_AUDIT_EXPORT` (`0x0076`):** Accepts `AuditExportReq` (`tables`, `since_seq` default `0`, `until_seq`, `change_id_hex`, `max_rows` default `1000`). Returns `AuditExportResp` (`schema_version`, `tables: Vec<AuditTableSummaryDto>`, `rows: Vec<AuditExportRowDto>`, `truncated`). Each `AuditTableSummaryDto` carries `table`, `row_count`, `head_seq`, and `head_hash_hex`. Each `AuditExportRowDto` carries `table`, `seq`, `created_ns`, `prev_row_hash_hex`, `row_hash_hex`, and secret-scrubbed `record_json`.
* **`CMD_DIAG_BUNDLE` (`0x0077`):** Returns strict-allowlist `DiagBundleDto` (`#[serde(deny_unknown_fields)]`) containing only numeric counters, enum codes, booleans, versions, and SHA-256 digests (`schema_version`, `srx_version`, `os`, `arch`, `autonomy_mode`, `sandbox_tier`, `egress_tier`, `org_mdm_active`, `org_mdm_sha256`, `policy_bundle_sha256`, `advisory_db_sha256`, `audit_db_present`, `audit_chain_ok`, `audit_table_counts`, `audit_head_hashes`, `sandbox_backend`, `recommended_tier`, `egress_enforcement`, `can_enforce_airgap_alone`, `same_uid_ptrace_isolated`, `has_kvm`, `landlock_abi`, `has_bwrap`, `has_seatbelt`, `has_apple_container`, `windows_job_objects`, `cedar_schema_valid`, `kdf_min_memory_kib`).
* **`DaemonStatus` active digests (`crates/srxd/src/lib.rs`):** Exposes `org_mdm_sha256: Option<String>`, `policy_bundle_version: String`, `policy_bundle_sha256: String`, and `advisory_db_sha256: Option<String>` with `#[serde(default)]` for backward compatibility.

### 3.3.1a Editor Open, Wait Pipe, and Protected-Save Audit Opcodes (`0x00B0..=0x00B2`)

Three additive opcodes support `srx edit -w` and audited protected saves (`FF-177`, [sublime.md](../design/sublime.md)):

| Opcode | Name | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| `0x00B0` | `CMD_EDITOR_OPEN` | Client -> `srxd` | Opens a target path and attaches an optional `WaitHandleId` over a passed OS wait pipe. |
| `0x00B1` | `CMD_EDITOR_WAIT_EVENT` | Client -> `srxd` | Reports wait-handle lifecycle completion or cancel events without holding RPC slots. |
| `0x00B2` | `CMD_EDITOR_AUDIT_SAVE` | Client -> `srxd` | Appends a protected human save audit event to single-writer `srx-audit.db`. |

`WAIT_ATTACH_TIMEOUT_MS` caps wait-pipe attach handshakes at `5_000 ms`. Closed OS wait pipes wake the CLI immediately with EOF.

### 3.3.2 Enterprise Overlay, Freeze, and FinOps Wire Extensions (`SEAM-03`, `SEAM-04` — Implemented)

This subsection defines the wire contracts from [design/enterprise.md](../design/enterprise.md). Stage 1 (`crates/srx-proto` opcodes and strict DTOs, `crates/srx-policy/src/quorum.rs`), Stage 2 (`crates/srxd/src/lib.rs` RPC dispatch and `srx-kernel.db` `v8` storage), and Stage 3 (admin-plane wall, `org-quorum-roots.json` persistence, and `srx org` CLI) are implemented.

#### `SEAM-03` Opcodes (`0x00B3..=0x00B6` — Stage 1, Stage 2, and Stage 3 Landed)

All four opcodes and strict DTOs live in `crates/srx-proto/src/daemon_rpc.rs` and re-export from `rpc_kind`. `srxd` requires `SocketPlane::Admin` on all four opcodes (rejects `SocketPlane::Worker` and `SocketPlane::Client`), persists verified state in `srx-kernel.db` `v8` (`org_policy_state`), persists immediate `3-of-3` trust-root rotations atomically to `state_dir/org-quorum-roots.json` (`0600`, `O_NOFOLLOW`, `<= 64 KiB`), persists pending `2-of-3` cooldown rotations to `state_dir/org-quorum-pending.json` (`0600`, `O_NOFOLLOW`, `<= 64 KiB`) with automatic promotion when due, and enforces active freezes and lease-grace tightening across `CMD_POLICY_EVAL`, `CallMcp`, `ApproveRepoPlugin`, `PluginExplain`, `CMD_BLOB_FETCH`, and `CMD_BLOB_SEED`. Operator CLI commands live under `srx org` (`reload`, `freeze`, `thaw`, `rotate`, `status`, `advisory-import`, `sign-reload`, `sign-freeze`, `sign-thaw`, `sign-rotate`, `sign-lease`, `sign-pricing`, and `verify`).

| Opcode | Name | Quorum | Purpose |
| :--- | :--- | :---: | :--- |
| `0x00B3` | `CMD_ORG_MDM_RELOAD` | `2-of-3` Ed25519 | Deliver signed `OrgMdmEnvelopeV2` with dual-anchor lease and tighten-only `Cedar` payload (`<= 256 KiB`). |
| `0x00B4` | `CMD_ORG_FREEZE` | `1-of-3` Ed25519 | Deliver `EmergencyFreezeFrameV1` with scoped selector cap and sticky freeze precedence. |
| `0x00B5` | `CMD_ORG_FREEZE_CLEAR` | `2-of-3` Ed25519 | Clear an active freeze whose `policy_epoch` does not exceed the signed clear epoch. |
| `0x00B6` | `CMD_ORG_QUORUM_ROTATE` | `2-of-3` (`3-of-3` immediate) | Replace one compromised signer per `signer_set_epoch` step (`48 h` cool-down unless `3-of-3`). |

* **`OrgMdmEnvelopeV2` (`#[serde(deny_unknown_fields)]`):** Carries `schema_ver: u32` (`2`), `org_scope: String`, `signer_set_epoch: u64`, `policy_epoch: u64`, `not_after_ns: i64`, `max_wall_ns: u64`, `cedar_payload: String` (`<= 256 KiB`), and `signatures: Vec<OrgKeySig>` (`>= 2` distinct pinned keys).
* **`EmergencyFreezeFrameV1` (`#[serde(deny_unknown_fields)]`):** Carries `schema_ver: u32` (`1`), `org_scope: String`, `signer_set_epoch: u64`, `policy_epoch: u64`, `selector_scope: String` (`"global" | "enclave" | "team" | "principal" | "repo"`), `selector_value: String`, `reason_code: u16`, `issued_ns: i64`, `expires_ns: i64`, and `signature: OrgKeySig`.
* **`OrgQuorumRotateReq` (`#[serde(deny_unknown_fields)]`):** Carries `signer_set_epoch: u64`, `remove_key_id: String`, `add_verifying_key_hex: String`, `effective_after_ns: i64`, and `signatures: Vec<OrgKeySig>`.
* **`OrgFreezeStatusResp` (`#[serde(deny_unknown_fields)]`):** Returns `frozen: bool`, `active_policy_epoch: u64`, `signer_set_epoch: u64`, `not_after_ns: Option<i64>`, `remaining_wall_ns: Option<u64>`, and `grace_mode: String`.
* **`SpendLeaseV1` (`#[serde(deny_unknown_fields)]`, `SPEND_LEASE_V1_SCHEMA_VER = 1`):** Carries `schema_ver: u32`, `lease_id: String` (canonical lowercase UUIDv7 linked to `FinOpsExtV1.spend_lease_id`), `org_scope: String`, `signer_set_epoch: u64`, optional `cost_center: Option<String>`, `principal_scope: String`, `budget_micro_usd: u64`, optional `max_request_micro_usd: Option<u64>`, `issued_ns: i64`, `expires_ns: i64`, `allow_local_fallback: bool`, and `signature: OrgKeySig`.
* Offline signing and checks run through `srx org sign-lease` and `srx org verify --kind lease` (`crates/srx/src/org.rs`).
* **`PricingRateCardV1` (`#[serde(deny_unknown_fields)]`, `PRICING_RATE_CARD_V1_SCHEMA_VER = 1`):** Carries `schema_ver: u32`, `org_scope: String`, `signer_set_epoch: u64`, `revision_epoch: u64`, `issued_ns: i64`, `expires_ns: i64`, `zero_byok_markup: bool` (must equal `true`), `overrides: BTreeMap<String, ModelPriceOverride>` (`1..=256` entries), and `signature: OrgKeySig`. Offline signing and checks run through `srx org sign-pricing` and `srx org verify --kind pricing`.
* For `H1` `srx-control` CI mode, `srx org verify --kind reload --check-smt [--cvc5-bin <path> --cvc5-sha256 <hex> --cvc5-timeout-ms <ms>]` runs composed baseline and overlay SMT-LIB2 emission, live `Cedar` witness checks, and optional pinned `cvc5` proofs via `srx-verify`.
* Keep `ProtoVersion { major: 1, minor: 0 }`. `srxd` stays `rustls`-free and verifies Ed25519 quorum signatures directly without license checks.
* Freeze frames never carry prompt content, source code, or credential material. Reject unknown fields and duplicate signer key IDs fail-closed.

#### Policy Bundle Reload Opcode (`0x00B7`)

| Opcode | Name | Plane | Purpose |
| :--- | :--- | :---: | :--- |
| `0x00B7` | `CMD_POLICY_BUNDLE_RELOAD` | Admin | Apply one `forbid`-only `Cedar` bundle to the live policy engine. |

* **`PolicyBundleReloadReq` (`#[serde(deny_unknown_fields)]`):** Carries `bundle: String` and `bundle_sha256: String` (`64` hexadecimal characters).
* **`PolicyBundleReloadResp`:** Returns `bundle_sha256`, `outcome` (`applied` or `already_loaded`), `forbid_statements`, and `combined_overlay_bytes`.
* `srxd` rejects the Client and Worker planes. It rejects a wrong digest and each statement that is not `forbid`.
* Each attempt that reaches the engine adds one `PolicyDecision` row with event `policy_bundle_reload` to `srx-audit.db`.
* An `OrgMdm` reload keeps applied bundles.
* `srxd` saves each applied bundle before it reports success. A bundle stays active after a restart ([sandbox.md](./sandbox.md) §3.3.1).
* If the save fails, `srxd` returns an error and the bundle stays active. Send the bundle again to save it.

#### `SEAM-04` W3C Trace Context and Route-Attestation Mapping (Implemented)

* Existing non-critical TLV `EXT_TAG_TRACE_CTX` (`0x0001`, `24 B`: `TraceId([u8; 16])` then `SpanId([u8; 8])`) maps losslessly to W3C `traceparent` via `srx_proto::TraceContext` (`crates/srx-proto/src/ids.rs`, `#![no_std]` compatible).
* Format: `00-<32-char lowercase trace_id hex>-<16-char lowercase span_id hex>-<2-char lowercase trace_flags hex>`.
* Default `trace_flags` to `00` when the sender omits sampling state. Never write prompts, paths, or secret bytes into trace fields.
* Carry `X-Srx-Route-Attestation` digests (`srx-policy::gateway`) inside `compute_receipts.ext_jcs` only (see [kernel.md](./kernel.md) §3.2.5). Do not place attestation payloads inside inline `srxd` control frames.

### 3.4 FD Passing and `SCM_RIGHTS` Ring Buffers

Payloads larger than `64 KiB` (PTY byte streams, large diffs, AST snapshots, WASI bulk outputs) pass through a shared-memory ring rather than inline frames:

1. Creator allocates anonymous memory via `memfd_create` with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` on Linux. On macOS, GPU viewport slabs (`ring_kind = 1`) use truncation-immune `mach_vm_allocate` or `IOSurface`. General buffers use `shm_open` with immediate `shm_unlink`.
2. Creator sends at most `4` file descriptors per `sendmsg` `SCM_RIGHTS` message alongside a `SHM_REF` frame that holds `ShmRingDesc`.
3. Windows uses a page-file-backed section object (`CreateFileMappingW`) with restricted handle duplication.
4. Receiver verifies `fstat` byte length equals `ShmRingDesc::byte_len` before `mmap`. `srx-ui` maps producer rings `PROT_READ` only (`INV-GUI-12`).
5. Ring header holds cache-line-aligned atomic `write_idx` and `read_idx` offsets. Overwrite of unread slots is forbidden; producers back-pressure or return `WouldBlock`.

### 3.5 `WASI 0.3` WIT Contract (`srx-wit`)

At `v0.1.0` `0G`, live `crates/srx-wit/wit/sharbh-core.wit` declares `package sharbh:core@1.0.0;` with `blob-store`, `tool-host`, `event-stream`, `codemode`, `world plugin`, and `world codemode-runner` (hosted by pure-Rust `srx-wasm` `module.rs`). Do not mutate `1.0.0` in place.

In `v0.4.0` ([ADR-0007](../adr/0007-sandbox.md), [ADR-0015](../adr/0015-plugin.md)), `wasmtime >= 48.0.12` LTS hosts `sharbh:core@2.0.0` with opaque invocation-scoped `cas-handle` grants (`16 MiB` `put-blob` cap), four-state `gate-decision` (`allow`, `require-approval`, `require-declassification`, `deny`), and modular worlds.

`srx-kit::TuiFallbackNode`, `FF-077`, and the three existing `McpAppManifest` copies (`srx-proto/src/surfaces.rs`, `srx-mcp/src/policy.rs`, `srx-kit/src/mcp_host.rs`) converge into `srx_proto::UiSlotTree` as the sole required `v0.1.0` plugin UI IR.

`srx-wit` reference snapshot (`0.3.0` historical sketch below; normative `1.0.0` lives in `crates/srx-wit/wit/sharbh-core.wit`):

```wit
package sharbh:core@0.3.0;

interface types {
    record proto-version {
        major: u16,
        minor: u16,
    }

    enum repo-hash-algo {
        sha1,
        sha256,
    }

    record oid {
        algo: repo-hash-algo,
        bytes: list<u8>,
    }

    type change-id = list<u8>;
    type content-digest = list<u8>;

    enum bucket {
        deterministic,
        non-deterministic,
    }

    enum evidence-tier {
        unverified,
        heuristic,
        dynamic-test,
        bounded-proof,
        formal-proof,
    }

    enum unknown-reason {
        timed-out,
        resource-exhausted,
        cancelled,
        skipped,
        not-applicable,
        solver-inconclusive,
        availability-hold,
        detector-inert,
        tree-mutated,
        internal-error,
    }

    variant verification-status {
        verified,
        bounded-verified(tuple<u64, bool>),
        counterexample-found,
        violated,
        unknown(unknown-reason),
        timed-out,
        unsupported(string),
        error(tuple<string, string>),
    }

    variant verdict {
        pass,
        fail,
        unknown(unknown-reason),
        unsupported,
    }

    type sha384-digest = list<u8>;

    record verification-envelope {
        schema-version: proto-version,
        envelope-id: list<u8>,
        change-id: change-id,
        tree-oid: oid,
        pre-tree-sha384: sha384-digest,
        post-tree-sha384: sha384-digest,
        bucket: bucket,
        tier: evidence-tier,
        status: verification-status,
        verdict: verdict,
        verifier-id: string,
        tool-version: string,
        eval-utc: string,
        duration-ms: u64,
        evidence-digest: content-digest,
        read-only-verified: bool,
        summary: string,
    }

    enum span-bucket {
        llm,
        remote-compute,
        queue,
        human-wait,
        local-tool,
    }

    record span-event {
        trace-id: list<u8>,
        span-id: list<u8>,
        parent-span-id: option<list<u8>>,
        change-id: option<change-id>,
        session-id: list<u8>,
        bucket: span-bucket,
        operation: string,
        start-unix-ns: s64,
        end-unix-ns: s64,
        status-ok: bool,
    }
}

interface policy-gate {
    use types.{change-id};

    record tool-request {
        capability: string,
        change-id: change-id,
        payload-digest: list<u8>,
    }

    variant gate-decision {
        allow(list<u8>),
        require-approval(string),
        deny(string),
    }

    /// Host mediates every tool call through AgentPolicyGate.
    evaluate: async func(req: tool-request) -> result<gate-decision, string>;
}

interface cas-stream {
    /// Streams content-addressed bytes without ambient filesystem paths.
    read-span: async func(
        digest: list<u8>,
        offset: u64,
        length: u64,
    ) -> result<stream<u8>, string>;

    /// Commits bytes and returns the final BLAKE3 digest as a future.
    put-blob: async func(data: stream<u8>) -> result<future<list<u8>>, string>;
}

interface verifier-hook {
    use types.{verification-envelope, change-id, oid};

    /// Runs a bounded plugin verifier and emits one typed envelope.
    verify: async func(
        change-id: change-id,
        tree-oid: oid,
        inputs: stream<u8>,
    ) -> result<verification-envelope, string>;
}

world srx-plugin {
    import policy-gate;
    import cas-stream;
    export verifier-hook;
}
```

Key WIT contract rules:

* `srx-wit` exposes zero ambient filesystem paths, raw sockets, or environment variables.
* Every external call exits through `policy-gate.evaluate`, which invokes `AgentPolicyGate`.
* `cas-stream` transfers large payloads asynchronously via `stream<u8>` and returns digests via `future<list<u8>>`.
* `srx-wit` versions follow SemVer aligned with `PROTO_MAJOR` and `PROTO_MINOR`.

### 3.6 Storage and Configuration Rules

`srx-proto` writes zero files to disk. Callers store `VerificationEnvelope`, `ComputeReceipt`, and `SessionManifest` rows inside `srx-audit.db` or `srx-kernel.db` with `PRAGMA user_version` migrations.

Configuration knobs live under `[ipc]` in user-global config only:

| Key | Default | Bounds | Untrusted Repo Override? |
| :--- | :--- | :--- | :--- |
| `ipc.inline_cap_bytes` | `65536` | `4096..=65536` | Forbidden (fail closed) |
| `ipc.ring_slot_bytes` | `4194304` | `65536..=16777216` | Forbidden (fail closed) |
| `ipc.handshake_timeout_ms` | `2000` | `250..=10000` | Tighten only |
| `ipc.max_concurrent_streams` | `64` | `4..=256` | Tighten only |

---

## 4. Security, Privacy, and Failure Invariants

### 4.1 Mandatory `MUST` and `MUST NOT` Rules

1. Implementations **MUST** authenticate every new socket connection with OS peer credentials before they read application RPC payloads.
2. Implementations **MUST** reject any peer whose OS UID or Windows SID differs from the `srxd` owner. Cluster gateways use separate authentication.
3. Implementations **MUST** deliver ephemeral `CapabilityToken` values over inherited `socketpair` FDs only.
4. Implementations **MUST NOT** write `CapabilityToken` or `ReconnectSecret` values to disk, environment variables, command-line arguments, logs, or `AdeSpanEvent` attributes.
5. Implementations **MUST** store the daemon-to-shim `ReconnectSecret` sealed inside the OS keyring, separate from ephemeral client and worker tokens.
6. Implementations **MUST** apply `PR_SET_DUMPABLE=0` (Linux), Yama `ptrace_scope` checks, and macOS Hardened Runtime on `srxd` and `srx-pty`.
7. Implementations **MUST** record `same_uid_residual_risk = true` inside `srx-audit.db` when an OS lacks same-UID `ptrace` isolation for `SandboxTier 3` children.
8. Implementations **MUST** compare tokens, MACs, and digests with constant-time equality (`subtle::ConstantTimeEq`).
9. Implementations **MUST** validate `FRAME_MAGIC`, `hdr_ver`, zeroed reserved `flags`, `payload_len`, and `header_crc32` before they allocate receive buffers.
10. Implementations **MUST NOT** map `Verdict::Unknown` or `Verdict::Unsupported` to `Verdict::Pass`.
11. Implementations **MUST NOT** permit a `Bucket::NonDeterministic` envelope to override a `Bucket::Deterministic` `Verdict::Fail` envelope.
12. Implementations **MUST** set `Oid::is_canonical()` to `true` (trailing bytes past `algo.byte_len()` zeroed) before serialization and reject non-canonical `Oid` values on decode.
13. Implementations **MUST** zeroize `CapabilityToken` and `ReconnectSecret` buffers on drop (`ZeroizeOnDrop`).
14. Implementations **MUST** drop `DistillationRecord` entries whose `scrub_status` is not `Clean` or whose `repo_license_spdx` violates policy.
15. Implementations **MUST NOT** emit prompt text or tool arguments inside `AdeSpanEvent::attrs` under default configuration.
16. Implementations **MUST** reject `proto_minor` skew greater than `1` and any `proto_major` mismatch without silent fallback.
17. Implementations **MUST** validate `memfd_create` seal flags (`F_SEAL_SHRINK | F_SEAL_GROW`) and `fstat` sizes before mapping `SCM_RIGHTS` descriptors.
18. Implementations **MUST** enforce `O_NOFOLLOW` or `lstat` checks on Unix socket paths and reject symlinks or group/world-writable directories.
19. Untrusted repository `.srx/config.toml` files **MUST NOT** raise `ipc.inline_cap_bytes`, widen `SocketPlane` access, or disable peer auth checks.
20. `srx-wit` plugins **MUST** execute every host side effect through `policy-gate.evaluate`. Ambient OS access **MUST NOT** exist in any `srx-wit` world.

### 4.2 Fail-Closed Sensible Defaults

| Failure Condition | Fail-Closed Behavior | Recovery Path |
| :--- | :--- | :--- |
| Corrupt frame header or CRC mismatch | Close connection immediately; emit audit counter | Client reconnects and renegotiates |
| Incompatible `proto_major` or `N-2` `minor` | Reject with `VersionMismatch`; do not fall back | Drain or restart mismatched binary |
| Missing or expired FD capability token | Reject with `InvalidToken` before dispatch | `srxd` respawns worker with fresh `socketpair` |
| `SCM_RIGHTS` size mismatch or unsealed FD | Refuse `mmap`; close FD; log security event | Quarantine worker after 5 crashes in 60 s |
| Missing OS keyring for `ReconnectSecret` | Refuse silent hijack reconnect; require user confirm | Rebind `srx-pty` explicitly via `Admin` plane |
| Unknown JSON/TOML field in strict envelope | Return `UnknownField`; reject entire message | Upgrade schema or fix producer |
| `srx-pty` daemon disconnect | Keep PTY alive; wait for valid `ReconnectSecret` | New `srxd` attaches using `SessionManifest` |

---

### Task replay

P0 requirements for [client recovery](../plan/tasks/t-ade-resume.md).

* Negotiate support before use. Reject unsupported mutations. Keep existing wire identifiers stable.
* A command must identify the task, expected revision and request key. Derive caller authority from the authenticated channel.
* Scope each subscription to the authorized view. Include host generation, confirmed cursor and task revision in the response.
* For a retained cursor, replay only newer confirmed events in order. Reject a cursor outside its authorized scope.
* After a gap, compaction or generation change, fetch a fresh authorized snapshot with a watermark.
* Buffer concurrent updates within a bound. Discard duplicates through the watermark. Apply newer updates in order.
* On overflow or a second gap, repeat the snapshot. Never advance the cursor across a gap.
* Preserve unresolved decisions, evidence and restore references through compaction. Page summaries separately from history.
* Bound progress and terminal streams separately. Reserve delivery capacity for decisions and stop requests. Keep terminal bytes outside the task ledger.
* Redact sensitive values before persistence or delivery. Recheck the grant on reconnect and before each mutation.


## 5. Verification and Fault-Injection Matrix

CI executes every gate below before any commit lands on `main`.

| Lane | Target | Tooling | Pass Criterion |
| :--- | :--- | :--- | :--- |
| Unit tests | Header CRC, `Oid::is_canonical`, `ProtoVersion`, `Verdict::may_override`, `ct_eq` | `cargo-nextest` | `100%` pass across Linux, macOS, and Windows |
| Property tests | Round-trip `postcard` codecs, `ByteOffset`/`CharOffset`/`Utf16UnitOffset` invariants, `N-1` skew matrix | `proptest` | Zero panics over `100,000` generated cases |
| Fuzzing | Frame header parser, `RpcEnvelope` decoder, `Oid` decoder, `SessionManifest` loader | `cargo-fuzz` (`libFuzzer`) | Zero crashes, OOMs, or UB across `10M` executions |
| Dependency wall | `srx-proto` crate graph (`--no-default-features` and `--all-features`) | `cargo tree` | Zero LLM, K8s, UI, SQLite, or `openssl-sys` crates |
| License wall | All dependencies of `srx-proto` and `srx-wit` | `cargo-deny` | Only allowlisted SPDX expressions appear |
| `unsafe` audit | Core `srx-proto` crate modules | `rustc` `#![forbid(unsafe_code)]` | Zero `unsafe` blocks outside audited OS leaf crate |
| WIT validation | `srx-wit` package compilation and `wasmtime 52.0.x` bindgen | `wit-component` + `wasm-tools` | Clean `WASI 0.3` `async` component instantiation |
| Peer auth injection | Wrong UID, forged `pid`, missing `socketpair` token, symlinked socket path | Integration harness | Every spoof fails closed with typed `ProtoError` |
| SHM fault injection | Truncated `memfd`, missing `F_SEAL_GROW`, oversized `fd_count > 4`, ring full | Integration harness | Zero `SIGBUS`, zero overwrite, clean error return |
| Secret leak scan | `Debug` output, logs, panic hooks, env dump, disk temp dir | Integration harness | Zero `CapabilityToken` or `ReconnectSecret` bytes found |
| Skew compatibility | Pair `1.0` with `1.1` (pass), `1.0` with `1.2` (fail), `1.x` with `2.0` (fail) | Matrix CI job | Exact `N-1` accept and `N-2`/major reject behavior |
| STE-100 lint | All docstrings, CLI errors, and `specs/proto.md` prose | `srx-lint` (`harper-core`) | Zero ASD-STE100 Issue 9 violations |

### 5.1 Fault-Injection Scenarios

1. **Bit-flip header fuzz:** Flip every single bit in bytes `0..28` of a valid frame. Verify zero allocations occur before `HeaderChecksumMismatch` or `InvalidMagic`.
2. **Oversized length bomb:** Send `payload_len = u32::MAX` with valid header CRC. Verify immediate `FrameTooLarge` rejection with constant memory usage.
3. **Half-open reconnect storm:** Kill `srxd` with `SIGKILL` mid-stream while `srx-pty` outputs bytes. Verify a rogue same-UID process without `ReconnectSecret` receives `PeerAuthFailed`, and a restarted `srxd` resumes from `last_seq_id`.
4. **Bucket N override attempt:** Submit `Bucket::NonDeterministic` `Verdict::Pass` after `Bucket::Deterministic` `Verdict::Fail` or `Unknown` on identical `(change_id, tree_oid)`. Verify `may_override` returns `false`.
5. **Non-canonical `SHA-1` `Oid`:** Set byte `25` of a `RepoHashAlgo::Sha1` `Oid` to `0x01`. Verify decoder rejects it as non-canonical.
6. **Socket claim-lock probe:** On APFS, ext4, tmpfs, and Windows, verify sibling `<sock>.claim.lock` `flock(LOCK_EX)` serializes dead-socket claims with zero TOCTOU race and zero `ENOTSUP` errors.
7. **Slow-reader ring pressure:** Stall a client consumer while `srx-pty` fills a `4 MiB` `SCM_RIGHTS` ring. Verify producers never overwrite unread slots and `srxd` RSS stays under `50 MiB`.

### 5.2 Sharbh Identity Wire Contracts ([ADR-0025](../adr/0025-identity.md), [ADR-0027](../adr/0027-vaults.md), [ADR-0031](../adr/0031-federation.md), `FF-217`–`FF-228`)

* **Capability and TLV:** `CapFlags::IDENTITY_V1 = 1 << 26`; `EXT_TAG_IDENTITY_CTX = 0x0006` (`40 B` LE: `srx_id[32] || vault_epoch u64`).
* **Telemetry and push:** `SpanBucket::IdentitySync = 9` and `PushEventKind::IdentitySync = 6`.
* **RPC opcodes (`0x0D70..=0x0D7F`):** `CMD_ID_INIT` (`0x0D70`) through `CMD_ID_VAULT_SYNC` (`0x0D78`) cover `v0.2.0`. `CMD_ID_RECOVERY_ROTATE` (`0x0D79`), `CMD_ID_VAULT_PURGE_CHUNK` (`0x0D7A`), and `CMD_ID_POLICY_APPLY` (`0x0D7B`) cover `v0.3.0`. `CMD_ID_FEDERATION_BIND` (`0x0D7C`), `CMD_ID_FEDERATION_LIST` (`0x0D7D`), `CMD_ID_FEDERATION_REVOKE` (`0x0D7E`), and `CMD_ID_PROFILE_LIST` (`0x0D7F`) cover `v0.4.0`. Range `0x0D80..=0x0D8F` stays reserved.
* **Module (`srx_proto::identity`):** Defines `#![no_std]` DTOs (`VaultId`, `IdLogKind`, `SignerRole`, `IdentityFailureCode`, `DeviceCert`, `BindIntent`, `IdLogEntry`, `RecipientStanza`, `VaultEpochHeader`, `IdentityCtxTlv`, and RPC structs). Every struct sets `#[serde(deny_unknown_fields)]`.
* **Sensitive vaults (`v0.3.0`):** Adds `VAULT_MASK_SECURITY_POLICY`, `VAULT_MASK_SECRETS`, `VAULT_MASK_HISTORY_MEMORY`, `MAX_SECRETS_JIT_LEASE_SECS = 300`, and `IdentityFailureCode` values `7..=9` (`AttestationRequired`, `SecretLeakBlocked`, `PurgedChunkRejected`). Defines `PolicyVaultApplyReq`/`Resp`, `ByokSecretKind`, `ByokSecretEntry`, `DeviceAttestationTier`, `SecretsVaultUnwrapPolicy`, `IdRecoveryRotateReq`/`Resp`, `MemoryFactQuarantineState`, `HistoryMemoryChunk`, `VaultPurgeChunk`, and `IdVaultPurgeChunkReq`/`Resp`.
* **Post-quantum and federation (`v0.4.0`):** Adds `IDENTITY_ENVELOPE_VER_V2_XWING = 2`, `XWING_PUBLIC_KEY_BYTES = 1216`, `XWING_CIPHERTEXT_BYTES = 1120`, and `IdentityFailureCode` values `10..=12` (`EnvelopeDowngradeRejected`, `FederationTokenInvalid`, `ProfileIsolationViolation`). Defines `FederationKind` (`OidcJwks = 1`, `DidWeb = 2`, `SigstoreFulcio = 3`), `OidcDeviceAuthStart`, `FederatedAttestationRecord`, `IdFederationBindReq`/`Resp`, `IdFederationListResp`, `IdFederationRevokeReq`/`Resp`, `IdentityProfileSummary`, and `IdProfileListResp`.

### 5.3 Subscription Quota and Credential Pool Wire Contracts ([ADR-0030](../adr/0030-quota.md))

* **Capability and trace TLV:** `CapFlags::QUOTA_POOL_V1 = 1 << 28`. Propagate `EXT_TAG_TRACE_CTX` (`TRACE_CTX_WIRE_LEN`) across `srx-relay`, `srxd`, and `srx-llm serve`.
* **Additive opcodes:** `CMD_QUOTA_SUMMARY` (`0x032C`), `CMD_POOL_STATUS` (`0x032D`), `CMD_POOL_ACTION` (`0x032E`), and `CMD_LLM_POOL_HYDRATE` (`0x032F`, `SocketPlane::Worker | Admin`).
* **Spend rows:** `CMD_LLM_SPEND` (`0x0380`, `SocketPlane::Worker | Admin`, `Lane::Relay`) carries `LlmSpendRequest` with `op` = `reserve`, `settle`, or `release`. The `Worker` plane requires the registered `srx-llm serve` connection. `srxd` stores each transition with `KernelStore` and does no price math.
* **Canonical identity (`srx_proto::llm`):** Compute deterministic `account_id` using `ACCOUNT_ID_DOMAIN`, expose non-PII 12-hex `account_fp`, and sanitize display labels via `scrub_handle_label`.
* **Frozen `v1` contracts:** Do not alter `UsageSummaryResp` (`0x006D`) or `AuthProvider*` (`0x0094`). All new DTOs set `#[serde(deny_unknown_fields)]`.

### 5.3 Programmatic Tool Calling Wire Contracts ([ADR-0029](../adr/0029-ptc.md), `FF-039`)

* **Capability and worker ID:** `CapFlags::PTC_V1 = 1 << 27` (`v0.1.0` `0G`); `CapFlags::PTC_V2 = 1 << 33` (`v0.2.0`, [ADR-0032](../adr/0032-codemode.md)); `WORKER_ID_WASM_PTC_BYTES = 0x0194_0000_0000_7000_8000_0000_0000_0007`.
* **Module (`srx_proto::ptc`):** Single source for `PtcScriptLimits` (`max_vm_ops`, `max_heap_bytes`, `max_bindings`, `vm_cpu_timeout_ms`, `per_host_call_timeout_ms`, `total_wall_timeout_ms`, `max_host_calls`, `max_parallel_fanout`, `max_output_bytes`), `McpScopePolicy::plan_readonly_allowlist`, `PtcOrigin` (`Clean | Single(u32) | Multi`), `PtcCasHandle`, `PtcDiagCode` (`E001`–`E011`), `TurnRollbackHandle`, `PtcResumeReq`, `PtcScriptOutcome`, and binary `postcard` IPC DTOs (`#[serde(deny_unknown_fields)]`).

| Opcode | Name | Direction | Notes |
| :--- | :--- | :--- | :--- |
| `0x0330` | `CMD_PTC_RUN` | `srx-agent -> srxd` | Run `ptc-js/v1` script or lowered `CodemodePlan` JSON (`Worker \| Admin`). |
| `0x0331` | `CMD_PTC_RESUME` | `client/agent -> srxd` | Resume AEAD `srx-ptc-ckpt-v1` checkpoint (`CapFlags::PTC_V2`, `Client \| Worker \| Admin`, [ADR-0032](../adr/0032-codemode.md)). |
| `0x0332` | `CMD_PTC_CANCEL` | `client/agent -> srxd` | Cancel an active run (`Client \| Worker \| Admin`); returns `bool`. |
| `0x0333` | `CMD_PTC_STATUS` | `client/agent -> srxd` | Query active worker count and resource meters (`Client \| Worker \| Admin`). |
| `0x0334` | `CMD_PTC_WORKER_START` | `srxd -> srx-wasm` | First frame over inherited anonymous worker FD/handle. |
| `0x0335` | `CMD_PTC_WORKER_BATCH_REQ` | `srx-wasm -> srxd` | Yield sequential call, `Promise.all` wave, or `read_cas_span`. |
| `0x0336` | `CMD_PTC_WORKER_BATCH_REP` | `srxd -> srx-wasm` | Return scrubbed inline replies (`<= 48 KiB`) or `PtcCasHandle`. |
| `0x0337` | `CMD_PTC_WORKER_DONE` | `srx-wasm -> srxd` | Return terminal `PtcScriptOutcome`, log buffer, and trace. |
| `0x0338` | `CMD_PTC_WORKER_CANCEL` | `srxd -> srx-wasm` | Signal cooperative cancel before grace timer kill (`<= 1 s`). |
| `0x0339` | `CMD_MCP_SEARCH` | `srx-agent -> srxd` | Query compact `.d.ts` MCP tool stubs for `search_tools`. |
| `0x033A` | `CMD_PTC_WORKER_SUSPEND` | `srxd -> srx-wasm` | Request bounded `postcard` VM checkpoint snapshot (`PTC_V2`). |
| `0x033B` | `CMD_PTC_WORKER_CHECKPOINT` | `srx-wasm -> srxd` | Return VM checkpoint payload (`<= 15 MiB`, `PTC_V2`). |
| `0x033C` | `CMD_PTC_WORKER_RESUME` | `srxd -> srx-wasm` | Restore VM checkpoint payload on `--resume` worker start (`PTC_V2`). |
| `0x033D` | `CMD_PTC_ROLLBACK` | `client/agent -> srxd` | Apply LIFO rollback from `TurnRollbackHandle` (`Client \| Worker \| Admin`). |
| `0x033E` | `CMD_PTC_READ_SPAN` | `client/agent -> srxd` | Read scrubbed slice of a spilled `CAS` slot (`<= 32 KiB`, `Client \| Worker \| Admin`). |

### 5.4 Logseq Outliner and File Graph Wire Contracts ([outliner.md](../design/outliner.md), `FF-229`–`FF-232`)

* **Capability and worker ID:** `CapFlags::OUTLINER_GRAPH_V1 = 1 << 32`; `WORKER_ID_INDEX_BYTES = 0x0194_0000_0000_7000_8000_0000_0000_0008`.
* **Module (`srx_proto::outliner`):** Defines `#[serde(deny_unknown_fields)]` DTOs for graph status, page catalog, backlinks, ref resolution, flat queries, 1–2 hop neighbors, single-file reindex, and hash-guarded patch writes (`OutlinerPatchFileReq`/`Resp`).
* **Dormant worker boundary:** `srxd` dispatches `0x0810..=0x0816` over `Lane::Index` (`INDEX_LANE_PERMITS = 2`) to `LazyIndexWorker` (unspawned until first outliner call; idle TTL eviction) and executes `0x0817` inside `srxd` without linking `srx-editor`.

| Opcode | Name | Direction | Notes |
| :--- | :--- | :--- | :--- |
| `0x0810` | `CMD_GRAPH_STATUS` | `client -> srxd -> srx-index` | Return page/block counts, grammar split, and worker status. |
| `0x0811` | `CMD_GRAPH_PAGE_LIST` | `client -> srxd -> srx-index` | Paginated `vault_id`-partitioned page catalog. |
| `0x0812` | `CMD_GRAPH_BACKLINKS` | `client -> srxd -> srx-index` | Linked backlinks plus lazy FTS5 unlinked mentions (`<= 100`). |
| `0x0813` | `CMD_GRAPH_RESOLVE_REF` | `client -> srxd -> srx-index` | Resolve `[[page]]`, `#tag`, alias, or `((uuid))` transclusion. |
| `0x0814` | `CMD_GRAPH_QUERY` | `client -> srxd -> srx-index` | Execute bounded flat `{{query ...}}` (`<= 2` joins; fail closed on Datalog/`:view`). |
| `0x0815` | `CMD_GRAPH_NEIGHBORS` | `client -> srxd -> srx-index` | Return 1–2 hop neighbor nodes and edges. |
| `0x0816` | `CMD_GRAPH_REINDEX_PATH` | `client -> srxd -> srx-index` | Single-file reindex or removal inside a marked vault. |
| `0x0817` | `CMD_OUTLINER_PATCH_FILE` | `client -> srxd` | Confined `expected_blake3` CAS patch write with `LinearSecretMatcher` auto-save pause. |

### 5.5 Logseq Advanced Parity Extension Wire Contracts ([outliner.md](../design/outliner.md), `FF-237`–`FF-240`)

* **Capability gate:** `CapFlags::OUTLINER_V4_EXT = 1 << 36` gates opcodes `0x0818..=0x081F` inside `INDEX_RANGE_START` (`0x0800..=0x08FF`). Opcodes `0x0820..=0x082F` remain reserved.
* **Lane routing:** `srxd` routes `0x0818..=0x081B` over `Lane::Index` to `LazyIndexWorker` and executes `0x081C..=0x081F` on `Lane::Serial` with `ConfinedDir`, `NativeFs`, `expected_blake3` CAS, and `LinearSecretMatcher`. `srxd` keeps zero `srx-editor` and zero `srx-kit` linkage.

| Opcode | Name | Direction | Notes |
| :--- | :--- | :--- | :--- |
| `0x0818` | `CMD_GRAPH_DATALOG_QUERY` | `client -> srxd -> srx-index` | Stratified `#+BEGIN_QUERY` (`<= 3` strata, `<= 6` joins, depth `<= 8`, `<= 1,000` rows). |
| `0x0819` | `CMD_SRS_DUE_LIST` | `client -> srxd -> srx-index` | Paginated due `#card` queue scoped by `vault_id`. |
| `0x081A` | `CMD_SRS_RECORD_REVIEW` | `client -> srxd -> srx-index` | Apply one integer `SM-2` transition (`again\|hard\|good\|easy`). |
| `0x081B` | `CMD_GRAPH_FORCE_LAYOUT` | `client -> srxd -> srx-index` | Deterministic integer `x_bp`/`y_bp` graph layout (`<= 500` nodes, `<= 2,000` edges). |
| `0x081C` | `CMD_WHITEBOARD_LOAD` | `client -> srxd` | Load `whiteboards/<slug>.srx-board.yaml` with current BLAKE3 digest. |
| `0x081D` | `CMD_WHITEBOARD_PATCH` | `client -> srxd` | CAS and secret-checked whiteboard YAML write (`<= 2 MiB`, `<= 2,000` shapes). |
| `0x081E` | `CMD_PDF_ANNOTATION_LIST` | `client -> srxd` | Read `assets/<stem>.pdf.annot.yaml` sidecar; source PDF stays read-only. |
| `0x081F` | `CMD_PDF_ANNOTATION_UPSERT` | `client -> srxd` | CAS and secret-checked PDF sidecar write (`<= 1 MiB`, `<= 1,000` items). |

### 5.6 PTY Cursor Capability (`PTY-25`)

* **Capability gate:** `CapFlags::PTY_CURSOR_V1 = 1u64 << 45` gates `CMD_SESSION_READ_V2` (`0x0046`). Bits `1 << 41..=44` belong to `ADR-0038`. Bits `1 << 46..=47` belong to `TEAM_SPACES_V1` and `BROWSER_VIEWPORT_V1`. Bit `1 << 48` belongs to `CHAT_STREAM_V1`.
* **Client handshake:** `LocalRpcClient::connect_with_caps` negotiates `session_caps`. Legacy `N-1` to `N-4` peers call `connect` (`client_caps = 0`) and keep `CMD_SESSION_READ` (`0x0043`).
* **Request and response:** `SessionReadV2Req` carries `session_id`, `after_seq`, `expected_generation: Option<u64>`, and `max_bytes: Option<u32>`. `SessionReadV2Resp` returns `generation`, `next_seq`, `oldest_available_seq`, `truncated`, `data_utf8`, `alive`, and `exit_code`.

### 5.7 Desktop Workbench Chat Stream Wire Contracts ([workbench.md](../design/workbench.md))

* **Capability and worker ID:** `CapFlags::CHAT_STREAM_V1 = 1 << 48` (after `BROWSER_VIEWPORT_V1 = 1 << 47`); `WORKER_ID_CHAT_AGENT_BYTES = 0x0194_0000_0000_7000_8000_0000_0000_0009`.
* **Reuse rule:** Reuse `0x0087` (prompt), `0x0089` (interrupt), `0x0094` (auth ref), and `0x00CE` (push subscribe). Add one client opcode (`0x00F3`) and four worker opcodes (`0x0350..=0x0353`).
* **Bounds and error contract:** `TOOL_OUTPUT_CAS_SPILL_BYTES = 4_096`, `CHAT_EVENT_REPLAY_RING_CAP = 256`, and `CHAT_INLINE_PROMPT_MAX_BYTES = 48 * 1024`. `EXT_TAG_TRACE_CTX` stays solely in `RpcEnvelope::ext_bytes`.

| Opcode | Name | Direction | Notes |
| :--- | :--- | :--- | :--- |
| `0x00F3` | `CMD_CHAT_BACKEND_LIST` | `client -> srxd` | Lists loopback models, `keychain://` profiles, and allowlisted `ACP` binaries (`<= 150 ms`, zero HTTP/exec). |

### Deep-Link Ingress and Fast Palette Summon (`0x00F4..=0x00F6`)

* **Capability gate:** `CapFlags::SUMMON_DISPATCH_V1 = 1 << 50` (after `ASSURANCE_V1 = 1 << 49`).
* **Lane isolation:** Routes `0x00F4..=0x00F6` onto bounded `srxd::rpc_lanes::Lane::UiIngress` (`4` permits).
* **Enums:** `LinkActionMode`, `DeepLinkSource`, and `DeepLinkTarget` encode with `kebab-case` JSON and `deny_unknown_fields`.
* **Settlement and presence:** Reuses `CMD_APPROVAL_DECIDE` (`0x0051`) for two-phase `Confirm` settlement and `CMD_EVENTS_SUBSCRIBE` (`0x00CE`) topic `"ui"` for UI presence.

| Opcode | Name | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| `0x00F4` | `CMD_PALETTE_SUMMON` | `client -> srxd` | Wakes the Command Palette and prefills optional query text (`<= 1024` bytes, zero auto-submit). |
| `0x00F5` | `CMD_DEEP_LINK_DISPATCH` | `client -> srxd` | Sends raw external URI (`<= 2048` bytes) and `DeepLinkSource` for daemon re-parse and `Cedar` evaluation. |
| `0x00F6` | `CMD_PALETTE_QUERY` | `client -> srxd` | Returns paginated read-only `PaletteEntry` items (`limit <= 64`, `<= 48 KiB` inline cap). |
| `0x0350` | `CMD_CHAT_WORKER_REGISTER` | `srx-agent -> srxd` | Registers `WORKER_ID_CHAT_AGENT` capabilities and session scope (`Lane::Relay`). |
| `0x0351` | `CMD_CHAT_WORKER_TURN_START` | `srxd -> srx-agent` | Starts one confined turn against `srx-llm`, `srx-proxy`, or `ACP`. |
| `0x0352` | `CMD_CHAT_WORKER_TURN_STOP` | `srxd -> srx-agent` | Interrupts an active turn and reaps child process groups. |
| `0x0353` | `CMD_CHAT_WORKER_EVENT` | `srx-agent -> srxd` | Emits typed `ChatStreamEvent` frames onto the `"chat"` push topic (`Lane::Relay`). |

### 5.8 Live Protocol Surface Projection RPCs (`0x0360..=0x0362`, [ADR-0035](../adr/0035-protocols.md))

* **Capability and bounds:** Uses `CapFlags::PROTOCOL_WAVE1_V1` inside `0x0355..=0x036F`. `srxd` caps entries at `64` A2A tasks, `128` AG-UI events, and `256` LSP diagnostics.
* **Security rule:** `srxd` strips invisible and control characters from every text field. `srxd` clamps every A2A task to `TrustRank::UntrustedExternal`.

| Opcode | Name | Direction | Notes |
| :--- | :--- | :--- | :--- |
| `0x0360` | `CMD_PROTOCOL_SURFACE_GET` | `surface/cli -> srxd` | Returns `ProtocolSurfaceSnapshotResp` for `srx-tui`, `srx-ui`, `srx-web`, `srx-mobile`, `srx`, and `srx-relay`. |
| `0x0361` | `CMD_PROTOCOL_SURFACE_INGEST` | `worker/cli -> srxd` | Accepts `ProtocolSurfaceIngestReq` from `srx-agent` (A2A, AG-UI), `srx-index` (LSP), or `srx`. |
| `0x0362` | `CMD_PROTOCOL_SURFACE_CLEAR_LSP` | `worker/cli -> srxd` | Accepts `ProtocolSurfaceClearLspReq` and removes LSP diagnostics for one URI. |

### 5.9 Antigravity Browser, Media, and Design Mode RPCs (`0x00C6..=0x00CA`, `0x00D8`, `0x00EF..=0x00F0`)

* **Browser bounds:** Reject viewport resize values outside `1..=4096`. Accept only `click`, `type`, `key`, `scroll`, or `pinch` input payloads up to `4096 B` without control or invisible characters.
* **History and kiosk rule:** Accept only `list`, `back`, `forward`, or `reload` actions. Permit read-only `list` on `TvKiosk`; reject mutating actions.
* **Media and design bounds:** Rasterize PDF (`hayro`) and `.svg` (`resvg`) in `srx-webview --mode media`; reject `.svgz` fail-closed. Cap inline PNG previews at `32 KiB`, confine VLQ source-map paths inside the workspace root, and validate `work_mode` plus `browser_tab_muted` on `0x0078..=0x0079`.

| Opcode | Name | Direction | Notes |
| :--- | :--- | :--- | :--- |
| `0x00C6` | `CMD_BROWSER_RESIZE` | `surface/cli -> srxd` | Resizes viewport within `1..=4096` width and height. |
| `0x00C7` | `CMD_BROWSER_INPUT` | `surface/cli -> srxd` | Sends validated `click`, `type`, `key`, `scroll`, or `pinch` input (`<= 4096 B`). |
| `0x00C8` | `CMD_BROWSER_HISTORY` | `surface/cli -> srxd` | Runs `list` (read-only), `back`, `forward`, or `reload`. |
| `0x00C9` | `CMD_BROWSER_CLOSE` | `surface/cli -> srxd` | Closes the active browser session and resets `frame_epoch` to `0`. |
| `0x00CA` | `CMD_MEDIA_STAT_RANGE` | `surface/cli -> srxd` | Returns bounded metadata and byte-range stat (`ACP media/stat`). |
| `0x00D8` | `CMD_MEDIA_RENDER_PREVIEW` | `surface/cli -> srxd` | Renders PDF or `.svg` preview via `srx-webview --mode media` (`ACP media/preview`, `32 KiB` PNG cap). |
| `0x00EF` | `CMD_DESIGN_OVERLAY_STATE` | `surface/cli -> srxd` | Reads or updates `A`, `G`, and `D` overlay state in `srx-design`. |
| `0x00F0` | `CMD_DESIGN_SOURCEMAP_RESOLVE` | `surface/cli -> srxd` | Resolves workspace-confined VLQ source-map coordinates to file and line. |

---

### 5.10 Host Auto-Discovery Wire Contracts (`0x0381..=0x0383`, [autodetect.md](../design/autodetect.md))

* **Capability gate:** `EXT_CAP_HOST_DISCOVERY_V1` equals `"host_discovery_v1"` and `EXT_CAP_HOST_USAGE_ROLLUP_V1` equals `"host_usage_rollup_v1"` inside `EXT_TAG_CAP_EXT_V2` (`0x0009`). `CapFlags` bits `52..=63` stay free per `ADR-0040`.
* **Lane and codec:** `srxd` routes `0x0381`, `0x0382`, and `0x0383` to `Lane::Quota` with `serde_json` (`#[serde(deny_unknown_fields)]`). Legacy clients without these tokens skip the RPCs.
* **Precedence enum:** `EffectiveConfigSource` (`0..=5`) orders `BuiltIn < HostDetected < UserGlobal < TrustedRepoHead < Cli < OrgMdm`. It stays separate from frozen `ConfigLayer` (`0..=4`).
* **Event topic:** `srxd` publishes `HOST_DISCOVERY_EVENT_TOPIC` (`"host_discovery.updated"`) with `{ discovery_epoch, probe_stage }` when Phase 1A or Phase 1B ends.
* **Rollup topic and diagnostics (`v1.2`):** `srxd` publishes `HOST_USAGE_ROLLUP_EVENT_TOPIC` (`"host_usage_rollup.updated"`) with `HostUsageRollupEventPayload` (`enabled`, `rollup_epoch`, `files_tracked`, `provider_count`).
  `HostUsageRollupResp::diagnostics()` projects `HostUsageRollupDiagnostics` (`#[serde(deny_unknown_fields)]`) for `srx doctor --json` without edits to `HostDiscoveryDiagnostics` or `DoctorReport`.

| Opcode | Name | Direction | Notes |
| :--- | :--- | :--- | :--- |
| `0x0381` | `CMD_HOST_DISCOVERY_STATUS` | `surface/cli -> srxd` | Returns `HostDiscoveryStatusResp` (`<= 64` accounts, `<= 128` path entries, `<= 16` proxy hints). |
| `0x0382` | `CMD_CONFIG_EXPLAIN` | `surface/cli -> srxd` | Returns `ConfigExplainResp` with redacted values and `EffectiveConfigSource` tags (`<= 64` keys). |
| `0x0383` | `CMD_HOST_USAGE_ROLLUP` | `surface/cli -> srxd` | Returns opt-in `HostUsageRollupResp` (`UsageAccuracy::Estimated`, `<= 8` providers, `<= 64` models). |

---

### Release Trust Bundle Contracts (`ADR-0043`)

`crates/srx-proto/src/hub.rs` defines `#![no_std]` wire contracts for OS release verification:

* `ReleaseTargetMetadata`: `schema_version` (`1`), `channel`, `semver`, `target`, optional `min_allowed_semver`, `native_sig_kind` (`apple_notarized`, `windows_authenticode`, or `linux_tuf_sigstore`), `allowed_ssh_key_sha256s` (`1..=16` lowercase 64-hex digests), and optional `rollout_cohorts` (`0..=16` `RolloutCohortRule` entries with `cohort`, `rollout_percent`, and `not_before_utc_secs`).
* `HubTargetDigest::release`: optional `ReleaseTargetMetadata` (`#[serde(default, skip_serializing_if = "Option::is_none")]`). Hub catalog snapshots leave it unset for `deny_unknown_fields` compatibility.
* `ReleaseTrustBundle`: wraps `StaticHubSnapshot`, `root_chain: Vec<HubDsseEnvelope>` (`<= 16` sequential `v -> v+1` root-rotation links), and optional `pqc: Option<ReleasePqcEnvelope>`.
* `ReleasePqcAlgorithm`: `ml_dsa65` (`1,952 B` pk, `3,309 B` sig, cost `1`) and `slh_dsa_shake192s` (`48 B` pk, `16,224 B` sig, cost `4`).
* `ReleasePqcTrustAnchor`: `schema_version` (`1`), `root_version`, disjoint `root_key_ids` and `targets_key_ids` with thresholds, and `keys` (`1..=32` `ReleasePqcPublicKey` entries).
* `ReleasePqcEnvelope`: `schema_version` (`1`), `root_signatures`, and `targets_signatures` (`<= 8` `ReleasePqcSignature` entries per role, `<= 16` ops and default `16` CPU cost units per bundle).

---

### Workflow Parity Contracts (`ADR-0044`)

`CapFlags::WORKFLOW_PARITY_V1 = 1 << 51` gates opcodes `0x0140..=0x0146`:

| Opcode | Constant | Lane | Purpose |
| :--- | :--- | :--- | :--- |
| `0x0140` | `CMD_DAEMON_DRAIN_RELOAD` | `Lane::Control` | Single-flight drain and reload check (`deadline_ms` `50..=5000`). |
| `0x0141` | `CMD_WAKEUP_UPSERT` | `Lane::Serial` | Create or update a `wakeup_rules` entry (`file_digest` or `task_state`). |
| `0x0142` | `CMD_WAKEUP_LIST` | `Lane::Serial` | List wakeup rules for one workspace. |
| `0x0143` | `CMD_WAKEUP_DELETE` | `Lane::Serial` | Delete one wakeup rule (logs `BreakerEvent` if paused). |
| `0x0144` | `CMD_WAKEUP_EXPLAIN` | `Lane::Serial` | Read last decision, `pass_count`, and UTC hour fire count. |
| `0x0145` | `CMD_AUTOPILOT_EXPLAIN` | `Lane::Serial` | Read cron timezone, schedule watermark, and `Draft`-only status. |
| `0x0146` | `CMD_ENV_CONTROL` | `Lane::Serial` | Approve, start, stop, or list `.srx/tasks.toml` environments. |

* `TaskUpdateReq` and `WorkerDoneReq` accept optional `expected_step_seq`, `expected_step`, and `expected_state_blake3` fields.
* `SWARM_TRACE_KNOWN_TAGS` includes `EXT_TAG_TRACE_CTX` (`0x0001`).

### Edge Ingress and External Automation Contracts ([ADR-0046](../adr/0046-ingress.md))

`EXT_CAP_EDGE_INGRESS_V1` (`"edge_ingress_v1"`) negotiates inside `EXT_TAG_CAP_EXT_V2` (`0x0009`). It uses zero new `CapFlags` bits. It reserves opcodes `0x0148..=0x0151`:

| Opcode | Constant | Lane | Request / Response | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `0x0148` | `CMD_GRANT_MINT` | `Lane::Serial` | `GrantMintReq` / `ScheduledGrantDto` | `BIOMETRIC_REQUIRED`, `INVALID_GRANT_BOUNDS`, `UNTRUSTED_HEAD` |
| `0x0149` | `CMD_GRANT_LIST` | `Lane::Serial` | `GrantListReq` / `Vec<ScheduledGrantDto>` | `NOT_FOUND` |
| `0x014A` | `CMD_GRANT_REVOKE` | `Lane::Serial` | `GrantRevokeReq` / `EmptyOk` | `NOT_FOUND`, `ALREADY_REVOKED` |
| `0x014B` | `CMD_GRANT_EXPLAIN` | `Lane::Serial` | `GrantExplainReq` / `GrantExplainDto` | `NOT_FOUND` |
| `0x014C` | `CMD_EDGE_ENDPOINT_UPSERT` | `Lane::Serial` | `EdgeEndpointUpsertReq` / `EdgeEndpointDto` | `INVALID_AUTH_SCHEME`, `INVALID_RULE` |
| `0x014D` | `CMD_EDGE_ENDPOINT_LIST` | `Lane::Serial` | `EdgeEndpointListReq` / `Vec<EdgeEndpointDto>` | `NOT_FOUND` |
| `0x014E` | `CMD_EDGE_ENDPOINT_DELETE` | `Lane::Serial` | `EdgeEndpointDeleteReq` / `EmptyOk` | `NOT_FOUND` |
| `0x014F` | `CMD_CLI_CATALOG_STATUS` | `Lane::Serial` | `CliCatalogStatusReq` / `Vec<CliCatalogEntryDto>` | `AIRGAP_BLOCKED`, `WITNESS_AGE_HOLD` |
| `0x0150` | `CMD_GRANT_RESERVE` | `Lane::Serial` | `GrantReserveReq` / `GrantReserveResp` | `GRANT_DENIED`, `BUDGET_EXHAUSTED`, `GRANT_REVOKED` |
| `0x0151` | `CMD_GRANT_SETTLE` | `Lane::Serial` | `GrantSettleReq` / `EmptyOk` | `NOT_FOUND`, `ALREADY_SETTLED` |

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`RFC 9000`](https://www.rfc-editor.org/rfc/rfc9000) | `adopt` | [transport](../research/transport.md) | QUIC defines multiplexed, encrypted, loss-tolerant stream framing on UDP. |
| [`RFC 9114`](https://www.rfc-editor.org/rfc/rfc9114) | `adopt` | [transport](../research/transport.md) | HTTP/3 specifies control and request framing over QUIC streams. |
| [`RFC 9001`](https://www.rfc-editor.org/rfc/rfc9001) | `adopt` | [transport](../research/transport.md) | TLS 1.3 handshake binding protects transport encryption and peer identity. |
| [`RFC 9221`](https://www.rfc-editor.org/rfc/rfc9221) | `adopt` | [transport](../research/transport.md) | Unreliable datagrams carry low-latency ephemeral updates without head-of-line blocking. |
| [`2309.16395v1`](https://arxiv.org/abs/2309.16395v1) | `counterpoint` | [transport](../research/transport.md) | User-space QUIC 10G variance motivates UDP buffer tuning and TCP/TLS fallback. |
| [`2203.11977v1`](https://arxiv.org/abs/2203.11977v1) | `counterpoint` | [transport](../research/transport.md) | Middlebox fallback stalls motivate explicit block-versus-congestion timeout classification. |
| [`10.23919/cnsm67658.2025.11297480`](https://doi.org/10.23919/cnsm67658.2025.11297480) | `threat` | [transport](../research/transport.md) | Peers manipulate QUIC congestion parameters to starve links; enforce server-side fair quotas in `srx-relay`. |
| [`10.3390/electronics15153250`](https://doi.org/10.3390/electronics15153250) | `counterpoint` | [transport](../research/transport.md) | Unbounded hybrid PQC negotiation enables DoS amplification; pin approved suites and rate-limit handshakes in `srx-relay`. |
| [`10.1145/3786293`](https://doi.org/10.1145/3786293) | `validate` | [transport](../research/transport.md) | UniProxy pools concurrent streams over multipath links for 12.9% to 17.5% higher throughput in `srx-relay`. |
| [`10.1145/3777912.3839803`](https://doi.org/10.1145/3777912.3839803) | `baseline` | [transport](../research/transport.md) | Five-year scans across 22 QUIC libraries set a parameter-interop baseline for explicit `srx-relay` defaults. |
| [`10.1145/3822163.3827938`](https://doi.org/10.1145/3822163.3827938) | `adopt` | [transport](../research/transport.md) | Cooperative MASQUE uses HTTP/3 `u` and `i` priority hints to separate interactive frames from bulk sync in `srx-relay`. |
| [`10.1109/eurosp68448.2026.00094`](https://doi.org/10.1109/eurosp68448.2026.00094) | `threat` | [transport](../research/transport.md) | Classifiers identify encrypted DNS at 77% to 100% accuracy; support padded or onion-routed resolver profiles in `srx-proto`. |
| [`10.1145/3808664`](https://doi.org/10.1145/3808664) | `counterpoint` | [transport](../research/transport.md) | Encrypted protocols confuse wireless loss with congestion; budget loss-recovery tail latency inside `srx-proto` relay profiles. |
| [`10.3390/fi18100502`](https://doi.org/10.3390/fi18100502) | `validate` | [transport](../research/transport.md) | ILNP locator rewrite cuts location correlation without VPN overhead; validate decoupled node IDs in `srx-proto`. |
| [`10.1016/j.comnet.2026.112722`](https://doi.org/10.1016/j.comnet.2026.112722) | `baseline` | [transport](../research/transport.md) | HTTP/3 tail latency rises beside bulk TCP uploads on SOHO links; measure mixed-queue tails in `srx-relay`. |
| [`10.23919/srdscps00116.2026.00017`](https://doi.org/10.23919/srdscps00116.2026.00017) | `threat` | [transport](../research/transport.md) | HTTP/3-to-HTTP/1.1 QPACK translation hits 350x DoS amplification; cap decoded headers and buffer requests in `srx-relay`. |
| [`10.1016/j.comnet.2025.111957`](https://doi.org/10.1016/j.comnet.2025.111957) | `counterpoint` | [transport](../research/transport.md) | Hybrid PQC handshakes add latency and size overhead; keep `X25519MLKEM768` opt-in by budget in `srx-proto`. |
| [`10.1145/3822163.3827933`](https://doi.org/10.1145/3822163.3827933) | `adopt` | [transport](../research/transport.md) | cTAPS abstracts QUIC, TCP, and UDP with dynamic fallback; adopt property-based selection traits in `srx-relay`. |
| [`10.1145/3805646`](https://doi.org/10.1145/3805646) | `validate` | [transport](../research/transport.md) | PEMI lifts QUIC goodput up to 2.5x and cuts median jitter 45–70%; track loss-recovery tails in `srx-relay`. |
| [`10.1145/3730985`](https://doi.org/10.1145/3730985) | `baseline` | [transport](../research/transport.md) | QUIC Steps compares default burst pacing across quiche, picoquic, and ngtcp2; baseline `srx-relay` IPGs. |
| [`10.23919/tma66427.2025.11097014`](https://doi.org/10.23919/tma66427.2025.11097014) | `threat` | [transport](../research/transport.md) | About 20% of scanned IPv4 QUIC servers violate 3x limits; enforce strict handshake byte caps in `srx-relay`. |
| [`10.1145/3808660`](https://doi.org/10.1145/3808660) | `counterpoint` | [transport](../research/transport.md) | AdvNet exposes hidden kernel transport flaws under rare links; stress-test `srx-relay` fallbacks adversarially. |
| [`10.1145/3789240.3829143`](https://doi.org/10.1145/3789240.3829143) | `adopt` | [transport](../research/transport.md) | Aether reads local driver-buffer queues for early uplink control; track socket queues inside `srx-relay`. |
| [`10.56553/popets-2026-0014`](https://doi.org/10.56553/popets-2026-0014) | `validate` | [transport](../research/transport.md) | QUICstep validates broad ISP migration support; test native QUIC connection migration in `srx-relay`. |
| [`10.1145/3793537`](https://doi.org/10.1145/3793537) | `baseline` | [transport](../research/transport.md) | BBRv3 survey tracks evolution and RTT fairness limits; baseline `srx-relay` QUIC profiles on CUBIC and BBRv3. |
| [`10.3390/math14142555`](https://doi.org/10.3390/math14142555) | `threat` | [transport](../research/transport.md) | PQ DNSSEC signatures breach 1232 B UDP and amplify KeyTrap DoS; bound MTU and validation cost in `srx-relay`. |
| [`10.1109/noms69089.2026.11668379`](https://doi.org/10.1109/noms69089.2026.11668379) | `counterpoint` | [transport](../research/transport.md) | OS GSO/GRO offloads match DPDK QUIC gains without dedicated NICs; avoid kernel bypass inside `srx-relay`. |
| [`10.1145/3822163.3827925`](https://doi.org/10.1145/3822163.3827925) | `adopt` | [transport](../research/transport.md) | Token-queue MPQUIC cuts median stream time by 138 ms; decouple `srx-proto` policy from packet loops. |
| [`10.1145/3822163.3827919`](https://doi.org/10.1145/3822163.3827919) | `validate` | [transport](../research/transport.md) | Unified QUIC multiplexing cuts WebRTC media latency; share one controller across `srx-proto` streams. |
| [`10.1145/3822163.3827920`](https://doi.org/10.1145/3822163.3827920) | `baseline` | [transport](../research/transport.md) | `RESET_STREAM_AT` preserves keyframes and bounds stalls; keep reliable prefix offsets in `srx-proto`. |
| [`10.1007/s10207-026-01258-6`](https://doi.org/10.1007/s10207-026-01258-6) | `threat` | [transport](../research/transport.md) | HTTP/3 QUIC streams permit TOCTOU races near N=100; enforce idempotency keys in `srx-proto` RPCs. |
| [`10.1109/wisee68101.2026.11806453`](https://doi.org/10.1109/wisee68101.2026.11806453) | `counterpoint` | [transport](../research/transport.md) | Standard QUIC CCAs fail on intermittent links; fall back to DTN queuing in `srx-proto`. |
| [`10.1109/access.2026.3688324`](https://doi.org/10.1109/access.2026.3688324) | `adopt` | [transport](../research/transport.md) | Value-aware QUIC prioritizes critical frames; tag `srx-proto` control frames above telemetry traffic. |
