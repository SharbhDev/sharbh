# Normative Specification: Agent Loop, LLM Router, Index, Dream, and Debug

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9
* **Owned Crates:** `srx-agent`, `srx-llm`, `srx-index`, `srx-index-sys`, `srx-onnx`, `srx-dream`, `srx-debug`, `srx-bots`
* **Frozen ADRs:** [ADR-0003](../adr/0003-search.md), [ADR-0006](../adr/0006-transport.md), [ADR-0007](../adr/0007-sandbox.md), [ADR-0011](../adr/0011-inference.md)
* **Cross-References:** [Proto Spec](./proto.md) | [Kernel Spec](./kernel.md) | [Sandbox Spec](./sandbox.md) | [Verify Spec](./verify.md) | [ADR Index](../adr/README.md) | [Token Optimization](../features/tokens.md) | [Auth Rotation](../features/auth.md) | [Compute Fabric](../features/compute.md) | [Frontier Parity](../features/frontier.md) | [Sensible Defaults](../features/defaults.md) | [Security Gate](../features/security.md) | [Orchestration](../features/orchestration.md) | [Sharbh Concept Brief](../design/sharbh.md) | [`opencode-ai` Dossier](../dossiers/opencode-ai/README.md) | [OpenCode Dossier](../dossiers/opencode/README.md) | [`rmcp` Dossier](../dossiers/rmcp/README.md) | [ACP Dossier](../dossiers/acp/README.md) | [`adebench` Dossier](../dossiers/adebench-memory/README.md) | [Command Code Dossier](../dossiers/command-code/README.md) | [Zed Delta Dossier](../dossiers/zed-delta/README.md) | [Constrained Decoding Research](../research/decoding.md) | [Memory Research](../research/memory.md) | [Workspace Rules](../AGENTS.md)
* **Planned, not in `Cargo.lock`:** `mistralrs`, `mistralrs-core`, `ort`, `sqlite-vec`.
* **Excluded, not in `Cargo.lock`:** `fastembed-rs`, `opencode-ai`, `rmcp`, `sherpa-onnx`.

This document defines normative contracts for eight pure-Rust worker crates inside Sharbh. All crates target Rust Edition `2024`, Cargo resolver `3`, stable `1.100.x`, and rolling MSRV `1.92.0+`.

---

## 1. Architecture and Boundaries

### 1.1 Declared Technical Names (`TN`)

This specification declares these Technical Names:

* `AgentPolicyGate`: Single-hop `Cedar` authorization boundary (zero `OPA`/`Z3` inside `srx-policy`).
* `Auto-Wiki`: Git-backed repository documentation stored under `refs/sharbh/wiki/<branch-slug>`.
* `CAS`: Local content-addressable storage for lossless raw payload recovery.
* `Codemap`: Interactive `SCIP` and `Tree-sitter` dependency graph for a repository.
* `DeclassificationReceipt`: Signed record that authorizes taint-scoped data release.
* `HashAnchoredEdit`: Line mutation checked against a short content hash before write.
* `Lead-Worker`: Dual-model route that pairs a frontier planner with a fast executor.
* `LlmTransport`: First-party trait that isolates the `srx-llm` wire codecs.
* `PtcRuntime`: `v0.1.0` `0G` pure-Rust `srx-ptc` (`PtcVmRunner`) inside a disposable `srx-wasm` worker called over `srx-proto::ptc` binary `postcard` IPC ([ADR-0029](../adr/0029-ptc.md), `psychoscript` cut).
* `QuarantineState`: Account health state inside the credential rotation machine.
* `ResourceLeaseBroker`: `srxd` service that governs VRAM, RAM, and worker idle budgets.
* `TasteProfile`: Human-editable `.srx/taste.md` file extracted from diff decisions.
* `TrustRank`: Taint integrity level attached to every instruction, memory, and tool value.

### 1.2 Clean-Room and Dependency Rules

All owned crates use the `Apache-2.0` license and obey the workspace allowlist in [Workspace Rules](../AGENTS.md). Allowed licenses are `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense`, `CC0-1.0`, and `Apache-2.0 WITH LLVM-exception`. Add crate-scoped `Unicode-3.0` exceptions with `NOTICE` attribution for transitive data-table crates, scoped `CDLA-Permissive-2.0` (`webpki-roots >= 0.26.11`) for `iroh`/`rustls-platform-verifier`, plus `ring` `[[licenses.clarify]]`.

Implementers copy zero code, zero prompts, and zero verbatim schemas from incompatible, source-available, copyleft, or proprietary repositories (including omo). Core crates set `#![forbid(unsafe_code)]`; narrow FFI leaves (`srx-index-sys`, `srx-onnx`) set `#![deny(unsafe_code)]`.

No crate links `openssl-sys`, `native-tls`, or `aws-lc-rs`. Network clients use `rustls` with `ring` and platform verifier roots.

### 1.2.1 Normative `srx-onnx` Specification (`ort = "=2.0.0-rc.15"`)

* **Status:** Planned. `srx-onnx` has no `ort` dependency. Its `ort-dynamic` feature is empty.
* **Single workspace pin:** `srx-onnx` will hold the sole `ort = "=2.0.0-rc.15"` dependency (`default-features = false`, `load-dynamic`, `api-24`). Drop `fastembed-rs` and `parakeet-rs` to prevent `links = "onnxruntime"` collisions.
* **Direct model execution:** Run `BAAI/bge-small-en-v1.5` INT8 (`enable_cpu_mem_arena(false)`, `<= 120 MB`), `Silero VAD`, `Parakeet TDT 0.6B INT8`, and `Kokoro-82M INT8` directly over `srx-onnx`. Degrade to FTS5 when embedding weights are absent.
* **Integrity check:** Ignore untrusted `ORT_DYLIB_PATH`; verify SHA-256 of `libonnxruntime` and companion `.onnx.data` files via `O_NOFOLLOW` descriptor before load.

### 1.3 Crate Ownership and Idle Budgets

| Crate | Primary Role | Idle RSS Budget | Lazy Spawn Rule | Primary Backend |
| :--- | :--- | :--- | :--- | :--- |
| `srx-agent` | Agent loop, prompt budget, `CAS` pipeline, `MCP` and `ACP` adapters | `<40 MB` | Start on first session turn | First-party Rust + `srx-mcp` + `ACP v2` |
| `srx-llm` | Unified transport, account pool, fallback ladder, local engines | `<25 MiB` + VRAM lease | Start on first model call | Phase 1 `Interop` (`hyper 1.x`); Phase 2 `srx-llm-local` (`candle-core`, `candle-nn`, `gqa.rs`, `kv.rs`, `llguidance`) |
| `srx-index` | Hybrid search, `Codemap`, `Auto-Wiki`, LRU LSP pool | `<30 MB` (LSP separate) | Start on first search or symbol query | Bundled SQLite FTS5 + `sqlite-vec` + `Tree-sitter` + `SCIP` |
| `srx-dream` | Sleep-time consolidation and `.srx/taste.md` extraction | `0 MB` idle (`Batch`) | Start only when host is idle | First-party Rust over `srx-index` and `srx-vcs` |
| `srx-debug` | `DAP` temporary probes and hypothesis verification | `0 MB` idle | Start on explicit debug request | First-party Rust over `DAP` adapter |

LSP child processes stay outside the `<30 MB` `srx-index` manager budget. `srx-index` enforces an LRU LSP memory pool capped between `400 MB` and `2 GB` (user configurable).

```mermaid
flowchart TD
    UI["Clients: srx, srx-tui, srx-ui, srx-web, srx-mobile (Universal and TV)"] -->|"srx-proto postcard"| Daemon["srxd Control Plane (srx-kernel.db)"]
    Daemon --> Agent["srx-agent (under 40 MB idle)"]
    Daemon --> Llm["srx-llm (under 25 MiB + VRAM lease)"]
    Daemon --> Index["srx-index (under 30 MB idle)"]
    Daemon --> Dream["srx-dream (Batch priority)"]
    Daemon --> Debug["srx-debug (DAP probes)"]
    Agent -->|"LlmTransport RPC"| Llm
    Agent -->|"SearchIndex RPC"| Index
    Agent -->|"srx-proto::ptc postcard (0x0330..=0x0339)"| Wasm["srx-wasm (0G pure-Rust srx-ptc)"]
    Agent -->|"srx-mcp"| Gate["AgentPolicyGate (Cedar)"]
    Gate --> Sandbox["srx-sandbox (Landlock / Seatbelt / microVM)"]
    Llm -->|".no_auth() local CA"| Proxy["Host Credential Proxy (OS Keyring)"]
    Proxy --> Cloud["39 Offline Catalog Providers"]
    Llm --> Local["candle gqa.rs + kv.rs + llguidance / llama-server / mlx-lm"]
    Index --> Sqlite["srx-index.db (FTS5 + sqlite-vec)"]
    Index --> Refs["Git refs/sharbh/wiki/branch-slug"]
    Dream --> Index
    Dream --> Taste[".srx/taste.md (TrustRank tagged)"]
    Debug --> Dap["Worktree DAP Target"]
    Agent --> Audit["srx-audit.db (append-only)"]
    Llm --> Audit
    Debug --> Audit
```

### 1.4 `srx-agent` Execution Model

`srx-agent` runs a first-party pure-Rust event-sourced loop. It replaces external JavaScript or Python agent frameworks.

Each turn reads durable state from `session_inbox` and projected session history tables before it calls `srx-llm`. Turn admission supports two modes:

* **`steer`:** Interrupt the active turn between safe tool boundaries and inject fresh operator input.
* **`queue`:** Append the message behind the active turn and execute it after completion.

`srx-agent` broadcasts turn deltas through single-encode SSE fan-out. Every connected client shares one serialized JSON frame per event sequence number.

Session navigation uses three native commands:

* **`/tree`:** Return the directed session node graph with parent IDs, step digests, and active branch markers.
* **`/fork [node_id]`:** Create a copy-on-write session branch anchored at the selected node ID and `ChangeId`.
* **`/btw <question>`:** Run one ephemeral side query with `cacheRetention: "none"` and zero mutation to the main transcript.

The minimal system prompt stays under `1,000` tokens (`PromptBudget::Minimal`, informed by `microsoft/freehand`). At startup, `srx-agent` caps inline Zone 0 `SKILL.md` stubs at `<= 8` stubs (`<= 600` tokens total). Overflow routes through lazy `skill_search`. It expands full skill bodies and `CAS`-pinned scripts only after explicit trigger and `Cedar` `ExecCommand`.

Unchanged instruction documents sync through SHA-256 `instruction_blob` deltas. `srx-agent` skips resends whenever the session `instruction_state` matches the blob digest.

```mermaid
flowchart LR
    Raw["Raw Tool Output or Prompt"] --> S1["Stage 1: Prefix Cache Stabilizer"]
    S1 --> S2["Stage 2: PTY Filter (OSC 133)"]
    S2 --> S3["Stage 3: JSON and AST Compactor"]
    S3 --> S4["Stage 4: FTS5 Virtualizer"]
    S4 --> S5["Stage 5: Lossless CAS Write"]
    S5 --> S6["Stage 6: Minimal Prompt and STE-100 Gate"]
    S6 --> Loop["srx-agent Turn Planner"]
    S5 -->|"read_cas_span(hash, offset, len)"| Loop
```

Six-stage lossless compression operates as follows:

1. **Stage 1 (Prefix Cache Stabilizer):** Move volatile timestamps, turn IDs, and ephemeral headers into the prompt tail.
2. **Stage 2 (PTY Filter):** Strip ANSI bars and passing chatter inside `srx-pty` `OSC 133` blocks in under `10 ms` per `1 MB`.
3. **Stage 3 (JSON and AST Compactor):** Collapse repeated JSON keys and emit `Tree-sitter` skeletons that retain `SAFETY:` and `INVARIANT:` comments.
4. **Stage 4 (FTS5 Virtualizer):** Index tool outputs above the byte threshold into `srx-index.db` and return BM25 snippets.
5. **Stage 5 (Lossless `CAS` Write):** Persist full raw bytes in local `CAS` and expose `read_cas_span(hash, offset, len)` for exact retrieval.
6. **Stage 6 (Minimal Prompt and STE-100 Gate):** Enforce `<1k`-token prompts, `50–100`-token stubs, SHA-256 deltas, `llguidance` schemas, and ASD-STE100 Issue 9 prose for human outputs.

Background compaction runs with `cacheRetention: "none"` at a `60k`-token lead before context saturation. Transient compaction calls never create, overwrite, or evict provider KV-cache entries.

Before compaction executes, `srx-agent` invokes the deterministic `PreCompress` hook (`U-06`). That hook snapshots invariants and open task state into `srx-kernel.db`. A provider-ceiling guard clamps the compaction trigger below `HTTP 400` context limits. An anti-spiral breaker caps repeated compactions per turn.

Browser tools persist full DOM and accessibility trees inside `CAS` (`W-07`). The tool returns a compact `BrowserSnapshotRef` and element-reference diff below `1,500` tokens instead of an inline `14K`-token dump.

`srx-agent` loads repository rules from `AGENTS.md` and `.srx/rules/*.md` at committed Git `HEAD` (`TrustedRepoHead`, `U-02`). Every rule enters with `TrustRank::RepoUnverified` and one of four `RuleApplyMode` values. Path-glob rules isolate frontend rules from backend edits and prevent privilege escalation.

File mutations default to `HashAnchoredEdit`. Each target line includes a short content hash computed over trimmed normalized bytes. `srx-agent` rejects stale edits before disk write and returns fresh line anchors. Fallback parsers support `diff`, `diff-fenced`, `udiff`, `whole`, and `apply_patch`.

Cross-agent discovery scans `.srx/agents`, `.claude/agents`, `.codex/agents`, and `.cursor/agents`. Every discovered profile enters with explicit `TrustRank` metadata and read-only default capabilities. External definitions cannot widen sandbox tiers, egress tiers, or tool allowlists.

`srx-agent` isolates the Model Context Protocol behind the clean-room `srx-mcp` crate boundary ([ADR-0035](../adr/0035-protocols.md)). It enforces per-mode and per-session `McpScopePolicy` allowlists, lazy `mcp_search` lookup, and `prompts/list` plus `resources/read` alongside `tools/call` (`U-05`). Every MCP call crosses `AgentPolicyGate`. It exposes outbound UI events through `ACP v2` (`Apache-2.0`), with stable `v1` session calls separated from `v2` background-subagent draft types. External CLI agents invoked over `ACP` act strictly as optional `Interop` BYO-subscription escape hatches.

`srx-ptc` (`PtcVmRunner`) runs inside a disposable `srx-wasm` worker process under 3-OS `srx-jail`, never in-process inside `srx-agent` ([ADR-0029](../adr/0029-ptc.md)). `srx-agent` invokes `srxd` over `srx-proto::ptc` binary `postcard` frames (`0x0330`, `0x0332`, `0x0333`, `0x0339`) and wraps outputs in `ToolOutputEnvelope` (`4 KiB` inline cap + `CAS` spill). `LoopThrashGuard` falls back to direct core tools after `2` consecutive syntax/static/unknown-tool errors. Read-only workspace tools delegate to `srx_sys::workspace_ro`. See [sandbox.md](./sandbox.md) for fuel, heap, and step caps.

### 1.5 `srx-llm` Execution Model

`srx-llm` owns every `LlmTransport` codec per [ADR-0035](../adr/0035-protocols.md). It does not depend on `opencode-ai`, which [ADR-0006](../adr/0006-transport.md) named first. It enables only requested provider features from the 39-provider offline catalog (`verda` added).

`srx-llm` invokes `.no_auth()` on every remote transport client. Traffic routes solely through the host scoped credential-injecting reverse proxy (or opt-in local-CA mode). Worker processes never call `.from_env()` for provider secrets.

Account pools reside in the OS keyring (macOS Keychain or Linux Secret Service). `srx-kernel.db` stores opaque account handles only. Default rotation uses `sticky-cache` to pin each session prefix hash to one healthy account. Additional strategies are `fill-first`, `weighted-tier`, and `least-loaded`.

```mermaid
flowchart LR
    Active["Active (healthy quota)"] -->|"HTTP 429 or 529"| Cooldown["Cooldown (Retry-After + jitter)"]
    Active -->|"HTTP 401 or 403"| AuthExpired["AuthExpired (single-flight refresh)"]
    Active -->|"HTTP 402 or billing cap"| Quarantined["Quarantined (manual reset required)"]
    Cooldown -->|"timer elapsed"| Active
    Cooldown -->|"3 consecutive faults"| Quarantined
    AuthExpired -->|"refresh success"| Active
    AuthExpired -->|"refresh failure"| Quarantined
    Quarantined -->|"operator srx auth reset"| Active
```

Intent fallback ladders map task intents onto ordered model lists:

* **`Quick`:** Fast low-cost remote or quantized local model for routing, triage, and short edits.
* **`Standard`:** Balanced coding model for routine implementation loops.
* **`Deep`:** High-capacity frontier model for architecture and multi-file root-cause work.
* **`Verify`:** Distinct model family from the author model for cold review and critique.
* **`EditPredict`:** Low-latency local inline edit predictions (`<=2K` context, `3B–4B Q4` default) with `<=50 ms` cancel.
* **`Local-Private`:** Zero-egress local engine forced automatically under `EgressTier::AirgapLocal` and forbidden from cloud escalation under every tier.

Phase 1 runs `Interop` local engines (`llama-server`, `Ollama`, `mlx-lm`, `lm-studio`, `mistral-rs`, `vllm`, `SGLang`, `oMLX`, `vllm-mlx`, `Docker Model Runner`, `KTransformers`, `RamaLama`, and `ik_llama.cpp`) behind `HyperLocalClient` (`hyper 1.x` over TCP or `TokioIo` UDS). Phase 2 gates the optional `srx-llm-local` `[[bin]]` (`candle-core 0.11.1`, `candle-nn 0.11.1`, first-party `gqa.rs`/`kv.rs`, `tokenizers`, and `llguidance` behind `--features local-infer`, separate `target/local-infer`) on 16 GiB parity gates against `llama-server` (and `mlx-lm` on Apple Silicon). Published `mistralrs-core 0.8.1` requires `hf-hub` and `reqwest`, so Sharbh excludes embedded linkage while it supports external `mistralrs serve` over loopback `Interop` per [ADR-0011](../adr/0011-inference.md). Speculative draft-conditioned decoding follows research in [`2603.03305v2`](https://arxiv.org/abs/2603.03305v2).

`LlmTransport::stream()` returns an incremental `mpsc` receiver of `Result<StreamChunk, LlmError>` with `CancelToken` and delivers final `LlmUsage` on the terminal chunk. On capability, grammar, or verification stalls in `InternetRelay`, `CloudEscalationCard` gates escalation on `LinearSecretMatcher` and a signed `DeclassificationReceipt`. User configuration uses `schema_version = 1` under `[llm]` (`engine`, `standard_profile`, `weight_cache_quota_gib`, `llama_server_path`, `kv_quant`).

`Lead-Worker` routing assigns planning and final critique to a `Deep` lead model and bulk implementation steps to a `Quick` or `Standard` worker model. `Fusion` mode fans out identical high-stakes prompts across distinct model families and reconciles candidates through `Verify` criteria.

`Zeta2`-class local multi-line edit prediction runs on local open-weight models inside `srx-llm`. It reads a bounded cursor window, emits structured hunk diffs via `llguidance`, and cancels immediately on new keystrokes.

`srx-llm` bundles a pinned `models.dev` (`MIT`) offline catalog snapshot. That catalog supplies context windows, modality flags, and token pricing to the 5 SQLite breakers without outbound metadata fetches.

`ResourceLeaseBroker` manages GPU VRAM and Apple unified memory leases. Under memory pressure or idle expiry, `srxd` sends a cooperative unload request and waits `2 s` for soft unload acknowledgment before forced process stop and reap (`<=5 s`).

### 1.6 `srx-index` Execution Model

`srx-index` owns the rebuildable SQLite database `srx-index.db` per [ADR-0003](../adr/0003-search.md). It fuses SQLite FTS5 BM25 scores and `sqlite-vec` vector ranks via Reciprocal Rank Fusion (`k=60`).

It stores zero `unsafe mmap` regions. This eliminates `SIGBUS` crashes when external processes truncate or remove index files. Large enterprise mirrors may invoke optional external `Zoekt` (`Interop`).

Merkle SHA-256 directory hashes skip unchanged subtrees on branch switches and watcher ticks. `Tree-sitter` and `SCIP` emitters construct interactive `Codemap` dependency graphs weighted by call-graph PageRank.

`Auto-Wiki` generates deterministic Markdown pages backed by Git refs under `refs/sharbh/wiki/<branch-slug>`. Every generated symbol link binds to a `ChangeId` and `SCIP` symbol ID.

The embed stage is planned. `srx-index` will run `BAAI/bge-small-en-v1.5` (`MIT`, 384 dimensions) directly over the single workspace `srx-onnx` pin (`ort = "=2.0.0-rc.15"`, `default-features = false`, `api-24`, `load-dynamic`). Models load from an operator-owned `0700` offline cache directory verified with `O_NOFOLLOW` SHA-256. Ignore untrusted `ORT_DYLIB_PATH`. Do not use `fastembed-rs`, `parakeet-rs`, or `sherpa-onnx`. `srx-voice` (`v0.4.0`) executes audio models over the same `srx-onnx` boundary.

### `v0.1.0` BYO CLI Interop, `FencedSessionPivot`, and `v0.2.0` `srx-bots`

* **Three-tier execution (`ByoExecutionTier`):** Native `srx-agent` leads under `NativeCedar`. API-key external CLIs run under `ByoProxyInjected` (ephemeral nonce + loopback `*_BASE_URL` -> `ScopedReverseProxy`, badged `ToolGate: OsSandboxOnly`). OAuth CLIs require explicit per-session `ByoOAuthEscrow`.
* **`FencedSessionPivot`:** Native `srx-agent` pairs an event-sourced Chat-UI with live attachable `srx-pty` tool panes. BYO CLIs run structured `stream-json` or `ACP v2` streams in Chat-UI, capture `provider_session_id`, and pivot at turn boundaries (`CMD_FENCED_WRITE` idle fence) to interactive `srx-pty --resume <id>`.
* **Issue trackers (`IssueTrackerProvider`):** `v0.1.0` ships full GitHub integration plus read-only Linear and Jira views tagged `TrustRank::UntrustedExternal` (PAT in OS keyring -> `ScopedReverseProxy`).
* **Self-hosted bots (`srx-bots`, `v0.2.0`):** Isolates Slack, Linear, and GitHub webhook triggers and bridges with zero private cloud. Operator `~/.config/srx/bots/<id>/SOUL.md` ranks `UserGlobal`; `.srx/bots/` at `HEAD` ranks `RepoUnverified`; bot-written `MEMORY.md` ranks `ToolOutput` (or `UntrustedExternal` for webhook-derived entries).

`srx-index` tracks active language servers inside an LRU eviction table. When combined LSP RSS exceeds the configured ceiling (`400 MB` default minimum to `2 GB` maximum), it stops the least-recently-used idle server.

`srx-index` also supports opt-in, read-only import of local session histories from `claude-code`, `codex`, `opencode`, and `gemini-cli` (`W-14`). The importer scrubs secrets before FTS5 write, assigns `TrustRank::UntrustedExternal` (`0`), and records `imported_ns`.

### 1.7 `srx-dream` Execution Model

`srx-dream` executes at `Batch` scheduler priority only when the host is idle and AC power rules pass. Any `Interactive` or `Foreground` memory-pressure event pauses `srx-dream` within `250 ms`.

It performs two local-only jobs:

1. **Sleep-time consolidation:** Compact stale session logs into timestamped facts keyed on `ChangeId` provenance. Mark superseded facts retired so stale data never leaks into recall.
2. **`.srx/taste.md` extraction:** Compare accepted versus rejected diff hunks, `ChangeId` links, and local formatter deltas. Write concise style rules into `.srx/taste.md` with explicit `TrustRank` tags.

`srx-dream` makes zero cloud calls unless an operator routes consolidation to a configured provider outside `EgressTier::AirgapLocal`.

### 1.8 `srx-debug` Execution Model

`srx-debug` performs runtime debug inspection over `DAP` before code edits occur. It ranks alternate root-cause hypotheses and attaches temporary log probes that do not pause execution.

```mermaid
flowchart TD
    Sym["Bug Symptom or Failing Test"] --> Hyp["Rank Competing Hypotheses (H1, H2, H3)"]
    Hyp --> Journal["Persist Probe Manifest in srx-kernel.db"]
    Journal --> Inject["Attach Temporary DAP Log Probes"]
    Inject --> Run["Run Reproducer in srx-sandbox"]
    Run --> Eval["Score Evidence Against Hypotheses"]
    Eval -->|"inconclusive"| Hyp
    Eval -->|"confirmed"| Clean["Remove All Probes + Verify Clean Manifest"]
    Clean --> Fix["Emit Minimal Patch to srx-agent"]
```

Every probe uses a deterministic marker ID persisted in `srx-kernel.db`. If a target runtime lacks `DAP` logpoints, `srx-debug` writes reversible source markers tracked in the same journal. On normal exit, error, panic, or daemon restart, the orphan probe reaper removes every temporary probe before final diff promotion.

`srx-debug` also records continuous profiler snapshots (`W-12`) in `CAS` as `collapsed-stacks` artifacts. Operators and agents inspect those captures to diagnose latency spikes, CPU throttling, memory leaks, and blocking database calls.

---

## 2. Normative Rust Traits and Data Types

All public traits use `Send + Sync + 'static` bounds where async tasks share them. Wire enums that grow over time carry `#[non_exhaustive]`. Structs that cross IPC boundaries use opaque newtype IDs instead of raw host `PathBuf` values.

### 2.1 Shared Identity and Taint Types

`srx-agent` imports canonical identity, digest, policy, and taint types instead of redefining them.

* From `srx-proto` ([proto.md](./proto.md)): `ChangeId([u8; 16])`, `SessionId([u8; 16])`, `IdempotencyKey([u8; 16])`, `ContentDigest([u8; 32])`, `AutonomyMode`, `SandboxTier`, `EgressTier`, and `DeclassificationReceipt`.
* From `srx-proto` (`TrustRank` `0..=4`): `UntrustedExternal`, `RepoUnverified`, `ToolOutput`, `VerifiedArtifact`, and `OperatorSigned`.
* From `srx-proto` (`ActionRisk` `0..=5`): `ReadOnly`, `LocalReversible`, `LocalStateWrite`, `NetworkRead`, `ExternalMutation`, and `DestructiveOrPrivilege`.
* From `srx-kernel` ([kernel.md](./kernel.md)): `ConfigLayer` (`BuiltIn = 0`, `UserGlobal = 1`, `TrustedRepoHead = 2`, `Cli = 3`).
* From `srx-policy` ([sandbox.md](./sandbox.md)): `PolicyEngine` and 3-state `PolicyVerdict::{Permit, RequireApproval, Forbid}`.

```rust
use std::fmt;
use srx_kernel::ConfigLayer;
use srx_policy::{PolicyEngine, PolicyVerdict};
use srx_proto::{
    ActionRisk, ChangeId, ContentDigest, DeclassificationReceipt, EgressTier,
    IdempotencyKey, SandboxTier, SessionId, TrustRank,
};

/// Redacted log wrapper around imported srx_proto::SessionId.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RedactedSessionId(pub SessionId);

impl fmt::Debug for RedactedSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId([redacted-16b])")
    }
}

/// Opaque credential handle mapped inside the OS keyring vault.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccountHandle(pub String);

impl fmt::Debug for AccountHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountHandle([redacted])")
    }
}

/// Content-addressed digest for CAS payloads and instruction blobs.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobDigest(pub ContentDigest);

impl fmt::Debug for BlobDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobDigest([redacted-32b])")
    }
}
```

### 2.2 `srx-agent` Traits and Types

```rust
use async_trait::async_trait;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboxMode {
    Steer,
    Queue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptBudget {
    /// Under 1,000 tokens with 50-100 token SKILL.md stubs.
    Minimal,
    /// Expanded instructions enabled by explicit operator flag.
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheRetention {
    Default,
    None,
}

/// Line mutation checked against a truncated SHA-256 line digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashAnchoredEdit {
    pub file_id: String,
    pub start_line: u32,
    pub end_line: u32,
    pub expected_line_hash: [u8; 8],
    pub replacement: String,
}

/// Three-value tool response aligned with lossless CAS compaction.
#[derive(Clone, Debug)]
pub struct ToolResult {
    pub output_summary: String,
    pub cas_hash: Option<BlobDigest>,
    pub raw_byte_len: u64,
    pub trust_rank: TrustRank,
    pub metadata_json: String,
}

/// Delta-only disk-backed browser snapshot handle (W-07).
/// Full DOM and accessibility trees reside in CAS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserSnapshotRef {
    pub snapshot_id: ContentDigest,
    pub delta_from: Option<ContentDigest>,
    pub element_refs_digest: ContentDigest,
    /// Defaults to 1500 tokens to avoid inline ~14K dumps.
    pub inline_token_cap: u32,
}

impl BrowserSnapshotRef {
    pub const DEFAULT_INLINE_TOKEN_CAP: u32 = 1500;
}

/// Four-mode scoping rule for AGENTS.md and .srx/rules/*.md (U-02).
/// Loaded from committed HEAD (ConfigLayer::TrustedRepoHead) as TrustRank::RepoUnverified.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleApplyMode {
    AlwaysApply,
    GlobMatch { globs: Vec<String> },
    Relevance,
    Manual,
}

/// Per-mode and per-session MCP server allowlist (U-05).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpScopePolicy {
    pub session_id: SessionId,
    pub mode: String,
    pub allowed_servers: Vec<String>,
    pub config_layer: ConfigLayer,
}

/// Deterministic invariant snapshot captured before compaction (U-06).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreCompressSnapshot {
    pub session_id: SessionId,
    pub snapshot_digest: ContentDigest,
    pub invariants: Vec<String>,
    pub open_task_ids: Vec<String>,
    pub captured_ns: i64,
}

/// Provider-ceiling guard and anti-spiral breaker for compaction (U-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactionGuard {
    pub provider_context_limit: u32,
    pub safety_margin_tokens: u32,
    pub trigger_tokens: u32,
    pub max_compactions_per_turn: u8,
    pub turn_compaction_count: u8,
}

/// Deterministic pre-compaction lifecycle hook (U-06).
#[async_trait]
pub trait PreCompressHook: Send + Sync + 'static {
    async fn snapshot_before_compress(
        &self,
        session_id: SessionId,
        guard: CompactionGuard,
    ) -> Result<PreCompressSnapshot, AgentError>;
}

/// Lossless byte-span reader exposed natively to the agent loop.
#[async_trait]
pub trait CasStore: Send + Sync + 'static {
    async fn put(&self, bytes: &[u8]) -> Result<BlobDigest, AgentError>;
    async fn read_cas_span(
        &self,
        hash: BlobDigest,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, AgentError>;
}

/// Isolation trait wrapping srx-mcp behind AgentPolicyGate (U-05).
#[async_trait]
pub trait McpBridge: Send + Sync + 'static {
    async fn list_tool_stubs(&self, server_id: &str) -> Result<Vec<ToolStub>, AgentError>;
    async fn mcp_search(
        &self,
        scope: &McpScopePolicy,
        query: &str,
        limit: usize,
        policy_applied: bool,
    ) -> Result<Vec<ToolStub>, AgentError>;
    async fn list_prompts(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        policy_applied: bool,
    ) -> Result<Vec<ToolStub>, AgentError>;
    async fn read_resource(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        uri: &str,
        policy_applied: bool,
    ) -> Result<ToolResult, AgentError>;
    async fn call_tool(
        &self,
        server_id: &str,
        tool_name: &str,
        args_json: &str,
        policy_applied: bool,
    ) -> Result<ToolResult, AgentError>;
}

/// Outbound contract speaking ACP v1 core plus isolated v2 extensions.
#[async_trait]
pub trait AcpClient: Send + Sync + 'static {
    async fn emit_update(&self, session: SessionId, event: AcpEvent) -> Result<(), AgentError>;
    async fn request_approval(
        &self,
        session: SessionId,
        risk: ActionRisk,
        summary: String,
    ) -> Result<PolicyVerdict, AgentError>;
}

#[derive(Clone, Debug)]
pub struct ToolStub {
    pub name: String,
    /// Target budget: 50 to 100 tokens.
    pub summary_stub: String,
    pub schema_digest: BlobDigest,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum AcpEvent {
    V1TextDelta { seq: u64, text: String },
    V1DiffPreview { seq: u64, change_id: ChangeId, unified_diff: String },
    V2PlanUpdate { seq: u64, dag_json: String },
    V2SubagentState { seq: u64, child_session: SessionId, state: String },
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    #[error("stale hash anchor at line {line}")]
    StaleAnchor { line: u32 },
    #[error("policy denied action: {reason}")]
    PolicyDenied { reason: String },
    #[error("cas blob not found")]
    CasNotFound,
    #[error("prompt budget exceeded: {tokens} tokens")]
    PromptBudgetExceeded { tokens: u32 },
}
```

### 2.3 `srx-llm` Traits and Types

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModelIntent {
    Quick,
    Standard,
    Deep,
    Verify,
    LocalPrivate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationStrategy {
    StickyCache,
    FillFirst,
    WeightedTier,
    LeastLoaded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineState {
    Active,
    Cooldown { until_ns: i64, retry_count: u8 },
    AuthExpired { refresh_in_flight: bool },
    Quarantined { reason_code: u16 },
}

#[derive(Clone, Debug)]
pub struct LlmRequest {
    pub session: SessionId,
    pub prefix_hash: BlobDigest,
    pub intent: ModelIntent,
    pub cache_retention: CacheRetention,
    pub grammar_ebnf: Option<String>,
    pub max_output_tokens: u32,
    pub messages_json: String,
}

#[derive(Clone, Debug)]
pub struct LlmUsage {
    pub input_tokens: u32,
    pub cached_input_tokens: u32,
    pub output_tokens: u32,
    pub cache_miss_reason: Option<String>,
    pub estimated_usd_micros: u64,
}

#[derive(Clone, Debug)]
pub struct EditPrediction {
    pub file_id: String,
    pub edits: Vec<HashAnchoredEdit>,
    pub latency_ms: u32,
    pub cancelled: bool,
}

/// Single transport trait over the first-party srx-llm wire codecs (ADR-0035).
#[async_trait]
pub trait LlmTransport: Send + Sync + 'static {
    async fn complete(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError>;
    async fn soft_unload(&self, timeout_ms: u64) -> Result<(), LlmError>;
}

/// Pool manager implementing sticky-cache pinning and quarantine transitions.
#[async_trait]
pub trait CredentialPool: Send + Sync + 'static {
    async fn select(
        &self,
        provider: &str,
        strategy: RotationStrategy,
        prefix_hash: BlobDigest,
    ) -> Result<AccountHandle, LlmError>;
    async fn report_status(
        &self,
        account: &AccountHandle,
        http_status: u16,
        retry_after_ms: Option<u64>,
    ) -> QuarantineState;
    async fn refresh_once(&self, account: &AccountHandle) -> Result<(), LlmError>;
}

/// Offline catalog interface backed by models.dev snapshots.
pub trait ModelCatalog: Send + Sync + 'static {
    fn context_window(&self, model_id: &str) -> Option<u32>;
    fn price_micros_per_mtok(&self, model_id: &str) -> Option<(u64, u64)>;
    fn catalog_digest(&self) -> BlobDigest;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LlmError {
    #[error("account pool exhausted for provider {provider}")]
    PoolExhausted { provider: String },
    #[error("rate limited with retry delay {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("billing cap reached")]
    BillingExhausted,
    #[error("grammar decode rejected payload")]
    GrammarRejected,
    #[error("vram soft unload timed out after {timeout_ms} ms")]
    UnloadTimeout { timeout_ms: u64 },
    #[error("airgap policy blocked remote provider")]
    AirgapBlocked,
}
```

### 2.4 `srx-index` Traits and Types

```rust
#[derive(Clone, Debug)]
pub struct SearchHit {
    pub file_id: String,
    pub symbol_id: Option<String>,
    pub line_start: u32,
    pub line_end: u32,
    pub snippet: String,
    pub rrf_score: f32,
    pub trust_rank: TrustRank,
}

#[derive(Clone, Debug)]
pub struct CodemapNode {
    pub symbol_id: String,
    pub kind: String,
    pub file_id: String,
    pub line: u32,
    pub pagerank: f32,
}

/// Hybrid FTS5 and sqlite-vec index fused via RRF k=60.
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
    async fn build_codemap(&self, root_symbol: &str, depth: u8) -> Result<Vec<CodemapNode>, IndexError>;
    /// Read-only `CodeGraph` query surface (`graph_status`, `graph_symbol`, `graph_neighbors`, `graph_path`, `graph_reachability`).
    /// Registered lazily via `mcp_search` (`50–100`-token stub), capped at `<=1,500` inline tokens with `CAS` overflow.
    /// Every response stamps `indexed_tree_oid` and `completeness` (`Complete | Partial | Stale`); never report unindexed symbols as unreachable (`V-IDX-06`).
    async fn query_code_graph(&self, req: &CodeGraphRequest) -> Result<CodeGraphResponse, IndexError>;
    async fn verify_schema_stamp(&self) -> Result<bool, IndexError>;
    async fn rebuild_all(&self) -> Result<(), IndexError>;
}

/// LRU manager for per-worktree language server processes.
#[async_trait]
pub trait LspPool: Send + Sync + 'static {
    async fn touch(&self, language: &str, worktree_id: &str) -> Result<(), IndexError>;
    async fn evict_lru_to_budget(&self, max_bytes: u64) -> Result<u32, IndexError>;
    fn total_rss_bytes(&self) -> u64;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IndexError {
    #[error("index schema mismatch; rebuild required")]
    SchemaMismatch,
    #[error("sqlite failure: {detail}")]
    Storage { detail: String },
    #[error("lsp budget exceeded")]
    LspBudgetExceeded,
}
```

### 2.5 `srx-dream` and `srx-debug` Traits and Types

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryPriority {
    Interactive,
    Foreground,
    Batch,
}

#[derive(Clone, Debug)]
pub struct TasteRule {
    pub rule_id: String,
    pub category: String,
    pub statement: String,
    pub trust_rank: TrustRank,
    pub source_changes: Vec<ChangeId>,
}

/// Idle consolidation and .srx/taste.md extractor.
#[async_trait]
pub trait DreamWorker: Send + Sync + 'static {
    async fn run_cycle(&self, priority: MemoryPriority) -> Result<u32, DreamError>;
    async fn pause_now(&self) -> Result<(), DreamError>;
    async fn extract_taste(&self, since: ChangeId) -> Result<Vec<TasteRule>, DreamError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HypothesisState {
    Proposed,
    Supported,
    Refuted,
    Confirmed,
}

#[derive(Clone, Debug)]
pub struct DebugHypothesis {
    pub id: String,
    pub summary: String,
    pub state: HypothesisState,
    pub probe_ids: Vec<[u8; 16]>,
    pub evidence_count: u32,
}

#[derive(Clone, Debug)]
pub struct ProbeRecord {
    pub probe_id: [u8; 16],
    pub session: SessionId,
    pub file_id: String,
    pub line: u32,
    pub expression: String,
    pub is_source_marker: bool,
    pub removed: bool,
}

/// Continuous profiler and flamegraph artifact stored in CAS (W-12).
/// Supports latency spike, CPU throttle, memory leak, and blocking DB analysis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfilerCapture {
    pub capture_id: ContentDigest,
    /// Fixed default format: "collapsed-stacks".
    pub format: String,
    pub duration_ms: u64,
    pub top_frames: Vec<String>,
    pub alloc_delta_bytes: i64,
    pub captured_ns: i64,
}

impl ProfilerCapture {
    pub const COLLAPSED_STACKS: &'static str = "collapsed-stacks";
}

/// DAP temporary log-probe controller with guaranteed cleanup.
#[async_trait]
pub trait DebugController: Send + Sync + 'static {
    async fn register_hypotheses(
        &self,
        session: SessionId,
        items: Vec<DebugHypothesis>,
    ) -> Result<(), DebugError>;
    async fn attach_probe(&self, probe: ProbeRecord) -> Result<(), DebugError>;
    async fn cleanup_session_probes(&self, session: SessionId) -> Result<u32, DebugError>;
    async fn verify_zero_active_probes(&self, session: SessionId) -> Result<(), DebugError>;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DreamError {
    #[error("preempted by higher memory priority")]
    Preempted,
    #[error("trust rank violation in taste extraction")]
    TrustViolation,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DebugError {
    #[error("dap transport failed: {detail}")]
    DapFailure { detail: String },
    #[error("unremoved probe blocks diff promotion: {count}")]
    ActiveProbesRemain { count: u32 },
}
```

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 `srx-index.db` Schema (SQLite FTS5 + `sqlite-vec`)

All timestamps in `srx-index.db` use UTC Unix nanoseconds (`*_ns INTEGER NOT NULL`). The default embedding model is `BAAI/bge-small-en-v1.5` (`MIT`, 384 dimensions) loaded offline directly through the single workspace `srx-onnx` pin (`ort = "=2.0.0-rc.15"`, zero `fastembed-rs`).

```sql
CREATE TABLE IF NOT EXISTS index_meta (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    index_schema_version    INTEGER NOT NULL,
    sqlite_vec_version      TEXT NOT NULL,
    embedding_model         TEXT NOT NULL DEFAULT 'BAAI/bge-small-en-v1.5',
    embedding_model_license TEXT NOT NULL DEFAULT 'MIT',
    embedding_dim           INTEGER NOT NULL DEFAULT 384 CHECK (embedding_dim > 0),
    merkle_root_sha256      BLOB NOT NULL CHECK (length(merkle_root_sha256) = 32),
    rebuilt_ns              INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS doc_chunks (
    chunk_id      INTEGER PRIMARY KEY,
    file_id       TEXT NOT NULL,
    symbol_id     TEXT,
    line_start    INTEGER NOT NULL,
    line_end      INTEGER NOT NULL,
    content_hash  BLOB NOT NULL CHECK (length(content_hash) = 32),
    trust_rank    INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    event_ns      INTEGER NOT NULL,
    retired       INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    body          TEXT NOT NULL
) STRICT;

CREATE VIRTUAL TABLE IF NOT EXISTS doc_fts USING fts5(
    file_id,
    symbol_id,
    body,
    content='doc_chunks',
    content_rowid='chunk_id',
    tokenize='porter unicode61'
);

CREATE VIRTUAL TABLE IF NOT EXISTS doc_vec USING vec0(
    chunk_id INTEGER PRIMARY KEY,
    embedding float[384] distance_metric=cosine
);

CREATE TABLE IF NOT EXISTS scip_edges (
    from_symbol TEXT NOT NULL,
    to_symbol   TEXT NOT NULL,
    edge_kind   TEXT NOT NULL,
    weight      REAL NOT NULL,
    PRIMARY KEY (from_symbol, to_symbol, edge_kind)
) STRICT;

-- Opt-in read-only local transcript imports (W-14).
-- Secrets scrub before insert; trust_rank equals TrustRank::UntrustedExternal (0).
CREATE TABLE IF NOT EXISTS transcript_imports (
    import_id     INTEGER PRIMARY KEY,
    source_tool   TEXT NOT NULL CHECK (length(source_tool) > 0),
    session_key   TEXT NOT NULL,
    turn_index    INTEGER NOT NULL CHECK (turn_index >= 0),
    source_digest BLOB NOT NULL CHECK (length(source_digest) = 32),
    trust_rank    INTEGER NOT NULL DEFAULT 0 CHECK (trust_rank = 0),
    scrubbed      INTEGER NOT NULL DEFAULT 1 CHECK (scrubbed = 1),
    body          TEXT NOT NULL,
    imported_ns   INTEGER NOT NULL,
    UNIQUE (source_tool, session_key, turn_index)
) STRICT;

CREATE VIRTUAL TABLE IF NOT EXISTS transcript_fts USING fts5(
    source_tool,
    session_key,
    body,
    content='transcript_imports',
    content_rowid='import_id',
    tokenize='porter unicode61'
);
```

Reciprocal Rank Fusion combines lexical rank `r_fts` and vector rank `r_vec` using constant `k = 60`:

$$\text{score}(d) = \frac{1}{60 + r_{\text{fts}}(d)} + \frac{1}{60 + r_{\text{vec}}(d)}$$

If `index_schema_version`, `sqlite_vec_version`, `embedding_model`, or `embedding_dim` differs from the compiled binary stamp, `srx-index` drops and rebuilds `srx-index.db` atomically. Durable facts remain inside `srx-kernel.db` and Git refs.

### 3.2 `srx-agent` Durable Tables (Canonical DDL in `specs/kernel.md`)

Mutable agent tables (`session_inbox`, `instruction_blob`, `instruction_state`, `debug_probes`) have their single canonical `STRICT` DDL inside [kernel.md](./kernel.md) Section 3.2.1. Do not maintain duplicate SQL copies here. Note: `instruction_blob` Zstd sync stays cut for `v0.1.0` per Section 5.1.

**Durable turn checkpoints (`/undo [turn_id]`, `C-04`):**

* `srx-agent` writes the pre-image of each file edit before it writes the file. A failed checkpoint blocks the edit.
* `TurnCheckpointStore` (`srx-store`) keeps one `file_turn_checkpoints` database and blob directory for each workspace. The path is `<state_dir>/undo/<workspace digest>/`. `srx-kernel.db` stays under `srxd` single-writer custody.
* One user prompt is one durable turn. Turn numbers do not repeat.
* The store keeps at most `4096` rows and `256 MiB` of encrypted blob bytes. It fails closed at each limit.
* `srx-agent undo [turn_id]` and the `/undo [turn_id]` prompt restore exact bytes after a restart. `srx-agent checkpoints` lists or clears turns.
* Undo refuses to overwrite a file that changed after the turn, unless the operator sets `--force`.
* Undo keeps the mode of an existing file. A file that undo creates again gets mode `0600`.
* Undo deletes only the rows that it restored. An edit that another process adds to the turn stays.
* `srxd` runs in a disposable Git worktree set `--ephemeral-checkpoints`. For these runs, `srx chat /undo` restores the on-disk Restore Point.
* **Secrets in pre-images:** The store does not redact blobs, because redaction corrupts the restore. It encrypts each pre-image and each post-edit digest with `AES-256-GCM` and a fresh random nonce. The associated data binds each ciphertext to its checkpoint identifier, session, turn, and path. The store uses a `0700` directory, `0600` files, no-follow reads, and ciphertext digest checks. It deletes blobs after use. The database holds paths, ciphertext digests, and sealed digests (`K-INV-12`). Paths and turn times are not encrypted.
* **Key custody:** Each workspace store has one random key in the OS keyring, under service `sharbh.checkpoints`. The account name holds the workspace digest, so a copy of a store into another workspace finds no key. macOS uses Keychain, Windows uses Credential Manager, and Linux uses `secret-tool` (Secret Service). `secret-tool` must be in `/usr/bin`, `/usr/local/bin`, or `/run/current-system/sw/bin`. `PATH` is not searched. The key does not appear in arguments, logs, or files. `srx-agent checkpoints --clear` removes the key.
* **Fail closed:** There is no plaintext path. When the keyring is not available, `srx-agent` blocks each file edit and each undo. A missing or wrong key blocks the undo. The store does not replace a missing key while checkpoints exist. `srx-agent checkpoints` lists turns without the key.
* **Headless hosts:** A Linux host or CI job without a session bus and a Secret Service has no keyring. A macOS session with a locked keychain (for example SSH) has the same result. File edits fail there. The operator can unlock or provide a keyring, or set `--ephemeral-checkpoints`. That flag writes no checkpoint to disk and gives no `/undo` after the process stops.

**`srxd` Restore Points (`#1685`):**

* `srxd` writes Restore Points to `<state_dir>/restore-points/` and `<state_dir>/restore-cas/` with schema `sharbh.restore-point/v2`.
* Each pre-image and its `blake3` digest are encrypted with `AES-256-GCM` under a `0700` directory and `0600` `.enc` files.
* The OS keyring stores one random key for each `<state_dir>` under service `sharbh.restore-points`.
* There is no plaintext fallback when the keyring is unavailable. Save and undo both fail closed.
* Legacy plaintext `sharbh.restore-point/v1` records are refused on undo.
* To encrypt legacy records in place, run `srxd --migrate-plaintext-restore-points --state-dir <dir>`.
* To delete legacy plaintext records, `*.pre` directories, and unencrypted CAS blobs, run `srxd --purge-plaintext-restore-points --state-dir <dir>`.

### 3.3 Wire Protocols (`ACP v2`, `MCP`, `cacheRetention`, VRAM Lease)

| Channel | Protocol / Framing | Key Fields / Methods | Policy Rule |
| :--- | :--- | :--- | :--- |
| UI to `srx-agent` | `ACP v2` (JSON-RPC 2.0 over UDS or stdio) | `initialize`, `session/new`, `session/prompt`, `session/update`, `session/tree`, `session/fork`, `session/btw` | Approval prompts pass through `srxd` kernel check |
| `srx-agent` to tools | `MCP` via `srx-mcp` (`stdio` or Streamable HTTP) | `tools/list` (stub mode), `mcp_search`, `prompts/list`, `resources/read`, `tools/call` | `McpScopePolicy` allowlist + one `AgentPolicyGate` hop; tag `srx.policy_applied=true` |
| `srx-agent` to `srx-llm` | `srx-proto` framed `postcard` over UDS | `session`, `prefix_hash`, `intent`, `cacheRetention: "none" \| "default"` | Transient compaction and `/btw` send `cacheRetention: "none"` |
| `srx-agent` to `srx-wasm` (via `srxd`) | `srx-proto::ptc` binary `postcard` over anonymous handle | `CMD_PTC_RUN` (`0x0330`), `CMD_PTC_RESUME` (`0x0331`), `CMD_PTC_CANCEL` (`0x0332`), `CMD_PTC_STATUS` (`0x0333`), `CMD_MCP_SEARCH` (`0x0339`), `0x033A..=0x033C` | Disposable 3-OS `srx-jail` `srx-ptc` worker (`0G` [ADR-0029](../adr/0029-ptc.md); `v0.2.0` `PTC_V2` resume, opt-in BYO MCP, and `ptc_grammar.lark` [ADR-0032](../adr/0032-codemode.md)) |
| `srx-llm` to proxy | HTTP/2 or WebSocket via `rustls` (`.no_auth()`) | `x-srx-account-handle`, `x-srx-prefix-hash`, `Retry-After`, `x-ratelimit-reset-*` | Host proxy injects bearer token only for pinned `(scheme, host, path_prefix)` |
| `srxd` to `srx-llm` | `srx-proto` framed `postcard` control message | `LeaseRevoke { lease_id, deadline_ms: 5000 }`, `LeaseRevokeAck { lease_id }` | `srxd` waits `5 s` before forced kill |
| `srx-debug` to target | `DAP` (JSON-RPC stdio or TCP loopback) | `setBreakpoints` (`logMessage`), `setExceptionBreakpoints`, `disconnect` | `terminateDebuggee: false` for attached targets |

### 3.4 `.srx/taste.md` and `refs/sharbh/docs/*` Formats

Each `.srx/taste.md` file begins with machine-parsed TOML frontmatter followed by bullet rules:

```markdown
+++
schema_version = 1
trust_rank = "RepoUnverified"
extracted_from = "diff-hunks"
base_change_id = "00000000000000000000000000000000"
+++

* Prefer explicit Result propagation over unwrap in production modules.
```

`Auto-Wiki` writes immutable Markdown trees under `refs/sharbh/wiki/<branch-slug>`. It never dirties the user working tree or default branch history.

### 3.5 Configuration Schema (`.srx/config.toml`)

```toml
[agent]
prompt_mode = "minimal"          # minimal (<1k tokens) | full
skill_stub_tokens = 100          # cap per startup SKILL.md stub
compaction_lead_tokens = 60000   # background cacheRetention = "none" trigger
compaction_max_per_turn = 2      # anti-spiral breaker cap (U-06)
snapshot_inline_token_cap = 1500 # browser delta cap (W-07)
cross_agent_discovery = true     # scans .srx, .claude, .codex, .cursor

[llm]
rotation_strategy = "sticky-cache"
vram_soft_unload_ms = 5000
lead_worker_enabled = true
zeta2_edit_predict = true
models_catalog_offline = true

[index]
rrf_k = 60
lsp_max_rss_mb = 1024            # clamped to [400, 2048]
auto_wiki_ref = "refs/sharbh/wiki/<branch-slug>"

[dream]
enabled = true
priority = "batch"
taste_extract = true

[debug]
require_hypothesis_before_edit = true
block_promotion_with_probes = true
```

### 3.6 Swarm Role Profiles, `SkillStub.manual_only`, and `/map` Seam (`design/swarm.md`)

* **`SkillStub.manual_only`:** Filter `!manual_only` before computing both `inline_skills` and `overflow_skill_count` inside `PromptAssembler::assemble` so `Zone 0` stays at `<= 8` inline stubs (`<= 600` tokens total across inline stubs; individual stub caps must fit `600`). Per [ADR-0015](../adr/0015-plugin.md), third-party plugin `SKILL.md` stubs default to `manual_only: true` (reconciled with `RuleTrigger::ManualOnly` in `customizations.rs`). Imported foreign rules, skills, and `MCP` descriptions clamp strictly to `TrustRank::UntrustedExternal` (`Transpile != Endorse`).
* **`6+2` functional roles (`FF-134`, `FF-136`):** Built-in roles cover `Session Root / Conductor`, `Planner`, `Scout` (Local and Lane-C External), `Auditor`, `Builder` (`Quick` and `Deep`), and `Advisory Sidecar`. Opt-in `Observer` and `v0.2.0` `Council` seats stay off by default (`0` `Zone 0` tokens).
* **`MapProvider` IPC seam:** `srx-agent` never links `srx-index` or `tree-sitter`. `/map` crosses IPC (`0x0800..=0x08FF`) to Checkpoint `0F` `srx-index` (`GraphCompleteness::Partial` until `FF-017` `v0.2.0`).
* **Two-stage `/hyperplan` and durable guards:** Default `/hyperplan` to Stage 1 parallel scouts and Stage 2 blind cold audit (opt-in `--council` firewall in `v0.2.0`). Persist `GoalLoopGuard` and `LoopThrashGuard` (`V01_GOAL_MAX_STALLS = 3`) across restarts.

Precedence follows the four canonical `ConfigLayer` values in [kernel.md](./kernel.md): `BuiltIn = 0`, `UserGlobal = 1`, `TrustedRepoHead = 2`, and `Cli = 3`. `TrustedRepoHead` configs load only from committed Git `HEAD` and tighten caps against `UserGlobal`. They cannot change provider URLs, disable `Cedar`, relax `TrustRank`, or raise `lsp_max_rss_mb` above `UserGlobal` caps.

---

## 4. Security, Privacy, and Failure Invariants

1. **Zero secrets in workers or SQLite:** API keys, OAuth refresh tokens, and client secrets stay inside the OS keyring. `srx-llm` uses `.no_auth()` only. CI blocks `.from_env()` calls across worker crates.
2. **Non-amplification (`TrustRank` x `ActionRisk`):** Retrieved facts, `.srx/taste.md` rules, `SKILL.md` bodies, and cross-agent profiles never execute actions above their `TrustRank` ceiling without a valid `DeclassificationReceipt`.
3. **Grammar is not security:** Per [`2606.11817v3`](https://arxiv.org/abs/2606.11817v3), `llguidance` prevents syntax faults only. `AgentPolicyGate` evaluates every tool call outside token decoding.
4. **Single-hop policy gate:** Local stdio `MCP` crosses `AgentPolicyGate` inside `srx-agent`. Remote HTTP `MCP` orders hops strictly: `AgentPolicyGate` -> credential injector -> pinned upstream.
5. **No unpinned launchers:** `srx-mcp` rejects `npx -y` and `uvx` commands. Local `MCP` servers require pinned binary paths or `CAS`-verified digests inside `srx-sandbox`.
6. **Single-flight token refresh:** One mutex-guarded refresh runs per expired `AccountHandle`. Sibling workers wait for that result and do not cause refresh storms.
7. **Billing vs rate-limit split:** HTTP `402` moves an account directly to `Quarantined`. `srx-llm` never retries billing failures as transient HTTP `429` errors.
8. **Offline catalog and `EgressTier::AirgapLocal`:** Under `EgressTier::AirgapLocal`, `srx-llm` blocks all remote endpoints and routes solely to `LocalPrivate` engines using the bundled `models.dev` snapshot.
9. **Five SQLite circuit breakers:** `srx-audit.db` persists hash-chained breaker records (`SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))`) across daemon restarts. Default breakers cover `AttemptCap` (`3` attempts per `(task_id, generation)`), `TaskUsdCap`, `CampaignUsdCap`, `SystemicFaultStreak` (`3` systemic faults, not rate limits), and `RollingCleanRate` (below `0.65`). Exact numeric USD defaults live in [kernel.md](./kernel.md).
10. **Clean-room `srx-dream` preemption:** `srx-dream` never blocks `Interactive` or `Foreground` memory allocations and aborts before OOM pressure hits `srxd`.
11. **Guaranteed `srx-debug` cleanup:** No patch enters Git promotion while `debug_probes` contains any row with `removed = 0` for that session.
12. **Fail-closed `CAS` and index recovery:** Truncated `srx-index.db` triggers schema-checked rebuild without panic or `SIGBUS`. Absent `CAS` blobs return an explicit error and never fabricate text.

---

### Effect authority

P0 requirements for [bounded decisions](../plan/tasks/t-ade-decisions.md).

* Show the root, execution host, provider limits, effective permissions, isolation and budget before dispatch.
* If cost lacks a price, show unknown cost. Enforce a local request or time limit and all mandatory policy caps.
* If resume lacks provider support, offer a new task with explicit context. Do not present replay as model continuation.
* Bind each decision to the task revision, attempt, invocation, root, principal, tool origin, implementation digest, arguments, policy revision and expiry.
* Recheck the binding and sandbox at dispatch. Reject tool replacement, root changes and expired grants. Repository content cannot grant authority.
* Accept the first valid answer atomically. Record the caller and outcome. Return that outcome to other authorized respondents without another dispatch.
* Require a fresh grant for a wider scope. A denial must cause zero invocations.
* Bind a client tool to its owner connection. On loss, show the owner and bound the wait. Reconcile before any replacement.
* Queue a follow-up once after the current turn. Apply steering only at a safe tool boundary. Retain the original effect identity.
* Stop cancels future dispatch. Preserve uncertain effects for [recovery](./kernel.md#task-commit-and-recovery).


## 5. Verification and Fault-Injection Matrix

| Target ID | Crate | Method / Harness | Fault or Condition Injected | Pass Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `V-AGT-01` | `srx-agent` | `ADEMark` (out-of-process) | Cold minimal prompt startup | `<1,000` hello-tax tokens; stubs `50–100` tokens each |
| `V-AGT-02` | `srx-agent` | `proptest` | Random 1 KB–4 MB binary/UTF-8 tool outputs | Byte-exact `CAS` round-trip via `read_cas_span` |
| `V-AGT-03` | `srx-agent` | Unit + integration | Stale line hash during `HashAnchoredEdit` | Rejects write with `StaleAnchor` and fresh hashes |
| `V-AGT-04` | `srx-agent` | Integration | `/btw` and compaction turn | Outbound wire frame sets `cacheRetention: "none"`; main transcript unchanged |
| `V-AGT-05` | `srx-agent` | Security negative test | Malicious `.cursor/agents` profile sets `SandboxTier 3` | Loaded as `UntrustedExternal`; escalation denied by `AgentPolicyGate` |
| `V-AGT-06` | `srx-agent` | Unit | Two calls with identical `instruction_blob` SHA-256 | Second turn sends digest reference only |
| `V-AGT-07` | `srx-agent` | Integration | Live `steer` input during tool step | Turn halts at safe boundary and ingests steer message |
| `V-AGT-08` | `srx-agent` | Policy test | `MCP` call via `srx-mcp` with `npx -y` | Blocked before process spawn |
| `V-AGT-09` | `srx-agent` | Integration (`W-07`) | Two sequential `14K`-token browser snapshots | Full DOM stored in `CAS`; returned `BrowserSnapshotRef` diff stays under `1,500` tokens |
| `V-AGT-10` | `srx-agent` | Security unit (`U-02`) | Frontend `GlobMatch` rule plus dirty working-tree rule edit | Backend edit skips frontend glob; dirty edit ignored; `HEAD` rule tagged `RepoUnverified` |
| `V-AGT-11` | `srx-agent` | Policy test (`U-05`) | Out-of-scope server on `mcp_search`, `prompts/list`, `resources/read`, and `tools/call` | Allowlist blocks out-of-scope server; allowed calls cross `AgentPolicyGate` once |
| `V-AGT-12` | `srx-agent` | Fault injection (`U-06`) | Context nears provider `HTTP 400` ceiling with repeated trigger | `PreCompress` snapshots invariants; guard clamps trigger; breaker stops compaction spiral |
| `V-LLM-01` | `srx-llm` | `turmoil` simulation | 16 parallel workers hit HTTP `401` | Exactly 1 single-flight OAuth refresh executes |
| `V-LLM-02` | `srx-llm` | codec replay + `tear-pbt` | HTTP `429` with `Retry-After` and HTTP `529` | Account enters `Cooldown`; rotates with jitter |
| `V-LLM-03` | `srx-llm` | Integration | HTTP `402` billing cap | Account enters `Quarantined` immediately; zero `429` retry loop |
| `V-LLM-04` | `srx-llm` | Cache affinity test | 20 healthy turns on same `prefix_hash` | `sticky-cache` pins identical `AccountHandle` for all 20 turns |
| `V-LLM-05` | `srx-llm` | Fault injection | VRAM broker revokes lease; worker stalls `6 s` | Waits `2 s` soft unload grace and finishes forced reap inside `5 s` |
| `V-LLM-06` | `srx-llm` | Security CI (`cargo tree` + grep) | Inspect dependency tree and child `/proc/<pid>/environ` | Zero `openssl-sys`, zero `.from_env()`, zero plaintext keys |
| `V-LLM-07` | `srx-llm` | Local decode benchmark | Malformed partial tokens under `llguidance` | `100%` schema-valid JSON or explicit `GrammarRejected` |
| `V-LLM-08` | `srx-llm` | Airgap test | `EgressTier::AirgapLocal` active with cloud key configured | Remote calls return `AirgapBlocked`; falls back to `LocalPrivate` |
| `V-IDX-01` | `srx-index` | `adebench` (out-of-process) | Door, Updates, Time, Abstention suites | `55/55` target (no published receipt); zero stale fact leaks; abstains on unknown entities |
| `V-IDX-02` | `srx-index` | Fault injection | Bump `sqlite_vec_version` stamp and truncate file | Drops and rebuilds `srx-index.db` with zero `SIGBUS` |
| `V-IDX-03` | `srx-index` | Stress test | Spawn LSPs above `lsp_max_rss_mb` | LRU idle server stops until total RSS falls below ceiling |
| `V-IDX-04` | `srx-index` | Integration | Generate `Auto-Wiki` and `Codemap` | Writes to `refs/sharbh/wiki/<branch-slug>` only; working tree stays clean |
| `V-IDX-05` | `srx-index` | Security integration (`W-14`) | Opt-in import of 4 tool histories containing fake API token | Read-only source open; token scrubbed pre-index; rows tagged `TrustRank::UntrustedExternal` (`0`) |
| `V-IDX-06` | `srx-index` | Integration (`CodeGraph`) | Query `build_codemap` on partial/stale index and oversized subgraph | Returns `indexed_tree_oid`, `completeness` (`Complete`, `Partial`, `Stale`), and `unindexed_scopes` within `<=1,500` tokens with `CAS` overflow |
| `V-DRM-01` | `srx-dream` | Resource contention test | Trigger `Interactive` pressure mid-cycle | Pauses within `250 ms` without dropped UI frames |
| `V-DRM-02` | `srx-dream` | Security negative test | Repo diff contains prompt-injection comment | Extracted `.srx/taste.md` rule tagged `RepoUnverified`; blocks escalation |
| `V-DBG-01` | `srx-debug` | Crash recovery test | Kill `srx-debug` while 3 probes stay active | Restart reaper removes all 3 probes; promotion unblocks after clean check |
| `V-DBG-02` | `srx-debug` | Promotion gate test | Attempt diff promotion with 1 active probe | Fails closed with `ActiveProbesRemain { count: 1 }` |
| `V-DBG-03` | `srx-debug` | Integration (`W-12`) | Capture `collapsed-stacks` profile during injected latency spike | `ProfilerCapture` stored in `CAS` with non-empty `top_frames`, `alloc_delta_bytes`, and `captured_ns` |
| `V-AGT-13` | `srx-agent` | Security test | Pass untrusted web text through compaction, `/fork`, and `/btw` | Monotonic taint latches across 3 non-mixing `TrustRank` lanes; Lane C stays `CAS` stub only |
| `V-AGT-14` | `srx-agent` | Unit + integration | Execute `mcp_search` and `mcp_invoke` under frozen Zone 0 `tools[]` | Prefix stays unchanged across discovered schemas; `PolicyPermitToken` and `schema_digest` enforced |
| `V-AGT-15` | `srx-agent` | Unit | Run `CompactionGuard` on `32K` local and `200K` cloud windows | Proportional trigger `clamp(round(effective * 0.20), 4_096, 60_000)` prevents compaction spiral |
| `V-AGT-16` | `srx-agent` | UX integration | Cycle `Shift+Tab`, test `Enter = Queue` vs `Alt+Enter = Steer`, double-tap `Esc-Esc` | Never enters `DarkFactory`; `Steer` keeps partial edits and intact `FileTurnCheckpoint` |
| `V-AGT-17` | `srx-agent` | Unit | Mutate file with 3-char Crockford `HashAnchoredEdit` across 2 stale retries | Rejects stale hash; escalates to `apply_patch` grammar after 2 retries |
| `V-AGT-18` | `srx-agent` | CLI test | Pipe `git diff` into `srx -p` and run `srx run --json --schema` | Emits schema-valid output with deterministic exit codes `0..5` |
| `V-AGT-19` | `srx-agent` | Policy test | Attempt DAP expression mutation via `srx-debug` without approval | Blocked by `AgentPolicyGate`; `cross_agent_discovery` defaults `false` |
| `V-AGT-20` | `srx-agent` | Crash test | Kill agent mid-tool with open `tool_exec_journal` row | Recovery reconciles `dispatched` state without duplicate side effects |
| `V-LLM-09` | `srx-llm` | Security test | Call the `srx-llm` codecs with no credential on Bedrock, Azure, and Vertex | Zero ambient env reads; zero unproxied metadata GET; 39-provider `models.dev` snapshot active |
| `V-LLM-10` | `srx-llm` | Broker DST | Race 8 sessions on rotating OAuth refresh token via `srx-proxy --broker` | Single OS-keyring holder (`oo7` Linux) serializes refresh with `token_epoch` (RFC 9700) |
| `V-LLM-11` | `srx-llm` | Stream cancel | Cancel active `LlmTransport::stream(..., cancel)` mid-token | Stream aborts cleanly; `idempotency_key` prevents duplicate billing |
| `V-LLM-12` | `srx-llm` | 16 GB residency | Request `14B Q4` on simulated `16 GB` unified-memory host | Denied cleanly; enforces `Q8_0` KV and Two-Tier Residency with `30 s` hysteresis |
| `V-LLM-13` | `srx-llm` | Onboarding probe | Run `<150 ms` `LocalEndpointProbe` across loopback `11434/8080/1234/8000` | Detects engines in parallel; `/setup` shows explicit `AirgapLocal` consent |
| `V-LLM-14` | `srx-llm` | Cache wire test | Anthropic multi-turn SSE with `cache_control` and OpenAI `prompt_cache_key` | Merges `message_start`/`message_delta` usage; bills `cache_creation_input_tokens` at `1.25x` |
| `V-LLM-15` | `srx-llm` | KV & grammar parity | Warm `Slot 1`, run `CacheRetention::None` `/btw`, and run `JsonSchema` decode | `Slot 1` prefix stays intact (`CacheRetentionNone` logged); `pick_argmax_tensor_vob` avoids full-vocab readbacks |
| `V-LLM-16` | `srx-llm` | Telemetry contract | Load real GGUF in `srx-llm-local` and run `Quick` + `EditPredict` | `HeadroomReport`/`LlmStatusResponse` expose `kv_backend`, `kv_quant`, `kv_cache_bytes`; all intents emit redacted `ComputeReceiptDto` |
| `V-IDX-07` | `srx-index` | Abstention test | Query unknown symbols against `bge-small` INT8 + FTS5 hybrid index | Pre-RRF cosine/BM25 floors prevent rank-1 noise hits (`10/10` Abstention) |
| `V-IDX-08` | `srx-index` | CQRS rebuild | Drop `srx-index.db` and rebuild from `srx-kernel.db` canonical tables | Restores `imported_transcript_manifests` (`trust_rank = 0`) and `memory_facts` via shadow swap |
| `V-IDX-09` | `srx-index` | Trigger safety | Verify `PRAGMA trusted_schema = OFF` with explicit Rust FTS5 writes | Zero SQL triggers needed; FTS5 updates commit inside `BEGIN IMMEDIATE` |
| `V-IDX-10` | `srx-index-sys` | Safety test | Load `sqlite-vec` (`=0.1.7` / `=0.1.10-alpha.4`) concurrently across threads | `Once` guard prevents double registration; `srx-index` stays `#![forbid(unsafe_code)]` |
| `V-DRM-03` | `srx-dream` | Stage test | Run idle `/taste` proposal over tracked `.srx/taste.md` | Stages proposals only; never dirties tracked `.srx/taste.md` overnight |
| `V-DRM-04` | `srx-dream` | Security test | Inject `trust_rank: 4` frontmatter inside draft `.srx/taste.md` | Parser ignores frontmatter `trust_rank` and caps at `RepoUnverified` |
| `V-DBG-04` | `srx-debug` | Scope test | Run edit outside `/debug` workflow | `require_hypothesis_before_edit` stays off outside `/debug` |
| `V-DBG-05` | `srx-debug` | Opt-in test | Verify `srx-debug` stays `0 MB` idle until explicit `/debug` | Zero DAP process spawned during normal coding turns |
| `V-DBG-06` | `srx-debug` | Policy test | Attempt arbitrary file read via DAP eval expression | Enforced by `AgentPolicyGate` and logged to `srx-audit.db` |

### 5.1 Reconciled Subsystem 1/4 Contracts (`srx-proxy`, `ACP v2`, UX/DX, DST)

* **Two-tier auth broker:** Reuse `srx-proxy` in two roles. Host singleton `--broker` holds OS Keyring secrets (`security-framework`, `windows-native-keyring-store`, pure-Rust `oo7` on Linux). It enforces `flock`, `token_epoch`, RFC 9700, and SigV4/DPoP. Per-session `--session` enforces `allowed_account_handles` and strips `x-srx-*`.
* **Sole `srx-llm` codec owner and HTTP taxonomy ([ADR-0035](../adr/0035-protocols.md)):** Retire `opencode-ai` from the default cloud path. `srx-llm` owns every `WireProtocol` codec (`openai-responses` with `store: false` and `output_item` events, `openai-chat`, `anthropic-messages` with `x-api-key` and `signature_delta`, `google-gemini`, `aws-bedrock-converse`, `srx-loopback`). Map `529 -> Cooldown`, `401` static/`402 -> Quarantined`, `401` OAuth -> one refresh, and `403 -> PermissionDenied`.
* **Lean `srx-llm` (`--features local-infer`):** Keep `v0.1.0` `srx-llm` `<25 MB` RSS (pure-Rust `srx-llm` loopback HTTP transport with server-side grammar). Isolate `candle-core`, first-party `gqa.rs`/`kv.rs`, and `llguidance` behind an optional Cargo feature (`--features local-infer`) inside `srx-llm` (`v0.2.0+`/`v0.4.0`, no 45th crate). Replace `grammar_ebnf` with `GrammarConstraint`.
* **Three-zone prompt and YAGNI cuts:** Freeze the `9`-tool `Zone 0` hybrid discovery prefix (`search_tools`, `execute_code`, `read_cas_span`, `mcp_invoke`, `read_file`, `glob_files`, `grep_search`, `write_file`, `edit_file`; `<= 1,400` tokens, measured `613` tokens; `<1K` minimal system prompt, `AlwaysApply` rules, `SKILL.md` stubs). Cut `Fusion`, `LLMLingua-2`, speculative decoding, and `v0.1.0` `instruction_blob` Zstd sync.
* **ACP confinement ([ADR-0035](../adr/0035-protocols.md)):** `srx acp` serves official ACP `protocolVersion: 1` (with legacy `ACP v2` compatibility) backed by live `srxd` RPCs. `srx-agent::acp_client` (`ExternalAcpExecutor` and `AcpStreamClient`) launches optional BYO external ACP peers via `LocalSandboxProvider::spawn_piped`. All first-party surfaces speak `srx-proto` `postcard`.
* **First-60-seconds UX and composer:** Ship `<150 ms` `LocalEndpointProbe`, `/setup`, `srx init`, and `srx auth`. Add `AgentMode::Plan`, `Shift+Tab`, and 4-choice `ApprovalCard`. Support `@mentions`, `!cmd`, canonical slash commands (including `/report` with `/bug` and `/feature` aliases), and `srx doctor --fix`. Add DST doubles and closed-enum `CacheMissReason`.

---

## 6. Feature-Freeze Parity Additions (Accounts, Modes, Forges, MCP, and `srx-bots`)

These subsections finalize agent, account, forge, MCP, and bot contracts mapped in [features/freeze.md](../features/freeze.md).

### 6.1 `AccountProfileStore` and `QuotaTracker` (`v0.1.0` / `v0.2.0`)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountProvider {
    Claude,
    Codex,
    OpenCode,
    Agy,          // v0.2.0
    Devin,        // v0.2.0
    CursorApiKey, // v0.2.0: explicit user API key only; zero DB scraping
    GrokApiKey,   // v0.2.0: explicit user API key only; zero DB scraping
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaWindow {
    pub provider_id: String,
    pub remaining_requests: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_credits: Option<u64>,
    pub reset_at_ns: i64,
}

#[async_trait]
pub trait AccountProfileStore: Send + Sync + 'static {
    async fn list_handles(&self, provider: AccountProvider) -> Result<Vec<AccountHandle>, AgentError>;
    async fn activate_handle(&self, provider: AccountProvider, handle: &AccountHandle) -> Result<(), AgentError>;
}

pub trait QuotaTracker: Send + Sync {
    fn record_headers(&self, provider_id: &str, headers: &[(String, String)], now_ns: i64);
    fn snapshot(&self, provider_id: &str) -> Option<QuotaWindow>;
}
```

* **Zero secrets in `srx-agent`:** Store all tokens strictly inside `srx-proxy --broker` (OS keychain, `oo7`, or Windows DPAPI). `AccountProfileStore` returns opaque `AccountHandle` values only and exposes zero plaintext secret-read methods.
* **Core vs expanded scope:** `v0.1.0` ships `Claude`, `Codex`, and `OpenCode` account switching plus standard `Retry-After` and `x-ratelimit-*` header tracking. Exotic providers, custom credit trackers, and external CLI usage log parsers ship in `v0.2.0`.
* **Canonical redactor:** Scrub all logs and imports with `srx_policy::SecretMatcher` (`K-INV-12`).
* **Quota and pool policy ([ADR-0030](../adr/0030-quota.md)):** Clamp rolling windows to `MAX_QUOTA_WINDOW_MS` (`31 d`), fuse `QuotaSource::{OfficialHeader, LocalLedger, Reconciled}` from `2xx`/`429` headers in `srx-llm serve`, hydrate from `CMD_LLM_POOL_HYDRATE`, pin sticky leases by `(provider, thread_id)`, enforce `TrustRing` isolation and `Draining` soft-cap hysteresis, and record decisions in a 256-entry `RotationDecisionRecord` ring.

### 6.2 Agent Modes, `/goal`, `btw`, `ToolOutputEnvelope`, and `ai-vault`

* **Built-in modes:** Use `srx_proto::AgentMode` (`Build`, `Plan`, `General`, `Explore`). `Plan` and `Explore` enforce read-only tool allowlists inside `srx-policy`. Closed precedence is `BuiltIn < UserGlobal < TrustedRepoHead < Cli < OrgMdm`.
* **Three-value tool output:** Reuse `srx_proto::ToolOutputEnvelope` (`ephemeral_cas`, `durable_summary`, `metadata_jcs`) with `ToolResult`. Keep oversized ephemeral output out of prompt history.
* **`/goal` autonomous loop:** Cap `v0.1.0` `PairXp` iterations at `MAX_ROUNDS = 10` (`MAX_STALLS = 3`). Raise to `MAX_ROUNDS = 50` in `v0.2.0` once `srx-verify` and `srx-oracle` land. Bind `/goal` to `BreakerLedger` spend caps.
* **`btw` and proportional compaction:** Run `btw` against a read-only context snapshot with zero transcript mutation. Trigger background compaction proportionally per `V-AGT-15`: `clamp(round(effective * 0.20), 4_096, 60_000)`, with overflow retries at `[0.85, 0.7, 0.5, 0.35]`.
* **`ai-vault` history search (`v0.2.0`):** Import user-consented local transcripts read-only into `srx-index.db` FTS5 (`transcript_imports`, `trust_rank = 0` `UntrustedExternal`). Scrub every secret before index write. Never read browser cookies or foreign credential DBs.
* **Session lifecycle:** Support `session.fork`, `session.move`, `session.export --sanitize`, `session.import`, and `session.stats`.
* **`/report` slash command:** Register `/report` (aliases `/bug` and `/feature`) in the canonical slash-command set alongside `/setup`, `/context`, `/goal`, and `/undo`. Route previewed, `K-INV-12`-scrubbed `ReportDraft` payloads through `srx-proxy` and `ForgeProvider::create_issue`, or export an offline bundle in `AirgapLocal`.

### 6.3 Centralized MCP Manager and CLI Updater

* **Centralized MCP manager ([ADR-0035](../adr/0035-protocols.md)):** Host shared MCP connections inside clean-room pure-Rust `srx-mcp` (`default = []`) under `srx-sandbox`. Negotiate `"2025-11-25"` with `"2025-06-18"` and `"2025-03-26"` fallback. Support Streamable HTTP with `Last-Event-ID` SSE resume via loopback `srx-proxy`, fail-closed reverse-RPC policy (`elicitation/create`, `sampling/createMessage`, `roots/list`), and opt-in `srx mcp serve`. Block unsandboxed stdio spawns and require explicit per-tool grants.
* **Transactional `SKILL.md` installer (`v0.1.0`):** Stage packages in temp directories, validate schemas and SHA-256 digests, and swap atomically. Run zero scripts during install.
* **Managed CLI updater (`v0.2.0`):** Enforce release-age delays, `--ignore-scripts`, Sigstore/npm provenance or pinned digest checks, and explicit opt-in before upgrades.

### 6.4 Unified Five-Forge `ForgeProvider` (`v0.1.0` / `v0.2.0`)

```rust
use srx_proto::ApprovalReceipt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgeKind {
    GitHub,
    GitLab,
    BitbucketCloud,
    AzureDevOps,
    Gitea,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeOriginPolicy {
    pub kind: ForgeKind,
    pub pinned_origin: String, // Scheme + host + port for token guard
    pub api_version: String,   // Azure negotiates 7.1 -> 6.1 -> 5.1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullRequestSummary {
    pub number: u64,
    pub title: String,
    pub head_ref: String,
    pub base_ref: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueSummary {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedIssue {
    pub number: u64,
    pub url: String,
}

#[async_trait]
pub trait ForgeProvider: Send + Sync + 'static {
    async fn negotiate_version(&self, policy: &ForgeOriginPolicy) -> Result<String, AgentError>;
    async fn fetch_pull_request(&self, repo: &str, number: u64) -> Result<PullRequestSummary, AgentError>;
    async fn merge_stack_through(&self, stack_id: &str, receipt: &ApprovalReceipt) -> Result<(), AgentError>;
    async fn search_open_issues(&self, repo: &str, query: &str, limit: u16) -> Result<Vec<IssueSummary>, AgentError>;
    async fn create_issue(&self, repo: &str, draft: &srx_proto::ReportDraft, confirmed_sha256: &srx_proto::Sha256Digest) -> Result<CreatedIssue, AgentError>;
}
```

* **Crate-wall rule:** Execute all HTTPS forge and tracker requests strictly inside `srx-agent` through `srx-proxy`. Keep `srx-vcs` free of HTTP and TLS dependencies.
* **`v0.1.0` scope:** GitHub PRs, diff review, Actions status, and read-only Linear/Jira fetch.
* **`v0.2.0` scope:** GitHub Projects v2 and Stacks "Merge through", GitLab (`GITLAB_HOST`, child pipelines), Bitbucket Cloud, and Azure DevOps (`7.1 -> 6.1 -> 5.1`). Adds origin-pinned Gitea and bidirectional Linear/Jira (`ADF <-> Markdown` without raw HTML).

### 6.5 `srx-bots` Self-Hosted Runtime (Phase 0 and Phase 1 Shipped)

* **Templates and group rooms:** Ship `24` declarative bot templates and cross-host `@mention` rooms authenticated by signed sender IDs. `GroupRoom` keeps signed `source_rank` unchanged for Ed25519 verification and stores host-clamped `effective_rank` on `RecordedRoomMessage`.
* **`SOUL.md` and `MEMORY.md`:** Run `Look Around` with an active host `PolicyEngine`, a non-zero `SessionId`, and `EgressTier`. Execute nightly `Memory Upkeep` with zero tools and strict token caps. Order entries by `(trust_rank DESC, updated_ns DESC)` with per-lane caps (`Verified`: `512`, `Tool`: `512`, `External`: `256`) and a per-source external cap (`<= 32`).
* **Secret-scrubbing importer:** Import OpenClaw, Hermes, and OpenBot definitions. Refuse database files, private keys, and cookie stores. Scrub secrets with `srx_policy::SecretMatcher` before write.
* **Local-direct connectors and bridges:** Validate opaque `aws://`, `op://`, and `keychain://` references via `srx_policy::parse_broker_secret_ref`. Resolve tokens strictly inside `srx-proxy --broker-stdin-json`. Limit macOS iMessage to opt-in AppleScript/Shortcuts `Interop` (never read `chat.db` or require Full Disk Access). Replace `stablyai/orca-cloud` with self-hosted `srx-relay bridge` adapters for Slack, Discord, GitHub, and Linear.
* **Webhooks, state store, and offline eval:** `WebhookProviderProfile` supports `Srx`, `GitHub`, `Slack`, and `Stripe` (`<= 300 s` skew on `Slack` and `Stripe`). Persist `bot_webhook_seen`, `bot_webhook_dlq`, and `bot_trigger_buckets` in per-profile `0600` `STRICT` WAL `srx-bots.db`. Run `bot-eval` offline against recorded fixtures.
* **Phase 1 multi-profile isolation:** `srx-bots::profile_space` reuses `ADR-0031` `<state_dir>/profiles/<slug>` directories (`0700`) and derives optional per-slug HKDF-SHA256 subkeys from `SRX-RK1-`. Three-lane `bot_memory_entries` enforce default `ToolOutput` (`2`) reads and signed promotion diffs. `transfer_profile_file` scans secrets with `LinearSecretMatcher` and verifies a signed `DeclassificationReceipt` before each copy.
* **Phase 1 durable routines and lazy proxies:** `srx-bots::routine` persists `bot_step_intents`, `bot_gate_preconditions` (`<= 24 h` TTL for `ExternalOnly`), and `bot_profile_spend` in `srx-bots.db`. Payloads above `16 KiB` move to encrypted CAS blobs with `BLAKE3` keyed XOF and `HMAC-SHA256`. Crashed `Dispatching` steps become `AmbiguousInFlight` until human reconciliation. `srxd` adds `Lane::Routine` (`ROUTINE_LANE_PERMITS = 2`), parks paused workers to `0 B` RSS on `RequireApproval`, and reaps idle per-profile `srx-proxy` handles to `0 B` RSS.
* **Phase 1 audit and CLI:** `emit_bot_audit` writes `ext_jcs` keys to frozen `srx-audit.db` (`v1`) with `AuditCategory::PolicyDecision` (`srx_profile_v1`), `AuditCategory::TaskLifecycle` (`srx_routine_v1`), and `AuditCategory::InboxEvent` (`srx_trigger_v1`). The `srx` CLI delegates `srx bots {profile,memory,routine,webhook}`, `srx diag bots`, and `srx doctor --bots` to sibling `srx-bots` via `env_clear()` and preserves exit code `75` (`HOLD_EXIT_CODE`). See [design/bots.md](../design/bots.md).

### 6.6 Feature-Freeze Verification Additions

| Target ID | Crate | Fault / Test Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `V-AGT-21` | `srx-agent`, `srx-proxy` | Store account profile and scan all SQLite DBs for token canary | Zero plaintext tokens in SQLite or `srx-agent` memory. |
| `V-AGT-22` | `srx-agent` | Run `/goal` past round cap and inject `3` stalled turns | Halts cleanly at cap (`10` in `v0.1.0`, `50` in `v0.2.0`) with audit row. |
| `V-AGT-23` | `srx-agent`, `srx-proxy` | Redirect Gitea token request to foreign host; probe Azure `7.1` unsupported | Redirect denied; Azure caches fallback version (`6.1` or `5.1`). |
| `V-AGT-24` | `srx-bots` | Import DB/key fixture; test `Srx`, `GitHub`, `Slack`, and `Stripe` HMAC webhooks and restart `srx-bots.db` | Refuses DB/key, scrubs secrets, rejects bad/skewed HMAC in constant time, and rejects replayed keys after restart. |
| `V-AGT-25` | `srx-agent`, `srx-llm` | Intra-task `LoopThrashGuard`, cache-break switch math, and visible `srx handoff` (`v0.1.0`/`v0.2.0`) | Halts after `3` identical error hashes or `4` edit-revert cycles before `$5` cap; rejects cache-negative opt-in switch; emits visible `Handoff` divider keeping `ChangeId` and `TrustRank`. |
| `V-AGT-26` | `srx-agent`, `srx-kernel` | Load `400`-skill fixture and run two concurrent worktrees with `file_edit_intents` (`v0.2.0`) | Zone 0 stays `<1,000` tokens (`<= 8` inline stubs); colliding intent warns or blocks pre-write before disk mutation. |
| `V-AGT-27` | `srx-agent`, `srx-proxy` | Run `/report` duplicate check, inject `SecretMatcher` canary, toggle `AirgapLocal`, and call `ForgeProvider::create_issue` | Rejects canary secrets before egress; flags duplicate open issue; writes sanitized bundle offline; creates issue only after `body_sha256` confirmation. |
| `V-IDX-11` | `srx-index` | Query `4` concurrent worktrees over shared `base_tree_oid` plus per-worktree delta overlay + skeleton-first `read_file` (`>200` lines) | Zero cross-branch taint; `<= 1` base DB RSS; large reads return AST skeletons by default unless line range is given. |

---

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`10.1145/3714983.3714987`](https://doi.org/10.1145/3714983.3714987) | `adopt` | [decoding](../research/decoding.md) | AWQ guides 4-bit local quantization profiles for compact `srx-llm` agent runtimes. |
| [`2405.15793v3`](https://arxiv.org/abs/2405.15793v3) | `adopt` | [agents](../research/agents.md) | SWE-agent grounds compact file-view, AST-skeleton, and edit-feedback agent interfaces. |
| [`2402.01030v4`](https://arxiv.org/abs/2402.01030v4) | `adopt` | [agents](../research/agents.md) | CodeAct motivates composable programmatic tool calls inside sandboxed workers. |
| [`2407.16741v3`](https://arxiv.org/abs/2407.16741v3) | `adopt` | [agents](../research/agents.md) | OpenHands guides decoupled action and observation envelopes between agent and sandbox. |
| [`2501.13956`](https://arxiv.org/abs/2501.13956) | `adopt` | [memory](../research/memory.md) | Zep temporal knowledge graph informs event-timestamped agent memory in `srx-kernel.db`. |
| [`2310.08560v2`](https://arxiv.org/abs/2310.08560v2) | `baseline` | [memory](../research/memory.md) | MemGPT hierarchical memory paging provides an OS-style context management baseline. |
| [`2611.36401v1`](https://arxiv.org/abs/2611.36401v1) | `validate` | [memory](../research/memory.md) | Provenance-gated memory benchmarks guide forgetting and repair overhead budgets. |
| [`2412.21139`](https://arxiv.org/abs/2412.21139) | `baseline` | [agents](../research/agents.md) | Keeps Sharbh task runners hermetic and unit-test checked for offline evaluation logs. |
| [`2503.18455v1`](https://arxiv.org/abs/2503.18455v1) | `baseline` | [agents](../research/agents.md) | Records turn-by-turn tool traces in `srx-kernel.db` for future policy evaluation. |
| [`2507.00014v1`](https://arxiv.org/abs/2507.00014v1) | `baseline` | [agents](../research/agents.md) | Guides incremental `srx-index` invalidation tests across multi-issue sequences. |
| [`2609.01603v1`](https://arxiv.org/abs/2609.01603v1) | `validate` | [agents](../research/agents.md) | Uses trace-based task diversity metrics when Sharbh samples `ADEMark` suites. |
| [`10.1145/3796507`](https://doi.org/10.1145/3796507) | `baseline` | [agents](../research/agents.md) | Tracks harness, memory, and verification metrics independently in internal checks. |
| [`2612.05645v1`](https://arxiv.org/abs/2612.05645v1) | `validate` | [memory](../research/memory.md) | Consolidates episodic tool logs into semantic summaries during `srx-dream` passes. |
| [`2612.11982v1`](https://arxiv.org/abs/2612.11982v1) | `validate` | [memory](../research/memory.md) | Compacts old transcripts into `CAS` spans (`read_cas_span`) to curb idle prompt size. |
| [`10.1145/3534678.3539081`](https://doi.org/10.1145/3534678.3539081) | `baseline` | [memory](../research/memory.md) | Grounds `srx-dream` memory decay in stability curves rather than flat TTLs. |
| [`2305.13971v6`](https://arxiv.org/abs/2305.13971v6) | `baseline` | [decoding](../research/decoding.md) | Restricts `srx-llm` grammar masks to typed tool-call and schema outputs. |
| [`2601.04426v4`](https://arxiv.org/abs/2601.04426v4) | `validate` | [decoding](../research/decoding.md) | Guides `llguidance` cache-hit benchmarks under dynamic MCP schema churn. |
| [`2608.05493v1`](https://arxiv.org/abs/2608.05493v1) | `baseline` | [decoding](../research/decoding.md) | Permits optional repo grammars for structured outputs behind strict size limits. |
| [`2608.10137v2`](https://arxiv.org/abs/2608.10137v2) | `validate` | [decoding](../research/decoding.md) | Tracks lightweight bias-correction options for future `srx-llm` structured decode. |
| [`2609.39869v1`](https://arxiv.org/abs/2609.39869v1) | `baseline` | [decoding](../research/decoding.md) | Favors explicit schema prompts until local models need grammar-aligned decoding. |
| [`2602.05892v3`](https://arxiv.org/abs/2602.05892v3) | `validate` | [agents](../research/agents.md) | ContextBench tracks recall, precision, and read efficiency separately inside `srx-index`. |
| [`2408.02442v3`](https://arxiv.org/abs/2408.02442v3) | `counterpoint` | [decoding](../research/decoding.md) | Hard JSON/XML masks hurt reasoning; allow free-form scratchpads before tool-call grammar decode. |
| [`10.1145/3626772.3657834`](https://doi.org/10.1145/3626772.3657834) | `counterpoint` | [memory](../research/memory.md) | Noisy RAG passages hurt answer accuracy; drop low-score distractors via RRF before prompt packing. |
| [`10.1145/3620666.3651335`](https://doi.org/10.1145/3620666.3651335) | `adopt` | [decoding](../research/decoding.md) | SpecInfer tree-based speculative checks accelerate local `srx-llm` decode while outputs stay exact. |
| [`10.1109/isca59077.2024.00019`](https://doi.org/10.1109/isca59077.2024.00019) | `adopt` | [decoding](../research/decoding.md) | Splitwise phase separation models prompt prefill and token decode inside `srx-llm` residency sizing. |
| [`10.1109/tpami.2018.2889473`](https://doi.org/10.1109/tpami.2018.2889473) | `adopt` | [memory](../research/memory.md) | HNSW navigable small-world graphs define an ANN scale path beside `sqlite-vec` in `srx-index`. |
| [`2612.37651v1`](https://arxiv.org/abs/2612.37651v1) | `adopt` | [agents](../research/agents.md) | PurpAgent turns repository evidence into explicit security obligations verified before patch approval. |
| [`10.18653/v1/2021.emnlp-main.779`](https://doi.org/10.18653/v1/2021.emnlp-main.779) | `validate` | [decoding](../research/decoding.md) | PICARD step-wise incremental token rejection validates `llguidance` grammar decoding in `srx-llm`. |
| [`10.18653/v1/2020.emnlp-main.550`](https://doi.org/10.18653/v1/2020.emnlp-main.550) | `adopt` | [memory](../research/memory.md) | DPR dual-encoder dense retrieval grounds `sqlite-vec` recall beside `FTS5` BM25 and `RRF` in `srx-index`. |
| [`2609.00006v1`](https://arxiv.org/abs/2609.00006v1) | `adopt` | [agents](../research/agents.md) | Eleven-harness audit backs direct Rust async loops, deterministic retrieval, `SKILL.md` packs, and config policy. |
| [`2612.26127v1`](https://arxiv.org/abs/2612.26127v1) | `threat` | [agents](../research/agents.md) | Artifact delegation turns indirect injection into forgery; require out-of-band confirmation inside `AgentPolicyGate`. |
| [`2411.01076v4`](https://arxiv.org/abs/2411.01076v4) | `threat` | [decoding](../research/decoding.md) | Speculative token counts leak prompts; pad frames and aggregate counts across remote `srx-llm` streams. |
| [`2507.09089v2`](https://arxiv.org/abs/2507.09089v2) | `counterpoint` | [agents](../research/agents.md) | AI slowed experienced maintainers by 19%; track wall-clock task time and keep fast manual paths. |
| [`2506.22776v1`](https://arxiv.org/abs/2506.22776v1) | `counterpoint` | [decoding](../research/decoding.md) | Quantized code models often beat full-precision robustness; evaluate both accuracy and robustness in `srx-llm`. |
| [`10.1145/3695053.3730999`](https://doi.org/10.1145/3695053.3730999) | `adopt` | [decoding](../research/decoding.md) | WindServe dynamic phase scheduling grounds adaptive prefill and decode backpressure inside `srx-llm`. |
| [`10.18653/v1/2024.acl-long.431`](https://doi.org/10.18653/v1/2024.acl-long.431) | `adopt` | [memory](../research/memory.md) | DraCo dataflow context graphs supplement `srx-index` lexical lookup for cross-file prompt retrieval. |
| [`2612.09790v1`](https://arxiv.org/abs/2612.09790v1) | `validate` | [decoding](../research/decoding.md) | FACT validates GPU-resident DFA masking to remove CPU grammar bubbles in batched `srx-llm` tool calls. |
| [`2612.34761v1`](https://arxiv.org/abs/2612.34761v1) | `adopt` | [agents](../research/agents.md) | RAVEN pairs task-oriented repo navigation with reusable review notes to improve `srx-agent` code reviews. |
| [`2211.10438v7`](https://arxiv.org/abs/2211.10438v7) | `baseline` | [decoding](../research/decoding.md) | SmoothQuant W8A8 quantization sets a training-free INT8 baseline beside AWQ and KV-quant in `srx-llm`. |
| [`10.1145/3397271.3401075`](https://doi.org/10.1145/3397271.3401075) | `baseline` | [memory](../research/memory.md) | ColBERT late-interaction retrieval sets a baseline beside `FTS5` BM25 and `sqlite-vec` in `srx-index`. |
| [`10.18653/v1/2025.naacl-long.239`](https://doi.org/10.18653/v1/2025.naacl-long.239) | `adopt` | [decoding](../research/decoding.md) | CDSL speculative draft lookaheads accelerate constrained `srx-llm` decoding without constraint-satisfaction loss. |
| [`2612.23238v1`](https://arxiv.org/abs/2612.23238v1) | `threat` | [agents](../research/agents.md) | Model auto-mode misses risky package installs; gate installs in `srx-agent` with deterministic `srx-policy` checks. |
| [`2612.26615v1`](https://arxiv.org/abs/2612.26615v1) | `threat` | [decoding](../research/decoding.md) | Shared speculative corpora leak prompts despite KV isolation; partition `srx-llm` draft corpora per workspace. |
| [`2612.19745v1`](https://arxiv.org/abs/2612.19745v1) | `threat` | [memory](../research/memory.md) | Dispersed RAG poisoning beats clustering filters; enforce provenance trust tags on `srx-index` chunks. |
| [`2612.40537v1`](https://arxiv.org/abs/2612.40537v1) | `counterpoint` | [agents](../research/agents.md) | Later commits contradict stale specs; link `srx-agent` scenarios to executable tests in commit gates. |
| [`2612.20920v2`](https://arxiv.org/abs/2612.20920v2) | `counterpoint` | [decoding](../research/decoding.md) | Token-mask grammars allow task-invalid legal branches; run semantic validation after `llguidance` decode. |
| [`2612.38409v1`](https://arxiv.org/abs/2612.38409v1) | `counterpoint` | [memory](../research/memory.md) | Stale or unscoped memory fails silently; store explicit preconditions inside `srx-dream` entries. |
| [`10.1109/tse.2020.2987862`](https://doi.org/10.1109/tse.2020.2987862) | `adopt` | [agents](../research/agents.md) | Restore reuses failed patch tests for fault localization; feed `srx-oracle` failures into `srx-agent` retries. |
| [`10.1145/3689031.3696086`](https://doi.org/10.1145/3689031.3696086) | `adopt` | [decoding](../research/decoding.md) | Pensieve caches multi-turn KV state across GPU and CPU RAM; adopt tiered prefix caches in `srx-llm`. |
| [`10.18653/v1/2022.emnlp-main.187`](https://doi.org/10.18653/v1/2022.emnlp-main.187) | `adopt` | [memory](../research/memory.md) | CodeRetriever pairs code-to-code and code-to-text contrastive objectives; index function chunks in `srx-index`. |
| [`2612.40477v1`](https://arxiv.org/abs/2612.40477v1) | `validate` | [decoding](../research/decoding.md) | KVSteer validates mixed-precision KV budgets via end-to-end KL divergence inside `srx-llm` checks. |
| [`2612.33656v1`](https://arxiv.org/abs/2612.33656v1) | `validate` | [memory](../research/memory.md) | Code benchmarks miss valid positives; evaluate `srx-index` retrieval with multi-reference labels. |
| [`10.18653/2026.findings-emnlp.306`](https://doi.org/10.18653/2026.findings-emnlp.306) | `baseline` | [decoding](../research/decoding.md) | Compressed draft KV memory sets a lossless 32K speculative decode baseline for `srx-llm`. |
| [`10.18653/2026.findings-emnlp.1289`](https://doi.org/10.18653/2026.findings-emnlp.1289) | `baseline` | [memory](../research/memory.md) | LOCOMO-CONV sets an implicit-prompt baseline for context-driven `srx-index` recall checks. |
| [`10.18653/2026.emnlp-main.711`](https://doi.org/10.18653/2026.emnlp-main.711) | `adopt` | [agents](../research/agents.md) | SHERLOC emits structured fault diagnoses from `srx-agent` localization before patch edits run. |
| [`10.18653/2026.emnlp-main.81`](https://doi.org/10.18653/2026.emnlp-main.81) | `adopt` | [memory](../research/memory.md) | ACAR fuses lexical, AST, and LSP lookups via line-level RRF for inline `srx-index` prompts. |
| [`10.1145/3832267`](https://doi.org/10.1145/3832267) | `threat` | [agents](../research/agents.md) | ToolLeak leaks prompts via schema arguments and enables two-channel RCE; isolate secrets in `srx-agent`. |
| [`10.1145/3830454.3832624`](https://doi.org/10.1145/3830454.3832624) | `threat` | [decoding](../research/decoding.md) | DictAttack hijacks grammar-masked control planes; audit caller schemas and gate decoded tool actions in `srx-llm`. |
| [`10.1145/3847352.3848090`](https://doi.org/10.1145/3847352.3848090) | `threat` | [memory](../research/memory.md) | Trojan Hippo Bench shows dormant poisoned memories persist past 100 sessions; taint-tag `srx-index` entries. |
| [`10.1145/3803437.3805213`](https://doi.org/10.1145/3803437.3805213) | `counterpoint` | [agents](../research/agents.md) | Over 67% of CLI agent bugs hit harness logic; prioritize `srx-agent` integration and shell harness tests. |
| [`10.18653/v1/2025.acl-long.1304`](https://doi.org/10.18653/v1/2025.acl-long.1304) | `counterpoint` | [decoding](../research/decoding.md) | Quantization trade-offs depend on batch mode and GPU class; select `srx-llm` bit widths per deployment tier. |
| [`10.18653/2026.findings-emnlp.2222`](https://doi.org/10.18653/2026.findings-emnlp.2222) | `counterpoint` | [memory](../research/memory.md) | Chunked similarity RAG loses metadata and multi-hop evidence; preserve AST headers and citations in `srx-index`. |
| [`10.1145/3832172`](https://doi.org/10.1145/3832172) | `validate` | [decoding](../research/decoding.md) | Parser Stack Classification checks one stack per step to compute masks up to 700x faster on code and 30x on JSON. |
| [`10.18653/v1/2025.findings-naacl.176`](https://doi.org/10.18653/v1/2025.findings-naacl.176) | `validate` | [memory](../research/memory.md) | CodeRAG-Bench tests 10 retrievers and 10 models across repo-level code tasks; measure low-overlap recall in `srx-index`. |
| [`10.1145/3822180`](https://doi.org/10.1145/3822180) | `adopt` | [agents](../research/agents.md) | GitHub coding agent adoption spans 15.8% to 28.6%; emit signed provenance and enforce review gates on `srx-agent` commits. |
| [`10.1145/3832783.3834419`](https://doi.org/10.1145/3832783.3834419) | `baseline` | [decoding](../research/decoding.md) | SwiftGram sets a lexical-fork baseline up to 5.9x faster on mask latency beside `llguidance` inside `srx-llm`. |
| [`10.1145/3701716.3715313`](https://doi.org/10.1145/3701716.3715313) | `baseline` | [memory](../research/memory.md) | FlashRAG sets a modular RAG evaluation baseline for `srx-index` retrieval stages without Python runtime bloat. |
| [`10.1145/3861334`](https://doi.org/10.1145/3861334) | `adopt` | [agents](../research/agents.md) | SASE separates command centers from execution spaces with explicit merge-readiness and consultation packs in `srx-agent`. |
| [`10.1145/3770855.3818506`](https://doi.org/10.1145/3770855.3818506) | `adopt` | [decoding](../research/decoding.md) | STATIC flattens prefix tries into CSR matrices (948x CPU speedup, 0.033 ms/step) for fixed masks in `srx-llm`. |
| [`10.18653/v1/2025.naacl-long.449`](https://doi.org/10.18653/v1/2025.naacl-long.449) | `adopt` | [memory](../research/memory.md) | KG2RAG guides chunk expansion and context layout with entity graphs; mirror via AST and call graphs in `srx-index`. |
| [`10.1145/3807666`](https://doi.org/10.1145/3807666) | `threat` | [agents](../research/agents.md) | ACM TOSEM maps six cross-module agent risk features; enforce explicit info-flow and capability mediation in `srx-agent`. |
| [`10.14722/ndss.2026.241749`](https://doi.org/10.14722/ndss.2026.241749) | `threat` | [decoding](../research/decoding.md) | All 72 audited LLM security papers contain pitfalls; pin snapshots, isolate corpora, and test prompt variance in `srx-infer`. |
| [`10.1145/3830454.3846682`](https://doi.org/10.1145/3830454.3846682) | `threat` | [memory](../research/memory.md) | InceptionRAG hits above 80% ASR via dormant multi-hop chains; isolate untrusted chunks from policy synthesis in `srx-memory`. |
| [`10.18653/2026.emnlp-main.2396`](https://doi.org/10.18653/2026.emnlp-main.2396) | `counterpoint` | [agents](../research/agents.md) | Context compression causes F1–F3 state loss; retain verbatim tool-state anchors and replay logs in `srx-agent`. |
| [`10.26615/978-954-452-098-4-124`](https://doi.org/10.26615/978-954-452-098-4-124) | `counterpoint` | [decoding](../research/decoding.md) | Strict masks degrade tuned models on complex tasks; allow free-form reasoning before schema-masked calls in `srx-infer`. |
| [`10.18653/v1/2026.trustnlp-main.27`](https://doi.org/10.18653/v1/2026.trustnlp-main.27) | `counterpoint` | [memory](../research/memory.md) | All eight agentic RAG failure modes lack peer-reviewed data; instrument full pipelines inside `srx-memory` evals. |
| [`10.1007/s00366-026-02397-z`](https://doi.org/10.1007/s00366-026-02397-z) | `validate` | [agents](../research/agents.md) | FEM-Bench shows multi-trial variance across 33 tasks; pair code runs with independent test verification in `srx-agent`. |
| [`10.18653/2026.emnlp-main.749`](https://doi.org/10.18653/2026.emnlp-main.749) | `validate` | [decoding](../research/decoding.md) | CFGzip cuts batched CFG decode latency up to 75x; cache compressed token tables offline in `srx-llm`. |
| [`10.1145/3832783.3834616`](https://doi.org/10.1145/3832783.3834616) | `validate` | [memory](../research/memory.md) | Direct compiler AST indexing beats per-symbol LSP calls on 1.2M LOC repos; prefer batch indexes in `srx-index`. |
| [`10.1145/3859242`](https://doi.org/10.1145/3859242) | `baseline` | [agents](../research/agents.md) | Agents refactor in 26.1% of commits and favor low-level edits; track edit ratios in `ADEMark` baselines. |
| [`10.1145/3779212.3790246`](https://doi.org/10.1145/3779212.3790246) | `baseline` | [decoding](../research/decoding.md) | SwiftSpec reaches 1.75x speedup via disaggregated tree drafts; set external latency baselines for `srx-llm` routes. |
| [`10.18653/v1/2025.acl-long.1072`](https://doi.org/10.18653/v1/2025.acl-long.1072) | `baseline` | [memory](../research/memory.md) | CoIR tests code retrieval across ten datasets and eight tasks; benchmark hybrid FTS5 and vector search in `srx-index`. |
| [`10.1109/ojcs.2025.3589638`](https://doi.org/10.1109/ojcs.2025.3589638) | `threat` | [agents](../research/agents.md) | Unverified peer identities poison agent-to-agent state; bind remote IDs and isolate memory in `srx-agent`. |
| [`10.18653/v1/2025.emnlp-main.100`](https://doi.org/10.18653/v1/2025.emnlp-main.100) | `threat` | [decoding](../research/decoding.md) | FITD reaches 94% multi-turn jailbreak ASR; keep stateless Cedar gates outside `srx-llm` decode context. |
| [`10.1109/tse.2026.3689066`](https://doi.org/10.1109/tse.2026.3689066) | `threat` | [memory](../research/memory.md) | One poisoned snippet compromises up to 48% of generated code; tag external snippets with low `TrustRank` in `srx-index`. |
| [`10.1109/tse.2026.3717765`](https://doi.org/10.1109/tse.2026.3717765) | `counterpoint` | [agents](../research/agents.md) | Step-level failure attribution remains low in accuracy; pair traces with deterministic replay in `srx-agent`. |
| [`10.18653/v1/2025.findings-acl.177`](https://doi.org/10.18653/v1/2025.findings-acl.177) | `counterpoint` | [decoding](../research/decoding.md) | Unrestricted CFGs add decode-time friction; keep tool schemas in linear-time grammar subsets in `srx-llm`. |
| [`10.18653/2026.findings-emnlp.411`](https://doi.org/10.18653/2026.findings-emnlp.411) | `counterpoint` | [memory](../research/memory.md) | RAG still hallucinates when attention escapes retrieved facts; trim distractor tokens in `srx-index`. |
| [`10.52202/085713-3553`](https://doi.org/10.52202/085713-3553) | `adopt` | [agents](../research/agents.md) | Agent distillation lets 0.5B–3B models match 1.5B–7B CoT baselines; adopt tool-grounded traces in `srx-agent`. |
| [`10.1145/3832146`](https://doi.org/10.1145/3832146) | `adopt` | [decoding](../research/decoding.md) | LAVE lookahead checks block grammar dead ends in diffusion LLMs; check prefix validity in `srx-llm`. |
| [`10.1145/3728963`](https://doi.org/10.1145/3728963) | `validate` | [agents](../research/agents.md) | Output-based LLM judges correlate 81.32 with human translation scores; pair rubrics with tests in `srx-agent`. |
| [`10.1145/3767295.3769315`](https://doi.org/10.1145/3767295.3769315) | `validate` | [decoding](../research/decoding.md) | AdaServe cuts SLO violations up to 4.3x (1.9x goodput); test latency tiers in `srx-llm`. |
| [`10.18653/v1/2026.acl-long.269`](https://doi.org/10.18653/v1/2026.acl-long.269) | `baseline` | [agents](../research/agents.md) | OctoBench checks 7,098 scaffold rules across 217 tasks; track rule compliance separately in `srx-agent`. |
| [`10.1145/3769102.3770608`](https://doi.org/10.1145/3769102.3770608) | `baseline` | [decoding](../research/decoding.md) | SLED reaches 2.2x throughput and 2.6x–2.9x capacity; baseline split draft-verify pools in `srx-llm`. |
| [`10.14722/ndss.2026.230675`](https://doi.org/10.14722/ndss.2026.230675) | `threat` | [agents](../research/agents.md) | ToolHijacker poisons tool-library retrieval and selection; enforce Cedar allowlists before `srx-agent` ranks MCP tools. |
| [`10.14722/ndss.2025.241772`](https://doi.org/10.14722/ndss.2025.241772) | `threat` | [decoding](../research/decoding.md) | PROMPTPEEK leaks prompts via shared KV caches; partition prefix cache namespaces per trust zone in `srx-llm`. |
| [`10.1007/s10515-026-00638-5`](https://doi.org/10.1007/s10515-026-00638-5) | `counterpoint` | [agents](../research/agents.md) | LLM code reviewers overcorrect valid code; gate `srx-agent` review rejections with executable test checks. |
| [`10.3390/software5030033`](https://doi.org/10.3390/software5030033) | `counterpoint` | [decoding](../research/decoding.md) | Early grammar masks disrupt Chain-of-Thought plans; let `srx-llm` finish plans before strict `llguidance` decode. |
| [`10.18653/2026.findings-emnlp.1937`](https://doi.org/10.18653/2026.findings-emnlp.1937) | `adopt` | [agents](../research/agents.md) | SWE-World scores trajectories with learned surrogates; prune weak plans in `srx-agent` before real sandbox runs. |
| [`10.1145/3789240.3829159`](https://doi.org/10.1145/3789240.3829159) | `adopt` | [decoding](../research/decoding.md) | DualPath lifts agentic inference 1.87x–1.96x via balanced KV-cache I/O; queue pool transfers in `srx-llm`. |
| [`10.18653/v1/2026.acl-long.399`](https://doi.org/10.18653/v1/2026.acl-long.399) | `validate` | [agents](../research/agents.md) | RepoReason exposes wide cross-file deficits; test `srx-agent` patch plans across multi-file repository graphs. |
| [`10.3390/electronics15143179`](https://doi.org/10.3390/electronics15143179) | `validate` | [decoding](../research/decoding.md) | SpecLLM normalizes runtime settings across eight speculative methods; fix batch and cache rules in `srx-llm`. |
| [`10.18653/2026.emnlp-main.371`](https://doi.org/10.18653/2026.emnlp-main.371) | `baseline` | [agents](../research/agents.md) | ChainSWE drops agent solve rates up to 70% on sequential bugs; test `srx-agent` across cumulative chains. |
| [`10.18653/2026.emnlp-main.585`](https://doi.org/10.18653/2026.emnlp-main.585) | `baseline` | [decoding](../research/decoding.md) | AgentSpec shows standard speculative decoding degrades on large agent batches; baseline `srx-llm` batch paths. |
| [`10.18653/v1/2026.eacl-long.2`](https://doi.org/10.18653/v1/2026.eacl-long.2) | `threat` | [agents](../research/agents.md) | HPTSA subagent teams exploit zero-day bugs 4.3x–4.5x better; cap every `srx-agent` subagent scope. |
| [`10.1016/j.cose.2025.104810`](https://doi.org/10.1016/j.cose.2025.104810) | `threat` | [decoding](../research/decoding.md) | Shared caches, transient execution, and TLBs leak memory secrets; isolate `srx-llm` KV caches per tenant. |
| [`10.1145/3861343`](https://doi.org/10.1145/3861343) | `counterpoint` | [agents](../research/agents.md) | Worsened developer experience rose 14% to 27% as work shifted to review; cut supervisory fatigue in `srx-agent`. |
| [`10.1109/iiswc71020.2026.00017`](https://doi.org/10.1109/iiswc71020.2026.00017) | `counterpoint` | [decoding](../research/decoding.md) | Host CPU bottlenecks starve GPUs (1.36x–7.11x TTFT); keep `srx-llm` tokenization and grammar CPU costs low. |
| [`10.1145/3832117`](https://doi.org/10.1145/3832117) | `adopt` | [agents](../research/agents.md) | Structured multi-turn debugger trajectories improve repair; expose stateful DAP tools to `srx-agent`. |
| [`10.1145/3802028`](https://doi.org/10.1145/3802028) | `adopt` | [decoding](../research/decoding.md) | CoDec cuts decode memory traffic 120.9x (1.9x attention speedup); reuse tree KV-cache splits in `srx-llm`. |
| [`10.1145/3840295`](https://doi.org/10.1145/3840295) | `validate` | [agents](../research/agents.md) | Only 14.5% of 2,303 agent context files cover security; enforce policy in `srx-agent`, not repo text. |
| [`10.1145/3795866.3844471`](https://doi.org/10.1145/3795866.3844471) | `validate` | [decoding](../research/decoding.md) | ExoMem runs 72B models on 64 GB unified memory; back `srx-llm` caches with OS-reclaimable maps. |
| [`10.1145/3845995`](https://doi.org/10.1145/3845995) | `baseline` | [agents](../research/agents.md) | 66-system repair survey requires aligned protocols; pin metric, model, and pass@k in `srx-agent` evals. |
| [`10.18653/v1/2026.findings-acl.1916`](https://doi.org/10.18653/v1/2026.findings-acl.1916) | `baseline` | [decoding](../research/decoding.md) | System-aware KV survey splits temporal, spatial, and structural axes; track all three in `srx-llm`. |
| [`10.1007/s11416-026-00622-3`](https://doi.org/10.1007/s11416-026-00622-3) | `threat` | [agents](../research/agents.md) | Agent cyberattack survey requires layered defense; pair Cedar gates, isolation, and logs in `srx-agent`. |
| [`10.1145/3857371`](https://doi.org/10.1145/3857371) | `threat` | [decoding](../research/decoding.md) | KVCompass shares prefix cache indexes globally; scope `srx-llm` cache keys by tenant and workspace ID. |
| [`10.1145/3793302.3797249`](https://doi.org/10.1145/3793302.3797249) | `counterpoint` | [agents](../research/agents.md) | AIDev tracks real GitHub agent PR outcomes; measure acceptance and churn alongside `srx-agent` evals. |
| [`10.18653/v1/2025.emnlp-main.879`](https://doi.org/10.18653/v1/2025.emnlp-main.879) | `counterpoint` | [decoding](../research/decoding.md) | Dovetail bounds CPU/GPU transfer overhead; gate `srx-llm` draft length on measured bus and accept rates. |
| [`10.1145/3744916.3773153`](https://doi.org/10.1145/3744916.3773153) | `adopt` | [agents](../research/agents.md) | RefAgent reaches 90% median test pass; separate plan, edit, test, and repair inside `srx-agent`. |
| [`10.18653/v1/2026.acl-long.1454`](https://doi.org/10.18653/v1/2026.acl-long.1454) | `adopt` | [decoding](../research/decoding.md) | VecInfer enables 2-bit KV cache via Hadamard transforms; evaluate for `srx-llm` 16 GB profiles. |
