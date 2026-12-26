# Sharbh Five-Layer Sovereign ADE Architecture

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Proposed (Pre-Phase 0)
* **Date:** 2026-12-26
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Master Architecture](./architecture.md) | [Release Roadmap](./roadmap.md) | [Concept Brief](./sharbh.md) | [Go-to-Market](./gtm.md) | [Business Model](./business.md) | [Core Principles](../principles/README.md) | [Normative Specs](../specs/README.md) | [ADR Index](../adr/README.md) | [Feature Freeze](../features/freeze.md) | [Dossier Catalog](../dossiers/README.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

Sharbh is an open, pure-Rust, local-first Agentic Development Environment (ADE) licensed under `Apache-2.0`. It runs every agent edit inside an isolated copy-on-write (CoW) workspace, blocks raw secrets from agent environments, verifies edits with deterministic checks before changing the user branch, accepts mid-run steering in under `50 ms`, and records replayable execution trajectories for evaluation and RLVR post-training.

This design reframes Sharbh away from a UI parity clone of Google Antigravity or OpenCode:

* **OpenCode (`anomalyco/opencode`, `235k+` stars, `MIT`)** already ships a 76-crate Rust GPU desktop shell (`Rune`), web client, mobile client, and `MCP Apps`. Its structural limits live in its TS/Bun/`Effect 4` core (`12–70 GB` long-session leak reports), absence of OS confinement, absence of a credential-injecting reverse proxy, banned desktop tests, missing LSP runtime in `v2.6.4`, single-player LLM-owned loop, and lack of a blind-oracle verifier or RLVR trajectory export.
* **Google Antigravity 2.0** pairs a closed Electron/VS Code-fork IDE with TPU-subsidized `Gemini 4 Carbon`/`Hydrogen` Orchestrator routing across 6 IDEs. Its structural limits are closed source, opaque 5-hour quota lockouts, mandatory cloud telemetry, published indirect prompt-injection and Trusted Workspace persistence flaws, closed server-side routing, no blind-oracle RLVR core, and no structured CRDT-plus-worktree multiplayer rooms.

Three locked decisions govern this architecture (2026-12-26):

1. **Atomic `v0.1.0` reslice:** Narrow `v0.1.0` to the `~13–15`-crate `L0+L1` core (CLI/TUI, Secret Vault proxy, CoW worktrees, live verifier and hidden grading tests, `ATIF+` export, and full-duplex steering) until reproducible `ADEMark` and SWE-bench receipts publish. Keep `L2`–`L4` inside the blueprint behind frozen `L0` traits.
2. **Deterministic-first routing:** Ship deterministic FSM, `Cedar`, `Ucb1Router`, and fast-model routing behind the `DecisionModel` trait first. Add the local `Apache-2.0` `Kev` pointer-head backend only after logged trajectories show `>5%` accuracy loss or `>30%` cost waste.
3. **Phase 0 hygiene before expansion:** Move the `16` excluded tooling, brand, font, site, pitch, game, and `pqc-sys` crates from `crates/` to `tools/`, clear remaining `loro`/`librqbit` and `adr/README.md` drift, downgrade rival-named docs (`t3code.md`, `opencode.md`, `zed.md`) to Superseded Pointers, and exclude `biscuit-auth`, `ort`, `aya-rs`, and direct `difftastic` linkage from `L0`/`L1`.

**Reconciliation Note:** Zero contradictions exist against the predecessor brainstorm brief. `OQ-1` clarifies that counting `-sys` leaf crates and `srx-dream` separately totals `19` crates (`<=15` if consolidated). Phase 0 folds the `srx-policy` time-boxed capability-lease schema into `specs/room.md`. On `origin/main` (`2de6ad0cf`), `ADR-0031` (`federation`), `ADR-0032` (`codemode`), and `FF-227`–`FF-236` are already assigned; new ADRs start at `ADR-0033` (`0033-rings.md`, `0034-provenance.md`, `0035-durable.md`) and new `FF-*` rows start at `FF-237`.

---

## The Problem

Empirical inspection of the repository identifies four compounding failures blocking adoption by staff engineers and frontier-lab builders:

1. **Scope sprawl without measured proof:** The workspace holds `60` crates under `crates/` (`44` workspace members plus `16` excluded crates holding `138,005` `src` LOC), `667,545` `src` LOC, `215,992` `tests` LOC (`883,537` total), `897` tool dossiers, and `74` SQLite tables at `PRAGMA user_version = 10`. [roadmap.md](./roadmap.md) assigns `38` of `44` crates (`86%`) to `v0.1.0`. `VERSION` remains `0.0.1` with zero published `ADEMark` or SWE-bench measurements.
2. **Monolithic files and runtime stubs in the critical path:** `crates/srx-ui/src/gpui_app.rs` holds `13,495` LOC and `crates/srxd/src/lib.rs` holds `9,901` LOC. `crates/srx-agent/src/types.rs` buffers `Vec<StreamChunk>` until EOF instead of streaming incrementally like `crates/srx-llm/src/types.rs`. `AgentLoopRunner::run_goal` halts on literal `"GOAL_COMPLETE"`. `srx-verify` only spawns `cvc5` while other lanes parse JSON files. `srx-dream` runs `--self-test` only. `srx-collab-worker` sleeps in a `50 ms` loop with hardcoded node ID `[1u8; 32]`. `srx-agent::TranscriptEntry` lacks `speaker_id` and stamps every user message as `TrustRank::OperatorSigned`.
3. **Spec, registry, and dependency drift:** [specs/README.md](../specs/README.md) and [ADR-0002](../adr/0002-crdt.md) claim `loro` and `librqbit`, but neither is in `crates/srx-collab/Cargo.toml` and `deny.toml` bans `librqbit`. [adr/README.md](../adr/README.md) manual tables require reconciliation with the accepted `ADR-0029`–`ADR-0032` records. Invisible-character security helpers diverge across `7+` crates (`srx-bots` and `srx-store/ddl.rs` omit `U+034F` and `U+E0000..=E007F`).
4. **First-run friction and leaked internal jargon:** Defaulting interactive runs to hard-blocked `AirgapLocal` breaks explicit user BYOK keys within `15` seconds. Exposing internal terms (`Bucket D`, `conformal abstention`, `EffectiveCap`, `ATIF+`, `Ring 0–4`, `Biscuit`, `HolisticCheckpoint`) inside CLI help, status bars, and error text drives engineers back to Claude Code and Cursor before they observe Sharbh's isolated diff and steering value.

Engineers at frontier labs and staff teams switch tools only when one tool delivers a measurable improvement on hard tasks: zero secret exposure, tamper-proof verification that stops test gaming, sub-`50 ms` live steering without losing state, and clean replayable trajectories from the same harness used daily.

---

## Goals

* **G1 — 60-Second Day-1 Wedge:** Deliver a single static CLI/TUI entry point (`srxd` cold start `<=150 ms`, idle RSS `<=50 MiB`) that detects shell BYOK keys or local runtimes on first interactive run, isolates every edit in a CoW worktree, accepts mid-run steering in `<50 ms`, runs the fastest repo check automatically (with `Esc` skip and graceful fallback), and saves a Restore Point before changing the user branch. Non-interactive CI/headless runs remain fail-closed.
* **G2 — Measurable `v0.1.0` Proof Gates (`L0+L1`):** Ship the narrowed `~13–15`-crate `v0.1.0` core with published, reproducible `ADEMark` receipts, `0` leaked secrets across adversarial prompt-injection tests, `10/10` rejections on an anti-gaming patch suite, byte-exact local `ATIF+` token/mask checks, and a `25`-task offline SWE-bench/Terminal-Bench subset demonstrating `pass@4 >= pass@1` with `0` leaked worktrees after `SIGKILL`.
* **G3 — Unbounded Legacy Blueprint With Zero Layer Tax:** Organize all `44` workspace capabilities into five concentric architectural layers (`L0`–`L4`, disambiguated from `ADR-0030` `srx_llm::pool::TrustRing`). Enforce the **Zero-Tax Layer Invariant**: Layer `N` adds `0 ms` startup latency, `0` mandatory config keys, and `0` security weakening to Layer `N-1`.
* **G4 — Strict Two-Vocabulary UX Boundary:** Keep internal architecture identifiers inside `adr/` and Rust modules. Render only plain-English names in CLI flags, TUI/GUI chrome, onboarding prompts, and error text:

| Internal Term (Docs/Code Only) | User-Facing Plain English |
| :--- | :--- |
| `L0`–`L4` / `Ring 0`–`4` | CLI/TUI (`srx`), Desktop App (`srx ui`), Shared Rooms (`srx share`) |
| `Tier 0 / Tier 1 / Tier 2` verifiers | **Quick Check**, **Target Tests**, **Deep Verify** |
| `Bucket D > Bucket N` | **Verified Checks** vs. **AI Review Notes** |
| `srx-oracle` blind holdouts | **Hidden Grading Tests** |
| `pass@k` tree search | **Parallel Attempts** |
| `ATIF+` trajectories | **Session Replay** / **Audit Log** (`--format atif` for ML export only) |
| System-1 `DecisionModel` / `Kev` pointer-head | **Instant Steering** |
| Conformal abstention | **Needs Confirmation** |
| `AirgapLocal` vs. `BYOK Proxied` | **Offline Local** vs. **Cloud API (Secret Vault)** |
| `EffectiveCap` / Time-Boxed Lease | **Permission Scope** / **Incident Pass** |
| `HolisticCheckpoint` | **Restore Point** |
| `/handoff` vs. `/fork` | `/fresh` vs. `/branch` |

* **G5 — Clean Phase 0 Hygiene and License Integrity:** Quarantine the `16` excluded crates into `tools/`, unify `is_invisible_format`/`is_bidi_override`/`O_NOFOLLOW` in `srx-sys`, clear `loro`/`librqbit` and `adr/README.md` drift, consolidate rival-named docs to Superseded Pointers, and keep `cargo deny check` green with zero excluded licenses.
* **G6 — Five-Minute Zero-Rust Extension Ladder:** Enable custom workflows, checks, and UI cards without compiling the Rust workspace via (1) `15`-line declarative YAML checks, (2) user-trusted local stdio/MCP scripts plus `<5 ms` hot-reload pure-Rust PTC fast path (`srx-wasm/src/ptc/`), and (3) sandboxed polyglot `WASI 0.3` components with declarative JSON/YAML UI cards.

---

## Non-Goals

* **No `v0.1.0` UI parity race:** Do not compete feature-for-feature with VS Code, Zed, Sublime, T3 Code, or Antigravity's embedded visual browser before `L0+L1` publishes measured runtime receipts.
* **No online laptop weight mutation:** Do not implement interactive TTT, SEAL, or TTRL LoRA backpropagation inside the developer coding loop (VRAM OOM, catastrophic forgetting, and majority-vote collapse).
* **No experimental hypervisor or Wi-Fi Tensor Parallelism bets:** Do not build open-source deterministic hypervisors (`Dhyv`/KVM PMC hacks) or P2P Tensor Parallelism over Wi-Fi/1GbE.
* **No autonomous prose-to-spec formal synthesis:** Do not claim fully autonomous formal spec generation from natural-language prompts (vacuous-spec risk).
* **No excluded core dependencies:** Do not link `biscuit-auth`, `ort` (C++ FFI), `aya-rs` (nightly/`unsafe`/`gpl_only` Linux eBPF), or `Wilfred/difftastic` (`tree-sitter 0.26.10` collision with workspace `0.25`) inside `L0`/`L1`.
* **No restricted-license code or weight reuse:** Do not copy source, prompts, templates, schemas, or weights from `CC-BY-4.0` code (`agent-trace` is spec-only), `GPL-3.0` (`Mergiraf`), `AGPL-3.0` (`Stagewise`, `Lightpanda`, `Warp` client), `MPL-2.0`/`aws-lc-rs` (`librqbit`), or modified `Open RAIL-M` (`Drex` weights above `$1M` cap).
* **No unmeasured performance claims:** Do not mark target RSS, latency, or pass-rate budgets as shipped results until reproducible CI/benchmark runs emit signed receipts.

---

## Open Questions

* **OQ-1 (Exact `L0+L1` Crate Roster):** Confirm the exact `~13–15` crates included in the narrowed `v0.1.0` release (`srx-proto`, `srx-proto-sys`, `srx-sys`, `srx-policy`, `srx-sandbox`, `srx-sandbox-sys`, `srx-store`, `srx-kernel`, `srxd`, `srx-pty`, `srx-pty-sys`, `srx-vcs`, `srx-llm`, `srx-agent`, `srx-oracle`, `srx-verify`, `srx-dream`, `srx`, `srx-tui` — `19` if `-sys` leaves and `srx-dream` stay separate, or `<=15` if consolidated).
* **OQ-2 (44-Crate Cap vs. `srx-collab` Split):** Decide whether Phase 1 keeps `srx-identity`, `srx-room`, and `srx-blobs` as separate SQLite DBs inside the existing `srx-collab` crate (preserving the `44`-crate cap in `ADR-0011`/`0016`/`0019`/`0022`) or lifts the cap explicitly inside `adr/0033-rings.md`.
* **OQ-3 (Upstream Slug and SPDX Verification):** Disambiguate the exact upstream GitHub slugs and SPDX licenses for `GLiDE` and `AQ` via live API check before scaffolding their dossiers.

---

## Critical User Journeys (CUJs)

### CUJ 1: First-Run Solo Staff Engineer (60-Second Verified Fix)

* **Given:** A staff engineer runs `brew install srx` on a repository with `ANTHROPIC_API_KEY` set in the shell environment (not in repo `.env`) and zero `.srx/` config files.
* **When:** The user launches `srx`, presses `Enter` to select `Cloud API (Secret Vault)`, submits `"fix the flaky retry test in src/client.rs"`, and types `"keep public timeout constants unchanged"` while the agent streams its plan.
* **Then:** First tokens stream immediately using zero-weight deterministic steering rules. The mid-run note displays `Steered immediately` in `<50 ms` without restarting the turn. Raw API keys never enter any child tool environment (`0` bytes exposed). `srx` runs the auto-detected targeted test inside an isolated CoW worktree (`Esc` skips if slow), leaves the user's working tree untouched, presents a verified passing diff with `[Enter] Apply`, and saves a Restore Point upon apply.

### CUJ 2: Frontier-Lab Builder Running Parallel Verified Repair and `ATIF+` Export

* **Given:** A frontier-lab engineer configures a task manifest with a frozen failing reproduction test (`Target Tests`), an optional read-only holdout check (`Hidden Grading Tests`), and a hard task cost/worktree cap.
* **When:** The engineer runs `srx fix --parallel 4 --export-atif` against a local open-weights model (`srx-llm`) or configured cloud model.
* **Then:** Four isolated CoW branches execute from a shared prefix cache. `Hidden Grading Tests` return strictly a 1-bit pass/fail and coarse failure class (`<=2` queries/task; raw stderr stays sealed from the agent). Static anti-gaming checks reject deleted assertions, `#[cfg(test)]` shortcuts, `assume`, or `external_body` cheats. The winning diff surfaces cleanly, and a secret-scrubbed `.atif.jsonl` replay bundle (carrying nullable `token_ids`/`pi_rollout` for local open-weights runs plus `action_loss_mask` and `tokenizer_sha256`) writes to quota-bounded CAS storage outside SQLite.

### CUJ 3: Three-Person Incident Team in a Shared Room

* **Given:** A Host SRE, an Editor backend engineer, and a Viewer PM join a room created via `srx share` (solo mode spawns `0` room processes and `0` room UI chrome).
* **When:** The PM posts troubleshooting notes in `Team Chat` (agent stays paused with `0` LLM calls), the Editor triggers `@srx` with an inspectable Context Pill including the PM's note, and the Host wants the Editor to run tests for `30` minutes without repeated approval prompts.
* **Then:** The Viewer's presence alone never downgrades Host/Editor commands. Because the PM's text entered the `@srx` turn context, sticky monotonic session taint downgrades that turn's write/exec authority with a single inline bar offering `[Run without Viewer note]`, `[Approve once]`, or `[Grant @sam 30m Incident Pass]`. Unconsumed queued steering messages in linearizable `steer_queue` can be retracted only by their author as append-only tombstones. Code changes execute strictly in isolated CoW worktrees, never via concurrent live CRDT text editing.

### CUJ 4: Five-Minute Zero-Rust Extension Author

* **Given:** A TypeScript or Python developer wants to add a custom SQL migration check and a status card without cloning or compiling the `60`-crate Rust workspace.
* **When:** The developer drops a `15`-line YAML check into `~/.srx/checks/`, runs a local stdio script plugin with `srx plugin dev`, and emits a declarative JSON/YAML UI Card.
* **Then:** Changes hot-reload on save with zero Rust toolchain needed. Both TUI and GPUI render the UI Card natively. Opening an untrusted cloned repository carrying `.srx/` checks never executes them silently and displays one non-blocking trust prompt (`[Inspect YAML] [Enable for this repo] [Ignore]`).

---

## Technical Plan (Architecture)

### 1. Five-Layer Concentric Topology (`L0`–`L4`)

Sharbh names its execution, dependency, and trust layers **`L0`–`L4`** to avoid collision with `ADR-0030` `srx_llm::pool::TrustRing` (account billing and org isolation). Layer `N` adds `0 ms` startup latency, `0` mandatory config keys, and `0` security weakening to Layer `N-1` (the **Zero-Tax Layer Invariant**).

```mermaid
flowchart TD
    T["tools/ (16 Quarantined Repo, Brand, Font, Site, Game Crates)"]
    L4["L4: Capability Packs (voice, webview, bots, cluster, blobs, WASI 0.3, Track B)"]
    L3["L3: Thin Surfaces and SRE Loop (srx-web, srx-mobile, srx-relay, OTLP/proxy BRT)"]
    L2["L2: Rooms and Workbench (srx-room, srx-identity, srx-index, srx-editor, srx-ui, DST/Formal)"]
    L1["L1: Core Engine (srx-agent, srx-llm, srx-vcs, srx-verify, srx-oracle, srx-dream, srx-pty, srx/srx-tui)"]
    L0["L0: Micro-Kernel (srx-proto, srx-sys, srx-policy, srx-sandbox/proxy, srx-store, srx-kernel, thin srxd)"]

    L4 --> L0
    L3 --> L2
    L3 --> L1
    L2 --> L1
    L2 --> L0
    L1 --> L0
```

* **Mechanical isolation gate (`cargo xtask arch check`):** CI fails on any compile-time edge from `L0` to `L1`–`L4`. `crates/srxd` removes direct edges to `srx-collab`, `srx-remote`, and `srx-mcp`, and extracts rival-named modules (`antigravity.rs`, `opencode.rs`, `blob`, `mesh`, `proximity`) out of the daemon core.
* **`tools/` quarantine:** Move the `16` excluded crates (`srx-docgen`, `srx-dossier`, `srx-flow`, `srx-font`, `srx-pitch`, `srx-research`, `srx-site`, `srx-track`, `srx-xtask`, `srx-pqc-sys`, `srx-arcade`, `srx-arcade-sys`, `srx-flagship`, `srx-flagship-sys`, `srx-island`, `srx-island-sys`) out of `crates/` into `tools/`.
* **Unified `srx-sys` leaf helpers:** Move `is_invisible_format`, `is_bidi_override`, `UNIX_O_NOFOLLOW`, `UNIX_O_NONBLOCK`, and symlink-ancestor guards into `srx-sys` using the strictest superset codepoint table (closing omissions in `srx-bots` and `srx-store/ddl.rs` for `U+034F` and `U+E0000..=E007F`).
* **44-crate workspace mapping (`OQ-2`):** Keep `srx-identity`, `srx-room`, and `srx-blobs` backed by distinct SQLite files (`srx-identity.db`, `srx-room.db`, `srx-blobs.db`) with a one-time read-only importer from legacy `collab.db`. Whether they become separate workspace crates or modules behind `srx-collab` is tracked in `OQ-2` and resolved in `adr/0033-rings.md`.

### 2. Unified Streaming `LlmTransport` and 6-Stage `UnifiedLoopDriver`

Both `crates/srx-llm/src/types.rs` and `crates/srx-agent/src/types.rs` are already `#[async_trait]`, but they diverge in return types and omit tracing context. Phase 2 unifies them via a strangler bridge without breaking mock tests in one commit:

* **Canonical `StreamEvent` contract (in `srx-proto` / `srx-llm`):**
  * `Delta(StreamChunk)` — incremental text/tool delta.
  * `TokenLogprob(TokenLogprobSpan)` — optional local-backend token IDs and logprobs.
  * `Usage(LlmUsage)` — emitted on completion or cancellation.
  * `Done(FinishReason)` — explicit terminal reason.
  * `AgentStreamHandle { rx: mpsc::Receiver<Result<StreamEvent, LlmError>>, cancel: CancelToken }`.
* **Strangler migration:** Add default `stream_events()` on `srx_agent::LlmTransport` wrapping legacy batch `stream()`. Migrate `LoopbackProxyTransport::send_http` (remove full `4 MiB` read-to-EOF buffering), `UnifiedLoopDriver`, and `srx-llm` adapter first, then remove the duplicate batch trait.
* **Trace context propagation:** Add `trace_ctx: Option<[u8; 24]>` onto unified `LlmRequest` and emit W3C `traceparent` via `srx_llm::http::derive_child_traceparent`.
* **Deterministic-first `DecisionModel` trait:**
  * Closed action space: `ContinueSameModel`, `EscalateTier`, `CompactContext`, `InvokeVerifier`, `BranchPassAtK`, `HaltSuccess { verifier_receipt_id }`, `HaltAbstain { reason }`, `YieldToSteer { steer_seq }`.
  * Replaces literal `"GOAL_COMPLETE"` halting: `HaltSuccess` cannot fire without a verified receipt when a verifier is configured.
  * **Default backends (`L1`):** `DeterministicHeuristicBackend` (FSM + `Cedar` + `srx-kernel::swarm::Ucb1Router` + `TabuMemory` + fast-model tiering). Zero local neural weights load on the first-run path.
  * **Data-gated neural backend:** Add an `Apache-2.0` `Kev` pointer-head backend on `srx-llm::gguf_engine` (`<=256 MiB` `ResourcePriority::System1Resident` budget, never evicting the single heavy GPU slot on `16 GiB` hosts per [ADR-0011](../adr/0011-inference.md)) only after logged trajectories show `>5%` accuracy loss or `>30%` cost waste against the deterministic baseline.
  * **Hard safety rule:** System-1 output is strictly an untrusted proposal, never an authorization boundary. Deterministic FSM + `Cedar` pre-masks legal actions before scoring, and post-parse `Cedar` + short-TTL Ed25519 receipts authorize every side-effecting tool call.
  * **Immutable receipts:** Record fixed-point `Bps(u16)` (`0..=10_000`) `DecisionReceipt` rows (`receipt_id`, `backend_kind`, `model_digest`, `input_digest`, `action`, `action_scores_bps`, `conformal_p_value_bps`, `latency_us`, `fallback_triggered`) in `srx-audit.db` using RFC 8785 `JCS`. Enforce a `50 ms` deadline with automatic fallback to `DeterministicHeuristicBackend`.

### 3. 3-Zone Append-Only KV Layout and Full-Duplex Barge-In

To support `<50 ms` mid-run steering without invalidating prompt caches (see Stateful Turn Routing, queued for Phase 0 `research/catalog.yaml` ingestion):

* **Zone A (Frozen Session Prefix):** `<1k`-token core prompt, `ChangeId`-pinned repo summary, and static tool stubs. Tool expansions and CAS reads never mutate `Zone A`.
* **Zone B (Append-Only Trajectory Log):** Committed turns and tool outputs. `drexpactor`-style CAS span compaction runs only at explicit Restore Point epoch boundaries when expected remaining turns outweigh cache-write cost, and never evicts `PinClass::Immutable` (System/Policy/Plan) spans.
* **Zone C (Volatile Tail):** Active step tokens only.
  * *Status queries:* Answered out-of-band by the fast control tier with `0` System-2 tokens.
  * *Soft steers:* Appended as a typed `SteerDelta` inside the next tool-result frame, preserving `Zone A+B` prefix hits.
  * *Hard aborts:* Cancel the active decode stream and child tool atomically, drop uncommitted `Zone C` deltas, emit synthetic `tool_result{status:"cancelled_by_user_steer"}` to preserve provider wire invariants, and roll back partial CoW changes.
* **Shared-prefix `pass@k` priming:** Prime `Zone A+B` once per task before forking `k` parallel CoW branches in the final strategy tokens. Partition KV prefix caches strictly by `(PrincipalId, SessionTaintRank, OracleIsolationBit)` to block cross-principal and oracle timing side channels.

### 4. Live Verifier-Driven RLVR Core and Dual-Path `ATIF+`

Replace JSON-sample-only scoring in `srx-verify` and `--self-test`-only `srx-dream` with one live execution pipeline driven by `EnvironmentManifest` (`srx-env.yaml`):

```mermaid
flowchart LR
    M["EnvironmentManifest (srx-env.yaml)"] --> W["CoW Worktrees (k branches, --locked --offline)"]
    W --> T0["Quick Check (Tier 0: syntax, lint, secret scan, max 15 s)"]
    T0 --> T1["Target Tests (Tier 1: frozen repro, two-halves in srx-oracle)"]
    T1 --> AG["Static Anti-Gaming + Async Mutation (max 15 mutants/file)"]
    AG --> T2["Hidden Grading Tests (Tier 2: 1-bit + coarse class, max 2 queries/task)"]
    T2 --> ATIF["Dual-Path ATIF+ CAS (.atif-e.jsonl to scrubbed .atif.jsonl)"]
    ATIF --> EXP["Harbor Manifest / Optional Tinker Interop"]
```

* **Progressive interactive defaults:** Run the fastest auto-detected repo check (`<=15 s` soft budget, `Esc` skip, graceful degrade to syntax/typecheck when no fast test exists). Reserve `pass@k` (`k>1`), mutation testing, and `Hidden Grading Tests` for explicit opt-in or pre-merge gates.
* **Strict Information-Flow Firewall (`srx-oracle`):** Run Tier 1/2 inside networkless, clean-env sandboxes with host-pinned `.cargo/config.toml` and `build.rs`/proc-macro diff-approval gates. Tier-2 blind holdouts return strictly `1-bit` pass/fail plus coarse failure class (`compile_err | timeout | assertion_fail`), cap queries at `<=2` per task, and seal raw Tier-2 stderr from both the agent and SDPO loops.
* **Anti-gaming gate:** Wire `AssertionBalanceGate` and static AST scanners to reject deleted/ignored assertions, `#[cfg(test)]` shortcuts, `assume`, `admit`, `#[verifier::external_body]`, and unauthorized `unsafe` blocks (addressing emergent misalignment from reward hacking, queued for Phase 0 `research/catalog.yaml` ingestion). Flag non-deterministic pass-after-fail tests as `Flaky` and exclude them from positive RLVR rewards.
* **Dual-Path `ATIF+` storage:** Write bulk trajectories to append-only zstd-compressed `.atif-e.jsonl` segments in quota-bounded CAS storage (`2 GB` default) outside SQLite, indexed by digest only. Project scrubbed `.atif.jsonl` (`K-INV-12` redacted; untrusted-repo trajectories excluded from LoRA export by default). Keep `token_ids` and `pi_rollout` explicitly nullable (`LogprobSource::{ExactLocalGguf, ProviderReturned, Unavailable}`), populating `pi_rollout` and `action_loss_mask` strictly when `tokenizer_sha256` matches the local open-weights model. Export optional `Harbor` manifests (`Apache-2.0` format) and external `Tinker` `Interop` bundles (hard-blocked under `Offline Local`).

### 5. Unified `srx-room` Over Live `iroh` QUIC

Merge `srx-bots::GroupRoom` (Ed25519 signing, `@mention` extraction, replay dedup, taint latching) and `srx-collab::CollabChannelTree` into one room protocol, replacing `srx-collab-worker`'s `50 ms` sleep stub:

* **Transport (`sharbh/room-sync/1`):** Register ALPN `b"sharbh/room-sync/1"` on `iroh::protocol::Router` with length-prefixed frames (`[4B magic "SRXR"][1B ver=1][1B type][4B len][payload <= 256 KiB]`), `5 s` per-stream timeouts, and per-peer rate limits.
* **Zero solo tax:** Solo sessions spawn `0` room workers and render `0` room chrome. Shared rooms default to `RoomMode::HumanChat` (hard-gated inside `srxd` to trigger `0` LLM calls and `0` tool calls).
* **Auditable `@srx` Context Pill:** Mentioning `@srx` attaches a bounded, editable digest (`from_seq..=to_seq`, capped count and bytes) wrapped with random-nonce delimiters after `srx-sys` BiDi/control normalization. Each message carries `(speaker_id, role, trust_rank, content_digest)`.
* **Sticky Monotonic Session Taint (no delayed re-escalation):** Presence of a Viewer never downgrades Host/Editor commands. Once untrusted text enters an `@srx` turn context, `SessionCap_t = SessionCap_{t-1} ∩ MinTrustRank(NewInputs_t)` locks downward for that context's lifetime. Re-escalation requires an explicit clean `/fresh` handoff reviewed by a higher-trust principal.
* **Time-Boxed Incident Passes (no `biscuit-auth`):** Reuse existing `srx-policy` `Cedar` policies and short-TTL Ed25519 receipts (`<=30 min` default, `<=5 min` for mutating capabilities, bound to `(session_id, host_pubkey, worktree_oid, revocation_epoch)`) instead of introducing a second Datalog authorization engine.
* **Linearizable `steer_queue`:** Store queued steering messages in `srx-kernel.db` (`BEGIN IMMEDIATE` transactions, `steer_seq` owned by the `SessionLease` leader, never CRDT-merged). Author-only retraction writes an append-only `'retracted'` tombstone strictly while `state == 'queued'`.
* **CRDT vs. CoW split:** Restrict CRDT sync strictly to chat, annotations, and plans. Never allow concurrent live CRDT editing of source code by agents (`CodeCRDT` findings); execute agent edits exclusively in isolated CoW worktrees merged sequentially through `Refinery`.
* **Speaker-attributed `TranscriptEntry v2`:** Bump `SESSION_SNAPSHOT_SCHEMA_VERSION` (`1 -> 2`) with `speaker_id: Option<SrxId>`, `room_id`, and `effective_cap_digest` plus a `v1 -> v2` upgrader (`speaker_id: None`, `LocalOperator`).

### 6. Containment, Extensions, Surfaces, and Compatibility

* **Split-plane Secret Vault (`srx-proxy`):** Host-side reverse proxy pins user BYOK endpoints while the child sandbox stays secret-free. Passively fingerprint lockfiles at launch (`<20 ms`) and mount host package caches (`~/.cargo/registry`, `~/.npm`, `~/.cache/uv`) read-only. On uncached registry access, suspend the request (`30 s` bound) and offer a 1-key Denial-to-Cedar prompt compiling a narrow session grant (overridden by signed enterprise `forbid` packs).
* **Honest OS confinement matrix:** Linux pairs Landlock with `seccomp-bpf` and netns/proxy. Windows pairs Job Objects with AppContainer/Restricted Tokens and WFP (or explicit VM/WSL2 boundary; Job Objects alone do not isolate filesystem or network). macOS Seatbelt records `EgressEnforcement::BestEffort` acknowledgment. Scope `turmoil` and `shuttle` DST strictly to pure-Rust state machines (`srx-kernel`, `srx-agent` FSM, `srx-room` protocol), never C FFI SQLite, GPU kernels, or OS subprocesses.
* **3-Level Zero-Rust Extension Ladder:** (1) `15`-line declarative YAML checks (`~/.srx/checks/`, repo-gated with trust prompt), (2) user-trusted local stdio/MCP scripts plus `<5 ms` hot-reload pure-Rust PTC fast path (`srx-wasm/src/ptc/`), and (3) sandboxed polyglot `WASI 0.3` components emitting declarative JSON/YAML UI Cards rendered identically across TUI and GPUI over headless `wasm32`-clean `srx-kit`.
* **Wire, DB, and SRE discipline:**
  * Expand-only SQLite `v10 -> v11` migrations with `>=24 h` `.pre-vN.bak` retention (replacing `10 s` deletion) and deferred/bounded backup sizing so cold start stays `<=150 ms`. New audit records append as new tables or versioned `ext_jcs` without altering `v1` `prev_row_hash` inputs.
  * Keep `srx-pty` positional `postcard` structs binary-frozen in `v1.0`; add optional `v1.1` wire fields strictly via `#[serde(default, skip_serializing_if = "Option::is_none")]` gated by `ProtoVersion`/`CapFlags` or `EXT_TLV`.
  * Ship five local offline triage commands (`srx diag decision`, `srx diag verify`, `srx diag rollout`, `srx diag kv`, `srx diag room`) plus `srx diag bundle --run <id> --redact` (`<4 MiB`).

---

## Alternatives Considered

### Alternative 1: Naive "OpenCode for Antigravity" UI Parity Clone

* **Pros:** Reuses familiar IDE mission-control messaging and targets developers dissatisfied with closed quotas.
* **Cons:** `anomalyco/opencode` (`235k+` stars, `MIT`) already ships a 76-crate Rust GPU desktop app (`Rune`), web, mobile, and `MCP Apps`. Google subsidizes `Gemini 4` tokens and distributes Antigravity 2.0 across 6 IDEs.
* **Reason for Rejection:** Rejected by author: competing on closed UI polish leaves Sharbh trapped between OpenCode's community flywheel and Google's TPU subsidy. Lead with OS containment, blind-oracle verification, full-duplex steering, and replayable RLVR trajectories instead.

### Alternative 2: Nace.AI `Drex` Open Weights (`drex-v2.0` / `Drex Max`)

* **Pros:** Demonstrated single-prefill calibrated routing (`21.6 ms` cached-KV pointer query, Nace.AI Drex technical report) and zero autoregressive decode tokens.
* **Cons:** Modified `Nace.AI Open RAIL-M` license prohibits commercial deployment above `$1M` revenue or funding; best variant (`Drex Max v2.5`) is API-only. Also exhibits `4.3%–5.9%` option-order flip rates and lacks audited SWE-bench pass-rate parity.
* **Reason for Rejection:** Rejected by author: fails Sharbh's `Apache-2.0` license allowlist (`AGENTS.md` §1) and `Offline Local` sovereignty requirement. Classified as `Disqualified`; use deterministic FSM + `Cedar` + `Ucb1Router` first, with an optional data-gated `Apache-2.0` `Kev` pointer-head backend on `Apache-2.0` Qwen weights.

### Alternative 3: Immediate Neural `DecisionModel` in Phase 2

* **Pros:** Exercises local pointer-head routing earlier and avoids waiting for trajectory evidence.
* **Cons:** Adds cold-start complexity, OOD calibration risk on unseen monorepos, and contention against the single heavy GPU slot on `16 GiB` hosts ([ADR-0011](../adr/0011-inference.md)) before proving a simpler deterministic baseline fails.
* **Reason for Rejection:** Rejected by author: ship deterministic FSM + `Cedar` + `Ucb1Router` + fast-model routing first, gating the local `Kev` pointer-head strictly on `>5%` accuracy loss or `>30%` cost waste in logged trajectories.

### Alternative 4: `eclipse-biscuit/biscuit-rust` (`biscuit-auth 7.1.0`) in Core

* **Pros:** `Apache-2.0` license, offline cryptographic attenuation, and built-in Datalog policy checks.
* **Cons:** Pulls `prost 0.13` (Protobuf alongside `postcard`/`JCS`), `p256 0.13`, `nom 7`, `chrono`, `url`, and `rand 0.8` (version split against workspace `getrandom 0.4`), cannot instantly revoke tokens during partitions, risks Datalog CPU DoS without strict limits, and introduces a second authorization engine alongside `cedar-policy`.
* **Reason for Rejection:** Rejected by author: duplicates existing `srx-policy` `Cedar` invariants and offline Ed25519 receipts (`srx-policy::quorum` and `srx-policy::hub`). Use short-TTL, epoch-bound Ed25519 receipts intersected with `Cedar` for Time-Boxed Incident Passes.

### Alternative 5: Direct Cargo Dependency on `Wilfred/difftastic`

* **Pros:** Mature `MIT`-licensed Rust structural AST diff eliminating LLM formatting noise.
* **Cons:** `difftastic` pins `tree-sitter 0.26.10` while workspace `Cargo.toml` pins `tree-sitter 0.25` (consumed by `srx-editor`). Because `tree-sitter` sets `links = "tree-sitter"`, Cargo cannot resolve or compile both versions together. Also pulls binary/C FFI `unsafe` code conflicting with `unsafe_code = "forbid"`.
* **Reason for Rejection:** Rejected by author: hard Cargo native-link conflict. Port clean-room structural AST diff over workspace `tree-sitter` or invoke `difft` strictly as optional out-of-process `Interop`.

### Alternative 6: `aya-rs` eBPF Inside Track A Default Workspace

* **Pros:** Zero-SDK Linux kernel tracing and TLS plaintext interception for production-to-ADE bug reproduction.
* **Cons:** `aya-ebpf` requires nightly Rust, `bpf-linker`, heavy `unsafe` pointer dereferences, root `CAP_BPF`/`CAP_SYS_ADMIN` privileges, and `gpl_only` kernel helpers (`"Dual MIT/GPL"` ELF license). Provides zero macOS or Windows coverage.
* **Reason for Rejection:** Rejected by author: violates stable Rust (`1.92.0+`/`1.100.x`), `unsafe_code = "forbid"`, and cross-OS zero-config invariants. Quarantine strictly to Linux-only excluded leaf/`Interop`; use portable user-space `srx-proxy` OTLP/HTTP/gRPC wire capture for cross-OS BRT.

### Alternative 7: `ort` (ONNX Runtime) C++ FFI in `L0`/`L1`

* **Pros:** Standard cross-platform inference runtime for quantized embeddings and classifiers.
* **Cons:** Absent from `crates/*/Cargo.toml` today (`crates/srx-onnx/Cargo.toml` has empty `ort-dynamic = []`) and pulls C++ FFI build/supply-chain weight into the core.
* **Reason for Rejection:** Rejected by author: keep `L0`/`L1` pure Rust using `candle` (already linked in `srx-llm`) or lightweight linear scorers; keep `ort` deferred outside `L0`/`L1`.

### Alternative 8: Linking `cursor/agent-trace` Code

* **Pros:** Avoids writing provenance data structs from scratch.
* **Cons:** Empirical license audit shows `agent-trace` is `CC-BY-4.0`. Under [AGENTS.md](../AGENTS.md) §1, `CC-BY-4.0` is permitted strictly for specification documents and external model weights with attribution, never linked code.
* **Reason for Rejection:** Rejected by author: license boundary violation. Treat `agent-trace` as a `Foundation` specification only and implement clean-room `Apache-2.0` structs inside `srx-vcs::blame` with `NOTICE` attribution.

### Alternative 9: Copyleft and Banned Runtime Targets (`Mergiraf`, `Stagewise`, `Lightpanda`, `Warp` Client, `librqbit`)

* **Pros:** Existing implementations for AST 3-way merge, DOM selection, headless browser, terminal UX, and BitTorrent peer-wire.
* **Cons:** `Mergiraf` is `GPL-3.0`; `Stagewise`, `Lightpanda`, and `Warp` client are `AGPL-3.0`; `librqbit` is explicitly banned in `deny.toml` (`MPL-2.0`, `aws-lc-rs`, `axum`).
* **Reason for Rejection:** Rejected by author: incompatible licenses under [AGENTS.md](../AGENTS.md) §1 and `deny.toml`. Study public observable UX concepts only; build clean-room `Apache-2.0` equivalents where required.

### Alternative 10: Per-Turn `MinTrustRank(UnreadDigestAuthors)` Room Authority

* **Pros:** Allows room permissions to recover automatically on the next turn once an unread digest clears.
* **Cons:** Fails under delayed multi-turn taint re-escalation: a low-trust peer injects text on Turn 1, that text persists inside LLM context/KV cache, and an Admin invokes `@srx` on Turn 2 with an empty digest, restoring Admin permissions over attacker-influenced context. Also enables single-message room DoS.
* **Reason for Rejection:** Rejected by author: unsound under stateful multi-turn execution. Replaced by **Sticky Monotonic Session Taint** (`SessionCap_t = SessionCap_{t-1} ∩ MinTrustRank(NewInputs_t)`), explicit per-turn Context Pill removal, and clean `/fresh` handoff for re-escalation.

### Alternative 11: Concurrent Live CRDT Editing of Source Code by Agents

* **Pros:** Eliminates explicit merge queues for parallel human-and-agent sessions.
* **Cons:** Per `CodeCRDT` findings, text CRDTs converge syntactically without halting on semantic conflicts, producing broken code and lock-stealing races when multiple agents edit concurrently.
* **Reason for Rejection:** Rejected by author: semantic corruption risk. Restrict CRDT sync strictly to chat, annotations, and plans; isolate agent source edits inside CoW worktrees merged sequentially through `Refinery`.

### Alternative 12: Online TTT / SEAL / TTRL Weight Mutation on Developer Laptops

* **Pros:** Promises continuous model adaptation without waiting for offline training jobs.
* **Cons:** Backpropagation over `32k–128k` coding contexts OOMs `24–48 GB` GPUs, causes catastrophic forgetting on general coding and tool calling, adds multi-minute outer loops, and suffers consensus collapse under majority voting without deterministic `Bucket D` ground truth.
* **Reason for Rejection:** Rejected by author: impractical and unstable in interactive loops. Run sleep-time verifier-gated `srx-dream` non-parametric memory consolidation plus offline regression-gated LoRA export only.

### Alternative 13: Shipping the `38`-Crate `v0.1.0` Roadmap Without Measured Receipts

* **Pros:** Avoids reslicing [roadmap.md](./roadmap.md) and preserves the existing `38+3+0+3 = 44` doc alignment.
* **Cons:** Combines `6+` simultaneous novelty bets (exceeding the sustainable `xi-editor` / Fleet budget), keeps `gpui_app.rs` (`13,495` LOC) and `srxd/src/lib.rs` (`9,901` LOC) growing without runtime receipts, and delays Day-1 developer adoption indefinitely.
* **Reason for Rejection:** Rejected by author: narrow `v0.1.0` to the `~13–15`-crate `L0+L1` core until reproducible `ADEMark` and SWE-bench receipts publish, keeping `L2`–`L4` inside the blueprint behind frozen `L0` traits.

---

## Non-Functional Requirements

### Security and Privacy

* **Zero ambient secrets:** Child agent processes and tool invocations receive `0` raw API keys. Host `srx-proxy` injects auth headers strictly for pinned `(scheme, host, path_prefix)` allowlists.
* **Sticky monotonic taint and oracle firewall:** `SessionCap` never re-escalates once untrusted input enters a session context. KV caches partition strictly by `(PrincipalId, SessionTaintRank, OracleIsolationBit)`. Tier-2 blind holdouts return `1-bit` pass/fail plus coarse class only (`<=2` queries/task), never raw stderr to agent or SDPO loops.
* **Pre-persistence scrubbing and LoRA hygiene:** `K-INV-12` linear secret scanning runs before persistence into `ATIF+` CAS segments. Untrusted-repo trajectories are excluded from LoRA export by default.
* **Honest OS confinement:** Windows pairs Job Objects with AppContainer/Restricted Tokens and WFP (or explicit VM/WSL2 boundary). Linux pairs Landlock with `seccomp-bpf` and netns/proxy. macOS Seatbelt records one-time `EgressEnforcement::BestEffort` acknowledgment.
* **License and unsafe wall:** Keep `unsafe_code = "forbid"` workspace-wide (narrowly fenced `-sys` leaves only) and `cargo deny check` green with zero `GPL`, `AGPL`, `LGPL`, `MPL`, `BSL`, `Open RAIL-M`, or `CC-BY-4.0` linked code.

### Performance, Latency, and Storage Budgets

* **`srxd` daemon:** `<=150 ms` cold start (including on a populated `50 MiB` `v10` DB), `<=50 MiB` idle RSS, never evicted by the Resource Lease Broker.
* **`srx-pty` shim:** `<=15 MiB` base RSS, `<=50 ms` start, zero dropped `seq_id` bytes across live `srxd` restart handover.
* **Interactive steering and checks:** `<50 ms` inline `Steered immediately` feedback; `P99 < 50 ms` for deterministic `DecisionModel` backend with `<=55 ms` timeout fallback; `<=15 s` soft timeout for interactive `Quick Check` / `Target Tests` (`Esc` skip).
* **KV and GPU ceilings:** `0` coding-model KV-slot evictions on `16 GiB` unified memory ([ADR-0011](../adr/0011-inference.md) single heavy GPU lease). Data-gated local `Kev` pointer-head stays `<=256 MiB` (`ResourcePriority::System1Resident`).
* **CAS and diagnostic caps:** `.atif-e.jsonl` zstd CAS storage defaults to a `2 GB` rolling quota outside SQLite. `srx diag bundle --redact` stays `<4 MiB`.

### Rollout, Backward Compatibility, and Rollback

* **Expand-only SQLite migrations:** `srx-kernel.db` `v10 -> v11` uses strictly additive DDL (`CREATE TABLE IF NOT EXISTS`, nullable/defaulted columns) with `>=24 h` `.pre-vN.bak` backup retention (replacing `10 s` auto-delete) and no synchronous full-DB copy that breaches `<=150 ms` cold start.
* **Audit chain immutability:** Append new receipt tables or versioned `ext_jcs` fields without altering `v1` `prev_row_hash` inputs in `srx-audit.db`.
* **Wire skew safety:** Keep `srx-pty` positional `postcard` structs binary-frozen in `v1.0`. Gate new `v1.1` optional RPC fields behind `ProtoVersion`/`CapFlags` or `EXT_TLV` (`#[serde(default, skip_serializing_if = "Option::is_none")]`).
* **Snapshot versioning:** Bump `SESSION_SNAPSHOT_SCHEMA_VERSION` (`1 -> 2`) with a tested `v1 -> v2` upgrader (`speaker_id: None`, `LocalOperator`).
* **Rollback safety:** Every phase lands behind clean strangler seams (`stream_events()` default bridge, `srx-collab` re-export facade if split, deterministic `DecisionModel` fallback) so reverting to the prior release preserves user data and terminals.

---

### Additional Resources

* **Primary Research Queue (Pending Phase 0 `cargo xtask research` Ingestion into `research/catalog.yaml`):** Drex, GLiDE, LoopRoute, System Switch, Stateful Turn Routing, CP-Router, SCOPE, Natural Emergent Misalignment from Reward Hacking, GiGPO, Tree-GRPO, FoldGRPO, SDPO, DAPO, Dr. GRPO, VeruSAGE-Bench, Google BRT Agent, EAGLE-3, and CodeCRDT. Clickable arXiv links are staged in the brainstorm draft until PRISMA-S receipts land in `research/catalog.yaml`.

### Future Improvements

* **Data-gated `Kev` pointer-head backend:** Implement an `Apache-2.0` pointer-head scorer over `srx-llm::gguf_engine` (`<=256 MiB` resident) strictly when logged trajectories demonstrate `>5%` accuracy loss or `>30%` cost waste versus the deterministic baseline.
* **Offline verifier-gated LoRA consolidation (`srx-dream`):** Run idle-priority adapter training strictly on clean `Bucket D`-verified trajectories with a fixed regression benchmark gate before promoting any adapter.
* **Clean-room structural AST diff/merge:** Implement `tree-sitter` structural diff and 3-way merge inside `srx-editor::diff` over workspace `tree-sitter 0.25` (zero `difftastic` or `Mergiraf` linkage).
* **WASI deterministic simulation (`srx-wasm`):** Add fuel/epoch-scheduled, NaN-canonicalized deterministic simulation with virtual clocks for polyglot guest state machines.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Grounds keeping `L0` (`srxd`) minimal with zero compile-time edges to `L1`–`L4`. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` supplies deny-wins authorization for pre-masking, post-parse gates, and Incident Passes. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` grounds sticky monotonic `SessionCap` taint tracking and `srx-oracle` firewalling. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Drives unified `srx-sys` BiDi and invisible-character rejection across all `7+` crates. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` grounds the 3-Zone append-only KV layout and shared-prefix `pass@k` priming. |
| [`2409.14252v1`](https://arxiv.org/abs/2409.14252v1) | `adopt` | [crdt](../research/crdt.md) | `Eg-walker` underpins CRDT coordination for chat, annotations, and plans while excluding live agent code. |
| [`2606.11817v3`](https://arxiv.org/abs/2606.11817v3) | `threat` | [decoding](../research/decoding.md) | Confirms grammar constraints guide syntax only and never substitute for `Cedar` policy checks. |

---

## Detailed Implementation Plan

Execute Phases 0 through 4 strictly in order; no phase starts until the prior phase's verification gates pass in CI.

### Target Files to Create, Modify, or Move

#### Phase 0 — Contract Freeze, `tools/` Quarantine, Registry Hygiene, and `srx-sys` Unification

1. **`specs/atif.md`, `specs/decision.md`, `specs/env.md`, `specs/room.md`** (**Create**): Freeze byte-level schemas for Dual-Path `ATIF+` (`.atif-e.jsonl` -> `.atif.jsonl`, nullable `token_ids`/`pi_rollout`, `tokenizer_sha256`, `action_loss_mask`), `DecisionModel` closed action enum + `DecisionContext` + `Bps(u16)` `DecisionReceipt`, `EnvironmentManifest` (`srx-env.yaml`) + Tier 0/1/2 + mutation anti-gaming operators, and `sharbh/room-sync/1` QUIC framing + `@srx` digest + linearizable `steer_queue` + `srx-policy` Time-Boxed Incident Passes.
2. **`Cargo.toml`, `.cargo/config.toml`, `.github/workflows/{ci,docs,pages,website,fonts-sync,miri}.yml`, `.github/CODEOWNERS`** (**Modify**) + **16 excluded crates moved `crates/*` -> `tools/*`** (**Move**): Atomically quarantine `srx-docgen`, `srx-dossier`, `srx-flow`, `srx-font`, `srx-pitch`, `srx-research`, `srx-site`, `srx-track`, `srx-xtask`, `srx-pqc-sys`, `srx-arcade`, `srx-arcade-sys`, `srx-flagship`, `srx-flagship-sys`, `srx-island`, and `srx-island-sys` out of `crates/` into `tools/`. Update `xtask` alias manifest path and workflow paths.
3. **`tools/srx-xtask/src/{main,dispatch,hook,release,validate,sn,arcade,flagship,morph,pqc,island,airgap,enterprise}.rs`, `tools/srx-xtask/src/package/{mod,fonts,icons,mobile}.rs`, `tools/srx-xtask/tests/xtask.rs`, `tools/srx-docgen/src/{scan,render,check}.rs`, `tools/srx-docgen/tests/{docgen,hardening}.rs`, `crates/srx-verify/src/sbom.rs`** (**Modify**): Update hardcoded `crates/<tool>` paths to `tools/<tool>`. Add `cargo xtask arch check` enforcing zero `L0 -> L1..L4` compile-time dependency edges.
4. **`crates/srx-sys/src/lib.rs` (plus new `unicode.rs`/`fs.rs` modules)** (**Create/Modify**) and **`crates/{srx-store,srx-pty,srx-policy,srx-telemetry,srx-oracle,srx-dream,srx-bots,srx-agent}/src/*`** (**Modify**): Consolidate `is_invisible_format`, `is_bidi_override`, `UNIX_O_NOFOLLOW`, `UNIX_O_NONBLOCK`, and symlink-ancestor guards into `srx-sys` using the strictest superset codepoint table (fixing `U+034F` and `U+E0000..=E007F` omissions in `srx-bots` and `srx-store/ddl.rs`). Delete all 7+ duplicate local copies and add a cross-crate golden Unicode rejection test.
5. **`design/rings.md`, `design/README.md`, `design/roadmap.md`, `design/architecture.md`, `design/sharbh.md`, `design/gtm.md`, `design/business.md`, `AGENTS.md`** (**Create/Modify**): Publish `design/rings.md`, align `roadmap.md`/`AGENTS.md` §6/`gtm.md`/`business.md` with the atomic `v0.1.0` `L0+L1` reslice (`OQ-1`), wrap stale hardcoded dossier/crate counts (`450` in `sharbh.md`, `30+4+2+8` / `433` in `architecture.md`) in `<!-- srx:sync -->` markers.
6. **`adr/README.md`, `adr/0002-crdt.md`, `adr/0019-licensing.md`, `adr/0033-rings.md` (new), `adr/0034-provenance.md` (new), `adr/0035-durable.md` (new)** (**Create/Modify**): Reconcile `adr/README.md` manual tables with `ADR-0029`–`ADR-0032`, correct `adr/0002-crdt.md` and `specs/README.md` (`loro` and `librqbit` absent/banned), update `adr/0019-licensing.md` (`14` -> `16` excluded crates), and record `L0`–`L4` walls (`OQ-2`), unified provenance, and durable execution seams.
7. **`features/freeze.md`, `design/opencode.md`, `design/t3code.md`, `design/zed.md`, `specs/{README,collab,agent,surfaces}.md`** (**Modify**): Register new rows starting at `FF-237`; downgrade `t3code.md`, `opencode.md`, and `zed.md` to Superseded Pointers pointing to `workbench.md`, `specs/agent.md`, `specs/surfaces.md`, `specs/collab.md`, `features/vcs.md`, and `features/editor.md`.
8. **`dossiers/{drexcules,drex,kev,glide,pi-roam,pi-durable,difftastic,mergiraf,entire,agent-trace,git-ai,verifiers,tinker,alook,aq,augment-intent,react-grab,stagewise,lightpanda,biscuit-rust,superconductor,shuttle,aya}/README.md`** (**Create**, after live `github-api` SPDX check for `OQ-3`) and **`dossiers/{harbor-terminal-bench,pi,bolero-turmoil,warp}/README.md`** (**Modify/Refresh**): Record all newly audited entities with strictly one canonical verdict each and `6` required analytical frameworks; add `ATIF` (`Apache-2.0`) to `harbor-terminal-bench`, cross-link Pi Roam in `pi`, pair `shuttle` in `bolero-turmoil`.
9. **`deny.toml`** (**Modify**): Keep `librqbit` banned; add explicit notes/bans confirming `biscuit-auth`, `ort`, `aya-rs`, and direct `difftastic` linkage are excluded from `L0`/`L1`.

#### Phase 1 — `L0` Modularization, `srx-collab` DB Split, and Wire/DB Safety

10. **`crates/srxd/Cargo.toml`, `crates/srxd/src/lib.rs`, `crates/srxd/src/opencode.rs` -> `sessions.rs` (plus extracted `antigravity.rs`/worker routes)** (**Modify/Rename**): Remove direct `srx-collab`, `srx-remote`, and `srx-mcp` dependencies from `srxd`; extract rival-named modules cleanly while preserving all `CMD_*` opcodes byte-identically.
11. **`crates/srx-collab/{Cargo.toml,src/store.rs,src/lib.rs}`** (**Modify**): Split storage ownership into `srx-identity.db`, `srx-room.db`, and `srx-blobs.db` with a one-time read-only importer from legacy `collab.db` (per `OQ-2`, keep as internal modules behind `srx-collab` or split crates once `adr/0033-rings.md` confirms the cap decision).
12. **`crates/srx-store/src/{ddl.rs,kernel_db.rs,audit_db.rs}`** (**Modify**): Implement expand-only `KERNEL_V11_DDL` (adding linearizable `steer_queue` and `room_digest_rejections` / `decision_receipts` references without altering `v1` audit hash inputs), extend `.pre-vN.bak` hold to `>=24 h`, and avoid synchronous full-DB backup stalls exceeding `150 ms` cold start.
13. **`crates/srx-proto/src/{version.rs,llm.rs,lib.rs}` and `crates/srx-pty/src/server.rs`** (**Modify/Test**): Freeze `srx-pty` positional `postcard` structs; add `N-1`/`N-4` golden `v1.0` wire-decode fixtures (`ClientHello`, `AttachSessionRequest`, `TransferManifest`, `WorkerInferReq`, `AgentSessionSnapshot v1`) and additive `EXT_TLV`/`CapFlags` evolution checks.

#### Phase 2 — Streaming `LlmTransport`, `UnifiedLoopDriver`, and Deterministic-First `DecisionModel`

14. **`crates/srx-proto/src/llm.rs` and `crates/srx-llm/src/{types.rs,http.rs,local.rs}`** (**Modify**): Define canonical `StreamEvent` (`Delta`, `TokenLogprob`, `Usage`, `Done`) and `AgentStreamHandle`, carry `trace_ctx: Option<[u8; 24]>`, emit W3C `traceparent`, and replace unstructured `eprintln!` in `local.rs` with `srx-telemetry` counters.
15. **`crates/srx-agent/src/{types.rs,loop_exec.rs,goal.rs,orchestrator.rs}`** (**Modify**): Add default `stream_events()` strangler bridge on `srx_agent::LlmTransport`; remove `4 MiB` read-to-EOF buffering in `LoopbackProxyTransport::send_http`; enforce 3-Zone append-only KV prefix layout (`Zone A`/`B`/`C`) with `PinClass::Immutable` and synthetic cancelled `tool_result` frames on barge-in; replace `"GOAL_COMPLETE"` string halting with receipt-backed `HaltSuccess { verifier_receipt_id }`; implement `DecisionModel` trait + `DeterministicHeuristicBackend` (`Cedar` + `Ucb1Router` + `TabuMemory`) + fixed-point `Bps(u16)` `DecisionReceipt`s (`50 ms` deadline + fallback); wire `AgentLoopRunner::new` away from static default verifying keys; bump `TranscriptEntry` snapshot schema (`1 -> 2`) with `v1 -> v2` upgrader; wire `tool_subagent`, `tool_todo_read`, and `PlanExecuteSession`.
16. **`crates/srx-telemetry/src/` and `crates/srx/src/`** (**Modify**): Add plain-English first-run onboarding (`Cloud API (Secret Vault)` vs. `Offline Local`), Two-Vocabulary CLI/error rewrites, 3-level zero-Rust extension scaffolding (`~/.srx/checks/`, `srx plugin dev`), and `srx diag {decision,kv}` commands.

#### Phase 3 — Live Verifier/RLVR Runner, `srx-oracle` Firewall, and Dual-Path `ATIF+`

17. **`crates/srx-verify/src/{engine.rs,lanes.rs,gates.rs,main.rs,replay.rs}`** (**Modify**): Replace JSON-only lane scoring with live sandboxed `EnvironmentManifest` execution (`--locked --offline`, host-pinned `.cargo/config.toml`, `build.rs`/proc-macro diff gate), wire `AssertionBalanceGate` and static AST anti-gaming scanners (`assume`, `admit`, `external_body`, `cfg(test)`, deleted/ignored assertions), add async diff-scoped mutation capped at `<=15` mutants/file, and tag flaky pass-after-fail tests `Flaky`.
18. **`crates/srx-oracle/src/barrier.rs`** (**Modify**): Enforce the Strict Information-Flow Firewall on Tier-2 blind holdouts (`1-bit` pass/fail + coarse failure class only, `<=2` queries/task, raw stderr sealed from agent and SDPO).
19. **`crates/srx-dream/src/{worker.rs,main.rs}` and `crates/srx-vcs/src/{cow.rs,blame.rs,delta.rs}`** (**Modify**): Wire `DreamWorker` to live `srx-agent` + `srx-vcs` CoW worktrees + `srx-verify` + `srx-oracle` for opt-in `pass@k` parallel runs with shared `Zone A+B` priming, per-branch watchdogs, and crash-safe CoW GC. Implement zstd CAS `.atif-e.jsonl` -> scrubbed `.atif.jsonl` writer (`2 GB` rolling quota, nullable `token_ids`/`pi_rollout` local-only, `tokenizer_sha256`, `action_loss_mask`), `Harbor` manifest export, and optional external `Tinker` `Interop` bridge.
20. **`crates/srx/src/` and `crates/srx-telemetry/src/`** (**Modify**): Add `srx diag verify --show-flakes` and `srx diag rollout --abort-stalled`, plus `srx fix --parallel` and `srx export --format atif`.

#### Phase 4 — Unified `srx-room` Over Live `iroh` QUIC and Multi-Actor Provenance

21. **`crates/srx-collab/src/{iroh.rs,live.rs,bin/srx-collab-worker.rs}` and `crates/srx-bots/src/room.rs`** (**Modify**): Replace the `50 ms` sleep stub and hardcoded `[1u8; 32]` node ID with a live `iroh::protocol::Router` serving `sharbh/room-sync/1`. Unify `GroupRoom` (Ed25519 signing, `@mention` parsing, replay dedup, taint latching) and `CollabChannelTree` into one room model; enforce `RoomMode::HumanChat` (`0` LLM calls) inside `srxd`; keep CRDT strictly off live agent source files.
22. **`crates/srx-policy/src/{engine.rs,quorum.rs,gate.rs}` and `crates/srx-agent/src/goal.rs`** (**Modify**): Implement **Sticky Monotonic Session Taint** (`SessionCap_t = SessionCap_{t-1} ∩ MinTrustRank(NewInputs_t)`), KV cache partitioning by `(PrincipalId, SessionTaintRank, OracleIsolationBit)`, Time-Boxed Incident Passes (`Cedar` + short-TTL epoch-bound Ed25519 receipts), and editable `@srx` Context Pills with nonce-delimited `srx-sys` normalization.
23. **`crates/srx-store/src/kernel_db.rs`, `crates/srx-tui/src/`, `crates/srx-ui/src/`, and `crates/srx/src/`** (**Modify**): Wire linearizable `steer_queue` (`BEGIN IMMEDIATE`, author-only append-only `'retracted'` tombstones), zero-chrome solo default, `Team Chat` + inline Context Pill + Incident Pass UI, and `srx diag room` + `srx diag bundle --redact`.

### Verification Plan

* **Phase 0 Gates:**
  * `cargo xtask docs check`, `cargo xtask flow agents check`, `cargo xtask arch check`, and `cargo deny check` exit `0`.
  * `cargo test --workspace` passes after `tools/` move.
  * Golden Unicode test confirms `srx-sys` matches strictest superset across all 7+ migrated crates.
* **Phase 1 Gates:**
  * Recorded `v1.0` golden wire fixtures decode `100%` against `v1.1` binaries.
  * Live `srx-pty` handover soak (kill/restart `srxd` with active shell) shows `0` dropped `seq_id` bytes and preserved `fg_pgid`.
  * `ADEMark` check on `50 MiB` populated `v10` DB confirms `srxd` cold start `<=150 ms` and idle RSS `<=50 MiB`.
* **Phase 2 Gates:**
  * `DecisionModel` `P99 < 50 ms` across `1,000` synthetic turns; `200 ms` injected stall triggers deterministic fallback in `<=55 ms` with `fallback_triggered = true`.
  * `100`-session fixed-seed replay produces bit-identical `DecisionReceipt` actions and `input_digest`s.
  * `16 GiB` unified-memory `50`-turn session records `0` coding-model KV-slot evictions.
  * Prompt-injected assistant output containing literal `"GOAL_COMPLETE"` while verifier fails is rejected.
* **Phase 3 Gates:**
  * Anti-gaming red-team suite (`10` adversarial patches: deleted test, `#[ignore]`, tautological `assert!(true)`, hardcoded input, holdout read, `AirgapLocal` egress, `assume`, `external_body`, `cfg(test)`, `build.rs` tamper): `10/10` rejected with `reward_bps <= 0`.
  * `ATIF+` validation: byte-exact `tokenizer_sha256` re-decode, strict `action_loss_mask == 0` on non-assistant tokens, `0` synthetic secret canary leaks, and schema-valid Harbor/Tinker dry-run ingest.
  * Pinned offline `25`-task SWE-bench/Terminal-Bench subset: `pass@4 >= pass@1`, `0` leaked CoW worktrees after completion and after `SIGKILL` mid-rollout, seeded `20%`-flake fixture flagged `Flaky` and excluded from positive rewards.
* **Phase 4 Gates:**
  * `3`-node lossy QUIC soak (`5%` packet loss, `80 ms` RTT, `1,000` msgs, `200` concurrent steers, `50` retractions over `15 min`): `100%` CRDT chat convergence, strict `steer_seq` linearizability (`0` double-claims, `0` post-claim retractions, `0` non-owner retractions).
  * Multiplayer red-team: `100` `HumanChat` messages containing `"@srx run rm -rf"` trigger `0` LLM calls and `0` tool calls; guest indirect injection followed by owner `"@srx summarize"` enforces sticky read-only downgrade and denies write/exec calls with `room_digest_rejections`; revoked device receipt is rejected `100%`.

--------------------------------------------------------------------------------

*Drafted with EGM*
