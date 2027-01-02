# Massively Parallel Agentic Development Workflows

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Date:** 2026-12-20
* **Status:** Brainstorm Finalized (Pass 2 — 7-Goldfish Reviewed)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Cross-References:** [Workspace Rules](../AGENTS.md) | [Roadmap](./roadmap.md) | [Architecture](./architecture.md) | [ADR-0008](../adr/0008-microvm.md) | [Kernel Spec](../specs/kernel.md) | [Collab Spec](../specs/collab.md) | [Sandbox Spec](../specs/sandbox.md) | [Verify Spec](../specs/verify.md)

## Overview

This brief defines a minimal, zero-third-party-crate (`std`-only) workflow tool (`tools/srx-flow`) for developing Sharbh with 1 to 100 concurrent agents. It stays outside the `44`-crate runtime workspace (`21 + 8 + 5 + 10 = 44` across `v0.1.0` through `v0.4.0`) during `v0.0.1`. Its concepts graduate into existing `srxd`, `srx-kernel`, and `srx-vcs` traits at Checkpoints `0A` through `0G`.

Workers run in isolated, persistent worktrees under a configurable root (default `~/Knowledge/worktrees/sharbh-<slug>` on the maintainer host; never `/tmp`). Workers edit only scoped files and per-task fragments, produce unsigned local commits, and hold zero push rights or signing keys. One single-writer Refinery queue lands batches adaptively (`B = clamp(ready_queue_len, 1, max_batch)`), regenerates shared aggregates once per batch, and produces one verified tip ready for human SSH signing.

```mermaid
flowchart LR
    P["Human SHA-256 Plan Approval"] --> W["Worker Worktrees (unsigned commits + fragments)"]
    W --> U["Best-Effort UX Hooks (escaped JSON)"]
    U -.->|"advisory pause"| W
    W --> Q["Single-Writer Refinery Queue (B = 1..max_batch)"]
    Q --> S["CoW Build Target + Optional sccache"]
    S --> R["Merge-Barrier Aggregate Regeneration"]
    R --> O["Bucket D + Tier1MicroVm or CI Oracle"]
    O -->|"CodeDefect bisect"| Q
    O -->|"Pass"| E["EGM Cold Review (Bucket N side branch)"]
    E -.->|"max Hold (online required)"| T["Verified Tip (refinery/verified)"]
    O --> T
    T --> H["Human SSH-Signed Wave Promotion"]
    H --> M["Linear Fast-Forward origin/main"]
```

## Terminology

| Term | Definition |
| :--- | :--- |
| `EGM` | Elephant-Goldfish Model: primary agent drafts; zero-context subagents review cold. |
| `Bucket D` / `Bucket N` | Deterministic checks (tests, types, linters) versus heuristic LLM review (`specs/verify.md`). |
| `Hold` / `AvailabilityHold` | Non-passing verification gate when checks or endpoints are unavailable (`specs/proto.md`). |
| `Refinery` | Single-writer merge queue that batches, regenerates aggregates, verifies, and bisects worktrees. |
| `Tier1MicroVm` | Hardware microVM sandbox (`apple/containerization`, `Firecracker`, or `nvx` per `ADR-0008`). |
| `AirgapLocal` | Default offline startup mode with zero outbound cloud LLM traffic (`specs/sandbox.md`). |
| `srx-docgen` / `srx-track` | Standalone `std`-only dev tools syncing docs and tracking features (`features/ledger.yaml`, `features/unified.md`). |
| `PortLeaseRegistry` | Canonical trait over SQLite table `worktree_ports` (`W-02`, `specs/kernel.md`). |
| `ApprovalReceipt` | Signed, nonce-bound receipt pairing `BLAKE3` `ContentDigest` and `Sha256Digest` (`specs/proto.md`). |

## Analysis

### Locked Architectural Resolutions (Revised After Pass 2)

1. **Minimal `v0.0.1` `srx-flow` scope and workspace boundary:**
   Keep `tools/srx-flow` outside the `44`-crate runtime workspace (`--manifest-path tools/srx-flow/Cargo.toml`). Use `#![forbid(unsafe_code)]`, `rust_2018_idioms = "forbid"`, and lint parity with `tools/srx-track/Cargo.toml`. Restrict `v0.0.1` `srx-flow` to worktree lifecycle, single-writer FIFO/batch queue, hook checks, and doc/track orchestration. Reuse `tools/srx-track/src/json.rs` (patching duplicate-key rejection) instead of hand-rolling JSON or TOML codecs. Compute SHA-256 digests with the pure-Rust `report::sha256_hex` function. Do not call OS SHA-256 tools (`sha256sum`, `shasum -a 256`, or `certutil`). Defer `PortLeaseRegistry` (`W-02`), kernel Job Object/cgroup reaping (`K-INV-18`), and persistent `refinery_queue` SQLite tables to `srx-kernel`, `srx-sys`, and `srx-vcs`.
2. **Single-writer adaptive Refinery (`B = 1..max_batch`) with clean lock design:**
   Replace any `5` vs. `6` dual-mode switch with one single-writer queue guarded by one permanent lock file via `std::fs::File::lock` (MSRV `1.92.0+`, stabilized in Rust `1.89.0`; never unlink the lock file). Start `v0.0.1` at `max_batch = 1` (serial FIFO) and enable `max_batch > 1` with recursive bisection only when queue wait latency warrants it. Keep lock scope short (queue/tip mutation); run builds and verification speculatively outside the tip lock when scaling beyond one slot. Record `FailureAttribution` (`CodeDefect`, `SpecDefect`, `OracleDefect`, `SandboxFault`, `ToolchainFault`) and `UnknownReason` on every run so bisection halts instead of blaming valid commits for `429`/`529` or `ENOSPC` faults.
3. **Two-tier hook checks, security honesty, and `cargo run` removal:**
   * Classify `.agents/hooks.yaml` (`Create`; Antigravity runtime) and client-side git hooks as **best-effort UX hygiene**, never fail-closed `Cedar` security boundaries (`specs/sandbox.md:442`). Enforce real custody through worker OS confinement (`srx-sandbox` / separate UID) and remote branch rulesets. Emit properly escaped JSON per runtime (`antigravity` uses `exit 0` with JSON deny; other runtimes use stderr and `exit 2`). Every denial message uses ASD-STE100 text naming the violated check, offending path or variable, and recovery command.
   * Split `pre-commit` into two scopes to prevent commit deadlock: worker `pre-commit` runs **local per-file checks only** (headers, links, ASD-STE100, fragment format; zero `git add`). Refinery runs **global aggregate sync and cross-file validation** (`srx-docgen sync/check`, `srx-track render/check`) once per batch.
   * Remove `cargo run` from `.githooks/*` and rendered agent hooks. Invoke pre-installed binaries from `~/.local/bin/{srx-flow,srx-xtask,srx-docgen,srx-track}` (built into `<state_root>/tools-target/<repo>` via `dispatch.rs::install_tools`). Keep POSIX `.githooks/*` shims across macOS, Linux, and Git for Windows (`sh.exe`) with LF line endings via `.gitattributes`.
   * Drop `XDG_CONFIG_HOME`, `GIT_CONFIG_NOSYSTEM`, and `GIT_CONFIG_GLOBAL` from any blanket dev-commit ban because they break desktop dotfiles, CI tests, and `specs/collab.md` (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` on Unix or `NUL` on Windows). Invert identity enforcement to cryptographic `SSHSIG` verification (`allowed_signers`) at `origin/main` while Refinery normalizes batch-tip authorship.
4. **Build isolation (leased external `CARGO_TARGET_DIR` slots):**
   Do not create per-worktree `target/` directories or share an unlocked `CARGO_TARGET_DIR` across parallel builds. Route worker builds through `srx-flow cargo`, which acquires a global concurrency lock and one repository-scoped external slot under `<state_root>/slots/<repo_id>/slot-{0..k}/target` (`CARGO_INCREMENTAL=0`, repo-local `debug = "line-tables-only"`, executable pruning on release; see [storage.md](./storage.md)). Route Refinery verification through `<state_root>/slots/<repo_id>/refinery/target` and `rust-analyzer` through `<state_root>/ra/<repo_id>`. Keep optional `sccache` deferred until slot benchmarks show a need.
5. **Fragment inputs and separate dependency lane:**
   Workers never edit shared generated aggregates directly. Use flat drop-in fragments for `CHANGELOG.md` and existing `srx-track` CLI verbs (`add`, `approve`, `reject`, `defer`) for ledger deltas. Route `Cargo.toml` / `Cargo.lock` dependency additions through a dedicated **pre-flight dependency lane** (Gate 1 `cargo-deny` + sandboxed `build.rs`/proc-macro check per `specs/sandbox.md:693-695` + lockfile update) before feature workers consume them. Skip aggregate regeneration during bisect steps whose subset touches no fragments.
6. **Two-tier integration ref and SSH signing custody:**
   To avoid stalling 100 workers on synchronous human signatures, Refinery writes unsigned atomic per-task commits onto `refs/heads/refinery/verified` (single writer via `srx-flow stage-push`; do not squash multi-task waves before remote CI finishes).
   Local worker staging branches remain under `refs/refinery/staging/*` and never push to remotes.
   Remote `CiTier 1` checks run on `push: branches: [refinery/verified]` with `concurrency.group` keyed by `${{ github.ref }}-${{ github.sha }}` (`cancel-in-progress: false`).
   During `/promote`, `srx-flow` verifies `(tree_oid, base_oid)` matches the passing remote `refs/heads/refinery/verified` tip (`local_oid^{tree} == staging_tip^{tree}` and `local_oid^ == base_oid`) and checks GitHub check runs before creating one SSH-signed wave commit (`git commit-tree {tree} -p origin/main -S`) onto `origin/main` (per [design/testing.md](./testing.md) and [ADR-0028](../adr/0028-testing.md)).
   Zero plaintext signing keys sit on disk.
7. **Blind oracle isolation and `AirgapLocal` default:**
   * Separate host-native compilation from black-box assertion evaluation. Local `Tier1MicroVm` oracle runs execute Linux-guest assertion harnesses only (`apple/containerization` on macOS 26+ Apple Silicon, `Firecracker` or `nvx` on Linux KVM/MSHV, `nvx` on Windows WHP per `ADR-0008`, enforcing `GPL-2.0` external kernel SHA-256/`sigstore` verification and `FsMode::IsolatedCopyWithDiffWriteback`).
   * Host workers cannot share `$HOME` read access to holdouts or guest images. When `Tier1MicroVm` or remote CI is unavailable offline, emit `VerificationStatus::Unknown { reason: UnknownReason::AvailabilityHold }` instead of pretending same-UID local Refinery isolates holdouts.
   * Keep EGM cold review in `Bucket N` (`EvidenceTier::Heuristic`, `AssuranceRank::UnverifiedCandidate`, max disposition `Hold`). Under default `AirgapLocal`, record unavailable LLM review as `UnknownReason::Skipped` / advisory without blocking `Bucket D`-passing batches. Reserve mandatory `AvailabilityHold` waivers for explicit `egm_required = true` profiles or unexpected `429`/`529` outages during online review (`5` retries / `120 s` cap per `design/roadmap.md:97`).
8. **Configurable 3-OS worktree lifecycle:**
   Configure worktree root via user-global config (maintainer default: `~/Knowledge/worktrees/sharbh-<slug>`; generic fallback: OS state dir or sibling `../worktrees`; Windows `\\?\` long paths). Add idle TTL, max active cap, archive-to-ghost-commit eviction for stalled dirty worktrees (preventing cap deadlock), jittered retry for Windows ref/index locks (`VCS-10`), and post-push removal (`git worktree remove` + `git worktree prune`).
9. **End-to-end observability (`AdeSpanEvent`):**
   Emit standalone JSONL events matching `AdeSpanEvent` fields (`trace_id`, `span_id`, `parent_span_id`, `change_id`, `session_id`, `SpanBucket`, `dropped_spans_total` per `specs/proto.md:947-961`) plus `batch_id`, `worktree_slug`, lock-holder PID + `start_time_ns`, `ready_queue_len`, `sccache` hit/miss, `CARGO_INCREMENTAL` drift, and `K-INV-12` secret redaction.

### 1-to-1 Graduation Map (`srx-flow` to Runtime Crates)

| `srx-flow` Concern (`v0.0.1`) | Target Crate | Existing Trait / Seam | Target Milestone |
| :--- | :--- | :--- | :--- |
| Lockfile / worktree queue | `srx-kernel` / `srx-sys` | `srx-sys::FileLock`, `TaskLeaseStore` | `0A` (`0.0.x`) |
| Worktree creation + CoW clone | `srx-vcs` | `WorktreeBootstrapRunner` | `0A` |
| Dynamic worktree ports (`W-02`) | `srx-kernel` | `PortLeaseRegistry` (`worktree_ports`) | `0A` |
| Process/cgroup/Job Object reaping | `srx-sys` / `srxd` | `K-INV-18` supervisor | `0B` |
| Refinery batching + bisection | `srx-vcs` | `RefineryQueue` (`REFINERY_*` `0x0430..=0x0431`) | `0C` / `v0.2.0` |
| Blind oracle holdout isolation | `srx-sandbox` / `srx-oracle` | `SandboxProvider` (`ADR-0008`), `srx-oracle.db` | `0B` / `0F` |
| STE-100 linting on `SKILL.md`/CLI | `srx-verify` | `srx-docgen` (today) -> `srx-lint` (`harper-core`) | `0C` |

### Required Spec and Doc Reconciliations

* **`AGENTS.md`:** Section 3 (register `features/ledger.yaml`, `features/unified.md`), Section 4 (`pre-commit` check-only worker mode vs. Refinery sync), and Section 6 (unsigned worker commits vs. human SSH-signed `origin/main` promotions).
* **`.agents/skills/worktree-commit/SKILL.md`:** Align per-commit signing vs. Refinery wave promotion wording.
* **`specs/collab.md`:** Add `RefineryState::{Batched, Bisecting, ConflictWaiting}` to enum (`:238-245`; `ConflictWaiting` is already cited at `:815,859`), add batch methods to `RefineryQueue` (`:292-296`, currently single-item `step_next`), preserve `RefineryItem.{head_oid, required_lanes}` (`:231,233`), and keep full `specs/collab.md:676-682,859` `git` hardening (`GIT_CONFIG_GLOBAL=NUL`, `GIT_TERMINAL_PROMPT=0`, `-c core.fsmonitor=false`, `-c protocol.file.allow=user`, `gix-config` exec-key inspection).
* **`specs/kernel.md`:** Reconcile `refinery_queue` DDL (`:1250-1257`, `user_version = 1` pre-freeze or `user_version = 2` post-`0A`) with `oid_algo` + SHA-1 zero-pad `CHECK` (`VCS-14`), `state CHECK`, `batch_id`, `bisect_depth`, `worktree_slug`, `updated_ns`, and `K-INV-08` macOS/Windows oracle note. Update `ADR-0001`–`0007` header to include `ADR-0008`.
* **`specs/proto.md`:** Align plan/waiver receipts with `ApprovalReceipt` (`BLAKE3` `ContentDigest` + `Sha256Digest`, `challenge_nonce`, `HardwareSig`) and `UnknownReason::AvailabilityHold`.
* **`design/roadmap.md` and `design/architecture.md`:** Register `tools/srx-track` and `tools/srx-flow` as standalone dev tools (`roadmap.md:17`), reconcile `ADR-0008` in `architecture.md:37`, align `CampaignUsdCap` (`$50` default in `specs/kernel.md:1584`) for 100-worker waves, and register `sccache` in `specs/verify.md` Gate 3 inventory.
* **Tooling files:** Update `.githooks/*` and `plan/README.md` (`<!-- srx:plan:start:* -->`, `KRN-FF-10`) to split worker per-file checks from Refinery aggregate regeneration and remove `cargo run`.

### Risks, Limits, and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Same-UID worker bypasses local git hook or overwrites lock/binary | Medium–High | Treat local hooks as UX hygiene; enforce real custody via `srx-sandbox`, separate UID, and remote rulesets. |
| `Cargo.lock` dependency edit breaks 99 unrelated batches | High | Isolate dependency additions in a pre-flight Gate 1 lane with sandboxed `build.rs`. |
| 100 workers hit LLM `429`/`529` or `$50` `CampaignUsdCap` | High | Add wave concurrency semaphore, per-wave token/USD budget, and `5`-retry/`120 s` cap. |
| Dirty failed worktrees fill `max_active` cap | Medium | Archive stalled dirty trees to ghost commits/bundles and evict past TTL. |
| Flaky test causes false blame in bisection | Medium | Emit `FailureAttribution` + `two-halves` liveness; halt bisection on non-`CodeDefect` faults. |
| Blind oracle absent offline on macOS/Windows | Medium | Emit explicit `AvailabilityHold` instead of downgrading silently to same-UID reads. |
| Disk bloat from `M` Rust `target/` dirs | High | Start at `1` Refinery target dir; bound speculative slots by cores, RAM, and disk with CoW clones. |
| Lockfile races on Windows/NFS or crash mid-batch | Medium | Never unlink lockfile; require local FS; journal batch state for idempotent resume. |
| Human signature fatigue / TOCTOU on big waves | Medium | Bind signing prompt to `tree_oid` + `VerificationEnvelope` digest + `ChangeId` list across Desktop/TUI/`MobileApprovalCard`. |

### TRIZ Contradictions and Ideal Final Result

| Contradiction | TRIZ Principles | Resolution |
| :--- | :--- | :--- |
| Parallel throughput vs. conflict-free linear `main` | `#10`, `#15`, `#24` | Per-task fragments + separate dependency lane; Refinery regenerates aggregates once per batch. |
| Fast warm builds vs. isolated `OUT_DIR` | `#2`, `#3`, `#25` | CoW-cloned build slot from warm `main` base + optional `sccache` (`SCCACHE_BASEDIRS`, `CARGO_INCREMENTAL=0`). |
| Unattended throughput vs. human SSH custody | `#13`, `#11`, `#24` | Workers advance on `refinery/verified`; humans periodically SSH-sign promoted waves onto `origin/main`. |
| Local hook speed vs. aggregate freshness | `#1` Segmentation | Local per-file checks in worker `pre-commit`; global aggregate sync/check only at Refinery barrier. |

**Ideal Final Result:** 1 to 100 concurrent workers run in TTL-bounded, CoW-provisioned worktrees emitting unsigned commits and flat fragments. Installed helper binaries (`srx-flow`, `srx-docgen`, `srx-track`) run per-file checks with zero `cargo run`. One single-writer Refinery queue advances `refinery/verified` using bounded CoW build slots, a separate Gate 1 dependency lane, and `FailureAttribution`-aware bisection. Blind holdouts execute inside isolated `Tier1MicroVm` or remote CI (emitting `AvailabilityHold` offline), `Bucket D` governs `Bucket N`, and humans promote verified waves onto `origin/main` with one manifest-bound SSH signature.

## Goals vs. Non-Goals

* **In-Scope Goals:** Standalone `std`-only `tools/srx-flow` with 1-to-1 graduation map; configurable persistent worktree lifecycle (maintainer default `~/Knowledge/worktrees/sharbh-<slug>`); two-tier check-only worker hooks + Refinery sync; single-writer adaptive Refinery (`B = 1..max_batch`, `max_batch = 1` first) + `refinery/verified` wave promotion; pre-flight dependency lane; leased external `CARGO_TARGET_DIR` slots + two-cap disk gate ([storage.md](./storage.md)); `Tier1MicroVm`/CI oracle with `AvailabilityHold`; `AdeSpanEvent` observability.
* **Out-of-Scope Non-Goals:** Multi-rank actor rosters (`aghori`, `avadhuta`, `tantric`, `akira`, `ronin`, `nanashi`, `parishad`) and key ceremonies; 13-submodule parent layout; Python/`uv`/`just` primary tooling; treating BYO `PreToolUse` hooks or same-UID git hooks as fail-closed security boundaries; adding a 45th runtime crate in `v0.0.1`; custom binary self-updater or hand-rolled TOML/SHA-256 cryptography.

## Alternatives Weighed

* **Direct `git changeset push` only (Trinity model):** Rejected due to rebase livelock at 6–100+ concurrent agents (Trinity exits 4 after 8 lost races).
* **Dual-mode switch (direct push at 1–5, Refinery at 6+):** Rejected due to `5`/`6` boundary split-brain risk. Replaced by one single-writer queue (`max_batch = 1` initially, scaling `B = 1..max_batch`).
* **One shared mutable `CARGO_TARGET_DIR`:** Rejected due to Cargo profile-lock serialization, `OUT_DIR` clobbering, and hook-binary overwrite risk.
* **Multi-slot mutable `target/` pool inside a single-writer lock:** Rejected in Pass 2 as wasted disk until speculative parallel slots exist.
* **Per-file lease locks on shared aggregates:** Rejected because leases serialize parallel workers and leave partial state on crash.
* **Per-commit `ssh-agent` signing inside Refinery:** Rejected because batched regeneration invalidates earlier hashes and interrupts unattended queues.
* **Local same-UID blind oracle on macOS/Windows:** Rejected because macOS and Windows lack Linux mount namespaces.
* **Custom binary self-updater + hand-rolled JSON/TOML/SHA-256:** Rejected in Pass 2; reuse `cargo install --locked`, `srx-track/src/json.rs`, and OS SHA-256 tools.
* **Unconditional `XDG_CONFIG_HOME` / `GIT_CONFIG_GLOBAL` ban:** Rejected in Pass 2 because it breaks dotfiles, CI isolation, and `specs/collab.md` hardening.

## 7-Goldfish Review Ledger (Pass 2 — Separate Subagents)

| Reviewer | Subagent Status | Key Findings Folded |
| :--- | :--- | :--- |
| `egm-design` | `ran` (`b0f1f7b9`) | Reclassified local hooks; fixed oracle `$HOME` & macOS Linux-guest limit; pre-flight dep lane; `CampaignUsdCap`; `AirgapLocal` default; manifest-bound signing. |
| `egm-codebase-details` | `ran` (`62368bd7`) | Reconciled `AGENTS.md` §4/§6; fixed `PortLeaseRegistry`, `ApprovalReceipt` (`BLAKE3`/`Sha256`), `AssuranceRank`, `sccache` vars, `AdeSpanEvent`, `FailureAttribution`. |
| `egm-zoom-out` | `ran` (`9ca3c4b5`) | Cut premature runtime duplication; reused `cargo install` & `srx-track/src/json.rs`; `max_batch = 1` first; 1 Refinery target dir initially. |
| `egm-comprehension` | `ran` (`0b0eeacb`) | Added Terminology table; fixed Mermaid approval vs. signing split; clarified `std`-only, `30+4+2+8` buckets, `NUL`, error UX, non-maintainer roots. |
| `egm-implementation-readiness` | `ran` (`d163f64e`) | Flagged `oid_algo` + `state CHECK` DDL, `user_version` freeze, worker `pre-commit` deadlock, `max(1, cores/4)`, `K-INV-18` FFI split, `v0.0.1` -> `0A` cutover. |
| `egm-structural` | `ran` (`d9b4eee3`) | Added Cross-References, Graduation Map, Risks table; fixed Mermaid dead-end & `Bucket N` branch; noted `plan/README.md` (`KRN-FF-10`); tightened ASD-STE100 prose. |
| `egm-inventive-catalyst` | `ran` (`ba81fc85`) | Split local vs. global `pre-commit`; proposed `refinery/verified` two-tier tip, CoW target cloning, speculative lock split, and pinned binaries for all 3 dev tools. |

## Key Decisions & Staging for Next Steps

Hard entry gates before implementing `tools/srx-flow`:

1. Reconcile `AGENTS.md` (§3, §4, §6), `.agents/skills/worktree-commit/SKILL.md`, `specs/collab.md`, `specs/kernel.md`, `specs/proto.md`, and `design/roadmap.md`.
2. Decide exact `refinery/verified` -> `origin/main` wave-promotion cadence and `max_batch` / `max_bisect_depth` defaults.
3. Confirm fragment filename pattern (`CHANGELOG.d/<change-id>.md`) and flat record format for `v0.0.1`.
4. Published as `design/workflows.md` (single-word name per `AGENTS.md` §3).

## Canonical Agent Instructions and Front-Doors (`v0.0.1`)

All canonical agent instructions live under `.agents/` (`.agents/rules/sharbh.md`, `.agents/doors/*.md`, `.agents/skills/`, and `.agents/hooks.yaml`). `srx-flow agents render` (alias: `doors render`) generates and `srx-flow agents check` verifies drift across the Core 7 agent runtimes:

* **Rules:** `AGENTS.md`, `GEMINI.md`, `.claude/rules/sharbh.md`, `.cursor/rules/sharbh.mdc`, and `.grok/rules/sharbh.md`.
* **Skills:** `.agents/skills/<skill>/SKILL.md` for Grok and Antigravity, plus `.claude/skills/<skill>/SKILL.md` (mirrored from hand-authored `.agents/skills/`).
* **Doors:** `.agents/skills/<door>/SKILL.md`, `.agents/skills/<door>/agents/openai.yaml`, `.claude/commands/<door>.md`, `.gemini/commands/<door>.toml`, `.opencode/commands/<door>.md`, and `.cursor/commands/<door>.md`.
* **Hooks:** `.claude/settings.json`, `.gemini/settings.json`, `.codex/hooks.json`, `.cursor/hooks.json`, and `.grok/hooks/sharbh-flow.json`.

| Door | Purpose | EGM Goldfish Lenses | Primary `srx-flow` / `xtask` Helpers |
| :--- | :--- | :--- | :--- |
| `/start` | Verify host config and create a persistent worktree | `implementation-readiness`, `zoom-out` | `doctor`, `start` |
| `/fix` | Run read-only intake, PR review, or Red-First fixes on issues | Pre: `codebase-details`, `design`; Post: +`readiness`, `style`, `synthesizer` | `issue fetch`, `validate-intake`, `claim`, `pr inspect`, `pr review`, `ci-status`, `close` |
| `/land` | Verify changes, commit with DCO, enqueue or push, clean up | `codebase-details`, `design`, `style`, `synthesizer` | `agents check`, `--reviewed-head`, `enqueue`, `step`, `cleanup` |
| `/promote` | Advance `refinery/verified` and promote one SSH-signed wave | `design`, `codebase-details`, `zoom-out`, `readiness`, `synthesizer` | `status`, `step`, `promote`, `sweep` |
| `/triage` | Review pending `srx-track`, `plan/`, and open issues | `zoom-out`, `design`, `codebase-details`, `synthesizer` | `track pending`, `backlog list`, `issue fetch --json` |
| `/review` | Perform read-only cold review against invariants (incl. `--pr`) | 4-to-8-lens swarm + `synthesizer` | Read-only diff and `pr inspect --diff` |
| `/report` | Draft, redact, preview (`body_sha256`), and file reports | `comprehension`, `codebase-details`, `style` | `report schema`, `prepare`, `validate`, `file` |
| `/scout` | Discover ADEs and audit dossiers for build-grade product depth | `codebase-details`, `structural`, `comprehension`, `style`, `synthesizer` | `scout status`, `queue`, `discover`, `scaffold`, `sync` |
| `/recast` | Run two-phase Room A/B walkthroughs and verify bundles for `/ship` | Cold Room B `Bucket D` preflight | `recast verify --bundle --copy-to --confirm-spec-sha256` |
| `/ship` | Pick a `plan/` feature, test extensively, and run a guarded release | Wave 1: 4 lenses; Wave 2: 4 lenses + `synthesizer` | `backlog next`, `pick`, `sync`, `release prepare` |
| `/brainstorm` | Run read-only interactive ideation before planning or drafting | Read-only alignment | `ux_hygiene` prompt only |
| `/hyperplan` | Run read-only two-stage swarm research and blind cold-context planning | 4-to-8-lens swarm + `synthesizer` | Read-only `.srx/runs/<run_id>/` |
| `/map` | Build a read-only codebase and dependency map (zero `AGENTS.md` writes) | Read-only scope map | Read-only `.srx/runs/<run_id>/map.yaml` |

These front-doors and `report` helpers graduate into `srx`, `srx-kit`, and `srx-agent` (`ForgeProvider`) at Checkpoint `0C` / `v0.1.0`.
The standard Git-native feature backlog lives under `plan/` (`plan/epics/*.md`, `plan/tasks/*.md`, and generated `plan/README.md`) per [features/plan.md](../features/plan.md).

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in These Workflows |
| :--- | :--- | :--- | :--- |
| [`2310.06770`](https://arxiv.org/abs/2310.06770) | `baseline` | [agents](../research/agents.md) | SWE-bench defines executable repository-level issue resolution workflows. |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Test overfitting motivates blind holdout checks before merge gates pass. |
| [`2611.35056v1`](https://arxiv.org/abs/2611.35056v1) | `validate` | [orchestration](../research/orchestration.md) | Design-intent capture supports planning artifacts written before code edits. |
| [`2503.13657v3`](https://arxiv.org/abs/2503.13657v3) | `threat` | [orchestration](../research/orchestration.md) | Multi-agent failure modes justify cold EGM reviews and `Refinery` checks. |
