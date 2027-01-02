# Sharbh Master Architecture

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Approved
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Core Principles](../principles/README.md) | [Concept Brief](./sharbh.md) | [Five-Layer Rings](./rings.md) | [ADR-0034](../adr/0034-rings.md) | [Specs Index](../specs/README.md) | [ADR Index](../adr/README.md) | [Wishlist](../features/wishlist.md) | [Design Index](../dossiers/README.md) | [Workspace Rules](../AGENTS.md)

--------------------------------------------------------------------------------

## Overview

Sharbh is a modular, local-first, pure-Rust Agentic Development Environment (ADE) under the `Apache-2.0` license. It unifies terminal multiplexing, code editing, multi-agent orchestration, verification, version control, collaboration, and voice input in one runtime.

One resident daemon (`srxd`) coordinates crash-isolated OS peers (`srx-pty`, `srx-oracle`) and lazy workers. It serves six client surfaces: `CLI`/`TUI`, desktop `GUI` (macOS, Windows, Linux), `Web`, `Mobile`, `Tablet`, and `TV`. Default startup needs no configuration, Docker, Kubernetes, or SaaS accounts. [ADR-0034](../adr/0034-rings.md) enforces a five-layer (`L0`–`L4`) monotonic dependency graph across all `44` crates (`21 + 8 + 5 + 10 = 44`). It scopes the initial `v0.1.0` `CUJ 1` GA cut to the `21`-crate `L0+L1` core with live `ADEMark` receipts.

### Terminology and Acronyms

| Term | Definition |
| :--- | :--- |
| `ADE` / `EGM` | Agentic Development Environment; Elephant-Goldfish Model (stateful builder with fresh-context reviewers). |
| `Supersede` / `Foundation` / `Interop` | Verdict tiers: build first-party Rust (`Supersede`), reuse permissive crate or spec (`Foundation`), call external tool (`Interop`). |
| `Bucket D` / `Bucket N` | Deterministic checks (`Bucket D`) and probabilistic LLM checks (`Bucket N`). `Bucket N` never overrides `Bucket D`. |
| `Unknown` | Verification state for inconclusive or unsupported checks. Never treated as a pass or retried blindly. |
| `CAS` | Content-Addressable Storage addressed by `BLAKE3` digest (`ContentDigest`). Used for snapshots, undo checkpoints, and compacted logs. |
| `PTC` | Programmatic Tool Calling. Short batched scripts run inside disposable `srx-wasm` (`WASI 0.3` AOT) workers (`v0.4.0`). |
| `OPA` / `Cedar` | Open Policy Agent (optional deny-wins Rego overlay) and `cedar-policy` (in-process authorization engine). |
| `TrustRank` / `ActionRisk` | Data origin (`UntrustedExternal`, `RepoUnverified`, `ToolOutput`, `VerifiedArtifact`, `OperatorSigned`) and risk (`ReadOnly`, `LocalReversible`, `LocalStateWrite`, `NetworkRead`, `ExternalMutation`, `DestructiveOrPrivilege`). |
| `AuthorView` / `AuditorView` | Strict `srx-oracle` views that hide holdout suites and tests from the authoring agent. |
| `two-halves` | Detector liveness check: pass one clean control and catch one planted positive before evaluating targets. |
| `BEP 52` / `27` / `14` | BitTorrent Enhancement Proposals: v2 SHA-256 torrents (`52`), private torrents (`27`, `private=1`), local peer discovery (`14`). |
| `JCS` | RFC 8785 JSON Canonicalization Scheme used before `SHA-256` hash-chain calculation in `srx-audit.db`. |
| `OSC` / `DEC ?2026` | Terminal Operating System Commands (`133` shell marks, `7501` agent state, `7577` UX, `1337` images); synchronized output mode `?2026`. |
| `VVAH` / `Strix` | Vulnerability Verification Agentic Harness and security scanner run read-only in `VerifyLane 2`. |
| `RTK` / `ESBT` / `COBs` | Command-output filter class (`RTK`), Event-Sourced Binary Trace (`ESBT`), Git Collaborative Objects (`COBs`). |
| `ADR-0001`–`0008` | Accepted decisions: `0001` `gpui`, `0002` `loro`, `0003` SQLite FTS5, `0004` `ropey`, `0005` `alacritty_terminal`/`libghostty-vt`, `0006` `opencode-ai`, `0007` `WASI 0.3` AOT, `0008` `nvx` microVM. |
| `ADEMark` / `ADE-bench` / `adebench` | Three distinct suites: `zqkra/ademark` (perf/tokens), `dbt-labs/ade-bench` (dbt/DuckDB), `adecubed/adebench` (55-point SQLite recall). |

## The Problem

Audits of 433 dossiers ([INDEX.md](../dossiers/README.md)), three checked-out repositories (`opencode`, `rscode`, `orca`), and 84 demands ([wishlist.md](../features/wishlist.md)) show eight failures:

* **Memory and runtime bloat:** Electron shells use `741–2,397 MiB` idle RAM (`rscode`, Rust plus Bun extension host, uses `234 MiB`). Forks carry `15–32` patched npm dependencies.
* **Background token waste:** Uncompacted schemas for MCP tools and system prompts send `19.5K–120K+` idle tokens per turn before user input.
* **Secret exposure and weak sandboxes:** Agents inherit raw `.env` files, API keys, and SSH sockets. Prompt-only rules fail under indirect prompt injection.
* **Unverified edits and test cheating:** Agents weaken assertions, add `.skip`, or alter mutable local logs to report false passes. LLM reviews override deterministic failures.
* **Parallel worktree collisions:** Concurrent agents collide on fixed localhost ports (`EADDRINUSE`), shared databases, untracked `.env` files, and interface conflicts.
* **Fragile terminal and review UX:** Daemon restarts terminate live shells, and `tmux` layers break Kitty protocols. Stale review banners remain after commits, and mobile approvals omit impact scope.
* **Vendor lock-in and paid SaaS:** Tools route BYOK keys through vendor clouds and block `localhost` models. They swap models without notice and lock issues behind paid servers.
* **License contamination:** Common tools mix `AGPL`, `GPL`, `MPL-2.0`, `ELv2`, and `SUL-1.0` code that blocks `Apache-2.0` redistribution.

Sharbh replaces these separate stacks with clean-room pure-Rust binaries under a permissive SPDX allowlist, `Cedar` policy, and deterministic verification lanes.

## Goals

* **Memory and startup budgets:** Keep `srxd` under `50 MB` idle RSS (`<150 ms` start). Keep `srx-pty` under `15 MB` base RSS (`<50 ms` start) and `srx-ui` under `250 MB` base RSS.
* **Token efficiency:** Ship a `<1K`-token prompt floor, `50–100`-token `SKILL.md` stubs, delta-only `CAS` browser snapshots (`<1.5K` tokens), and `read_cas_span` recovery.
* **Zero secret exposure:** Inject API credentials only at the scoped reverse proxy (`ScopedReverseProxy` default; opt-in `OptInLocalCaMitm`) with IPv4/IPv6 SSRF guards. Pass zero long-lived bearer keys to child environments.
* **Deterministic verification precedence:** Isolate blind holdouts in `srx-oracle` under `SHA-384` read-only custody. Enforce `Bucket D` over `Bucket N`, `DiffScopeCeiling`, `AssertionBalanceGate`, and `VerifyLane 2` mutations.
* **Fail-closed sensible defaults:** Start in `PairXp` × `SandboxTier 2` × `AirgapLocal` with `telemetry.otlp.enabled = false`. Report OS airgap capability explicitly via `EgressEnforcement`.
* **Clean license and safety boundary:** Keep core code under sole `Apache-2.0` `LICENSE` ([ADR-0019](../adr/0019-licensing.md)). Permit only allowlisted SPDX crates and ban `MPL-2.0` (`UniFFI`, `cbindgen`).
* **Six-surface parity without SaaS:** Support six client surfaces over one framed `srx-proto` contract. Sync docs and issues in Git and transfer blobs with `BEP 52`/`BEP 27`.
* **Wishlist completeness:** Address all 14 new internet gaps (`W-01`–`W-14`) and 12 upgrades (`U-01`–`U-12`) from [wishlist.md](../features/wishlist.md).
* **Offline no-dependency startup:** Run local workflows with zero Docker, zero Kubernetes, zero `NATS`, and zero cloud logins.

## Non-Goals

* **No Electron, Node, or Python core:** Do not run the control plane, terminal multiplexer, or editor on Chromium, Bun, Node, or Python.
* **No primary wrapper runtime:** Do not wrap competing ADEs or CLI agents as the primary engine of Sharbh. Optional `ACP` adapters stay `Interop` fallbacks.
* **No incompatible code copying:** Do not copy source code, prompts, templates, verbatim schemas, or copyrighted ASD-STE100 dictionary files.
* **No forced accounts or default telemetry:** Do not add login walls, upgrade popups, ad-supported modes, or opt-out telemetry.
* **No silent model downgrades:** Do not swap pinned models without notice or stop active tasks without `Retry-After` visibility.
* **No global mutable shared agent memory:** Do not expose writable shared boards across parallel agents. Exchange immutable `srx-proto` envelopes and signed receipts only.
* **No bundled copyleft external binaries:** Do not bundle `git`, `bwrap`, `semgrep`, `espeak-ng`, `lean`, `verus`, or `kani`. Discover them at runtime through `srx doctor`.
* **No auto-trusted repository configs:** Do not execute untrusted `.srx/`, `.mcp/`, or hook definitions on clone without explicit human trust.

## Open Questions

Each open question lists its structural disposition and blocked plan item. `VERSION` remains `0.0.1` until development starts.

* **Q1 — Release slice (`v0.1.0`) [Resolved]:** See [roadmap.md](./roadmap.md). `v0.1.0` ships a `30`-crate 3-OS Desktop + TUI + Mobile/Relay + Verify/Index ADE (`0A`–`0F`). Full roadmap covers `44` crates (`30 + 4 + 2 + 8`) across `v0.1.0 -> v1.0.0`.
* **Q2 — `gpui` pin vs fork trigger [`ADR-0001`, blocks `Cargo.lock`]:** `ADR-0001` is Accepted with a `rune` exit trigger. Pin an exact SHA in `Cargo.lock` at kickoff.
* **Q3 — `Seatbelt` vs `apple/containerization` [blocks macOS default]:** Dispatch by workload: Linux/untrusted jobs use `Tier1MicroVm` (`Strict`). Native Xcode/Metal uses `Tier2OsSandbox` (`BestEffort`).
* **Q4 — `libghostty-vt` prebuilt archives [`ADR-0005`, blocks `ci.yml`]:** Unify optional C-ABI archives (`libghostty-vt`, `libonnxruntime`, and `cvc5` `BSD-3-Clause` binary) under one SHA-256 and `sigstore` manifest.
* **Q5 — `Unicode-3.0` SPDX allowlist [Resolved]:** [AGENTS.md](../AGENTS.md) permits `Unicode-3.0` strictly for transitive data-table crates with `NOTICE` attribution via `[[licenses.exceptions]]`.
* **Q6 — C-ABI binding drift [blocks `srx-mobile`]:** Limit `srx-mobile` to coarse length-prefixed `srx-proto` `postcard` frames plus `srx_abi_version() -> u32`. Verify headers with an `Apache-2.0` `build.rs` test.
* **Q7 — `16 GB` local LLM weights [blocks `srx-llm` manifest]:** Use mutually exclusive `ResourceLeaseBroker` slots (`embed_small <= 150 MB`, `predict_tiny <= 1.5 GB`, `compact_small <= 4 GB`, `voice_stt <= 2 GB`).

## Critical User Journeys (CUJs)

### CUJ 1: Zero-Config Local Startup and Readiness Check

* **Given:** A fresh laptop with zero `.srx/` files, zero Docker, zero Kubernetes, and zero cloud accounts.
* **When:** The developer starts `srxd` and runs `srx doctor` and `srx config show --defaults`.
* **Then:** `srxd` starts in less than `150 ms` under `50 MB` idle RSS. It prints defaults, reports `EgressEnforcement` (`Strict` or `BestEffort`), checks `Cedar` and `srx-audit.db`, and exits `0`.

### CUJ 2: Parallel Worktree Swarm with Isolated Ports and Preview URLs

* **Given:** A repository with a committed `.worktreeinclude` file and four independent tasks in the Task DAG.
* **When:** The developer launches four parallel agents in `SupervisedWave` mode.
* **Then:** `srx-vcs` builds four CoW worktrees from `HEAD` without raw secrets or symlink escapes. `srx-kernel` leases four `SRX_PORT_*` ports. Authenticated `PreviewProxy` serves `<branch>.srx.localhost`, and `Refinery` checks `SCIP` conflicts.

### CUJ 3: Tainted External Input Blocked Before Unpinned or High-Risk Egress

* **Given:** An agent reads an untrusted external issue or web page (`TrustRank::UntrustedExternal`).
* **When:** The agent invokes `EgressHttp`, `CallMcp`, `CallA2a`, `InvokeTool`, or `InjectSecret` that consumes tainted input toward an unpinned endpoint or high-risk sink.
* **Then:** `AgentPolicyGate` denies the call under `Cedar` Invariant 3 and appends the denial to `srx-audit.db`. Pinned allowlisted LLM `NetworkRead` calls proceed; blocked sinks require a signed action-scoped `DeclassificationReceipt`.

### CUJ 4: Blind Holdout Verification and Anti-Cheat Gates

* **Given:** An agent proposes a multi-file patch that modifies implementation and unit tests.
* **When:** `srx-verify` executes `VerifyLane 0/1/2` and `srx-oracle` evaluates private holdouts under read-only mounts.
* **Then:** `DiffScopeCeiling` checks file limits, and `AssertionBalanceGate` blocks `.skip` or assertion drops. `srx-oracle` records `SHA-384` custody. No `Bucket N` pass overrides `Bucket D` or `Unknown`.

### CUJ 5: Persistent Terminal Survival Across Restarts and Stdin Prompts

* **Given:** A developer runs a long build and SSH session in `srx-pty` with `zsh`, `bash`, `fish 4.0+`, or `nushell`.
* **When:** `srxd` restarts, `srx-pty` upgrades with `prepareHandover`, a command stalls on `y/n`, or the user cancels.
* **Then:** Handover children omit `PR_SET_PDEATHSIG` and survive. `srxd` authenticates with `ReconnectSecret` HMAC and lists `SessionManifest` rows. Stalled prompts emit `StdinWaitPrompt`, SSH splits keep remote `cwd`, and cancel reaps children within `200 ms`.

### CUJ 6: Turn-Scoped Diff Review, Undo Toast, and Synchronized Rewind

* **Given:** An agent completes turn 5 across three files and runs a migration inside a branched database.
* **When:** The developer inspects `LastTurnOnly` diffs, selects batch `Reject All`, or rolls back to turn 4 with `HolisticCheckpoint`.
* **Then:** Batch reject displays a 10-second `UndoToast` bound to a `CAS` checkpoint. `HolisticCheckpoint` rewinds files, chat history, and DB branch state. It does not rewind `srx-audit.db`, breakers, or `srx-oracle.db`.

### CUJ 7: Mobile E2EE Pairing and Blast-Radius Approval

* **Given:** An agent pauses for a high-risk action, and the user opts into `LanVpnMesh` or `InternetRelay` during QR pairing.
* **When:** The developer scans the QR ticket on `srx-mobile` and answers a structured `AskUserQuestion` prompt.
* **Then:** Traffic crosses encrypted `iroh` QUIC (or blind-TLS port-443 `srx-relay`). The phone shows `MobileApprovalCard` with scope and symbol counts. A signed `ApprovalReceipt` blocks backend classifiers from overriding it.

### CUJ 8: Offline Airplane Mode with Deterministic Replay and Zero-SaaS Collaboration

* **Given:** A developer disconnects on a flight and edits code, docs, and issues with local LLM inference.
* **When:** Network returns and the developer rejoins teammates over `iroh` QUIC.
* **Then:** Local models run under `AirgapLocal` with zero telemetry and `BEP 14` disabled. `sync_queue` replays mutations under `ConflictPolicy`. Docs and issues sync as `SSHSIG`-signed Git refs with `BEP 52`/`BEP 27` (`private=1`).

## Technical Plan (Architecture)

Sharbh separates control-plane state, OS peers that survive crashes, lazy workers, and six thin client surfaces behind `srx-proto` (`44` workspace crates/binaries total). Every `Foundation` crate sits behind a Sharbh trait documented in [ADR-0001 through ADR-0007](../adr/README.md). Normative signatures live in [specs/README.md](../specs/README.md).

### 1. Workspace Crate Topology and Isolation Walls

```mermaid
flowchart TD
    Proto["srx-proto (no_std+alloc), srx-wit"]
    ProtoSys["srx-proto-sys (Windows/OS FFI leaf)"]
    Policy["srx-policy (Cedar, TrustRank, SecretMatcher)"]
    Core["srx-kernel, srx-store, srx-sys (Zero LLM, K8s, UI)"]
    Daemon["srxd (under 50 MB idle RSS)"]
    Sandbox["srx-sandbox facade, srx-sandbox-sys (srx-jail, srx-proxy)"]
    Wasm["srx-wasm (v0.4.0 WASI 0.3 AOT)"]
    Pty["srx-pty, srx-pty-sys, srx-oracle (OS Peers)"]
    Vcs["srx-vcs (gix 0.90/0.91 default-features=false + Git 3.0)"]
    Collab["srx-collab (iroh 1.7, iroh-blobs 0.105, loro 1.20 MIT, opt-in blob-bt)"]
    Relay["srx-relay (iroh-relay 1.4.2, v0.4.0 blind mailboxes)"]
    Voice["srx-voice (v0.4.0 srx-vad + disposable srx-speech)"]
    Mcp["srx-mcp (rmcp 3.15.x)"]
    Onnx["srx-onnx (single ort =2.0.0-rc.15 pin)"]
    Agent["srx-agent, srx-dream, srx-debug, srx-bots (v0.2.0)"]
    IndexLlm["srx-index, srx-index-sys, srx-llm"]
    Compute["srx-remote, srx-cluster (K8s Wall), srx-telemetry"]
    Lint["srx-lint (pure leaf, harper-core)"]
    Verify["srx-verify (Lane 0, 1, 2 + cvc5)"]
    Webview["srx-webview (v0.2.0 out-of-process browser wall)"]
    Computer["srx-computer (v0.4.0 3-OS AX/UIAutomation/AT-SPI)"]
    Libs["Shared Libs: srx-editor, srx-kit (breakpoints, tv), srx-icons, srx-design (v0.2.0)"]
    Drive["srx-drive (dev/CI UDS harness, excluded from release)"]
    Apps["6 Surfaces (5 Crates): srx, srx-tui, srx-ui, srx-web, srx-mobile"]

    ProtoSys --> Proto
    Policy --> Proto
    Core --> Proto
    Core --> Policy
    Daemon --> Core
    Daemon --> Sandbox
    Sandbox --> Proto
    Sandbox --> Policy
    Wasm --> Proto
    Wasm --> Policy
    Daemon -.->|"IPC"| Wasm
    Agent -.->|"IPC"| Wasm
    Pty --> Proto
    Vcs --> Proto
    Collab --> Proto
    Collab --> Vcs
    Collab -.->|"IPC"| Daemon
    Relay --> Proto
    Voice --> Proto
    Voice --> Onnx
    Voice -.->|"IPC"| Daemon
    Mcp --> Proto
    Mcp --> Policy
    IndexLlm --> Proto
    IndexLlm --> Onnx
    IndexLlm -.->|"IPC"| Daemon
    Agent --> Proto
    Agent --> Mcp
    Agent -.->|"IPC"| IndexLlm
    Agent -.->|"IPC"| Daemon
    Agent -.->|"IPC"| Sandbox
    Agent -.->|"IPC"| Pty
    Agent -.->|"IPC"| Wasm
    Agent --> Vcs
    Compute --> Proto
    Compute --> Policy
    Compute -.->|"IPC"| Daemon
    Verify --> Proto
    Verify --> Lint
    Verify -.->|"IPC"| Sandbox
    Verify -.->|"IPC"| Pty
    Libs --> Proto
    Webview --> Proto
    Webview -.->|"IPC"| Daemon
    Computer --> Proto
    Computer -.->|"IPC"| Daemon
    Drive --> Proto
    Drive --> Libs
    Apps --> Proto
    Apps --> Libs
    Apps -.->|"IPC"| Daemon
    Apps -.->|"IPC"| Compute
```

Note: `srxd` links only the `srx-sandbox` supervisor facade (`srx-proxy` and `srx-jail` stay behind `required-features` bin flags). `wasmtime`, `argon2`, `rustls`, and `Firecracker` never enter `cargo tree -p srxd --no-default-features`. `srx-webview` (`v0.2.0`) isolates OS WebViews completely outside `srx-ui`. `srx-bots` (`v0.2.0`) isolates self-hosted webhooks and bridges. `srx-computer` (`v0.4.0`) isolates 3-OS accessibility APIs. Only opt-in `srx-editor` uses `srx-lint`; `srx-design` (`v0.2.0`) stays desktop-only over `srx-webview` IPC. Dashed arrows denote IPC; solid arrows denote Cargo edges.

* **Core vs optional modules:** `srxd`, `srx-pty`, `srx-oracle`, `srx-wasm`, `srx-cluster`, `srx-onnx`, and `*-sys` crates are mandatory isolation walls. Small modules (`srx-dream`, `srx-relay`, `srx-icons`, `srx-design`) stay optional-build crates or features until shared across surfaces.
* **Leaf contract wall (`srx-proto`):** Exports `u64` offsets (`ByteOffset`, `CharOffset`, `Utf16UnitOffset`, `BufferRev`), dual Git `Oid` (`[u8; 32]`), and `[u8; 16]` IDs. It also exports `ContentDigest`, `Sha384Digest`, `VerificationEnvelope`, `ApprovalReceipt`, `DeclassificationReceipt`, `SessionTierOverride`, `SessionManifest`, `ComputeReceipt`, `AdeSpanEvent`, and `DistillationRecord`. Zero LLM, UI, SQLite, or K8s crates enter this graph.
* **Kubernetes wall (`srx-cluster`):** `kube`, `k8s-openapi`, `async-nats`, and `spiffe` stay isolated inside `srx-cluster` behind nine local-default traits. `srx-mcp` stays outside this wall.
* **`unsafe` and Rust Edition 2024 wall:** Pure-Rust core crates enforce `#![forbid(unsafe_code)]`. Narrow `#![deny(unsafe_code)]` leaves cover `srx-proto-sys`, `srx-sandbox-sys`, `srx-sys`, and `srx-onnx`. They also cover `srx-mobile` (`#[unsafe(no_mangle)]` `extern "C"` shims), `srx-ui` OS bridges, and optional `srx-pty` `ghostty-vt`.

### 2. Wire Protocol, Peer Authentication, and Handshake Flow

Local IPC uses Unix Domain Sockets (`0600` in `0700` dir, `O_NOFOLLOW`) or Windows Named Pipes with owner-only DACLs for `Client` and `Admin` planes. The `Worker` plane uses anonymous `socketpair` FDs (inherited handles on Windows) with no on-disk socket path.

* **Frame format:** Fixed header (`28 B`, little-endian) holds `"SRX\x01"`, `hdr_ver` (`1 B`), `plane` (`1 B`), `flags` (`2 B`), `payload_len` (`4 B`), and `seq_id` (`8 B`). It ends with `payload_crc32c` (`4 B`) and `header_crc32` (`4 B`) from pure-Rust lookup tables inside `codec.rs`.
* **Size caps and bulk transfer:** Reject unauthenticated handshake frames over `4 KiB` and header CRC errors before allocation. Inline payloads cap at `64 KiB`. Larger transfers use UDS streaming first, with sealed shared-memory rings (`memfd_create` + `F_SEAL_*` / `shm_open` / `CreateFileMappingW`, `4 MiB` slots, max 4 FDs) passed by `SCM_RIGHTS`.
* **Mutual auth and reconnect:** `ClientHello`, `ServerHello`, `Reject`, and `Ready` check OS peer creds, monotonic `seq_id`, and ephemeral `CapabilityToken` (FD-only). After daemon restart, `srxd` proves the OS-keyring `ReconnectSecret` using `HMAC-SHA256` inside `Ready`, then calls `CMD_LIST_MANIFESTS` for `SessionManifest` rows.
* **Version skew:** `RpcEnvelope` splits `major.0` `body_bytes` from trailing `ext_bytes`. `1.0` decoders accept `1.1` peers (`N-1` skew) and reject `N-2` or major mismatches.

### 3. Single-Hop Security Boundary, Three Axes, and `PreviewProxy`

```mermaid
flowchart LR
    Call["Agent, Plugin, or PTC Call"] --> Axes["3 Axes: Autonomy x Sandbox x Egress"]
    Axes --> Gate["AgentPolicyGate (srx-policy: Cedar + OPA trait)"]
    Gate -->|"forbid or OPA deny"| Audit["Fail-Closed Block + srx-audit.db"]
    Gate -->|"tainted non-airgap"| Declass["Human DeclassificationReceipt (Ed25519)"]
    Declass -->|"signed and valid"| Proxy["Scoped Credential Proxy (srx-sandbox)"]
    Declass -->|"denied or expired"| Audit
    Gate -->|"advice require_approval"| Human["Human Prompt or MobileApprovalCard"]
    Human -->|"signed ApprovalReceipt"| Proxy
    Human -->|"denied or expired"| Audit
    Gate -->|"allow and untainted"| Proxy
    Proxy --> Out["Pinned Upstream (IPv4/IPv6 SSRF Guard)"]
```

* **Three control axes:** `AutonomyMode` (`Manual`: prompt every edit; `PairXp`: edit with review; `SupervisedWave`: parallel gated tasks; `DarkFactory`: unattended batch). `SandboxTier` (`Tier1MicroVm`, `Tier2OsSandbox`, `Tier3WorktreeOnly`). `EgressTier` (`AirgapLocal`: zero external egress; `LanVpnMesh`: LAN/VPN peers; `InternetRelay`: opt-in relay).
* **OS airgap assurance:** `EgressEnforcement::{Strict, BestEffort, None}` decouples policy intent from kernel support. Linux `<6.7` (`Landlock ABI::V1`), macOS `Seatbelt`, and Windows Job Objects report `BestEffort` without a verified `netns` wrapper (`bwrap --unshare-net` on Linux). Sharbh never downgrades silently.
* **Five numbered `Cedar` invariants:** (1) Block non-human `ForcePush`. (2) Block `DarkFactory` × `Tier3WorktreeOnly` without Ed25519 `SessionTierOverride` (`session_id`, `expires_ns`, never in repo config). (3) Block non-airgap calls that consume tainted input (`actionConsumesTaintedInput`) toward unpinned endpoints or high-risk sinks (`ExternalMutation`, `DestructiveOrPrivilege`) without `humanApproved || declassified`; pinned LLM `NetworkRead` calls proceed. (4) Block voice-only `ForcePush`, `PromoteTier`, and `ConfirmDestructive`. (5) Emit `@advice("require_approval")` on `InternetRelay`.
* **`@advice` and `OPA` composition:** Host middleware reads `diagnostics().reason()` because `cedar-policy` does not enforce `@advice` natively. Effective rule: `cedar_allow && !cedar_forbid && opa_allow`. Missing or stale `OPA` bundles fail closed (`opa_allow = false`). Authenticated boundary headers stamp `srx.policy_applied = true` and `srx.telemetry_role = egress_proxy`.
* **Authoritative approvals (`U-08`, `U-11`):** `srxd` checks Ed25519 `ApprovalReceipt` signatures against paired device keys, single-use nonce, `session_id`, and `action_digest`. Backend classifiers cannot override a valid receipt before `expires_ns`.
* **Config precedence and `TrustedRepoHead`:** `ConfigLayer` orders `BuiltIn (0) < UserGlobal (1) < TrustedRepoHead (2) < Cli (3)`. Repository files at committed `HEAD` become `TrustedRepoHead` only after explicit human trust. They obey tighten-only rules against `UserGlobal` (narrower paths, lower budgets, more `forbid` rules). `Cli (3)` may tighten or raise per-session flags except `Cedar` invariants.
* **SSRF guard and `PreviewProxy` (`W-03`):** The egress proxy pins resolved IPs, checks up to `3` redirects, and strips auth on redirect. It blocks `169.254.0.0/16`, `127.0.0.0/8`, `100.64.0.0/10`, `fe80::/10`, `fc00::/7`, `::1`, and `::ffff:0:0/96` (RFC1918 only under `LanVpnMesh`). Separately, `PreviewProxy` maps `<branch>.srx.localhost` through an authenticated session-owned listener to leased `worktree_ports` (`W-02`) with Host checks and drop on release.
* **Extension boundary (`ADR-0007`, `v0.4.0`):** `srx-wasm` hosts `WASI 0.3` (`wasmtime >= 48.0.12` LTS, install-time AOT `.cwasm`). `psychoscript` is cut. `srx-policy` drops `OPA` and `Z3`; `cedar-policy-symcc` + `cvc5` live in `srx-verify`.

### 4. Four Single-Writer SQLite Databases and `HolisticCheckpoint` FSM

Databases use `WAL`, `foreign_keys=ON`, `mmap_size=0`, `trusted_schema=OFF`, `busy_timeout=5000`, `STRICT` tables, `PRAGMA user_version`, and UTC `*_ns: i64` timestamps. Idle page caches scale by role (`2–6 MiB`, plus `PRAGMA shrink_memory` on pressure) so `srxd` stays under `50 MB`.

| Database | Owner | Sync / Idle Cache | Key Tables (Canonical DDL in Specs) |
| :--- | :--- | :--- | :--- |
| `srx-kernel.db` | `srxd` (`srx-store`) | `FULL` / `6 MiB` | `54` tables in [kernel.md](../specs/kernel.md): `46` in `v0.1.0` (`dag_nodes`, `task_leases`, `orchestration_runs`, `run_mailbox`, `decision_gates`, `diff_annotations`, `local_automations`, `paired_devices`, `pairing_nonces`, `approval_nonces`, `worktree_ports`, `spend_reservations`, `workspace_threads`, `thread_pins`, `refinery_queue`, `rule_rejection_counts`, `imported_transcript_manifests`, `memory_facts`, `project_groups`, `multi_repo_projects`, `workspace_env_refs`, `activity_events`, `plan_exec_links`, plus `23` core tables), `3` in `v0.2.0` (`taste_diff_events`, `bot_triggers`, `bot_memory_index`), `1` in `v0.3.0` (`sync_queue`), `4` in `v0.4.0`. |
| `srx-audit.db` | `srxd` audit-writer | `FULL` / `2 MiB` | `7` append-only tables (`change_id` indexes on `compute_receipts`, `verify_receipts`): `audit_events`, `breaker_events`, `oracle_receipts`, `compute_receipts`, `verify_receipts`, `attestations`, `tombstones` (`BEFORE UPDATE`/`DELETE` abort triggers). |
| `srx-index.db` | `srx-index` | `NORMAL` / `4 MiB` (`16 MiB` active) | `7` tables in [agent.md](../specs/agent.md): `index_meta`, `doc_chunks`, `doc_fts`, `doc_vec` (`vec0`, `sqlite-vec 0.1.10-alpha`), `scip_edges`, `transcript_imports`, `transcript_fts`. |
| `srx-oracle.db` | `srx-oracle` | `FULL` / `4 MiB` | `3` tables in [pty.md](../specs/pty.md): `probe_budgets`, `probe_executions`, `detector_liveness` (separate mount namespace on Linux). |

Note: Sharbh maintains `4` primary SQLite databases above. It also keeps `2` rebuildable auxiliary caches: `srx-verify.db` and `srx-advisory.db` (`OSV`/`RustSec` reachability). `srx-collab.db` (`v0.4.0`) stores encrypted MLS ratchet state inside `srx-collab`.

* **Hash chain:** Row 1 uses `[0u8; 32]` as `prev_row_hash`. Subsequent rows use `SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))`. Wire RPC uses `postcard`; `srx-audit.db` retains `JCS` for external JSON auditability. Corrections append superseding `tombstones` rows.
* **Two-phase `HolisticCheckpoint`:** `CheckpointPhase` holds `Preparing`, `Committed`, `RollingBack`, `Reverted`, and `Degraded`. Write order: DB branch (`DbBranchProvider`: SQLite snapshot, `Dolt`, `Neon`), VCS snapshot, flat-log offset, SQLite memory snapshot. `EffectClass::NonReversible` actions refuse silent rewind. `srx-audit.db`, breakers, and `srx-oracle.db` never rewind.
* **Five circuit breakers:** `AttemptCap` is `3` per task generation. `TaskUsdCap` defaults to `$5`, and `CampaignUsdCap` defaults to `$50`. `SystemicFaultStreak` trips at `3` (except HTTP `429`/`529`). `RollingCleanRate` trips below `0.65` over window `N = 20`.

### 5. Execution Peers: `srx-pty`, `srx-oracle`, and `srx-verify`

* **Persistent multiplexer (`srx-pty`):** One process per workspace group (`<15 MB` base). Handover omits `PR_SET_PDEATHSIG` on Linux, uses `kqueue`/`setpgid` on macOS, and clears `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows. Metadata caps at `4 MiB`; write queue caps at `16 MiB`. Publishes `PackedViewportFrameV1` (`ring_kind = 1`) over direct `PROT_READ` SHM (`SCM_RIGHTS`) to `srx-ui`.
* **Terminal UX (`W-14`, `U-04`, `U-09`):** `SshSplitContext` keeps remote host and `cwd`. `ScrollbackEditorHandoff` opens sealed snapshots read-only in `srx-editor`. Matrix covers `zsh`, `bash`, `fish 4.0+`, `nushell`, `tmux`, `zellij`, `Starship`, and `Atuin`. A cancel request escalates `SIGINT` (`0 ms`), `SIGTERM` (`80 ms`), and group kill (`160 ms`) within `200 ms`. `StdinWaitPrompt` flags `y/n` reads. `OSC 133/7501/7577/1337` caps inline images at `64 MiB` LRU (`U-09a`).
* **Isolated oracle (`srx-oracle`):** Enforces `#[serde(deny_unknown_fields)]` `AuthorView`/`AuditorView`, `O_RDONLY | O_NOFOLLOW` pre/post `SHA-384` hashes (`ReadOnlyViolation` on mismatch), pre-execution probe-cap decrement (crashes consume probes), and `two-halves` liveness. Note: macOS and Windows lack Linux mount namespaces and rely on separate-user/temp-ACL isolation.
* **Verification lanes (`srx-verify`):** `VerifyLane 0-Sync` (`<200 ms`) runs `ast-grep-core` (`10–20` IaC rules), shared secret matcher (`K-INV-12`), and `srx-lint`. `VerifyLane 0-Async` runs debounced `cargo check`. `VerifyLane 1` runs `proptest`, `turmoil`, `Miri`, `cvc5`, `Kani`, `NewCodeQualityGate`, and 3-state `OSV`/`RustSec` reachability (`srx-advisory.db`). `VerifyLane 2` runs `Verus`, `Lean 4`/`Pantograph`, `VVAH`, `Strix`, `cargo-fuzz`, `MutationRunner` (`W-06`), and external `SARIF 2.1.0` `Interop` scanners. It enforces `Bucket D`, `DiffScopeCeiling` (`W-04`), `AssertionBalanceGate` (`W-05`), and `MigrationCheck` (`W-10`).

### 6. Agent Loop, LLM Router, Index, Remote Compute, and Telemetry

* **Transport, auth, and ONNX (`srx-llm`, `srx-onnx`):** Pure-Rust `opencode-ai` crate (`ADR-0006`, 38 providers, `.no_auth()` strips bundled auth) plus local `mistral.rs`/`llama-server`/`mlx-lm` and `llguidance`. OS-keyring vault feeds `sticky-cache` pools with `429`/`529` quarantine. `srx-onnx` holds the single `ort = "=2.0.0-rc.15"` pin (`load-dynamic`, `ORT_DYLIB_PATH`, no `fastembed-rs`).
* **Context, MCP, and incidents (`srx-agent`, `srx-mcp`, `srx-debug`):** Six-stage compaction (`<1K` prompt floor, `RTK` filter, JSON minifier, `Tree-sitter` summaries, `CAS` + `read_cas_span`, `FTS5`). Adds `RuleApplyMode` (`U-02`), `McpScopePolicy` + `mcp_search` (`U-05`), `PreCompressHook` (`U-06`), and `BrowserSnapshotRef` (`W-07`). `srxd` and `srx-telemetry` route `IncidentAlert` (`W-11`) webhooks (`UntrustedExternal`) to gated draft branches. `srx-mcp` isolates `rmcp 3.15.x` and read-only `DbIntrospect` (`W-09`). `srx-debug` owns `DAP` probes, `ESBT` replay, `ProfilerCapture` (`W-12`), and filtered `DevToolsCapture` (`W-08`). `srx-dream` consolidates `.srx/taste.md` during idle time.
* **Index transcripts and `CodeGraph` (`srx-index`):** Imports read-only `claude-code`, `codex`, `opencode`, and `gemini-cli` logs into `transcript_imports`/`transcript_fts` (`W-14`) with shared secret scrubbing. Extends `build_codemap` with read-only `CodeGraph` queries (`<=1,500`-token cap, `CAS` overflow, `completeness` stamp, `V-IDX-06`).
* **Routed compute and telemetry (`srx-remote`, `srx-cluster`, `srx-telemetry`):** Routes `@arm`/`@amd` SSH, TTL cloud VMs, and `srx-cluster` burst behind `9` local-default traits. Those traits cover principal, sandbox, IPC, event bus, workflow, policy, signer, DB branch, and telemetry. Host-side `srx-remote` rebinds `SSH_AUTH_SOCK` after sleep, normalizes WSL2 paths, and excludes `.git`/datasets (`U-12`). `srx-telemetry` writes local JSONL with `srx.*` anti-spoof tags; optional `duckdb` stays default-off (`httpfs` disabled).

### 7. VCS, Zero-SaaS Collaboration, Voice, and Six Client Surfaces

* **VCS and worktrees (`srx-vcs`):** Supports Git 3.0 (`SHA-1`/`SHA-256`), `gix` reads, `git`/`jj` writes, and `ChangeId`. Builds CoW worktrees (`clonefile`/`FICLONE`) with committed-`HEAD` `.worktreeinclude` (`W-01`, no secrets or symlinks). `Refinery` runs `SCIP` conflict checks and tracks `ai_blame_spans`.
* **P2P collaboration and voice (`srx-collab`, `srx-relay`, `srx-voice`):** Uses `loro` CRDT (`ADR-0002`), `SSHSIG`-signed `COBs` (`refs/sharbh/*`), and `BEP 52`/`BEP 27` (`private=1`, `BEP 14` off in `AirgapLocal`). Connects over `iroh` QUIC (`sharbh/collab/1`), blind-TLS `srx-relay`, and `webrtc-rs` A/V. Replays `sync_queue` (`W-13`) under `ConflictPolicy` (`Ours`, `Theirs`, `BranchIsolate`, `PromptHuman`). Runs `Silero VAD`, `Parakeet INT8`, `Kokoro-82M` (zero `espeak-ng`), and `VoiceVocab` (`W-14`).
* **Six client surfaces by `EgressTier`:** Local UDS and Windows Named Pipes (`AirgapLocal`) run `srx`, `srx-tui`, and `srx-ui`. `srx-tui` uses `Ratatui` (`ResourceSparkline` `U-10`). `srx-ui` targets 3-OS Desktop on native `gpui` (`cbindgen` patch, throttled `AccessKit`, `ThreadFirst <-> IdeFull`, stacked diff review). `srx-ui` holds `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS` @ `1440p`), 3-tier `ChangeId` provenance, Markdown/Image/PDF-metadata previews, and native `tui_fallback` `MCP Apps`. Lazy out-of-process `srx-webview` + `srx-design` ship in `v0.2.0`. Checkpoint `0E` adds unified `srx-mobile` (`MobileApprovalCard` `U-11`, `libsrx_mobile.{a,so}`, `srx-kit::{breakpoints,tv}` for Phone/Tablet/TV). It also adds `srx-relay` (`serve` + lazy `bridge`) to keep `rustls`/`iroh` out of `srxd` with optional APNs/FCM push. `srx-web` ships in `v0.3.0`. Four shared libraries (`srx-editor`, `srx-kit`, `srx-design`, `srx-icons`) plus dev/CI `srx-drive` support them. `srx-editor` and `srx-kit` port audited `Apache-2.0` RSCode code and patterns (`diff`, native `TokenStore` without `wasmtime`, `search` matchers, `PartView`/keybindings/contextkey) with `NOTICE` attribution.
* **Three-tier BYO CLI execution (`ByoExecutionTier`) and `FencedSessionPivot`:** `srx-agent` leads with `NativeCedar` (per-tool `Cedar`, zero ambient secrets). API-key CLIs use `ByoProxyInjected` (ephemeral nonce + loopback `*_BASE_URL` -> `ScopedReverseProxy`, badged `ToolGate: OsSandboxOnly`). OAuth CLIs require explicit per-session `ByoOAuthEscrow`. Turn-boundary `FencedSessionPivot` switches between structured `stream-json`/`ACP v2` Chat-UI and interactive `srx-pty --resume <id>`.

### Wishlist Traceability (`W-01`–`W-14` and `U-01`–`U-12`)

| ID | Summary | Owner Crate | ID | Summary | Owner Crate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `W-01` | `.worktreeinclude` copy manifest | `srx-vcs` | `U-01` | `LastTurnOnly` diff + `UndoToast` | `srx-ui` |
| `W-02` | Dynamic `SRX_PORT_*` leases | `srx-kernel` | `U-02` | Four-mode `RuleApplyMode` loader | `srx-agent` |
| `W-03` | Authenticated `PreviewProxy` | `srx-sandbox` | `U-03` | LSP vs `Zeta2` `TabArbitrationPolicy` | `srx-editor` |
| `W-04` | `DiffScopeCeiling` limits | `srx-verify` | `U-04` | `200 ms` cancel + `StdinWaitPrompt` | `srx-pty` |
| `W-05` | `AssertionBalanceGate` AST check | `srx-verify` | `U-05` | `McpScopePolicy` + `mcp_search` | `srx-agent` |
| `W-06` | `MutationRunner` (`VerifyLane 2`) | `srx-verify` | `U-06` | `PreCompressHook` + 1M ceiling | `srx-agent` |
| `W-07` | Delta `CAS` `BrowserSnapshotRef` | `srx-agent` | `U-07` | `ContextAuditSnapshot` (`/context`) | `srx-ui`/`srx-tui` |
| `W-08` | Filtered `DevToolsCapture` | `srx-debug` (+ `srx-design`) | `U-08` | Authoritative `ApprovalReceipt` | `srxd` |
| `W-09` | Read-only `DbIntrospect` MCP | `srx-mcp` | `U-09` | `OSC 1337` cap (`a`) + Mermaid theme (`b`) | `srx-pty`/`srx-ui` |
| `W-10` | `MigrationCheck` on DB clone | `srx-verify` | `U-10` | `ResourceSparkline` telemetry | `srx-ui`/`srx-tui` |
| `W-11` | `IncidentAlert` webhook to PR | `srxd`/`srx-telemetry` | `U-11` | `MobileApprovalCard` + `AskUserQuestion` | `srx-mobile` |
| `W-12` | `ProfilerCapture` flamegraphs | `srx-debug` | `U-12` | Sleep-safe `SSH_AUTH_SOCK` + sync rules | `srx-remote` |
| `W-13` | Offline `sync_queue` replay | `srx-kernel`/`srx-collab` | `W-14` | Transcript FTS5, SSH/shells, `VoiceVocab` | `srx-index`/`pty`/`voice` |

## Alternatives Considered

Each rationale states concrete technical, license, or scope trade-offs grounded in Sharbh ADRs, specs, and dossiers.

* **A. Electron/TS/Bun control plane:** Rejected because Electron shells use `741–2,397 MiB` idle RAM (`rscode` uses `234 MiB`) and carry `15–32` patched npm deps. That breaks `<50 MB` `srxd` and `<250 MB` desktop budgets ([sharbh.md](./sharbh.md)).
* **B. Wrapping competing ADEs as primary runtime:** Rejected because wrappers inherit `19.5K–120K+` idle tokens, plaintext keys, fail-open hooks, and `SUL-1.0`/`ELv2`/`AGPL-3.0` traps. Optional `ACP` adapters stay `Interop` ([AGENTS.md](../AGENTS.md)).
* **C. Single shared SQLite database:** Rejected because it triggers `SQLITE_BUSY`, mixes rebuildable caches with append-only ledgers, and breaks `srx-oracle` isolation ([specs/kernel.md](../specs/kernel.md)).
* **D. `UniFFI` or `cbindgen` bindings:** Rejected because both carry `MPL-2.0`, outside the [AGENTS.md](../AGENTS.md) allowlist. Coarse `extern "C"` `postcard` frames avoid `MPL-2.0` ([specs/surfaces.md](../specs/surfaces.md)).
* **E. Embedding `kube-rs`/`async-nats`/`spiffe` in `srxd`:** Rejected because it pulls Kubernetes and `tonic` into standalone laptop builds, breaking `cargo tree` walls ([specs/compute.md](../specs/compute.md)).
* **F. `WASI 0.3` AOT only (`ADR-0007`):** Chosen to unify sandboxed extensions and PTC behind typed `srx-wit` capabilities (`psychoscript` cut; [adr/0007-sandbox.md](../adr/0007-sandbox.md)).
* **G. `tantivy` default over SQLite FTS5 (`ADR-0003`):** Rejected because it adds another index format beside SQLite and splits atomic schema versioning with `sqlite-vec` ([adr/0003-search.md](../adr/0003-search.md)).
* **H. `Vec<String>` buffer over `ropey` (`ADR-0004`):** Rejected because `Vec<String>` causes high allocation churn and `20 MB` cutoffs (`rscode`). `ropey 1.6.x` handles `100 MB+` files ([adr/0004-buffer.md](../adr/0004-buffer.md)).
* **I. Global mutable shared agent memory:** Rejected because parallel writers cause races, stale reads, and `409`-conflict loops ([wishlist.md](../features/wishlist.md)).
* **J. UI, CRDT, VT, and transport defaults:** `ADR-0001` defers `iced`/`floem`/`rune` behind `gpui`. `ADR-0002` replaces custom CRDTs with `loro`. `ADR-0005` uses `alacritty_terminal` and optional `libghostty-vt`. `ADR-0006` selects `opencode-ai` over `LiteLLM` (2026 CVEs).
* **K. Disqualified external projects:** Excluded projects include `LiteLLM` (2026 CVEs), `CodeQL` (OSI-only CI), and `DoltgreSQL` (no C extensions). Copyleft or `BlueOak` exclusions include `Smithery`, `Renovate`, `bacon`, `unsloth_cli`, `Piper TTS`, `espeak-ng`, and `ste_checker`. Note: `agentgateway` (`Apache-2.0`, binary-only) is **optional `Interop`**, not disqualified ([agentgateway dossier](../dossiers/agentgateway/README.md)).
* **L. Dual `MIT OR Apache-2.0` root license:** Rejected to keep one root `LICENSE` (sole `Apache-2.0` per [ADR-0019](../adr/0019-licensing.md)) matching [AGENTS.md](../AGENTS.md) with an explicit patent grant and simple DCO contributor terms.
* **M. Python monolith core:** Rejected because large Python trees suffer dependency cycles, GIL contention, slow startup, and non-constant-time crypto paths.

## Risks, Limits, and Mitigations

| Risk / Limit | Category | Impact | Mitigation | Owner |
| :--- | :--- | :--- | :--- | :--- |
| Same-UID `ptrace` / `Tier3WorktreeOnly` | Security | Compromised child could inspect peer memory | Zero sockets/tokens in `Tier 3`; `PR_SET_DUMPABLE=0`; Yama `ptrace_scope`; Hardened Runtime; explicit warning. | `specs/sandbox.md` |
| Non-airgap OS backends (`Seatbelt`, `Landlock V1`, Job Objects) | Platform | Cannot enforce `AirgapLocal` alone | Report `EgressEnforcement::BestEffort`; require `netns` wrapper or operator acknowledgment. | `specs/sandbox.md` |
| Cert-pinned CLI/SDK clients (`OptInLocalCaMitm` only) | Security / UX | Reject ephemeral session CA when opted in | Keep default `ScopedReverseProxy`; fail closed (`CaRejectedByClient`) under opt-in MITM. | `specs/sandbox.md` |
| `wasmtime 48.0.x` Cranelift JIT | Security | Potential guest escape window | Track LTS patches; run in disposable `srx-wasm` worker under OS sandbox and fuel cap. | `specs/sandbox.md` |
| `srx-audit.db` `O(n)` genesis scan | Scalability | Slower `srx doctor` on large logs | Incremental tail check at boot; full scan on explicit `srx audit verify`. | `specs/kernel.md` |
| `sqlite-vec 0.1.10-alpha` | Stability | Pre-1.0 API or linear-scan limits | Feature-isolate in rebuildable `srx-index.db`; drop and rebuild on version bump. | `specs/agent.md` |
| `srx-oracle` crashed probes / non-Linux | Platform | Lost probe slots; weaker mount isolation | Document non-refundable decrement; use separate-user/ACL isolation on macOS/Windows. | `specs/pty.md` |
| `APFS link()` / `libghostty-vt` Zig | Build / FS | Lockless claim failure; Zig build weight | Verify `APFS link()` fallback; ship `ghostty-vt` opt-in via signed prebuilt manifest. | `specs/pty.md` |
| Manual C-ABI binding drift | Maintainability | iOS/Android call mismatch | Narrow FFI to coarse `postcard` frames + `srx_abi_version()` + `build.rs` golden check. | `specs/surfaces.md` |
| `duckdb` C++ build / `httpfs` collision | Build | Heavy compile or OpenSSL pull | Keep `duckdb` default-off in a separate query worker over JSONL; forbid `httpfs`. | `specs/compute.md` |

## Non-Functional Requirements

### Security and Privacy

* **Zero ambient secrets:** Child processes never receive long-lived API keys, `.env` secrets, or SSH agent sockets. The scoped reverse proxy (`OptInLocalCaMitm` optional) injects egress credentials after `AgentPolicyGate` approves.
* **Fail-closed defaults:** Boot in `PairXp` × `SandboxTier 2` × `AirgapLocal` with `telemetry.otlp.enabled = false` and `BEP 14` off. Repo configs never weaken `UserGlobal` policy.
* **Cryptographic integrity:** Use `subtle::ConstantTimeEq`, `ZeroizeOnDrop`, Ed25519 receipts, `SHA-384` custody, and `SHA-256` hash chains in `srx-audit.db`.
* **Memory, FFI, and supply chain:** Use `rustls` only (`openssl-sys` forbidden). Enforce SPDX allowlist, zero `MPL-2.0`, zero bundled copyleft binaries, and zero committed ASD-STE100 dictionaries.

### Performance, Memory, and Accessibility Budgets

* **Idle and active RSS:** `srxd` stays under `50 MB` (`<150 ms` start). `srx-pty` uses `<15 MB` base (`<50 ms`), `srx-oracle` `<30 MB`, and `srx-agent` `<40 MB`. `srx-index` uses `<30 MB` idle (`400 MB–2 GB` LSP pool), and `srx-voice` uses `10–15 MB` idle (`1.5–2 GB` active). `srx-llm` uses `<50 MB` plus VRAM lease, `srx-ui` `<250 MB` base, and `srx-tui` `<30 MB`.
* **IPC and cancel latency:** `1 KiB` `srx-proto` encode/decode p99 `<= 25 µs`; handshake p99 `<= 2 ms`; `CANCEL_BUDGET_MS = 200 ms` with zero orphan processes.
* **Token budgets:** `<1K`-token prompt floor, `50–100`-token `SKILL.md` stubs, and `<1.5K`-token `BrowserSnapshotRef` diffs.
* **Media and accessibility:** `64 MiB` LRU cap on inline terminal images; `AccessKit` at `10–15 Hz`; OS reduced-motion flags and `DEC ?2026` synchronized output; contrast ratio `>= 4.5:1`.

### Rollout, Compatibility, and Rollback

* **Protocol skew:** `srx-proto` accepts `N-1` minor skew through `ext_bytes`; `N-2` and major mismatches fail closed with operator notice.
* **Live upgrades:** `srx-pty` preserves shells across `srxd` restarts (`ReconnectSecret` HMAC + `SessionManifest`) and shim upgrades (`prepareHandover`).
* **Database migrations:** Forward-only `STRICT` migrations track `PRAGMA user_version` after `VACUUM INTO` backup. `VERSION` remains `0.0.1` until development starts.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

This plan lists every crate, binary, config, and test file for Sharbh under `Apache-2.0`, Rust Edition `2024`, Cargo resolver `3`, stable `1.100.x`, and MSRV `1.92.0+`. No code appears here; normative signatures live in [specs/README.md](../specs/README.md).

### Incremental Topological Build Order (Concentric Rings)

Add workspace `members` incrementally per milestone in [roadmap.md](./roadmap.md) so `cargo check` and `cargo test` stay green. `VERSION` remains `0.0.1` until development starts.

1. **`v0.1.0` (`21` crates, `L0+L1`, `CUJ 1`):** `0A` ships `srx-proto`, `srx-proto-sys`, `srx-policy`, `srx-sys`, `srx-kernel`, and `srx-store` (`6`). `0B` ships `srx-sandbox-sys`, `srx-sandbox`, `srxd`, `srx-pty-sys`, `srx-pty`, `srx`, and `srx-icons` (`7`). `0C` self-hosting ships `srx-tui`, `srx-llm`, `srx-agent`, `srx-vcs`, and `srx-lint` (`5`). `0F` `CUJ 1` GA ships `srx-verify`, `srx-editor`, and `srx-kit` (`3`).
2. **`v0.2.0` (`8` crates, `L2`):** `srx-oracle`, `srx-dream`, `srx-mcp`, `srx-collab`, `srx-index-sys`, `srx-index`, `srx-ui`, and `srx-debug`.
3. **`v0.3.0` (`5` crates, `L3`):** `srx-relay`, `srx-web`, `srx-mobile`, `srx-remote`, and `srx-telemetry`.
4. **`v0.4.0` (`10` crates, `L4`):** `srx-voice`, `srx-webview`, `srx-bots`, `srx-computer`, `srx-onnx`, `srx-wit`, `srx-wasm`, `srx-cluster`, `srx-design`, and `srx-drive`. Checkpoint: `cargo tree` K8s wall + `cargo xtask package --dry-run`.

### Target Files to Create/Modify

All items in Sections 2–9 are `(Create)` unless marked `(Existing)` or `(Modify)`.

#### 1. Workspace Root, Policy, Supply Chain, and CI

* `Cargo.toml` (Create) — Resolver `3`, incremental Ring 0–3 `members`, metadata (`0.0.1`, `Apache-2.0`, Edition `2024`), strict lints, pinned allowlisted deps.
* `Cargo.lock` (Create, generated) — Offline lockfile including `gpui` pin (`Q2`).
* `deny.toml` (Create) — SPDX allowlist (`Unicode-3.0` scoped exception per `Q5`, `ring` clarify, scoped `CDLA-Permissive-2.0` for `webpki-roots >= 0.26.11`), bans `openssl-sys`/`webpki-roots <0.26`/`uniffi`/`cbindgen`/`bolero-kani`/`z3-sys/gh-release`.
* `rustfmt.toml` (Create) — Edition `2024`, `max_width = 100`, Unix newlines.
* `about.toml`, `about.hbs`, `NOTICE` (Create/Modify) — `cargo-about` attribution and CycloneDX `1.6` SBOM inputs.
* `DEFERRED.md` (Create) — Shrink-only honesty register per [verify.md](../specs/verify.md).
* `.srx/ste-glossary.toml` (Create) — Sharbh Technical Names and Verbs (other `.srx/*.toml` files are optional, omitted by default).
* `.github/workflows/ci.yml` (Create) — Runs `fmt`, `clippy -D warnings`, `test`, `cargo-deny`, `cargo tree` boundary checks, SBOM, `espeak-ng` symbol scan, and `cargo xtask package --dry-run`.
* `tests/fixtures/<rule_id>/{positive,clean,meta.toml}` (Create) — `two-halves` liveness and `srx-lint` fixtures.
* `fuzz/Cargo.toml` and `fuzz/fuzz_targets/{frame_codec,osc_parser,policy_eval,cas_ref}.rs` (Create) — `cargo-fuzz` targets.
* `design/roadmap.md` (Existing) — Approved `v0.1.0` to `v1.0.0` release roadmap (`21 + 8 + 5 + 10 = 44` crates, 3-OS Desktop + Mobile + Relay + Verify/Index `v0.1.0`).
* `CHANGELOG.md` (Modify) — Record `/egm-review` reconciliation (`VERSION` stays `0.0.1`).

#### 2. Protocol and WIT Contracts ([specs/proto.md](../specs/proto.md))

* `crates/srx-proto/Cargo.toml` and `src/{lib,types,codec,ipc,policy,verify}.rs` — `default = ["std"]`, `no_std + alloc` core, pure-Rust CRC32/CRC32C LUTs, `blake3`, `sha2`, `hmac`, `subtle`, `zeroize`.
* `crates/srx-proto/tests/{codec,skew,security}.rs` — Header CRC, length bombs, `N-1`/`N-2` skew, `Oid`, secret redaction.
* `crates/srx-proto-sys/Cargo.toml` and `src/lib.rs` — Audited Windows/OS FFI leaf (Unix reuses safe `rustix`).
* `crates/srx-wit/wit/core.wit`, `Cargo.toml`, and `src/lib.rs` — `WASI 0.3` async WIT (`sharbh:core@0.3.0`).

#### 3. Policy, Kernel, Store, Daemon, and CLI ([specs/sandbox.md](../specs/sandbox.md), [specs/kernel.md](../specs/kernel.md))

* `crates/srx-policy/Cargo.toml` and `src/{lib,schema,cedar,secrets,receipts}.rs` — `Cedar` schema (`18` actions, `9` rules, `AgentMode`), linear-time `SecretMatcher` (`K-INV-12`), Ed25519 receipts (`OPA`/`Z3` cut; formal proofs run in `srx-verify`).
* `crates/srx-policy/tests/invariants.rs` — Five invariants, `@advice` middleware, forged/expired receipts.
* `crates/srx-kernel/Cargo.toml` and `src/{lib,config,dag,leases,broker,breakers,checkpoint,inbox,ports,sync}.rs` — Safe logic (`ConfigLayer`, `TaskDag`, `TaskLeaseStore`, `WorkerHealth`, `ResourceLeaseBroker`, 5 breakers, `HolisticCheckpoint`, `IncidentAlert`, `ApprovalReceipt`, `PortLeaseRegistry`, `ConflictPolicy`).
* `crates/srx-store/Cargo.toml` and `src/{lib,hash_chain,kernel_db,audit_db,outbox,migrate}.rs` — Bundled `rusqlite`, `ed25519-dalek`, RFC 8785 `JCS`, migration lock, `srx-kernel.db` (`54` tables across `user_version = 1..4`), `srx-audit.db` (`7` tables), `index_meta` stamp-check helper.
* `crates/srx-store/tests/storage.rs` — Leases, idempotency, port reclaim, trigger aborts, tamper detection, outbox mirror.
* `crates/srx-sys/Cargo.toml` and `src/lib.rs` — Audited leaf for `flock`, `PR_SET_DUMPABLE=0`, cgroup v2, macOS `kqueue`/`memorystatus`.
* `crates/srxd/Cargo.toml` and `src/{main,lib,server,reaper}.rs` — `<50 MB` daemon: sockets, anonymous `socketpair` worker launch, handshake, audit writer, inbox, lease broker.
* `crates/srxd/tests/ipc.rs` — End-to-end UDS handshake and `socketpair` RPC tests.
* `crates/srx/Cargo.toml` and `src/{main,lib}.rs` — Primary `clap` CLI: `doctor`, `config show --defaults`, `audit verify`, `daemon ping`, `diag top`, `auth reset`, `checkpoint list`, `worker clear-quarantine`, `init --sha256`, `compute`, `sync`, and `--ui`/`--tui`/`--web`/`--kiosk-tv`/`--json`/`--sarif`/`--ascii-icons`.
* `crates/srx/tests/cli.rs` — Exit codes and default outputs.

#### 4. Sandbox, Proxy, KDF Helper, and WASM/PTC Workers ([specs/sandbox.md](../specs/sandbox.md))

* `crates/srx-sandbox/Cargo.toml`, `src/{lib,provider,proxy,preview,doctor}.rs`, and `src/bin/{srx-proxy,srx-kdf}.rs` — Supervisor facade; `rustls`, `argon2`, `landlock`, and `seccompiler` stay behind `required-features` bin flags so `srxd` excludes them.
* `crates/srx-sandbox-sys/Cargo.toml` and `src/lib.rs` — Linux `pre_exec` leaf (`Landlock`, `seccompiler`, mount NS) plus macOS/Windows stubs.
* `crates/srx-wasm/Cargo.toml` and `src/{main,lib,wasmtime_host,ptc_host,sigstore}.rs` — Lazy worker: `WASI 0.3` AOT (`wasmtime 48.0.x`), PTC host, and offline `sigstore` verifier (invoked over IPC).
* `crates/srx-sandbox/tests/isolation.rs` and `crates/srx-wasm/tests/escape.rs` — SSRF, credential, preview, fuel, and bypass tests.

#### 5. Persistent Terminal Mux and Isolated Oracle ([specs/pty.md](../specs/pty.md))

* `crates/srx-pty/Cargo.toml` and `src/{main,lib,mux,vt,osc,handover,shells}.rs` — `alacritty_terminal 0.26.x`, `vte 0.15.x`, `portable-pty 0.9.x`, default-off `--features ghostty-vt`, `OSC 133/7501/7577/1337`, `prepareHandover`, `CANCEL_BUDGET_MS = 200`, `StdinWaitPrompt`, `SshSplitContext`, `ScrollbackEditorHandoff`.
* `crates/srx-oracle/Cargo.toml` and `src/{main,lib,barrier,db,custody,liveness}.rs` — Owns `srx-oracle.db`, `AuthorView`/`AuditorView`, `RO` mounts, `SHA-384` custody, `two-halves` liveness.
* `crates/srx-pty/tests/{handover,cancel,shells}.rs` and `crates/srx-oracle/tests/barrier.rs` — Shell survival, `ORC-04`/`07`/`08`, `200 ms` cleanup.

#### 6. ONNX, Agent Loop, LLM Router, Index, Dream, and Debug ([specs/agent.md](../specs/agent.md))

* `crates/srx-onnx/Cargo.toml` and `src/lib.rs` — Single `ort = "=2.0.0-rc.15"` pin (`default-features = false`, `api-24`, `load-dynamic`, `ORT_DYLIB_PATH`).
* `crates/srx-llm/Cargo.toml` and `src/{main,lib,transport,auth_pool,local,catalog,llguidance}.rs` — Lazy worker: `opencode-ai` (`.no_auth()`), `sticky-cache`, offline `models.dev`, local backends, `Zeta2`, `llguidance`.
* `crates/srx-agent/Cargo.toml` and `src/{main,lib,loop_rt,compaction,cas,edit,acp,skills,rules,mcp,browser,sidecar}.rs` — `<1K` prompt, compaction, `CAS`, `HashAnchoredEdit`, `AcpClient`, `SKILL.md`, `RuleApplyMode`, `McpScopePolicy`, `PreCompressHook`, `BrowserSnapshotRef`, EGM sidecar.
* `crates/srx-index/Cargo.toml` and `src/{main,lib,db,fts,scip,lsp,wiki,transcripts}.rs` — Owns `srx-index.db` (`BAAI/bge-small-en-v1.5` INT8 over `srx-onnx`, `sqlite-vec 0.1.10-alpha`, `Auto-Wiki`, `transcript_imports`, zero `fastembed-rs`).
* `crates/srx-dream/Cargo.toml` and `src/{main,lib}.rs` — Lazy `Batch` worker for `.srx/taste.md`.
* `crates/srx-debug/Cargo.toml` and `src/{main,lib,dap,profiler,devtools}.rs` — `DAP`, `ESBT` replay, `ProfilerCapture` (`W-12`), filtered `DevToolsCapture` (`W-08`).
* `crates/{srx-llm,srx-agent,srx-index,srx-dream,srx-debug}/tests/*.rs` — Covers `V-AGT-01..12`, `V-LLM-01..08`, `V-IDX-01..06`, `V-DRM-01..02`, `V-DBG-01..03`.

#### 7. Routed Compute, Cluster Burst, Telemetry, and MCP ([specs/compute.md](../specs/compute.md))

* `crates/srx-mcp/Cargo.toml` and `src/{lib,client,db_introspect}.rs` — Isolates `rmcp 3.15.x` client bridge and read-only `DbIntrospect` (`W-09`).
* `crates/srx-remote/Cargo.toml` and `src/{lib,router,ssh,cloud,cache,sync}.rs` — Multi-arch `srx compute`, `CacheLedger`, `host_key_sha256`, `SSH_AUTH_SOCK` rebind, WSL2, sync exclusions (`U-12`), short-lived SSH opener.
* `crates/srx-cluster/Cargo.toml` and `src/{main,lib,traits,k8s,kagent}.rs` — Lazy worker behind nine local-default traits.
* `crates/srx-telemetry/Cargo.toml` and `src/{main,lib,jsonl_sink,duckdb_worker,otlp}.rs` — Rotating JSONL sink, `srx.*` anti-spoof, `telemetry.otlp.enabled = false`, opt-in `duckdb` worker (`httpfs` disabled).
* `crates/{srx-mcp,srx-remote,srx-cluster,srx-telemetry}/tests/*.rs` — Covers `TC-01..25` and `W-09`/`U-12`.

#### 8. VCS, Collaboration, Relay, Voice, Verification, and Lint ([specs/collab.md](../specs/collab.md), [specs/verify.md](../specs/verify.md))

* `crates/srx-vcs/Cargo.toml` and `src/{lib,reader,writer,worktree,bootstrap,ghost,refinery,blame,taste}.rs` — Git 3.0 (`gix` + `git`/`jj`), `ChangeId`, CoW worktrees, `.worktreeinclude` (`W-01`), `ghost_commits`, `Refinery`, `ai_blame_spans`, `TasteDiffFeed`.
* `crates/srx-collab/Cargo.toml` and `src/{main,lib,crdt,cobs,swarm,mesh,sync_replay,av}.rs` — `loro`, `SSHSIG` `COBs`, `iroh-blobs 0.105`, clean-room `BEP 52` codec + default-off `blob-bt` (`bencode`, `bep52`, `bt`, `srx-blob` binary, zero `librqbit` per [ADR-0016](../adr/0016-blobs.md)), `iroh`, `TransferManifest`, `sync_queue`, `webrtc-rs` (default-off `collab-livekit`).
* `crates/srx-relay/Cargo.toml` and `src/main.rs` — Self-hostable `iroh` / blind-TLS port-443 relay.
* `crates/srx-voice/Cargo.toml` and `src/{main,lib,vad,stt,tts,g2p,vocab,confirm}.rs` — `Silero VAD`, `Parakeet INT8`, `Kokoro-82M` via `srx-onnx` + permissive G2P (zero `espeak-ng`), `VoiceVocab`.
* `crates/srx-verify/Cargo.toml` and `src/{main,lib,lanes,scope,ast_guard,mutation,migration,cache,proofs,bench,liveness,sbom}.rs` — `VerifyLane 0/1/2`, optional `z3` (`gh-release` forbidden), `srx-verify.db` cache, `two-halves`, `sigstore`.
* `crates/srx-lint/Cargo.toml` and `src/{main,lib,ste}.rs` — Pure leaf on `harper-core` with runtime dictionary flag.
* `crates/{srx-vcs,srx-collab,srx-voice,srx-verify,srx-lint}/tests/*.rs` — Covers `VCS-*`, `VOI-*`, and `V-TEST-01..38`.

#### 9. Six Client Surfaces, Editor, Design Host, and Icons ([specs/surfaces.md](../specs/surfaces.md))

* `crates/srx-icons/Cargo.toml` and `src/{ir,trinity_vectors,ui_icons,file_icons,nerd_vectors,lib}.rs` — First-party `Apache-2.0` `0.25 px` vector IR (`734` icons), SVG marks, ASCII/BMP fallbacks.
* `crates/srx-editor/Cargo.toml` and `src/{lib,buffer,height,cursor,modal,which_key,goto,syntax,diff,tab_policy}.rs` — `ropey` (`u64`), ported `rscode/diff`, native `tree-sitter` `TokenStore` (zero `wasmtime`), optional `syntect` (zero `onig`), `CUA`/`Vim`/`Helix`, `TabArbitrationPolicy` (`U-03`).
* `crates/srx-tui/Cargo.toml` and `src/{main,lib,sparkline,context_view}.rs` — `Ratatui`, `ResourceSparkline` (`U-10`), `/context` (`U-07`).
* `crates/srx-webview/Cargo.toml` and `src/{main,lib,ipc,preview}.rs` — Lazy `v0.2.0` out-of-process OS WebView worker (visual PDF, embedded browser, zero `libwebkit`/`libgtk`/`WebView2` in `srx-ui`).
* `crates/srx-design/Cargo.toml` and `src/{lib,preview}.rs` — `v0.2.0` desktop Design Mode picker over `srx-webview` IPC; invokes `srx-debug` `W-08` over `srx-proto` IPC.
* `crates/srx-bots/Cargo.toml` and `src/{main,lib,webhooks,memory,bridges}.rs` — `v0.2.0` pure-Rust self-hosted bots (`SOUL.md`/`MEMORY.md` trust-ranked, Slack/Linear/GitHub bridges).
* `crates/srx-computer/Cargo.toml` and `src/{main,lib,macos_ax,windows_uia,linux_atspi,emulator}.rs` — `v0.4.0` pure-Rust 3-OS accessibility automation and iOS/Android emulator pane.
* `crates/srx-kit/Cargo.toml` and `src/{lib,mode,layout,overlay,keys,contextkey,rail,diff,provenance,state,capture,render_guard,breakpoints,tv}.rs` — Pure `#![forbid(unsafe_code)]`, `wasm32`-clean headless models, `RenderGuard`/`KeybindingResolver`/`ContextKeyExpr`, `LayoutTree`, `OverlayDispatcher`, `UiStateStore`, `.srxcap`.
* `crates/srx-drive/Cargo.toml` and `src/main.rs` — Dev/CI-only `#![forbid(unsafe_code)]` harness over ephemeral `0600` UDS / Named Pipe (`0x0E00..0x0EFF`) with ported `rscode/pixeldiff`, excluded from releases.
* `crates/srx-ui/Cargo.toml` and `src/{main,lib,layout,diff,mermaid,mcp_apps,render_guard,a11y,pty_grid}.rs` — Native `gpui` `Entity<T>` (`gpui_platform_apple` `cbindgen` patch, built-in throttled `AccessKit`), `ThreadFirst <-> IdeFull`, `PackedViewportFrameV1` grid, `HashAnchoredAnnotation`, `DiffScopeMode`, `UndoToast`, `ContextAuditSnapshot`.
* `crates/srx-web/Cargo.toml`, `index.html`, `Containerfile`, and `src/lib.rs` — Minimal `wasm32-unknown-unknown` DOM + Canvas2D PTY client (`?mode=tv`).
* `crates/srx-mobile/Cargo.toml` (`staticlib` + `cdylib` + `rlib`, `libsrx_mobile.{a,so}`), `include/srx_mobile.h`, and `src/lib.rs` — Unified Phone/Tablet/TV shell using `srx-kit::{breakpoints,tv}`, coarse `extern "C"` `postcard` shims (`srx_abi_version()`), `MobileApprovalCard` (`U-11`).
* `crates/{srx-icons,srx-editor,srx-kit,srx-drive,srx-tui,srx-webview,srx-design,srx-bots,srx-computer,srx-ui,srx-web,srx-mobile}/tests/*.rs` — Covers `VER-SURF-01..52`.
* `scripts/{package,cli,macos,linux,windows,web,mobile,tablet,tv}.sh` and `scripts/windows.ps1` (Existing; update only if binary paths change).

### Verification Plan

* **Compile and targets:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p srx-proto --no-default-features`, and `cargo check --target wasm32-unknown-unknown -p srx-web -p srx-editor -p srx-kit`.
* **Unit, property, DST, and Miri:** Run `cargo nextest run --workspace` and `PROPTEST_CASES=100000` on `srx-proto` (`10000` on `srx-editor`/`surfaces`). Run `turmoil`/`tear` seed replay and `cargo +nightly miri test` on pure logic and mocked FFI tests.
* **Security, fuzz, and spec matrices:** Run `cargo fuzz run` (`10M` runs) on `frame_codec`, `osc_parser`, `policy_eval`, and `cas_ref`. Run SSRF/sandbox/WASM bypass tests and secret scans. Verify matrices in [verify.md](../specs/verify.md) (`V-TEST-01..38`), [pty.md](../specs/pty.md) (`PTY-01..17`, `ORC-*`), [agent.md](../specs/agent.md) (`V-AGT-*`, `V-LLM-*`, `V-IDX-*`), [compute.md](../specs/compute.md) (`TC-*`), and [surfaces.md](../specs/surfaces.md) (`VER-SURF-01..36`).
* **License, SBOM, and walls:** `cargo deny check licenses bans sources`, `cargo about generate`, `cargo tree -p srxd --no-default-features` / `--all-features`, `espeak-ng` symbol scan, and `cargo xtask package --dry-run`.
* **Benchmarks and docs:** Run `ADEMark` (`zqkra/ademark`), `ADE-bench` (`dbt-labs/ade-bench`), `adebench` (`adecubed/adebench`), `srx-lint`, and `390`/`768`/`1440 px` + TV focus checks.
* **Branch coverage:** `cargo llvm-cov --branch` targeting `>= 85%` on `srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, and `srx-oracle`.

--------------------------------------------------------------------------------

## Review Ledger

Two waves of fresh-context EGM Goldfish audits reviewed this document against all nine specifications, seven ADRs, `features/wishlist.md`, and `AGENTS.md`:

| Wave | Auditors | Scope | Outcome |
| :--- | :--- | :--- | :--- |
| Wave 1 | `egm-zoom-out`, `egm-inventive-catalyst`, `egm-comprehension`, `egm-design`, `egm-structural`, `egm-implementation-readiness`, `egm-codebase-details`, `egm-style` | Full document (Stages 5, 6, 7, 9) | Reconciled all Blockers/Majors: added `srx-onnx`, `Risks, Limits, and Mitigations`, `Terminology`, wishlist table, `Ring 0–3`, binary entrypoints, `EgressEnforcement`, `PreviewProxy`, `CheckpointPhase`, role-scaled caches, `Pantograph`, and ASD-STE100 rewrites. |
| Wave 2 | `egm-zoom-out`, `egm-implementation-readiness` | Full doc + `DetailedRange` (Stage 8 + convergence) | Zero Blockers. Closed all 8 remaining Majors: split `srx-wasm` DAG + `required-features`, synced `InsufficientAirgap`, role-scaled `cache_size`, `index_meta`, `verify_receipts`, `debug_probes.probe_id`, `#![forbid(unsafe_code)]`, and `srx-design` IPC edge. |

* **Retained trade-offs:** RFC 8785 `JCS` stays in `srx-audit.db` for external non-Rust auditability. `VERSION` remains `0.0.1` until Rust kickoff begins.
* **AppSec `/egm-brainstorm` (7 Goldfish lenses):** Added `16` Track 6 dossiers (`SonarQube`, `Wiz`, `14` peers) plus refreshed `CodeRabbit` (`363` total). Folded shared secret matcher, 3-state `OSV`/`RustSec` reachability (`srx-advisory.db`), `CodeGraph`, capability-starved package/build confinement, tainted webhook `Cedar` guards, and `SARIF 2.1.0` rules (`V-TEST-31..38`, `V-IDX-06`).
* **Roadmap `/egm-brainstorm` (7 Goldfish lenses):** Published [roadmap.md](./roadmap.md) (`15 + 11 + 8 + 5 = 39` crates). Closed `Q1` and `Q5` (scoped transitive `Unicode-3.0` with `NOTICE` attribution). Fixed `WriteFile` Invariant 3c, `V-TEST-38`, and `V-IDX-06`.
* **Desktop GUI `/egm-brainstorm` (7 Goldfish lenses):** Added `wasm32`-clean `srx-kit`, dev/CI `srx-drive`, `gpui_platform_apple` `cbindgen` patch, `PackedViewportFrameV1`, `INV-GUI-01..12`, and `VER-SURF-26..36`.
* **4-Wave + GUI UX/DX `/egm-brainstorm` (`A1`–`A4`, superseded by ORCA-core re-slice):** Reconciled `41` crates (`16 + 12 + 5 + 8`). Added `srx-pty-sys`, `srx-index-sys`, `srx-jail`, `loro 1.20` (`MIT`), `ort = "=2.0.0-rc.15"`, `loqui-g2p 0.4`, `VER-SURF-37..52`, and `features/voice.md`. Cut `psychoscript`, `mtorrent`, `openmls`, `fastembed-rs`, default `duckdb`, and `OPA`/`Z3` from `srx-policy`.
* **ORCA-core 3-OS Desktop + Mobile `/egm-brainstorm` (7 Goldfish lenses):** Re-sliced `v0.1.0` to `25` crates across macOS, Linux, Windows, iOS, and Android. Checkpoints span `0A` through `0E`. Added `srx-webview` (`v0.2.0`), `srx-bots` (`v0.2.0`), and `srx-computer` (`v0.4.0`), moving `srx-voice` to `v0.4.0` (`44` crates: `25 + 9 + 2 + 8`). Locked audited RSCode `Apache-2.0` reuse allowlist/bans, 3-tier `ByoExecutionTier`, `FencedSessionPivot`, unified `srx-kernel` orchestration, Windows IPC/ConPTY/ReFS parity, and canonical `PackedViewportFrameV1`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Architecture |
| :--- | :--- | :--- | :--- |
| [`2512.01295`](https://arxiv.org/abs/2512.01295) | `adopt` | [security](../research/security.md) | Systems security foundations place explicit trust boundaries around agent runtimes. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar supplies formally analyzable, fail-closed authorization policies. |
| [`10.1145/3381052.3381315`](https://doi.org/10.1145/3381052.3381315) | `adopt` | [security](../research/security.md) | Firecracker proves lightweight hardware-isolated microVMs run with minimal memory cost. |
| [`10.1002/spe.4380251203`](https://doi.org/10.1002/spe.4380251203) | `adopt` | [editor](../research/editor.md) | Ropes ground immutable, logarithmic-edit text storage for editor crates. |
| [`RFC 9000`](https://www.rfc-editor.org/rfc/rfc9000) | `adopt` | [transport](../research/transport.md) | QUIC specifies encrypted, multiplexed transport between daemon and remote clients. |
| [`2309.16395v1`](https://arxiv.org/abs/2309.16395v1) | `counterpoint` | [transport](../research/transport.md) | High-rate QUIC variance motivates TCP/TLS relay fallback and UDP buffer telemetry. |

--------------------------------------------------------------------------------

*Drafted with EGM*
