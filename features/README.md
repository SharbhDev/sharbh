# Sharbh Feature Specifications Index

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Core Principles](../principles/README.md) | [Feature Matrix](./matrix.md) | [Normative Specs](../specs/README.md) | [README](../README.md) | [Design Index](../dossiers/README.md) | [ADR Index](../adr/README.md) | [Iconography](../brand/ICONOGRAPHY.md) | [arXiv Research](../research/README.md)

<!-- srx:sync:start:features_index_summary -->
* **Version:** `0.0.1` | **Feature Docs:** 38 (`34` subsystem specs, `matrix.md`, `freeze.md`, `unified.md`, `wishlist.md`) | **Planned Crates:** `44` (`21 + 8 + 5 + 10 = 44`)
<!-- srx:sync:end:features_index_summary -->
<!-- srx:sync:start:features_catalog_summary -->
* **Cataloged Capabilities:** 67 across 10 domains | **In Source (`v0.0.1`):** 64 | **Target `v0.1.0`:** 1 | **Planned `v0.2`–`v0.4`:** 2 | **Draft RFC:** 0
<!-- srx:sync:end:features_catalog_summary -->

This folder defines every Sharbh product capability. Each specification maps user-facing features to pure-Rust binaries, frozen ADRs, security boundaries, and verification lanes.

---

## Feature Catalog

| Document | Primary Owner | Frozen ADRs | Scope |
| :--- | :--- | :--- | :--- |
| [matrix.md](./matrix.md) | All crates | `ADR-0001`–`0056` | Master cross-ADE matrix, token-saving matrix, auth-rotation matrix, and binary ownership table. |
| [freeze.md](./freeze.md) | All `44` crates | `ADR-0001`–`0056` | Full feature freeze ledger (`FF-001`–`FF-282` plus cut anti-features) across `ORCA`, `RSCode`, `OpenCode v2.6.4`, `Zed`, `T3 Code`, `Pi Roam`, and converged ADRs. |
| [plan.md](./plan.md) | `srx-kernel`, `srx-kit`, `srx-sys`, `srx-vcs`, `srx-policy`, `srx-collab` | `ADR-0001`–`0004` | Git-native Markdown + Mermaid project management (`plan/tasks/*.md`, `<!-- srx:plan:meta -->`, `Refinery` sync, `v0.1.0`–`v0.3.0`). |
| [unified.md](./unified.md) | `srx-track` | `ADR-0001`–`0007` | Generated unified matrix for all `design/` tools, ADE pain points, feature requests, and pending approvals (`features/ledger.yaml`). |
| [tokens.md](./tokens.md) | `srx-agent`, `srx-pty`, `srx-index` | `ADR-0003`, `ADR-0006` | Six-stage context compression, lossless `CAS`, prefix stabilization, and `ADEMark` budgets. |
| [auth.md](./auth.md) | `srx-sandbox` proxy, `srx-llm` | `ADR-0006` | OS-keyring vault, `sticky-cache` pinning, quarantine state machine, and intent fallback ladders. |
| [terminal.md](./terminal.md) | `srx-pty` | `ADR-0005` | Workspace-group mux, `N-1` skew, `prepareHandover`, `OSC 133`/`7501`/`7577`, and `VtBackend`. |
| [editor.md](./editor.md) | `srx-ui`, `srx-tui`, `srx-editor` | `ADR-0001`, `ADR-0004` | Morphing panes, `gpui` desktop, `Ratatui` SSH baseline, `ropey`, `AccessKit`, and Sublime Text parity (`FF-175`–`FF-178`). |
| [orchestration.md](./orchestration.md) | `srxd` (`srx-kernel`), `srx-bots` (`v0.2.0`) | `ADR-0006`, `ADR-0007` | Unified `Run`/`Task`/`Dispatch`/`Mailbox`/`DecisionGate`, `local_automations`, EGM review, `srx-bots`, and 5 SQLite breakers. |
| [security.md](./security.md) | `srx-sandbox`, `srx-policy`, `srx-wasm` (`v0.4.0`) | `ADR-0007` | Three control axes, `Cedar` (4 presets, 8 invariants), `srx-jail`, `ScopedReverseProxy`, SSRF guards, deferred `WASI 0.3`. |
| [verification.md](./verification.md) | `srx-verify`, `srx-oracle` | `ADR-0003` | Risk-tiered verification lanes, separate-namespace holdouts, formal proofs, and `srx-lint`. |
| [vcs.md](./vcs.md) | `srx-vcs` | `ADR-0002` | Git 3.0 (`SHA-1`/`SHA-256`), `gix` reads, CoW worktrees, `HolisticCheckpoint`, and Refinery. |
| [collaboration.md](./collaboration.md) | `srx-collab`, `srx-relay`, `srx-vcs` | `ADR-0002`, `ADR-0003`, `ADR-0016` | Zero-SaaS Git COBs, `iroh-blobs 0.105` + allowlisted `BEP 19` WebSeeds + opt-in `blob-bt` (`BEP 52`), `iroh 1.7` A/V, and `srx-relay`. |
| [voice.md](./voice.md) | `srx-voice` (`v0.4.0`), `srx-onnx`, `srx-index` | `ADR-0003` | Local PTT (`Hold Fn`/`RightAlt`), `srx-vad`/`srx-speech`, `Parakeet`/`Kokoro`, `loqui-g2p`, `<150 ms` barge-in. |
| [surfaces.md](./surfaces.md) | `srx`, `srx-tui`, `srx-ui`, `srx-mobile`, `srx-webview`, `srx-web`, `srx-computer`, `srx-kit` | `ADR-0001`, `ADR-0002`, `ADR-0004`, `ADR-0040`, `ADR-0051`, `ADR-0055` | All six interfaces across `v0.1.0` converged `44` crates, `0 B JS` web SSR, frozen C-ABI mobile, and TV kiosk. |
| [compute.md](./compute.md) | `srx-llm`, `srx-remote`, `srx-cluster`, `srx-telemetry` | `ADR-0006` | Local inference, routed multi-arch remote compute (SSH/cloud/pools), and K8s burst. |
| [workloads.md](./workloads.md) | `srxd`, `srx-vcs`, `srx-sandbox`, `srx-oracle` | `ADR-0001`–`0007` | De-facto ADE host for complex, multi-agent software factories. |
| [frontier.md](./frontier.md) | `srxd`, `srx-ui`, `srx-agent`, `srx-index`, `srx-llm`, `srx-kit` | `ADR-0001`–`0007` | Multi-surface variations, 10 frontier capabilities, and December 2026 tech baseline. |
| [defaults.md](./defaults.md) | `srxd`, `srx`, `srx-ui`, `srx-tui`, `srx-sandbox`, `srx-kit` | `ADR-0001`–`0007` | Zero-config startup, fail-closed precedence, progressive disclosure, and 10 defaults. |
| [wishlist.md](./wishlist.md) | All crates | `ADR-0001`–`0007` | Sourced 2025–2026 internet ADE feature demands, rejected anti-features, and gap analysis. |
| [identity.md](./identity.md) | `srx-store`, `srx-collab`, `srx-policy`, `srxd`, `srx` | `ADR-0025`, `ADR-0027`, `ADR-0031` | Local `SrxId`, causal `IdLog`, encrypted vaults `0`–`4`, `X-Wing` envelopes, and stateless federation. |
| [plugins.md](./plugins.md) | `srx-mcp`, `srx-wasm`, `srx-wit`, `srx-policy`, `srx-kit` | `ADR-0014`, `ADR-0015` | Unified `plugin.toml` packages, signed Hub taps, static marketplace discovery, and `WASI 0.3` plugins. |
| [codemode.md](./codemode.md) | `srx-wasm`, `srx-proto`, `srxd`, `srx-kit`, `srx-llm` | `ADR-0029`, `ADR-0032` | Pure-Rust `srx-ptc` Code Mode, taint custody, LIFO rollback, and encrypted checkpoint resume. |
| [protocols.md](./protocols.md) | `srx-mcp`, `srx-agent`, `srx-index`, `srx-debug`, `srx-telemetry` | `ADR-0035` | Live `MCP 2025-11-25`, `ACP v1/v2`, `LSP 3.18`, `DAP`, `SCIP`, `SARIF 2.1.0`, and opt-in `OTLP/HTTP`. |
| [browser.md](./browser.md) | `srx-webview`, `srx-design`, `srxd`, `srx-policy` | `ADR-0037` | Out-of-process webviews, pure-Rust PDF/SVG preview, Design Mode, and split-tier browser takeover. |
| [airgap.md](./airgap.md) | `srx-sys`, `srx-sandbox`, `srx-sandbox-sys`, `srx-store`, `srx` | `ADR-0010`, `ADR-0017` | Zero-RF `AirgapLocal` doctor, hybrid PQC TLS 1.3, `.srx-depot/` bundles, and quarantine import. |
| [mesh.md](./mesh.md) | `srx-collab`, `srx-remote`, `srx-llm`, `srxd`, `srx` | `ADR-0016`, `ADR-0018`, `ADR-0022` | `iroh-blobs` and `BEP 52` swarms, default-off BLE 5 proximity, and P2P compute mesh. |
| [spaces.md](./spaces.md) | `srx-kernel`, `srx-collab`, `srx-store`, `srx-relay`, `srx-web` | `ADR-0036` | Multiplayer Roam workspaces, role-bearing invites, Team Spaces DAG, and `14 d` `BlindMailbox`. |
| [outliner.md](./outliner.md) | `srx-editor`, `srx-index`, `srx-kit`, `srx-ui`, `srx-web` | `ADR-0004`, `ADR-0040` | Clean-room dual-grammar outliner, lazy graph index, flat queries, and `v0.4.0` extensions. |
| [bots.md](./bots.md) | `srx-bots`, `srx-relay`, `srx-policy`, `srx-store`, `srx` | `ADR-0006`, `ADR-0007` | Multi-profile bots, approval-gated automations, HMAC webhooks, and self-hosted connectors. |
| [assurance.md](./assurance.md) | `srx-verify`, `srx-oracle`, `srx-policy`, `srx-sandbox`, `srx` | `ADR-0040`, `ADR-0042`, `ADR-0043` | Track A assurance controls, offline containment drills, bootstrap verification, and proof-carrying review units. |
| [havo.md](./havo.md) | `srx-proto`, `srx-kernel`, `srx-policy`, `srx-verify`, `srx-web` | `ADR-0045` | Lexicographic attention ordering, `Lane 0` `Checkers-First`, `FocusTimer`, and future-cost badges. |
| [ingress.md](./ingress.md) | `srx-proto`, `srx-bots`, `srx-mcp`, `srx-relay`, `srx-agent` | `ADR-0046` | Authenticated edge webhooks, `ScheduledGrantV1` leases, OAuth custody wall, and `ManagedCliCatalog`. |
| [speculate.md](./speculate.md) | `srx-proto`, `srx-sys`, `srx-store`, `srx-dream`, `srxd`, `srx-web` | `ADR-0049` | Bounded background speculative drafts, fail-closed AC power idle gate, and `srx speculate` CLI/web controls. |
| [twin.md](./twin.md) | `srx-proto`, `srx-sandbox`, `srx-telemetry`, `srx-verify`, `srx-web` | `ADR-0048` | Isolated stateful runtime twins, `4 KiB` scrubbed `OTLP` ingestion, and clean lease teardown. |
| [checkers.md](./checkers.md) | `srx-proto`, `srx-policy`, `srx-store`, `srx-verify`, `srx-wasm`, `srx-web` | `ADR-0050` | `Lane 1` Wasm checker lifecycle, canonical `ReplayTapeV2`, contention-gated OCC, and `0 B JS` `/checkers`. |
| [envelopes.md](./envelopes.md) | `srx-proto`, `srx-policy`, `srx-store`, `srx-telemetry`, `srxd`, `srx-web` | `ADR-0052` | Delegated policy envelopes, dev/prod feedback loops, ratified A2A contracts, and `0 B JS` `/envelopes`. |
| [evolution.md](./evolution.md) | `srx-proto`, `srx-policy`, `srx-store`, `srx-verify`, `srx-oracle`, `srxd`, `srx-web` | `ADR-0053` | Off-box GPU LoRA contracts, heuristic value ranking, non-widening proofs, and `0 B JS` `/evolution`. |

---

## Feature Architecture Map

```mermaid
flowchart TD
    UI["6 Surfaces (CLI, GUI, Web, Mobile, Tablet, TV)"] --> Kernel["srxd Kernel and Task DAG"]
    Term["Terminal, Mux, and PTY Filter"] --> Kernel
    Kernel --> Token["Six-Stage Token Optimization"]
    Kernel --> Auth["Host Proxy and Auth Rotation"]
    Kernel --> Sec["Security, Cedar Policy, and WASI 0.3"]
    Kernel --> Ver["Verification Lanes and srx-oracle"]
    Kernel --> Vcs["Git 3.0, CoW Worktrees, and Refinery"]
    Kernel --> Collab["Git Docs, Issues, BEP 52 Swarm, A/V, Voice"]
    Auth --> Local["Local LLM Engines and Cluster Burst"]
```

---

## Next Stage

All ten normative specifications (nine Track A pure-Rust crate specs and one excluded Track B compiler spec) live in [specs/README.md](../specs/README.md). Executable 14-journey state machines and 6-surface wireframe contracts live in [journeys/README.md](../journeys/README.md). Release milestones and crate partitions live in [design/roadmap.md](../design/roadmap.md).
