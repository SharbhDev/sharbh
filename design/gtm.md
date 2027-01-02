# Sharbh Go-to-Market (GTM) Strategy

* **Author:** Sarvex Jatasra
* **Version:** `0.0.1`
* **Status:** Active Strategic Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Concept Brief](./sharbh.md) | [Business Model](./business.md) | [Enterprise Architecture](./enterprise.md) | [Containment Proof](./proof.md) | [Venture Readiness](./venture.md) | [Dedicated Platforms](./platforms.md) | [ADE Landscape Matrix](./landscape.md) | [Release Roadmap](./roadmap.md) | [Five-Layer Rings](./rings.md) | [ADR-0034](../adr/0034-rings.md) | [Web Portal Design](./portal.md) | [Font Specification](./font.md) | [Brand Specification](./brand.md) | [ADR-0019](../adr/0019-licensing.md) | [ADR-0020](../adr/0020-commercial.md) | [Dossier Catalog](../dossiers/README.md) | [Design Index](./README.md)

<!-- srx:sync:start:design_index_stats -->
* **Total Tool Dossiers:** 1256 (7 manual source-level audits + 1249 track dossiers)
* **Verdict Breakdown:** `Supersede`: 277 | `Foundation`: 67 | `Interop`: 777 | `Disqualified`: 135
* **Roadmap Partition:** `21 + 8 + 5 + 10 = 44` crates (`v0.1.0` through `v1.0.0`)
* **Core Artifacts:** 15 principles | 10 crate specs | 57 ADRs | 38 feature docs (34 subsystem) | 668 papers
<!-- srx:sync:end:design_index_stats -->

---

## 1. Executive Positioning and Category Thesis

<!-- srx:sync:start:narrative_positioning -->
> **Sharbh:** Local-first Rust runtime that isolates code agents from secrets. Apache-2.0. v0.0.1.
>
> One local-first pure-Rust runtime to run, isolate, and verify code agents across six native surfaces with zero Docker and zero leaked secrets.
<!-- srx:sync:end:narrative_positioning -->

Sharbh lands first as a **local-first Rust policy proxy and containment runtime** for code agents (`Claude Code`, `Codex`, `OpenCode`, and `MCP`). Regulated teams start with four offline commands (`srx scan`, `srx init`, `srx wrap`, `srx demo`), zero raw keys, and zero Docker ([Containment Proof](./proof.md)).

After the policy proxy lands, developers expand into the unified `Apache-2.0` pure-Rust Agentic Development Environment (ADE) across six client surfaces: `CLI`/`TUI`, `Desktop GUI`, `Web`, `Mobile`, `Tablet`, and `TV`. Organizations standardize on the self-hosted **Enterprise Fleet Control Plane** ([business.md](./business.md), [enterprise.md](./enterprise.md)).

Competitors split the workflow across Electron editors, closed-source terminal multiplexers, vendor-locked CLI agents, and cloud-hosted SaaS orchestrators. Each separate layer increases idle memory, supply-chain risk, seat cost, and configuration drift.

Sharbh replaces fragmented wrappers with one local-first control daemon (`srxd`, `<50 MB` idle RSS target), crash-surviving terminal shims (`srx-pty`, `<15 MB` base target), `cvc5`-checked `Cedar` policies (`ADR-0007`), blind `srx-oracle` verification, and native Git 3.0 copy-on-write worktrees.

Sharbh ships with zero mandatory accounts, zero default telemetry, and `AirgapLocal` defaults.

[ADR-0034](../adr/0034-rings.md) enforces a five-layer (`L0`–`L4`) monotonic dependency graph across all `44` workspace crates (`21 + 8 + 5 + 10 = 44`). It scopes the initial `v0.1.0` `CUJ 1` GA cut to the `21`-crate `L0+L1` core with live `ADEMark` receipts.

---

## 2. Target ICPs, Buyer Personas, and Procurement Paths

| Persona / ICP | Economic Buyer | Technical Champion | Adoption Trigger | Proof-of-Value Gate | Procurement Path |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Solo Staff Engineer** | Individual developer | Self | Electron RAM bloat (`741-2,397 MiB`), context drift, or surprise token bills | Cold-start `srx` CLI/TUI, `<50 MB` `srxd`, and `AGENTS.md` import | Zero-procurement OSS install (`Apache-2.0`) |
| **Enterprise Air-Gapped / Regulated Team** | CISO / VP Engineering | Principal Security Engineer | Cloud indexing policies, rival CVEs (`CVE-2025-54135`, `CVE-2026-19592`), or license audits | `AirgapLocal` run with `Cedar`+`cvc5`, `ScopedReverseProxy`, and `srx-audit.db` hash chain | Open-source audit plus optional future enterprise support (`Undisclosed`) |
| **Parallel Agent Fleet Operator** | Staff / Engineering Manager | Platform Lead | Worktree merge conflicts, lost PTY sessions, or manual PR triage across parallel agents | CoW worktrees (`clonefile`/`FICLONE`), `Refinery` merge queue, and crash-surviving `srx-pty` | Team-wide bottom-up rollout |
| **Open-Source Maintainer** | Project Lead / Foundation | Core Maintainer | Copyleft contamination risk, noisy AI PR bots, or expensive CI YAML maintenance | `cargo xtask` checks, `cargo deny` gate, `srx-lint` STE-100 rules, and `srx-oracle` | Zero-cost `Apache-2.0` adoption |
| **Embedded / Misery Floor Systems Architect** | Hardware / Systems Lead | Firmware Engineer | Host tools requiring Docker, Node, or Python that break low-RAM devices | Track A pure-Rust CLI plus Track B `Shulni` ISO C11 and `RP2350` budget gates | Open-source adoption with `SHA256SUMS` verification |

---

## 3. Positioning, Messaging, and Four-Verdict Public Posture

### Core Category Claim

Sharbh delivers provably confined, zero-telemetry, multi-surface agentic development inside one pure-Rust `Apache-2.0` workspace without Electron bloat or SaaS seat lock-in.

For the `90/10` Trinity arc, Eight Flight Rules, cultural airlock, and Register A/B rules, see [Narrative Playbook](./narrative.md). For locked taglines, `SHAHRB` phonetics, and bounded copy slots, see [design/voice.md](./voice.md) ([brand/VOICE.md](../brand/VOICE.md)).

### Four-Verdict Public Communication Rules

| Verdict Tier | GTM Posture | Public Messaging Rule |
| :--- | :--- | :--- |
| **`Supersede`** | Direct displacement | Lead with measured RAM, latency, security confinement, `Apache-2.0` purity, and unified six-surface parity. Cite observable facts only. |
| **`Foundation`** | Upstream trust and attribution | Credit permissive OSS crates (`tokio`, `rustls`, `ropey`, `tree-sitter`, `wasmtime`, `cedar-policy`, `iroh`, `loro`, `llguidance`, `mistral.rs`, `harper-core`). Explain first-party trait wrappers and fork hedges. |
| **`Interop`** | Optional zero-lock-in bridge | Position external tools (`uv`, `ruff`, `ty`, `oxc`, `biome`, `just`, `finch`, `vLLM`, `SGLang`, `Milvus`, `Turso`, `PGlite`) as first-class sandboxed targets that never force migration. |
| **`Disqualified`** | Governance and clean-room boundary | State exact license (`BSL-1.1`, `AGPL-3.0`, `OpenLDAP`), archive, or supply-chain facts calmly. Never copy code or disparage maintainers. |

---

## 4. Distribution and Acquisition Channels

| Channel | Target Audience | Artifact / Entry Point | Verification / Trust Anchor |
| :--- | :--- | :--- | :--- |
| **Package Managers** | `CLI`/`TUI` and desktop engineers | `Homebrew`, `cargo install`, `winget`, Linux native packages, and `sharbh-fonts` cask | Signed release tarballs, `SHA256SUMS`, and `sigstore` attestations |
| **GitHub Releases and Repository** | OSS evaluators and security auditors | Public `Apache-2.0` monorepo, zero-config quickstart, and reproducible `cargo xtask` builds | `cargo deny` allowlist and `NOTICE` provenance |
| **GitHub Pages (`tantrh.github.io/sharbh`)** | Technical architects | Architecture specs, ADRs, verified literature index, and dossier catalog | Auto-synced docs checked by `srx-docgen` |
| **Product Website (`sharbh.dev`)** | First-time visitors and champions | Pure-HTML/CSS persona tracks, interactive drills, Brand Studio, and `CEDAR BREACH` arcade | Zero tracking scripts and strict static budgets (`design/portal.md`) |
| **Browser Workspace (`app.sharbh.dev`, `v0.3.0`)** | Remote and tablet operators | `srx-web` client paired with self-hosted or local `srxd` via `iroh` | Client-side E2E keys and zero mandatory vendor accounts |
| **Reproducible Benchmarks (`ADEMark`)** | Skeptical staff engineers | Shared-hardware idle RSS, cold-start, frame-time, and holdout-accuracy suites | Published scripts with explicit `Unmeasured` disclosures before runs |
| **Drop-In Standards Onboarding** | Existing agentic repo teams | Zero-rewrite support for `AGENTS.md`, `SKILL.md`, `MCP`, `ACP`, `LSP`, and `SCIP` | Fail-closed config parser rejecting repo-level security downgrades |

---

## 5. Packaging, Licensing, and Monetization Posture

* **Core License Guarantee:** Sharbh core ships unconditionally under `Apache-2.0` (`LICENSE`, [ADR-0019](../adr/0019-licensing.md)). Sharbh never uses `BSL-1.1`, `AGPL-3.0`, `ELv2`, `SUL-1.0`, or delayed license-conversion clauses.
* **No Feature Walls:** Security isolation (`srx-sandbox`), `cvc5`-checked `Cedar` policies, blind `srx-oracle` verification, `Refinery` merge queues, and `AirgapLocal` offline mode stay open inside the `Apache-2.0` core.
* **Inference and Compute Economics:** Developers bring their own API keys (`BYOK`) via `ByoProxyInjected` keyring custody or run local open-weight models via `mistral.rs`, `Candle`, and `llguidance` at zero token markup.
* **Optional Commercial Offerings:** Future managed `iroh` relay hosting, signed enterprise support SLAs, compliance attestation packs, and dedicated cluster burst services are `Undisclosed` during pre-ADE `0.0.1`. No pricing, ARR, or customer count is claimed before launch. See [design/business.md](./business.md) for the commercial boundary (`Sharbh Enterprise`, optional `Sharbh Gateway`, and Act-2 `Shulni`/`Prangri`), pricing bands, and permanent `Apache-2.0` core pledge.
* **Standalone Sidecar Fonts:** `sharbh-fonts` distributes dual `Normal` and `Mono` `Apache-2.0` Nerd Fonts outside core crate binaries (`0 B` added to `srxd` and `srx-web`).

---

## 6. Sales Motion, PLG Flywheel, and Adoption Loops

Sharbh uses a bottom-up product-led growth (PLG) motion grounded in technical trust and zero-friction local execution, expanding into team-wide security standardization.

```mermaid
flowchart LR
    Discover["Discover (sharbh.dev, ADEMark, Homebrew)"] --> Land["Land (srx scan, init, wrap, demo)"]
    Land --> Expand["Expand (CoW Worktrees + Refinery + Mobile iroh)"]
    Expand --> Standardize["Standardize (AirgapLocal + Cedar/cvc5 + srx-audit.db)"]
    Standardize --> Advocate["Advocate (Public Receipts + OSS Contributions)"]
    Advocate --> Discover
```

1. **Discover:** Engineers and security leads find Sharbh via `sharbh.dev/contain/`, `srx scan --path .`, `srx demo`, `ADEMark` benchmarks, or package managers without an account.
2. **Land (First 5 Minutes):** Run `srx scan`, `srx init`, `srx wrap`, and `srx demo` offline with zero editor lock-in. Wrap `Claude Code`, `Codex`, or `OpenCode` with `ByoProxyInjected` key isolation.
3. **Expand (Week 1 to Week 4):** Operators adopt CoW worktrees, crash-surviving `srx-pty` sessions, `Refinery` sequential merges, `sharbh-fonts`, and `iroh` QR mobile approvals.
4. **Standardize (Enterprise Gate):** Security teams deploy signed `OrgMdm` policy packs, `srx-control` CI checks, `ScopedReverseProxy` keyring custody, `cvc5`-checked `Cedar` rules, and tamper-evident `srx-audit.db` `DSSE` receipts.
5. **Advocate:** Maintainers share verified `ADEMark` deltas, containment receipts, clean-room dossiers, and pure-Rust `xtask` patterns back to developer communities.

---

## 7. Release-Gated Launch Sequence (`v0.0.1` through `v1.0.0`)

Sharbh gates public launch claims strictly to milestones verified in [roadmap.md](./roadmap.md).

| Release | Readiness Scope | Primary GTM Goal | Concrete Proof Artifact |
| :--- | :--- | :--- | :--- |
| **`v0.0.1` (Current)** | Specs, ADRs, principles, brand, fonts, arcade, and dossier catalog | Build architectural credibility and contributor alignment | Public `tantrh.github.io/sharbh`, `sharbh.dev`, and zero-violation CI gates |
| **`v0.1.0`** | Lean `CUJ 1` CLI/TUI ADE (`21` crates, `L0+L1`: CoW worktrees, secret proxy, `srx-verify`, signed `ADEMark` receipts) | Win early solo staff engineers and parallel worktree operators | Reproducible `ADEMark` RSS/cold-start numbers and signed installers |
| **`v0.2.0`** | Design, Bots, and Dream (`srx-design`, `srx-bots`, `srx-dream`) | Expand into small teams replacing SaaS collaboration and cloud PR bots | Bidirectional webhook/bot sync and design-workflow receipts |
| **`v0.3.0`** | TV and Web Marketplace parity (`app.sharbh.dev` handoff surface) | Remove friction for browser, tablet, TV, and remote reviewers | E2E-encrypted browser pairing paired to self-hosted `srxd` |
| **`v0.4.0`** | Computer, Cluster, and Telemetry (`srx-computer`, `srx-cluster`, `srx-telemetry`) | Scale enterprise automation, K8s burst, and opt-in `OTLP` telemetry | 3-OS AX automation, `K8sJobTarget` cluster burst, and `OTLP` opt-in receipts |
| **`v1.0.0`** | Full GA stability freeze (`44` crates) | Unlock regulated enterprise standardization and long-term SLAs | Frozen schemas, external security audit, and signed LTS release notes |

---

## 8. Cross-Track Displacement Matrix (All 16 Landscape Tracks)

Each row summarizes how Sharbh plans to enter and win across the 16 tracks cataloged in [landscape.md](./landscape.md) and [dossiers/README.md](../dossiers/README.md). This matrix is long-term `v0.1.0+` positioning outside the active `0.0.1` zero-telemetry funnel.

| Track | Primary Category | Incumbent GTM Pattern | Sharbh Entry Wedge | Migration Motion | Counter-Messaging |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Track 1** | Terminals and Multiplexers | OSS viral stars, split licenses, closed daemons | `<15 MB` `srx-pty` with `OSC 7501`/`7577` and crash survival | Drop-in `srx` shell + `sharbh-fonts` | One `Apache-2.0` daemon replaces Electron terminals and closed multiplexers |
| **Track 2** | Multi-Agent Orchestrators | Desktop hubs, mobile chat relays, Electron wrappers | CoW worktrees, `Refinery` merge queue, and `iroh` QR pairing | Import existing Git worktrees cleanly | Replace leaky chat relays and plaintext OAuth caches with E2E `iroh` |
| **Track 3** | Code Editors and IDEs | Freemium Electron forks and cloud indexing subscriptions | Sub-`300 ms` local FIM, `ropey`+`tree-sitter`, and `Apache-2.0` core | Keep keymaps and `LSP`/`SCIP` setups | Zero Electron RAM tax, zero cloud indexing default |
| **Track 4** | Coding CLI Agents | Vendor API tiers and rapid CLI releases | Uniform `srx-sandbox`, `Cedar`, and vendor-neutral `srx-llm` | Read existing `AGENTS.md`, `SKILL.md`, and `ACP` | Never lock tool loops or permissions to one model vendor |
| **Track 5** | Cloud ADEs and Sandboxes | Usage-metered remote VMs and container desktops | Zero-Docker default `srx-sandbox` (`Landlock`, `seccomp`, `Seatbelt`) | Keep `finch`/`Firecracker` optional `Interop` | Isolate routine edits in sub-milliseconds with zero `4GiB` VM tax |
| **Track 6** | Security and Code Review | Per-seat SaaS PR bots and proprietary scanners | Blind `srx-oracle` holdouts and `srx-advisory.db` | Local cached `srx-verify` lanes + `SARIF` | Replace noisy PR comments with deterministic offline receipts |
| **Track 7** | Skills, Specs, and Planning | Viral Markdown templates and prompt packs | Native `SKILL.md` loading with `sigstore` CAS FD pinning | Reuse repo `SKILL.md` and `AGENTS.md` | Turn loose prompt packs into auditable, signed workflows |
| **Track 8** | Local LLMs, SDKs, Evals, AI Languages | Ecosystem hubs, Python stacks, model-serving containers | Pure-Rust `srx-llm` (`mistral.rs`/`Candle`/`llguidance`) + `Shulni` | Connect `vLLM`/`SGLang`/`OpenCompass` via `Interop` | Laptop-lean Rust defaults with optional cluster GPU burst |
| **Track 9** | Observability and MCP/LLM Gateways | Cloud trace SaaS, Python/Node proxy shims | Single-hop `AgentPolicyGate` + `ByoProxyInjected` keyring | Replace stdio-to-HTTP Python shims with `srx-mcp` | Zero CLI-arg secret leaks and prompt capture off by default |
| **Track 10** | Databases and Data Agents | Open-core cloud DBs and `BSL-1.1` licenses | Zero-server SQLite FTS5 + vectors in `.srx/` | Connect `Milvus`/`Turso`/`PGlite` via traits | Reject `BSL-1.1` feature walls; keep workspace memory local |
| **Track 11** | Design, Frontend, Mobile, Game Surfaces | Paid design seats and platform SDK lock-in | Multi-surface `srx-design`, `srx-webview`, and `srx-mobile` | Optional `Interop` for `Xcode`, `Unity`, `Godot`, `Figma` | Unify companion review across desktop, phone, tablet, and TV |
| **Track 12** | CI/CD, Build, and Release Automation | Hosted runner minutes and YAML ecosystems | Typed pure-Rust `cargo xtask` automation | Keep `just`, `uv`, and CI runners via `Interop` | Replace brittle shell scripts with reproducible pure-Rust gates |
| **Track 13** | Voice Coding and Accessibility | Subscription cloud dictation apps | On-device `SileroVAD` + `Whisper`/`Parakeet` + `Cedar` gates | Opt-in local voice toggle (`v0.4.0`) | Zero audio leaves the machine; forbid voice-only destructive ops |
| **Track 14** | Formal Verification and Static Analysis | Academic CLIs and enterprise static-analysis licenses | Integrated `cvc5` `Cedar` checks + `srx-lint` STE-100 | Run `ruff`, `ty`, `oxc`, `biome` in `srx-sandbox` | Pair fast language-native linters with deterministic audit receipts |
| **Track 15** | Fine-Tuning and On-Device Routing | Cloud GPU fine-tuning platforms | Taint-filtered distillation JSONL (`srx-provenance`) | Export clean local datasets without holdout leaks | Keep proprietary diffs and secrets out of training weights |
| **Track 16** | Collab, Git 3.0, Protocols, CNCF | SaaS issue trackers and proprietary Git clouds | Native `loro` CRDT, `iroh` P2P, `Git 3.0` `ChangeId`, optional K8s | Zero-K8s solo laptop default; burst when needed | Replace Notion/Linear seat tax with local-first Git and P2P sync |

---

## 9. Ecosystem, Partnerships, and Clean-Room Attribution

* **`Foundation` Crate Stewardship:** Document upstream permissive dependencies clearly in `NOTICE` and `adr/`. Isolate fast-moving crates behind first-party traits so Sharbh contributes patches upstream while retaining fork safety.
* **`Interop` Coexistence:** Never force developers to abandon established ecosystems (`uv`, `ruff`, `ty`, `oxc`, `biome`, `just`, `finch`, `vLLM`, `SGLang`, `Milvus`, `Turso`, `PGlite`, `OpenCompass`, `Xcode`, `Unity`, `Godot`, `Figma`). Route external tools cleanly inside `srx-sandbox` with pinned versions and receipt logs.
* **Standards Alignment:** Support open protocols (`MCP`, `ACP`, `LSP`, `DAP`, `SCIP`, `OTLP`, `SARIF`, `WASI 0.3`, `SKILL.md`, `AGENTS.md`) to lower switching costs for both individuals and enterprises.
* **Supply-Chain Integrity:** Publish verifiable `cargo deny` results, `SHA256SUMS`, `sigstore` bundles, and clean-room `Apache-2.0` provenance on every release.

---

## 10. GTM Metrics, Risk Register, and Cross-References

### Leading and Lagging KPIs

All runtime and adoption metrics remain `Unmeasured` during pre-ADE `0.0.1` until `v0.1.0` ships and shared-hardware `ADEMark` runs finish. Cloudflare Web Analytics JS beacon injection stays disabled to preserve zero-telemetry `script-src 'none'` compliance.

| Metric Category | KPI | Baseline (`0.0.1`) | Target Gate |
| :--- | :--- | :--- | :--- |
| **Product Trust** | `srxd` idle RSS and `srx-pty` base RSS on `ADEMark` hardware | `Unmeasured` | `<50 MB` `srxd`, `<15 MB` `srx-pty` (`v0.1.0`) |
| **Activation** | Time from signed install to first sandboxed `srx` run | `Unmeasured` | `<5 min` zero-account local onboarding |
| **Expansion** | Percentage of active users enabling CoW worktrees or `iroh` mobile pairing | `Unmeasured` | Tracked locally via opt-in diagnostics only |
| **Security Posture** | Critical supply-chain or license-allowlist CI failures on `main` | `0` (`cargo deny` / `docs check`) | `0` unconditional |
| **Ecosystem Reach** | Verified `dossiers/` strategic framework coverage (6 frameworks) | `100%` (auto-enforced) | `100%` via `cargo xtask design check --strict` |

### GTM Risk Register

| Risk | Severity | Likelihood | Mitigation |
| :--- | :--- | :--- | :--- |
| **Pre-code credibility gap (`0.0.1`)** | High | Medium | Ship verified specs, working `srx-font` and `srx-arcade` artifacts, and wait for `Checkpoint 0B` benchmarks before launch claims. |
| **Incumbent feature bundling (`Cursor`, `Claude Code`, `Codex`)** | High | High | Double down on `Apache-2.0` licensing, `AirgapLocal` isolation, `cvc5`-checked `Cedar`, blind `srx-oracle`, and zero Electron bloat. |
| **Extension ecosystem gap vs VS Code** | Medium | High | Preserve `LSP`, `DAP`, `MCP`, `ACP`, `SKILL.md`, and `WASI 0.3` compatibility from day one. |
| **Solo maintainer bottleneck** | High | Medium | Maintain strict pure-Rust `cargo xtask` automation, clear `CONTRIBUTING.md`, and modular crate boundaries to onboard contributors. |
| **Over-broad surface claims before GA** | Medium | Medium | Gate every public surface announcement strictly behind `design/roadmap.md` exit checks. |

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Strategy |
| :--- | :--- | :--- | :--- |
| [`2310.06770`](https://arxiv.org/abs/2310.06770) | `baseline` | [agents](../research/agents.md) | SWE-bench anchors reproducible evaluation claims rather than unverified vendor marketing benchmarks. |
| [`2601.11868`](https://arxiv.org/abs/2601.11868) | `baseline` | [terminal](../research/terminal.md) | Terminal-Bench grounds command-line ADE positioning and reproducible `ADEMark` task proofs. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL capability isolation differentiates Sharbh for air-gapped and regulated engineering teams. |

### Cross-References

* [Sharbh Concept Brief](./sharbh.md)
* [Business Model and Commercial Boundary](./business.md)
* [Dedicated Platforms (`Sharbh Hub` and `Sharbh Gateway`)](./platforms.md)
* [ADE Landscape Matrix](./landscape.md)
* [Release Roadmap](./roadmap.md)
* [Three-Surface Web Platform Design](./portal.md)
* [Sharbh Nerd Font Specification](./font.md)
* [Sharbh Design System Specification](./brand.md)
* [Dossier Catalog Index](../dossiers/README.md)
