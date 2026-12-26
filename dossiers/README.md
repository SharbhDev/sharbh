# Sharbh Dossier Catalog Index

* **Author:** Sarvex
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Active Index (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Canonical Verdict Taxonomy (`AGENTS.md`):** `Supersede` | `Foundation` | `Interop` | `Disqualified`
<!-- srx:sync:start:design_index_stats -->
* **Total Tool Dossiers:** 913 (7 manual source-level audits + 906 track dossiers)
* **Verdict Breakdown:** `Supersede`: 272 | `Foundation`: 64 | `Interop`: 457 | `Disqualified`: 120
* **Roadmap Partition:** `38 + 3 + 0 + 3 = 44` crates (`v0.1.0` through `v1.0.0`)
* **Core Artifacts:** 15 principles | 10 crate specs | 32 ADRs | 20 feature docs (16 subsystem) | 399 papers
<!-- srx:sync:end:design_index_stats -->

---

## Master Architecture & Brainstorm Artifacts

| Document | Role |
| :--- | :--- |
| [../design/README.md](../design/README.md) | Master Technical Design Index covering all Sharbh architecture, business, security, and platform design docs |
| [../principles/README.md](../principles/README.md) | Fifteen Normative Core Principles (`P-01`–`P-15`), Two-Phase Precedence (`M-01`), TRIZ Matrix, and Verified Literature |
| [principles.md](../design/principles.md) | Core Principles EGM Brainstorm Brief (Wave 1 7-Lens + Wave 2 3-Lens Review Ledgers, Rejected Options) |
| [sharbh.md](../design/sharbh.md) | Full-Vision Concept Brief (EGM Brainstorm, Pass-1 + Pass-2 + Wave-2 audits, TRIZ resolutions, IFR, and 6 frameworks) |
| [gtm.md](../design/gtm.md) | Master Go-to-Market (GTM) strategy, ICPs, distribution channels, PLG flywheel, and 16-track displacement playbook |
| [architecture.md](../design/architecture.md) | Finalized `/egm-draft` Master Design Document (CUJs, Architecture, Alternatives, NFRs, File Plan; ready for `/egm-review`) |
| [swarm.md](../design/swarm.md) | Resolved Swarm Command Lifecycle and Functional Role Architecture (`A3`/`B2`/`C1`/`D1`/`E1`, 6+2 functional roles, Core 6 harness matrix, `v0.0.1`/`v0.1.0` plan, `F1` OR deferred; ready for Phase 1) |
| [inference.md](../design/inference.md) | Finalized `/egm-draft` Local-First Hybrid LLM Inference Design (16 GB Baseline, `SupervisedAirgap`, Single `srxd` Lease Broker, `srx-llm-local` Parity Gate, Pure-Rust `SrxContract`/`SAP`; ready for `/egm-review`) |
| [roadmap.md](../design/roadmap.md) | Approved `v0.1.0`–`v1.0.0` Release Roadmap (`38 + 3 + 0 + 3 = 44` crates, 3-OS Desktop + Mobile + Relay + Verify/Index `v0.1.0`, exit gates, and pre-kickoff freeze) |
| [gui.md](../design/gui.md) | Active Pointer to `SharbhDev/prangri` Rust GUI Stack Audit (29-Library Audit, `srx-gui` Architecture, `W1`–`W5` Benchmark Spec) |
| [renderer.md](../design/renderer.md) | Active Pointer to `SharbhDev/prangri` GUI Renderer and `StranglerSeam` Architecture (Direct `web-sys` WebGPU, Phase B1/B2 Gate Plan) |
| [portal.md](../design/portal.md) | Reviewed Three-Surface Web Platform Design (`sharbhdev.github.io/sharbh` GitHub Pages + `sharbh.dev` pure-HTML/CSS Rust website with persona tracks/drills + `v0.3.0` `app.sharbh.dev` handoff; ready for Phase 0-1 implementation) |
| [brand.md](../design/brand.md) | Approved Sharbh Trinity Dedicated Design System in `./brand/` (`schema_version = 2`, 10 symmetric families + 2 HC baselines = 22 themes / 44 states, zero-relocation `.rodata`, `srx-icons` at `0B`, and private `shulni`/`prangri` submodules) |
| [shulini.md](../design/shulini.md) | Active Pointer to `SharbhDev/shulni` Two-Track Architecture (Track A Rust baseline and excluded Track B `Shulni`/`Prangri`, Gates `G0`–`G17`) |
| [sources.md](./sources.md) | 22-Source Coverage Ledger (`2,114` repos, verified Tier-1 accounting, alias map, hygiene exclusions) |
| [settings.md](../design/settings.md) | Cross-ADE Application Settings, Precedence, Fail-Closed Defaults, and Keybindings Matrix (`-> .srx/config.toml`) |
| [journeys.md](../design/journeys.md) | End-to-End Developer Workflow and Journey Analysis (12 canonical daily developer workflows and build gaps) |
| [landscape.md](../design/landscape.md) | 16-Track Landscape Matrix, Crate Audit, Non-Cargo SBOM, Threat Model, Mermaid Topology Diagram & STE-100 Glossary |
| [adr/README.md](../adr/README.md) | Architecture Decision Records Index (`ADR-0001` onward, Accepted and Proposed) |
| [../specs/README.md](../specs/README.md) | Ten Normative Specifications (nine Track A pure-Rust crate specs and one excluded Track B compiler spec), DAG, Glossary, and Audit Ledger |
| [../brand/DESIGN.md](../brand/DESIGN.md) | Canonical Sharbh Trinity visual design system (`schema_version = 2`, 10 families, 22 themes / 44 CVD states, typography, motion, and Safety Capsule rules) |
| [../brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md) | Standardized Sharabheshwara brand rules, color tokens, first-party Apache-2.0 vector IR icons (`srx-icons`), TUI fallbacks, and status glyphs |
| [../features/README.md](../features/README.md) | Sharbh Feature Specifications Index (`20` feature docs including `plan.md`, `freeze.md`, `unified.md`, `voice.md`, and internet wishlist) |
| [../features/freeze.md](../features/freeze.md) | Full Pre-Code Feature Freeze Ledger (`FF-001`–`FF-216` plus cut anti-features across `ORCA`, `RSCode`, `OpenCode`, `Zed`, and `T3 Code`) |
| [../features/matrix.md](../features/matrix.md) | Extensive Cross-ADE Feature Matrix (106 rows), Token-Saving Matrix, and Auth-Rotation Matrix |
| [../research/README.md](../research/README.md) | Verified Academic Literature Catalog (`catalog.yaml`, `protocol.md`, `receipts.jsonl`, BibTeX, and 12 ASD-STE100 Domain Briefs) |
| [../AGENTS.md](../AGENTS.md) | Workspace rule enforcing clean-room reverse-engineering and pure-Rust `Supersede` posture |

---

## Checked-Out Workspace Repositories (3 Source-Inspected Audits)

| Repository | Dossier | License Status | Verdict | Key Note |
| :--- | :--- | :--- | :--- | :--- |
| `opencode/` | [opencode](./opencode/README.md) | **MIT** | **Supersede** | v2.6.4 TS/Bun + 4 Rust workspaces (`opencode-ai`, `opencode-pty`, `desktop`, `cli-rs`); no LSP runtime in v2.6.4 |
| `rscode/` | [rscode](./rscode/README.md) | **Apache-2.0** (VS Code MIT `NOTICE.txt`) | **Supersede** | **NOT an ADE** — removed all AI/agents/MCP/remote; proves Electron-free Rust GPU editor speed (`234 MiB`) |
| `orca/` | [orca](./orca/README.md) | **MIT** (`cloud/` private connectors) | **Supersede** | v1.4.214 Electron/34k TS + Rust `orca-terminal-host`/CoW clone; zero local merge queue, default Full Access |

---

## Anomaly (`anomalyco`) Open-Source Ecosystem Quick Index

| Project | Dossier | Track | License | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| OpenCode (`anomalyco/opencode`) | [opencode](./opencode/README.md) | Track 4 | MIT | **Supersede** |
| OpenCode Desktop | [opencode-desktop](./opencode-desktop/README.md) | Track 3 | MIT | **Supersede** |
| Rune (`anomalyco/rune`) | [opencode-rune](./opencode-rune/README.md) | Track 3 | MIT | **Foundation** |
| OpenCode Mobile (`anomalyco/opencode-mobile`) | [opencode-mobile](./opencode-mobile/README.md) | Track 11 | MIT | **Supersede** |
| `opencode-pty` (`packages/process-daemon/`) | [opencode-pty](./opencode-pty/README.md) | Track 1 | MIT | **Supersede** |
| OpenTUI (`anomalyco/opentui`) | [opentui](./opentui/README.md) | Track 1 | MIT | **Supersede** |
| `opencode-ai` (`packages/ai-rs/`) | [opencode-ai](./opencode-ai/README.md) | Track 8B | MIT | **Foundation** |
| `psychoscript` (`anomalyco/psychoscript`) | [psychoscript](./psychoscript/README.md) | Track 8B | MIT | **Foundation** |
| `anomalyco/browse` | [browse](./browse/README.md) | Track 8C | MIT | **Interop** |
| Blood (`anomalyco/blood`) | [blood](./blood/README.md) | Track 8D | MIT | **Interop** |
| `models.dev` (`anomalyco/models.dev`) | [models-dev](./models-dev/README.md) | Track 9 | MIT | **Foundation** |
| Darkline (`anomalyco/darkline`) | [darkline](./darkline/README.md) | Track 11 | Apache-2.0 | **Interop** |
| Isocast (`anomalyco/isocast`) | [isocast](./isocast/README.md) | Track 11 | Apache-2.0 | **Interop** |
| Fiend (`anomalyco/fiend`) | [fiend](./fiend/README.md) | Track 11 | Open-source (verify) | **Interop** |
| Baku (`anomalyco/baku`) | [baku](./baku/README.md) | Track 11 | GPL-3.0-or-later | **Interop** |
| Strobe (`anomalyco/strobe`) | [strobe](./strobe/README.md) | Track 12 | MIT | **Interop** |
| SST (`anomalyco/sst`) | [sst](./sst/README.md) | Track 12 | MIT | **Interop** |
| Hex (`anomalyco/hex`) | [hex](./hex/README.md) | Track 13 | MIT | **Supersede** |
| Tear (`anomalyco/tear`) | [tear](./tear/README.md) | Track 14 | MIT | **Foundation** |
| Nightmail (`anomalyco/nightmail`) | [nightmail](./nightmail/README.md) | Track 16A | MIT | **Disqualified** |
| OpenAuth (`anomalyco/openauth`) | [openauth](./openauth/README.md) | Track 16B | MIT | **Interop** |
| Wrath (`anomalyco/wrath`) | [wrath](./wrath/README.md) | Track 16B | Apache-2.0 | **Supersede** |
| OpenTunnel (`anomalyco/opentunnel`) | [opentunnel](./opentunnel/README.md) | Track 16A | MIT | **Supersede** |

---

## Tier-1 Reference Bench and Quick Jump

| Developer Need | Reference Dossiers |
| :--- | :--- |
| Persistent terminal daemon and `OSC 7501` | [Herdr](./herdr/README.md), [Orca](./orca/README.md), [opencode-pty](./opencode-pty/README.md), [tty7](./tty7/README.md) |
| Terminal safety, PiP, and image peek | [Canario](./canario/README.md), [Kaku](./kaku/README.md), [Ghostty](./ghostty/README.md), [tmux-mux](./tmux-mux/README.md) |
| Multi-agent worktrees and minimal shell | [OpenChamber](./openchamber/README.md), [T3 Code](./t3code/README.md), [Emdash](./emdash/README.md), [Nimbalyst](./nimbalyst/README.md), [Worktrunk](./worktrunk/README.md) |
| Pure-Rust / `GPUI` native peers | [Codewhale](./codewhale/README.md), [jcode](./jcode/README.md), [Hadron](./hadron/README.md), [Ghostex](./ghostex/README.md), [CodeNomad](./codenomad/README.md), [gpui-rust-ades](./gpui-rust-ades/README.md) |
| Windows/Linux `Tier1MicroVm` and sandboxes | [nvx](./nvx/README.md), [microsandbox](./microsandbox/README.md), [sandbox-runtime](./sandbox-runtime/README.md), [Greywall](./greywall/README.md), [Firecracker](./firecracker/README.md) |
| Plan, spec, diff, and HTML inline review | [Crit](./crit/README.md), [Plannotator](./plannotator/README.md), [CodeRabbit](./coderabbit/README.md) |
| `DESIGN.md` and anti-slop UI verification | [OpenDesign](./opendesign/README.md), [DESIGN.md](./design-md/README.md), [Onlook](./onlook/README.md), [Impeccable](./impeccable/README.md), [OpenPencil](./openpencil/README.md) |
| Replay, admission ladder, and fleet radar | [OrcaReplay](./orcareplay/README.md), [dsh-super-agent](./dsh-super-agent/README.md), [abtop](./abtop/README.md), [foremerge](./foremerge/README.md), [gh-aw](./gh-aw/README.md) |
| Minimal frontier loop and cost control | [Freehand](./freehand/README.md), [TokenEconomizer](./tokeneconomizer/README.md), [LeanCTX](./lean-ctx/README.md), [RTK](./rtk/README.md) |
| Remote E2EE mobile and web steering | [Happy](./happy/README.md), [Paseo](./paseo/README.md), [VibeTunnel](./vibetunnel/README.md), [Omnara](./omnara/README.md), [opencode-mobile](./opencode-mobile/README.md) |
| Self-improving harnesses, DAGs, and cloud fleets | [Hermes Agent](./hermes-agent/README.md), [Archon](./archon/README.md), [OpenWorker](./openworker/README.md), [Bernstein](./bernstein/README.md), [Cloudflare OS](./cloudflare-os/README.md), [Scion](./scion/README.md), [Berd](./berd/README.md) |
| Copyleft, source-available, and archived quarantine | [copyleft-ades](./copyleft-ades/README.md), [copyleft-audit-tools](./copyleft-audit-tools/README.md) |

---

## All 16 Research Tracks

### 1. Agentic Terminals, Multiplexers & Persistent Session Daemons

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| Warp | [warp](./warp/README.md) | Split (Apr 2026): `warpui`/`warpui_core` **MIT**; rest of client **AGPL-3.0**; backend **Proprietary** | **Supersede** |
| Rex (Superlogical) | [rex](./rex/README.md) | **Proprietary** (free binary, embeds MIT `libghostty`; wire protocol undisclosed) | **Supersede** |
| VelaTerm | [velaterm](./velaterm/README.md) | Open-source, **MIT** | **Supersede** |
| WaveTerm | [waveterm](./waveterm/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| ZenTerm | [zenterm](./zenterm/README.md) | Open-source, **MIT** | **Supersede** |
| Zellij | [zellij](./zellij/README.md) | Open-source, **MIT** | **Supersede** |
| Rio | [rio](./rio/README.md) | Open-source, **MIT** | **Supersede** |
| Canario | [canario](./canario/README.md) | **Proprietary / Closed-Source** (free macOS binary; closed Aug 2026) | **Supersede** |
| opencode-pty | [opencode-pty](./opencode-pty/README.md) | Open-source, **MIT** | **Supersede** |
| Contour | [contour](./contour/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| mprocs | [mprocs](./mprocs/README.md) | Open-source, **MIT** | **Supersede** |
| OpenTUI | [opentui](./opentui/README.md) | Open-source, **MIT** | **Supersede** |
| WezTerm | [wezterm](./wezterm/README.md) | Open-source, **MIT** | **Foundation** |
| Alacritty | [alacritty](./alacritty/README.md) | Open-source, **Apache-2.0 OR MIT** | **Foundation** |
| Ghostty | [ghostty](./ghostty/README.md) | Open-source, **MIT** | **Foundation** |
| Kitty | [kitty](./kitty/README.md) | Open-source, **GPL-3.0** | **Interop** |
| dmux | [dmux](./dmux/README.md) | Open-source, **MIT** | **Interop** |
| cmux | [cmux](./cmux/README.md) | Open-source, **GPL-3.0-or-later** | **Supersede** |
| Claude Squad | [claude-squad](./claude-squad/README.md) | Open-source, **AGPL-3.0** | **Supersede** |
| Tabby | [tabby](./tabby/README.md) | Open-source, **MIT** | **Disqualified** |
| Extraterm | [extraterm](./extraterm/README.md) | Open-source, **MIT** | **Disqualified** |
| Raijin | [raijin](./raijin/README.md) | Source-visible *(license unverified / `NOASSERTION`)* | **Supersede** |
| Herdr | [herdr](./herdr/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| VibeTunnel | [vibetunnel](./vibetunnel/README.md) | Open-source, **MIT** | **Supersede** |
| tty7 | [tty7](./tty7/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Ghostex | [ghostex](./ghostex/README.md) | Open-source, **MIT** | **Supersede** |
| tmux & TUI Mux Cluster (39 repos) | [tmux-mux](./tmux-mux/README.md) | Mixed open-source *(grouped cluster)* | **Supersede** |
| OpenRig | [openrig](./openrig/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Kaku | [kaku](./kaku/README.md) | Open-source, **MIT** | **Supersede** |
| Atuin | [atuin](./atuin/README.md) | Open-source, **MIT** | **Supersede** |
| Nushell | [nushell](./nushell/README.md) | Open-source, **MIT** | **Interop** |
| fzf | [fzf](./fzf/README.md) | Open-source, **MIT** | **Supersede** |
| Starship | [starship](./starship/README.md) | Open-source, **ISC** | **Supersede** |
| Ratatui | [ratatui](./ratatui/README.md) | Open-source, **MIT** | **Foundation** |
| Yazi | [yazi](./yazi/README.md) | Open-source, **MIT** | **Supersede** |
| zoxide | [zoxide](./zoxide/README.md) | Open-source, **MIT** | **Supersede** |
| eza | [eza](./eza/README.md) | Open-source copyleft, **`EUPL-1.2`** | **Disqualified** |

### 2. Multi-Agent Orchestrators & Worktree Control Planes

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| agtx | [agtx](./agtx/README.md) | Open-source, **Apache-2.0** | **Foundation** |
| Vibe Kanban | [vibe-kanban](./vibe-kanban/README.md) | Open-source, **Apache-2.0** *(resting Apr 2026)* | **Supersede** |
| OpenKodo | [openkodo](./openkodo/README.md) | Desktop **MIT**; gateway **Commercial** (`api.openkodo.dev`) | **Supersede** |
| Kodo | [kodo](./kodo/README.md) | Open-source, **MIT** | **Supersede** |
| Orca | [orca](./orca/README.md) | Open-source, **MIT** *(distinct from `VirtusLab/orca` & GNOME Orca; `stablyai/orca-cloud` private)* | **Supersede** |
| Superset / Paradev | [superset-paradev](./superset-paradev/README.md) | Open-source, **MIT** *(relicensed Nov 2026)* | **Supersede** |
| Gas Town / Beads | [gas-town-beads](./gas-town-beads/README.md) | Open-source, **MIT** (embedded Dolt **Apache-2.0**) | **Supersede** |
| NanoClaw | [nanoclaw](./nanoclaw/README.md) | Open-source, **MIT** | **Supersede** |
| SWE-agent / mini-swe-agent | [mini-swe-agent](./mini-swe-agent/README.md) | Open-source, **MIT** *(monolithic SWE-agent maintenance mode)* | **Supersede** |
| OpenHands | [openhands](./openhands/README.md) | Dual: **MIT** core; **PolyForm Free Trial** enterprise | **Interop** |
| GitHub Agent HQ / Mission Control | [github-agent-hq](./github-agent-hq/README.md) | **Proprietary** SaaS | **Interop** |
| OpenClaw | [openclaw](./openclaw/README.md) | Open-source, **MIT** | **Interop** |
| OpenAI Codex App | [openai-codex-app](./openai-codex-app/README.md) | **Proprietary** Electron app | **Supersede** |
| Crystal / Nimbalyst | [crystal-nimbalyst](./crystal-nimbalyst/README.md) | **MIT** *(deprecated Feb 2026)* | **Disqualified** |
| Conductor | [conductor](./conductor/README.md) | **Proprietary** *(Meta acq. Nov 2026)* | **Supersede** |
| Claude Desktop / Cowork | [claude-desktop-cowork](./claude-desktop-cowork/README.md) | **Proprietary** *(Dispatch retired Dec 2026)* | **Supersede** |
| Kodu AI | [kodu-ai](./kodu-ai/README.md) | **MIT** *(VS Code extension)* | **Disqualified** |
| Kodo IDE | [kodo-ide](./kodo-ide/README.md) | **Proprietary** / .NET | **Disqualified** |
| Parallel Code | [parallel-code](./parallel-code/README.md) | Open-source, **MIT** | **Supersede** |
| Orchestrator.inc | [orchestrator-inc](./orchestrator-inc/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Tempest | [tempest](./tempest/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Sculptor | [sculptor](./sculptor/README.md) | Open-source, **MIT** | **Supersede** |
| CLI Agent Orchestrator (CAO) | [aws-cao](./aws-cao/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Worktree ADE Cluster (107 repos) | [worktree-ades](./worktree-ades/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| Fleet Swarms & Loops Cluster (114 repos) | [fleet-swarms](./fleet-swarms/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| MyAgents | [myagents](./myagents/README.md) | Open-source, **Apache-2.0** *(since v0.6.0)* | **Supersede** |
| Agentastic.dev | [agentastic](./agentastic/README.md) | **Split / Proprietary** desktop/cloud (`0.24.0`); `agentastic` CLI (`0.28.0`) formula declares `Apache-2.0` (no public source repo) | **Supersede** |
| OpenChamber | [openchamber](./openchamber/README.md) | Open-source, **MIT** | **Supersede** |
| Nimbalyst | [nimbalyst](./nimbalyst/README.md) | Open-source, **MIT** | **Supersede** |
| Emdash | [emdash](./emdash/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Paseo | [paseo](./paseo/README.md) | Open-source, **Apache-2.0** *(relicensed from AGPL-3.0)* | **Supersede** |
| Happy & Happier | [happy](./happy/README.md) | Open-source, **MIT** | **Supersede** |
| T3 Code | [t3code](./t3code/README.md) | Open-source, **MIT** | **Supersede** |
| CodeNomad | [codenomad](./codenomad/README.md) | Open-source, **MIT** | **Supersede** |
| Hadron | [hadron](./hadron/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Omnara | [omnara](./omnara/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Rust & GPUI ADE Cluster (44 repos) | [gpui-rust-ades](./gpui-rust-ades/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| Copyleft & Archived ADEs (92 repos) | [copyleft-ades](./copyleft-ades/README.md) | **AGPL-3.0 / GPL-3.0 / LGPL / MPL / FSL / BSL / Archived** | **Disqualified** |
| Hermes Agent | [hermes-agent](./hermes-agent/README.md) | Open-source, **MIT** *(API verified)* | **Supersede** |
| oh-my-hermes | [oh-my-hermes](./oh-my-hermes/README.md) | Open-source, **MIT** | **Supersede** |
| Multica | [multica](./multica/README.md) | Source-available (**Apache-2.0** + Multica addendum) | **Supersede** |
| OpenHuman | [openhuman](./openhuman/README.md) | Open-source, **GPL-3.0** *(clean-room)* | **Supersede** |
| Archon | [archon](./archon/README.md) | Open-source, **MIT** | **Supersede** |
| OpenWorker | [openworker](./openworker/README.md) | Open-source, **MIT** | **Supersede** |
| SuperPlane | [superplane](./superplane/README.md) | Mixed (**Apache-2.0** + `/ee/LICENSE`) | **Supersede** |
| Bernstein | [bernstein](./bernstein/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Berd | [berd](./berd/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Moltis | [moltis](./moltis/README.md) | Open-source, **MIT** | **Supersede** |
| OpenBitFun | [openbitfun](./openbitfun/README.md) | Open-source, **MIT** | **Supersede** |
| 5ire | [5ire](./5ire/README.md) | Source-available, **Modified Apache-2.0** | **Disqualified** |
| CodeMachine CLI | [codemachine](./codemachine/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| gitagent | [gitagent](./gitagent/README.md) | Open-source, **MIT** | **Supersede** |
| OpenSquilla | [opensquilla](./opensquilla/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| AnythingLLM | [anything-llm](./anything-llm/README.md) | Open-source, **MIT** *(+ `TERMS_SELF_HOSTED.md`)* | **Supersede** |
| Cherry Studio | [cherry-studio](./cherry-studio/README.md) | Open-source, **AGPL-3.0** | **Disqualified** |
| Clawith | [clawith](./clawith/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Open WebUI | [open-webui](./open-webui/README.md) | Custom source-available, **Open WebUI License** *(all rights reserved)* | **Disqualified** |
| Dify | [dify](./dify/README.md) | Source-available, **Modified Apache-2.0** *(commercial conditions)* | **Disqualified** |
| LibreChat | [librechat](./librechat/README.md) | Open-source, **MIT** | **Supersede** |
| n8n | [n8n](./n8n/README.md) | Fair-code, **Sustainable Use License** + `EE` *(non-`master` unlicensed)* | **Disqualified** |
| LobeHub | [lobehub](./lobehub/README.md) | Custom source-available, **LobeHub Community License** *(all rights reserved)* | **Disqualified** |
| AutoGPT | [autogpt](./autogpt/README.md) | Split: **`autogpt_platform/` Polyform Shield License** + outside `MIT` | **Disqualified** |
| Langflow | [langflow](./langflow/README.md) | Open-source, **MIT** | **Supersede** |
| Khoj | [khoj](./khoj/README.md) | Open-source copyleft, **`AGPL-3.0`** *(maintenance mode)* | **Disqualified** |
| Activepieces | [activepieces](./activepieces/README.md) | Split: **`MIT Expat`** + `packages/ee/` proprietary Enterprise | **Disqualified** |
| AiderDesk | [aider-desk](./aider-desk/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| GitKraken Kepler | [gitkraken-kepler](./gitkraken-kepler/README.md) | **Proprietary / Closed-Source** *(public preview `0.x`)* | **Supersede** |
| Verdent (Verdent Deck) | [verdent](./verdent/README.md) | **Proprietary / Commercial** | **Supersede** |

### 3. Code Editors & Full IDEs

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| Zed | [zed](./zed/README.md) | Split: **`gpui` Apache-2.0** (`0.2.x–0.3.x`); editor/rope/`sum_tree` **GPL-3.0-or-later**; collab **AGPL-3.0-or-later** | **Foundation** |
| Rune | [opencode-rune](./opencode-rune/README.md) | Open-source, **MIT** | **Foundation** |
| OpenCode Desktop | [opencode-desktop](./opencode-desktop/README.md) | Open-source, **MIT** | **Supersede** |
| Zed Delta & DeltaDB | [zed-delta](./zed-delta/README.md) | **Proprietary** desktop/CLI; `delta-claude` **AGPL-3.0**; DeltaDB closed | **Supersede** |
| RSCode | [rscode](./rscode/README.md) | Open-source, **Apache-2.0** *(VS Code `MIT` preserved in `NOTICE.txt`)* | **Supersede** |
| Logseq | [logseq](./logseq/README.md) | Copyleft, **AGPL-3.0-or-later** *(clean-room UX analysis only)* | **Disqualified** |
| Helix | [helix](./helix/README.md) | Open-source, **MPL-2.0** | **Supersede** |
| Lapce & Floem | [lapce-floem](./lapce-floem/README.md) | `lapce` **Apache-2.0** (maint. mode); `floem` **MIT** | **Supersede** |
| Cline | [cline](./cline/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Roo Code | [roo-code](./roo-code/README.md) | Open-source, **Apache-2.0** *(archived May 15, 2026)* | **Supersede** |
| Kilo Code | [kilo-code](./kilo-code/README.md) | Client **MIT**; Gateway/Cloud **Proprietary** | **Supersede** |
| Neovim AI | [neovim-ai](./neovim-ai/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| VS Code Copilot Agent Mode | [vscode-copilot-agent](./vscode-copilot-agent/README.md) | Extension **MIT**; VS Code binary & cloud **Proprietary** | **Supersede** |
| Theia IDE / Theia AI | [theia-ide](./theia-ide/README.md) | Open-source, **EPL-2.0** | **Interop** |
| JetBrains Junie / AI Assistant | [jetbrains-junie](./jetbrains-junie/README.md) | **Proprietary** *(Mellum MoE weights **Apache-2.0**)* | **Interop** |
| Void | [void](./void/README.md) | **Apache-2.0** *(archived 2025–2026)* | **Disqualified** |
| Continue | [continue](./continue/README.md) | **Apache-2.0** *(archived / Cursor acq. 2026)* | **Disqualified** |
| PearAI | [pearai](./pearai/README.md) | Mixed OSS + commercial | **Disqualified** |
| Cursor | [cursor](./cursor/README.md) | **Proprietary** (Anysphere; acq. Continue & Graphite) | **Supersede** |
| Windsurf | [windsurf](./windsurf/README.md) | **Proprietary** *(Cognition acq. late 2025)* | **Supersede** |
| Google Antigravity | [google-antigravity](./google-antigravity/README.md) | **Proprietary** | **Supersede** |
| Kiro | [kiro](./kiro/README.md) | **Proprietary** (AWS) | **Supersede** |
| Trae | [trae](./trae/README.md) | **Proprietary** | **Supersede** |
| Sublime Text | [sublime-text](./sublime-text/README.md) | **Proprietary** *(Sublime HQ; Sublime Merge companion)* | **Supersede** |
| Neovim | [neovim](./neovim/README.md) | Open-source, **Apache-2.0** *(plus legacy Vim charityware)* | **Supersede** |
| LazyVim | [lazyvim](./lazyvim/README.md) | Open-source, **Apache-2.0** *(Lua distro on `lazy.nvim`)* | **Supersede** |
| Doom Emacs | [doom-emacs](./doom-emacs/README.md) | **MIT** framework atop GNU Emacs (**GPL-3.0-or-later**, clean-room only) | **Supersede** |
| Athas | [athas](./athas/README.md) | Open-source, **AGPL-3.0** *(clean-room only)* | **Supersede** |
| Fletch | [fletch](./fletch/README.md) | Open-source, **AGPL-3.0** *(beta; clean-room only)* | **Supersede** |
| Spatial Canvas IDEs Cluster (5 repos) | [canvas-ides](./canvas-ides/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| JetBrains Air | [jetbrains-air](./jetbrains-air/README.md) | **Proprietary / Closed-Source** *(bundled with JetBrains 2026.3)* | **Supersede** |

### 4. Terminal & Headless Coding Agents & Model-Vendor CLIs

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| Goose | [goose](./goose/README.md) | Open-source, **Apache-2.0** (AAIF) | **Foundation** |
| Codex CLI | [codex-cli](./codex-cli/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| ForgeCode | [forgecode](./forgecode/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| OMP / Oh-My-Pi | [omp](./omp/README.md) | Open-source, **MIT** (`cargo-deny` enforced) | **Supersede** |
| DeepSeek Harness | [deepseek-harness](./deepseek-harness/README.md) | Open-source, **MIT** | **Supersede** |
| Aider | [aider](./aider/README.md) | Open-source, **Apache-2.0** *(slowed cadence)* | **Supersede** |
| Plandex | [plandex](./plandex/README.md) | Open-source, **MIT** *(Cloud wound down Oct 2025)* | **Supersede** |
| Command Code | [command-code](./command-code/README.md) | **Proprietary / commercial** | **Supersede** |
| OpenCode | [opencode](./opencode/README.md) | Open-source, **MIT** (`v2.6.4`) | **Supersede** |
| Pi | [pi](./pi/README.md) | Open-source, **MIT** | **Supersede** |
| senpi | [senpi](./senpi/README.md) | Open-source, **MIT** | **Interop** |
| Gemini CLI | [gemini-cli](./gemini-cli/README.md) | **Apache-2.0** | **Interop** |
| Qwen Code | [qwen-code](./qwen-code/README.md) | **Apache-2.0** | **Interop** |
| Mistral Vibe | [mistral-vibe](./mistral-vibe/README.md) | **Apache-2.0** | **Interop** |
| Kimi Code CLI | [kimi-code-cli](./kimi-code-cli/README.md) | **MIT** | **Interop** |
| Claude Code | [claude-code](./claude-code/README.md) | **Proprietary** *(`claude-agent-acp` wrapper **Apache-2.0**)* | **Interop** |
| Kiro CLI | [kiro-cli](./kiro-cli/README.md) | **Proprietary** (AWS) | **Interop** |
| GitHub Copilot CLI | [github-copilot-cli](./github-copilot-cli/README.md) | **Proprietary** | **Interop** |
| Amp | [amp](./amp/README.md) | **Proprietary** | **Interop** |
| Augment CLI | [augment-cli](./augment-cli/README.md) | **Proprietary** | **Interop** |
| Factory Droid | [factory-droid](./factory-droid/README.md) | **Proprietary** CLI *(distinct from Factory SaaS)* | **Interop** |
| Zhipu GLM-5 Harnesses | [glm-5](./glm-5/README.md) | Weights mostly **MIT** *(verify per release)*; API **Commercial** | **Interop** |
| Crush | [crush](./crush/README.md) | Source-available **FSL-1.1-MIT** (2-yr non-compete) | **Disqualified** |
| RA.Aid | [ra-aid](./ra-aid/README.md) | Open-source, **Apache-2.0** *(stagnant mid-2025)* | **Disqualified** |
| Ante | [ante](./ante/README.md) | Split: **Apache-2.0** source; **`BINARY-TERMS.md`** binaries | **Supersede** |
| Rust & Next-Gen CLI Agents Cluster (15 repos) | [rust-cli-agents](./rust-cli-agents/README.md) | Mixed permissive *(grouped cluster)* | **Supersede** |
| Codewhale | [codewhale](./codewhale/README.md) | Open-source, **MIT** | **Supersede** |
| jcode | [jcode](./jcode/README.md) | Open-source, **MIT** | **Supersede** |
| Freehand | [freehand](./freehand/README.md) | Open-source, **MIT** | **Supersede** |
| VT Code | [vtcode](./vtcode/README.md) | Open-source, **Apache-2.0** *(README notes dual MIT)* | **Supersede** |
| Every Code | [every-code](./every-code/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Claurst | [claurst](./claurst/README.md) | Open-source, **GPL-3.0** | **Disqualified** |
| MiMo Code | [mimo-code](./mimo-code/README.md) | Open-source, **MIT** *(+ `USE_RESTRICTIONS.md`)* | **Supersede** |
| Trae Agent | [trae-agent](./trae-agent/README.md) | Open-source, **MIT** | **Supersede** |
| AutoCodeRover | [auto-code-rover](./auto-code-rover/README.md) | Source-available, **SONAR Source-Available v1.0** | **Disqualified** |
| Kode CLI | [kode-cli](./kode-cli/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Nanocoder | [nanocoder](./nanocoder/README.md) | Open-source, **MIT** *(GitHub SPDX `NOASSERTION`)* | **Supersede** |
| Tau (Hugging Face) | [tau](./tau/README.md) | Open-source, **MIT** | **Supersede** |
| Pydantic Deep Agents | [pydantic-deepagents](./pydantic-deepagents/README.md) | Open-source, **MIT** | **Supersede** |
| Neovate Code | [neovate-code](./neovate-code/README.md) | Open-source, **MIT** | **Supersede** |
| free-code | [free-code](./free-code/README.md) | All-rights-reserved, **No License (`NONE`)** | **Disqualified** |
| Devon | [devon](./devon/README.md) | Open-source, **AGPL-3.0** | **Disqualified** |
| AIChat | [aichat](./aichat/README.md) | Open-source, **Apache-2.0** *(dual MIT)* | **Supersede** |
| Maki | [maki](./maki/README.md) | Open-source, **MIT** | **Supersede** |
| rpi (pi-rust) | [pi-rust](./pi-rust/README.md) | Open-source, **MIT** | **Supersede** |
| xibe | [xibe](./xibe/README.md) | Open-source, **MIT** | **Supersede** |
| LLM (Simon Willison) | [simonw-llm](./simonw-llm/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| GPT Pilot | [gpt-pilot](./gpt-pilot/README.md) | Source-available, **FSL-1.1-MIT** *(unmaintained)* | **Disqualified** |
| ShellGPT | [shell-gpt](./shell-gpt/README.md) | Open-source, **MIT** | **Supersede** |
| gptme | [gptme](./gptme/README.md) | Open-source, **MIT** | **Supersede** |
| LLxprt Code | [llxprt-code](./llxprt-code/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Claw Code | [claw-code](./claw-code/README.md) | Open-source, **MIT** *(agent-managed clean-room Rust reconstruction)* | **Supersede** |
| Codebuff | [codebuff](./codebuff/README.md) | Open-source, **Apache-2.0** *(formerly `CodebuffAI/codebuff`; `CodebuffAI/freebuff`)* | **Supersede** |
| Grok Build (xAI) | [grok-build](./grok-build/README.md) | Open-source, **Apache-2.0** *(Rust TUI/CLI harness)* | **Supersede** |
| Qoder | [qoder](./qoder/README.md) | Closed-source, **Proprietary** *(IDE, CLI, `QoderWake`)* | **Supersede** |
| AtomCode | [atomcode](./atomcode/README.md) | Open-source, **MIT** *(Rust + `webui/` + 15 `android-*`)* | **Supersede** |
| Tencent CodeBuddy | [codebuddy](./codebuddy/README.md) | Closed-source, **Proprietary** *(IDE, `codebuddy`/`cbc` CLI)* | **Supersede** |
| JoyCode | [joycode](./joycode/README.md) | Closed IDE (**Proprietary**) + **MIT** Python agent | **Supersede** |
| ECC (Everything Claude Code) | [ecc](./ecc/README.md) | Open-source, **MIT** *(formerly `affaan-m/everything-claude-code`)* | **Supersede** |
| CCG Workflow | [ccg-workflow](./ccg-workflow/README.md) | Open-source, **MIT** *(TS + `codeagent-wrapper`)* | **Supersede** |

### 5. Cloud ADEs, Sandboxes & Local OS Isolation Primitives

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| Linux Landlock + seccompiler | [linux-landlock-seccompiler](./linux-landlock-seccompiler/README.md) | `landlock` **MIT OR Apache-2.0**; `seccompiler` **Apache-2.0 OR BSD-3-Clause** | **Foundation** |
| Bubblewrap | [bubblewrap](./bubblewrap/README.md) | Open-source, **LGPL-2.1+** | **Interop** |
| Firecracker | [firecracker](./firecracker/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apple Containerization | [apple-containerization](./apple-containerization/README.md) | Open-source, **Apache-2.0** | **Interop** |
| macOS Seatbelt | [macos-seatbelt](./macos-seatbelt/README.md) | **Proprietary** deprecated macOS facility | **Interop** |
| E2B | [e2b](./e2b/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Coder | [coder](./coder/README.md) | Core **AGPL-3.0**; enterprise **Commercial** | **Interop** |
| DevPod | [devpod](./devpod/README.md) | Open-source, **MPL-2.0** *(stalled mid-2025)* | **Supersede** |
| Daytona | [daytona](./daytona/README.md) | Archived **Apache-2.0**; v2 server **Proprietary** (Jun 2026); SDKs **Apache-2.0** | **Interop** |
| Claude Code Web | [claude-code-web](./claude-code-web/README.md) | **Proprietary** cloud service | **Interop** |
| Codex Cloud | [codex-cloud](./codex-cloud/README.md) | **Proprietary** cloud service | **Interop** |
| GitHub Copilot Coding Agent | [github-copilot-coding-agent](./github-copilot-coding-agent/README.md) | **Proprietary** cloud service | **Interop** |
| Bolt.diy | [bolt-diy](./bolt-diy/README.md) | App **MIT**; `@webcontainer/api` **Proprietary** commercially | **Disqualified** |
| Devin | [devin](./devin/README.md) | **Proprietary** SaaS | **Supersede** |
| Replit Agent | [replit-agent](./replit-agent/README.md) | **Proprietary** SaaS | **Supersede** |
| Factory SaaS | [factory-saas](./factory-saas/README.md) | **Proprietary** SaaS *(distinct from Factory Droid CLI)* | **Supersede** |
| v0 / Bolt.new / Lovable | [v0-bolt-lovable](./v0-bolt-lovable/README.md) | **Proprietary** SaaS | **Supersede** |
| Google Jules | [google-jules](./google-jules/README.md) | **Proprietary** *(shutdown Dec 31, 2026)* | **Disqualified** |
| Firebase Studio | [firebase-studio](./firebase-studio/README.md) | **Proprietary** *(shutdown Mar 22, 2027)* | **Disqualified** |
| Cloud & Container Sandboxes Cluster (30 repos) | [cloud-sandboxes](./cloud-sandboxes/README.md) | Mixed open-source *(grouped cluster)* | **Interop** |
| nvx | [nvx](./nvx/README.md) | Open-source, **MIT** *(guest kernel external GPL-2.0)* | **Interop** |
| microsandbox | [microsandbox](./microsandbox/README.md) | Open-source, **Apache-2.0** *(libkrunfw external GPL-2.0)* | **Interop** |
| sandbox-runtime | [sandbox-runtime](./sandbox-runtime/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Greywall | [greywall](./greywall/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Cloudflare OS | [cloudflare-os](./cloudflare-os/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Scion | [scion](./scion/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Centaur | [centaur](./centaur/README.md) | Open-source, **Apache-2.0 OR MIT** | **Supersede** |
| Lima | [lima](./lima/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Colima | [colima](./colima/README.md) | Open-source, **MIT** | **Interop** |
| Podman | [podman](./podman/README.md) | Open-source, **Apache-2.0** | **Interop** |
| nerdctl | [nerdctl](./nerdctl/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Podman Desktop | [podman-desktop](./podman-desktop/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Vagrant | [vagrant](./vagrant/README.md) | Open-source, **MIT** | **Interop** |
| Rancher Desktop | [rancher-desktop](./rancher-desktop/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Finch | [finch](./finch/README.md) | Open-source, **Apache-2.0** | **Interop** |

### 6. Security, Vulnerability & Code-Review Agentic Harnesses

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| ast-grep-core | [ast-grep-core](./ast-grep-core/README.md) | Open-source, **MIT** (`0.51.x` workspace) | **Foundation** |
| CodeRabbit | [coderabbit](./coderabbit/README.md) | **Proprietary** SaaS/CLI/IDE/MCP *(config templates MIT)* | **Supersede** |
| PR-Agent / Qodo | [pr-agent-qodo](./pr-agent-qodo/README.md) | Community **MIT** *(history: Apache->AGPL->MIT)*; Qodo **Proprietary** | **Supersede** |
| Shellphish Artiphishell | [artiphishell](./artiphishell/README.md) | Open-source, **MIT** | **Supersede** |
| Visa VVAH | [visa-vvah](./visa-vvah/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Strix | [strix](./strix/README.md) | Core **Apache-2.0** + managed cloud | **Interop** |
| OSS-Fuzz-Gen | [oss-fuzz-gen](./oss-fuzz-gen/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Claude Code Security | [claude-code-security](./claude-code-security/README.md) | **Proprietary** cloud + CLI/plugins | **Interop** |
| Snyk Agentic Security | [snyk-agentic-security](./snyk-agentic-security/README.md) | **Proprietary** cloud + CLI/MCP | **Interop** |
| Semgrep CE / Pro | [semgrep](./semgrep/README.md) | CE **LGPL-2.1**; Pro **Proprietary**; **Semgrep Rules License v1.0** | **Interop** |
| Shannon | [shannon](./shannon/README.md) | Core **AGPL-3.0** + Pro | **Interop** |
| Buttercup | [buttercup](./buttercup/README.md) | **AGPL-3.0** | **Disqualified** |
| Atlantis | [atlantis](./atlantis/README.md) | Unspecified / mixed research | **Disqualified** |
| CAI | [cai](./cai/README.md) | Split research / commercial | **Disqualified** |
| Big Sleep / XBOW | [big-sleep-xbow](./big-sleep-xbow/README.md) | **Proprietary** | **Disqualified** |
| Greptile / Cursor BugBot / Sourcery / Cubic / Ellipsis / Bito | [closed-pr-review-bots](./closed-pr-review-bots/README.md) | **Proprietary** SaaS | **Supersede** |
| SonarQube | [sonarqube](./sonarqube/README.md) | Community **`LGPL-3.0`**; Dev/Ent/DC **`Proprietary`** | **Supersede** |
| Corgea | [corgea](./corgea/README.md) | **Proprietary** SaaS + CLI + MCP | **Supersede** |
| Aikido Security | [aikido-security](./aikido-security/README.md) | **Proprietary** SaaS + CLI + IDE + MCP | **Supersede** |
| Socket (`socket.dev`) | [socket-dev](./socket-dev/README.md) | **Proprietary** SaaS + Firewall + MCP (`socket-cli` **MIT**) | **Supersede** |
| Endor Labs | [endor-labs](./endor-labs/README.md) | **Proprietary** SaaS + `endorctl` + AURI MCP | **Supersede** |
| RustSec / `cargo-audit` | [rustsec-cargo-audit](./rustsec-cargo-audit/README.md) | **`Apache-2.0 OR MIT`** (`advisory-db`: `CC0-1.0` + `CC-BY-4.0`) | **Foundation** |
| OSV-Scanner / OSV 1.x | [osv-scanner](./osv-scanner/README.md) | **`Apache-2.0`** (data: `CC0-1.0`/`CC-BY-4.0`) | **Foundation** |
| Wiz | [wiz](./wiz/README.md) | **Proprietary** SaaS *(Google Cloud acq. Mar 11, 2026)* | **Interop** |
| Opengrep | [opengrep](./opengrep/README.md) | **`LGPL-2.1`** *(excludes `Semgrep Rules License v1.0`)* | **Interop** |
| Trivy | [trivy](./trivy/README.md) | **`Apache-2.0`** *(separate DB terms)* | **Interop** |
| age | [age](./age/README.md) | Open-source, **BSD-3-Clause** | **Interop** |
| SOPS | [sops](./sops/README.md) | Open-source copyleft, **`MPL-2.0`** *(external CLI only)* | **Interop** |
| Syft | [syft](./syft/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Grype | [grype](./grype/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Kyverno | [kyverno](./kyverno/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Vault | [vault](./vault/README.md) | Source-available, **`BSL-1.1`** *(IBM Corp.)* | **Disqualified** |
| External Secrets Operator | [external-secrets](./external-secrets/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Sealed Secrets | [sealed-secrets](./sealed-secrets/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Kubescape | [kubescape](./kubescape/README.md) | Open-source, **Apache-2.0** | **Interop** |
| SPIRE | [spire](./spire/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Keycloak | [keycloak](./keycloak/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Dex | [dex](./dex/README.md) | Open-source, **Apache-2.0** | **Interop** |
| OAuth2 Proxy | [oauth2-proxy](./oauth2-proxy/README.md) | Open-source, **MIT** | **Interop** |
| Authelia | [authelia](./authelia/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Trivy Operator | [trivy-operator](./trivy-operator/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Authentik | [authentik](./authentik/README.md) | Split: **`MIT`** core / **`CC-BY-SA-4.0`** / **Proprietary** `authentik/enterprise/LICENSE` | **Disqualified** |
| Syft / Grype | [syft-grype](./syft-grype/README.md) | **`Apache-2.0`** *(separate Grype DB terms)* | **Interop** |
| Gitleaks | [gitleaks](./gitleaks/README.md) | **`MIT`** *(v2+ Action commercial; `p/gitleaks` excluded)* | **Interop** |
| Checkov | [checkov](./checkov/README.md) | **`Apache-2.0`** | **Interop** |
| Falco | [falco](./falco/README.md) | **`Apache-2.0`** (CNCF Graduated) | **Interop** |
| Enterprise AppSec & CNAPP | [enterprise-appsec-cnapp](./enterprise-appsec-cnapp/README.md) | **Proprietary** commercial suites | **Interop** |
| TruffleHog | [trufflehog](./trufflehog/README.md) | **`AGPL-3.0`** *(pre-v3 `GPL-2.0`; Ent. commercial)* | **Disqualified** |
| claude-bulkhead | [claude-bulkhead](./claude-bulkhead/README.md) | Open-source, **MIT** | **Supersede** |
| Agent Guardrails Cluster (4 repos) | [agent-guardrails](./agent-guardrails/README.md) | Open-source *(grouped cluster)* | **Supersede** |
| Security & Pentest Benchmarks Cluster (20 repos) | [security-benchmarks](./security-benchmarks/README.md) | Mixed research/open-source *(grouped cluster)* | **Interop** |
| Crit | [crit](./crit/README.md) | Open-source, **MIT** | **Supersede** |
| Plannotator | [plannotator](./plannotator/README.md) | Open-source, **MIT** | **Supersede** |
| dsh-super-agent | [dsh-super-agent](./dsh-super-agent/README.md) | Open-source, **MIT** | **Supersede** |
| Copyleft Audit & Design Cluster (14 repos) | [copyleft-audit-tools](./copyleft-audit-tools/README.md) | **AGPL-3.0 / Custom / CC-BY-4.0 / CC-BY-SA / Archived** | **Disqualified** |
| CyberGym | [cybergym](./cybergym/README.md) | Open-source, **Apache-2.0** | **Interop** |
| ARTEMIS (Stanford Trinity) | [artemis](./artemis/README.md) | Open-source, **Apache-2.0** | **Interop** |
| CVE-Bench | [cve-bench](./cve-bench/README.md) | Open-source, **Apache-2.0** | **Interop** |
| SEC-bench | [sec-bench](./sec-bench/README.md) | Open-source, **MIT** | **Interop** |

### 7. Agent Skills, Spec-Driven Methodologies & Planning Harnesses

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| Agent Skills (AAIF) | [agent-skills](./agent-skills/README.md) | Open standard, **Apache-2.0 / Open Spec** | **Foundation** |
| AGENTS.md | [agents-md](./agents-md/README.md) | Open convention (AAIF) | **Foundation** |
| EGM (Elephant-Goldfish Model) | [egm](./egm/README.md) | Open-source, **Apache-2.0** | **Foundation** |
| OmO / Oh My OpenAgent | [omo](./omo/README.md) | Source-available **`SUL-1.0`** *(non-OSI commercial redistribution ban; `senpi` runtime is **MIT**)* | **Supersede** |
| oh-my-opencode-slim | [oh-my-opencode-slim](./oh-my-opencode-slim/README.md) | Open-source, **MIT** | **Supersede** |
| Get Shit Done | [get-shit-done](./get-shit-done/README.md) | Open-source, **MIT** | **Supersede** |
| Superpowers | [superpowers](./superpowers/README.md) | Open-source, **MIT** | **Supersede** |
| OMC | [omc](./omc/README.md) | Open-source, **MIT** | **Supersede** |
| OMX | [omx](./omx/README.md) | Open-source, **MIT** | **Supersede** |
| BMAD-Method | [bmad-method](./bmad-method/README.md) | Open-source, **MIT** *(trademark note)* | **Supersede** |
| GitHub Spec Kit | [github-spec-kit](./github-spec-kit/README.md) | Open-source, **MIT** | **Supersede** |
| OpenSpec | [openspec](./openspec/README.md) | Open-source, **MIT** | **Supersede** |
| Compound Engineering | [compound-engineering](./compound-engineering/README.md) | Open-source, **MIT** | **Supersede** |
| Traycer | [traycer](./traycer/README.md) | Core desktop **MIT**; sync/inference **Proprietary** | **Supersede** |
| TabbyML | [tabbyml](./tabbyml/README.md) | Core **Apache-2.0**; `ee/` **Proprietary** | **Supersede** |
| Atuin Desktop | [atuin-desktop](./atuin-desktop/README.md) | **Apache-2.0** *(archived Sep 30, 2026)* | **Supersede** |
| Caveman | [caveman](./caveman/README.md) | **`Apache-2.0`** *(from `v3.0.0`; prior `MIT`/`BSL` split)* | **Supersede** |
| Headroom | [headroom](./headroom/README.md) | **`Apache-2.0`** | **Supersede** |
| RTK (Rust Token Killer) | [rtk](./rtk/README.md) | **`Apache-2.0`** core (+ `RTK Pro`) | **Supersede** |
| Context Mode | [context-mode](./context-mode/README.md) | **`ELv2`** *(clean-room only)* | **Supersede** |
| LLMLingua / LLMLingua-2 | [llmlingua](./llmlingua/README.md) | **`MIT`** | **Supersede** |
| Repomix | [repomix](./repomix/README.md) | **`MIT`** | **Supersede** |
| Code2Prompt | [code2prompt](./code2prompt/README.md) | **`MIT`** | **Supersede** |
| Taskmaster | [taskmaster](./taskmaster/README.md) | **Commons Clause** | **Disqualified** |
| Claude Flow (`ruflo`) | [claude-flow](./claude-flow/README.md) | **MIT** | **Disqualified** |
| MetaGPT / ChatDev | [metagpt-chatdev](./metagpt-chatdev/README.md) | **Apache-2.0** | **Disqualified** |
| Cosine | [cosine](./cosine/README.md) | **Proprietary** | **Disqualified** |
| Planning Harnesses Cluster (20 repos) | [planning-harnesses](./planning-harnesses/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| Skill & Template Catalogs Cluster (9 repos) | [skill-catalogs](./skill-catalogs/README.md) | Mixed *(grouped cluster)* | **Interop** |
| LeanCTX | [lean-ctx](./lean-ctx/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Claude Plugins Official | [claude-plugins-official](./claude-plugins-official/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Gitingest | [gitingest](./gitingest/README.md) | Open-source, **MIT** | **Supersede** |

### 8A. Local LLM Inference Engines

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| mistral.rs | [mistral-rs](./mistral-rs/README.md) | Open-source, **MIT** | **Foundation** |
| Candle | [candle](./candle/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| llama.cpp | [llama-cpp](./llama-cpp/README.md) | Open-source, **MIT** | **Interop** |
| Ollama | [ollama](./ollama/README.md) | **MIT** | **Interop** |
| mlx-lm | [mlx-lm](./mlx-lm/README.md) | **MIT** | **Interop** |
| vLLM | [vllm](./vllm/README.md) | **Apache-2.0** | **Interop** |
| LM Studio | [lm-studio](./lm-studio/README.md) | **Proprietary** (free workplace) | **Interop** |
| SGLang | [sglang](./sglang/README.md) | Open-source, **Apache-2.0** | **Interop** |
| llmfit | [llmfit](./llmfit/README.md) | Open-source, **MIT** | **Supersede** |
| oMLX | [omlx](./omlx/README.md) | Open-source, **Apache-2.0** | **Interop** |
| vllm-mlx | [vllm-mlx](./vllm-mlx/README.md) | Open-source, **Apache-2.0** | **Interop** |
| RamaLama | [ramalama](./ramalama/README.md) | Open-source, **MIT** | **Interop** |
| Docker Model Runner | [docker-model-runner](./docker-model-runner/README.md) | Open-source, **Apache-2.0** | **Interop** |
| KTransformers | [ktransformers](./ktransformers/README.md) | Open-source, **Apache-2.0** | **Interop** |
| ik_llama.cpp | [ik-llama-cpp](./ik-llama-cpp/README.md) | Open-source, **MIT** | **Interop** |
| mlxcel | [mlxcel](./mlxcel/README.md) | Open-source, **Apache-2.0** | **Interop** |
| uzu | [uzu](./uzu/README.md) | Open-source, **MIT** | **Interop** |
| xInfer | [xinfer](./xinfer/README.md) | Open-source, **MIT** | **Interop** |
| Infire | [infire](./infire/README.md) | Open-source, **Apache-2.0** | **Interop** |
| hipfire | [hipfire](./hipfire/README.md) | Open-source, **Apache-2.0** (per-file **MIT**) | **Interop** |

### 8B. Rust Agent SDKs & Cross-Language Frameworks

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| rmcp | [rmcp](./rmcp/README.md) | **Apache-2.0** | **Foundation** |
| genai | [genai](./genai/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| opencode-ai | [opencode-ai](./opencode-ai/README.md) | **MIT** | **Foundation** |
| psychoscript | [psychoscript](./psychoscript/README.md) | **MIT** | **Foundation** |
| Rig | [rig](./rig/README.md) | **MIT** | **Supersede** |
| Kalosm | [kalosm](./kalosm/README.md) | **MIT** | **Supersede** |
| adk-rust | [adk-rust](./adk-rust/README.md) | **Apache-2.0** *(optional vision codec uses SAM License)* | **Supersede** |
| LangGraph / DeepAgents / DBOS | [langgraph-deepagents-dbos](./langgraph-deepagents-dbos/README.md) | **MIT / Apache-2.0** *(LangGraph Platform **Proprietary**)* | **Supersede** |
| OpenAI Agents SDK / Google ADK / AWS Strands / PydanticAI / Smolagents | [cross-lang-agent-sdks](./cross-lang-agent-sdks/README.md) | **MIT / Apache-2.0** | **Supersede** |
| Temporal | [temporal](./temporal/README.md) | **MIT** (`sdk-core` Rust) | **Interop** |
| async-openai | [async-openai](./async-openai/README.md) | **MIT** | **Disqualified** |
| Restate | [restate](./restate/README.md) | **BSL-1.1** | **Disqualified** |
| Claude Agent SDK | [claude-agent-sdk](./claude-agent-sdk/README.md) | **Proprietary** bundled binary | **Disqualified** |
| MS Agent Framework / CrewAI / Mastra | [ms-crewai-mastra](./ms-crewai-mastra/README.md) | **MIT** *(commercial `ee/` tiers)* | **Disqualified** |
| Web & Edge Agent SDKs Cluster (25 repos) | [web-agent-sdks](./web-agent-sdks/README.md) | Mixed open-source *(grouped cluster)* | **Supersede** |
| Microsoft Copilot SDK | [copilot-sdk](./copilot-sdk/README.md) | Open-source, **MIT** | **Interop** |
| smol developer | [smol-developer](./smol-developer/README.md) | Open-source, **MIT** | **Supersede** |
| any-agent | [any-agent](./any-agent/README.md) | Open-source, **Apache-2.0** *(soft deprecated)* | **Supersede** |
| mcp-agent | [mcp-agent](./mcp-agent/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Instructor | [instructor](./instructor/README.md) | Open-source, **MIT** | **Supersede** |
| LlamaIndex | [llama-index](./llama-index/README.md) | Open-source, **MIT** | **Supersede** |
| CAMEL | [camel](./camel/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Mirascope | [mirascope](./mirascope/README.md) | Open-source, **MIT** | **Supersede** |

### 8C. Memory, QA/Browser, SRE & Evaluation Harnesses

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| Letta (fka MemGPT) | [letta](./letta/README.md) | **Apache-2.0** | **Supersede** |
| Mem0 | [mem0](./mem0/README.md) | **Apache-2.0** | **Interop** |
| Graphiti | [graphiti](./graphiti/README.md) | **Apache-2.0** | **Interop** |
| Cognee | [cognee](./cognee/README.md) | **Apache-2.0** | **Interop** |
| Context7 | [context7](./context7/README.md) | Client **MIT**; hosted backend **Proprietary** | **Interop** |
| anomalyco/browse | [browse](./browse/README.md) | **MIT** | **Interop** |
| Playwright MCP | [playwright-mcp](./playwright-mcp/README.md) | **Apache-2.0** | **Interop** |
| Chrome DevTools MCP | [chrome-devtools-mcp](./chrome-devtools-mcp/README.md) | **Apache-2.0** | **Interop** |
| Browser-Use | [browser-use](./browser-use/README.md) | **MIT** | **Interop** |
| Stagehand | [stagehand](./stagehand/README.md) | **MIT** | **Interop** |
| UI-TARS | [ui-tars](./ui-tars/README.md) | **Apache-2.0** | **Interop** |
| HolmesGPT | [holmesgpt](./holmesgpt/README.md) | **Apache-2.0** | **Interop** |
| k8sgpt | [k8sgpt](./k8sgpt/README.md) | **Apache-2.0** | **Interop** |
| Harbor / Terminal-Bench | [harbor-terminal-bench](./harbor-terminal-bench/README.md) | **Apache-2.0 / MIT** | **Interop** |
| SWE-smith | [swe-smith](./swe-smith/README.md) | **MIT** | **Interop** |
| ADEMark | [ademark](./ademark/README.md) | Code **`Apache-2.0`**; data **`CC-BY-4.0`** *(trademark excluded)* | **Interop** |
| ADE-bench (dbt Labs) | [ade-bench](./ade-bench/README.md) | **`Apache-2.0`** | **Interop** |
| adebench (Memory) | [adebench-memory](./adebench-memory/README.md) | **`MIT`** | **Interop** |
| getzep/zep CE | [zep-ce](./zep-ce/README.md) | **Apache-2.0** *(deprecated)* | **Disqualified** |
| Skyvern | [skyvern](./skyvern/README.md) | **AGPL-3.0** | **Supersede** |
| Anthropic Computer Use / OpenAI CUA | [vendor-cua](./vendor-cua/README.md) | **Proprietary** | **Supersede** |
| deja-vu | [deja-vu](./deja-vu/README.md) | Open-source, **MIT** | **Supersede** |
| Steel Browser | [steel-browser](./steel-browser/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Cua | [cua](./cua/README.md) | Open-source, **MIT** | **Interop** |
| LongHorizon-Harness | [longhorizon-harness](./longhorizon-harness/README.md) | Open-source, **MIT** | **Supersede** |
| Agent Duel | [agent-duel](./agent-duel/README.md) | Open-source, **AGPL-3.0-or-later** *(clean-room)* | **Supersede** |
| Agentless | [agentless](./agentless/README.md) | Open-source, **MIT** | **Supersede** |
| Screenpipe | [screenpipe](./screenpipe/README.md) | Source-available, **Screenpipe Commercial License** *(all rights reserved)* | **Disqualified** |
| SWE-bench | [swe-bench](./swe-bench/README.md) | Open-source, **MIT** | **Interop** |
| OSWorld | [osworld](./osworld/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Firecrawl | [firecrawl](./firecrawl/README.md) | Open-source copyleft, **AGPL-3.0** | **Disqualified** |
| Agent S | [agent-s](./agent-s/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| EvalPlus | [evalplus](./evalplus/README.md) | Open-source, **Apache-2.0** | **Interop** |
| RAGFlow | [ragflow](./ragflow/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Docling | [docling](./docling/README.md) | Open-source, **MIT** | **Supersede** |
| LM Evaluation Harness | [lm-eval-harness](./lm-eval-harness/README.md) | Open-source, **MIT** | **Interop** |
| Marker | [marker](./marker/README.md) | Split: **Apache-2.0** code / modified **`OpenRAIL-M`** weights | **Supersede** |
| OpenCompass | [opencompass](./opencompass/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Unstructured | [unstructured](./unstructured/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| LMMs-Eval | [lmms-eval](./lmms-eval/README.md) | Open-source, **MIT** | **Interop** |

### 8D. AI-Specific & LLM-Native Programming Languages

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| BAML | [baml](./baml/README.md) | Open-source, **Apache-2.0** | **Foundation** |
| Rattle | [rattle](./rattle/README.md) | Open-source, **Apache-2.0** *(folder-specific exceptions)* (Dec 2026 preview) | **Interop** |
| Blood | [blood](./blood/README.md) | Open-source, **MIT** | **Interop** |
| Fire | [fire](./fire/README.md) | Open-source, **MIT** | **Interop** |
| Jac | [jac](./jac/README.md) | Open-source, **MIT** | **Interop** |
| MoonBit | [moonbit](./moonbit/README.md) | **Apache-2.0** core libs; **Source-Available** compiler | **Interop** |
| Zero | [zerolang](./zerolang/README.md) | Open-source, **Apache-2.0** | **Interop** |
| X07 | [x07](./x07/README.md) | Open-source, **Apache-2.0 OR MIT** | **Interop** |
| Edict | [edict](./edict/README.md) | Open-source, **MIT** | **Interop** |
| ilo | [ilo](./ilo/README.md) | Open-source, **MIT** | **Interop** |
| NERD | [nerd](./nerd/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Codong | [codong](./codong/README.md) | Open-source, **MIT** | **Interop** |
| LMQL | [lmql](./lmql/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| DSPy | [dspy](./dspy/README.md) | Open-source, **MIT** | **Supersede** |
| Guidance | [guidance](./guidance/README.md) | Open-source, **MIT** | **Supersede** |

### 9. Observability, Tracing, Evals & MCP/LLM Gateways (Domain A)

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| OpenTelemetry GenAI | [opentelemetry-genai](./opentelemetry-genai/README.md) | **Apache-2.0** (`semantic-conventions-genai`, v1.42.0 Jun 2026) | **Foundation** |
| models.dev | [models-dev](./models-dev/README.md) | Open-source, **MIT** | **Foundation** |
| Official MCP Registry | [official-mcp-registry](./official-mcp-registry/README.md) | **Apache-2.0** *(legacy MIT; docs CC-BY-4.0)* | **Supersede** |
| ToolHive | [toolhive](./toolhive/README.md) | **Apache-2.0** | **Interop** |
| Langfuse | [langfuse](./langfuse/README.md) | **MIT** core + commercial `ee/` *(ClickHouse acq. Jan 2026)* | **Interop** |
| Arize Phoenix | [arize-phoenix](./arize-phoenix/README.md) | **ELv2** server; clients & OpenInference **Apache-2.0** | **Interop** |
| Opik (Comet) | [opik](./opik/README.md) | **Apache-2.0** | **Interop** |
| Inspect AI (UK AISI) | [inspect-ai](./inspect-ai/README.md) | **MIT** | **Interop** |
| Promptfoo | [promptfoo](./promptfoo/README.md) | **MIT** *(OpenAI acq. Mar 2026)* | **Interop** |
| OpenRouter | [openrouter](./openrouter/README.md) | **Proprietary** SaaS | **Interop** |
| Portkey Gateway | [portkey-gateway](./portkey-gateway/README.md) | **MIT** core (+ commercial cloud plane) | **Interop** |
| OpenCode Auth Rotation Plugins | [opencode-auth-plugins](./opencode-auth-plugins/README.md) | **`MIT`** *(core `v2.6.4` + plugins)* | **Supersede** |
| Bifrost | [bifrost](./bifrost/README.md) | **`Apache-2.0`** | **Interop** |
| CLIProxyAPI | [cliproxyapi](./cliproxyapi/README.md) | **`MIT`** *(provider ToS risk)* | **Disqualified** |
| LiteLLM | [litellm](./litellm/README.md) | MIT core + proprietary `enterprise/` | **Disqualified** |
| Braintrust | [braintrust](./braintrust/README.md) | **Proprietary** SaaS | **Disqualified** |
| Smithery | [smithery](./smithery/README.md) | CLI **AGPL-3.0**; proxy shut down *(Arcade.dev acq. Aug 2026)* | **Disqualified** |
| Glama | [glama](./glama/README.md) | **Proprietary** SaaS | **Disqualified** |
| Manifest | [manifest](./manifest/README.md) | Open-source, **MIT** | **Supersede** |
| AgentAPI | [agentapi](./agentapi/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Ops & Model Routers Cluster (11 repos) | [ops-routers](./ops-routers/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| OrcaReplay | [orcareplay](./orcareplay/README.md) | Open-source, **Apache-2.0** code / `CC-BY-4.0` spec | **Supersede** |
| abtop | [abtop](./abtop/README.md) | Open-source, **MIT** | **Supersede** |
| TokenEconomizer | [tokeneconomizer](./tokeneconomizer/README.md) | Open-source, **MIT** | **Supersede** |
| Composio | [composio](./composio/README.md) | Open-source, **MIT** *(hosted SaaS plane)* | **Interop** |
| MCP Inspector | [mcp-inspector](./mcp-inspector/README.md) | Open-source, **Apache-2.0** *(transitioning from MIT)* | **Supersede** |
| FastMCP | [fastmcp](./fastmcp/README.md) | Open-source, **Apache-2.0** | **Interop** |
| DeepEval | [deepeval](./deepeval/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Helicone | [helicone](./helicone/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Ragas | [ragas](./ragas/README.md) | Open-source, **Apache-2.0** | **Interop** |
| MLflow | [mlflow](./mlflow/README.md) | Open-source, **Apache-2.0** | **Interop** |
| mcpo | [mcpo](./mcpo/README.md) | Open-source, **MIT** | **Supersede** |
| bottom | [bottom](./bottom/README.md) | Open-source, **MIT** | **Supersede** |
| Prometheus | [prometheus](./prometheus/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Vector | [vector](./vector/README.md) | Open-source copyleft, **`MPL-2.0`** *(external CLI/agent only)* | **Interop** |
| Grafana | [grafana](./grafana/README.md) | Strong network copyleft, **`AGPL-3.0`** | **Disqualified** |
| Grafana Loki | [loki](./loki/README.md) | Strong network copyleft, **`AGPL-3.0`** | **Disqualified** |
| OpenTelemetry Collector | [otel-collector](./otel-collector/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Jaeger | [jaeger](./jaeger/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Fluent Bit | [fluent-bit](./fluent-bit/README.md) | Open-source, **Apache-2.0** | **Interop** |
| VictoriaMetrics | [victoriametrics](./victoriametrics/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Grafana Tempo | [tempo](./tempo/README.md) | Strong network copyleft, **`AGPL-3.0`** | **Disqualified** |
| Kubeshark | [kubeshark](./kubeshark/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Thanos | [thanos](./thanos/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Cortex | [cortex](./cortex/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Grafana Mimir | [mimir](./mimir/README.md) | Strong network copyleft, **`AGPL-3.0`** | **Disqualified** |
| Grafana Pyroscope | [pyroscope](./pyroscope/README.md) | Strong network copyleft, **`AGPL-3.0`** | **Disqualified** |
| Alertmanager | [alertmanager](./alertmanager/README.md) | Open-source, **Apache-2.0** | **Interop** |
| OpenTelemetry Operator | [opentelemetry-operator](./opentelemetry-operator/README.md) | Open-source, **Apache-2.0** | **Interop** |
| SigNoz | [signoz](./signoz/README.md) | Split: **`MIT`** core / **Proprietary** `ee/LICENSE` | **Disqualified** |
| Grafana Alloy | [alloy](./alloy/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Prometheus Node Exporter | [node-exporter](./node-exporter/README.md) | Open-source, **Apache-2.0** | **Interop** |
| kube-state-metrics | [kube-state-metrics](./kube-state-metrics/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Kibana | [kibana](./kibana/README.md) | Triple-licensed: **`AGPL-3.0-only`** / **`SSPL-1.0`** / **`ELv2`** (`x-pack/` solely **`ELv2`**) | **Disqualified** |
| Fluentd | [fluentd](./fluentd/README.md) | Open-source, **Apache-2.0** | **Interop** |
| cAdvisor | [cadvisor](./cadvisor/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Logstash | [logstash](./logstash/README.md) | Split: **`Apache-2.0`** (`-oss`) / **`ELv2`** (`x-pack/` & default binaries) | **Disqualified** |
| Zipkin | [zipkin](./zipkin/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Hugging Face (Hub and Inference Providers) | [huggingface](./huggingface/README.md) | **Proprietary** hosted platform *(model weights carry individual upstream licenses)* | **Interop** |
| OpenCode Zen / Go | [opencode-zen](./opencode-zen/README.md) | **Proprietary** commercial SaaS model gateway *(separate from `MIT` OpenCode CLI/ADE)* | **Interop** |

### 10. Database, Schema, Migration & Data-Engineering Agents (Domain B)

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| DuckDB | [duckdb](./duckdb/README.md) | **MIT** | **Foundation** |
| SQLx | [sqlx](./sqlx/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| Diesel | [diesel](./diesel/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| SeaORM | [seaorm](./seaorm/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| Dolt / DoltgreSQL + dolt-mcp | [dolt-doltgresql](./dolt-doltgresql/README.md) | **Apache-2.0** | **Interop** |
| DBHub | [dbhub](./dbhub/README.md) | **MIT** | **Interop** |
| dbt OSS v2.0 + dbt-mcp | [dbt-oss](./dbt-oss/README.md) | `dbt OSS` **Apache-2.0**; `dbt-mcp` **Apache-2.0** *(verified)* | **Interop** |
| Supabase MCP | [supabase-mcp](./supabase-mcp/README.md) | **Apache-2.0** *(Cloud SaaS separate)* | **Interop** |
| Neon | [neon](./neon/README.md) | `neon` **Apache-2.0**; MCP **MIT** *(Databricks acq. May 2025; managed SaaS)* | **Interop** |
| Atlas Community | [atlas-community](./atlas-community/README.md) | Source/Community **Apache-2.0**; **default prebuilt binaries = Ariga EULA** | **Interop** |
| WrenAI | [wrenai](./wrenai/README.md) | `core/`/`sdk/`/`skills/` **Apache-2.0**; `docs/` `CC-BY-4.0`; root carries preemptive **`LICENSE-AGPL-3.0`** | **Interop** |
| Prisma | [prisma](./prisma/README.md) | Core ORM **Apache-2.0** *(`prisma/mcp` archived; `mcp.prisma.io` **Proprietary**)* | **Interop** |
| Drizzle | [drizzle](./drizzle/README.md) | Core ORM **Apache-2.0** *(Drizzle Studio **Proprietary**)* | **Interop** |
| Vanna | [vanna](./vanna/README.md) | **MIT** *(archived read-only Mar 29, 2026)* | **Disqualified** |
| Qdrant | [qdrant](./qdrant/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Chroma | [chroma](./chroma/README.md) | Open-source, **Apache-2.0** | **Interop** |
| LanceDB | [lancedb](./lancedb/README.md) | Open-source, **Apache-2.0** *(embedded OSS)* | **Interop** |
| Milvus | [milvus](./milvus/README.md) | Open-source, **Apache-2.0** | **Interop** |
| PGlite | [pglite](./pglite/README.md) | Open-source, **Apache-2.0** *(Postgres under `POSTGRES-LICENSE`)* | **Interop** |
| Turso | [turso](./turso/README.md) | Open-source, **MIT** | **Interop** |
| Meilisearch | [meilisearch](./meilisearch/README.md) | Split: **MIT** / **OpenLDAP** (`heed`) / **`BSL-1.1`** (`LICENSE-EE`) | **Disqualified** |
| SurrealDB | [surrealdb](./surrealdb/README.md) | Source-available, **`BSL-1.1`** *(Database Service prohibition)* | **Disqualified** |
| Weaviate | [weaviate](./weaviate/README.md) | Split: **`BSD-3-Clause`** / proprietary `wl/` (`Weaviate License`) | **Disqualified** |
| Convex Backend | [convex-backend](./convex-backend/README.md) | Source-available, **`FSL-1.1-Apache-2.0`** | **Disqualified** |
| libSQL | [libsql](./libsql/README.md) | Open-source, **MIT** | **Interop** |
| Vespa | [vespa](./vespa/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Dragonfly | [dragonfly](./dragonfly/README.md) | Source-available, **`DSAL`** *(`100`-vCPU Production Use cap)* | **Disqualified** |
| Valkey | [valkey](./valkey/README.md) | Open-source, **BSD-3-Clause** | **Interop** |
| ClickHouse | [clickhouse](./clickhouse/README.md) | Open-source, **Apache-2.0** | **Interop** |
| CloudNativePG | [cloudnative-pg](./cloudnative-pg/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Strimzi | [strimzi](./strimzi/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Vitess | [vitess](./vitess/README.md) | Open-source, **Apache-2.0** | **Interop** |
| TiDB | [tidb](./tidb/README.md) | Open-source, **Apache-2.0** | **Interop** |
| MinIO | [minio](./minio/README.md) | Strong network copyleft, **`AGPL-3.0`** *(archived read-only)* | **Disqualified** |
| Redpanda | [redpanda](./redpanda/README.md) | Source-available, **`BSL-1.1`** + `RCL` *(archived read-only)* | **Disqualified** |
| RustFS | [rustfs](./rustfs/README.md) | Open-source, **Apache-2.0** | **Interop** |
| RabbitMQ | [rabbitmq](./rabbitmq/README.md) | Open-source copyleft, **`MPL-2.0`** *(external server only)* | **Interop** |
| OpenSearch | [opensearch](./opensearch/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Pulsar | [pulsar](./pulsar/README.md) | Open-source, **Apache-2.0** | **Interop** |
| CockroachDB | [cockroachdb](./cockroachdb/README.md) | Source-available proprietary, **`CockroachDB Software License`** | **Disqualified** |
| ScyllaDB | [scylladb](./scylladb/README.md) | Source-available proprietary, **`ScyllaDB Software License Agreement v1.1`** | **Disqualified** |
| TimescaleDB | [timescaledb](./timescaledb/README.md) | Split: **`Apache-2.0`** / source-available **`Timescale License (TSL)`** | **Disqualified** |
| Elasticsearch | [elasticsearch](./elasticsearch/README.md) | Triple-licensed: **`AGPL-3.0-only`** / **`SSPL-1.0`** / **`ELv2`** (`x-pack/` solely **`ELv2`**) | **Disqualified** |
| InfluxDB | [influxdb](./influxdb/README.md) | Open-source, **Apache-2.0** (dual **`MIT`** / **`Apache-2.0`**) | **Interop** |
| Redis | [redis](./redis/README.md) | Tri-licensed: **`RSALv2`** / **`SSPL-1.0`** / **`AGPL-3.0`** *(Redis `8.0+`, CLA)* | **Disqualified** |
| MongoDB | [mongodb](./mongodb/README.md) | Source-available, **`SSPL-1.0`** | **Disqualified** |
| Neo4j | [neo4j](./neo4j/README.md) | Strong copyleft, **`GPL-3.0`** *(EE commercial)* | **Disqualified** |
| Apache Kafka | [kafka](./kafka/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Cassandra | [cassandra](./cassandra/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Airflow | [airflow](./airflow/README.md) | Open-source, **Apache-2.0** | **Interop** |
| QuestDB | [questdb](./questdb/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Dgraph | [dgraph](./dgraph/README.md) | Open-source, **Apache-2.0** | **Interop** |
| MariaDB | [mariadb](./mariadb/README.md) | Strong copyleft, **`GPL-2.0`** | **Disqualified** |
| EMQX | [emqx](./emqx/README.md) | Source-available, **`BSL-1.1`** *(`5.9.0+`)* | **Disqualified** |
| Trino | [trino](./trino/README.md) | Open-source, **Apache-2.0** | **Interop** |
| StarRocks | [starrocks](./starrocks/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Doris | [doris](./doris/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Flink | [flink](./flink/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Spark | [spark](./spark/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache DataFusion | [datafusion](./datafusion/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Polars | [polars](./polars/README.md) | Open-source, **MIT** | **Interop** |
| Apache Iceberg | [iceberg](./iceberg/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Ray | [ray](./ray/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Debezium | [debezium](./debezium/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Superset | [superset](./superset/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Metabase | [metabase](./metabase/README.md) | Split: **`AGPL-3.0`** / **`Metabase Commercial License`** (`enterprise/`) | **Disqualified** |
| Apache Arrow | [arrow](./arrow/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Hudi | [hudi](./hudi/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Dask | [dask](./dask/README.md) | Open-source, **BSD-3-Clause** | **Interop** |
| Celery | [celery](./celery/README.md) | Open-source, **BSD-3-Clause** | **Interop** |
| Airbyte | [airbyte](./airbyte/README.md) | Source-available, **`ELv2`** | **Disqualified** |
| Feast | [feast](./feast/README.md) | Open-source, **Apache-2.0** | **Interop** |
| DataHub | [datahub](./datahub/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Kestra | [kestra](./kestra/README.md) | Open-source, **Apache-2.0** | **Interop** |
| OpenMetadata | [openmetadata](./openmetadata/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Redash | [redash](./redash/README.md) | Open-source, **BSD-2-Clause** | **Interop** |
| Great Expectations | [great-expectations](./great-expectations/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Pinot | [pinot](./pinot/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Druid | [druid](./druid/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Beam | [beam](./beam/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Metaflow | [metaflow](./metaflow/README.md) | Open-source, **Apache-2.0** | **Interop** |
| DVC | [dvc](./dvc/README.md) | Open-source, **Apache-2.0** | **Interop** |
| BentoML | [bentoml](./bentoml/README.md) | Open-source, **Apache-2.0** | **Interop** |
| KServe | [kserve](./kserve/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Triton Inference Server | [triton](./triton/README.md) | Open-source code, **BSD-3-Clause** *(NGC EULA separate)* | **Interop** |
| Flyte | [flyte](./flyte/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache ZooKeeper | [zookeeper](./zookeeper/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache NiFi | [nifi](./nifi/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Solr | [solr](./solr/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Typesense | [typesense](./typesense/README.md) | Copyleft, **`GPL-3.0`** | **Disqualified** |
| Cube | [cube](./cube/README.md) | Open-source, **`Apache-2.0`** / **`MIT`** | **Interop** |
| Lightdash | [lightdash](./lightdash/README.md) | Split: **`MIT`** / source-available `ee/` | **Disqualified** |
| Mage | [mage](./mage/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Meltano | [meltano](./meltano/README.md) | Open-source, **MIT** | **Interop** |
| ZenML | [zenml](./zenml/README.md) | Open-source, **Apache-2.0** | **Interop** |
| ClearML | [clearml](./clearml/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Evidence | [evidence](./evidence/README.md) | Open-source, **MIT** | **Interop** |
| Apache Lucene | [lucene](./lucene/README.md) | Open-source, **Apache-2.0** | **Interop** |
| YugabyteDB | [yugabytedb](./yugabytedb/README.md) | Split: **`Apache-2.0`** / **`Polyform Free Trial 1.0.0`** (`managed/`) | **Disqualified** |
| TiKV | [tikv](./tikv/README.md) | Open-source, **Apache-2.0** | **Interop** |
| FoundationDB | [foundationdb](./foundationdb/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache CouchDB | [couchdb](./couchdb/README.md) | Open-source, **Apache-2.0** | **Interop** |
| GreptimeDB | [greptimedb](./greptimedb/README.md) | Split: **`Apache-2.0`** / **`LICENSE-ENTERPRISE`** | **Disqualified** |
| RisingWave | [risingwave](./risingwave/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Materialize | [materialize](./materialize/README.md) | Source-available, **`BSL`** | **Disqualified** |
| Sentry | [sentry](./sentry/README.md) | Source-available, **`FSL-1.1-Apache-2.0`** | **Disqualified** |
| OpenObserve | [openobserve](./openobserve/README.md) | Copyleft, **`AGPL-3.0`** | **Disqualified** |
| HyperDX / ClickStack | [hyperdx](./hyperdx/README.md) | Open-source, **MIT** | **Interop** |
| Apache ActiveMQ | [activemq](./activemq/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Eclipse Mosquitto | [mosquitto](./mosquitto/README.md) | Dual: **`EPL-2.0`** OR **`BSD-3-Clause`** *(elected)* | **Interop** |
| Kuma | [kuma](./kuma/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Ory Hydra | [hydra](./hydra/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Ory Kratos | [kratos](./kratos/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Ory Keto | [keto](./keto/README.md) | Open-source, **Apache-2.0** | **Interop** |
| OpenFGA | [openfga](./openfga/README.md) | Open-source, **Apache-2.0** | **Interop** |
| SpiceDB | [spicedb](./spicedb/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache Casbin | [casbin](./casbin/README.md) | Open-source, **Apache-2.0** (ASF Incubating) | **Interop** |
| ZITADEL | [zitadel](./zitadel/README.md) | Copyleft, **`AGPL-3.0`** | **Disqualified** |
| Kanidm | [kanidm](./kanidm/README.md) | Copyleft, **`MPL-2.0`** | **Disqualified** |
| Tailscale | [tailscale](./tailscale/README.md) | Open-source client, **BSD-3-Clause** *(SaaS control)* | **Interop** |
| NetBird | [netbird](./netbird/README.md) | Split: **`BSD-3-Clause`** / **`AGPL-3.0`** control plane + CLA | **Disqualified** |
| Teleport | [teleport](./teleport/README.md) | Copyleft, **`AGPL-3.0`** + `CLA.md` + `e/` | **Disqualified** |
| OpenFeature flagd | [flagd](./flagd/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Flipt | [flipt](./flipt/README.md) | Source-available, **`FCL-1.0-MIT`** | **Disqualified** |
| Unleash | [unleash](./unleash/README.md) | Copyleft, **`AGPL-3.0`** + `CLA.md` | **Disqualified** |
| GrowthBook | [growthbook](./growthbook/README.md) | Split: **`MIT`** / proprietary Enterprise | **Disqualified** |
| PostHog | [posthog](./posthog/README.md) | Split: **`MIT`** / proprietary **`ee/LICENSE`** | **Disqualified** |
| HashiCorp Boundary | [boundary](./boundary/README.md) | Source-available, **`BSL-1.1`** | **Disqualified** |
| Nebula | [nebula](./nebula/README.md) | Open-source, **MIT** | **Interop** |
| Ory Oathkeeper | [oathkeeper](./oathkeeper/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Nix | [nix](./nix/README.md) | Copyleft, **`LGPL-2.1`** | **Disqualified** |
| Pants Build System | [pants](./pants/README.md) | Open-source, **Apache-2.0** | **Interop** |
| ko | [ko](./ko/README.md) | Open-source, **Apache-2.0** | **Interop** |
| apko | [apko](./apko/README.md) | Open-source, **Apache-2.0** | **Interop** |
| melange | [melange](./melange/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Cloud Native Buildpacks pack | [pack](./pack/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Devbox | [devbox](./devbox/README.md) | Open-source, **Apache-2.0** | **Interop** |
| devenv | [devenv](./devenv/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Flox | [flox](./flox/README.md) | Copyleft, **`GPL-2.0`** | **Disqualified** |
| Pixi | [pixi](./pixi/README.md) | Open-source, **BSD-3-Clause** | **Interop** |
| asdf | [asdf](./asdf/README.md) | Open-source, **MIT** | **Interop** |
| moonrepo proto | [proto](./proto/README.md) | Open-source, **MIT** | **Interop** |
| Sigstore Rekor | [rekor](./rekor/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Sigstore Fulcio | [fulcio](./fulcio/README.md) | Open-source, **Apache-2.0** | **Interop** |
| SLSA Verifier | [slsa-verifier](./slsa-verifier/README.md) | Archived, **`Apache-2.0`** *(upstream archived)* | **Disqualified** |
| OpenSSF Scorecard | [scorecard](./scorecard/README.md) | Open-source, **Apache-2.0** | **Interop** |
| gVisor | [gvisor](./gvisor/README.md) | Open-source, **Apache-2.0** *(formerly `google/gvisor`)* | **Interop** |
| Kata Containers | [kata-containers](./kata-containers/README.md) | Open-source, **Apache-2.0** *(Rust microVM runtime)* | **Interop** |

### 11. Design-to-Code, Frontend, Mobile & Game-Engine Surfaces (Domain C)

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| OpenPencil | [openpencil](./openpencil/README.md) | Core/MCP **MIT**; Cloud **Apache-2.0** | **Supersede** |
| OpenCode Mobile | [opencode-mobile](./opencode-mobile/README.md) | Open-source, **MIT** | **Supersede** |
| Pencil.dev | [pencil-dev](./pencil-dev/README.md) | **Proprietary** (open `.pen` JSON format) | **Supersede** |
| Builder.io Fusion / Visual Copilot | [builder-io](./builder-io/README.md) | **Proprietary** *(Mitosis compiler **MIT**)* | **Supersede** |
| Android Studio Gemini | [android-studio-gemini](./android-studio-gemini/README.md) | **Proprietary** | **Supersede** |
| Bevy BRP / bevy_brp_mcp | [bevy-brp](./bevy-brp/README.md) | **MIT OR Apache-2.0** | **Interop** |
| Figma MCP | [figma-mcp](./figma-mcp/README.md) | **Proprietary** | **Interop** |
| Figma Code Connect | [figma-code-connect](./figma-code-connect/README.md) | **MIT** | **Interop** |
| Penpot MCP | [penpot-mcp](./penpot-mcp/README.md) | **MPL-2.0** | **Interop** |
| Expo MCP | [expo-mcp](./expo-mcp/README.md) | **MIT** *(hosted service quota-limited)* | **Interop** |
| Xcode Intelligence / xcrun mcpbridge | [xcode-mcpbridge](./xcode-mcpbridge/README.md) | **Proprietary** (Apple EULA) | **Interop** |
| Unity AI / Unity MCP | [unity-mcp](./unity-mcp/README.md) | Official CLI **Proprietary**; `CoplayDev` **MIT**; `IvanMurzak` **Apache-2.0** | **Interop** |
| Godot MCP | [godot-mcp](./godot-mcp/README.md) | Godot **MIT** *(Jun 2026 policy: core PRs no AI)*; `Coding-Solo` **MIT**; `IvanMurzak` **Apache-2.0** | **Interop** |
| Storybook @storybook/addon-mcp | [storybook-mcp](./storybook-mcp/README.md) | **MIT** | **Interop** |
| Darkline | [darkline](./darkline/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Isocast | [isocast](./isocast/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Fiend | [fiend](./fiend/README.md) | Open-source *(verify repo license file)* | **Interop** |
| Baku | [baku](./baku/README.md) | Open-source, **`GPL-3.0-or-later`** | **Interop** |
| AI Design Skills & Canvases Cluster (26 repos) | [ai-design-tools](./ai-design-tools/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| Figma & Design Bridges Cluster (3 repos) | [design-bridges](./design-bridges/README.md) | Mixed *(grouped cluster)* | **Interop** |
| OpenDesign | [opendesign](./opendesign/README.md) | Open-source, **Apache-2.0** *(MIT sibling `open-codesign`)* | **Supersede** |
| DESIGN.md | [design-md](./design-md/README.md) | Open standard, **Apache-2.0** | **Foundation** |
| Onlook | [onlook](./onlook/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Impeccable | [impeccable](./impeccable/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| screenshot-to-code | [screenshot-to-code](./screenshot-to-code/README.md) | Open-source, **MIT** | **Supersede** |
| Dyad | [dyad](./dyad/README.md) | Split: **Apache-2.0** + `src/pro/` **FSL-1.1-Apache-2.0** | **Disqualified** |
| Chef by Convex | [convex-chef](./convex-chef/README.md) | Open-source, **Apache-2.0** *(root `LICENSE`; `package.json` `MIT`)* | **Supersede** |

### 12. CI/CD, Build, Monorepo & Release Automation (Domain D)

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| Mergify | [mergify](./mergify/README.md) | **Proprietary** core (closed since 2022) | **Supersede** |
| sccache | [sccache](./sccache/README.md) | **Apache-2.0** | **Interop** |
| cargo-nextest | [cargo-nextest](./cargo-nextest/README.md) | **MIT OR Apache-2.0** | **Interop** |
| Buck2 | [buck2](./buck2/README.md) | **MIT OR Apache-2.0** | **Interop** |
| Bazel | [bazel](./bazel/README.md) | **Apache-2.0** *(some installer/classpath items GPLv2+CE)* | **Interop** |
| Dagger | [dagger](./dagger/README.md) | **Apache-2.0** | **Interop** |
| Nx + nx-mcp | [nx-mcp](./nx-mcp/README.md) | **MIT** *(Nx Cloud optional SaaS)* | **Interop** |
| Turborepo | [turborepo](./turborepo/README.md) | **MIT** *(Vercel Remote Cache optional SaaS)* | **Interop** |
| Buildkite | [buildkite](./buildkite/README.md) | SaaS **Proprietary**; `agent` & `buildkite-mcp-server` **MIT** | **Interop** |
| Dependabot | [dependabot](./dependabot/README.md) | Core **MIT**; hosted GitHub **Proprietary** | **Interop** |
| Strobe | [strobe](./strobe/README.md) | Open-source, **MIT** | **Interop** |
| SST | [sst](./sst/README.md) | Open-source, **MIT** | **Interop** |
| dagger/container-use | [container-use](./container-use/README.md) | **Apache-2.0** *(archived Dec 3, 2026)* | **Disqualified** |
| Earthly | [earthly](./earthly/README.md) | **MPL-2.0** *(sunset Jul 16, 2025)* | **Disqualified** |
| Renovate | [renovate](./renovate/README.md) | **AGPL-3.0** | **Disqualified** |
| bacon | [bacon](./bacon/README.md) | **AGPL-3.0** | **Disqualified** |
| CI Agent Actions Cluster (15 repos) | [ci-agent-runners](./ci-agent-runners/README.md) | Mixed open-source *(grouped cluster)* | **Interop** |
| GitHub Agentic Workflows | [gh-aw](./gh-aw/README.md) | Open-source, **MIT** | **Interop** |
| mise | [mise](./mise/README.md) | Open-source, **MIT** | **Interop** |
| uv | [uv](./uv/README.md) | Open-source, **Dual `Apache-2.0 OR MIT`** | **Interop** |
| just | [just](./just/README.md) | Open-source, **CC0-1.0** | **Interop** |
| Typst | [typst](./typst/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Prefect | [prefect](./prefect/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Dagster | [dagster](./dagster/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Watchexec | [watchexec](./watchexec/README.md) | Open-source, **Apache-2.0** | **Foundation** |
| Hyperfine | [hyperfine](./hyperfine/README.md) | Open-source, **Dual `MIT OR Apache-2.0`** | **Supersede** |
| jq | [jq](./jq/README.md) | Open-source, **MIT** code *(docs `CC-BY-3.0`)* | **Supersede** |
| yq | [yq](./yq/README.md) | Open-source, **MIT** | **Supersede** |
| Deno | [deno](./deno/README.md) | Open-source, **MIT** | **Interop** |
| Bun | [bun](./bun/README.md) | Mixed **`MIT` core** + static **`LGPL-2` WebKit/JSC** & **`LGPL-2.1` `tinycc`** *(external CLI only)* | **Interop** |
| GoReleaser | [goreleaser](./goreleaser/README.md) | Open-source, **MIT** *(Pro `EULA.md`)* | **Supersede** |
| act | [act](./act/README.md) | Open-source, **MIT** | **Interop** |
| Task | [task](./task/README.md) | Open-source, **MIT** | **Supersede** |
| dive | [dive](./dive/README.md) | Open-source, **MIT** | **Supersede** |
| BuildKit | [buildkit](./buildkit/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Packer | [packer](./packer/README.md) | Source-available, **`BSL-1.1`** *(IBM Corp.)* | **Disqualified** |
| Tekton Pipelines | [tekton](./tekton/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Argo Workflows | [argo-workflows](./argo-workflows/README.md) | Open-source, **Apache-2.0** | **Interop** |

### 13. Voice-First Coding, Dictation & Accessibility (Domain E)

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| AccessKit | [accesskit](./accesskit/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| Silero VAD | [silero-vad](./silero-vad/README.md) | **MIT** | **Foundation** |
| sherpa-onnx | [sherpa-onnx](./sherpa-onnx/README.md) | **Apache-2.0** *(verify `espeak-ng` GPL-3.0 flags if TTS enabled)* | **Foundation** |
| Parakeet TDT 0.6B ONNX | [parakeet-tdt-0-6b-onnx](./parakeet-tdt-0-6b-onnx/README.md) | Weights **`CC-BY-4.0`** (external download); crate **MIT OR Apache-2.0** | **Foundation** |
| whisper-rs / whisper.cpp | [whisper-rs](./whisper-rs/README.md) | `whisper.cpp`/weights **MIT**; `whisper-rs` **`Unlicense`** | **Foundation** |
| Kokoro-82M TTS | [kokoro-82m-tts](./kokoro-82m-tts/README.md) | Weights **Apache-2.0** *(default G2P uses `espeak-ng` **GPL-3.0-or-later**)* | **Foundation** |
| Hex | [hex](./hex/README.md) | Open-source, **MIT** | **Supersede** |
| Pipecat (Daily) | [pipecat](./pipecat/README.md) | **BSD-2-Clause** | **Supersede** |
| Wispr Flow / Talon Voice / Superwhisper | [wispr-flow-talon-superwhisper](./wispr-flow-talon-superwhisper/README.md) | **Proprietary** SaaS / EULA | **Supersede** |
| LiveKit Agents | [livekit-agents](./livekit-agents/README.md) | Core **Apache-2.0**; **turn-detection weights restricted** (LiveKit Model License: LiveKit Agents framework only) | **Interop** |
| Piper TTS | [piper-tts](./piper-tts/README.md) | **`GPL-3.0-or-later`** (`espeak-ng` GPL-3.0; individual voice models carry dataset-dependent licenses; legacy MIT `rhasspy/piper` archived) | **Disqualified** |
| Moshi (Kyutai) | [moshi](./moshi/README.md) | Open-source, **Apache-2.0** *(dual MIT; external HF weights)* | **Foundation** |
| faster-whisper | [faster-whisper](./faster-whisper/README.md) | Open-source, **MIT** | **Supersede** |

### 14. Formal Verification, Proof Assistants & Static Analysis (Domain F)

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| proptest / cargo-fuzz | [proptest-cargo-fuzz](./proptest-cargo-fuzz/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| bolero / turmoil | [bolero-turmoil](./bolero-turmoil/README.md) | **MIT** | **Foundation** |
| Tear | [tear](./tear/README.md) | Open-source, **MIT** | **Foundation** |
| Z3 SMT Solver | [z3-smt-solver](./z3-smt-solver/README.md) | **MIT** | **Foundation** |
| harper-core | [harper-core](./harper-core/README.md) | **Apache-2.0** | **Foundation** |
| ASD-STE100 Linters (Vale / ste_checker / HyperSTE) | [asd-ste100-linters](./asd-ste100-linters/README.md) | ASD Copyright / MIT / BlueOak-1.0.0 / Proprietary | **Supersede** |
| Miri | [miri](./miri/README.md) | **MIT OR Apache-2.0** | **Interop** |
| Lean 4 (+ Pantograph / LeanDojo-v2) | [lean-4](./lean-4/README.md) | Lean 4 & Pantograph **Apache-2.0**; LeanDojo-v2 **MIT** | **Interop** |
| Verus | [verus](./verus/README.md) | **MIT** *(Z3 MIT; logos `CC-BY-4.0`)* | **Interop** |
| Kani | [kani](./kani/README.md) | Kani **MIT OR Apache-2.0** *(backend **CBMC = BSD-4-Clause**)* | **Interop** |
| Dafny | [dafny](./dafny/README.md) | **MIT** *(Boogie/Z3 MIT)* | **Interop** |
| Meta Infer | [meta-infer](./meta-infer/README.md) | **MIT** | **Interop** |
| Creusot / Rocq (ex-Coq) | [creusot-rocq](./creusot-rocq/README.md) | **`LGPL-2.1`** *(Creusot's Why3 = LGPL-2.1)* | **Disqualified** |
| CBMC | [cbmc](./cbmc/README.md) | **`BSD-4-Clause`** (advertising clause) | **Disqualified** |
| CodeQL | [codeql](./codeql/README.md) | Queries **MIT**; **CLI/engine Proprietary** | **Disqualified** |
| Ruff | [ruff](./ruff/README.md) | Open-source, **MIT** | **Interop** |
| Oxc | [oxc](./oxc/README.md) | Open-source, **MIT** | **Interop** |
| Biome | [biome](./biome/README.md) | Open-source, **Dual `Apache-2.0 OR MIT`** | **Interop** |
| ty | [ty](./ty/README.md) | Open-source, **MIT** | **Interop** |

### 15. Local Model Fine-Tuning, Distillation & On-Device Routing (Domain G)

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| llguidance | [llguidance](./llguidance/README.md) | **MIT** *(incl. `derivre`)* | **Foundation** |
| fastembed-rs | [fastembed-rs](./fastembed-rs/README.md) | **Apache-2.0** (`v4.0+`; `v3.x` **MIT**) | **Foundation** |
| ort | [ort](./ort/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| llama-swap | [llama-swap](./llama-swap/README.md) | **MIT** | **Supersede** |
| Jan | [jan](./jan/README.md) | **Apache-2.0** *(relicensed from AGPLv3 May 2025)* | **Supersede** |
| Exo | [exo](./exo/README.md) | v1.0+ **Apache-2.0** *(older `ex-exo` GPL-3.0)* | **Interop** |
| Unsloth | [unsloth](./unsloth/README.md) | Core (`unsloth/*`, `tests/*`, `scripts/*`) **Apache-2.0**; **Studio/UI/`unsloth_cli` `AGPL-3.0`** | **Interop** |
| Axolotl | [axolotl](./axolotl/README.md) | **Apache-2.0** | **Interop** |
| TRL | [trl](./trl/README.md) | **Apache-2.0** | **Interop** |
| Llamafile | [llamafile](./llamafile/README.md) | **Apache-2.0** (`llama.cpp`/`whisper.cpp` deltas **MIT**) | **Interop** |
| xgrammar | [xgrammar](./xgrammar/README.md) | **Apache-2.0** | **Interop** |
| GPT4All | [gpt4all](./gpt4all/README.md) | **MIT** *(slowed since Feb 2025)* | **Disqualified** |
| outlines | [outlines](./outlines/README.md) | **Apache-2.0** | **Disqualified** |
| LlamaFactory | [llama-factory](./llama-factory/README.md) | Open-source, **Apache-2.0** | **Interop** |

### 16A. Collaboration, Native VCS/Git 3.0, Indexing & Open Protocols

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| iroh | [iroh](./iroh/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| OpenTunnel | [opentunnel](./opentunnel/README.md) | Open-source, **MIT** | **Supersede** |
| webrtc-rs | [webrtc-rs](./webrtc-rs/README.md) | **MIT OR Apache-2.0** | **Foundation** |
| livekit-webrtc | [livekit-webrtc](./livekit-webrtc/README.md) | **Apache-2.0** | **Foundation** |
| LiveKit SFU Server | [livekit-sfu-server](./livekit-sfu-server/README.md) | **Apache-2.0** | **Interop** |
| loro / automerge / yrs | [loro-automerge-yrs](./loro-automerge-yrs/README.md) | `loro` **MIT OR Apache-2.0**; `automerge`/`yrs` **MIT** | **Foundation** |
| Radicle (`radicle-cob`) | [radicle](./radicle/README.md) | **`MIT OR Apache-2.0`** | **Foundation** |
| rqbit (`librqbit`) / mtorrent | [rqbit-mtorrent](./rqbit-mtorrent/README.md) | **`Apache-2.0`** | **Disqualified** |
| git-bug | [git-bug](./git-bug/README.md) | **`GPL-3.0`** *(clean-room only)* | **Supersede** |
| git-appraise | [git-appraise](./git-appraise/README.md) | **`Apache-2.0`** | **Supersede** |
| Git 3.0 CLI & Spec | [git-3-0](./git-3-0/README.md) | Spec public; `git` CLI **`GPL-2.0`** | **Interop** |
| Jujutsu | [jujutsu](./jujutsu/README.md) | **Apache-2.0** (`jj-lib` `=0.48.x`, unstable API) | **Interop** |
| Tree-sitter | [tree-sitter](./tree-sitter/README.md) | **MIT** (`0.25–0.27.x`; audit each C grammar license) | **Foundation** |
| SCIP | [scip](./scip/README.md) | **Apache-2.0** (indep. gov. Mar 2026) | **Foundation** |
| LSIF / stack-graphs | [lsif-stack-graphs](./lsif-stack-graphs/README.md) | Archived upstream | **Disqualified** |
| Local Hybrid BM25 + Vector + RRF | [local-hybrid-bm25-vector-rrf](./local-hybrid-bm25-vector-rrf/README.md) | **MIT / Apache-2.0** | **Foundation** |
| Zoekt | [zoekt](./zoekt/README.md) | **Apache-2.0** | **Interop** |
| LSP & DAP | [lsp-dap](./lsp-dap/README.md) | Open specs (**MIT** / `CC-BY`) | **Foundation** |
| MCP (AAIF) | [mcp](./mcp/README.md) | **Apache-2.0** | **Foundation** |
| ACP (Zed/JetBrains) | [acp](./acp/README.md) | **Apache-2.0** | **Foundation** |
| A2A (Linux Foundation) | [a2a](./a2a/README.md) | **Apache-2.0** | **Interop** |
| OSC 7501 / 7577 / 133 | [osc-7501-7577-133](./osc-7501-7577-133/README.md) | Open terminal escape specs (7501 Oct 2026) | **Foundation** |
| WASM / WASI Component Model (0.2 & 0.3) | [wasm-wasi](./wasm-wasi/README.md) | `wasmtime` **Apache-2.0 WITH LLVM-exception** | **Foundation** |
| GitButler | [gitbutler](./gitbutler/README.md) | Source-available **`FSL-1.1-MIT`** | **Supersede** |
| Graphite | [graphite](./graphite/README.md) | **Proprietary** (Cursor acq.) | **Supersede** |
| Nightmail | [nightmail](./nightmail/README.md) | Open-source, **MIT** | **Disqualified** |
| Serena | [serena](./serena/README.md) | Open-source, **MIT** | **Supersede** |
| Worktree & Graph Plumbing Cluster (11 repos) | [worktree-plumbing](./worktree-plumbing/README.md) | Mixed *(grouped cluster)* | **Supersede** |
| Worktrunk | [worktrunk](./worktrunk/README.md) | Open-source, **MIT OR Apache-2.0** | **Supersede** |
| foremerge | [foremerge](./foremerge/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Vercel Board | [vercel-board](./vercel-board/README.md) | Open-source, **Apache-2.0** | **Interop** |
| GitHub MCP Server | [github-mcp-server](./github-mcp-server/README.md) | Open-source, **MIT** | **Interop** |
| Tantivy | [tantivy](./tantivy/README.md) | Open-source, **MIT** | **Foundation** |
| ripgrep | [ripgrep](./ripgrep/README.md) | Open-source, **Dual `Unlicense OR MIT`** | **Foundation** |
| Lazygit | [lazygit](./lazygit/README.md) | Open-source, **MIT** | **Supersede** |
| fd | [fd](./fd/README.md) | Open-source, **Dual `MIT OR Apache-2.0`** | **Supersede** |
| bat | [bat](./bat/README.md) | Open-source, **Dual `MIT OR Apache-2.0`** | **Supersede** |
| delta | [delta](./delta/README.md) | Open-source, **MIT** | **Supersede** |
| gitui | [gitui](./gitui/README.md) | Open-source, **MIT** | **Supersede** |

### 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum

| Tool / Surface | Dossier | License | Verdict |
| :--- | :--- | :--- | :--- |
| cedar-policy (Cedar) | [cedar-policy](./cedar-policy/README.md) | CNCF Sandbox (Oct 2025), **Apache-2.0** | **Foundation** |
| agentgateway | [agentgateway](./agentgateway/README.md) | Linux Foundation / AAIF, **Apache-2.0** | **Interop** |
| kube-rs | [kube-rs](./kube-rs/README.md) | CNCF Sandbox, **Apache-2.0** | **Foundation** |
| async-nats | [async-nats](./async-nats/README.md) | CNCF Graduated, **Apache-2.0** | **Foundation** |
| nats-server | [nats-server](./nats-server/README.md) | CNCF Graduated, **Apache-2.0** | **Interop** |
| sigstore | [sigstore](./sigstore/README.md) | **OpenSSF** (Linux Foundation), **mixed permissive** (`Apache-2.0`, `BSD-3-Clause` for `sigstore-sign`, `MIT`) | **Foundation** |
| cosign | [cosign](./cosign/README.md) | **OpenSSF** (Linux Foundation), **Apache-2.0** | **Interop** |
| Agent Substrate | [agent-substrate](./agent-substrate/README.md) | CNCF Sandbox, **Apache-2.0** (Google / gVisor) | **Interop** |
| kagent | [kagent](./kagent/README.md) | CNCF Sandbox, **Apache-2.0** | **Interop** |
| kgateway | [kgateway](./kgateway/README.md) | CNCF Sandbox, **Apache-2.0** | **Interop** |
| wasmCloud | [wasmcloud](./wasmcloud/README.md) | CNCF Incubating (Nov 2024), **Apache-2.0** | **Interop** |
| containerd / BuildKit / Kata Containers / gVisor | [containerd-buildkit-kata-gvisor](./containerd-buildkit-kata-gvisor/README.md) | CNCF Graduated / **Apache-2.0** | **Interop** |
| Argo Workflows / Tekton | [argo-workflows-tekton](./argo-workflows-tekton/README.md) | CNCF Graduated, **Apache-2.0** | **Interop** |
| SPIFFE / SPIRE | [spiffe-spire](./spiffe-spire/README.md) | CNCF Graduated, **Apache-2.0** | **Interop** |
| OPA | [opa](./opa/README.md) | CNCF Graduated, **Apache-2.0** | **Interop** |
| k3s / kind / Cilium / Tetragon / Prometheus | [k3s-kind-cilium-tetragon-prometheus](./k3s-kind-cilium-tetragon-prometheus/README.md) | CNCF / **Apache-2.0** | **Interop** |
| OpenAuth | [openauth](./openauth/README.md) | Open-source, **MIT** | **Interop** |
| Wrath | [wrath](./wrath/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| OpenTofu | [opentofu](./opentofu/README.md) | Open-source copyleft, **`MPL-2.0`** *(external CLI only)* | **Interop** |
| Pulumi | [pulumi](./pulumi/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Caddy | [caddy](./caddy/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Traefik | [traefik](./traefik/README.md) | Open-source, **MIT** | **Interop** |
| OpenBao | [openbao](./openbao/README.md) | Open-source copyleft, **`MPL-2.0`** *(external CLI/server only)* | **Interop** |
| etcd | [etcd](./etcd/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Helm | [helm](./helm/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Envoy | [envoy](./envoy/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Flux | [flux](./flux/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Argo CD | [argocd](./argocd/README.md) | Open-source, **Apache-2.0** | **Interop** |
| K9s | [k9s](./k9s/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Tilt | [tilt](./tilt/README.md) | Open-source, **Apache-2.0** | **Interop** |
| K3s | [k3s](./k3s/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Kustomize | [kustomize](./kustomize/README.md) | Open-source, **Apache-2.0** | **Interop** |
| kind | [kind](./kind/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Cilium | [cilium](./cilium/README.md) | Open-source, **Apache-2.0** | **Interop** |
| cert-manager | [cert-manager](./cert-manager/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Stern | [stern](./stern/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Tetragon | [tetragon](./tetragon/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Istio | [istio](./istio/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Skaffold | [skaffold](./skaffold/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Crossplane | [crossplane](./crossplane/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Terraform | [terraform](./terraform/README.md) | Source-available, **`BSL-1.1`** *(IBM Corp.)* | **Disqualified** |
| Ansible | [ansible](./ansible/README.md) | Strong copyleft, **`GPL-3.0-or-later`** | **Disqualified** |
| kubectx | [kubectx](./kubectx/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Linkerd | [linkerd2](./linkerd2/README.md) | Open-source, **Apache-2.0** | **Interop** |
| minikube | [minikube](./minikube/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Velero | [velero](./velero/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Consul | [consul](./consul/README.md) | Source-available, **`BSL-1.1`** *(IBM Corp.)* | **Disqualified** |
| Nomad | [nomad](./nomad/README.md) | Source-available, **`BSL-1.1`** *(IBM Corp.)* | **Disqualified** |
| Harbor | [harbor](./harbor/README.md) | Open-source, **Apache-2.0** | **Interop** |
| KEDA | [keda](./keda/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Headlamp | [headlamp](./headlamp/README.md) | Open-source, **Apache-2.0** | **Supersede** |
| Dapr | [dapr](./dapr/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Karpenter | [karpenter](./karpenter/README.md) | Open-source, **Apache-2.0** | **Interop** |
| vCluster | [vcluster](./vcluster/README.md) | Open-source, **Apache-2.0** | **Interop** |
| mirrord | [mirrord](./mirrord/README.md) | Open-source, **MIT** | **Interop** |
| Telepresence | [telepresence](./telepresence/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Helmfile | [helmfile](./helmfile/README.md) | Open-source, **MIT** | **Interop** |
| Argo Rollouts | [argo-rollouts](./argo-rollouts/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Rook | [rook](./rook/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Longhorn | [longhorn](./longhorn/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Kong | [kong](./kong/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Envoy Gateway | [envoy-gateway](./envoy-gateway/README.md) | Open-source, **Apache-2.0** | **Interop** |
| CoreDNS | [coredns](./coredns/README.md) | Open-source, **Apache-2.0** | **Interop** |
| ExternalDNS | [external-dns](./external-dns/README.md) | Open-source, **Apache-2.0** | **Interop** |
| MetalLB | [metallb](./metallb/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Apache APISIX | [apisix](./apisix/README.md) | Open-source, **Apache-2.0** | **Interop** |
| NGINX | [nginx](./nginx/README.md) | Open-source, **BSD-2-Clause** | **Interop** |
| cloudflared | [cloudflared](./cloudflared/README.md) | Open-source, **Apache-2.0** | **Interop** |
| KubeVirt | [kubevirt](./kubevirt/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Knative Serving | [knative](./knative/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Headscale | [headscale](./headscale/README.md) | Open-source, **BSD-3-Clause** | **Interop** |
| frp | [frp](./frp/README.md) | Open-source, **Apache-2.0** | **Interop** |
| k0s | [k0s](./k0s/README.md) | Open-source, **Apache-2.0** (code; `docs/` under **`CC-BY-SA-4.0`**) | **Interop** |
| Cluster API | [cluster-api](./cluster-api/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Rancher | [rancher](./rancher/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Talos Linux | [talos](./talos/README.md) | Open-source copyleft, **`MPL-2.0`** *(external OS only)* | **Interop** |
| containerd | [containerd](./containerd/README.md) | Open-source, **Apache-2.0** | **Interop** |
| CRI-O | [cri-o](./cri-o/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Cloud Hypervisor | [cloud-hypervisor](./cloud-hypervisor/README.md) | Open-source, **Apache-2.0** / **BSD-3-Clause** *(docs `CC-BY-4.0`)* | **Interop** |
| Gitea | [gitea](./gitea/README.md) | Open-source, **MIT** | **Interop** |
| zot | [zot](./zot/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Distribution | [distribution](./distribution/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Jenkins | [jenkins](./jenkins/README.md) | Open-source, **MIT** | **Interop** |
| HAProxy | [haproxy](./haproxy/README.md) | Copyleft, **`GPL-2.0`** core / **`LGPL-2.1`** headers | **Disqualified** |
| Harvester | [harvester](./harvester/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Woodpecker CI | [woodpecker](./woodpecker/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Backstage | [backstage](./backstage/README.md) | Open-source, **Apache-2.0** | **Interop** |
| Incus | [incus](./incus/README.md) | Open-source, **Apache-2.0** *(system containers & VMs)* | **Interop** |
| Portainer | [portainer](./portainer/README.md) | Open-source CE, **`Zlib`** *(external UI only; BE commercial)* | **Interop** |
| k3d | [k3d](./k3d/README.md) | Open-source, **MIT** *(formerly `rancher/k3d`)* | **Interop** |
| Containerlab | [containerlab](./containerlab/README.md) | Open-source, **BSD-3-Clause** *(network topology labs)* | **Interop** |
| Chaos Mesh | [chaos-mesh](./chaos-mesh/README.md) | Open-source, **Apache-2.0** *(formerly `pingcap/chaos-mesh`)* | **Interop** |
| Litmus | [litmus](./litmus/README.md) | Open-source, **Apache-2.0** *(ChaosCenter + ChaosHub)* | **Interop** |
| OpenEBS | [openebs](./openebs/README.md) | Open-source, **Apache-2.0** *(Rust `mayastor/` + Local PV)* | **Interop** |
| KubeVela | [kubevela](./kubevela/README.md) | Open-source, **Apache-2.0** *(formerly `oam-dev/kubevela`)* | **Interop** |
| Skopeo | [skopeo](./skopeo/README.md) | Open-source, **Apache-2.0** *(formerly `containers/skopeo`, `projectatomic/skopeo`)* | **Interop** |
| Buildah | [buildah](./buildah/README.md) | Open-source, **Apache-2.0** *(formerly `containers/buildah`, `projectatomic/buildah`)* | **Interop** |
| RKE2 | [rke2](./rke2/README.md) | Open-source, **Apache-2.0** *(hardened K8s distro)* | **Interop** |
| MicroK8s | [microk8s](./microk8s/README.md) | Open-source, **Apache-2.0** *(formerly `ubuntu/microk8s`)* | **Interop** |
| Karmada | [karmada](./karmada/README.md) | Open-source, **Apache-2.0** *(multi-cluster K8s orchestration)* | **Interop** |
| Submariner | [submariner](./submariner/README.md) | Open-source, **Apache-2.0** *(cross-cluster K8s networking)* | **Interop** |
| werf | [werf](./werf/README.md) | Open-source, **Apache-2.0** *(formerly `flant/werf`)* | **Interop** |
| kcp | [kcp](./kcp/README.md) | Open-source, **Apache-2.0** *(multi-tenant logical control planes)* | **Interop** |
| Keptn | [keptn](./keptn/README.md) | Open-source, **Apache-2.0** *(CNCF lifecycle toolkit)* | **Interop** |
| Kluctl | [kluctl](./kluctl/README.md) | Open-source, **Apache-2.0** *(Helm and Kustomize deploy glue)* | **Interop** |
| Timoni | [timoni](./timoni/README.md) | Open-source, **Apache-2.0** *(CUE Kubernetes package manager)* | **Interop** |
| kapp | [kapp](./kapp/README.md) | Open-source, **Apache-2.0** *(formerly `vmware-tanzu/carvel-kapp`, `k14s/kapp`)* | **Interop** |
| ytt | [ytt](./ytt/README.md) | Open-source, **Apache-2.0** *(formerly `vmware-tanzu/carvel-ytt`, `k14s/ytt`)* | **Interop** |
| Kamaji | [kamaji](./kamaji/README.md) | Open-source, **Apache-2.0** *(hosted K8s control planes)* | **Interop** |
| Capsule | [capsule](./capsule/README.md) | Open-source, **Apache-2.0** *(formerly `clastix/capsule`)* | **Interop** |
| Salt | [salt](./salt/README.md) | Open-source, **Apache-2.0** *(fleet config and remote execution)* | **Interop** |
| youki | [youki](./youki/README.md) | Open-source, **Apache-2.0** *(formerly `containers/youki`)* | **Interop** |
| Nydus | [nydus](./nydus/README.md) | Open-source, **Apache-2.0** *(formerly `dragonflyoss/image-service`)* | **Interop** |
| Spegel | [spegel](./spegel/README.md) | Open-source, **MIT** *(formerly `XenitAB/spegel`)* | **Interop** |
| kube-vip | [kube-vip](./kube-vip/README.md) | Open-source, **Apache-2.0** *(formerly `plunder-app/kube-vip`)* | **Interop** |
| Inspektor Gadget | [inspektor-gadget](./inspektor-gadget/README.md) | Open-source, **Apache-2.0** *(formerly `kinvolk/inspektor-gadget`)* | **Interop** |
| OpenCost | [opencost](./opencost/README.md) | Open-source, **Apache-2.0** *(formerly `kubecost/opencost`)* | **Interop** |
| Concourse | [concourse](./concourse/README.md) | Open-source, **Apache-2.0** *(container-based CI/CD pipelines)* | **Interop** |
| Spinnaker | [spinnaker](./spinnaker/README.md) | Open-source, **Apache-2.0** *(multi-cloud continuous delivery)* | **Interop** |
| Parca | [parca](./parca/README.md) | Open-source, **Apache-2.0** *(continuous CPU/memory profiling)* | **Interop** |
| Kepler | [kepler](./kepler/README.md) | Open-source, **Apache-2.0** *(CNCF power/energy telemetry)* | **Interop** |
| Tinkerbell | [tinkerbell](./tinkerbell/README.md) | Open-source, **Apache-2.0** *(bare-metal provisioning engine)* | **Interop** |
| Multus CNI | [multus](./multus/README.md) | Open-source, **Apache-2.0** *(formerly `intel/multus-cni`)* | **Interop** |
| NetBox | [netbox](./netbox/README.md) | Open-source, **Apache-2.0** *(formerly `digitalocean/netbox`)* | **Interop** |
| Coraza | [coraza](./coraza/README.md) | Open-source, **Apache-2.0** *(formerly `jptosso/coraza-waf`)* | **Interop** |
| CrowdSec | [crowdsec](./crowdsec/README.md) | Open-source, **MIT** *(collaborative IDS/IPS and WAF)* | **Interop** |
| Pinniped | [pinniped](./pinniped/README.md) | Open-source, **Apache-2.0** *(formerly `vmware-tanzu/pinniped`)* | **Interop** |
| Radius | [radius](./radius/README.md) | Open-source, **Apache-2.0** *(CNCF portable app platform)* | **Interop** |
| Kratix | [kratix](./kratix/README.md) | Open-source, **Apache-2.0** *(Promise CRD platform framework)* | **Interop** |
| Emissary-ingress | [emissary](./emissary/README.md) | Open-source, **Apache-2.0** *(formerly `datawire/ambassador`)* | **Interop** |
| Goldilocks | [goldilocks](./goldilocks/README.md) | Open-source, **Apache-2.0** *(VPA rightsizing dashboard)* | **Interop** |
| Beyla | [beyla](./beyla/README.md) | Open-source, **Apache-2.0** *(eBPF OTLP auto-instrumentation)* | **Interop** |
| Metal3 | [metal3](./metal3/README.md) | Open-source, **Apache-2.0** *(baremetal-operator for K8s)* | **Interop** |
| osquery | [osquery](./osquery/README.md) | Open-source, **Apache-2.0 OR GPL-2.0-only** *(formerly `facebook/osquery`)* | **Interop** |
| Zeek | [zeek](./zeek/README.md) | Open-source, **BSD-3-Clause** *(passive network analysis)* | **Interop** |
