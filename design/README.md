# Sharbh Technical Design Index

* **Author:** Sarvex
* **Version:** `0.0.1`
* **Status:** Active Design Index
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Dossier Catalog](../dossiers/README.md) | [Core Principles](../principles/README.md) | [Normative Specs](../specs/README.md) | [ADR Index](../adr/README.md) | [Features Index](../features/README.md) | [Workspace Rules](../AGENTS.md)

This directory contains Sharbh architecture and technical design documents. External tool, crate, and protocol dossiers live in [dossiers/README.md](../dossiers/README.md).

## Technical Design Documents

| Document | Role |
| :--- | :--- |
| [sharbh.md](./sharbh.md) | Concept brief, SWOT, Porter's Five Forces, TCO, JTBD, STRIDE, FMEA, GTM, and TRIZ resolutions. |
| [gtm.md](./gtm.md) | Master Go-to-Market (GTM) strategy, ICPs, PLG flywheel, launch sequence, and 16-track displacement matrix. |
| [business.md](./business.md) | Business model, two-pillar revenue architecture, Apache-2.0 boundary, pricing, control plane, and commercial risk frameworks. |
| [enterprise.md](./enterprise.md) | Staged 5-horizon (`$0` to `$200M` ARR) Trika enterprise architecture, `DEP-VPC`/`DEP-CLOUD` custody matrix, 3-axis SKU taxonomy, 2-meter order form, and pre-`v1.0.0` runtime seams. |
| [venture.md](./venture.md) | Organic angel-investor readiness, 90/10 Trika (`Sharbh`, `Prangri`, `Shulni`) framing, signed `bench-hooks` receipts, and proof gates. |
| [diligence.md](./diligence.md) | M0 CISO discovery interview guide, scoring rubric, and 90-second technical angel diligence checklist. |
| [faq.md](./faq.md) | Enterprise security, zero-custody, licensing, and Design Partner pilot FAQ for M0 CISO calls. |
| [pilot.md](./pilot.md) | 15-minute offline CISO Design Partner pilot evaluation guide, sample `OrgMdm`/`Cedar` pack, and `SOC 2` evidence crosswalk. |
| [proof.md](./proof.md) | Deterministic 4-layer offline security containment proof (`srx verify drill`, `sharbh.attack-proof/v1`), runtime seam fixes, and signed multi-OS web receipts. |
| [showcase.md](./showcase.md) | "Attack vs. Contain" Live Showcase: lean Phase 1 `0 B` JS `/contain/` routes + 4 static scenario permalinks, build-time `CedarPolicyEngine` parity, and link to `srx verify drill`. |
| [replay.md](./replay.md) | Phase 2 RFC for offline `srx demo --card` proof cards and an isolated `connect-src 'none'` `/contain/replay/` Ed25519 DSSE receipt verifier. |
| [demo.md](./demo.md) | Phases 3-6 Master RFC for hero containment teaser, 2026 threat permalinks, live `srx demo` theater, Replay Studio tamper demo, and offline HTML reports. |
| [narrative.md](./narrative.md) | Canonical Trika narrative architecture: 90/10 stop-loss arc, Eight Flight Rules, 3-Rung ladder, cultural airlock, and visual registers. |
| [voice.md](./voice.md) | Operational Verbal Identity Kit spec for `brand/VOICE.md` across `sharbh`, `shulni`, and `prangri` (locked taglines, phonetics, social caps, `Apache-2.0` guardrails). |
| [pitch.md](./pitch.md) | Sharbh Trika pitch deck (`.pptx`, `.pdf`, audio, video), signed release lane, and `/investors/` web presentation. |
| [architecture.md](./architecture.md) | Master system architecture, CUJs, NFRs, and crate topology. |
| [roadmap.md](./roadmap.md) | Release roadmap (`v0.1.0` through `v1.0.0`), crate partition, and exit gates. |
| [landscape.md](./landscape.md) | 16-track verdict matrix, crate audit, STRIDE threat model, category SWOT, and GTM displacement matrix. |
| [principles.md](./principles.md) | Core principles EGM brainstorm brief and review ledgers. |
| [gui.md](./gui.md) | Active Pointer to `prangri/design/gui.md` (Rust GUI stack audit). |
| [renderer.md](./renderer.md) | Active Pointer to `prangri/design/renderer.md` (GPU renderer and `StranglerSeam`). |
| [shulini.md](./shulini.md) | Active Pointer to `shulni/design/shulni.md` (Track B language and SBC architecture). |
| [brand.md](./brand.md) | Design-token system specification backing `brand/`. |
| [manikya.md](./manikya.md) | Manikya (ruby) obsidian and burnished molten-gold identity for Sharbh (`sharbh-dark`, `sharbh-light`, `sharbh.dev`, `mark.svg`, Foundry 3D), `nalanda` to `patra` retirement, `loha` neutral fallback, and `TOKEN_DIFF_WASHOUT` / `TOKEN_ACCENT_WARN_COLLISION` gates. |
| [font.md](./font.md) | First-party clean-room `Apache-2.0` Nerd Font suite (`Normal`, `Mono`, `Symbols`, patcher, `PUA`) and 6-framework analysis. |
| [icons.md](./icons.md) | First-party clean-room `Apache-2.0` icon system (`0.25 px` vector IR, `734` icons, BiDi-safe `FileIconResolver`, mobile export). |
| [portal.md](./portal.md) | Three-surface web platform design (`sharbhdev.github.io/sharbh`, `sharbh.dev`, `app.sharbh.dev`). |
| [pillars.md](./pillars.md) | Sharbh Trika `VERSION 0.0.1` public-pillars design (Track 0 minimal P0 trust and isolation patch, dual-host two-tier CSP parity, `<60s` static proof vs. source-build timing, and Track 1 deferred follow-ups). |
| [settings.md](./settings.md) | Cross-ADE settings, precedence, fail-closed defaults, and keybindings matrix. |
| [journeys.md](./journeys.md) | End-to-end developer workflow and journey analysis. |
| [workflows.md](./workflows.md) | Parallel agentic workflow brief and Refinery rules. |
| [fix.md](./fix.md) | Lean unified `/fix` workflow and pure-Rust `srx-flow` issue and read-only PR pipeline across `sharbh`, `prangri`, and `shulni` (native Issue Types, `symptom_kind`, static profiles, single-binary `flow` and `agents` dispatch). |
| [testing.md](./testing.md) | Trika TDD, security hardening, and defect-prevention plan (amends [ADR-0026](../adr/0026-tdd.md) via proposed `adr/0028-testing.md`: external-only PRs + `refinery/verified` staging, `srx-sys`/`clippy.toml` ratchet, `srx-verify` CLI reuse, Linux `gpui-headless`, `cdp.rs`, `sn_diff.rs`, nightly `cargo-mutants`). |
| [reliability.md](./reliability.md) | Cross-surface UI reliability inside Track A (`srx-kit` + `srx-editor` + `srx-ui::gpui::widgets`), `CiTier 1` role-prefix `LayoutAudit`/cell-grid/HTML gates, `gpui_app.rs` split aligned with [view.md](./view.md), and golden-vector parity to `prangri` (`#1282`–`#1292`). |
| [inference.md](./inference.md) | Local-first hybrid inference architecture design. |
| [quota.md](./quota.md) | Subscription quota tracking (`31 d`), sticky multi-account rotation, `TrustRing` policy, and `v0.1` minimal 3-tool canvas ([ADR-0030](../adr/0030-quota.md)). |
| [swarm.md](./swarm.md) | Multi-agent swarm execution and coordination design. |
| [blobs.md](./blobs.md) | Content-verified blob and BitTorrent distribution design (`srx-blob`, `BlobSwarm`). |
| [plugins.md](./plugins.md) | Unified plugin ecosystem design (`v0.1.0`–`v0.4.0`), five strategic frameworks, and `WASI 0.3` staging. |
| [marketplace.md](./marketplace.md) | Layer 3 federated catalog and `0 B JS` static discovery (`hub.sharbh.dev/marketplace/`) over `Sharbh Hub` (`ADR-0014`) and `ADR-0015` plugins. |
| [arcade.md](./arcade.md) | Procedural 3D WebGPU/WebGL2 developer arcade (`srx-arcade`) and Trika game-ownership architecture. |
| [flagship.md](./flagship.md) | Tier-2 Flagship Arcade (`srx-flagship`): pure-Rust zero-dependency WebGL2 PBR engine, 6 clean-room Endless Runner and Match-3 titles across the Trinity, RGBM fallback, `assets/flagship/` airlock, and `sharbh`-first rollout. |
| [onboarding.md](./onboarding.md) | Phase 1A Trika open-source developer onboarding across `sharbh`, `prangri`, and `shulni` (fork DCO flow, path-scoped hooks, mirrored `agents_core.rs`, symmetric `learn/`/`README.md`/three-door `0 B` JS portals; defers Phase 1B katas and Phase 2 `*-flagship` links). |
| [reference.md](./reference.md) | Source-verified comprehensive documentation across `sharbh`, `prangri`, and `shulni` (split-phase `.srx/reference-facts.yaml` golden-tested in `cargo test`, Path A `0 B` JS `/reference/` hubs + flat `Ctrl+F` `/docs/search/` index, flat `learn/troubleshooting.md` and `learn/cookbook-*.md` with `verify:` frontmatter and tagged fences). |
| [workbench.md](./workbench.md) | Single-authority native GPUI desktop workbench RFC (ORCA + Zed + Zed Delta + Antigravity 2.0 hybrid, `alacritty_terminal`, `ThreadFirst` / `IdeFull` morph, Wave 2 polish, and Wave 3 minimal default shell, `workbench-layout.v2.json`, `0x00C2..=0x00CD`, and `ADR-0001` `v0.1.0` boundary). |
| [view.md](./view.md) | Lean `v0.1.0` Desktop Tab Retirement and Unified Jump Routing RFC over [workbench.md](./workbench.md) Wave 3 and [outliner.md](./outliner.md) (retires 16 `DesktopTab`s + `self.ag`/`self.zed_agent`, reconciles `WorkbenchLayoutV2`, fixes `"block_stack"` and `ffi.rs::is_control_event`, adds pure `SrxRefUri` jump enum, zero new opcodes/`CapFlags`/ADRs/schemas). |
| [rings.md](./rings.md) | Five-layer (`L0`–`L4`) sovereign ADE architecture RFC (atomic `v0.1.0` `L0+L1` reslice, deterministic-first `DecisionModel` routing, 3-Zone append-only KV prefix, live verifier/oracle `ATIF+` core, unified `srx-room` over `iroh` QUIC with sticky session taint, Two-Vocabulary UX map, and Phase 0–4 verification gates). |
| [shell.md](./shell.md) | Superseded reconciled pointer to [workbench.md](./workbench.md) Wave 3 (records EGM 5-stage review decisions and links [sublime.md](./sublime.md) for `FF-175`–`FF-178`). |
| [morph.md](./morph.md) | Core auto-detected adaptive fidelity (`FidelityProfile` `F0`–`F4`, uncapped VRR, Three-Zone Optical Graph, `BackdropMode`, `MorphSliderState`, dual `UiCore`/`UiEffects` leases, Two-Tier Trika Web Morph, Sharbh-first -> Stage-2 `Prangri` migration, Phase 0/A/B staging, proposed `adr/0021-morph.md`, `FF-203`–`FF-207`). |
| [platforms.md](./platforms.md) | Opt-in sibling-repo `Sharbh Hub`, `Sharbh Gateway` (`metered`/`pack`), and Hugging Face / OpenCode Zen & Go `Interop`. |
| [sovereignty.md](./sovereignty.md) | Hostile-takeover and copyright-claim defense (`Apache-2.0`, `sn-base` `LLVM-exception`, DCO-only, Zone 1/2 clean-room, custody, and CI). |
| [airgap.md](./airgap.md) | Zero-RF `AirgapLocal` verification (`srx doctor --airgap`), `.srx-depot/` offline transfer bundles, `StreamingSecretScrubber`, `G17.5` signing, three-lane quarantine, and `Shulni`/`Prangri` walls (`v0.2.0`, `ADR-0017`). |
| [proximity.md](./proximity.md) | Orthogonal default-off desktop GATT-only BLE 5 sync (`srx-collab --bin srx-proximity`, `ForegroundManual`, `WanFrame`/`x25519` reuse, zero GPL `libdbus-1`, `Shulni`/`Prangri` walls, `v0.3.0+`, `ADR-0018`). |
| [benchmarks.md](./benchmarks.md) | Independent neutral-org 4D ADE benchmark, staged Phase 0–2 rollout, `$0` confinement wedge, signed `JCS`/`DSSE` receipts, and companion arXiv / NeurIPS D&B research paper design. |
| [mesh.md](./mesh.md) | P2P compute and inference mesh (`srx-collab` `IrohBlobNode` single `iroh::Endpoint`, `FederatedDispatchRouter`, decoupled `v7` preemption, `Cedar` `inv-15a..inv-15e`, `Tier1MicroVm` Phase 2+ gate, `v0.4.0+`, [ADR-0022](../adr/0022-mesh.md)). |
| [identity.md](./identity.md) | Minimal `v0.2.0` `SrxId`, 3-role key custody, causal DAG `IdLog`, `SRX-RK1-` Recovery Kit, 2 vaults (**Appearance & Wallboard** with detached non-TV sigs + **Workspace**), `O(N)` `ChaCha20-Poly1305`, `srx-identity.db`, `inv-16a..inv-16d`, `FF-217..=FF-222`, and `v0.3.0`/`v0.4.0` follow-on ADR triggers (accepted [ADR-0025](../adr/0025-identity.md)). |
| [sublime.md](./sublime.md) | Implemented (Waves 1–4, `VER-SURF-69`–`78`) plus Post-Wave 4 wiring errata: full `v0.1.0` Sublime Text parity (`FF-175`–`FF-178`) across six native surfaces (`Desktop`, `TUI`, `Web`, `Mobile`, `CLI`, `--kiosk-tv`) and standalone `srx-site` inside `38` `v0.1.0` (`44` runtime total) crates. |
| [outliner.md](./outliner.md) | Revised design for Sharbh `v0.1.0` clean-room Logseq Outliner Core (`FF-227`–`FF-230`, `VER-SURF-85`–`92`): peer `MainStage` view keeping `ThreadFirst` default, dual-grammar canonical parser, lazy `srx-index serve`, unified `expected_blake3` patch writes, flat queries, `BlockStack`, and multi-surface parity (`0 B` Web storage, frozen 8-symbol Mobile C-ABI). |
| [ptc.md](./ptc.md) | Pure-Rust read-only `srx-ptc` `Code Mode` (`v0.1.0` `0G`, `FF-039`, [ADR-0029](../adr/0029-ptc.md)), `srxd`-owned `Origin` taint, hybrid `Zone 0` discovery, and six strategic frameworks. |
| [codemode.md](./codemode.md) | `v0.2.0` `Code Mode` extensions (`NG-1`–`NG-4`, [ADR-0032](../adr/0032-codemode.md)): sequential mutations with LIFO rollback, AEAD `CMD_PTC_RESUME`, five-surface `srx-kit` trace UI, opt-in BYO MCP, and `llguidance` grammar. |
| [t3code.md](./t3code.md) | Full `v0.1.0` T3 Code parity (`FF-187`–`FF-194`) and minimal thread-first workbench delta (seven internal tools, `workbench.md` Wave 3 alignment, target budgets, 6-surface matrix, and `VERSION = 0.0.1` anchor) inside the frozen `38` `v0.1.0` (`44` total) crates. |
| [opencode.md](./opencode.md) | Implemented OpenCode session surfaces (`0I`, `FF-179`–`FF-186`, `FF-233`–`FF-236`, `VER-SURF-80`–`84`, `VER-SURF-93`), `self.oc` unification, `DaemonWorker` hot-path execution, opcodes `0x00CE`–`0x00CF` (`OPENCODE_SYNC_V1 = 1 << 30`), `/api/v1/events/sse?protocol=v2`, dual-lane `libsrx_mobile` C-ABI reducer, and `0 B JS` web/TUI/site symmetry. |
| [zed.md](./zed.md) | Zed Editor and Zed Delta parity (Implemented Waves 1–10, `FF-155`–`FF-166`, `FF-204`–`FF-207`, `0x00B8`–`0x00BF`), six security fixes, bounded PDF action scans, and Multiplayer Threads (`srx-collab-worker`, `0x00D0`–`0x00D4`, `COLLAB_LIVE_V1`); defers shell authority to [workbench.md](./workbench.md) Wave 3. |
| [antigravity.md](./antigravity.md) | Superseded reconciled pointer to [workbench.md](./workbench.md) Wave 3 (records design review remediations for `DesktopShell` reuse, `DaemonWorker` lanes, approval TOCTOU binding, off-thread media bounds, and `v0.2.0` `srx-webview` role isolation). |
| [shop.md](./shop.md) | Community merchandise design for `sharbh.shop` (off-`eTLD+1` `Interop` MoR isolation, staged `brand/shop/catalog.yaml`, Checkpoint `0C` gate, and `ADR-0020` compliance). |

## Related Directories

* [dossiers/README.md](../dossiers/README.md) — Catalog of all analyzed external tool, crate, and protocol dossiers.
* [dossiers/sources.md](../dossiers/sources.md) — Primary source coverage ledger, alias map, and hygiene exclusions.
* [brand/DESIGN.md](../brand/DESIGN.md) — Visual design tokens, OKLCH themes, typography, and Safety Capsule rules.
* [research/README.md](../research/README.md) — Verified academic literature catalog and 12 domain briefs.
* [journeys/README.md](../journeys/README.md) — Executable 14-journey state machines, 6-surface wireframe SVGs, and CI verification contracts.
