use crate::scan::RepoFacts;

pub const SYNC_START_PREFIX: &str = "<!-- srx:sync:start:";
pub const SYNC_END_PREFIX: &str = "<!-- srx:sync:end:";

pub fn render_block(id: &str, facts: &RepoFacts) -> Option<String> {
    let v = &facts.version;
    let d = &facts.dossiers;
    let r = &facts.roadmap;
    let adr_count = facts.adrs.len();
    let accepted_adrs = facts
        .adrs
        .iter()
        .filter(|a| a.status.eq_ignore_ascii_case("Accepted"))
        .count();
    let proposed_adrs = facts
        .adrs
        .iter()
        .filter(|a| a.status.eq_ignore_ascii_case("Proposed"))
        .count();
    let adr_prose_label = if proposed_adrs > 0 {
        format!("{adr_count} ADRs ({accepted_adrs} accepted, {proposed_adrs} proposed)")
    } else {
        format!("{adr_count} accepted ADRs")
    };
    let adr_full_label = if proposed_adrs > 0 {
        format!(
            "{adr_count} Architecture Decision Records ({accepted_adrs} accepted, {proposed_adrs} proposed)"
        )
    } else {
        format!("{adr_count} accepted Architecture Decision Records")
    };
    let ws_count = facts.workspace_members.len();

    let out = match id {
        "readme_status" => format!(
            "> [!NOTE]\n\
             > **Release status (`VERSION {v}`):** This repository holds architecture specs, {p_count} core principles, {adr_prose_label}, and a release roadmap. **Available today:** the [Cross-ADE feature matrix](./features/matrix.md), the [{total_d}-tool audit](./dossiers/README.md), [{papers} papers](./research/README.md), and [{specs} crate specs](./specs/README.md). **Next milestone (`v0.1.0`):** a 3-OS Desktop, TUI, Mobile/Relay, Verify/Index, and full pure-Rust RSCode IDE ADE (`{v010}` crates; `9` CLI binaries, `16` desktop binaries, `srx-mobile`, and `srx-relay`).",
            p_count = facts.principles.len(),
            total_d = d.total,
            papers = facts.paper_count,
            specs = facts.spec_count,
            v010 = r.v010,
        ),
        "narrative_hero" => {
            let n = facts.narrative.as_ref()?.as_ref().ok()?;
            format!(
                "<p align=\"center\">\n\
                 \x20 <strong>{}</strong><br />\n\
                 \x20 Pronounced <strong><code>SHAHRB</code></strong> (<code>/ʃɑːrb/</code>). {}<br />\n\
                 \x20 Zero Docker · Zero leaked secrets · Zero telemetry by default.\n\
                 </p>",
                n.positioning.headline,
                n.positioning.subhead.trim_end_matches(
                    " Zero Docker, zero leaked secrets, zero telemetry by default."
                )
            )
        }
        "narrative_positioning" => {
            let n = facts.narrative.as_ref()?.as_ref().ok()?;
            format!(
                "> **Sharbh:** {}\n>\n> {}",
                n.positioning.tagline, n.positioning.category_claim
            )
        }
        "narrative_trinity" => {
            let n = facts.narrative.as_ref()?.as_ref().ok()?;
            let mut rows = String::new();
            for w in &n.trinity.wings {
                rows.push_str(&format!(
                    "| **{}** (`{}`) | [{}]({}) | {} |\n",
                    w.role,
                    w.code,
                    w.repo.trim_start_matches("https://github.com/"),
                    w.repo,
                    w.blurb
                ));
            }
            format!(
                "{}\n\n| Track / Wing | Repository | Role |\n| :--- | :--- | :--- |\n{}",
                n.trinity.decoupling_note,
                rows.trim_end()
            )
        }
        "readme_roadmap_summary" => format!(
            "All `{total}` crates map across four releases (`{part}`). Sharbh self-hosts at Checkpoint `0C` (`{self_host}` crates).",
            total = r.total,
            part = r.partition_label(),
            self_host = r.self_host_checkpoint,
        ),
        "readme_research_drawer" => format!(
            "* [principles/README.md](./principles/README.md) — {p_count} normative core principles (`P-01`–`P-{p_count:02}`), conflict precedence, and literature backing.\n\
             * [dossiers/README.md](./dossiers/README.md) — Master index of {total_d} tool dossiers, 3 workspace audits, and 23 `anomalyco` projects.\n\
             * [design/landscape.md](./design/landscape.md) — 16-track verdict ledger (`{sup} Supersede`, `{fnd} Foundation`, `{intp} Interop`, `{dis} Disqualified`), crate audit, and threat model.\n\
             * [features/README.md](./features/README.md) — {fdoc} feature docs (`{fsub}` subsystem specs, `matrix.md`, `freeze.md`, `unified.md`, and `wishlist.md`).\n\
             * [research/README.md](./research/README.md) — {papers} verified academic papers (`catalog.yaml`, `papers.yaml`, `references.bib`, and {briefs} domain briefs).\n\
             * [design/sharbh.md](./design/sharbh.md) — Concept brief and cross-track analysis.\n\
             * [design/gtm.md](./design/gtm.md) — Master Go-to-Market (GTM) strategy, ICPs, PLG flywheel, and 16-track displacement playbook.\n\
             * [design/business.md](./design/business.md) — Business model, two-pillar commercial boundary, unit economics, and permanent Apache-2.0 pledge.\n\
             * [design/shop.md](./design/shop.md) — Community merchandise design for `sharbh.shop` (off-`eTLD+1` isolation, Checkpoint `0C` gate, and `ADR-0020` rules).\n\
             * [design/enterprise.md](./design/enterprise.md) — Staged 5-horizon Trika enterprise architecture, Regime 1/2 operating gates, and commercial SKU boundary.\n\
             * [design/venture.md](./design/venture.md) — Trika 90/10 priority, `M0`–`M4` proof gates, and angel-readiness controls.\n\
             * [design/narrative.md](./design/narrative.md) — Canonical problem-led narrative, `brand/narrative.yaml` schema, and honesty gates.\n\
             * [design/platforms.md](./design/platforms.md) — Dedicated platforms (`hub.sharbh.dev`, `api.sharbh.dev`, `ADR-0014`), manifest trust, and aggregator interop.\n\
             * [design/marketplace.md](./design/marketplace.md) — Federated marketplace catalog, static discovery, and verified distribution.\n\
             * [design/plugins.md](./design/plugins.md) — Unified plugin ecosystem (`ADR-0015`), `plugin.toml`, and `O(1)` `Cedar` templates.\n\
             * [design/ptc.md](./design/ptc.md) — Pure-Rust read-only `srx-ptc` Code Mode (`v0.1.0` `0G`, `FF-039`), hybrid discovery, and VM taint tracking.\n\
             * [design/codemode.md](./design/codemode.md) — Code Mode `v0.2.0` extensions (`ADR-0029`, proposed `ADR-0032`): sequential mutations, AEAD resume, trace UI, and BYO MCP.\n\
             * [design/blobs.md](./design/blobs.md) — Content-verified blob and BitTorrent distribution (`srx-blob`, `ADR-0016`).\n\
             * [design/inference.md](./design/inference.md) — Local-first hybrid LLM inference (`ADR-0011`), `WeightCasStore`, and KV telemetry.\n\
             * [design/quota.md](./design/quota.md) — Subscription quota tracking (`31 d`), sticky multi-account rotation, `TrustRing` policy, and `v0.1` minimal 3-tool canvas (`ADR-0030`).\n\
             * [design/sovereignty.md](./design/sovereignty.md) — Hostile-takeover and copyright-claim defense across Sharbh, Shulni, and Prangri.\n\
             * [design/airgap.md](./design/airgap.md) — Zero-RF air-gap operation and offline transfer bundles.\n\
             * [design/proximity.md](./design/proximity.md) — Orthogonal BLE 5 proximity mesh DTN for offline sync.\n\
             * [design/swarm.md](./design/swarm.md) — Swarm command lifecycle, functional roles, and merge orchestration.\n\
             * [design/settings.md](./design/settings.md) — Cross-ADE application settings, sensible defaults, and keybindings matrix.\n\
             * [design/journeys.md](./design/journeys.md) — End-to-end developer workflow and journey analysis.\n\
             * [journeys/README.md](./journeys/README.md) — Executable developer journeys, 6-surface contracts, and SVG wireframe atlases.\n\
             * [design/portal.md](./design/portal.md) — Unified web platform design (`tantrh.github.io/sharbh`, `sharbh.dev`, `app.sharbh.dev`).\n\
             * [design/pillars.md](./design/pillars.md) — Trika `VERSION 0.0.1` public-pillars design, two-tier CSP parity, and zero-telemetry funnel.\n\
             * [design/arcade.md](./design/arcade.md) — Procedural 3D developer arcade (`srx-arcade`, `ADR-0013`).\n\
             * [design/flagship.md](./design/flagship.md) — Tier-2 Flagship Arcade (`srx-flagship`), WebGL2 PBR engine, and `assets/flagship/` airlock.\n\
             * [design/icons.md](./design/icons.md) — Clean-room `Apache-2.0` vector icon system (`srx-icons` and `srx-font`).\n\
             * [design/workbench.md](./design/workbench.md) — Native GPUI desktop workbench redesign RFC.\n\
             * [design/shell.md](./design/shell.md) — Minimal 2-zone resting shell, unconditional `srx-kit::tools` contract, and lazy out-of-process `srx-webview` supervision.\n\
             * [design/view.md](./design/view.md) — Two-phase Universal View (`srx-kit::view`, `srx-ref://`, 6 surface-native views, and 16-tab retirement).\n\
             * [design/diligence.md](./design/diligence.md) — M0 CISO discovery guide and 90-second technical angel diligence brief.\n\
             * [design/faq.md](./design/faq.md) — Enterprise security, zero-custody, licensing, and Design Partner pilot FAQ.\n\
             * [design/proof.md](./design/proof.md) — Offline 4-layer security containment proof (`srx verify drill`, `sharbh.attack-proof/v1`).\n\
             * [design/benchmarks.md](./design/benchmarks.md) — Independent open-source cross-ADE benchmark suite, neutral external repo boundary, and paper plan.\n\
             * [design/pilot.md](./design/pilot.md) — 15-minute offline CISO Design Partner pilot kit and `SOC 2` evidence crosswalk.\n\
             * [design/mesh.md](./design/mesh.md) — Decentralized distributed compute and inference mesh architecture.\n\
             * [design/identity.md](./design/identity.md) — P2P-first cryptographic identity (`SrxId`), zero-knowledge multi-surface vaults, and external OIDC/JWKS federation.\n\
             * [design/pitch.md](./design/pitch.md) — Trika pitch deck and `/investors/` structure.\n\
             * [design/sublime.md](./design/sublime.md) — `0.1.0` Sublime Text core editing parity specification.\n\
             * [design/outliner.md](./design/outliner.md) — Clean-room `v0.1.0` Logseq Outliner Core (`FF-227`–`FF-230`), peer `MainStage` view, dual-grammar parser, and multi-surface parity.\n\
             * [design/morph.md](./design/morph.md) — Core auto-detected Morphing UI (`F0`–`F4`), uncapped VRR refresh, and dual `UiCore`/`UiGlamour` leases.\n\
             * [design/voice.md](./design/voice.md) — Trika verbal identity kit (`brand/VOICE.md`), locked taglines, phonetics, and `Apache-2.0` copy rules.\n\
             * [design/t3code.md](./design/t3code.md) — `0.1.0` T3 Code parity and minimal thread-first workbench delta (seven internal tools).\n\
             * [design/zed.md](./design/zed.md) — `0.1.0` Zed Editor and Zed Delta full parity specification.\n\
             * [design/opencode.md](./design/opencode.md) — Minimal session-first OpenCode Desktop and Mobile surfaces (`0I`, `FF-179`–`FF-186`) and five isolated internal tools.\n\
             * [design/antigravity.md](./design/antigravity.md) — Minimalist high-speed Antigravity workbench, 4-tool contextual pane, and 7-surface rollout.\n\
             * [design/showcase.md](./design/showcase.md) — \"Attack vs. Contain\" live showcase (`sharbh.dev/contain/` and `srx demo`).\n\
             * [design/replay.md](./design/replay.md) — Phase 2 RFC for `srx demo --card` proof cards and isolated `/contain/replay/` DSSE receipt verification.\n\
             * [design/demo.md](./design/demo.md) — Phases 3-6 RFC for hero containment teaser, 2026 threat permalinks, live `srx demo`, Replay tamper demo, and offline HTML reports.\n\
             * [design/testing.md](./design/testing.md) — Trika TDD and real-surface UI testing standard across `sharbh`, `prangri`, and `shulni`.\n\
             * [design/workflows.md](./design/workflows.md) — Parallel agentic development workflows and merge choreography.\n\
             * [design/fix.md](./design/fix.md) — Lean unified `/fix` workflow and pure-Rust `srx-flow` issue and read-only PR pipeline across the Trika.\n\
             * [design/brand.md](./design/brand.md) — Dedicated design system specification backing `./brand/`.\n\
             * [design/font.md](./design/font.md) — Clean-room `Apache-2.0` Nerd Font suite specification (`tools/srx-font`, `ADR-0012`).\n\
             * [design/manikya.md](./design/manikya.md) — Sharbh Manikya (Ruby) brand identity, palette rules, and surface marks.\n\
             * [design/onboarding.md](./design/onboarding.md) — Trika open-source developer onboarding across `sharbh`, `prangri`, and `shulni`.\n\
             * [design/reference.md](./design/reference.md) — Source-verified reference and task documentation design.\n\
             * [design/reliability.md](./design/reliability.md) — Cross-surface UI reliability, bounded widgets, and `gpui_app.rs` split.\n\
             * [design/rings.md](./design/rings.md) — Sharbh five-layer ADE architecture and lean `v0.1.0` cut.\n\
             * [design/linkedin.md](./design/linkedin.md) — Tantrh LinkedIn presence across Sharbh Vyuha (4 feeds, 8 entities, federated per-repo assets).\n\
             * [design/vyuha.md](./design/vyuha.md) — Eight-repository `Sharbh Vyuha` consolidation design (`sharbh`, `shulni`, `prangri`, `mandrh`, `hub`, `catalog`, `gateway`, `.github`).\n\
             * [design/roam.md](./design/roam.md) — Pi Roam multiplayer workspace parity across Places, Things, RBAC, Chat Mode, Canvas, Widgets, and A2A.\n\
             * [brand/DESIGN.md](./brand/DESIGN.md) — Visual design system, OKLCH themes, typography, and Safety Capsule rules.\n\
             * [brand/ICONOGRAPHY.md](./brand/ICONOGRAPHY.md) — Brand rules, color tokens, first-party `Apache-2.0` vector IR icons, and TUI glyph fallbacks.\n\
             * [brand/VOICE.md](./brand/VOICE.md) — Verbal Identity Kit, locked surface copy, pronunciation, and Apache-2.0 copy guardrails.\n\
             * [brand/fonts/README.md](./brand/fonts/README.md) — Clean-room `Apache-2.0` Sharbh Nerd Font suite (14 Normal, Mono, and Symbols variants).\n\
             * [scripts/README.md](./scripts/README.md) — pure-Rust `cargo xtask` automation and cross-platform packager ({scnt} manifests/tools, dry-run ready ahead of `v0.1.0`).",
            p_count = facts.principles.len(),
            total_d = d.total,
            sup = d.supersede,
            fnd = d.foundation,
            intp = d.interop,
            dis = d.disqualified,
            fdoc = facts.feature_doc_count,
            fsub = facts.subsystem_spec_count,
            papers = facts.paper_count,
            briefs = facts.topic_brief_count,
            scnt = facts.scripts.len(),
        ),
        "contributing_start" => format!(
            "* [AGENTS.md](./AGENTS.md) for license boundaries, verdict tiers, naming, and writing standards.\n\
             * [principles/README.md](./principles/README.md) for all {p_count} normative core principles and conflict precedence.\n\
             * [README.md](./README.md) for project overview, `v0.1.0` workflow, and links to all {adr_prose_label}.\n\
             * [dossiers/README.md](./dossiers/README.md) for all {total_d} cataloged tool dossiers.\n\
             * [specs/README.md](./specs/README.md) for all {specs} normative crate specifications ({total_r} planned crates).\n\
             * [features/matrix.md](./features/matrix.md) for cross-ADE capabilities and subsystem owners.",
            p_count = facts.principles.len(),
            total_d = d.total,
            specs = facts.spec_count,
            total_r = r.total,
        ),
        "support_docs" => format!(
            "* **Project overview (`{v}`):** [README.md](./README.md)\n\
             * **Core principles ({p_count} principles):** [principles/README.md](./principles/README.md)\n\
             * **Release roadmap ({total_r} crates):** [design/roadmap.md](./design/roadmap.md)\n\
             * **Master system architecture:** [design/architecture.md](./design/architecture.md)\n\
             * **Normative crate specs ({specs} specs):** [specs/README.md](./specs/README.md)\n\
             * **Feature matrix and specs ({fdoc} docs):** [features/README.md](./features/README.md) and [features/matrix.md](./features/matrix.md)\n\
             * **Architecture decisions ({adr_count} ADRs):** [adr/README.md](./adr/README.md)\n\
             * **Landscape matrix and glossary:** [design/landscape.md](./design/landscape.md)\n\
             * **Concept brief:** [design/sharbh.md](./design/sharbh.md)\n\
             * **Go-to-Market (GTM) strategy:** [design/gtm.md](./design/gtm.md)\n\
             * **Business model and commercial boundary:** [design/business.md](./design/business.md)\n\
             * **Community merchandise store (`sharbh.shop`):** [design/shop.md](./design/shop.md)\n\
             * **Trika enterprise architecture:** [design/enterprise.md](./design/enterprise.md)\n\
             * **Venture readiness and proof gates:** [design/venture.md](./design/venture.md)\n\
             * **Unified narrative and messaging:** [design/narrative.md](./design/narrative.md)\n\
             * **Dedicated platforms (`Sharbh Hub` and `Sharbh Gateway`):** [design/platforms.md](./design/platforms.md)\n\
             * **Federated marketplace:** [design/marketplace.md](./design/marketplace.md)\n\
             * **Unified plugin ecosystem (`ADR-0015`):** [design/plugins.md](./design/plugins.md)\n\
             * **Programmatic Tool Calling (Code Mode):** [design/ptc.md](./design/ptc.md)\n\
             * **Code Mode `v0.2.0` extensions:** [design/codemode.md](./design/codemode.md)\n\
             * **Content-verified blobs (`ADR-0016`):** [design/blobs.md](./design/blobs.md)\n\
             * **Local-first hybrid inference (`ADR-0011`):** [design/inference.md](./design/inference.md)\n\
             * **Subscription quota and multi-account rotation (`ADR-0030`):** [design/quota.md](./design/quota.md)\n\
             * **Sovereignty and clean-room defense:** [design/sovereignty.md](./design/sovereignty.md)\n\
             * **Zero-RF air-gap bundles:** [design/airgap.md](./design/airgap.md)\n\
             * **BLE 5 proximity mesh:** [design/proximity.md](./design/proximity.md)\n\
             * **Swarm lifecycle and roles:** [design/swarm.md](./design/swarm.md)\n\
             * **Settings and keybindings matrix:** [design/settings.md](./design/settings.md)\n\
             * **Developer workflows and journeys:** [design/journeys.md](./design/journeys.md)\n\
             * **Executable journeys and wireframes:** [journeys/README.md](./journeys/README.md)\n\
             * **Web platform design:** [design/portal.md](./design/portal.md)\n\
             * **Trika public pillars:** [design/pillars.md](./design/pillars.md)\n\
             * **Procedural 3D arcade (`srx-arcade`):** [design/arcade.md](./design/arcade.md)\n\
             * **Tier-2 Flagship Arcade (`srx-flagship`):** [design/flagship.md](./design/flagship.md)\n\
             * **Apache-2.0 icon system (`srx-icons`):** [design/icons.md](./design/icons.md)\n\
             * **GPUI desktop workbench RFC:** [design/workbench.md](./design/workbench.md)\n\
             * **Minimal 2-zone shell and unified tools:** [design/shell.md](./design/shell.md)\n\
             * **Two-phase Universal View (`srx-kit::view`):** [design/view.md](./design/view.md)\n\
             * **M0 CISO and angel diligence brief:** [design/diligence.md](./design/diligence.md)\n\
             * **Enterprise security and pilot FAQ:** [design/faq.md](./design/faq.md)\n\
             * **Offline 4-layer containment proof:** [design/proof.md](./design/proof.md)\n\
             * **Cross-ADE benchmark suite design:** [design/benchmarks.md](./design/benchmarks.md)\n\
             * **15-minute CISO pilot kit:** [design/pilot.md](./design/pilot.md)\n\
             * **Distributed compute and inference mesh:** [design/mesh.md](./design/mesh.md)\n\
             * **Cryptographic identity and zero-knowledge sync:** [design/identity.md](./design/identity.md)\n\
             * **Trika pitch deck specification:** [design/pitch.md](./design/pitch.md)\n\
             * **Sublime Text core editing parity:** [design/sublime.md](./design/sublime.md)\n\
             * **Clean-room Logseq Outliner Core (`FF-227`–`FF-230`):** [design/outliner.md](./design/outliner.md)\n\
             * **Auto-detected Morphing UI (`F0`–`F4`):** [design/morph.md](./design/morph.md)\n\
             * **Trika verbal identity kit (`brand/VOICE.md`):** [design/voice.md](./design/voice.md)\n\
             * **T3 Code parity and minimal workbench:** [design/t3code.md](./design/t3code.md)\n\
             * **Zed Editor and Zed Delta full parity:** [design/zed.md](./design/zed.md)\n\
             * **Minimal OpenCode Desktop and Mobile surfaces:** [design/opencode.md](./design/opencode.md)\n\
             * **Minimalist Antigravity workbench and 4-tool pane:** [design/antigravity.md](./design/antigravity.md)\n\
             * **\"Attack vs. Contain\" live showcase:** [design/showcase.md](./design/showcase.md)\n\
             * **Containment receipt replay RFC (Phase 2):** [design/replay.md](./design/replay.md)\n\
             * **Containment demo and proof funnel RFC (Phases 3-6):** [design/demo.md](./design/demo.md)\n\
             * **Trika TDD and real-surface UI testing:** [design/testing.md](./design/testing.md)\n\
             * **Parallel agentic workflows:** [design/workflows.md](./design/workflows.md)\n\
             * **Unified `/fix` workflow and issue/PR pipeline:** [design/fix.md](./design/fix.md)\n\
             * **Dedicated design system spec:** [design/brand.md](./design/brand.md)\n\
             * **Clean-room Nerd Font suite (`ADR-0012`):** [design/font.md](./design/font.md)\n\
             * **Manikya (Ruby) brand identity:** [design/manikya.md](./design/manikya.md)\n\
             * **Trika developer onboarding:** [design/onboarding.md](./design/onboarding.md)\n\
             * **Source-verified reference docs:** [design/reference.md](./design/reference.md)\n\
             * **Cross-surface UI reliability:** [design/reliability.md](./design/reliability.md)\n\
             * **Five-layer ADE architecture:** [design/rings.md](./design/rings.md)\n\
             * **Tantrh LinkedIn presence:** [design/linkedin.md](./design/linkedin.md)\n\
             * **Eight-repo Vyuha consolidation:** [design/vyuha.md](./design/vyuha.md)\n\
             * **Pi Roam multiplayer workspace parity:** [design/roam.md](./design/roam.md)\n\
             * **Visual design system:** [brand/DESIGN.md](./brand/DESIGN.md)\n\
             * **Brand and UI iconography:** [brand/ICONOGRAPHY.md](./brand/ICONOGRAPHY.md)\n\
             * **Verbal identity kit:** [brand/VOICE.md](./brand/VOICE.md)\n\
             * **Clean-room Nerd Font suite (`brand/fonts/`):** [brand/fonts/README.md](./brand/fonts/README.md)\n\
             * **Dossier catalog ({total_d} tools):** [dossiers/README.md](./dossiers/README.md)\n\
             * **Research literature ({papers} papers):** [research/README.md](./research/README.md)",
            p_count = facts.principles.len(),
            total_r = r.total,
            specs = facts.spec_count,
            fdoc = facts.feature_doc_count,
            total_d = d.total,
            papers = facts.paper_count,
        ),
        "security_versions" => format!(
            "Sharbh is at version `{v}`. Security reports apply to `{v}`, `main`, and active architecture specifications.\n\n\
             | Version | Supported |\n\
             | :--- | :--- |\n\
             | `main` (`{v}`) | Yes |"
        ),
        "governance_status" => format!(
            "Sharbh operates under a lead maintainer model at version `{v}` (`{ws_count}` workspace crate(s); `{total_r}` planned crates). As runtime crates mature, governance expands into a Core Maintainers team.",
            total_r = r.total,
        ),
        "design_index_stats" => format!(
            "* **Total Tool Dossiers:** {total_d} (7 manual source-level audits + {track_d} track dossiers)\n\
             * **Verdict Breakdown:** `Supersede`: {sup} | `Foundation`: {fnd} | `Interop`: {intp} | `Disqualified`: {dis}\n\
             * **Roadmap Partition:** `{part}` crates (`v0.1.0` through `v1.0.0`)\n\
             * **Core Artifacts:** {p_count} principles | {specs} crate specs | {adr_count} ADRs | {fdoc} feature docs ({fsub} subsystem) | {papers} papers",
            total_d = d.total,
            track_d = d.total.saturating_sub(7),
            sup = d.supersede,
            fnd = d.foundation,
            intp = d.interop,
            dis = d.disqualified,
            part = r.partition_label(),
            p_count = facts.principles.len(),
            specs = facts.spec_count,
            fdoc = facts.feature_doc_count,
            fsub = facts.subsystem_spec_count,
            papers = facts.paper_count,
        ),
        "agent_doors_summary" => {
            let mut out = format!(
                "`{}` front-door command templates (`.agents/doors/*.md`):\n\n| Door | Description |\n| :--- | :--- |\n",
                facts.doors.len()
            );
            for door in &facts.doors {
                out.push_str(&format!("| `/{}` | {} |\n", door.stem, door.description));
            }
            out.trim_end().to_owned()
        }
        "adr_index_summary" => {
            let summary_header = if proposed_adrs > 0 {
                format!(
                    "* **Records:** {adr_count} ({accepted_adrs} Accepted, {proposed_adrs} Proposed) | **Version:** `{v}`"
                )
            } else {
                format!("* **Accepted Records:** {accepted_adrs} | **Version:** `{v}`")
            };
            let mut rows = format!(
                "{summary_header}\n\n\
                 | ID | Title | Status | Scope |\n\
                 | :--- | :--- | :--- | :--- |"
            );
            for adr in &facts.adrs {
                let scope = if adr.scope.is_empty() {
                    "—".to_owned()
                } else {
                    adr.scope.clone()
                };
                rows.push_str(&format!(
                    "\n| [{}](./{}) | {} | **{}** | {} |",
                    adr.id, adr.filename, adr.title, adr.status, scope
                ));
            }
            rows
        }
        "readme_adr_drawer" => {
            let drawer_title = if proposed_adrs > 0 {
                format!(
                    "Architecture Decisions ({adr_count} ADRs: {accepted_adrs} Accepted, {proposed_adrs} Proposed)"
                )
            } else {
                format!("Accepted Architecture Decisions ({adr_count} ADRs)")
            };
            let mut out = format!(
                "<details>\n\
                 <summary><strong>{drawer_title}</strong></summary>\n\n\
                 Each external library sits behind a first-party Sharbh trait in [adr/README.md](./adr/README.md):\n\n\
                 | ADR | Title | Scope |\n\
                 | :--- | :--- | :--- |"
            );
            for adr in &facts.adrs {
                let scope = if adr.scope.is_empty() {
                    "—".to_owned()
                } else {
                    adr.scope.clone()
                };
                out.push_str(&format!(
                    "\n| [{}](./adr/{}) | {} | {} |",
                    adr.id, adr.filename, adr.title, scope
                ));
            }
            out.push_str("\n\n</details>");
            out
        }
        "readme_docs_table" => {
            let p_count = facts.principles.len();
            let part = r.partition_label();
            format!(
                "| Doc | Contents |\n\
                 | :--- | :--- |\n\
                 | [principles/README.md](./principles/README.md) | {p_count} normative core principles (`P-01`–`P-{p_count:02}`), Rank 1–4 precedence, and literature backing. |\n\
                 | [design/roadmap.md](./design/roadmap.md) | `v0.1.0`–`v1.0.0` crate partition (`{part}`), exit gates, and pre-kickoff freeze checklist. |\n\
                 | [specs/README.md](./specs/README.md) | {specs} normative Rust crate specifications, workspace DAG, and config map. |\n\
                 | [design/architecture.md](./design/architecture.md) | Master system architecture, CUJs, alternatives, NFRs, and file-by-file plan. |\n\
                 | [features/matrix.md](./features/matrix.md) | Cross-ADE feature matrix, token-overhead matrix, and auth-rotation matrix. |\n\
                 | [adr/README.md](./adr/README.md) | {adr_full_label} and exit triggers. |\n\
                 | [AGENTS.md](./AGENTS.md) | Clean-room rules, license allowlist, Mermaid standard, and ASD-STE100 rules. |",
                specs = facts.spec_count,
            )
        }
        "principles_index_summary" => {
            let p_count = facts.principles.len();
            let mut rows = format!(
                "* **Normative Principles:** {p_count} | **Version:** `{v}`\n\n\
                 | ID | Title | Precedence | Status | Scope |\n\
                 | :--- | :--- | :--- | :--- | :--- |"
            );
            for principle in &facts.principles {
                let precedence = if principle.precedence.is_empty() {
                    "—".to_owned()
                } else {
                    principle.precedence.clone()
                };
                let scope = if principle.scope.is_empty() {
                    "—".to_owned()
                } else {
                    principle.scope.clone()
                };
                rows.push_str(&format!(
                    "\n| [{}](./{}) | {} | {} | **{}** | {} |",
                    principle.id,
                    principle.filename,
                    principle.title,
                    precedence,
                    principle.status,
                    scope
                ));
            }
            rows
        }
        "specs_index_summary" => format!(
            "* **Version:** `{v}` | **Normative Specs:** {specs} | **Planned Crates:** `{total_r}` (`{part}`) | **Workspace Members:** {ws_count}",
            specs = facts.spec_count,
            total_r = r.total,
            part = r.partition_label(),
        ),
        "features_index_summary" => format!(
            "* **Version:** `{v}` | **Feature Docs:** {fdoc} (`{fsub}` subsystem specs, `matrix.md`, `freeze.md`, `unified.md`, `wishlist.md`) | **Planned Crates:** `{total_r}` (`{part}`)",
            fdoc = facts.feature_doc_count,
            fsub = facts.subsystem_spec_count,
            total_r = r.total,
            part = r.partition_label(),
        ),
        "research_index_summary" => format!(
            "* **Version:** `{v}` | **Verified Papers:** {papers} | **Domain Briefs:** {briefs}",
            papers = facts.paper_count,
            briefs = facts.topic_brief_count,
        ),
        "scripts_index_summary" => format!(
            "* **Version:** `{v}` | **Pure-Rust Tooling and Manifests:** {scnt} (`{list}`)",
            scnt = facts.scripts.len(),
            list = facts.scripts.join("`, `"),
        ),
        "brand_palette_table" => facts
            .tokens
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .map(|t| t.render_palette_table())?,
        "brand_families_table" => facts
            .tokens
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .map(|t| t.render_families_table())?,
        "brand_themes_table" => facts
            .tokens
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .map(|t| t.render_themes_table())?,
        "brand_fonts_table" => facts
            .tokens
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .map(|t| t.render_fonts_table())?,
        "readme_pitch" => {
            let rel = facts.pitch_release.as_ref()?;
            let tag = sanitize_url_segment(&rel.tag)?;
            let poster = sanitize_url_segment(&rel.poster_png)?;
            let mp4 = sanitize_url_segment(&rel.video_mp4)?;
            let m4a = sanitize_url_segment(&rel.audio_m4a)?;
            let opus = sanitize_url_segment(&rel.audio_opus)?;
            let vtt = sanitize_url_segment(&rel.captions_vtt)?;
            let pptx = sanitize_url_segment(&rel.pptx_file)?;
            let pdf = sanitize_url_segment(&rel.pdf_file)?;
            let dl_base = format!("https://github.com/Tantrh/sharbh/releases/download/{tag}");
            let media_base = "https://sharbh.dev/assets/pitch/media";
            let prov = escape_html_inline(
                rel.narration_source
                    .as_deref()
                    .unwrap_or("Local neural narration"),
            );
            let digest12 = &rel.sha256sums_digest[..rel.sha256sums_digest.len().min(12)];
            let mut gallery = String::new();
            for i in 1..=10 {
                gallery.push_str(&format!(
                    "<p align=\"center\"><picture><source media=\"(prefers-color-scheme: light)\" srcset=\"./pitch/assets/slide-{i:02}-light.svg\" /><img alt=\"Slide {i:02} of 10\" src=\"./pitch/assets/slide-{i:02}.svg\" width=\"720\" /></picture></p>\n"
                ));
            }
            let media_block = match rel
                .github_video_url
                .as_deref()
                .map(str::trim)
                .filter(|u| is_safe_github_attachment_url(u))
            {
                Some(video_url) => video_url.to_owned(),
                None => format!(
                    "<p align=\"center\">\n\
                     \x20 <a href=\"https://sharbh.dev/investors/#walkthrough\">\n\
                     \x20   <img alt=\"Sharbh Trika narrated 1080p presentation walkthrough cover — click to play video and audio at sharbh.dev/investors/#walkthrough\" src=\"{media_base}/{poster}\" width=\"720\" />\n\
                     \x20 </a>\n\
                     </p>",
                ),
            };
            format!(
                "* **Presentation video, audio, and thesis deck (informational only):** Pre-revenue and pre-incorporation at `{v}`. Signed release [`{tag}`](https://github.com/Tantrh/sharbh/releases/tag/{tag}) (`SHA256SUMS` digest `{digest12}`) · Audio provenance: {prov}.\n\n\
                 {media_block}\n\n\
                 <p align=\"center\">\n\
                 \x20 <a href=\"{media_base}/{mp4}\"><strong>Watch 1080p Video (.mp4)</strong></a> &middot;\n\
                 \x20 <a href=\"{media_base}/{m4a}\">Listen Audio (.m4a)</a> &middot;\n\
                 \x20 <a href=\"{media_base}/{opus}\">Listen Audio (.opus)</a> &middot;\n\
                 \x20 <a href=\"{media_base}/{vtt}\">Captions (.vtt)</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/{pptx}\">PowerPoint (.pptx)</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/{pdf}\">Tagged PDF (.pdf)</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/SHA256SUMS\">SHA256SUMS</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/SHA256SUMS.sig\">SHA256SUMS.sig</a> &middot;\n\
                 \x20 <a href=\"https://sharbh.dev/investors/\">Interactive Web Deck</a>\n\
                 </p>\n\n\
                 <details>\n\
                 <summary><strong>Preview all 10 slides (Register A SVGs)</strong></summary>\n\n\
                 {gallery}\n\
                 </details>",
            )
        }
        "pitch_readme_media" => {
            let rel = facts.pitch_release.as_ref()?;
            let dl_base = format!(
                "https://github.com/Tantrh/sharbh/releases/download/{}",
                rel.tag
            );
            let media_base = "https://sharbh.dev/assets/pitch/media";
            let prov = rel
                .narration_source
                .as_deref()
                .unwrap_or("Local neural narration");
            let digest12 = &rel.sha256sums_digest[..rel.sha256sums_digest.len().min(12)];
            let slide_alts = [
                "Slide 01: Vision — One local-first Rust workspace for isolated code agents",
                "Slide 02: Problem — Fragmented agent stacks leak secrets, memory, and trust",
                "Slide 03: Architecture — Single-hop Cedar gate, OS sandbox, and credential proxy",
                "Slide 04: Verification — Deterministic checks and blind holdout tests stop false passes",
                "Slide 05: Performance Targets — Microkernel budgets replace heavy browser runtimes",
                "Slide 06: Current Evidence — Live srx scan, srx wrap, and srx demo offline proofs",
                "Slide 07: Commercial Model — Open Apache-2.0 runtime plus self-hosted enterprise bundles",
                "Slide 08: Go-to-Market — Audit with srx scan, confine with srx wrap, and prove with srx demo",
                "Slide 09: Milestones — Evidence-gated checkpoints before expansion",
                "Slide 10: Sharbh Labs — 90/10 priority with stop-loss gates for Prangri and Shulni",
            ];
            let mut gallery = String::new();
            for (idx, alt) in slide_alts.iter().enumerate() {
                let i = idx + 1;
                gallery.push_str(&format!(
                    "<p align=\"center\"><picture><source media=\"(prefers-color-scheme: light)\" srcset=\"./assets/slide-{i:02}-light.svg\" /><img alt=\"{alt}\" src=\"./assets/slide-{i:02}.svg\" width=\"720\" /></picture></p>\n"
                ));
            }
            let media_block = match rel
                .github_video_url
                .as_deref()
                .map(str::trim)
                .filter(|u| u.starts_with("https://github.com/user-attachments/assets/"))
            {
                Some(video_url) => video_url.to_owned(),
                None => format!(
                    "<p align=\"center\">\n\
                     \x20 <a href=\"https://sharbh.dev/investors/#walkthrough\">\n\
                     \x20   <img alt=\"Sharbh Trika narrated 1080p presentation walkthrough cover — click to play video and audio at sharbh.dev/investors/#walkthrough\" src=\"{media_base}/{poster}\" width=\"720\" />\n\
                     \x20 </a>\n\
                     </p>",
                    poster = rel.poster_png,
                ),
            };
            format!(
                "Download the signed `.pptx`, `.pdf`, `.mp4`, `.m4a`, `.opus`, `.vtt`, and checksum assets from [`{tag}`](https://github.com/Tantrh/sharbh/releases/tag/{tag}) (`SHA256SUMS` digest `{digest12}`). Audio provenance: {prov}.\n\n\
                 {media_block}\n\n\
                 <p align=\"center\">\n\
                 \x20 <a href=\"{media_base}/{mp4}\"><strong>Watch 1080p Video (.mp4)</strong></a> &middot;\n\
                 \x20 <a href=\"{media_base}/{m4a}\">Listen Audio (.m4a)</a> &middot;\n\
                 \x20 <a href=\"{media_base}/{opus}\">Listen Audio (.opus)</a> &middot;\n\
                 \x20 <a href=\"{media_base}/{vtt}\">Captions (.vtt)</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/{pptx}\">PowerPoint (.pptx)</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/{pdf}\">Tagged PDF (.pdf)</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/SHA256SUMS\">SHA256SUMS</a> &middot;\n\
                 \x20 <a href=\"{dl_base}/SHA256SUMS.sig\">SHA256SUMS.sig</a> &middot;\n\
                 \x20 <a href=\"https://sharbh.dev/investors/\">Interactive Web Deck</a>\n\
                 </p>\n\n\
                 ### Slide Gallery (Adaptive Light & Dark SVGs)\n\n\
                 {gallery}",
                tag = rel.tag,
                mp4 = rel.video_mp4,
                m4a = rel.audio_m4a,
                opus = rel.audio_opus,
                vtt = rel.captions_vtt,
                pptx = rel.pptx_file,
                pdf = rel.pdf_file,
            )
        }
        _ => return None,
    };

    Some(out)
}

fn is_safe_github_attachment_url(url: &str) -> bool {
    const PREFIX: &str = "https://github.com/user-attachments/assets/";
    let Some(rest) = url.strip_prefix(PREFIX) else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 256
        && !rest.contains("..")
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn sanitize_url_segment(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return None;
    }
    Some(trimmed)
}

fn escape_html_inline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Strip a leading line-1 `--- ... ---` YAML front-matter block.
/// Returns `(skipped_line_count, body_slice)`.
pub(crate) fn strip_frontmatter(text: &str) -> (usize, &str) {
    let mut lines = text.split_inclusive('\n');
    let Some(first) = lines.next() else {
        return (0, text);
    };
    let first_clean = first.strip_prefix('\u{FEFF}').unwrap_or(first);
    if first_clean.trim_end_matches(['\r', '\n']) != "---" {
        return (0, text);
    }
    let mut offset = first.len();
    let mut skipped = 1usize;
    for line in lines {
        offset += line.len();
        skipped += 1;
        if line.trim_end_matches(['\r', '\n']) == "---" {
            return (skipped, &text[offset..]);
        }
    }
    (0, text)
}

pub fn sync_design_frontmatter(text: &str, facts: &RepoFacts) -> (String, bool) {
    let Some(Ok(tokens)) = facts.tokens.as_ref() else {
        return (text.to_owned(), false);
    };
    let expected_fm = tokens.render_design_frontmatter(&facts.version);
    let (skipped, body) = strip_frontmatter(text);
    if skipped == 0 {
        let updated = format!("{expected_fm}\n\n{text}");
        return (updated, true);
    }
    let current_fm = text[..text.len() - body.len()].trim_end_matches(['\r', '\n']);
    if current_fm == expected_fm {
        return (text.to_owned(), false);
    }
    let updated = format!("{expected_fm}\n{body}");
    (updated, true)
}

pub fn sync_text(text: &str, facts: &RepoFacts) -> Result<(String, bool), String> {
    sync_text_with_options(text, facts, true)
}

pub fn sync_text_with_options(
    text: &str,
    facts: &RepoFacts,
    sync_header: bool,
) -> Result<(String, bool), String> {
    let (_skipped, body) = strip_frontmatter(text);
    let prefix = &text[..text.len() - body.len()];
    let mut out = String::with_capacity(text.len());
    out.push_str(prefix);
    let mut changed = false;
    let lines: Vec<&str> = body.split('\n').collect();
    let mut in_fence = false;
    let mut fence_marker = String::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            out.push_str(line);
            if i + 1 < lines.len() {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        // Keep standardized header Version line aligned with root VERSION on governed docs only.
        if sync_header
            && i < 20
            && let Some(updated) = sync_header_version(line, &facts.version)
        {
            if updated != line {
                changed = true;
            }
            out.push_str(&updated);
            if i + 1 < lines.len() {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if let Some(orphan_id) = parse_marker_id(trimmed, SYNC_END_PREFIX) {
            return Err(format!("orphan sync end marker without start: {orphan_id}"));
        }

        if let Some(id) = parse_marker_id(trimmed, SYNC_START_PREFIX) {
            let end_marker = format!("{SYNC_END_PREFIX}{id} -->");
            let Some(rendered) = render_block(&id, facts) else {
                return Err(format!("unknown sync block id: {id}"));
            };
            out.push_str(line);
            out.push('\n');

            let mut j = i + 1;
            let mut existing = Vec::new();
            let mut found_end = false;
            while j < lines.len() {
                let candidate = lines[j].trim();
                if candidate == end_marker {
                    found_end = true;
                    break;
                }
                if let Some(nested) = parse_marker_id(candidate, SYNC_START_PREFIX) {
                    return Err(format!(
                        "nested sync start marker `{nested}` inside unclosed block `{id}`"
                    ));
                }
                if let Some(other_end) = parse_marker_id(candidate, SYNC_END_PREFIX) {
                    return Err(format!(
                        "mismatched sync end marker `{other_end}` inside block `{id}`"
                    ));
                }
                existing.push(lines[j].strip_suffix('\r').unwrap_or(lines[j]));
                j += 1;
            }
            if !found_end {
                return Err(format!("unclosed sync block: {id}"));
            }

            let existing_joined = existing.join("\n");
            if existing_joined != rendered {
                changed = true;
            }
            out.push_str(&rendered);
            out.push('\n');
            out.push_str(lines[j]);
            if j + 1 < lines.len() {
                out.push('\n');
            }
            i = j + 1;
            continue;
        }

        out.push_str(line);
        if i + 1 < lines.len() {
            out.push('\n');
        }
        i += 1;
    }

    Ok((out, changed))
}

fn sync_header_version(line: &str, version: &str) -> Option<String> {
    let prefix = "* **Version:** `";
    if let Some(after) = line.strip_prefix(prefix)
        && let Some(end) = after.find('`')
    {
        let tail = &after[end + 1..];
        return Some(format!("{prefix}{version}`{tail}"));
    }
    None
}

pub fn parse_marker_id(trimmed: &str, prefix: &str) -> Option<String> {
    let rest = trimmed.strip_prefix(prefix)?;
    let id = rest.strip_suffix("-->")?.trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_owned())
    }
}

pub(crate) fn update_fence(line: &str, in_fence: &mut bool, marker: &mut String) -> bool {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 || line.as_bytes().get(leading_spaces) == Some(&b'\t') {
        return false;
    }
    let trimmed = &line[leading_spaces..];
    for ch in ['`', '~'] {
        let count = trimmed.chars().take_while(|&c| c == ch).count();
        if count >= 3 {
            let rest = &trimmed[count..];
            if !*in_fence {
                if ch == '`' && rest.contains('`') {
                    return false;
                }
                *in_fence = true;
                *marker = std::iter::repeat_n(ch, count).collect();
                return true;
            } else if marker.starts_with(ch) && count >= marker.len() && rest.trim().is_empty() {
                *in_fence = false;
                marker.clear();
                return true;
            }
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{DossierStats, PitchReleaseFacts, RoadmapStats};

    fn sample_facts() -> RepoFacts {
        RepoFacts {
            version: "0.1.0".to_owned(),
            workspace_members: vec!["srx-docgen".to_owned()],
            dossiers: DossierStats {
                total: 10,
                supersede: 5,
                foundation: 2,
                interop: 2,
                disqualified: 1,
                missing_verdict_paths: Vec::new(),
            },
            roadmap: RoadmapStats {
                v010: 10,
                v020: 5,
                v030: 5,
                v040: 5,
                total: 25,
                self_host_checkpoint: 10,
            },
            spec_count: 10,
            adrs: Vec::new(),
            principles: Vec::new(),
            doors: Vec::new(),
            feature_doc_count: 5,
            subsystem_spec_count: 1,
            paper_count: 10,
            topic_brief_count: 2,
            scripts: Vec::new(),
            tokens: None,
            narrative: None,
            pitch_release: None,
        }
    }

    #[test]
    fn rejects_orphan_nested_and_mismatched_sync_markers() {
        let facts = sample_facts();
        assert!(sync_text("<!-- srx:sync:end:security_versions -->\n", &facts).is_err());
        let nested = "<!-- srx:sync:start:security_versions -->\n\
                      <!-- srx:sync:start:governance_status -->\n\
                      <!-- srx:sync:end:security_versions -->\n";
        assert!(sync_text(nested, &facts).is_err());
        let mismatched = "<!-- srx:sync:start:security_versions -->\n\
                          <!-- srx:sync:end:governance_status -->\n";
        assert!(sync_text(mismatched, &facts).is_err());
    }

    #[test]
    fn four_space_indented_backticks_do_not_toggle_fence() {
        let mut in_fence = false;
        let mut marker = String::new();
        assert!(!update_fence("    ```rust", &mut in_fence, &mut marker));
        assert!(!in_fence);
        assert!(update_fence("   ```rust", &mut in_fence, &mut marker));
        assert!(in_fence);
    }

    #[test]
    fn strip_frontmatter_handles_utf8_bom() {
        let doc = "\u{FEFF}---\ntitle: Test\n---\nBody\n";
        let (skipped, body) = strip_frontmatter(doc);
        assert_eq!(skipped, 3);
        assert_eq!(body, "Body\n");
    }

    #[test]
    fn readme_pitch_rejects_injected_urls_and_escapes_provenance() {
        let mut facts = sample_facts();
        facts.pitch_release = Some(PitchReleaseFacts {
            tag: "v0.1.0".to_owned(),
            sha256sums_digest: "abc".to_owned(),
            pptx_file: "deck.pptx".to_owned(),
            pdf_file: "deck.pdf".to_owned(),
            narration_source: Some("Local <script>alert(1)</script>".to_owned()),
            video_mp4: "pitch.mp4".to_owned(),
            audio_m4a: "pitch.m4a".to_owned(),
            audio_opus: "pitch.opus".to_owned(),
            captions_vtt: "pitch.vtt".to_owned(),
            poster_png: "poster.png".to_owned(),
            github_video_url: Some(
                "https://github.com/user-attachments/assets/abc\"><img src=x>".to_owned(),
            ),
        });
        let rendered = render_block("readme_pitch", &facts);
        assert!(rendered.is_some_and(|s| {
            !s.contains("<script>")
                && s.contains("&lt;script&gt;")
                && !s.contains("<img src=x>")
                && s.contains("poster.png")
        }));

        if let Some(rel) = facts.pitch_release.as_mut() {
            rel.tag = "../evil".to_owned();
        }
        assert!(render_block("readme_pitch", &facts).is_none());
    }
}
