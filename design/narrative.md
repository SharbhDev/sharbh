# Sharbh Trika Narrative Architecture

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-23
* **Version:** `0.0.1`
* **Status:** Active
* **Snapshot:** `origin/main` at `2955f994`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Concept Brief](./sharbh.md) | [GTM Strategy](./gtm.md) | [Business Model](./business.md) | [Venture Readiness](./venture.md) | [Pitch Deck](./pitch.md) | [Verbal Identity Kit](./voice.md) | [Dedicated Platforms](./platforms.md) | [Web Platform](./portal.md) | [Sovereignty](./sovereignty.md) | [Two-Track Pointer](./shulini.md) | [GUI Pointer](./gui.md) | [Brand System](../brand/DESIGN.md) | [Brand Voice](../brand/VOICE.md) | [Iconography](../brand/ICONOGRAPHY.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0019](../adr/0019-licensing.md) | [Workspace Rules](../AGENTS.md)

<!-- srx:sync:start:design_index_stats -->
* **Total Tool Dossiers:** 1274 (7 manual source-level audits + 1267 track dossiers)
* **Verdict Breakdown:** `Supersede`: 287 | `Foundation`: 67 | `Interop`: 778 | `Disqualified`: 142
* **Roadmap Partition:** `21 + 8 + 5 + 10 = 44` crates (`v0.1.0` through `v1.0.0`)
* **Core Artifacts:** 15 principles | 10 crate specs | 57 ADRs | 38 feature docs (34 subsystem) | 668 papers
<!-- srx:sync:end:design_index_stats -->

> [!NOTE]
> **Release status (`VERSION 0.0.1`):** All runtime memory, token, and cold-start figures stay `Target Budget (Unmeasured)` until milestone tests pass. CLI figures move to Measured at `M1` (`0.0.x` pilot); desktop figures move to Measured at `M2` (`v0.1.0`). See [Venture Readiness](./venture.md) for gate definitions.

---

## Overview

This document defines narrative architecture for the four-pillar **Sharbh Vyuha** (`VYOO-hah`): **Sharbh** (`sr` / `srx`, Act-1 core), **Shulni** (`sn` / `.sn`, systems language), **Prangri** (`pn`, UI toolkit), and **Mandrh** (`mn`, capability-isolated Agentic OS substrate per [ADR-0033](../adr/0033-mandrh.md)). It owns four areas that do not overlap with [design/voice.md](./voice.md): the `90/10` stop-loss arc, Eight Flight Rules, four-audience `/learn/` ladder, and visual register rules.

Sharbh itself follows the five monotonic layers and lean `v0.1.0` `CUJ 1` cut documented in [design/rings.md](./rings.md): CoW worktrees, secret-injecting `srx-proxy`, deterministic checks, and sub-`50 ms` steers. `Mandrh` keeps a strict one-way `mandrh -> sharbh` dependency rule and owns `Padmaraga` + `Sphatika` (`345°` Alpenglow Rose) in Zone-2 taxonomy while Zone-1 front doors stay plain English.

Locked taglines, phonetics (`SHAHRB`, `SHOOL-nee`, `PRAHN-gree`, `MAHN-dr`), `Apache-2.0` license text, social character limits, and copy atoms live in [design/voice.md](./voice.md) ([brand/VOICE.md](../brand/VOICE.md)). All four Vyuha repositories use sole `Apache-2.0` per [ADR-0019](../adr/0019-licensing.md) and [ADR-0033](../adr/0033-mandrh.md). Shulni's core runtime library (`sn-base`) adds `LLVM-exception`.

### Strategic Document Ownership

[Design Index](./README.md) lists every design file. This table assigns single-source ownership across strategic documents without hardcoded doc counts:

| Document | Single-Source Scope |
| :--- | :--- |
| [sharbh.md](./sharbh.md) | Technical concept, 16-area architecture, idle-RAM budgets, and local threat model. |
| [gtm.md](./gtm.md) | Acquisition channels, product-led growth loop, and 16-area displacement matrix. |
| [platforms.md](./platforms.md) | Wire contracts, `TUF` and `DSSE` manifest trust, and six-origin isolation. |
| [business.md](./business.md) | `Apache-2.0` versus paid boundary, pricing hypothesis, pilot credit, and legal setup. |
| [venture.md](./venture.md) | Trika `90/10` priority, `M0`–`M4` proof gates, and bus-factor controls. |
| [pitch.md](./pitch.md) | Investor-deck schema, media pipeline, signed release lane, and `/investors/` view. |
| [voice.md](./voice.md) | Locked taglines, phonetics, `Apache-2.0` copy atoms, and [brand/VOICE.md](../brand/VOICE.md) layout. |
| [linkedin.md](./linkedin.md) | Lean M0 Tantrh LinkedIn topology, Register A reuse, M0 policy checks, account continuity, and human provisioning runbook. |
| [sovereignty.md](./sovereignty.md) | Clean-room rules, `SRX` trademark review, and custody controls. |
| `brand/{DESIGN,ICONOGRAPHY}.md` | Visual tokens, themes, typography profiles, and artwork catalog. |
| `narrative.md` (this doc) | `90/10` stop-loss arc, Flight Rules, audience ladder, origin rules, and visual registers. |

This specification obeys [Venture Readiness](./venture.md) `M0` rules. It holds zero promotional campaigns, zero active securities offerings, and zero `POST` intake forms during `M0`. Informational thesis content lives solely in [pitch.md](./pitch.md) and `sharbh.dev/investors/`.

---

## The Problem

Snapshot `2955f994` exhibits five remaining narrative and front-screen defects:

1. **Duplicate copy ownership:** Prior drafts duplicated taglines, phonetics, and stale `MIT` license text. Those items now delegate to [design/voice.md](./voice.md) and [ADR-0019](../adr/0019-licensing.md).
2. **Visual register bleed:** Default social kits mix volcanic oil art with neutral geometric marks. Regulated enterprise links require neutral marks.
3. **Zone-1 prohibited words in sibling READMEs:** `shulni/README.md` and `prangri/README.md` print Zone-1 denylist terms listed in [Iconography](../brand/ICONOGRAPHY.md) §1 and lack phonetic guides.
4. **Equal web cards and live `app.sharbh.dev` buttons:** `sharbh.dev` (`crates/srx-site/src/routes.rs`, `build_website`) renders three equal `grid-3` Trika cards instead of `90/10`. Both `README.md` and `routes.rs` expose clickable `app.sharbh.dev` links to a Cloudflare Zero Trust wall. This contradicts [Web Platform](./portal.md) CUJ 1.
5. **Wrong `Quick Start` label and unlabelled source builds:** `README.md` links `cargo xtask docs check` under `Explore Today and Quick Start` instead of `Verify Locally`. It also leaves `srx-font` local build steps indistinct from packaged installers.

---

## Goals

* **Single verbal source:** Delegate locked headlines, phonetics, `Apache-2.0` text, and bounded copy atoms to [design/voice.md](./voice.md).
* **Four concentric audiences:** Route everyday developers, builders/students, general readers/press, and security leaders through a 3-Rung Zoom Ladder.
* **`90/10` stop-loss arc:** Keep Sharbh as the `90%` Act-1 core (`design/rings.md`). Keep Shulni, Prangri, and Mandrh optional under [ADR-0009](../adr/0009-shulini.md) and [ADR-0033](../adr/0033-mandrh.md).
* **Cultural airlock:** Keep front screens free of Sanskrit and deity words; place the short origin story in one optional section.
* **Evidence discipline:** Route readers to verifiable `0.0.1` outputs today while labels mark `v0.1.0` budgets as unmeasured targets.
* **Visual register split:** Enforce Register A geometric marks on defaults and restrict Register B oil art to framed origin-story and arcade lanes.
* **Strict portal parity:** Align `README.md` and `sharbh.dev` with [Web Platform](./portal.md) CUJ 1. Omit clickable `app.sharbh.dev` buttons before `v0.3.0`.

## Non-Goals

* Do not define taglines, phonetics, or social bios owned by [design/voice.md](./voice.md) ([brand/VOICE.md](../brand/VOICE.md)).
* Do not duplicate price bands ([business.md](./business.md)), growth channels ([gtm.md](./gtm.md)), proof thresholds ([venture.md](./venture.md)), or color tokens ([DESIGN.md](../brand/DESIGN.md)).
* Do not add promotional campaigns, active securities offerings, or `POST` forms during `M0`. Informational deck packages live solely under [pitch.md](./pitch.md).
* Do not build a custom `srx-docgen` denylist parser, copy-atom scraper, or SPDX generator during `M0`.
* Do not publish `design/narrative.md` inside `sharbh.dev/docs/guides/` (`is_raw_corpus_page` in `verify.rs` skips public jargon checks there).
* Do not create a new `brand/LORE.md` file; link to [Iconography](../brand/ICONOGRAPHY.md).
* Do not use `SRX` as a consumer brand name or claim US copyright over AI-generated raster art ([Sovereignty](./sovereignty.md)).

## Open Questions

* **OQ-N1 (`SRX` and deity-name counsel review):** Track Juniper `SRX` clearance and India Trade Marks Act Section 9(2)(b) checks under `OQ-S3` in [Sovereignty](./sovereignty.md).
* **OQ-N2 (`/press/` route activation):** Gate a standalone `sharbh.dev/press/` page behind `M1` measured CLI proof per [Venture Readiness](./venture.md).

## Critical User Journeys (CUJs)

### CUJ 1: Everyday Developer Scans the First Screen

* **Given:** A VS Code, Cursor, or terminal developer opens `README.md` or `sharbh.dev`.
* **When:** The developer reads the first screen for 30 seconds.
* **Then:** The developer sees the [design/voice.md](./voice.md) headline, `Apache-2.0`, verifiable `0.0.1` outputs, and explicit `Target Budget (Unmeasured)` labels.

### CUJ 2: Student or Edge Builder Checks Today and Act 2

* **Given:** A prompt-first builder or Raspberry Pi hobbyist seeks local tools without vendor accounts.
* **When:** The builder visits the `0.0.1` outputs and Act-2 edge section.
* **Then:** The builder sees the six `/learn/play/*` drills, local `srx-font` source build steps, and exact Act-2 stop-loss rules.

### CUJ 3: Journalist or General Reader Verifies Origin and License

* **Given:** A writer researches local AI containment and encounters Sharbh.
* **When:** The writer opens [design/voice.md](./voice.md) and the Stage-2 origin story.
* **Then:** The writer finds `SHAHRB` phonetics, a one-paragraph universal origin story, Register A geometric marks, and sole `Apache-2.0` license terms.

### CUJ 4: CISO or Lead Audits Brand Safety and Limits

* **Given:** A security leader inspects shared link previews for a regulated team.
* **When:** The leader views default Open Graph cards and the Flight Rules.
* **Then:** Default previews show Register A geometric art. Unmeasured figures carry target labels. Tier 3 residual risks appear clearly.

---

## Technical Plan (Architecture)

### 1. Narrative Ownership, Cultural Airlock, and Terminology Boundary

All locked taglines, phonetics (`SHAHRB`, `SHOOL-nee`, `PRAHN-gree`, `MAHN-dr`), and bounded copy atoms delegate to [design/voice.md](./voice.md). A **3-Stage Cultural Airlock** protects clarity while it retains heritage (Zone-1 front doors keep plain English; Zone-2 taxonomy uses `Sharbh Vyuha`, `Manikya`, `Marakata`, `Indranila`, and `Padmaraga` + `Sphatika`):

* **Stage 1 (first screen):** Show plain-English role, pronunciation, and `Apache-2.0`. Include zero Sanskrit or deity terms.
* **Stage 2 (one paragraph — origin section):** Tell the universal *Linga Purana* origin story. *One ancient story tells of a winged form called Sharabha. It gave calm counsel first and restrained unchecked fury only to stop harm. Sharbh applies that rule to AI code agents: fast parallel workers under one predictable kernel.*
* **Stage 3 (iconography archive):** Keep art-historical terms, Tantric-path metadata, and scriptural citations solely inside [Iconography](../brand/ICONOGRAPHY.md) §1 and [Brand System](../brand/DESIGN.md).

**Two-Zone Terminology Boundary:**

* **Zone 1 (front screens, social cards, and press text):** Forbid every term in [Iconography](../brand/ICONOGRAPHY.md) §1, the typo `pg`, and the prefix `prx`. Forbid `SRX` as a consumer brand. Allow technical prefixes (`srx`, `srxd`, `srx-*`, `.srx/`) and legacy filenames (`shulini.md`, `adr/0009-shulini.md`).
* **Zone 2 (iconography archive):** Retain full scriptural and art-historical terms inside [Iconography](../brand/ICONOGRAPHY.md), [Brand System](../brand/DESIGN.md), and `brand/tokens.toml`. Classify `Sharabha`, `Linga Purana`, and `Narasimha` as Zone 2 terms (keep `Narasimha` out of Stage-1 and Stage-2 copy).
* **IP anchor:** Tie ownership claims solely to first-party vector marks (`mark.svg`, `mono.svg`, `srx-icons`), never AI-generated raster images ([Sovereignty](./sovereignty.md)). Note `TRADEMARKS.md` tracks whether marks are master vectors or `srx-icons` exports.

### 2. Concentric Four-Audience Ladder and Persona Crosswalk

One **3-Rung Zoom Ladder** serves four audiences on `0 B` JavaScript HTML (`<details>` expansion):

```mermaid
flowchart LR
    R0["Rung 0: Human Fact (zero jargon)"] --> R1["Rung 1: Practical Delta (builder view)"]
    R1 --> R2["Rung 2: Kernel Proof (spec link)"]
    R0 -. "Front screens and press" .-> A3["A3: Public and Press"]
    R1 -. "README and docs" .-> A1["A1: Everyday Developers"]
    R1 -. "Drills and fonts" .-> A2["A2: Builders and Students"]
    R2 -. "Expand details tag" .-> A4["A4: CISOs and Leads"]
```

| Audience | `/learn/` Path | [GTM](./gtm.md) ICP | Default Rung | First 30-Second `0.0.1` Output |
| :--- | :--- | :--- | :--- | :--- |
| `A1` Everyday developers | `/learn/developer/` | Solo Staff Engineer | Rung 1 | `README.md`, `budgets-dark.svg` (target labels), feature matrix |
| `A2` Self-hosters, students, prompt-first builders, edge tinkerers | `/learn/intern/` | Fleet Operator / Edge | Rung 0 to 1 | Six `/learn/play/*` drills and `srx-font` source build |
| `A3` General tech readers and press | `/learn/intern/` (origin anchor) | Non-buyer reader | Rung 0 | [design/voice.md](./voice.md) boilerplate and Register A marks |
| `A4` CISOs, leads, and Rust contributors | `/learn/architect/`, `/learn/manager/` | Enterprise / Maintainer | Rung 2 | Tool audit catalog, verified papers, `cargo xtask validate` |

### 3. The 90/10 Trika Arc and Stop-Loss Copy Rules

* **Act 1 (`90%` — permanent Rust core):** Sharbh leads every primary screen. **Desktop, Terminal UI, and CLI** lead. **Mobile and Tablet** (`srx-mobile`), **Web** (`srx-web`), and **TV** (status wallboard) sit under *"Beyond the Desk."*
* **Act 2 (`10%` — optional edge labs):** Act 1 reads complete if Act 2 stops. Act 2 tests low-cost `512 MiB` boards (`SBC`, such as Raspberry Pi Zero 2 W) and `520 KiB` `RP2350` chips. Link [Tantrh/shulni](https://github.com/Tantrh/shulni) ([shulini.md](./shulini.md)) and [Tantrh/prangri](https://github.com/Tantrh/prangri) ([ADR-0003](https://github.com/Tantrh/prangri/blob/main/adr/0003-shulni-exclusive.md), [gui.md](./gui.md)) via HTTPS.
* **Gate definitions:** `G0` (`Blood` probe), `G2` (local-model benchmark against Rust), and `G14` (Pi Zero 2 W probe) are owned by [ADR-0009](../adr/0009-shulini.md). When hardware or models are absent, `crates/srx-xtask/src/sn.rs` reports `Blocked_MissingPrereq`.

| Stop-Loss State ([ADR-0009](../adr/0009-shulini.md)) | Copy Rule | Visual Rule |
| :--- | :--- | :--- |
| Both active (gated R&D) | Show `90/10` Sharbh core plus Act-2 horizon. | Solo `mark.svg` on defaults; `trinity-banner.jpg` in origin/Labs only. |
| `G14` failed (Prangri archived) | Note `srx-sbc` stopped at its stop-loss gate; keep `srx-tui`. | Remove Prangri card; keep Sharbh plus Shulni Labs note. |
| `G0` or `G2` failed (Shulni paused) | Note Shulni paused and cite Prangri `ADR-0003` coupling. | Remove dual Act-2 cards until Prangri selects a new host. |
| Two missed quarterly cycles | Publish archival note per [Venture Readiness](./venture.md) `M4`. | Use Register A `social-banner.jpg` until a Register A solo OG card ships. |
| Full Track B archived | Present Track A as the complete product. | Keep Register A solo Sharbh marks everywhere. |

### 4. Two-Ledger Evidence Model and Milestone Promotion

Use present tense strictly for verifiable outputs today; mark future targets explicitly:

| Bucket | Label | Contents and Limits |
| :--- | :--- | :--- |
| **Ledger A (`shipped_0_0_1`)** | Built today | Six `/learn/play/*` drills (`CEDAR: BREACH` and five peers), `0 B` non-arcade JS `sharbh.dev`, `srx-font` source generator (`cargo xtask font build` into gitignored `dist/fonts/`; zero tracked binaries), tool audit, papers, `cargo xtask validate` (requires local clone and Rust). |
| **Staged Web App (`v0.3.0`)** | Staged — Access-Gated | `app.sharbh.dev` stays non-clickable text on `/roadmap/` and `/surfaces/` until `v0.3.0` per [Web Platform](./portal.md) CUJ 1. |
| **Ledger B (`budget_v0_1_0`)** | Target Budget (`Unmeasured`) | `<50 MiB` `srxd`, `<15 MiB` `srx-pty`, `<= 180 MiB` `srx-ui` PSS, `<1k`-token base prompt. Reconcile `sharbh.md` `<250 MB` GPU desktop note separately. |

* **Rule:** Use **Verify Locally** (never `Quick Start`) for `cargo xtask docs check`.
* **Milestones ([Venture Readiness](./venture.md)):** `M0` (`0.0.1` specs and checks) → `M1` (`0.0.x` CLI pilot; CLI numbers measured) → `M2` (`v0.1.0` GA; desktop numbers measured) → `M3` (paid design-partner pilots) → `M4` (strict Track B Wave 0 hardware gates). Public `app.sharbh.dev` launch opens at `v0.3.0`.

### 5. Dual-Register Voice, Flight Rules, Visual Contract, and Translations

* **Dual-Register Voice:** In-repo docs, CLI text, and UI labels obey `ASD-STE100 Issue 9`. Pair public mentions with a benefit: *"controlled plain English for aviation manuals."* Off-repo talks use plain speech and [design/voice.md](./voice.md) phonetics.
* **Eight Sharbh Flight Rules** (`<= 12` words each):
  1. An agent never holds a key it does not need.
  2. Hidden tests stay outside every agent workspace.
  3. Every edit receives a turn snapshot before the next step.
  4. Policy checks block unsafe actions in enforced sandbox tiers.
  5. Local work runs offline with zero vendor accounts.
  6. Unmeasured numbers include a target label until tests run.
  7. Every failed experiment stops at its public stop-loss gate.
  8. Core code stays `Apache-2.0` with zero default telemetry.

  *Scope note for Rule 4:* Unsandboxed `Tier 3` shares the host UID when `ptrace` isolation is absent. macOS and Windows egress stays `BestEffort` ([sharbh.md](./sharbh.md), [business.md](./business.md)).

* **Two-Tier Visual Surface Contract:**
  * **Register A (default everywhere):** Use `mark.svg`, `mono.svg`, and diagram SVGs on front screens and press text. Use `brand/assets/social-banner.jpg` for Open Graph tags.
  * **Register B (opt-in origin and arcade only):** Limit `hero.jpg`, `face.jpg`, `trinity-banner.jpg`, `emblem.jpg`, `icon.jpg`, and hero cards to origin and arcade pages.

* **Plain-English Translation Table** (Rung 0 bans left-column terms; Rung 1–2 add short definitions; buyer terms stay in [Business Model](./business.md)):

| Internal Term | Plain-English Equivalent (Rung 0) |
| :--- | :--- |
| `ADE` (Agentic Development Environment) | Local workspace for AI code agents |
| `idle-RSS` | Memory used while open with no task |
| `PSS` (Proportional Set Size) | Memory including fair share of shared libraries |
| `VmRSS` (Resident Set Size) | Total physical memory currently mapped |
| `Electron bloat` | Desktop apps that embed a full web browser |
| `Cedar` + `cvc5` | Policy rules verified mathematically before rollout |
| `ScopedReverseProxy` | Local credential proxy that keeps keys out of child tools |
| `CAS` (Content-Addressed Storage) | Instant per-turn file snapshot undo |
| `srx-oracle` | Isolated runner for hidden acceptance tests |
| `copyleft` | License that requires derivative code to stay open |
| `Track A` | Permanent pure-Rust core application |
| `Track B` | Optional, stop-loss-gated edge experiments |
| `SBC` (Single-Board Computer) | Low-cost ARM board such as Raspberry Pi |

### 6. Downstream Projection Surface Matrix

```mermaid
flowchart TD
    V["design/voice.md and brand/VOICE.md"] --> R["README.md"]
    N["design/narrative.md (this doc)"] --> R
    N --> W["sharbh.dev (srx-site, 0 B non-arcade JS)"]
    N --> S["brand/social/ (Register A/B tags)"]
    V --> P["M0 Boilerplate (future /press/ at M1)"]
    N -. "Cross-repo PR" .-> E["shulni and prangri READMEs"]
```

| Surface | Default Rung | Visual Register | Copy Owner | Check Gate |
| :--- | :--- | :--- | :--- | :--- |
| `README.md` | Rung 1 | A (B inside origin section only) | `voice.md` + `narrative.md` | `srx-docgen` + `srx-lint` |
| `sharbh.dev` | Rung 0 to 2 | A | `voice.md` + `narrative.md` | `srx-site` `verify.rs` |
| `brand/social/` | Rung 0 | A default, B tagged | `voice.md` + `ICONOGRAPHY.md` | Asset tag review |
| `shulni` / `prangri` `README.md` | Rung 1 | A | Sibling `brand/VOICE.md` | External repo PR |

---

## Risks and Mitigations

### Strategic Framework Delegation

| Framework | Single-Source Owner | Residual Scope Here |
| :--- | :--- | :--- |
| `SWOT Analysis` | [sharbh.md](./sharbh.md), [business.md](./business.md) | `0.0.1` clarity versus hype |
| `STRIDE Threat Model` | [sharbh.md](./sharbh.md), [sovereignty.md](./sovereignty.md) | Link spoofing and `SRX` collision |
| `Competitive Positioning and TCO` | [sharbh.md](./sharbh.md), [business.md](./business.md) | Anti-bloat and zero-account framing |
| `Jobs-to-be-Done, Personas, and Switching Costs` | [gtm.md](./gtm.md), [business.md](./business.md) | Four-audience `/learn/` crosswalk |
| `Failure-Mode and Effects Analysis (FMEA)` | [sharbh.md](./sharbh.md), [business.md](./business.md) | Five narrative risks below |
| `Go-to-Market (GTM) Strategy` | [gtm.md](./gtm.md), [business.md](./business.md) | Pre-`v0.3.0` portal restraint |

### Narrative Risk Register

| Risk | Severity | Likelihood | Detection Gate | Recovery |
| :--- | :--- | :--- | :--- | :--- |
| Unbuilt-product skepticism at `0.0.1` | High | High | Issue and community feedback | Enforce Two-Ledger labels and `Verify Locally`. |
| Enterprise rejection of harsh link previews | High | Medium | CISO review of default OG cards | Enforce Register A `social-banner.jpg` on defaults. |
| `SRX` or deity trademark claim | High | Medium | `OQ-S3` legal review ([sovereignty.md](./sovereignty.md)) | Use coined marks; keep `srx` technical only. |
| Reaction to Track B archival | Medium | High | `sn.rs` strict `M4` wave gate | Apply 5-state table; note public stop-loss gate. |
| Downstream copy drift | Medium | High | `srx-docgen` + `verify.rs` checks | Single-source atoms in `brand/VOICE.md`. |

---

## Alternatives Considered

### Alternative A: Equal Three-Pillar Trika Narrative

* **Pros:** Gives Sharbh, Shulni, and Prangri equal top-level weight.
* **Cons:** Breaks `90/10` focus, amplifies scope-sprawl skepticism at `0.0.1`, and breaks if Track B gates fail.
* **Reason for Rejection:** Sharbh stays the `90%` Act-1 core while Shulni and Prangri remain stop-loss-gated Act-2 labs.

### Alternative B: Fold Narrative Architecture Into `design/gtm.md` §3

* **Pros:** Avoids one extra file in `design/`.
* **Cons:** Overloads `gtm.md` with stop-loss copy tables, origin airlock rules, and visual registers used outside growth funnels.
* **Reason for Rejection:** Keep a slim companion doc dedicated strictly to narrative architecture alongside [design/voice.md](./voice.md).

### Alternative C: Build Custom Copy-Atom and SPDX Scrapers in `M0`

* **Pros:** Automates prose sync across every Markdown and HTML file.
* **Cons:** Adds parser and template maintenance during `M0`. Duplicates `brand/VOICE.md` and `srx:sync`.
* **Reason for Rejection:** Defer codegen; keep single-source copy in `brand/VOICE.md` and reuse `srx-site/src/verify.rs`.

### Alternative D: Keep `"Calm Power, Owned Locally"` and `SHAR-buh` in `narrative.md`

* **Pros:** Retains earlier brainstorm text.
* **Cons:** Contradicts landed [design/voice.md](./voice.md) (`"Run agents locally. Keep secrets contained."` and `SHAHRB`).
* **Reason for Rejection:** One canonical verbal owner prevents duplicate headlines across repositories.

### Alternative E: Keep Mythic Oil Art on Default Front Screens and OG Cards

* **Pros:** High visual distinctiveness.
* **Cons:** Causes enterprise CISO and HR brand-safety friction on default link previews.
* **Reason for Rejection:** Enforce Register A geometric assets on defaults and keep Register B art in opt-in origin and arcade lanes.

### Alternative F: Exclude General-Public and Student Audiences in `M0`

* **Pros:** Eliminates `0.0.1` pre-binary expectation mismatch for non-core readers.
* **Cons:** Blocks learners who can try `0.0.1` drills, papers, and `srx-font` source today.
* **Reason for Rejection:** Use the Two-Ledger model so every audience lands on verifiable `0.0.1` outputs.

### Alternative G: Keep a Clickable `app.sharbh.dev` Preview Button Before `v0.3.0`

* **Pros:** Links directly to the Access-Gated deployment.
* **Cons:** Sends zero-account visitors straight into a Zero Trust login wall. Violates [Web Platform](./portal.md) CUJ 1.
* **Reason for Rejection:** Remove clickable public `app.sharbh.dev` launch buttons until `v0.3.0`; keep non-clickable status text on `/roadmap/` and `/surfaces/`.

### Alternative H: Defer `sharbh.dev` `90/10` Trika Layout Fixes

* **Pros:** Shrinks immediate `srx-site` edits.
* **Cons:** Leaves equal `33/33/33` cards on the live portal instead of `90/10` priority.
* **Reason for Rejection:** Include the `90/10` layout update inside Phase 2 of the Detailed Implementation Plan.

---

## Non-Functional Requirements

* **Style compliance:** Edits pass `cargo xtask docs check` (`srx-docgen`) and `cargo run -p srx-lint -- --glossary .srx/ste-glossary.toml` (where `srx-lint` validates `technical_names`).
* **Portal weight:** `sharbh.dev` keeps `0 B` of JavaScript on non-arcade routes (`<details>` handles 3-Rung expansion).
* **Evidence accuracy:** Every unmeasured metric includes a `Target Budget (Unmeasured)` label until `M1` or `M2` tests pass.
* **Legal and IP safety:** Omit `MIT` core claims and consumer `SRX` copy. Omit deity trademark claims and AI-art copyright claims ([ADR-0019](../adr/0019-licensing.md), [Sovereignty](./sovereignty.md)).
* **Stop-loss resilience:** Act-2 removal leaves Act-1 prose, navigation, and Register A marks intact.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| Cutler et al., *Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization* (OOPSLA 2024), [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Grounds SMT-analyzable Cedar policy rules verified pre-rollout. |
| Debenedetti et al., *Defeating Prompt Injections by Design* (2025), [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Grounds capability isolation in the Flight Rules. |
| Cassano et al., *MultiPL-E: A Scalable and Polyglot Approach to Benchmarking Neural Code Generation* (IEEE TSE 2023), [`10.1109/tse.2023.3267446`](https://doi.org/10.1109/tse.2023.3267446) | `counterpoint` | [agents](../research/agents.md) | Documents low-resource pass@1 loss, justifying permanent Track A Rust over unproven languages. |
| Saltzer and Schroeder, *The Protection of Information in Computer Systems* (IEEE 1975), [`10.1109/PROC.1975.9939`](https://doi.org/10.1109/PROC.1975.9939) | `adopt` | [security](../research/security.md) | Grounds `AgentPolicyGate` mediation, zero ambient secrets, and tighten-only defaults. |

---

## Detailed Implementation Plan

This specification holds zero implementation code. Make all edits inside a dedicated Git worktree under `~/Knowledge/worktrees/`. Execute phases sequentially.

### Phase 1 — Strategic Docs, Glossary, and License Inputs

#### 1. `design/narrative.md` (Modify)
* **Change:** Set `Status: Active` after review sign-off. Keep `srx:sync:start:design_index_stats` current via `cargo xtask docs sync`.

#### 2. `design/README.md` (Already Indexed — No Duplicate Row)
* **Change:** Verify the existing `[narrative.md](./narrative.md)` row matches the revised scope; update its description text if stale.

#### 3. `design/business.md`, `design/venture.md`, `design/pitch.md`, and `design/gtm.md` (Modify)
* **Change:** Rename `### Five-Document Scope Split` (`business.md`), `### Five-Document Strategic Split` (`venture.md`), and `### Six-Document Strategic Scope Split` (`pitch.md`) to `### Strategic Document Ownership`. Link each table to `design/README.md`. Add a delegation note in `gtm.md` §3 for [design/voice.md](./voice.md) and `design/narrative.md`.

#### 4. `brand/tokens.toml` and `crates/srx-docgen/src/render.rs` (Modify)
* **Change:** Replace stale `MIT` font entries in `brand/tokens.toml` (`383`, `391`) with `Apache-2.0`. Update stale `MIT` text for `icons.md` in `render.rs` (`readme_research_drawer`, `support_docs`). Do **not** delete `design/venture.md` (no duplicate exists in `render.rs`). Run `cargo xtask docs sync` (updates `brand/DESIGN.md`, `README.md`, and `SUPPORT.md`).

#### 5. `.srx/ste-glossary.toml` (Modify)
* **Change:** Insert alphabetically into `technical_names`: `Flight Rules`, `Narrative Kernel`, `Register A`, `Register B`, `Raspberry Pi`, `Sharbh Labs`, `Sharbh Trinity`, `VS Code`, `Zone-1`. Note: `srx-docgen` parses `banned_terms` and `[[preferred_replacements]]` only; `srx-lint` parses `technical_names`. Label existing Zone-2 entries from [Iconography](../brand/ICONOGRAPHY.md) §1 in comments only.

* **Phase 1 Checkpoint:** Run `cargo xtask docs sync && cargo xtask docs check`.

### Phase 2 — `srx-site` Layout, `og:image`, and Rendered-Output Guard

#### 6. `crates/srx-site/src/verify.rs` and `crates/srx-site/assets/tokens.css` (Modify)
* **Change:** Reuse existing `check_public_jargon_text` and `contains_banned_prx_token` in `verify.rs` to check rendered front-door HTML (do **not** add a new parser in `crates/srx-docgen/src/check.rs`). Note that `("narrative", "design/narrative.md")` is already surfaced in `ingest.rs` (`59041012`), where `guides/` sets `is_raw_corpus_page` in `verify.rs`. Flag consumer `SRX` only when uppercase `SRX` stands alone outside technical prefixes (`srx`, `srxd`, `srx-*`, `.srx/`). In `tokens.css` (embedded into `site.css`), add `.trinity-90-10` (full-width Sharbh card above a compact 2-column Act-2 row on desktop; stacked on mobile).

#### 7. `crates/srx-site/src/routes.rs` and `crates/srx-site/src/ingest.rs` (Modify)
* **Change:** In `routes.rs`, replace `grid grid-3` in `build_website` with `.trinity-90-10`. Remove clickable `app.sharbh.dev` launch links in `doc_shell`, `page_shell`, `build_website`, and `surfaces_body`; keep plain text `v0.3.0 staged — Access-Gated` on `/roadmap/` and `/surfaces/`. Confirm both `doc_shell` and `page_shell` point `og:image` to `brand/assets/social-banner.jpg` (minimalist triad icon per `ICONOGRAPHY.md`). Duplicate `("icons", "design/icons.md")` in `ingest.rs` (`load_guide_docs`) is resolved.

* **Phase 2 Checkpoint:** Run `cargo test --manifest-path crates/srx-site/Cargo.toml` and `cargo xtask site check --verify-target gh-pages --verify-target website`.

### Phase 3 — `README.md` and `brand/` Visual Register Tags

#### 8. `README.md` (Modify)
* **Change:** Apply [design/voice.md](./voice.md) headline and `SHAHRB` pronunciation. Rename `## Explore Today and Quick Start` to `## Verify Locally` and update `#explore-today-and-quick-start` to `#verify-locally`. Remove clickable `app.sharbh.dev` links (`Live App`, `Open live web preview`, table row) per [portal.md](./portal.md) CUJ 1. Replace `Narasimha` inside `## Why the Name Sharbh?` with the Stage-2 universal origin story. Note `srx-font` generates local `.ttf` files in `dist/fonts/`. Keep `Apache-2.0` text and existing `ADR-0003` Prangri copy intact.

#### 9. `brand/ICONOGRAPHY.md` and `brand/social/README.md` (Modify)
* **Change:** Fix `pg` to `pn` in `brand/ICONOGRAPHY.md` line 42. Add a `Register` column (`A` or `B`) to both tables:
  * **Register A:** `mark.svg`, `mono.svg`, `social-banner.jpg`, `social-preview.png`, `terminal-{dark,light}.svg`, `budgets-{dark,light}.svg`, `topology-{dark,light}.svg`, `typography-{dark,light}.svg`.
  * **Register B:** `hero.jpg`, `face.jpg`, `trinity-banner.jpg`, `emblem.jpg`, `icon.jpg`, `og-trinity-1200x630.jpg`, `og-sharbh-1200x630.jpg` (pending Register A export), and all hero/emblem-derived `brand/social/` files. Reconcile `icon.jpg` role (`macOS/Linux app icon`, not `README primary mark`).

* **Phase 3 Checkpoint:** Run `cargo xtask docs check && cargo xtask track check && cargo xtask validate`.

### Phase 4 — Sibling Repository PRs (External)

#### 10. `https://github.com/Tantrh/shulni` and `https://github.com/Tantrh/prangri` (`README.md`)
* **Change:** Remove Zone-1 denylist terms from `shulni/README.md` (`Right Wing`) and `prangri/README.md` (`Left Wing`). Add `SHOOL-nee` and `PRAHN-gree` phonetics from each sibling `brand/VOICE.md`. Leave existing `Apache-2.0` badges intact. Bump submodule pointers in a separate PR after both pull requests merge.

### Verification Plan

Run inside the worktree before commit:

* **Sync and repo checks:** `cargo xtask docs sync && cargo xtask docs check && cargo xtask track check && cargo xtask validate`
* **Site checks:** `cargo test --manifest-path crates/srx-site/Cargo.toml && cargo xtask site check --verify-target gh-pages --verify-target website`
* **STE-100 lint:** `cargo run -p srx-lint -- --glossary .srx/ste-glossary.toml design/narrative.md README.md`
* **Pass criteria:** Zero `DESIGN_INDEX_MISSING`, `BROKEN_ANCHOR`, `HEADER_STALE`, `PUBLIC_JARGON`, `MERMAID_INVALID`, `SYNC_UNKNOWN_ID`, or `srx-lint` errors. Non-arcade `sharbh.dev` routes contain `0 B` of JavaScript. Both `doc_shell` and `page_shell` emit `brand/assets/social-banner.jpg` for `og:image`.
