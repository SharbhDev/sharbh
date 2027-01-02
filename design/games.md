# Games Narrative and Reference Grounding

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-02
* **Version:** `0.0.1`
* **Status:** Implemented
* **Standard:** ASD-STE100 Issue 9
* **References:** [Flagship Arcade](./flagship.md) | [Arcade Design](./arcade.md) | [Cinema Optics Overhaul](./optics.md) | [Sharbh Concept](./sharbh.md) | [Venture Strategy](./venture.md) | [ADR-0013](../adr/0013-arcade.md) | [ADR-0047](../adr/0047-studios.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

This document defines how `sharbh`, `shulni`, `prangri`, and `mandrh` retain all `242` WebGL2 game surfaces and upgrade each page with grounded engineering narrative and verified references.
Each game remains active as an interactive concept trainer alongside the four `*-island` studios and `sharbh`'s `8` pure-CSS drills.
The previous retirement proposal is withdrawn; `adr/0013-arcade.md`, [Flagship Arcade](./flagship.md), [Arcade Design](./arcade.md), and [Cinema Optics Overhaul](./optics.md) stay active.

### Retained Inventory

* **`sharbh` (`55` flagship + `6` arcade):** `tools/srx-flagship`, `tools/srx-flagship-sys` (`metro` through Wave `49` `peg`), `tools/srx-arcade`, and `tools/srx-arcade-sys` (`cedar`, `undo`, `tokens`, `lattice`, `swarm`, `voice`), plus `tools/srx-island` and `8` pure-CSS scenario drills.
* **`shulni` (`55` flagship + `6` arcade):** `crates/sn-flagship`, `crates/sn-flagship-sys` (`forge` through Wave `49` `slagpeg`), `crates/sn-arcade`, and `crates/sn-arcade-sys`, plus `crates/sn-island` and compiler katas.
* **`prangri` (`54` flagship + `6` arcade):** `crates/pn-flagship`, `crates/pn-flagship-sys` (through Wave `48` `prismsort`), `crates/pn-arcade`, and `crates/pn-arcade-sys` (`/play/{capsule,tile,contrast,seam,text,input}/`), plus `crates/pn-island`.
* **`mandrh` (`54` flagship + `6` arcade):** `crates/mn-flagship`, `crates/mn-flagship-sys` (`ridge` through Wave `48` `sort`), `crates/mn-arcade`, and `crates/mn-arcade-sys`, plus `crates/mn-island`.

### Key Terms

| Term | Definition |
| :--- | :--- |
| **`GameNarrativeRecord`** | Declarative metadata struct that links one game slug to real subsystem docs, code, and papers. |
| **Brief Panel** | Zero-JS `<aside class="game-brief">` rendered beside every game with mechanic mappings and verified links. |
| **Concept Trainer** | Interactive game labeled `Interactive Concept Trainer · Not a Runtime Benchmark`. |
| **Trika** | The three core repositories: `sharbh`, `shulni`, and `prangri`. |
| **Vyuha** | The four runtime repositories: `sharbh`, `shulni`, `prangri`, and `mandrh`. |
| **ADE** | Agentic Development Environment (`sharbh` core product). |
| **CAS** | Content-addressed store for `shulni` compiler outputs and `sharbh` undo history. |
| **CVD** | Color vision deficiency simulation matrices (Machado model). |
| **SRI** | Subresource Integrity SHA-256 hash pin on WASM and JS assets. |

---

## The Problem

The games are required learning surfaces, but generic arcade copy hides their engineering value.

* **Generic naming:** Titles like `"Cyber Missile"` or `"Neon Fungal Viper"` do not tell visitors which subsystem or invariant a game models.
* **Missing references:** Flagship pages omit clickable links to `specs/*.md`, `adr/NNNN-*.md`, `principles/P-01..P-15`, workspace crates, and `research/catalog.yaml` papers.
* **Weak bridge to proof:** Game pages rarely point visitors to the live `*-island` studio or CLI proof commands (`srx verify drill`, `srx demo`).

---

## Goals and Non-Goals

### Goals

* Replace generic arcade copy on all `55` flagship and `6` arcade titles in `sharbh` (and `shulni`, `prangri`, and `mandrh` equivalents) with real subsystem narratives.
* Render a zero-JS `<aside class="game-brief">` with mechanic-to-invariant rows, verified reference links, and a studio or CLI proof CTA on every game page.
* Enforce build-time validation (`validate_flagship_narratives` in `tools/srx-site`) so every spec, ADR, principle, crate anchor, and DOI resolves cleanly.
* Keep all WebGL2 PBR visuals, CSP airlocks, SHA-256 SRI pins, byte caps, and `Interactive Concept Trainer` labels unchanged.

### Non-Goals

* Do not retire, redirect, or delete `*-flagship*` or `*-arcade*` crates.
* Do not relax CSP, SRI, or transfer byte caps (`PAGE_GZIP_HARD_CAP`, `FLAGSHIP_WASM_GZIP_HARD_CAP`, `ARCADE_WASM_GZIP_HARD_CAP`).
* Do not claim that a concept trainer is a runtime benchmark or executes `srxd`, `srx-sn`, or `pn-sbc` inside the game loop.

---

## Critical User Journeys

* **CUJ 1 (Grounded gameplay):** A visitor opens `/learn/play/metro/` or `/learn/play/missile/`. The visitor reads the real Sharbh subsystem brief, plays the WebGL2 trainer, and clicks into the linked spec, ADR, paper, or `/learn/studio/`.
* **CUJ 2 (Build-time link integrity):** A contributor edits a `GameNarrativeRecord`. `cargo test --manifest-path tools/srx-site/Cargo.toml` fails immediately if any `spec_ref`, `adr_ref`, `principle_ref`, `crate_anchor`, or `paper_doi` breaks.
* **CUJ 3 (Track navigation):** A visitor opens `/learn/` or `/learn/play/` and sees games grouped by engineering track (`Containment and Policy`, `Worktree and CRDT`, `Compiler and ABI`, `Framebuffer and Optics`) beside `/learn/studio/` and pure-CSS drills.

---

## Technical Architecture

```mermaid
flowchart LR
    Data["GameNarrativeRecord (Rust table / YAML)"] --> Val["validate_flagship_narratives"]
    Repo["specs/ adr/ principles/ crates/ research/catalog.yaml"] --> Val
    Val --> Render["render_flagship_page (srx-site)"]
    Render --> Canvas["WebGL2 Canvas (SRI + CSP Airlock)"]
    Render --> Brief["0 B JS aside.game-brief"]
    Render --> Refs["Verified Reference Strip"]
    Render --> CTA["Studio or CLI Proof CTA"]
```

### `GameNarrativeRecord` Schema

| Field | Type / Path | Rule |
| :--- | :--- | :--- |
| `slug` | `&'static str` | Matches an emitted game route (for example `metro`, `heli`). |
| `domain_title` | `&'static str` | Product-grounded display title paired with genre subtitle. |
| `subsystem` | `&'static str` | Track name (`Containment and Policy`, `Worktree and CRDT`, etc.). |
| `principle_id` | `&'static str` | Valid principle ID (`P-01` through `P-15`) under `principles/`. |
| `spec_ref` | `&'static str` | Existing file under `specs/*.md` or `design/*.md`. |
| `adr_ref` | `&'static str` | Existing file under `adr/NNNN-*.md`. |
| `crate_anchor` | `&'static str` | Existing workspace source path (for example `crates/srx-policy/src/lib.rs`). |
| `paper_doi` | `&'static str` | Verified DOI present in `research/catalog.yaml`. |
| `mechanic_map` | `[(&'static str, &'static str); 3]` | Three `(game_mechanic, real_invariant)` pairs. |
| `studio_cta` | `&'static str` | Valid internal studio link (`/learn/studio/`) or CLI command (`srx verify drill`). |

### Concrete `sharbh` Mapping Examples

| Slug | Domain Title | Subsystem | Primary Reference |
| :--- | :--- | :--- | :--- |
| `metro` | Airlock Lane Runner | Containment and Policy | `specs/sandbox.md` (`P-01`) |
| `vault` | Cedar Rule Vault | Policy Sealing | `crates/srx-policy` (`10.1145/3649835`) |
| `missile` | Exfil Shield Grid | Multi-Vector Defense | `design/proof.md` (`P-03`) |
| `lander` | Token Descent Control | Bounded Latency Budget | `specs/agent.md` (`10.1145/1476589.1476628`) |
| `stack` | Worktree Compaction | CRDT and VCS Storage | `specs/vcs.md` (`P-08`) |
| `heli` | Quarantine Rescue | Incident Twin Recovery | `adr/0048-twin.md` (`P-04`) |

---

## Risks and Mitigations

| Risk | Mitigation |
| :--- | :--- |
| Reference link rot as docs or crates move | Run `validate_flagship_narratives` in `srx-site` builds and tests. |
| Brief panel pushes HTML over gzip cap | Keep `<aside class="game-brief">` compact and enforce `PAGE_GZIP_HARD_CAP`. |
| Visitors mistake concept trainers for benchmarks | Keep the `Interactive Concept Trainer · Not a Runtime Benchmark` pill on every game page. |
| Narrative drift across `Vyuha` | Enforce the same `GameNarrativeRecord` schema and `{mod,early,mid,recent}.rs` modular split across all four repositories. |

---

## Phased Implementation Plan

### Phase 1: `Tantrh/sharbh` (`55` Flagship + `6` Arcade — Implemented)

1. Added `tools/srx-site/src/learn_narratives.rs` (`f578c5767`), then split it under `800` lines into `tools/srx-site/src/learn_narratives/{mod,early,mid,recent}.rs` covering all `55` flagship and `6` arcade slugs (through Wave `49` `peg`, with Wave `45`–`49` records diversified).
2. Added `validate_flagship_narratives` called from `tools/srx-site/src/lib.rs` to check every `spec_ref`, `adr_ref`, `principle_ref`, `crate_anchor`, and `paper_doi` against repo files and `research/catalog.yaml`.
3. Updated `render_flagship_page` and `render_drill` (`tools/srx-site/src/learn.rs`) to emit the zero-JS `<aside class="card game-brief">`, mechanic-to-invariant table, verified reference strip, and studio/CLI CTA.
4. Wired `/learn/play/lift/` (`routes.rs`, `learn.rs`, `.github/workflows/website.yml`) and updated `build_llms_txt` descriptions for `heli` and `lift`.
5. Implemented CUJ 3 track navigation via `render_flagship_track_hub` in `learn_narratives/mod.rs` (`dcb46458e`) and diversified Wave `35`–`49` records (`dive`..`peg`, `dcc6561b0`) across distinct subsystems.
6. Added unit and integration tests verifying all `61` records, track grouping, zero broken references, symlink rejection, and `gh-pages` link safety.

### Phase 2: `Tantrh/shulni` (`55` Flagship + `6` Arcade — Implemented)

Added `crates/sn-site/src/narratives/{mod,early,mid,recent}.rs` (`bce33274`, `c35a038e`, split in `d753ef10` with Wave `47` `slagbeam` diversified, extended through Wave `49` `slagpeg` in `cd52a80b`). Renders `<aside class="card game-brief">`, CUJ 3 `render_flagship_track_hub` track navigation in `routes.rs` (`163399ce`), and runs build-time `validate_game_narratives` checks against `principles/`, `specs/`, `adr/`, `crates/`, and `research/catalog.yaml`.

### Phase 3: `Tantrh/prangri` (`54` Flagship + `6` Arcade — Implemented)

Added `crates/pn-site/src/prangri/narratives/{mod,early,mid,recent}.rs` (`37305e04`, `7e378983`, `c214acae`, Wave `45`–`46` and `flagship_copy/mid.rs` split in `1da9893d`, extended through Wave `48` `prismsort` in `4ec581a6`). Renders `<aside class="card game-brief">`, CUJ 3 `render_flagship_track_hub` track navigation in `routes/arcade.rs` (`3aff53ad`), and runs build-time `validate_game_narratives` checks against `principles/`, `specs/`, `adr/`, `crates/`, and `research/catalog.yaml`.

### Phase 4: `Tantrh/mandrh` (`54` Flagship + `6` Arcade — Implemented)

Added `crates/mn-site/src/narratives/{mod,early,mid,recent}.rs` (`0470db4`, `4e57dfb`, Wave `43`–`46` in `5a0a9ad`/`248a1d9`, split and Wave `47`–`48` `beam`/`sort` diversified in `2fcb0d1`). All four files stay under `800` lines, render `<aside class="card game-brief">`, CUJ 3 `render_flagship_track_hub` track navigation in `lib.rs` (`2a02680`), and run build-time `validate_game_narratives` checks against `principles/`, `specs/`, `adr/`, `crates/`, and `research/catalog.yaml`.

---

## Verification Plan

* `cargo xtask docs sync && cargo xtask docs check && cargo xtask research check`
* `cargo fmt --manifest-path tools/srx-site/Cargo.toml -- --check`
* `cargo clippy --manifest-path tools/srx-site/Cargo.toml --all-targets -- -D warnings`
* `cargo test --manifest-path tools/srx-site/Cargo.toml --test hardening`
* `cargo test --manifest-path tools/srx-site/Cargo.toml --test integration -- flagship_airlock_pins_sri_and_blocks_tampering learn_play_hub_links_trinity_arcades benchmarks_cagebench_v003_and_receipt_panel both_targets_render_full_docs_games_and_obsidian_theme arcade_airlock_allows_only_cedar_and_rejects_tampering`
* `cargo xtask site build --target website --mode slim --repo . --out target/narrative-site --origin https://sharbh.dev --base-path / --enable-replay`

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` policy semantics ground containment narratives and `srx-policy` references in game briefs. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Saltzer and Schroeder least privilege grounds route-scoped CSP airlocks and defense-in-depth game mappings. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Miller response-time bounds ground latency-budget narratives and `0 Hz` idle studio links. |
| [`10.1109/tvcg.2009.113`](https://doi.org/10.1109/tvcg.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD matrices ground accessibility controls and optics references across `prangri` games. |

---

*Re-scoped to retain games with verified engineering narrative and references.*
