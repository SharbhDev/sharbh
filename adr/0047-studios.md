# ADR-0047: Retain WebGL2 Games with Verified Engineering Narrative and References

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2027-01-02`
* **Scope:** `Sharbh Vyuha` web portals (`sharbh`, `shulni`, `prangri`, `mandrh`), `tools/srx-site`, `tools/srx-flagship`, `tools/srx-arcade`, `crates/sn-site`, `crates/pn-site`, `crates/mn-site`, and `GameNarrativeRecord` build-time validation (keeps `adr/0013-arcade.md`, `design/flagship.md`, `design/arcade.md`, and `design/optics.md` active)

## Context

Earlier drafts proposed removing the `*-flagship*` and `*-arcade*` WebGL2 games.
The maintainer confirmed that these games remain required as interactive concept trainers across `sharbh`, `shulni`, `prangri`, and `mandrh`.
However, generic titles and arcade-only descriptions hide the real engineering subsystems that each game models.
They also omit direct links to specifications, ADRs, core principles, workspace crates, research papers, and live `*-island` studios.

`adr/0047-studios.md` keeps its sequential slot before `adr/0048-twin.md`.
`adr/0013-arcade.md`, `design/flagship.md`, `design/arcade.md`, and `design/optics.md` remain active.

See [design/games.md](../design/games.md) for the narrative schema, reference rules, and phased plan.

## Decision

1. **Retain all WebGL2 games:** Keep all `*-flagship*` (`55` in `sharbh`, `55` in `shulni`, `54` in `prangri`, `54` in `mandrh`) and `*-arcade*` (`6` per repository) games live alongside the four `*-island` studios and `sharbh`'s `8` pure-CSS drills.
2. **Require a `GameNarrativeRecord` for every game:** Map each game's mechanics and hazards to real subsystems, invariants, specs (`specs/*.md`), ADRs (`adr/NNNN-*.md`), core principles (`principles/P-01..P-15`), workspace crate anchors, verified `research/catalog.yaml` DOIs, and a live `*-island` studio or CLI proof CTA (`srx verify drill`, `srx demo`).
3. **Validate references at build time:** Implement `validate_flagship_narratives` in `tools/srx-site` (and mirror `validate_game_narratives` in `crates/sn-site`, `crates/pn-site`, and `crates/mn-site`). Fail the build and tests if any game lacks a narrative record or contains a broken reference.
4. **Preserve honesty labels, airlocks, and modularity:** Keep the `Interactive Concept Trainer · Not a Runtime Benchmark` pill, route-scoped CSP airlocks, SHA-256 SRI pins, and byte caps unchanged. Keep every narrative module split into files under `800` lines.

## Consequences

* All `242` WebGL2 game surfaces stay live and teach verifiable product concepts instead of generic arcade themes.
* Broken spec, ADR, principle, crate, or paper links fail CI before deployment.
* `srx-flagship` and `srx-arcade` remain active with zero deletion of game crates or assets.
* All four `Sharbh Vyuha` repositories share one validated narrative contract and modular file layout.

## Verification

* `cargo xtask docs sync && cargo xtask docs check && cargo xtask research check`.
* `cargo fmt --manifest-path tools/srx-site/Cargo.toml -- --check` and `cargo clippy --manifest-path tools/srx-site/Cargo.toml --all-targets -- -D warnings`.
* `cargo test --manifest-path tools/srx-site/Cargo.toml --test hardening` and restored game integration tests.
* Phases `1`–`4` are implemented across all four `Sharbh Vyuha` portals with every narrative file under `800` lines, uniform `{mod,early,mid,recent}.rs` splits, and CUJ 3 `render_flagship_track_hub` track navigation: `tools/srx-site/src/learn_narratives/{mod,early,mid,recent}.rs` (`55` flagship + `6` arcade in `sharbh`), `crates/sn-site/src/narratives/{mod,early,mid,recent}.rs` (`55` flagship + `6` arcade in `shulni`), `crates/pn-site/src/prangri/narratives/{mod,early,mid,recent}.rs` (`54` flagship + `6` arcade in `prangri`), and `crates/mn-site/src/narratives/{mod,early,mid,recent}.rs` (`54` flagship + `6` arcade in `mandrh`).

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Decision |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` policy semantics ground containment narratives and `srx-policy` references in game briefs. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Saltzer and Schroeder least privilege grounds route-scoped CSP airlocks and defense-in-depth game mappings. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Miller response-time bounds ground latency-budget narratives and `0 Hz` idle studio links. |
| [`10.1109/tvcg.2009.113`](https://doi.org/10.1109/tvcg.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD matrices ground accessibility controls and optics references across `prangri` games. |
