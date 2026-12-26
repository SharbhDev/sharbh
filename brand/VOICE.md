# Sharbh Verbal Identity Kit

* **Author:** Sarvex Jatasra
* **Date:** 2026-12-23
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design System](./DESIGN.md) | [Iconography](./ICONOGRAPHY.md) | [Social Kit](./social/README.md) | [Trademark Policy](../TRADEMARKS.md) | [Voice Spec](../design/voice.md) | [Narrative Playbook](../design/narrative.md)

> **License precedence:** All first-party `Sharbh` core code uses `Apache-2.0` per [LICENSE](../LICENSE) and [ADR-0019](../adr/0019-licensing.md). This rule overrides any outdated `MIT` label in other docs.

## Active Surface Copy

| Surface | Max Chars | Register | Copy |
| :--- | :--- | :--- | :--- |
| `og_title` | `60` | `Register A` | `Sharbh: Run agents locally. Keep secrets contained.` |
| `slogan_readme` | `60` | `Register A` | `Run agents locally. Keep secrets contained.` |
| `og_description` | `155` | `Register A` | `Local-first Rust runtime that isolates code agents from secrets. Apache-2.0. v0.0.1.` |
| `bio_x` | `160` weighted | `Register A` | `Local-first Rust runtime that isolates code agents from secrets. Apache-2.0. v0.0.1.` |
| `bio_linkedin_co` | `120` | `Register A` | `Local-first Rust runtime that isolates code agents from secrets. Apache-2.0.` |
| `bio_linkedin_about` | `250` words | `Register A` | `Sharbh is a local-first Rust runtime designed to isolate code agents and keep secrets outside child processes. One daemon coordinates desktop, terminal, mobile, tablet, CLI, web, and TV clients. It targets deny-by-default permissions, hidden test checks, and tamper-evident rollback. All first-party core code uses Apache-2.0. Status (v0.0.1): Specifications, design records, literature catalog, and pure-Rust check tools are public today. Packaged desktop and CLI releases start at v0.1.0.` |
| `bio_github` | `350` | `Register A` | `Local-first Rust runtime designed to isolate code agents and keep secrets outside child processes. Deny-by-default permissions, hidden test checks, and tamper-evident rollback. Apache-2.0. v0.0.1 holds specs and check tools.` |

* **Prerelease space:** `bio_x` plus a `24`-char `t.co` URL measures `117/160` at `v0.1.0-alpha.10`.
* **Deferred channels:** `Instagram`, `Threads`, and `YouTube` wait until those accounts publish posts.

## Cross-Trika Summary (`90/10` Act 1 and Act 2)

SharbhDev builds Sharbh as its main local-first Rust runtime for isolated code agents (Act 1, 90 percent focus). Two optional Act-2 Labs projects use Apache-2.0 behind public stop-loss gates. Shulni is a systems language with strict ISO C11 output. Prangri is a UI toolkit for Shulni (`.sn`) across desktop, web, TV, and ARM.

* **Shulni Voice Kit:** [https://github.com/SharbhDev/shulni/blob/main/brand/VOICE.md](https://github.com/SharbhDev/shulni/blob/main/brand/VOICE.md)
* **Prangri Voice Kit:** [https://github.com/SharbhDev/prangri/blob/main/brand/VOICE.md](https://github.com/SharbhDev/prangri/blob/main/brand/VOICE.md)

## Pronunciation, Spelling, Jargon, and Guardrails

* **Pronunciation:** `SHAHRB` (`/ʃɑːrb/`).
* **Spelling:** Write `Sharbh`, `Shulni` (not `Shulini` or `Shoolini`), and `Prangri`.
* **Prefixes:** Keep `srx`, `sn`, and `pn` out of brand-layer copy. Follow [TRADEMARKS.md](../TRADEMARKS.md) for the `prx` ban. `pg` is retired; use `pn` instead.
* **Author string:** Use plain ASCII `Sarvex Jatasra` in public, legal, and brand docs. Keep `Sarvex ☠ Jatasra` for Git commits only.
* **Origin notes:** Archival imagery rules stay in [Iconography](./ICONOGRAPHY.md) and [Sovereignty](../design/sovereignty.md) (`OQ-S3(b)`).
* **Canonical jargon map:** Reuse the `Mass Plain-English Translation Table` in [Narrative Playbook](../design/narrative.md) §5. Verbal-kit additions: `bootstrap oracle crates` -> `bootstrap test crates`, `CVD-safe` -> `colorblind-safe`, `zero lifetimes` -> `no manual lifetime annotations`, and `StranglerSeam` -> `renderer interface`.
* **Style:** Follow `ASD-STE100 Issue 9` (no contractions, no filler verbs, no promotional adjectives, no mythic terms in headlines).
