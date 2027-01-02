# Five-Site Feature and Design Audit and Modular Apps Showcase

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Draft (5-Stage EGM Review Resolved)
* **Date:** 2027-01-02
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Modular Apps](./apps.md) | [Websites](./websites.md) | [Editorial Redesign](./editorial.md) | [Web Platform](./portal.md) | [Feature Index](../features/README.md) | [ADR-0056](../adr/0056-apps.md)

---

## Overview

This design specifies a five-repository documentation and feature audit across `Tantrh/sharbh`, `Tantrh/prangri`, `Tantrh/shulni`, `Tantrh/mandrh`, and `Tantrh/tantrh`. It also specifies an offline `0 B JS` `/apps/` page on `tantrh.com` for the 14 modular application entries listed in `sharbh/apps/` (`ADR-0056`).

Developers read these five sites to evaluate Sharbh, its sibling repositories, and its extracted Rust engines. Every Tier-1 page keeps strict static invariants: `script-src 'none'`, `0 B` JavaScript, dark-default `nx.fc5e985af06b.css` (`<= 10,240 B` gz, `15 B` headroom), Rex tonal elevation, ASD-STE100 prose, and pre-GA claim guards.

---

## Glossary

| Term | Meaning |
| :--- | :--- |
| **`srx-site` / `pn-site` / `sn-site` / `mn-site` / `tn-site`** | Independent pure-Rust static site generators for `sharbh.dev`, `prangri.dev`, `shulni.dev`, `mandrh.dev`, and `tantrh.com`. |
| **`nx.css`** | Shared base stylesheet locked by SHA-256 across all five sites (`nx.fc5e985af06b.css`, `10,225 B` gz). |
| **Rex tonal elevation** | Surface contrast tokens (`--nx-lvl-1`, `--nx-well`, `--nx-ring`) used instead of `1px solid` box borders. |
| **Zone-1** | Public-facing web pages and copy subject to pre-GA claim guards and trademark checks. |
| **Tier-1** | Static routes served with `script-src 'none'` and `0 B` JavaScript (excludes isolated interactive sandboxes). |
| **Pre-GA claim guards** | Automated checks that block premature release claims, unshipped crate install commands, and internal IDs in Zone-1 copy. |
| **`OQ-S3` / `OQ-S3(b)`** | Open trademark-clearance item covering the 14 provisional Sanskrit module names. |
| **`Core 4`** | Four Layer 0 engines callable today via `srx --app <mode>` from a source build (`granth`, `shankh`, `netrh`, `sutrh`). |
| **`M2` / `M3`** | Downstream roadmap gates that precede standalone app graduation (`ADR-0056`). |
| **`HAVO`, `Checkers`, `Envelopes`, `Evolution`, `Speculate`, `Twin`** | Six existing Sharbh capability entries present in `features/catalog.yaml`. |
| **`srx-docgen`** | Zero-dependency Rust tool that syncs repository indexes and validates `features/catalog.yaml` XOR coverage. |
| **`srx-xtask wall`** | Pure-Rust check that enforces submodule and Track A/B boundary rules (`tools/srx-xtask/src/wall.rs`). |
| **`gh-pages`** | Secondary `srx-site` output target published at `tantrh.github.io/sharbh/`. |

---

## Locked Decisions

These six decisions govern the revised design:

1. **Visual contract:** Keep live dark-default Rex tonal elevation (`nx.fc5e985af06b.css`, `10,225 B` gz, cap `10,240 B` gz). This decision supersedes the flat-hairline proposal in `design/editorial.md` (`nx.1104b91ba98b.css`, `<= 8 KiB` gz) and the older `2c81960d82fc` digest in `design/websites.md`.
2. **`/apps/` host and format:** Host `/apps/` on `tantrh.com/apps/`. Read one canonical `apps.json` file (RFC 8785 JCS) exported by `sharbh` and checked by SHA-256 golden vectors. Generate `apps/index.html` and `assets/apps.<sha12>.css` into ephemeral `dist/` during `tn-site` build and deploy. Drop custom block YAML, committed generated HTML, `[prev, next]` rotation, and `:has()` tier filters.
3. **Doc-visibility policy:** Use one fail-closed `* **Status:**` leading-token classifier per product site generator. Do not add a vendored shared Rust crate (`docs_policy.rs`) or dual-file overlays.
4. **Sibling manifests:** Audit `prangri`, `shulni`, and `mandrh` against their native manifests (`prangri/features/ledger.yaml`, `shulni/.srx/gates.yaml` and `shulni/features/*.md`, `mandrh/features/README.md`). Keep `features/catalog.yaml` scoped strictly to `sharbh`.
5. **Navigation and redirect:** Keep `tantrh.com` top navigation at five slots (`Platform | Architecture | Research | Security | Investors`). Link `/apps/` from the `Platform` section and footer across all five sites. Add `301` redirects on `sharbh.dev/apps` and `sharbh.dev/apps/*` only after `tantrh.com/apps/` returns `HTTP/2 200`.
6. **Open Graph image:** Close `OQ-1` by reusing `site/assets/og-foundry-1200x630.jpg` in Wave C until trademark review clears.

---

## Open Questions

* None. All architectural, visual, data-format, and rollout decisions are resolved above.

---

## The Problem

Direct inspection of `origin/main` and checked-out submodules found seven defects:

1. **Over-ingestion on three product sites and under-ingestion on one.** `srx-site`, `pn-site`, and `sn-site` scan `design/` and `features/`, which publishes `Draft` RFCs, `Resolved` review reports, `Superseded` stubs, and `plan/` backlogs. `mn-site` uses static slug allowlists (`DESIGN_SLUGS`, `SPEC_SLUGS`, `ADR_SLUGS`, `LEARN_SLUGS`) in `mandrh/crates/mn-site/src/ingest.rs:127-205` and omits `mandrh/design/assurance.md` and `mandrh/features/README.md`.
2. **Broken links and tests under naive filtering.** Five checks assume full corpus emission: `verify_corpus_propagation` (`tools/srx-site/src/verify.rs:2124-2240`), `check_internal_links`, `load_guide_docs_covers_all_active_design_docs` (`ingest.rs:3241-3289`), `scan_dir_collections_cover_all_specs_adrs_features_and_principles` (`ingest.rs:3313-3372`), and `srx_docgen::features::validate_catalog` XOR checks (`tools/srx-docgen/src/features.rs:1245-1298`). In `features/catalog.yaml`, two `built_today` items cite Draft docs (`design/updater.md` at line `357` and `design/grounding.md` at line `2158`). By contrast, `design/browser.md:5` is `Implemented`, not `Draft`.
3. **Stale `design/apps.md` and `design/README.md` headers.** Line 6 of `design/apps.md` reads `* **Status:** Active (Wave 0 Complete & [ADR-0056](../adr/0056-apps.md) Accepted; Waves 1–3 Planned)`. However, lines `481–524` record Waves `0`, `1A–1E`, seven path-linked submodules, Waves `2A–2B`, and Wave 3 Item `17` tooling prep as complete in source. Only Item `18` remains deferred. `design/README.md:34` repeats the stale `Waves 1–3 Planned` text.
4. **Trademark hold and unextracted modules.** Zero of the 14 modules ship on `crates.io` or as standalone installers. Seven Layer 0 engines live in `apps/*` submodules (`granth`, `shankh`, `netrh`, `sutrh`, `shakh`, `shodh`, `suchi`). Seven domains have no extracted crate (`5` host-only Sharbh modules and `2` unextracted workspace domains). All 14 Sanskrit names sit under `OQ-S3(b)`, and `vyuhh` collides with `Vyuha`.
5. **Landing-page drift and live contradiction.** `build_gh_pages` Band 5 (`tools/srx-site/src/routes.rs:2601-2604`) uses hardcoded rows instead of `render_home_band5_rows` (which `build_website` already calls at `:3236-3245`). Both `build_gh_pages` (`routes.rs:2532`) and `build_website` (`routes.rs:3136`) display `Desktop / Mobile (Prangri)`, which contradicts `/labs/` (zero `Prangri` Cargo edges). `CapabilityMaturity::BuiltToday::label()` (`tools/srx-docgen/src/features.rs:76-83`) prints `"Built Today (Source)"` without `target_release` context.
6. **Quadratic sidebar HTML growth and `mn-site` cap split.** `render_doc_sidebar` embeds every document link into every document page (`O(N^2)` total bytes). `render_docs_hub` (`routes.rs:1500-1560`) emits one flat grid with non-filtering `data-roles`. `mandrh/crates/mn-site/src/lib.rs` sets `HTML_RAW_HARD_CAP = 128 * 1024` (`:43`) and `INDEX_HTML_GZIP_HARD_CAP = 150 * 1024` (`:45`). Measured `mandrh` docs are small today (`design/assurance.md` is largest at `14,508 B` raw / `5,914 B` gz), so a `60 KiB` gz prose cap suffices.
7. **Missing coverage telemetry and `/apps/` gap.** `tantrh.com` displays zero of the 14 `sharbh/apps/*` modules. `build-manifest.json` lacks document-visibility counters (`srx-site/src/manifest.rs` already emits `schema_version: 2`, while `sn-site/src/manifest.rs` emits `schema_version: 1`). `mn-site` lacks `verify_corpus_propagation`.

---

## Goals

* **Decouple delivery into three independent PR waves:** Ship `sharbh` content and honesty fixes (`Wave A`), per-repo doc visibility and bounded `/docs/` IA (`Wave B`), and `tantrh.com/apps/` (`Wave C`) independently.
* **Enforce one fail-closed status classifier:** Parse `* **Status:**` headers with explicit leading-token rules across `srx-site`, `pn-site`, `sn-site`, and `mn-site`. Apply the same partition to HTML, `sitemap.xml`, `llms.txt`, `llms-full.txt`, `rss.xml`, `/docs/search/`, and `--target gh-pages`.
* **Fix Draft citations at source:** Remove `Draft` doc links (`design/grounding.md`, `design/updater.md`) from `built_today` items in `features/catalog.yaml` rather than masking them behind `blob/main/` rewrites.
* **Bound docs navigation to `O(C)` per active category:** Replace global sidebars with a 2-level categorized hub and active-category sidebars capped at `25` sibling links per group.
* **Upgrade `mn-site` safely:** Replace static slug arrays with directory auto-scanning, add `verify_corpus_propagation`, and enforce `<= 60 KiB` gz on prose doc pages (`128 KiB` raw cap on `index.html` only).
* **Ship offline `0 B JS` `tantrh.com/apps/` from canonical `apps.json`:** Render three stacked sections (`Core 4`, `3` extracted crates, `7`-row table) into ephemeral `dist/` with route-scoped `assets/apps.<sha12>.css` (`<= 4,096 B` gz). Use plain-English headings, zero `:has()` filters, no `(OQ-S3)` ID in public prose, and `Task Board` without `vyuhh` until cleared.
* **Preserve all static invariants:** Keep `script-src 'none'`, `0 B` JavaScript, `nx.fc5e985af06b.css` (`<= 10,240 B` gz), `site.css <= 20,480 B` gz, Rex tonal elevation, 5-slot top navigation, ASD-STE100 prose, and pre-GA claim guards.

---

## Non-Goals

* Do not add cross-repo Cargo dependencies, vendored Rust modules (`docs_policy.rs`), dual-file overlays, or `repository_dispatch` PR bots.
* Do not publish standalone installers, `crates.io` commands, or `lib<name>_*` C-ABI promises before `M2`, `M3`, and `OQ-S3(b)` clear.
* Do not rewrite `nx.css` or `site.css`, change `tantrh.com`'s 5-slot top navigation, or clone the 14 `apps/*` submodules in `parity.yml`.
* Do not add JavaScript or `:has()` tier-filter widgets on `tantrh.com/apps/`.
* Do not display `Track A/B`, `ADR-*`, `FF-*`, `Wave N`, `OQ-S3`, `OQ-S3(b)`, `M2`, `M3`, or standalone uppercase `SRX` in Zone-1 copy.

---

## Critical User Journeys (CUJs)

### CUJ 1: Developer Evaluates Standalone Sharbh Modules on `tantrh.com/apps/`
* **Given:** A developer visits `https://tantrh.com/apps/` with JavaScript disabled.
* **When:** The browser loads `apps/index.html` and `assets/apps.<sha12>.css` under `script-src 'none'`.
* **Then:** The page displays three labeled sections with plain-English headings: `Core 4` runnable modes (`granth`, `shankh`, `netrh`, `sutrh`), `3` extracted crates (`shakh`, `shodh`, `suchi`), and one compact `7`-row table (`Task Board` omits `vyuhh`).
* **Then:** Every `srx --app <mode>` command states that it requires building `srx` from source. No `crates.io` install command appears. A plain-English notice marks names provisional pending trademark review.

### CUJ 2: Engineer Searches Active Documentation on a Product Site
* **Given:** A reader opens `/docs/` on `sharbh.dev`, `prangri.dev`, `shulni.dev`, or `mandrh.dev`.
* **When:** The reader opens a category hub and selects an active specification.
* **Then:** Draft RFCs, review reports, superseded stubs, and `plan/` backlogs do not appear in HTML, `sitemap.xml`, `llms.txt`, `llms-full.txt`, `rss.xml`, `/docs/search/`, or `gh-pages`. The sidebar lists only the active category (`<= 25` sibling links).

### CUJ 3: Maintainer Updates an App Entry or Doc Status Header
* **Given:** A maintainer edits a doc `* **Status:**` header or updates `apps.json` in `sharbh`.
* **When:** CI builds the product site and runs `Tantrh/tantrh` `parity.yml`.
* **Then:** A missing `* **Status:**` header fails the build. `parity.yml` reads live `build-manifest.json` files (fixed set of five manifests, zero submodule clones), checks `design_docs_unaccounted == 0`, and compares canonical `apps_catalog_sha256` against `tantrh`'s `apps.json` digest.

### CUJ 4: Maintainer Reverts One Wave
* **Given:** One site deploy introduces a regression after merge.
* **When:** The maintainer runs `git revert` on that single repository commit.
* **Then:** Because Waves A, B, and C merge as independent PRs, reverting one wave restores the prior output with zero cross-repo deadlock.

### CUJ 5: User Follows a Legacy `sharbh.dev/apps/` Link
* **Given:** A user opens `https://sharbh.dev/apps/` or `https://sharbh.dev/apps/<subpath>` after Wave C deploys.
* **When:** Cloudflare applies `WEBSITE_REDIRECTS`.
* **Then:** The host returns `HTTP/2 301` to `https://tantrh.com/apps/`. The destination returns `HTTP/2 200` with `script-src 'none'`.

---

## Technical Plan (Architecture)

### 1. System Architecture and Artifact-Boundary Flow

Each repository builds offline with zero cross-repo Cargo edges. `sharbh` owns the canonical `apps.json` export. `Tantrh/tantrh` consumes a vendored copy of `apps.json` verified by SHA-256 and renders `/apps/` into ephemeral `dist/`.

```mermaid
flowchart TD
  subgraph S["Tantrh/sharbh"]
    SRC["design/, specs/, adr/, features/"] --> SD["srx-docgen (XOR + label)"]
    SRC --> SX["srx-site (3-lane filter)"]
    APPS["apps.json (RFC 8785 JCS)"] --> SX
    WALL["srx-xtask wall (.gitmodules)"] --> APPS
    SX --> SM["sharbh.dev + build-manifest.json (v2)"]
  end

  subgraph SIB["Sibling Product Repos"]
    PN["prangri (pn-site)"] --> PM["prangri.dev + build-manifest.json"]
    SN["shulni (sn-site)"] --> NM["shulni.dev + build-manifest.json (v2)"]
    MN["mandrh (mn-site)"] --> MM["mandrh.dev + build-manifest.json"]
  end

  subgraph T["Tantrh/tantrh"]
    AJ["apps.json (SHA-256 locked)"] --> TN["tn-site render-apps (dist/)"]
    TN --> TM["tantrh.com/apps/ + assets/apps.sha12.css"]
    SP["site-parity.yaml"] --> PY["parity.yml"]
  end

  SM -. "HTTP manifest" .-> PY
  PM -. "HTTP manifest" .-> PY
  NM -. "HTTP manifest" .-> PY
  MM -. "HTTP manifest" .-> PY
  TM -. "HTTP 200 + manifest" .-> PY
  SM -. "301 /apps" .-> TM
```

### 2. Three-Lane Status Classifier and Link Policy

All four product generators parse the leading token of `* **Status:**` across their declared directories. The parser strips bold/link markers, matches two-word `Active Pointer` before `Active`, and accepts delimiters `' '`, `'('`, `':'`, `'—'`, or end-of-line.

| Lane | Leading Status Token / Path Rule | Output Behavior |
| :--- | :--- | :--- |
| **Lane 1 — Public Normative** | `Active`, `Accepted`, `Approved`, `Implemented` | Emit HTML, `sitemap.xml`, `llms.txt`, `llms-full.txt`, `rss.xml`, `/docs/search/`, and `gh-pages`. |
| **Lane 2 — Active Pointer** | `Active Pointer` | Emit pointer page (or redirect stub) linking the canonical sibling repo URL. Exclude from normative guide counts. |
| **Lane 3 — Excluded** | `Draft`, `Proposed`, `Superseded`, `Resolved`, `Non-Normative`, `*-review.md`, `plan/`, `design/reviews/` | Omit from all public outputs listed above. Do not recurse into `design/reviews/`. |
| **Error — Missing / Unknown** | Missing `* **Status:**` line or unrecognized leading token | **Fail the build immediately.** Never silently omit or default to `Active`. |

* **Scanned directories per repo:**
  * `sharbh`: `design/`, `specs/`, `adr/`, `features/` (non-recursive; `design/reviews/` excluded).
  * `prangri`: `design/`, `specs/`, `adr/`, `features/`, `principles/`, `research/`, `learn/`, `dossiers/`.
  * `shulni`: `design/`, `specs/`, `adr/`, `features/`.
  * `mandrh`: `design/`, `specs/`, `adr/`, `features/` (with explicit exception to ingest `features/README.md` at `/docs/features/`), `learn/`.
* **Existing `sanitize_href` behavior:** `build_doc_route_map` lives in `tools/srx-site/src/routes.rs:324-384`. `sanitize_href` (`tools/srx-site/src/markdown.rs:550-564`) already rewrites relative links absent from `route_map` to `https://github.com/Tantrh/<repo>/blob/main/{resolved}`. Before any rewrite occurs, checks validate local target existence in the worktree and preserve `#fragment` anchors while rejecting `..` escapes outside repo root. Public-to-Draft citations in `features/catalog.yaml` (`grounding.md`, `updater.md`) are fixed at source rather than rewritten.
* **Deprecated route policy:** When Lane 3 pruning removes previously live routes on a product site, emit `301` redirects to the nearest active index (`/docs/`) or return `410` via Cloudflare `_redirects` rather than silent `404`s.

### 3. Bounded Docs IA and `mn-site` Auto-Scan

* **2-level `/docs/` hub:** Group Lane 1 guides into five fixed categories (`Architecture`, `Security and Policy`, `Surfaces and UX`, `Operations`, `Subsystems`). Remove non-filtering `data-roles` attributes from `render_docs_hub`.
* **Category assignment:** Map `design/`, `adr/`, `specs/`, and `features/` entries via an explicit static table per repo. Fail the build on uncategorized Lane 1 slugs (zero silent fallback).
* **Bounded `O(C)` active-category sidebar:** Render only siblings inside the active category, capped at `25` links (split oversized categories into sub-groups at `25`). This keeps per-page sidebar bytes bounded to `O(C)` instead of `O(N)`.
* **`mn-site` auto-scan and caps:** Replace `DESIGN_SLUGS`, `SPEC_SLUGS`, `ADR_SLUGS`, and `LEARN_SLUGS` (`mandrh/crates/mn-site/src/ingest.rs:127-205`) with directory scanning and H1 title extraction (fallback `humanize_slug`). Keep `HTML_RAW_HARD_CAP = 128 * 1024` on `index.html` only. Replace `INDEX_HTML_GZIP_HARD_CAP` doc-wide usage with `PAGE_GZIP_HARD_CAP = 61_440` (`60 KiB` gz) for prose docs (measured max is `design/assurance.md` at `5,914 B` gz). Add `verify_corpus_propagation` inside `mn-site`.

### 4. Offline `tantrh.com/apps/` Showcase (`apps.json` + Ephemeral `dist/`)

* **Single source of truth (`apps.json`):** `sharbh` owns `apps.json` formatted strictly as RFC 8785 JCS (UTF-8, sorted object keys, no trailing spaces, trailing LF) and emits its SHA-256 digest (`apps_catalog_sha256`). One golden test vector lives in both `sharbh` and `tantrh`. All 14 entries carry:
  * `id` (unique lowercase slug, e.g., `"shankh"`)
  * `domain_name` (plain-English heading, e.g., `"Terminal Engine"`)
  * `repo_slug` (`"Tantrh/<id>"`, omitted in Zone-1 heading for `vyuhh` until cleared)
  * `tier` (enum: `"runnable_mode"` | `"extracted_crate"` | `"builtin_module"`)
  * `status_label` (`"In Source (v0.0.1)"`)
  * `standalone_cmd` (string for `runnable_mode` only, e.g., `"srx --app terminal"`; `null` for other tiers)
  * `source_build_note` (required whenever `standalone_cmd` is non-null: `"Requires building srx from source."`)
  * `workspace_crates` (sorted array of crate names; empty array `[]` when no crate exists)
  * `engine_repo_paths` (sorted array of `apps/<name>` submodule paths; empty array `[]` when built-in)
  * `wrapper_crates` (sorted array of wrapper crate paths, e.g., `["crates/srx-pty/src/lib.rs"]`)
  * `summary` (plain-English sentence, `<= 18` words)
  * Top-level `trademark_notice`: `"Module names are provisional pending trademark review."` (zero internal IDs)
  * Top-level `trademark_status`: enum (`"provisional"` | `"cleared"`)
* **Three stacked tiers (zero `:has()` filters):**
  1. **Runnable Modes (`Core 4`):** `Terminal Engine` (`shankh`: `srx --app terminal`), `Editor Engine` (`granth`: `srx --app editor`), `Chat Thread Engine` (`sutrh`: `srx --app chat`), and `Browser Engine` (`netrh`: `srx --app browser`). Rendered as elevated Rex cards (`--nx-lvl-1`, `--nx-well`, `--nx-ring`).
  2. **Extracted Crates (`3`):** `shakh`, `shodh`, `suchi` linked to `Tantrh/<slug>` source repos. Rendered as standard Rex cards.
  3. **Built-In Sharbh Modules (`7`):** One compact table listing the `5` host-only Sharbh modules and `2` unextracted workspace domains (`Task Board` omits `vyuhh` until trademark review clears).
* **Zone-1 claim checks in `tn-site check`:** Enforce case-insensitive word-boundary checks rejecting `ADR-\d+`, `FF-\d+`, `Wave\s+\d+`, `Track\s+[AB]`, `OQ-S3`, `OQ-S3\(b\)`, `M2`, `M3`, `lib[a-z0-9_]+`, `cargo add`, and standalone uppercase `SRX` in prose copy. Allow explicit disclaimers (`"not published on crates.io"`).
* **Ephemeral `dist/` build:** `tn-site render-apps --repo-root <dir> --out-dir <dir>` validates `apps.json` (rejects symlinks, duplicate IDs, unknown keys, missing required fields, max `64 KiB` input), writes `<out-dir>/apps/index.html`, and writes `<out-dir>/assets/apps.<sha12>.css` (`<= 4,096 B` gz). Generated HTML and hashed CSS are NOT committed into `site/`. `deploy.yml` runs `render-apps` before uploading `dist/`.
* **Cache rule:** Scope `Cache-Control: public, max-age=31536000, immutable` strictly to `/assets/apps.*.css` inside `_headers`.

### 5. Additive `build-manifest.json` Telemetry

* `srx-site/src/manifest.rs` already emits `"schema_version": 2`. Bump `sn-site/src/manifest.rs` from `1` to `2` (and verify `pn-site` and `mn-site` emit `schema_version: 2`).
* Emit four integer counters on every product site:
  * `design_docs_emitted` (Lane 1 count)
  * `design_docs_pointer_count` (Lane 2 count)
  * `design_docs_excluded` (Lane 3 count)
  * `design_docs_unaccounted = total_scanned - emitted - pointer - excluded` (must equal `0`)
* `sharbh` additionally emits `apps_catalog_sha256`. `tantrh` emits `apps_catalog_count` (`14`), `apps_catalog_sha256`, and `apps_page_gzip_bytes`.
* `parity.yml` fetches the five live HTTPS `build-manifest.json` endpoints (fixed set of five HTTP GETs, zero submodule clones). During Waves A and B, absent new fields trigger warnings only (`skip-if-absent`); Wave C flips them to hard failure.

---

## Alternatives Considered

* **Alternative A: Present all 14 `apps/*` modules as standalone crates or installers.**
  * *Trade-off:* Creates high top-level visibility, but falsely implies shipped `crates.io` packages when zero installers exist and seven modules have no extracted crate. Violates pre-GA claim guards.
* **Alternative B: Hand-edit static `site/apps/index.html` inside `Tantrh/tantrh`.**
  * *Trade-off:* Zero generator edits in `tn-site`, but duplicates 14 module descriptions manually and drifts from `sharbh` with no automated digest check.
* **Alternative C: Fetch `sharbh` or query GitHub API inside `tn-site` at build time.**
  * *Trade-off:* Avoids storing `apps.json` in `Tantrh/tantrh`, but breaks offline deterministic builds and introduces network timeouts and rate limits.
* **Alternative D1: Audit only `sharbh` and `tantrh` first without sibling repos.**
  * *Trade-off:* Smaller initial diff, but leaves `prangri`, `shulni`, and `mandrh` publishing internal noise and lacking `verify_corpus_propagation`. Solved instead by decoupling Waves A, B, and C as independent PRs.
* **Alternative D2: Keep manual slug allowlists (`DESIGN_SLUGS`, `SPEC_SLUGS`, `ADR_SLUGS`, `LEARN_SLUGS`).**
  * *Trade-off:* Tight control over emitted routes, but repeatedly drops new normative docs (such as `mandrh/design/assurance.md` and `mandrh/features/README.md`).
* **Alternative E: Host `/apps/` on `sharbh.dev/apps/` with a link from `tantrh.com`.**
  * *Trade-off:* Eliminates `apps.json` mirroring in `Tantrh/tantrh`, but hides reusable Layer 0 engines inside one product site instead of presenting the cross-suite catalog under `tantrh.com`.
* **Alternative F: Use YAML frontmatter `visibility:` instead of `* **Status:**` headers.**
  * *Trade-off:* Cleaner machine parsing, but requires migrating ~200+ existing ASD-STE100 header files across four repos to a second metadata format that duplicates `* **Status:**`.
* **Alternative G: Fail the build on every public-to-Draft reference instead of rewriting.**
  * *Trade-off:* Prevents `blob/main/` drift completely. Adopted for `features/catalog.yaml` `built_today` items (`B-5`), while preserving `sanitize_href`'s existing `blob/main/` fallback for non-normative historical footnotes inside prose docs.
* **Alternative H: Maintain a custom strict block-YAML `apps.yaml` mirror plus `[prev, next]` hash rotation.**
  * *Trade-off:* Human-editable YAML syntax, but requires a second bespoke zero-dependency parser in `tn-site`, breaks on flow arrays (`["srx-pty"]`), and forces a 4-commit rotation dance per row update. Replaced by canonical `apps.json` (RFC 8785 JCS) + ephemeral `dist/` build.

---

## Non-Functional Requirements

### Security, Privacy, and Compliance
* **Full Tier-1 CSP:** Serve `default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; connect-src 'none'; form-action 'none'; object-src 'none'` plus `Referrer-Policy: strict-origin-when-cross-origin` across all five sites. Allow `application/ld+json` only inside `<head>`. Preserve existing `! Content-Security-Policy` detach blocks on interactive Sandbox routes (`/learn/play/*`, `/learn/studio/*`, `/contain/replay/*`, `/play/*`).
* **Offline parser safety:** `tn-site render-apps` reads at most `64 KiB`, enforces zero network I/O, rejects symlinks, rejects duplicate/unknown keys, and writes only inside `--out-dir`.

### Performance and Size Budgets
* `nx.fc5e985af06b.css`: `10,225 B` gz (cap `10,240 B` gz; `15 B` headroom — read-only).
* `site.css`: `<= 20,480 B` gz.
* `assets/apps.<sha12>.css`: `<= 4,096 B` gz.
* `tantrh.com/apps/index.html`: `<= 32 KiB` gz.
* `mn-site` doc pages: `<= 60 KiB` gz (`61,440 B`); `index.html` retains `128 KiB` raw cap.
* `features.css`: `<= 4,096 B` gz (`FEATURES_CSS_GZIP_HARD_CAP`, `tools/srx-site/src/verify.rs:18`).

---

## Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
| :--- | :--- | :--- | :--- |
| External `404`s or anchor breakage from `blob/main/` rewrites | Medium | Low | Validate local target existence and `#fragment` before rewrite; fix `built_today` Draft links directly in `features/catalog.yaml`. |
| Lost bookmarks when Lane 3 pages leave live sites | Medium | Medium | Emit Cloudflare `_redirects` `301` to `/docs/` (or `410`) for pruned legacy URLs. |
| CDN cache skew during `parity.yml` live manifest fetches | Low | Low | Retry transient HTTP mismatch once with cache-busting query string and log exact manifest timestamp. |
| Trademark confusion from provisional Sanskrit names on `tantrh.com` | Low | High | Display plain-English primary headings, omit `vyuhh` on `Task Board`, and include plain-English provisional-name notice. |
| Schema drift between `sharbh/apps.json` and `tantrh/apps.json` | Low | Medium | Enforce identical RFC 8785 JCS SHA-256 golden test vector in both repos and hard-fail `parity.yml` starting Wave C. |
| `nx.css` headroom exhaustion (`15 B` remaining) | Medium | Medium | Keep `nx.css` read-only; place `/apps/` styles solely in route-scoped `assets/apps.<sha12>.css`. |

---

## Detailed Implementation Plan

Each wave merges as independent PRs so a single-wave revert restores prior state. Verified against `origin/main` inside `/Users/sarvex/Knowledge/sharbh` and checked-out submodules (`prangri`, `shulni`, `mandrh`). `Tantrh/tantrh` lives in a separate top-level clone and was not mounted locally during Stage 9B inspection.

### Wave A — `Tantrh/sharbh` Content and Honesty Fixes (Standalone PR)

1. **`design/apps.md` and `design/README.md`:**
   * Update `design/apps.md:6` to preserve the leading `Active (` token and ADR link:
     `* **Status:** Active (Waves 0–2B and Wave 3 Item 17 Prep Complete; [ADR-0056](../adr/0056-apps.md) Accepted; Item 18 Deferred Post-M2/M3/OQ-S3)`
   * Update `design/README.md:34` to match.
2. **`features/catalog.yaml` and `tools/srx-docgen/src/features.rs`:**
   * Add a `Modular Engines` capability in `features/catalog.yaml` owning `design/apps.md`.
   * Remove `- path: design/apps.md` from `non_product_design_docs` (`features/catalog.yaml:2340`) so `validate_catalog` (`tools/srx-docgen/src/features.rs:1245-1298`) passes XOR checks.
   * Fix the two `built_today` entries citing Draft docs (`design/updater.md` at `:357` and `design/grounding.md` at `:2158`): reclassify maturity or cite implemented source files/specs. (Leave `design/browser.md` unchanged; line `5` is `Implemented`.)
   * Update `CapabilityMaturity::BuiltToday::label()` (`tools/srx-docgen/src/features.rs:76-83`) from `"Built Today (Source)"` to `"In Source (v0.0.1)"` so docs and `features_page.rs` (`:194, :211, :249`) stay aligned. Optionally render `target_release` next to `m.label()` in `features_page.rs`.
3. **`tools/srx-site/src/routes.rs`:**
   * Fix `Desktop / Mobile (Prangri)` at line `2532` (`build_gh_pages`) and line `3136` (`build_website`) to `Desktop / Mobile (native Rust GPUI / C-ABI; Prangri Track B isolated)`.
   * Replace hardcoded Band 5 rows in `build_gh_pages` (`routes.rs:2601-2604`) with `render_home_band5_rows` (matching `build_website` at `:3236-3245`).

### Wave B — Doc Visibility, Bounded `/docs/` IA, and `mn-site` Auto-Scan (One PR per Product Repo)

4. **`Tantrh/sharbh` (`tools/srx-site/src/ingest.rs`, `routes.rs`, `manifest.rs`, `verify.rs`):**
   * Add fail-closed `* **Status:**` leading-token parser in `ingest.rs` (`Active Pointer` before `Active`; fail build on missing/unknown header).
   * Exclude Lane 3 docs from `build_doc_route_map` (`routes.rs:324-384`); reuse existing `sanitize_href` (`markdown.rs:550-564`) with local-existence and `#fragment` validation.
   * Update `render_docs_hub` (`routes.rs:1500-1560`) to the 2-level 5-category hub and remove `data-roles`. Scope `render_doc_sidebar` to active category (`<= 25` siblings). Keep existing `humanize_slug` fallback (`routes.rs:1536-1545`).
   * Update `verify_corpus_propagation` (`verify.rs:2124-2240`) to check `sitemap.xml`, `llms.txt`, `llms-full.txt`, `rss.xml`, `docs/search/index.html`, and `--target gh-pages`.
   * Emit `design_docs_emitted`, `design_docs_pointer_count`, `design_docs_excluded`, and `design_docs_unaccounted` inside `manifest.rs` (already `schema_version: 2`).
   * Update the three breaking unit tests in `ingest.rs`: `load_guide_docs_covers_all_active_design_docs` (`:3241-3289`), `scan_dir_collections_cover_all_specs_adrs_features_and_principles` (`:3313-3372`), and `every_curated_guide_has_dedicated_docs_hub_eyebrow` (`:3292-3311`).
5. **`Tantrh/prangri` (`crates/pn-site/src/prangri/ingest/docs.rs`, `routes/hubs.rs`, `routes/docs_routes.rs`, `routes/reference.rs`, `routes/shell.rs`, `routes/home.rs`, `core/verify/corpus.rs`):**
   * Replace fail-open `"Active"` default (`ingest/docs.rs:309`) with the fail-closed 3-lane parser across all 8 declared dirs.
   * Update `render_docs_hub` (`routes/hubs.rs:183`), doc routes, sidebar, and homepage reconciliation against `features/ledger.yaml`.
   * Emit `design_docs_*` counters in `pn-site`'s manifest emitter and update `verify_corpus_propagation`.
6. **`Tantrh/shulni` (`crates/sn-site/src/ingest.rs`, `routes.rs`, `manifest.rs`, `verify.rs`):**
   * Apply the 3-lane parser and bounded 2-level `/docs/` hub + active-category sidebar.
   * Reconcile homepage highlights against `features/*.md` and `GateLedger` (`primary`, `pqc`).
   * Bump `manifest.rs` from `schema_version: 1` to `2` and emit `design_docs_*` counters.
7. **`Tantrh/mandrh` (`crates/mn-site/src/docs.rs` [create], `ingest.rs`, `lib.rs`):**
   * Replace static `DESIGN_SLUGS`, `SPEC_SLUGS`, `ADR_SLUGS`, `LEARN_SLUGS` (`ingest.rs:127-205`) with auto-scanning under the 3-lane parser, H1 title extraction, and explicit `features/README.md` route `/docs/features/`.
   * Extract doc hub and cluster-sidebar rendering into `docs.rs`. Add `verify_corpus_propagation` and `design_docs_*` manifest counters.
   * Keep `HTML_RAW_HARD_CAP = 128 * 1024` (`lib.rs:43`) on `index.html` only; enforce `PAGE_GZIP_HARD_CAP = 61_440` (`60 KiB` gz) on prose doc pages. Reconcile homepage highlights against `features/README.md`.

### Wave C — Canonical `apps.json`, `tantrh.com/apps/`, Redirects, and `parity.yml`

8. **`Tantrh/sharbh` (`apps.json` [create], `tools/srx-xtask/src/wall.rs`, `tools/srx-site/src/manifest.rs`, `tools/srx-site/src/routes.rs`):**
   * Generate canonical `apps.json` (RFC 8785 JCS) with all 14 entries and golden SHA-256 test vector.
   * Extend `tools/srx-xtask/src/wall.rs` to parse `.gitmodules` against `APP_SUBMODULE_DIRS` (`14` entries) and accept `--manifest <path>` to verify `apps_catalog_sha256`.
   * Emit `apps_catalog_sha256` inside `build-manifest.json`.
   * Wait until `tantrh.com/apps/` returns `HTTP/2 200`, then add `/apps https://tantrh.com/apps/ 301` and `/apps/* https://tantrh.com/apps/ 301` to `WEBSITE_REDIRECTS` (`routes.rs:24`) and add the `/apps/` link to both `compact_footer` (`:843-856`) and full footer (`:858-906`) in `page_shell_with_meta`.
9. **`Tantrh/tantrh` (`apps.json` [create], `crates/tn-site/src/apps.rs` [create], `main.rs`, `assets/apps.css`, `_headers`, `sitemap.xml`, `llms.txt`, `deploy.yml`, `site/*.html`, `site-parity.yaml`, `.github/workflows/parity.yml`):**
   * Copy canonical `apps.json` and golden SHA-256 vector from `sharbh`.
   * Add `tn-site render-apps --repo-root <dir> --out-dir <dir>` (zero external crates, symlink-safe, `<= 64 KiB` input) outputting `<out-dir>/apps/index.html` and `<out-dir>/assets/apps.<sha12>.css` (`<= 4,096 B` gz). Do not commit generated HTML or hashed CSS into `site/`.
   * Wire `render-apps` into `deploy.yml` before upload. Add `/assets/apps.*.css` immutable cache header in `_headers`.
   * Register `https://tantrh.com/apps/` in `sitemap.xml`, `llms.txt`, `site/index.html` (`Platform` section), and the `Tantrh Suite` footer across `site/index.html`, `site/about/index.html`, `site/security/index.html`, and `site/investors/index.html`.
   * Update `site-parity.yaml` with `apps_css_gzip_cap_bytes: 4096` and `route_ownership.apps`. Update `.github/workflows/parity.yml` to fetch the five live HTTPS `build-manifest.json` files, require `design_docs_unaccounted == 0`, enforce `apps_catalog_sha256` match, and verify `HTTP/2 200` on `tantrh.com/apps/` plus `301` on `sharbh.dev/apps/`.

### Verification Plan

* **`sharbh`:** Run `cargo test --manifest-path tools/srx-site/Cargo.toml` (unit and integration tests), `cargo test --manifest-path tools/srx-docgen/Cargo.toml`, `cargo xtask docs check`, and `cargo xtask wall check`. Verify zero matches for `Desktop / Mobile (Prangri)` in `tools/srx-site/src/routes.rs`.
* **`prangri`:** Run `cargo test --manifest-path crates/pn-site/Cargo.toml` (confirm missing `Status:` fails build and `design_docs_unaccounted == 0`).
* **`shulni`:** Run `cargo test --manifest-path crates/sn-site/Cargo.toml` (confirm `schema_version == 2` and `design_docs_unaccounted == 0`).
* **`mandrh`:** Run `cargo test --manifest-path crates/mn-site/Cargo.toml` (confirm `design/assurance.md` and `features/README.md` emit under `<= 60 KiB` gz).
* **`tantrh`:** Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --manifest-path crates/tn-site/Cargo.toml` (test banned Zone-1 tokens, invalid JSON/symlinks/duplicate IDs, and golden SHA-256 vector), and `tn-site check`.
* **Live Parity & Visual QA:** Run `Tantrh/tantrh` `parity.yml`. Inspect `https://tantrh.com/apps/` and one `/docs/` hub per product site at `1280x800` and `375x812` in dark and light modes: confirm zero horizontal overflow, zero console errors, `>= 4.5:1` luminance contrast, Rex tonal elevation, and `HTTP/2 200` / `301` headers.

---

## Research Evidence Base

These catalog papers ground the inherited static-site guardrails (CSP minimization, palette separability, and interactive latency targets):

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| Machado, Oliveira, & Fernandes (2009), [`10.1109/tvcg.2009.113`](https://doi.org/10.1109/tvcg.2009.113) | `adopt` | [editor](../research/editor.md) | Grounds linear-RGB CVD simulation matrices for chromatic palette separability (separate from WCAG `4.5:1` luminance contrast checks). |
| Liu et al. (2023), [`2306.05499v3`](https://arxiv.org/abs/2306.05499v3) | `threat` | [security](../research/security.md) | Documents indirect prompt-injection threat classes in LLM-integrated applications; Tier-1 `script-src 'none'` applies least-privilege CSP minimization independently. |
| Miller (1968), [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Sets the `< 100 ms` interactive response threshold informing fast static page loads and bounded `O(C)` category sidebars. |
