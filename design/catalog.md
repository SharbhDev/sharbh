# Five-Site Feature and Design Audit and Modular Apps Showcase

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Draft
* **Date:** 2027-01-02
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Modular Apps](./apps.md) | [Websites](./websites.md) | [Web Platform](./portal.md) | [Feature Index](../features/README.md) | [ADR-0056](../adr/0056-apps.md)

---

## Overview

This design defines a five-repository documentation and feature audit across `Tantrh/sharbh`, `Tantrh/prangri`, `Tantrh/shulni`, `Tantrh/mandrh`, and `Tantrh/tantrh`. It also specifies an offline, `0 B JS` `/apps/` showcase on `tantrh.com` for the 14 modular application entries listed in `sharbh/apps/` (`ADR-0056`).

Developers use these five sites to evaluate Sharbh, sibling research tracks, and extractable pure-Rust engines. Every page keeps strict static guarantees: `script-src 'none'`, `0 B` Tier-1 JS, locked dark-default `nx.css` (`fc5e985af06b`), Rex tonal elevation, ASD-STE100 prose, and pre-GA honesty guards.

---

## The Problem

Direct inspection of `origin/main` and checked-out submodules surfaced seven concrete defects across the five websites:

1. **Over-ingestion on three product sites and under-ingestion on one.** `srx-site`, `pn-site`, and `sn-site` already auto-scan `design/*.md` and `features/*.md`. Those three sites publish internal noise: `Draft` RFCs, `Resolved` review verdicts (`audit.md`, `verdict.md`, `critique.md`, `*-review.md`), `Superseded` stubs, ops memos, and `plan/` backlogs. Only `mn-site` uses static slug allowlists (`DESIGN_SLUGS`, `SPEC_SLUGS`, `ADR_SLUGS`, `LEARN_SLUGS`), and it drops `mandrh/design/assurance.md` and `mandrh/features/README.md`.
2. **Broken links and ratchets under naive filtering.** Five fail-closed checks enforce 1:1 corpus emission today: `verify_corpus_propagation`, `check_internal_links`, `load_guide_docs_covers_all_active_design_docs`, `every_curated_guide_has_dedicated_docs_hub_eyebrow`, and `srx-docgen` XOR coverage. Active documents link `./verdict.md`, and `features/catalog.yaml` cites Draft docs (`grounding.md`, `browser.md`, `updater.md`) inside `built_today` items.
3. **Stale `design/apps.md` header and missing `tantrh.com/apps/`.** Line 6 of `design/apps.md` reads `Wave 0 Complete; Waves 1–3 Planned`, while lines 486–521 record Waves 0, 1A–1E, seven path-linked submodules, and Waves 2A–2B (`srx --app <mode>`) as complete in source. `tantrh.com` displays zero of the 14 `apps/*` modules.
4. **Trademark hold and pre-GA credibility risk.** Zero of the 14 modules ship on `crates.io` or as standalone installers. Seven domains have no extracted crate (`5` are non-standalone host modules). All 14 Sanskrit names are held under `OQ-S3(b)`, and `Vyuhh` collides with `Vyuha`. Internal labels (`Wave 0`, `ADR-*`, `FF-*`, `Track A/B`) trigger Zone-1 checks.
5. **Landing-page drift and a live contradiction.** `sharbh`'s `build_gh_pages` Band 5 hardcodes four rows instead of reading `features/catalog.yaml`. `design/apps.md` sits in `non_product_design_docs`. The `sharbh.dev` homepage claims `Desktop / Mobile (Prangri)` while `/labs/` states zero `Prangri` Cargo edges. `built_today` UI labels clash with `v0.0.1` pre-ADE status.
6. **`O(N^2)` sidebar bloat and `mn-site` raw HTML cap.** `render_doc_sidebar` embeds all 200+ document links inside every doc page, and `render_docs_hub` renders one flat grid with non-filtering `data-roles`. `mn-site` enforces `HTML_RAW_HARD_CAP = 128 KiB` uncompressed on every page, blocking auto-ingestion of large design documents.
7. **Missing coverage telemetry and `tantrh.com` build drift.** `build-manifest.json` reports zero counters for emitted vs. filtered design docs or `/apps/` provenance. `mn-site` lacks `verify_corpus_propagation`. Hand-editing `site/apps/index.html` inside `Tantrh/tantrh` drifts immediately from `sharbh`.

---

## Goals

* **Three-lane header-driven doc visibility:** Normalize `* **Status:**` headers across all four product repos (including `design/apps.md` line 6) and apply one fail-closed classifier (`Public Normative`, `Active Pointer`, `Excluded`) across `ingest`, `verify_corpus_propagation`, `sitemap.xml`, `llms.txt`, and `/docs/search/`.
* **Zero broken internal links after pruning:** Automatically rewrite inbound relative Markdown links targeting excluded docs to `https://github.com/Tantrh/<repo>/blob/main/<relpath>` inside `build_doc_route_map`.
* **`mn-site` auto-scan and split page caps:** Replace static slug arrays in `mn-site` with directory auto-scanning and `verify_corpus_propagation`. Apply the `128 KiB` raw cap strictly to `index.html`, and verify doc pages against `153,600 B` gzip.
* **Bounded docs navigation:** Replace global 200-link sidebars and flat `/docs/` dumps with a 2-level categorized hub and an active-cluster sidebar.
* **Source-verified landing and feature sync:** Remove hardcoded `sharbh` `build_gh_pages` Band 5 rows, surface missing built capabilities inside the existing 10 `features/catalog.yaml` domains, qualify `built_today` labels as `In Source (v0.0.1)`, fix the `Desktop / Mobile (Prangri)` contradiction, and align sibling landings with native manifests (`ledger.yaml`, `gates.yaml`, `reference-facts.yaml`, `features/*.md`).
* **Offline `0 B JS` `tantrh.com/apps/` showcase:** Author strict 2-space block YAML `apps.yaml` in `Tantrh/tantrh`, render `/apps/index.html` via zero-dependency `tn-site`, style it with route-scoped `assets/apps.<sha12>.css` (`<= 4,096 B` gz), apply Function-First headings with 3-tier stratification (`Core 4` runnable modes, `3` extracted crates, compact `7`-row built-in modules table), include an `OQ-S3(b)` provisional-name notice, and add `301 /apps -> https://tantrh.com/apps/` on `sharbh.dev` after `tantrh.com/apps/` returns `200 OK`.
* **`O(1)` cross-repo parity telemetry:** Emit `design_docs_*` coverage counters plus `apps_inventory` and `apps_catalog_sha256` inside `build-manifest.json` (`schema_version: 2`, additive). Verify `tantrh/apps.yaml` against `sharbh` in `parity.yml` via `allowed_apps_catalog_sha256: [prev, next]` with zero extra submodule clones.
* **Zero regression on site invariants:** Preserve `0 B` Tier-1 JS, `script-src 'none'`, read-only `nx.css` (`fc5e985af06b`, `<= 10,240 B` gz), `site.css <= 20,480 B` gz, Rex tonal elevation, 5-slot top navigation, ASD-STE100 prose, and `verify.rs` claim guards.

---

## Non-Goals

* Do not modify locked `nx.css` (`fc5e985af06b`) or redesign the `tantrh.com/` four-pillar homepage.
* Do not publish `crates.io` install commands, standalone installer downloads, `lib<name>_*` C-ABI claims, or internal wave IDs (`Wave N`, `ADR-*`, `FF-*`, `Track A/B`) on Zone-1 surfaces before `M2`, `M3`, and `OQ-S3` / `OQ-S3(b)` clear.
* Do not add cross-repo Cargo dependencies or clone the 14 `apps/*` submodules inside `parity.yml`.
* Do not rewrite `tn-site` into a full static-site generator for `tantrh.com`'s existing four static HTML pages.
* Do not publish `Draft` RFCs, Goldfish review reports, ops/GTM memos, or `plan/` backlogs on public docs sites.
* Do not port `features/catalog.yaml` or its filter UI to `prangri`, `shulni`, or `mandrh`.

---

## Open Questions

All six architectural decisions from `concepts_brief.md` are locked:
1. **`/apps/` placement:** `tantrh.com/apps/` (`Modular Engines & Standalone Modes`), Function-First headings, 3-tier stratification, live `sharbh/crates/*` evidence, and `OQ-S3(b)` airlock.
2. **`Status:` matrix and link policy:** 3-lane fail-closed classifier (`Active`/`Accepted`/`Approved`/`Implemented`, `Active Pointer`, and excluded denylist) with GitHub-blob link rewriting.
3. **Sibling `features/` model:** Native sibling manifests (`ledger.yaml`, `gates.yaml`, `reference-facts.yaml`, `features/*.md`); `features/catalog.yaml` stays Sharbh-only.
4. **Top-nav and redirect topology:** Keep `tantrh.com`'s 5-slot top nav unchanged (link `/apps/` from Platform/Architecture and Footer); add `301 /apps -> https://tantrh.com/apps/` on `sharbh.dev` after live `200 OK`.
5. **CSS and `mn-site` cap policy:** Route-scoped `assets/apps.<sha12>.css` (`<= 4,096 B` gz); `mn-site` `128 KiB` raw cap on `index.html` and `153,600 B` gzip cap on doc pages.
6. **Phase 0 baseline:** Completed against `origin/main` (`tantrh` `71f89e42374b`, `prangri` `1da9893d75c1`, `shulni` `ad556150de89`, `mandrh` `2ed52a4155a7`, `sharbh` `3674219983df`).

Remaining open item for Step 5:
* **OQ-1 (Open):** Generate a dedicated `assets/og/apps.png` (`<= 65,536 B`) in Wave 1 of `/apps/`, or reuse `assets/og-foundry-1200x630.jpg` until `OQ-S3(b)` clears?

---

## Critical User Journeys (CUJs)

### CUJ 1: Developer Discovers Modular Engines on `tantrh.com/apps/`

* **Given:** A developer visits `https://tantrh.com/apps/` with JavaScript disabled.
* **When:** The page loads with `script-src 'none'` and route-scoped `assets/apps.<sha12>.css`.
* **Then:** The visitor sees plain-English Function-First headings grouped into three honest tiers (`Core 4` runnable via `srx --app <mode>`, `3` extracted internal crates, and a compact `7`-row built-in Sharbh modules table), secondary `Tantrh/<slug>` repo links, live `Tantrh/sharbh` source links, zero `crates.io` promises, and an explicit pre-GA plus provisional-name (`OQ-S3`) notice.

### CUJ 2: Reader Browses `/docs/` Without Internal Noise or Broken Links

* **Given:** A reader opens `/docs/` on `sharbh.dev`, `prangri.dev`, `shulni.dev`, or `mandrh.dev`.
* **When:** The reader selects a category and opens an active design guide that cites a `Draft` doc or `Resolved` review verdict.
* **Then:** The 2-level hub and active-cluster sidebar display only Lane 1 documents (no `Draft` RFCs, reviews, or `plan/` backlogs, and no 200-link sidebar dump). Links to excluded docs open their canonical GitHub `blob/main` URL instead of returning `404`.

### CUJ 3: Maintainer Edits a Doc Header or App Submodule

* **Given:** A maintainer flips a doc's `* **Status:**` line or updates an `apps/*` submodule entry in `sharbh`.
* **When:** `cargo test` and `Tantrh/tantrh` `parity.yml` run.
* **Then:** Unclassified or missing `Status:` headers fail the build immediately (`design_docs_unaccounted == 0`), and `apps_catalog_sha256` drift surfaces a field-level diff between `sharbh`'s `build-manifest.json` and `tantrh/apps.yaml`.

### CUJ 4: Evaluator Compares Landing Claims Against Built Source

* **Given:** A technical evaluator reads `sharbh.dev/`, `prangri.dev/`, `shulni.dev/`, and `mandrh.dev/`.
* **When:** The evaluator inspects homepage feature rows, capability badges, and architecture claims.
* **Then:** Every claim matches source-of-truth manifests (`features/catalog.yaml` or native sibling manifests), `built_today` renders as `In Source (v0.0.1)` with target release, and `sharbh.dev/` contains zero `Prangri` linkage contradiction.

### CUJ 5: Operator Executes Zero-Downtime Five-Repo Rollout

* **Given:** Changes span five independent repositories with live `parity.yml` checks.
* **When:** The operator rolls out Waves 1 through 4 (`Expand -> Migrate -> Contract`).
* **Then:** `tantrh.com/apps/` returns `HTTP/2 200` before `sharbh.dev` enables `/apps` redirects or cross-links, dual-hash `allowed_apps_catalog_sha256` prevents CI deadlocks during updates, and every rollback uses a clean single-repo `git revert`.

---

## Technical Plan (Architecture)

### 1. System Architecture and Artifact-Boundary Flow

Each repository builds 100% offline with zero cross-repo Cargo dependencies. `Tantrh/tantrh` `parity.yml` verifies invariants at the emitted artifact boundary (`build-manifest.json`, live HTTP headers, and dual-hash locks).

```mermaid
flowchart TD
    S["Tantrh/sharbh (design, features, apps/*)"] --> SB["srx-site build"]
    P["Tantrh/prangri (design, ledger.yaml)"] --> PB["pn-site build"]
    N["Tantrh/shulni (design, features/*.md)"] --> NB["sn-site build"]
    M["Tantrh/mandrh (design, features/README.md)"] --> MB["mn-site build"]

    SB --> SM["sharbh.dev + build-manifest.json (apps_inventory, apps_catalog_sha256)"]
    PB --> PM["prangri.dev + build-manifest.json"]
    NB --> NM["shulni.dev + build-manifest.json"]
    MB --> MM["mandrh.dev + build-manifest.json"]

    Y["Tantrh/tantrh/apps.yaml"] --> TB["tn-site render-apps + check"]
    TB --> TM["tantrh.com/apps/ + assets/apps.hash.css + build-manifest.json"]

    SP["site-parity.yaml (allowed_nx_css_sha256, allowed_apps_catalog_sha256)"] --> PY["parity.yml (O(1) artifact checks)"]
    SM --> PY
    PM --> PY
    NM --> PY
    MM --> PY
    TM --> PY
```

### 2. Three-Lane `* **Status:**` Classifier and Automatic Link Rewriting

All four product site generators (`srx-site`, `pn-site`, `sn-site`, `mn-site`) enforce one fail-closed leading-token parser on every Markdown file under `design/`, `specs/`, `adr/`, and `features/`:

| Lane | Matching Leading Token / Rule | Site Behavior |
| :--- | :--- | :--- |
| **Lane 1 — Public Normative** | `Active`, `Accepted`, `Approved`, or `Implemented` (excluding `Active Pointer`, `*-review.md`, and `non_product_design_docs`) | Emit HTML route; index in `/docs/`, `sitemap.xml`, `llms.txt`, and `/docs/search/`. |
| **Lane 2 — Active Pointer** | `Active Pointer` (cross-repo stub pointing to `shulni`, `prangri`, or `mandrh`) | Emit minimal outbound canonical pointer link or `301` redirect; exclude from local search body counts. |
| **Lane 3 — Excluded** | `Draft`, `Proposed`, `Superseded`, `Resolved`, `Non-Normative`, `*-review.md`, `plan/`, ops/GTM memos, or missing header | Omit from site output, `sitemap.xml`, `llms.txt`, and `/docs/search/`. Fail the build if header is missing. |

* **Inbound Link Rewriting:** Before `check_internal_links` runs, `build_doc_route_map` maps every Lane 3 relative Markdown target (for example, `./verdict.md` or `../design/browser.md`) to `https://github.com/Tantrh/<repo>/blob/main/<relpath>`. Active pages never produce `404` links when referencing internal drafts or reviews.
* **Ratchet Alignment:** `verify_corpus_propagation`, `load_guide_docs_covers_all_active_design_docs`, and `srx-docgen` consume the same Lane 1 / Lane 2 / Lane 3 partition. `every_curated_guide_has_dedicated_docs_hub_eyebrow` derives eyebrows from header metadata with a deterministic `humanize_slug` fallback so adding a doc never requires manual Rust match-arm churn.

### 3. Bounded Docs IA, `mn-site` Auto-Scan, and Split Page Caps

* **2-Level `/docs/` Hub:** Group Lane 1 guides into fixed domain categories (Architecture, Security and Policy, Surfaces and UX, Operations, Subsystems) with per-category counts. Remove non-filtering `data-roles="intern dev arch pm"` attributes from the hub cards.
* **Active-Cluster Sidebar:** Replace the global 200+ link `render_doc_sidebar` dump with a two-part sidebar: (a) top-level category links (`<= 8` items) and (b) sibling pages inside the active category only. This eliminates `O(N^2)` HTML growth.
* **`mn-site` Parity Upgrade:** Replace static `DESIGN_SLUGS`, `SPEC_SLUGS`, `ADR_SLUGS`, and `LEARN_SLUGS` arrays in `mandrh/crates/mn-site/src/ingest.rs` with directory auto-scanning under the 3-lane classifier. Add `verify_corpus_propagation` inside `mn-site` and extract doc rendering out of `mn-site/src/lib.rs` into dedicated modules (`docs.rs`).
* **`mn-site` Split Page Caps:** Apply `HTML_RAW_HARD_CAP = 128 * 1024` strictly to `index.html`. Check generated doc pages against `PAGE_GZIP_HARD_CAP = 153_600` bytes (matching `srx-site`).

### 4. Offline `tantrh.com/apps/` Showcase (`apps.yaml` + `tn-site`)

`Tantrh/tantrh` keeps its four existing static HTML pages hand-maintained. `crates/tn-site` stays zero-dependency pure Rust and gains strictly two deterministic subcommands: `render-apps` (generates `site/apps/index.html` and `site/assets/apps.<sha12>.css`) and an extended `check` (asserts byte-exact match against committed `site/apps/index.html`).

* **Strict 2-Space Block YAML Schema (`apps.yaml`):**

```yaml
schema_version: 1
trademark_notice: "Names are provisional pending Class 9/42 review (OQ-S3)."
apps:
  - id: "shankh"
    tier: "runnable_mode"          # runnable_mode | extracted_crate | builtin_module
    domain_name: "Terminal Engine" # Zone-1 primary heading (Function-First)
    repo_slug: "shankh"            # Secondary monospaced ID: Tantrh/shankh
    trademark_status: "pending_oq_s3b"
    status_label: "In Source (v0.0.1)"
    standalone_cmd: "srx --app terminal"
    workspace_crates: ["srx-pty"]
    evidence_paths: ["crates/srx-pty/src/lib.rs"]
    sharbh_route: "https://sharbh.dev/features/"
    summary: "Headless terminal VT core and multiplexed PTY peer."
```

* **Three-Tier Stratification (14 Entries):**
  1. **Runnable Standalone Modes (Core 4):** `Terminal Engine` (`shankh`), `Text Editor Engine` (`granth`), `Agent Thread Engine` (`sutrh`), `Browser Viewport Engine` (`netrh`). Rendered as lifted Rex-elevation cards with copyable `srx --app <mode>` commands, live `Tantrh/sharbh` source links, and secondary `Tantrh/<slug>` repo links.
  2. **Extracted Internal Crates (3):** `VCS and Worktree Engine` (`shakh`), `Debugger Protocol Codec` (`shodh`), `Search and Graph Index` (`suchi`). Rendered as medium cards linking directly to compiled workspace crates and extraction repos.
  3. **Built-In Sharbh Modules (7):** `Diff and Review` (`bhedh`), `Outliner and Notes` (`kramh`), `Diagram Preview` (`chitr`), `Task Board` (`vyuhh`), `Tabular Explorer` (`sarni`), `Voice Dictation` (`swarh`), `Collab Room` (`sabha`). Rendered as one compact horizontal table with zero standalone installer claims.
* **`OQ-S3(b)` Trademark Airlock and Zone-1 Hygiene:** Primary headings always show `domain_name` (plain English). `Tantrh/<repo_slug>` appears only as secondary monospaced metadata while `trademark_status == pending_oq_s3b`. Reject `crates.io`, `cargo add`, `lib<name>_*`, `ADR-*`, `FF-*`, `Wave N`, and standalone uppercase `SRX` inside `tn-site check`.
* **Route-Scoped CSS (`assets/apps.<sha12>.css`):** Keep `nx.css` (`fc5e985af06b`) and `site.css` untouched. Load `assets/apps.<sha12>.css` (`<= 4,096 B` gz, Rex `--nx-lvl-1` / `--nx-well` / `--nx-ring` tokens, zero `1px solid` wireframe boxes, precomputed `O(T + R)` `:has()` tier filter controls) solely on `/apps/`. Register `/assets/apps.*` immutable caching in `_headers`.
* **Navigation & Cross-Links:** Keep `tantrh.com`'s 5-slot top navigation unchanged (`Platform | Architecture | Research | Security | Investors`). Link `/apps/` from the Platform/Architecture sections and the Footer `Tantrh Suite` block across all five sites. Add `301 /apps -> https://tantrh.com/apps/` and `301 /apps/* -> https://tantrh.com/apps/` in `sharbh`'s `_redirects` after live `tantrh.com/apps/` verification.

### 5. Additive `build-manifest.json` Telemetry (`schema_version: 2`)

Every product site emits additive audit counters (zero breaking changes to existing keys):
* `design_docs_emitted`
* `design_docs_filtered_draft`
* `design_docs_filtered_review`
* `design_docs_pointer_count`
* `design_docs_unaccounted` (must equal `0`)

`sharbh` additionally emits `apps_inventory` (sorted list of the 14 `{ id, tier, status_label, workspace_crates }` records verified against `.gitmodules` by `srx-xtask`) and `apps_catalog_sha256`. `tantrh` emits `apps_catalog_count` (`14`), `apps_yaml_sha256`, `apps_catalog_sha256` (matching `sharbh`'s canonical digest), and `apps_page_gzip_bytes`.

`site-parity.yaml` adds `allowed_apps_catalog_sha256: [prev, next]` so `parity.yml` validates cross-repo `/apps/` parity in `O(1)` by reading emitted manifests without cloning `sharbh` or the 14 `apps/*` submodules.

### 6. Four-Wave `Expand -> Migrate -> Contract` Rollout

1. **Wave 1 — `Tantrh/tantrh` (Expand):** Add `apps.yaml`, `tn-site render-apps` + `check`, `site/apps/index.html`, route-scoped `assets/apps.<sha12>.css`, and dual-hash `allowed_apps_catalog_sha256` in `site-parity.yaml`. Deploy and confirm live `https://tantrh.com/apps/` returns `HTTP/2 200`, `script-src 'none'`, and `0 B JS`.
2. **Wave 2 — `Tantrh/sharbh` (Migrate):** Update `design/apps.md` line 6, fix `build_gh_pages` Band 5 rows and `Desktop / Mobile (Prangri)` contradiction, qualify `built_today` as `In Source (v0.0.1)`, activate 3-lane filter + link rewriting + 2-level docs hub + cluster sidebar, emit `design_docs_*` + `apps_inventory` + `apps_catalog_sha256`, and add `/apps` `301` redirect + Footer cross-link.
3. **Wave 3 — `Tantrh/prangri`, `Tantrh/shulni`, `Tantrh/mandrh` (Migrate):** Activate 3-lane filter + link rewriting + 2-level docs hub + cluster sidebar + `design_docs_*` counters across all three repos; upgrade `mn-site` to auto-scan + `verify_corpus_propagation` + split raw/gzip caps; reconcile landing highlights with native manifests.
4. **Wave 4 — `Tantrh/tantrh` (Contract):** Tighten `parity.yml` to assert `design_docs_unaccounted == 0`, `apps_catalog_sha256` match, `https://tantrh.com/apps/` `200 OK`, and `sharbh.dev/apps/` `301 -> https://tantrh.com/apps/`. Prune superseded transition hash from `allowed_apps_catalog_sha256`.

---

## Alternatives Considered

### Alternative A: Showcase All 14 Modules as Standalone Usable Binaries on the `tantrh.com` Homepage

* **Pros:** Gives immediate top-level visibility to all 14 `Tantrh/<name>` repositories on the main landing page.
* **Cons:** Overclaims readiness for the seven modules without extracted crates (`bhedh`, `kramh`, `chitr`, `vyuhh`, `sarni`, `swarh`, `sabha`). Violates pre-GA claim guards, Zone-1 terminology walls, and the four-pillar homepage layout.
* **Reason for Rejection:** Rejected by author: presenting Wave 0 or host-only modules as standalone binaries breaks pre-GA honesty rules.

### Alternative B: Hand-Authored Static `site/apps/index.html` Without `apps.yaml`

* **Pros:** Leaves `crates/tn-site` unchanged as a validator-only binary.
* **Cons:** Every submodule migration, status transition, or `OQ-S3(b)` trademark rename requires manual HTML edits with zero schema validation or canonical digest check against `sharbh`.
* **Reason for Rejection:** Rejected by author: manual HTML drifts immediately as Waves 1–3 progress.

### Alternative C: Fetch `sharbh` or Query GitHub Inside `tn-site` at Build Time

* **Pros:** Eliminates the need for an offline `apps.yaml` file inside `Tantrh/tantrh`.
* **Cons:** Breaks deterministic offline builds, adds network failure modes and rate limits, and forces cloning `sharbh` plus 14 `apps/*` submodules inside CI.
* **Reason for Rejection:** Rejected by author: violates offline deterministic build requirements.

### Alternative D: Audit `sharbh` and `tantrh` Only First, or Keep Manual Doc Allowlists

* **Pros:** Reduces initial pull-request scope across the sibling repositories.
* **Cons:** Leaves `mn-site` dropping `design/assurance.md` and `features/README.md`, leaves `pn-site` and `sn-site` leaking `Draft` and `Resolved` review files, and perpetuates drift on future doc commits.
* **Reason for Rejection:** Rejected by author: requested a full five-repo audit with deterministic doc ingestion.

### Alternative E: Defer `/apps/` to `sharbh.dev` Until Post-`M3` and `OQ-S3` Clearance

* **Pros:** Keeps ownership of Sharbh's internal sub-crates inside `Tantrh/sharbh` and leaves `tn-site` strictly a static verifier.
* **Cons:** Hides the 14 public `Tantrh/<name>` modular repositories from visitors entering through the `tantrh.com` umbrella domain.
* **Reason for Rejection:** Rejected by author during brainstorm review: adopting Function-First headings, 3-tier stratification, live `sharbh/crates/*` source links, and the `OQ-S3(b)` trademark airlock resolves pre-GA credibility risk on `tantrh.com/apps/`.

---

## Non-Functional Requirements

### Security, Privacy, and Compliance

* **Zero Executable JS & Strict CSP:** Every Tier-1 page across all five domains serves `script-src 'none'`, `0 B` JavaScript, zero inline styles, and `Referrer-Policy: strict-origin-when-cross-origin`. Only valid `application/ld+json` metadata blocks are permitted.
* **Zone-1 Hygiene and Trademark Airlock:** `tn-site check` and `verify.rs` reject `crates.io`, `cargo add`, `lib<name>_*`, `ADR-*`, `FF-*`, `Wave N`, and standalone uppercase `SRX` inside public `/apps/` copy and Zone-1 cards. Every `pending_oq_s3b` entry displays plain-English `domain_name` as its primary heading.
* **Offline Determinism & Safe Paths:** `tn-site render-apps` parses strict 2-space block YAML with zero external crates, zero network I/O, and symlink-rejecting file writes. Rewritten GitHub URLs target strictly `https://github.com/Tantrh/<repo>/blob/main/<relpath>`.

### Performance and Size Budgets

* **Locked Shared Stylesheet:** `nx.css` remains read-only at `fc5e985af06b` (`10,225 B` fixed-Huffman gz, cap `10,240 B`).
* **Route-Scoped `/apps/` CSS:** `assets/apps.<sha12>.css` stays `<= 4,096 B` gz and adds `0 B` to global `site.css` (`<= 20,480 B` gz).
* **Bounded HTML Sizes:** Cluster-scoped sidebars remove `O(N^2)` link growth across all 200+ doc pages. `mn-site` enforces `128 KiB` raw strictly on `index.html` and `153,600 B` gz on doc pages. `tantrh.com/apps/index.html` stays well under `153,600 B` gz.
* **`O(1)` Parity CI Cost:** `parity.yml` compares prebuilt `build-manifest.json` digests without cloning `sharbh` or the 14 `apps/*` submodules.

### Rollout and Rollback

* **Zero-`404` Launch Sequence:** Wave 1 deploys and live-smokes `https://tantrh.com/apps/` (`HTTP/2 200`) before Wave 2 adds `sharbh.dev/apps` `301` redirects or cross-links.
* **Deadlock-Free Hash Rotation:** `allowed_apps_catalog_sha256: [prev, next]` accepts both the prior and updated catalog digests during Wave 2–3 transitions before Wave 4 contracts to a single digest.
* **Single-Repo Rollback:** Every wave lands as an atomic SSH-signed commit per repository. Any regression rolls back cleanly with `git revert` in the affected repository without breaking sibling builds.

---

## Detailed Implementation Plan

All file paths below were verified against `origin/main` (`tantrh` `71f89e42374b`, `prangri` `1da9893d75c1`, `shulni` `ad556150de89`, `mandrh` `2ed52a4155a7`, `sharbh` `3674219983df`). Each repo change runs in a detached worktree under `~/Knowledge/worktrees/`. No implementation code is included here.

### Target Files to Create/Modify

#### Wave 1 — `Tantrh/tantrh` (Expand: Offline `/apps/` Showcase & Dual-Hash Parity Spec)

##### 1. `apps.yaml` (Create)
* **Type / Scope:** Data ledger (`schema_version: 1`, strict 2-space block YAML).
* **Proposed Changes:** Enumerate all 14 modular engines stratified across `runnable_mode` (Core 4: `shankh`, `granth`, `sutrh`, `netrh`), `extracted_crate` (3: `shakh`, `shodh`, `suchi`), and `builtin_module` (7: `bhedh`, `kramh`, `chitr`, `vyuhh`, `sarni`, `swarh`, `sabha`). Include `domain_name` (plain English primary heading), `repo_slug`, `trademark_status: "pending_oq_s3b"`, `status_label: "In Source (v0.0.1)"`, `standalone_cmd` (Core 4 only), `workspace_crates`, `evidence_paths`, `sharbh_route`, and `summary`.

##### 2. `crates/tn-site/src/apps.rs` (Create) and `crates/tn-site/src/main.rs` (Modify)
* **Type / Scope:** Zero-dependency Rust CLI/generator module + unit tests.
* **Proposed Changes:** Parse strict 2-space block YAML (`apps.yaml`), compute canonical `apps_catalog_sha256` and `apps_yaml_sha256`, enforce Zone-1 banned tokens (`crates.io`, `cargo add`, `lib<name>_*`, `ADR-*`, `FF-*`, `Wave N`, standalone uppercase `SRX`), and add `render-apps` subcommand emitting deterministic `site/apps/index.html` and route-scoped `site/assets/apps.css`. Extend `check` to assert byte-exact parity against committed `site/apps/index.html`, enforce `apps.css <= 4,096 B` gz, and emit `apps_catalog_count`, `apps_yaml_sha256`, `apps_catalog_sha256`, and `apps_page_gzip_bytes` into `build-manifest.json`. Reuse `site/assets/og-foundry-1200x630.jpg` for Open Graph until `OQ-S3(b)` clears (`OQ-1`).

##### 3. `site/assets/apps.css` (Create) and `site/apps/index.html` (Create, generated)
* **Type / Scope:** Route-scoped stylesheet and generated static `0 B JS` page.
* **Proposed Changes:** Style `/apps/` with Rex elevation tokens (`--nx-lvl-1`, `--nx-well`, `--nx-ring`, zero `1px solid` wireframe boxes) and precomputed `O(T + R)` `:has()` tier filter controls without touching `nx.css` or `site.css`. Render the 3-tier layout, `"What You Can Run Today (v0.0.1)"` block, and `OQ-S3` provisional-name notice.

##### 4. `site/_headers` (Modify), `site/sitemap.xml` (Modify), `site/llms.txt` (Modify)
* **Type / Scope:** Edge config and discovery metadata.
* **Proposed Changes:** Add immutable cache header block for `/assets/apps.*` inside `_headers`, register `https://tantrh.com/apps/` in `sitemap.xml`, and add one summary entry in `llms.txt`.

##### 5. `site/index.html`, `site/about/index.html`, `site/security/index.html`, `site/investors/index.html` (Modify)
* **Type / Scope:** Static HTML cross-links (keep 5-slot top nav unchanged).
* **Proposed Changes:** Add `/apps/` (`Modular Engines`) links in the Footer `Tantrh Suite` section across all four pages and in the Platform/Architecture section of `site/index.html`.

##### 6. `site-parity.yaml` (Modify)
* **Type / Scope:** Cross-repo parity contract.
* **Proposed Changes:** Add `allowed_apps_catalog_sha256` dual-hash list (`[initial_hash]`), `apps_css_gzip_cap_bytes: 4096`, and `route_ownership.apps` (`owner: "tantrh.com"`, `product_redirect: 301`).

#### Wave 2 — `Tantrh/sharbh` (Migrate: 3-Lane Filter, Landing Fixes, & Manifest Contract)

##### 7. `design/apps.md` (Modify)
* **Type / Scope:** Design doc header alignment.
* **Proposed Changes:** Update stale line-6 `Status:` header from `Wave 0 Complete; Waves 1–3 Planned` to reflect lines 486–521 (`Waves 0–2B Complete in Source; Wave 3 Deferred Post-M2/M3/OQ-S3`).

##### 8. `features/catalog.yaml` (Modify) and `tools/srx-site/src/features_page.rs` (Modify)
* **Type / Scope:** Feature catalog and UI renderer.
* **Proposed Changes:** Confirm built capabilities (`HAVO`, `Checkers`, `Envelopes`, `Evolution`, `Speculate`, `Twin`, `Modular Engines`) are represented inside the existing 10 domains (respecting `FEATURES_CSS_GZIP_HARD_CAP = 4,096 B`). Reconcile references to Draft docs (`grounding.md`, `browser.md`, `updater.md`) via GitHub-blob URLs or active design docs. Update UI copy so `built_today` renders as `In Source (v0.0.1)` alongside `target_release`.

##### 9. `tools/srx-site/src/ingest.rs` (Modify)
* **Type / Scope:** Doc ingestion and visibility classifier.
* **Proposed Changes:** Add fail-closed 3-lane `* **Status:**` leading-token parser (`Public Normative`, `Active Pointer`, `Excluded`). Move `design/apps.md` out of `non_product_design_docs`. Add unit tests asserting zero stale `curated` paths and zero missing `Status:` headers.

##### 10. `tools/srx-site/src/markdown.rs` (Modify), `tools/srx-site/src/routes.rs` (Modify)
* **Type / Scope:** Link rewriting, bounded docs IA, and landing/redirect fixes.
* **Proposed Changes:** Rewrite inbound relative Markdown links targeting Lane 3 docs to `https://github.com/Tantrh/sharbh/blob/main/<relpath>` inside `build_doc_route_map`. Replace hardcoded `build_gh_pages` Band 5 rows with `render_home_band5_rows`. Fix the live `Desktop / Mobile (Prangri)` homepage contradiction (lines 2483 and 4073). Switch `render_docs_hub` to a 2-level categorized hub (drop non-filtering `data-roles`), scope `render_doc_sidebar` to the active category, and derive `guide_eyebrow` from metadata with `humanize_slug` fallback. Add `301 /apps -> https://tantrh.com/apps/` and `301 /apps/* -> https://tantrh.com/apps/` to `_redirects`, and add Footer link to `https://tantrh.com/apps/`.

##### 11. `tools/srx-site/src/manifest.rs` (Modify), `tools/srx-site/src/verify.rs` (Modify), `tools/srx-xtask/src/wall.rs` (Modify)
* **Type / Scope:** Build telemetry and parity guards.
* **Proposed Changes:** Emit additive `design_docs_emitted`, `design_docs_filtered_draft`, `design_docs_filtered_review`, `design_docs_pointer_count`, `design_docs_unaccounted`, `apps_inventory`, and `apps_catalog_sha256` inside `build-manifest.json`. Update `verify_corpus_propagation` to enforce the 3-lane partition identically across HTML, `sitemap.xml`, `llms.txt`, and `/docs/search/`. Extend `srx-xtask wall` to cross-check `apps_inventory` against `.gitmodules`.

#### Wave 3 — `Tantrh/prangri`, `Tantrh/shulni`, `Tantrh/mandrh` (Migrate: 3-Lane Filter & Native Manifest Sync)

##### 12. `prangri/crates/pn-site/src/prangri/ingest/docs.rs`, `prangri/crates/pn-site/src/prangri/routes.rs`, `prangri/crates/pn-site/src/core/verify/corpus.rs` (Modify)
* **Type / Scope:** Prangri doc ingestion, docs IA, and verifier.
* **Proposed Changes:** Replace fail-open `"Active"` status fallback with the strict 3-lane leading-token classifier. Rewrite Lane 3 inbound links to `https://github.com/Tantrh/prangri/blob/main/<relpath>`. Apply 2-level `/docs/` hub + active-cluster sidebar, emit `design_docs_*` counters in `build-manifest.json`, and reconcile homepage highlights against `features/ledger.yaml`.

##### 13. `shulni/crates/sn-site/src/ingest.rs`, `shulni/crates/sn-site/src/routes.rs`, `shulni/crates/sn-site/src/manifest.rs`, `shulni/crates/sn-site/src/verify.rs` (Modify)
* **Type / Scope:** Shulni doc ingestion, docs IA, manifest, and verifier.
* **Proposed Changes:** Apply the strict 3-lane classifier and GitHub-blob link rewriting (`https://github.com/Tantrh/shulni/blob/main/<relpath>`). Exclude `Draft` RFCs, reviews, and `plan/` backlogs from public output. Apply 2-level `/docs/` hub + active-cluster sidebar, emit `design_docs_*` counters, and reconcile homepage highlights against `features/*.md` and `.srx/gates.yaml`.

##### 14. `mandrh/crates/mn-site/src/docs.rs` (Create), `mandrh/crates/mn-site/src/ingest.rs` (Modify), `mandrh/crates/mn-site/src/lib.rs` (Modify)
* **Type / Scope:** Mandrh auto-scan ingestion, docs module split, verifier, and split caps.
* **Proposed Changes:** Replace static `DESIGN_SLUGS`, `SPEC_SLUGS`, `ADR_SLUGS`, and `LEARN_SLUGS` arrays with directory auto-scanning under the 3-lane classifier (bringing in `design/assurance.md` and `features/README.md`). Extract doc hub and cluster-sidebar rendering into `docs.rs`. Add `verify_corpus_propagation` and `design_docs_*` manifest counters. Apply `HTML_RAW_HARD_CAP = 128 * 1024` solely to `index.html` and enforce `PAGE_GZIP_HARD_CAP = 153_600` on doc pages.

#### Wave 4 — `Tantrh/tantrh` (Contract: Parity Enforcement)

##### 15. `.github/workflows/parity.yml` (Modify) and `site-parity.yaml` (Modify)
* **Type / Scope:** Live cross-repo CI contract.
* **Proposed Changes:** Assert `https://tantrh.com/apps/` returns `HTTP/2 200` (`script-src 'none'`, `0 B JS`, `assets/apps.<sha12>.css`), `https://sharbh.dev/apps/` returns `301 -> https://tantrh.com/apps/`, `design_docs_unaccounted == 0` in all four product `build-manifest.json` files, and `sharbh` `apps_catalog_sha256` matches `allowed_apps_catalog_sha256`. Contract `allowed_apps_catalog_sha256` to the single canonical digest after Wave 2–3 settle.

### Verification Plan

* **Compilation and Unit/Integration Tests (per repo):**
  * `tantrh`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --manifest-path crates/tn-site/Cargo.toml`, and `cargo run --manifest-path crates/tn-site/Cargo.toml -- check` (verifying `apps.yaml`, byte-exact `site/apps/index.html`, `apps.css <= 4,096 B` gz, `site.css <= 20,480 B` gz, `nx.css <= 10,240 B` gz).
  * `sharbh`: `cargo test --manifest-path tools/srx-site/Cargo.toml --test '*'` and `cargo xtask wall check` (verifying `apps_inventory` matches `.gitmodules`, zero stale `curated` paths, zero broken links, zero `Prangri` contradiction).
  * `prangri`: `cargo test --manifest-path crates/pn-site/Cargo.toml`.
  * `shulni`: `cargo test --manifest-path crates/sn-site/Cargo.toml`.
  * `mandrh`: `cargo test --manifest-path crates/mn-site/Cargo.toml` (confirming `design/assurance.md` and `features/README.md` emit cleanly under split caps).
* **Cross-Repo Parity and Live Smoke Checks:**
  * Run `Tantrh/tantrh` `parity.yml` (`source-parity` and `live-headers`).
  * Verify `HTTP/2 200`, `script-src 'none'`, `0` executable scripts, `nx.fc5e985af06b.css`, and `design_docs_unaccounted == 0` across all five live domains, plus `301` redirect on `https://sharbh.dev/apps/`.
* **Visual QA:**
  * Inspect `https://tantrh.com/apps/` (light and dark modes, mobile and desktop widths, tier filter `:has()` states, zero horizontal overflow, Rex elevation) and one updated `/docs/` hub page per product site in a headless browser session.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| Machado, Oliveira, & Fernandes (2009), [`10.1109/tvcg.2009.113`](https://doi.org/10.1109/tvcg.2009.113) | `adopt` | [editor](../research/editor.md) | Grounds linear-RGB CVD simulation matrices used to verify Rex elevation and Light/Dark contrast across `tantrh.com/apps/` and sibling `/docs/` hubs. |
| Liu et al. (2023), [`2306.05499v3`](https://arxiv.org/abs/2306.05499v3) | `threat` | [security](../research/security.md) | Illustrates indirect untrusted-content threat classes in AI ecosystems; Tier-1 `script-src 'none'` and strict 3-lane filtering prevent untrusted script execution and draft leakage. |
| Miller (1968), [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `baseline` | [editor](../research/editor.md) | Sets the `< 100 ms` interactive response threshold guiding zero-JS `:has()` tier filtering and bounded `O(N)` cluster sidebars. |

---

*Drafted with EGM*
