# Sharbh Unified Web Platform Design (`sharbhdev.github.io/sharbh`, `sharbh.dev`, and `app.sharbh.dev`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-21
* **Version:** `0.0.1`
* **Status:** Implemented (Wave 0–2 overhaul live: canonical Precision Foundry tokens, bilateral symmetry, 3-depth pure-CSS parallax, `studio.css` split, and single-origin `sharbh.dev` consolidation; Phase 3 `app.sharbh.dev` staged for `v0.3.0`)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Concept Brief](./sharbh.md) | [Showcase Design](./showcase.md) | [Adaptive Fidelity Design](./morph.md) | [Venture Readiness](./venture.md) | [Master Architecture](./architecture.md) | [GUI and Web Renderer](./renderer.md) | [Dedicated Platforms](./platforms.md) | [Marketplace Design](./marketplace.md) | [Release Roadmap](./roadmap.md) | [Brand System](./brand.md) | [Design Index](../dossiers/README.md) | [Surfaces Spec](../specs/surfaces.md) | [Collab and Relay Spec](../specs/collab.md) | [Iconography](../brand/ICONOGRAPHY.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

Sharbh is a local-first, pure-Rust Agentic Development Environment (`ADE`). An `ADE` combines a code editor, terminal multiplexer, OS sandbox, and policy-bound agent runtime in one workspace.

This document specifies the **Sharbh Unified Web Platform** across three separate surfaces. All site generator code is pure Rust with zero JavaScript and zero WebAssembly outside the optional `/learn/play/{cedar,undo,tokens,lattice,swarm,voice}/*` arcade airlock ([arcade.md](./arcade.md), [ADR-0013](../adr/0013-arcade.md)):

1. **GitHub Pages Engineering and Research Site (`https://sharbhdev.github.io/sharbh/` — `0 B` WASM, `0 B` JS):** Permanent repository documentation site built by `crates/srx-site` (`--target gh-pages`) and deployed by `.github/workflows/pages.yml`. Publishes engineering indexes for crate specs, Architecture Decision Records (`ADRs`), feature specs, verified academic papers (`research/catalog.yaml`), the clean-room tool audit (`/audit/`), and `/llms.txt`.
2. **Dedicated Product Website (`https://sharbh.dev/` — `0 B` WASM, `0 B` JS outside optional `/learn/play/{cedar,undo,tokens,lattice,swarm,voice}/*`):** Independent product website built by `crates/srx-site` (`--target website`) and deployed by `.github/workflows/website.yml` to Cloudflare Pages with strict HTTP `_headers` (`script-src 'none'; connect-src 'none'; form-action 'none'` globally, detached only on `/learn/play/{cedar,undo,tokens,lattice,swarm,voice}/*` when `--arcade-dir` is enabled) and `_redirects`. Publishes the engineering-first overview, live repository telemetry separated from `v0.1.0` CI exit budgets, all tool dossiers in-site at `/tools/<slug>/` (in `--mode full`), cross-ADE matrix, role tracks (`/learn/{intern,developer,architect,manager}/`), six interactive drills (`/learn/play/{cedar,undo,tokens,lattice,swarm,voice}/`, with progressive WebGL2 enhancement), `/brand/` 11-family studio (`studio.css`), `/benchmarks/` (`0 B` JS/WASM, `Unmeasured` default, optional verified `--bench-receipt`, plain-text `pilots@sharbh.dev`), `/labs/` (`0 B` JS/WASM, 90/10 Act-2 `Sharbh Labs` stop-loss summary), `/investors/` (`0 B` JS/WASM, zero-JS informational thesis deck and `16:9` print PDF per [pitch.md](./pitch.md); omitted on `gh-pages`), `/llms.txt`, `/llms-full.txt`, `/rss.xml`, and signed `/downloads/` when release manifests publish. It links statically to `hub.sharbh.dev` and `market.sharbh.dev` (plus Trinity mirrors `hub.shulni.dev`, `market.shulni.dev`, `hub.prangri.dev`, `market.prangri.dev`) while `SharbhDev/hub` owns catalog page generation ([marketplace.md](./marketplace.md), `FF-173`).
3. **Origin-Isolated Live Web Workspace (`https://app.sharbh.dev/` — `v0.3.0`):** Separate origin (`COOP`, `COEP`, strict `CSP`, zero `ServiceWorker`, zero browser-storage secrets per `INV-SURF-06`) that hosts `srx-web` ([renderer.md](./renderer.md)), live kernel labs, and opaque `/r/<slug>` peer links. This document defines only the cross-origin handoff boundary to `app.sharbh.dev`; normative `srx-web` and `srx-relay` internals live in [renderer.md](./renderer.md), [specs/surfaces.md](../specs/surfaces.md), and [specs/collab.md](../specs/collab.md).

The static `/contain/` comparison page ([Showcase Design](./showcase.md)) ships `0 B` JS and links local OS proof to `srx verify drill`.

### Key Terms Used in This Document

* **Roadmap crate partition (`38 + 3 + 0 + 3 = 44`):** `38` runtime crates in `v0.1.0`, `3` in `v0.2.0`, `0` in `v0.3.0`, and `3` in `v0.4.0` ([roadmap.md](./roadmap.md)). Standalone repo tools (`srx-xtask`, `srx-docgen`, `srx-font`, `srx-track`, `srx-flow`, `srx-research`, `srx-dossier`, `srx-site`, `srx-pitch`) sit outside this count.
* **Checkpoints `0A`–`0C`:** Early `v0.1.0` build milestones ending at Checkpoint `0C`, when runnable `srx` binaries compile and test Sharbh itself (self-hosting).
* **Six Native Surfaces:** CLI, TUI, Desktop GUI, Web (`srx-web`), Mobile/Tablet, and TV.
* **Four Verdict Tiers:** `Supersede` (build native Rust replacement), `Foundation` (reuse permissive crate or open spec), `Interop` (optional external target), and `Disqualified` (exclude code/runtime due to license or supply chain).
* **Trishula Axes and Egress Modes:** Independent `Autonomy`, `Sandbox` (`Tier 1` microVM, `Tier 2` OS LSM, `Tier 3` worktree), and `Egress` (`Airgap-Local`, `LAN/VPN-Mesh`, `Internet-Relay`) controls ([brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md)).
* **`CAS` and `HolisticCheckpoint`:** Content-Addressable Storage snapshots that record workspace files and state together for atomic `/undo` recovery.
* **`srxd` and `srx-relay`:** `srxd` is the local workspace daemon; `srx-relay` is the blind ciphertext bridge that splices encrypted traffic without decrypting payloads.

### Phased Rollout Summary

| Phase | Milestone | Origin Scope | Deliverable |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Pre-Build Hygiene (`0.0.x`) | Repository canonical files | Fix [features/matrix.md](../features/matrix.md) line 12 (`FF-001`–`FF-120` to `FF-001`–`FF-131`), add `/dist/` to [.gitignore](../.gitignore) and `srx-docgen` `SKIP_DIRS`, export `check_public_jargon_text`, and add `Lucide` (`ISC`) attribution to [NOTICE](../NOTICE). |
| **Phase 1** | Separate GitHub Pages, Pure-HTML/CSS Website, Persona Tracks, Drills, and CI (`0.0.x`) | `sharbhdev.github.io/sharbh` + `sharbh.dev` | Flat standalone `crates/srx-site` (`--target gh-pages` and `--target website`), `crates/srx-xtask/**`, `.github/workflows/pages.yml`, `.github/workflows/website.yml`, parallel `docs.yml` job, `.nojekyll`, Cloudflare `_headers`, pure-CSS tool filter and `24` facet permalinks, `/learn/` tracks, four pure-HTML/CSS `/learn/play/*` drills, `/llms.txt`, and static dark/light topology SVGs. |
| **Phase 2A** | Complete Persona Handbooks, Full Corpus, and Motion Craft (`0.0.x` pre-ADE) | `sharbhdev.github.io/sharbh` + `sharbh.dev` | Four persona handbooks (`learn/{intern,developer,architect,manager}.md`) registered in `srx-docgen` `HEADER_DIRS`, `--mode full` (`/audit/<slug>/` dossiers, normative-only `/llms-full.txt`, `/rss.xml` from `CHANGELOG.md`), pure-Rust syntax highlighting + Mermaid flowchart SVG compiler, Black Titanium & Brushed Champagne theme tokens from `brand/tokens.toml`, scroll-driven cinema, and four bespoke interactive consoles (`0 B JS`, `0 B WASM`). |
| **Phase 2B** | Signed Release Downloads and Sugiyama DAG Compiler (`v0.1.0–v0.2.0`) | `sharbhdev.github.io/sharbh` + `sharbh.dev` | Checked-in `.srx/allowed_signers`, `releases/v<VERSION>.json` and `release-v<VERSION>.json` emission in `srx-xtask`, `SSHSIG` verification in `.github/workflows/website.yml`, and pure-Rust Sugiyama layered DAG Mermaid compiler (`VER-SURF-60` sanitizer + CI zero-overlap tests) in `crates/srx-site/src/diagrams.rs`. |
| **Phase 3** | Origin-Isolated Web Workspace and Live Kernel Labs (`v0.3.0`) | `app.sharbh.dev` + local `srx web serve` | `crates/srx-web` pure-Rust workspace (`COOP`/`COEP`, Document vs. Worker CSP split, `PairingTicket` auth, `ZeroizeOnDrop` sessions, syntax highlighting, 44-state CVD studio, scoped search, `plan/` board, `?mode=tv` wallboard, audit ledger, and `VER-SURF-67`) governed by [renderer.md](./renderer.md), [specs/surfaces.md](../specs/surfaces.md), and [specs/collab.md](../specs/collab.md). |

---

## The Problem

Raw Markdown on GitHub leaves five concrete user, learning, and security gaps for Sharbh:

1. **Unfiltered research corpus:** GitHub visitors cannot filter tools by verdict or track, or compare dark and light brand tokens side by side. Current corpus counts:

<!-- srx:sync:start:design_index_stats -->
* **Total Tool Dossiers:** 889 (7 manual source-level audits + 882 track dossiers)
* **Verdict Breakdown:** `Supersede`: 272 | `Foundation`: 64 | `Interop`: 433 | `Disqualified`: 120
* **Roadmap Partition:** `38 + 3 + 0 + 3 = 44` crates (`v0.1.0` through `v1.0.0`)
* **Core Artifacts:** 15 principles | 10 crate specs | 32 ADRs | 20 feature docs (16 subsystem) | 387 papers
<!-- srx:sync:end:design_index_stats -->
2. **No role-based onboarding or interactive drills:** Interns, Developers, Architects, and Product Managers need different reading paths. Raw specs provide no guided exercises for Cedar policies, prompt budgets, Trishula postures, or CAS `/undo` recovery.
3. **Pre-GA engineering bandwidth and JS supply-chain risk:** Runtime crate work has priority through Checkpoint `0C`. A Node/npm frontend, hand-written JavaScript, or premature `wasm32` + Binaryen CI stack diverts build time and expands supply-chain risk.
4. **Origin and security header conflict (`INV-SURF-06`):** GitHub Pages cannot send `COOP`, `COEP`, or `CSP frame-ancestors` headers. Mixing static documentation and authenticated `srx-web` sessions on one origin exposes workspace sessions to XSS.
5. **Documentation drift without automated sync:** Manual website edits diverge whenever `srx-track` updates `features/ledger.yaml`, contributors add dossiers or papers, or releases publish.

---

## Goals

### Measurable Targets and Hard CI Gates

| Metric | Phase | Target | Hard CI Gate |
| :--- | :---: | :--- | :--- |
| Runtime crate partition | All | `38 + 3 + 0 + 3 = 44` unchanged | `crates/srx-site` stays flat standalone tooling outside the `44`-crate count |
| Zero JS and zero WASM (non-arcade routes) | Phase 1–2 | `0 B` JS and `0 B` WASM outside optional `/learn/play/cedar/*` | `0` `.js` files in repo; `0` non-arcade JS/WASM in `dist/`; `0` total on `gh-pages`; `cargo-deny` exits `0` |
| Corpus and `spec_ref` parity | Phase 1+ | `100%` parity across `srx-docgen`, `srx-track`, `srx-research`, tracks, and drills | Build fails on any dossier, verdict, paper, link, or `spec_ref` anchor mismatch |
| Static page byte budget | Phase 1+ | `<= 60 KB` gzip per page (explorer table `<= 120 KB` gzip) | Hard CI cap `<= 150 KB` gzip on `/tools/`; `< 25 MB` total for `dist/gh-pages` |
| External CDN and tracker requests | Phase 1+ | `0` external origins, `0` cookies, `0` Web Storage writes | CI static scan rejects any external `http(s)://` script, font, CSS, or image URL |
| Deterministic reproducible builds | Phase 1+ | Bit-for-bit identical output trees across two builds | Sorted directory walks, `GzBuilder::mtime(0)`, zero wall-clock timestamps |
| Automated deployment | Phase 1+ | Auto-deploy on `main` and `release: [published]` | `pages.yml` (`gh-pages`) and `website.yml` (`website`) verify HTTP `200` + `git_sha` |

### Functional Goals

* Deliver separate permanent surfaces: `sharbhdev.github.io/sharbh` for engineering/research docs and `sharbh.dev` for the product showcase, filterable catalog, and learning hub.
* Ship status-labeled pre-GA badges (`Target Budget — v0.1.0 Pre-Code`) whenever no verified signed release manifest is supplied, with zero premature "Sign In" or "Download" buttons.
* Provide pure-CSS interactive filtering on `/tools/` and `/research/`, side-by-side dark/light token inspection on `/brand/`, role tracks on `/learn/<persona>/`, and four pure-HTML/CSS interactive drills on `/learn/play/<game>/`.
* Wire automated verification in `docs.yml` (parallel job) and automated deploys in `pages.yml` and `website.yml`, without slowing local `.githooks/pre-commit`.

---

## Non-Goals

This design explicitly excludes:

* Hand-written JavaScript (`.js`), TypeScript, or Node/npm dependencies on `sharbhdev.github.io/sharbh` and `sharbh.dev` (only build-time generated `boot.js` and `srx_arcade.wasm` may mount on `sharbh.dev/learn/play/cedar/*` via `--arcade-dir`, per [arcade.md](./arcade.md)).
* Authenticated RPCs, `SharedArrayBuffer`, `ServiceWorker`, cookies, Web Storage, or `srxd` connections on either static surface.
* Complete multi-chapter persona handbooks (`learn/*.md`), full-corpus dossier HTML pages (`--mode full`), or custom Mermaid layout engines before Checkpoint `0C` delivers runnable `srx` binaries.
* Building a custom HTTP preview server inside `crates/srx-site` (local loopback preview lives in `cargo xtask site serve` per `AGENTS.md` pure-Rust policy).
* Committing generated `releases/v<VERSION>.json` manifests back into Git `main` or hosting release binary installers inside GitHub Pages or Cloudflare Pages.
* Specifying internal `v0.3.0` `srx-web` / `srx-relay` protocols or managed cloud `Firecracker` microVM fleets inside this document.

---

## Open Questions

No open questions block Phases 0–2. Two post-`v0.3.0` workstreams remain deferred to separate RFCs:

* **Deferred Question 1 (WebAuthn Passkey Relying Party Custody):** After `app.sharbh.dev` locks its domain, decide whether optional Passkey re-authentication uses a minimal hosted Relying Party, WebAuthn `PRF`, or stays `PairingTicket`-only.
* **Deferred Question 2 (Managed Cloud MicroVMs and Preview Domain):** If Sharbh adds optional managed cloud `Firecracker` workspaces, a separate RFC must specify prepaid abuse quotas, a stateless OIDC ticket broker, and a third registrable domain (`*.sharbh-preview.net`, fourth origin) for untrusted previews.

---

## Critical User Journeys (CUJs)

### CUJ 1: Evaluator Explores `sharbh.dev` and Filters Tools (`0 B` JS, `0 B` WASM)

* **Given:** A systems engineer visits `https://sharbh.dev/` in dark or light mode.
* **When:** The visitor reads `/`, opens `/tools/`, selects pure-CSS verdict and track filter pills, uses native browser `Cmd+F` on visible rows, and inspects `/matrix/` and `/brand/`.
* **Then:**
  * Cloudflare Pages `.dev` Tier-1 routes emit `script-src 'none'`, `img-src 'self'`, `media-src 'none'`, `COOP: same-origin`, `HSTS: max-age=31536000` (no `includeSubDomains`), and 8-feature `Permissions-Policy` (`bluetooth=()`). `/investors/*` retains `media-src 'self'`. Tier-2 islands retain `worker-src 'none'`. GitHub Pages emits `<meta>` CSP only plus `robots.txt` `Allow: /` and `noindex` on duplicate mirror routes.
  * `/showcase/` `5-stop` (`F0–F4`) Morph Fidelity is a single-page preview that resets on navigation.
  * `Verify` points to `/#verify-locally`, and removed `PARITY_HUB_LINKS` pages stay reachable unlinked.
  * The header displays the current `VERSION` pre-GA status pill with zero "Sign In", "Download", or clickable `app.sharbh.dev`, `hub.sharbh.dev`, or `market.sharbh.dev` links at `VERSION 0.0.1`.
  * Pre-code budget charts display an embedded `Target Budget — v0.1.0 Pre-Code` badge.
  * Pure-CSS radio inputs hide non-matching rows (`display: none`) so `Cmd+F` searches only active rows; static `/tools/verdict/<tier>/` and `/tools/track/<id>/` permalinks provide direct shareable URLs.
  * Every tool row links to its GitHub dossier (and to `sharbhdev.github.io/sharbh/audit/<slug>/` once `--mode full` activates). The browser makes zero external network requests.

### CUJ 2: Learner Follows a Persona Track and Completes Pure-HTML/CSS Drills

* **Given:** An intern, developer, architect, or product manager visits `https://sharbh.dev/learn/`.
* **When:** The learner picks a role track (`/learn/{intern,developer,architect,manager}/`) and opens `/learn/play/{cedar,tokens,lattice,undo}/`.
* **Then:**
  * Phase 1 sequences canonical Sharbh docs per role with zero duplicated specifications; Phase 2 (post-Checkpoint `0C`) publishes complete handbooks from `learn/{intern,developer,architect,manager}.md`.
  * Each `/learn/play/<game>/` page renders build-compiled HTML + CSS `:checked`/`:has()`/`counter-increment` and `<details><summary>` quiz cards that show immediate feedback, exact `spec_ref` links, and an ephemeral in-page score with `0 B` JS, `0 B` WASM, and zero storage writes.

### CUJ 3: Repository Change Validates and Redeploys Both Static Surfaces Automatically

* **Given:** A contributor opens a PR updating docs, dossiers, research, or `crates/srx-site`, or `.github/workflows/watch.yml` opens its weekly upstream ledger PR.
* **When:** `.github/workflows/docs.yml` runs on the PR, and merging to `main` triggers `.github/workflows/pages.yml` and `.github/workflows/website.yml`.
* **Then:**
  * `watch.yml` opens the upstream PR unconditionally so `docs.yml` surfaces any regression visibly.
  * `docs.yml` runs a parallel `site-check` job (`cargo fmt`, `clippy`, `test`, `cargo xtask site check --verify-target gh-pages --verify-target website`) and checks `crates/srx-site/Cargo.toml` in `supply-chain` (`cargo-deny-action@v2`).
  * `pages.yml` builds and deploys `dist/gh-pages` to `sharbhdev.github.io/sharbh/` and verifies HTTP `200` on key routes plus `git_sha` in `build-manifest.json`.
  * `website.yml` builds and deploys `dist/website` to Cloudflare Pages (`sharbh.dev`) and verifies HTTP `200` on key routes plus `git_sha` in `build-manifest.json`.

### CUJ 4: Signed Release Activates `/downloads/` Without Post-Tag Commits (Phase 2)

* **Given:** A maintainer tags `v0.1.0+`, runs `cargo xtask package` (`crates/srx-xtask/src/package/mod.rs`), and publishes `releases/v<VERSION>.json`, `SHA256SUMS`, and `SHA256SUMS.sig` (`SSHSIG`) to GitHub Releases.
* **When:** GitHub triggers `.github/workflows/website.yml` on `release: [published]`.
* **Then:**
  * `website.yml` downloads the release manifest and signature, verifies `SHA256SUMS.sig` against checked-in `.srx/allowed_signers` via `ssh-keygen -Y verify`, and passes `--release-manifest` to `srx-site build --target website`.
  * `/downloads/` activates OS download cards linked to GitHub Releases with copyable `sha256sum` and `ssh-keygen -Y verify` commands, and pre-GA badges clear automatically. Zero installers enter GitHub Pages or Cloudflare Pages.

### CUJ 5: Developer Hands Off to Origin-Isolated `app.sharbh.dev` (Phase 3, `v0.3.0`)

* **Given:** A developer runs `srxd` under `LAN/VPN-Mesh` or `Internet-Relay` and clicks the `v0.3.0` link to `https://app.sharbh.dev/`.
* **When:** The browser opens `app.sharbh.dev` (or local loopback `srx web serve` under `Airgap-Local`).
* **Then:**
  * `sharbh.dev` and `sharbhdev.github.io/sharbh` share zero cookies, Web Storage, or `rpId` with `app.sharbh.dev`, and never mount `/r/`.
  * All runtime `srx-web` isolation, `PairingTicket`, `WebTransport`/`WSS`, and `/r/<slug>` behavior follows [renderer.md](./renderer.md), [specs/surfaces.md](../specs/surfaces.md), and [specs/collab.md](../specs/collab.md).

---

## Technical Plan (Architecture)

> [!NOTE]
> Phases 0–2B (including the pure-Rust Sugiyama layered DAG Mermaid compiler with `VER-SURF-60` sanitization and CI zero-overlap checks) are implemented in `crates/srx-site`, `crates/srx-xtask/src/package/`, `.srx/allowed_signers`, `learn/*.md`, and `.github/workflows/{docs,pages,website}.yml`. Only Phase 3 (`v0.3.0` `app.sharbh.dev`) remains staged. Live counts derive dynamically from `srx-docgen`, `srx-track`, and `srx-research` on every build.

### 1. Three-Surface Topology and Automation Data Flow

```mermaid
flowchart TD
    subgraph Repo["Repository Canonical Truth"]
        Docgen["crates/srx-docgen (RepoFacts and Checkers)"]
        Track["crates/srx-track (Ledger and JsonValue)"]
        Research["crates/srx-research (Catalog and SHA-256)"]
        Brand["brand/ICONOGRAPHY.md and brand/assets"]
        Content["README, matrix, scenarios, learn (Phase 2), VERSION"]
    end

    subgraph Auto["Automated CI and Deploy Pipelines"]
        Watch["watch.yml (Weekly Upstream PR)"]
        Site["crates/srx-site (Flat Pure-Rust SSG)"]
        DocsCI["docs.yml (PR Parallel site-check and cargo-deny)"]
        PagesCI["pages.yml (main to GitHub Pages)"]
        WebsiteCI["website.yml (main and release to Cloudflare Pages)"]
    end

    subgraph GhPages["Surface 1: sharbhdev.github.io/sharbh (0 B WASM, 0 B JS)"]
        DocsSite["Specs, ADRs, Features, Research, Audit, llms.txt"]
    end

    subgraph Website["Surface 2: sharbh.dev (0 B WASM, 0 B JS)"]
        WebSite["Showcase, CSS Tool Filter, Matrix, Learn, Play, Brand, Downloads"]
    end

    subgraph AppOrigin["Surface 3: app.sharbh.dev (v0.3.0 Isolated Origin)"]
        WebApp["srx-web and srx-relay (Owned by renderer.md and specs/)"]
    end

    Watch -->|"Opens PR"| DocsCI
    Docgen --> Site
    Track --> Site
    Research --> Site
    Brand --> Site
    Content --> Site
    Site --> DocsCI
    Site --> PagesCI
    Site --> WebsiteCI
    PagesCI --> DocsSite
    WebsiteCI --> WebSite
    WebSite -.->|"Docs Link"| DocsSite
    WebSite -.->|"v0.3.0 Handoff CTA"| AppOrigin
```

### 2. Flat Standalone Tooling Crate (`crates/srx-site`)

`crates/srx-site` is a single flat standalone package matching `srx-xtask`, `srx-docgen`, `srx-track`, `srx-flow`, `srx-research`, and `srx-dossier` outside the frozen `44`-crate runtime partition:

* **Reuse boundary:** `srx-site` path-depends directly on zero-dependency `srx-docgen` (`scan_repo`, `slugify`, `check_public_jargon_text`), `srx-track` (`Ledger::load_from_path`, `JsonValue`), and `srx-research` (`Catalog::load`, `PaperRecord`, `sha256_bytes`, `sha256_hex`). Those six sibling crates remain standalone and keep zero external dependencies.
* **External crates:** Only `pulldown-cmark` (`MIT`) for Markdown rendering and `flate2` (`MIT OR Apache-2.0`, `default-features = false, features = ["rust_backend"]`, `GzBuilder::new().mtime(0)`) for deterministic gzip size checks. Both pass root [deny.toml](../deny.toml).
* **Zero JS / zero WASM invariant:** Without `--arcade-dir`, `srx-site` emits zero `.js` and zero `.wasm` files. With `--arcade-dir` on `SiteTarget::Website`, `assets/arcade/boot.js` and `assets/arcade/srx_arcade.wasm` serve strictly on `/learn/play/cedar/*` under `sha256` SRI while repository Git state tracks `0` `.js` files.
* **Version parity:** `crates/srx-site/Cargo.toml` tracks root `VERSION` (`0.0.1`) so `srx-docgen` `check_crate_versions` passes without drift.

### 3. Three-Surface Route Taxonomy and `--mode slim` vs. `--mode full`

Each surface owns disjoint routes and distinct `<link rel="canonical">` URLs. All HTML routes use trailing slashes (`<route>/index.html`) so repeated basenames across `specs/`, `features/`, and `adr/` (`security.md`, `orchestration.md`, `verification.md`, `surfaces.md`, `compute.md`, `sandbox.md`) never collide. Neither static surface mounts `/r/`.

#### Surface 1: `https://sharbhdev.github.io/sharbh/` (`--target gh-pages`, `.nojekyll`, `< 25 MB`)

| Route | Phase 1 (`--mode slim`) | Phase 2 (`--mode full`, post-`0C`) | Source Truth |
| :--- | :--- | :--- | :--- |
| `/` | Engineering overview, synced counts, quick links, `Website` link (`https://sharbh.dev/`). | Same. | `README.md`, `dossiers/README.md`, `srx-docgen` |
| `/specs/` | Index table of `9` crate specs linked to GitHub source. | Adds rendered `/specs/<slug>/` HTML pages. | `specs/*.md` |
| `/adr/` | Status table of `8` accepted ADRs linked to GitHub source. | Adds rendered `/adr/<slug>/` HTML pages. | `adr/*.md` |
| `/features/` | Index of `20` feature docs (`16` subsystem) linked to GitHub source. | Adds rendered `/features/<slug>/` HTML pages (incl. `0 B JS / 0 B WASM` `/features/editor/` and `/games/editor/`). | `features/*.md` |
| `/research/` | Pure-CSS domain-filterable index of `124` papers, `12` brief summaries, and `references.bib`. | Adds rendered `/research/<domain>/` briefs. | `srx-research::Catalog`, `research/references.bib` |
| `/audit/` | `450`-tool clean-room audit index + `24` static `/audit/verdict/<tier>/` and `/audit/track/<id>/` pages (`4` verdicts + `20` sub-tracks `1–7`, `8A–8D`, `9–15`, `16A–16B`). | Adds rendered `/audit/<slug>/` dossier HTML pages (sole canonical dossier route). | `srx-docgen`, `features/ledger.yaml` |
| `/reference/` | Contributor, governance, security, and script reference links. | Same. | `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, `scripts/README.md` |
| `/llms.txt`, `/sitemap.xml`, `/robots.txt`, `/404.html`, `/build-manifest.json` | Emitted in Phase 1 (so `pages.yml` HTTP `200` checks pass). | Adds normative-only `/llms-full.txt` (excludes competitor dossiers) and `/rss.xml` (from `CHANGELOG.md`). | Curated index, normative docs, `CHANGELOG.md` |

#### Surface 2: `https://sharbh.dev/` (`--target website`, Cloudflare Pages + `_headers`)

| Route | Phase 1 (`--mode slim`) | Phase 2 (`--mode full`) | Source Truth |
| :--- | :--- | :--- | :--- |
| `/` | Product overview, `Target Budget — v0.1.0 Pre-Code` SVG (`<picture>`), six surfaces, Trishula summary, `topology-{dark,light}.svg`, `44`-crate strip. | Clears pre-code badges when `--release-manifest` is supplied. | `README.md`, `design/sharbh.md`, `brand/assets/*` |
| `/surfaces/` | Six native surfaces, `srxd` isolation boundary, links to `sharbhdev.github.io/sharbh/specs/` and `/adr/`. | Same. | `design/architecture.md`, `design/renderer.md` |
| `/tools/` | Pure-CSS radio-pill Verdict/Track filter over `450`-row table (`Cmd+F` searches visible rows) + `24` static `/tools/verdict/<tier>/` and `/tools/track/<id>/` pages; pinned 4-tier verdict legend. | Links rows to `/audit/<slug>/` on GitHub Pages (with GitHub fallback). | `srx-docgen`, `features/ledger.yaml` |
| `/matrix/` | Sticky-first-column scrollable tables (`106` rows across `3` matrices: capability, token-saving, auth-rotation). | Same. | `features/matrix.md` |
| `/roadmap/` and `/downloads/` | `44`-crate milestone timeline; pre-GA `/downloads/` card when `--release-manifest` is absent. Adds `/download -> /downloads/ 301` redirect. | Signed OS download cards (`SHA256SUMS` + `ssh-keygen -Y verify`) linked to GitHub Releases. | `design/roadmap.md`, verified `--release-manifest` |
| `/editor/` and `/migrate/sublime/` | Zero-JS Sublime-grade editor overview across six surfaces and passive `.sublime-*` migration guide (`FF-178`). | Links live browser editor island to `https://app.sharbh.dev/editor` (`srx-web`). | `crates/srx-site/src/pages.rs`, [sublime.md](./sublime.md) |
| `/benchmarks/` | Signed `bench-hooks` and containment proofs; Sublime-grade surface budgets stay `Unmeasured` until `--bench-receipt` publishes. | Populates verified thresholds (`VER-SURF-69`–`78`). | `crates/srx-site/src/routes.rs` |
| `/brand/` | Side-by-side dark/light 10-token swatches + pure-CSS `:has(:checked)` preview toggle, `brand/assets/*` downloads, Sharbh `Apache-2.0` vector IR icon grid. | Migrates token source to `brand/tokens.toml` once [brand.md](./brand.md) lands. | `brand/ICONOGRAPHY.md`, `brand/assets/*` |
| `/learn/` and `/learn/<persona>/` | Four role reading tracks (`intern`, `developer`, `architect`, `manager`) over canonical docs. | Complete chapters from `learn/{intern,developer,architect,manager}.md`. | Compiled track manifest (Phase 1); `learn/*.md` (Phase 2) |
| `/learn/play/` and `/learn/play/<game>/` | Pure-HTML/CSS interactive drills (`cedar`, `tokens`, `lattice`, `undo`, `swarm`, `voice`, and `0 B JS` `editor`) with `:checked`/`:has()` feedback, CSS score counter, and `<details><summary>` fallback. Optional `--arcade-dir` adds progressive WebGL2 enhancement on the six arcade drills ([arcade.md](./arcade.md)); `editor` stays `0 B JS / 0 B WASM`. | Links to live kernel labs on `app.sharbh.dev` at `v0.3.0`. | `crates/srx-site/scenarios/*.json` |
| `/learn/studio/` | Opt-in airlocked Rust-WASM Cedar Policy Studio (`0 Hz` idle, SHA-256 SRI, `worker-src 'none'`, live `nx-flow` SVG, hash permalinks with Copy/Reset buttons, static `inv-2` fallback, zero `<noscript>`). Optional `--island-dir` activates live evaluation on `sharbh.dev` only. | Cross-checked against `CedarPolicyEngine` (`baseline.cedar`) in CI (`crates/srx-policy/tests/island_parity.rs`). | `crates/srx-island`, `crates/srx-island-sys` |
| `/showcase/` | Zero-JS `F0`–`F4` Morph Fidelity playground and Three-Zone Optical Graph demo (`script-src 'none'`). | Adds opt-in GPU island only if shader profiling demands it. | `crates/srx-site/src/showcase.rs`, [morph.md](./morph.md) |
| `/404.html`, `/robots.txt`, `/sitemap.xml`, `/_headers`, `/build-manifest.json` | Emitted in Phase 1 with rooted asset paths and strict `script-src 'none'` `_headers`. | Same. | `srx-site` |

### 4. Persona Tracks, Pure-HTML/CSS Drills, and Theme Tokens

* **Four role tracks (`/learn/<persona>/`):**
  * `intern`: Overview, Key Terms glossary, [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md), and `/tools/` verdict legend (`undo`, `lattice`).
  * `developer`: Overview, [features/tokens.md](../features/tokens.md#1-six-stage-compression-pipeline), [features/vcs.md](../features/vcs.md#1-core-mechanisms), and [specs/sandbox.md](../specs/sandbox.md#4-security-privacy-and-failure-invariants) (`cedar`, `tokens`, `undo`).
  * `architect`: [design/architecture.md](./architecture.md), `adr/README.md`, `specs/kernel.md`, `specs/proto.md`, and [specs/collab.md](../specs/collab.md#4-security-privacy-and-failure-invariants) (`cedar`, `lattice`).
  * `manager`: Overview, `/matrix/`, `/roadmap/`, and [AGENTS.md](../AGENTS.md) license allowlist (`tokens`, `lattice`).
* **Four pure-HTML/CSS drills (`/learn/play/<game>/`):**
  * `cedar` (8 rounds, `specs/sandbox.md#4-security-privacy-and-failure-invariants`), `tokens` (6 rounds, `features/tokens.md#1-six-stage-compression-pipeline`), `lattice` (6 rounds, `specs/collab.md#4-security-privacy-and-failure-invariants`), and `undo` (6 rounds, `features/vcs.md#1-core-mechanisms`).
  * Phase 1 uses a single discriminated `kind: "single_choice"` JSON schema (`schema_version: 1`, `game`, `personas`, `spec_ref`, `rounds[]` with `id`, `prompt`, `choices`, `answer_index`, `explanation`) compiled into pure HTML radio groups + CSS `:checked`/`:has()`/`counter-increment` scorecards and `<details><summary>` fallbacks. Multi-move token toggles and 3-axis interactive simulators wait for real `v0.3.0` kernel labs on `app.sharbh.dev`.
* **Brand tokens and WCAG AA contrast:** `srx-site` emits canonical `sharbh-dark` and `sharbh-light` tokens from `brand/themes/sharbh.toml` (plus Swiss-Indic Precision Foundry defaults in `crates/srx-site/assets/tokens.css`). Core pages load only `assets/site.css`. Only `/brand/` loads `assets/studio.css` (10 Trinity families, High Contrast AAA bar, and 44 CVD-safe states). Global headers show a 3-state Light/Auto/Dark polarity switch without theme drawers or decorative particle layers. Primary CTA buttons pair `#0D1117` text on `#EA580C` (dark) and `#FFFFFF` text on `#C2410C` (light).
* **Global `FX` popover Morph Slider:** The header exposes a compact `FX` trigger that opens a native `popover="auto"` radio group (`name="srx-morph"`, `0 B` JS/WASM, `script-src 'none'`). It lets visitors test `Auto` and `F0`–`F4` visual profiles across `sharbh.dev`, `shulni.dev`, and `prangri.dev` ([morph.md](./morph.md)).
* **Standardized Trinity Next-Gen Component Kit (`nx.css` + `nx.rs`):** All three Trinity sites share byte-identical zero-JS `nx.css` and `nx.rs` components. The kit covers `stepper`, `compare`, `bento`, `gauges`, `accordion`, `popover`, `island-cta`, `nx-flow`, `.nx-studio-banner`, and `.nx-studio-actions`. Cross-document `@view-transition`, `:target` deep-link flash, `text-wrap`, and `tabular-nums` apply under `prefers-reduced-motion: no-preference`. Legacy non-F4 CSS animations use finite iterations for true `0 Hz` idle rest. `cargo xtask validate` (`check_trinity_nx_parity`) checks byte identity across `sharbh`, `prangri`, and `shulni` whenever submodules exist.
* **Airlocked Rust-WASM studios:** Optional `--island-dir` stages content-addressed `/assets/islands/<sha12>-*.{wasm,js}` artifacts with `Cache-Control: public, max-age=31536000, immutable` and SHA-256 SRI. Studios run strictly on user input events (`0 Hz` idle) inside `worker-src 'none'` airlocks (`sharbh.dev/learn/studio/`, `prangri.dev/play/studio/`, `shulni.dev/learn/studio/`). Each studio updates a live `nx-flow` SVG pipeline and persists state in `location.hash` permalinks. Copy Permalink and Reset Defaults buttons manage URL state alongside normal-DOM fallback HTML with zero `<noscript>` tags. Pure-Rust generators emit deterministic `1200x630` route OG PNG cards (`assets/og/*.png`, `<= 64 KiB`). Each build verifies the PNG signature and byte budget. Core pages and `gh-pages` targets keep `0 B` JS and `0 B` WASM.
* **Symmetry, reflow, and pure-CSS parallax:** The header uses a 3-track `minmax(0, 1fr) auto minmax(0, 1fr)` grid for exact center alignment. The `srxd` topology SVG renders a symmetric 3-tier layout (6 surfaces, centered daemon rail, 3 pillars). The `/brand/` studio arranges 10 families in a `5×2` grid above a full-width Accessibility Baseline Bar. All images carry integer `width` and `height` attributes plus explicit aspect-ratio classes. True 3-depth scroll-driven parallax (`px-bg-drift`, `px-media`, `px-slow`, `px-fast`) and the zero-deadzone 3D containment stack activate strictly under `@supports (animation-timeline: view())` and `prefers-reduced-motion: no-preference`.
* **Diagrams:** Phase 1 embeds static dark/light SVGs from `brand/assets/` in `<picture>` elements (`budgets`, `terminal`, and new `topology-{dark,light}.svg`). Phase 2 (`v0.2.0`) links `srx-kit`'s pure-Rust Sugiyama engine ([specs/surfaces.md](../specs/surfaces.md) Section 6.7) verified by CI overlap tests.

### 5. Continuous Change Automation and Edge Security

* **PR Gate ([docs.yml](../.github/workflows/docs.yml)):** Keeps existing `docgen-and-scripts` fast and zero-dependency. Adds a separate parallel `site-check` job running `cargo fmt`, `clippy`, `test`, and `cargo xtask site check --verify-target gh-pages --verify-target website`, plus a `crates/srx-site/Cargo.toml` step in `supply-chain` (`cargo-deny-action@v2`). Local `.githooks/pre-commit` stays unchanged.
* **Upstream Watch ([watch.yml](../.github/workflows/watch.yml)):** Stays unchanged. Weekly runs open `chore/feature-watch` PRs unconditionally so `docs.yml` validates site parity visibly without silently aborting cron runs.
* **GitHub Pages Deploy (`.github/workflows/pages.yml`):** Triggers on `push: [main]` (docs/research/site paths) and `workflow_dispatch`, with `concurrency: { group: pages, cancel-in-progress: false }` and `environment: github-pages` restricted to `main`. Builds `dist/gh-pages`, verifies `.nojekyll` and `< 25 MB`, deploys via `actions/upload-pages-artifact@v5` + `actions/deploy-pages@v5`, and checks HTTP `200` on `/sharbh/`, `/sharbh/specs/`, `/sharbh/adr/`, `/sharbh/research/`, `/sharbh/audit/`, `/sharbh/llms.txt`, plus `git_sha` in `/sharbh/build-manifest.json`.
* **Cloudflare Pages Deploy (`.github/workflows/website.yml`):** Triggers on `push: [main]` (website/content/site/arcade/island paths), `release: [published]`, and `workflow_dispatch`, with `permissions: { contents: read }`, `concurrency: { group: website, cancel-in-progress: false }`, and `environment: website` restricted to `main`. Splits into secretless `build` and artifact-only `deploy` jobs using the zero-Node pure-Rust `srx-site deploy` binary (`crates/srx-site/src/pages_deploy.rs`, handed off as `srx-site-bin` via `actions/upload-artifact@v7` and `actions/download-artifact@v8`) with `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. Emits `_headers` enforcing `script-src 'none'` globally (detached only on `/learn/play/*` and `/learn/studio/*` for `script-src 'self' 'wasm-unsafe-eval'` with `worker-src 'none'` when `--arcade-dir` or `--island-dir` is enabled), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Cache-Control: public, max-age=300, must-revalidate` on `/assets/*`, and `max-age=31536000, immutable` on `/assets/islands/*`. Verifies HTTP `200`, `git_sha`, scoped CSP headers, `worker-src 'none'`, and immutable island assets after edge propagation.
* **Policy studio CI parity proof:** `crates/srx-policy/tests/island_parity.rs` tests `srx-island` against `CedarPolicyEngine` (`baseline.cedar`) across 42 cases, six studio presets, and all mirrored invariants. Both engines must agree on verdicts and rule IDs.
* **Deadlock-Free Release Activation (Phase 2):** On `release: [published]` (or latest published release), `website.yml` fetches `releases/v<TAG>.json`, `SHA256SUMS`, and `SHA256SUMS.sig` from GitHub Releases, verifies `SHA256SUMS.sig` against checked-in `.srx/allowed_signers`, and passes `--release-manifest <path>` to `srx-site build --target website`. Never commits generated release manifests back into `main`.

### 6. Origin Boundary Handoff to `app.sharbh.dev` (Phase 3, `v0.3.0`)

`app.sharbh.dev` is specified and owned by [renderer.md](./renderer.md), [specs/surfaces.md](../specs/surfaces.md), and [specs/collab.md](../specs/collab.md). This platform enforces five cross-origin boundary rules:

1. **Zero shared state:** `sharbhdev.github.io/sharbh` and `sharbh.dev` share zero cookies, Web Storage, `ServiceWorker`, or `rpId` with `app.sharbh.dev`, and block `/r/` routes.
2. **Hosting reality:** `app.sharbh.dev` runs on an HTTP/3-capable container/VPS edge (`srx web serve` via `cargo xtask package --target web` (`crates/srx-xtask/src/package/web.rs`)) — never GitHub Pages or static Cloudflare Pages. High-assurance and `Airgap-Local` operators run loopback `srx web serve` (`127.0.0.1`) rather than trusting a hosted origin.
3. **Document vs. Worker CSP split ([specs/surfaces.md](../specs/surfaces.md#68-origin-isolated-srx-web-appsharbhdev-v030)):** Top-level `index.html` locks `connect-src 'self'`; only the Dedicated Worker HTTP response header grants `connect-src` scoped to user-confirmed relay URLs (or pinned `relay_urls` in self-hosted `srx web serve`). Camera access (`camera=(self)`) calls `MediaStreamTrack.stop()` immediately after QR decode or modal close.
4. **Pairing and `/r/<slug>` security ([specs/surfaces.md](../specs/surfaces.md#68-origin-isolated-srx-web-appsharbhdev-v030) and [specs/collab.md](../specs/collab.md#65-ephemeral-web-peer-links-and-relay-dos-bounds-v030)):** `PairingTicket` enforces `INV-SURF-07` (`<= 120 s` single-use TTL, rate limits, SAS confirmation), `Noise IK/XX` inner E2EE (`MLS` reserved for multi-peer rooms), best-effort memory wipe on clean logout (relying on short TTL and OS reclaim on crash), and explicit `/r/<slug>` TTL, rate limits, `SRX-WEB-E01..E05`, and `srx-relay` DoS/egress caps.
5. **Pre-`v0.3.0` UI honesty and `v0.1.0` editor handoff:** Static sites never render an `app.sharbh.dev` login CTA until `v0.3.0` ships. Starting in `v0.1.0` (`FF-178`), `/editor/` links out to `https://app.sharbh.dev/editor` for the origin-isolated `srx-web` `wasm32` editor island.

---

## Alternatives Considered

### Alternative A: Single Static Site (Collapse GitHub Pages into `sharbh.dev`)
* **Pros:** One deploy workflow, one route tree, and zero cross-site navigation.
* **Cons:** Loses a permanent GitHub-native repository documentation site (`sharbhdev.github.io/sharbh/`) tightly scoped to raw engineering specs, ADRs, academic research, and `/llms.txt`.
* **Decision:** Rejected. Disjoint route ownership (`sharbhdev.github.io/sharbh` for engineering/research docs; `sharbh.dev` for product showcase, learning tracks, drills, and downloads) from one flat `srx-site` crate keeps maintenance low without conflating audiences.

### Alternative B: Phase 1 `srx-site-wasm` (`wasm-bindgen` + `web-sys` + Binaryen `wasm-opt`) or Hand-Written JS
* **Pros:** Adds URL-synced `?q=` text search on `/tools/` and stateful client game scoring in Phase 1.
* **Cons:** Hand-written JS adds a second language; `srx-site-wasm` still emits a generated `.js` loader shim, requires `'wasm-unsafe-eval'` and `connect-src 'self'`, adds `wasm-bindgen-cli`/Binaryen `wasm-opt` CI pinning, requires extra `RequestInit.integrity` plumbing, and forces duplicate static fallbacks while Phase 1 drills are static single-choice questions.
* **Decision:** Rejected for general static pages. Pure HTML + CSS (`:checked`, `:has()`, `counter-increment`, `<details><summary>`) achieves `0 B` JS, `0 B` WASM, strict `script-src 'none'`, and zero dual-UI maintenance; the standalone zero-dep `srx-arcade` engine mounts only on `sharbh.dev/learn/play/cedar/*` ([arcade.md](./arcade.md)), and live kernel labs run on `app.sharbh.dev` at `v0.3.0`.

### Alternative C: Full `450`-Dossier HTML Render and Complete Persona Handbooks Before Checkpoint `0C`
* **Pros:** Publishes every dossier and manual chapter on day one.
* **Cons:** Diverts engineering time from `v0.1.0` runtime crates and forces four separate handbooks to track unbuilt CLI/GUI commands.
* **Decision:** Rejected for Phase 1. Ship `--mode slim` index pages and role tracks now; activate `--mode full` and `learn/*.md` handbooks after Checkpoint `0C`.

### Alternative D: Custom Pure-Rust Mermaid Layout Engine in Phase 1 (or `mermaid.js`)
* **Pros:** Renders inline Mermaid graphs automatically.
* **Cons:** Duplicates `v0.2.0` `srx-kit` `PlanBoardModel` ([specs/surfaces.md](../specs/surfaces.md) Section 6.7), while `mermaid.js` violates zero JS.
* **Decision:** Rejected for Phase 1. Use static dark/light SVGs in `brand/assets/` now and link `srx-kit` in `v0.2.0`.

### Alternative E: Third-Party Static Site Generators (`Astro`, `mdbook`, `zola`, `hugo`) or Extending `srx-docgen`
* **Pros:** Avoids writing a small Rust HTML emitter.
* **Cons:** `Astro` adds Node/npm; `mdbook` (`MPL-2.0`) and `zola > 0.22` (`EUPL-1.2`) fail [AGENTS.md](../AGENTS.md) Section 1; `hugo` adds a Go toolchain disconnected from `srx-docgen`/`srx-track`/`srx-research`; extending `srx-docgen` breaks its zero-dependency pre-commit invariant.
* **Decision:** Rejected (`mdbook`/`zola > 0.22` disqualified by license). Build a flat standalone `crates/srx-site` crate.

### Alternative F: Static Host Selection (`GitHub Pages` Only vs. `Netlify` vs. `Cloudflare Pages`) and Origin-3 Edge
* **Pros:** GitHub Pages custom domain avoids a second provider; Netlify offers built-in form handling.
* **Cons:** GitHub Pages cannot emit custom HTTP security headers (`Content-Security-Policy`, `X-Frame-Options`, immutable asset caching) required for `sharbh.dev`; Netlify adds paid bandwidth tiers and unused JS-centric features; static Cloudflare Pages cannot host `v0.3.0` `srx web serve` HTTP/3 `WebTransport` bridges to `iroh`.
* **Decision:** Use GitHub Pages for `sharbhdev.github.io/sharbh` (`0 B` JS/WASM engineering docs), Cloudflare Pages with `_headers` for `sharbh.dev`, and an HTTP/3 container/VPS edge (`srx web serve`) for `v0.3.0` `app.sharbh.dev`.

---

## Risks and Mitigations

| Risk | Failure Mode / Impact | Likelihood | Mitigation / Exit Trigger |
| :--- | :--- | :---: | :--- |
| Static `/tools/` HTML table growth | `450+` rows push `/tools/index.html` past `150 KB` gzip cap. | Medium | Keep row markup minimal (`slug`, `name`, `verdict`, `track`, `license`, short summary); if gzip exceeds `150 KB`, paginate default view and link `24` static facet pages. |
| GitHub Pages quota throttling | Rapid merges exceed `10 deploys/hr` or `100 GB/mo` soft limits. | Low | Enforce `concurrency: { group: pages, cancel-in-progress: false }`, strict `paths:` filters, `< 25 MB` archive cap, and zero binary installers on Pages. |
| Cloudflare Pages outage or token leak | `sharbh.dev` deploy fails or fork PR accesses `CLOUDFLARE_API_TOKEN`. | Low | Restrict `environment: website` strictly to `main` with `permissions: { contents: read }`; roll back to prior Cloudflare deployment or re-run `website.yml` on last passing commit. |
| `VERSION` or corpus count drift | `CRATE_VERSION_DRIFT` or stale counts break CI or badges. | Medium | Keep `crates/srx-site/Cargo.toml` synced to `VERSION`; derive all counts dynamically from `srx-docgen`/`srx-track`/`srx-research`; gate pre-GA badges on `--release-manifest` absence. |
| `CSS :has()` support on legacy browsers | Older browsers skip pure-CSS pill filters or score counters. | Low | Provide `24` static facet permalink pages and native `<details><summary>` quiz cards so every route stays `100%` usable without `:has()`. |
| Hosted `app.sharbh.dev` origin compromise (`v0.3.0`) | Compromised CDN serves modified `srx-web` bundle. | Low | Disclose hosted-origin trust clearly; route high-assurance and `Airgap-Local` users to loopback `srx web serve`; keep Document vs. Worker CSP split in `specs/surfaces.md`. |

---

## Non-Functional Requirements

### Security and Privacy

* Both `sharbhdev.github.io/sharbh` and non-arcade `sharbh.dev` routes ship `0 B` JS, `0 B` WASM, `0` external origins, `0` cookies, `0` Web Storage writes, and `0` `ServiceWorker` scripts. Optional `/learn/play/cedar/*` loads only SRI-pinned same-origin `boot.js` and `srx_arcade.wasm` ([arcade.md](./arcade.md)).
* `src/markdown.rs` escapes raw HTML except a parsed allowlist (`<picture>`, `<source>`, local `<img>` under `brand/assets/*`, `<details>`, `<summary>`, `<sub>`). `src/verify.rs` fails CI on any `<script>`, `on*=`, `javascript:`, `<iframe>`, `<object>`, or external `http(s)://` asset URL.
* `sharbhdev.github.io/sharbh` emits `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; connect-src 'none'; base-uri 'none'; object-src 'none'">`; `sharbh.dev` enforces the full HTTP header plus `frame-ancestors 'none'` and `X-Frame-Options: DENY` via `_headers`.

### Performance and Determinism

* Static core pages target `<= 60 KB` gzip (`/tools/` table `<= 150 KB` gzip hard cap); `dist/gh-pages` stays `< 25 MB`.
* Builds run deterministically with sorted file walks, `GzBuilder::new().mtime(0)` (fixed OS byte `0`), and `SRX_GIT_SHA` / `GITHUB_SHA` override when `.git` is absent.
* `crates/srx-site` never runs in `.githooks/pre-commit`.

### Accessibility and Rollback

* Enforce [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md) Section 2 dark/light tokens (`>= 4.5:1` text, `>= 3:1` icons, `>= 7:1` focus rings, `prefers-reduced-motion`, `prefers-contrast: more`), pairing every badge with a first-party `Apache-2.0` icon and text label.
* Frame dark-only raster banners (`hero.jpg`, `face.jpg`) in dark containers in light mode; wrap wide tables in `<div class="table-scroll" tabindex="0">` with sticky first column.
* Roll back `sharbhdev.github.io/sharbh` by re-running `pages.yml` on the prior passing commit; roll back `sharbh.dev` via Cloudflare Pages deployment rollback or re-running `website.yml` on the prior passing commit.

---

## Additional Resources

* [Concept Brief (sharbh.md)](./sharbh.md) — Product vision and cross-track verdicts.
* [Master Architecture (architecture.md)](./architecture.md) — `srxd` kernel, IPC planes, and local-first posture.
* [GUI and Web Renderer Design (renderer.md)](./renderer.md) — Normative `<= 2.0 MiB` `srx-web` stack.
* [Brand System Design (brand.md)](./brand.md) — Planned `brand/tokens.toml` token pipeline.
* [Surfaces Spec (specs/surfaces.md)](../specs/surfaces.md) — `INV-SURF-06`, `INV-SURF-07`, `VER-SURF-42`–`44`, and `srx-kit` Sugiyama layout.
* [Collab and Relay Spec (specs/collab.md)](../specs/collab.md) — `srx-relay` blind bridge and `Airgap-Local` closure invariant.

---

## Future Improvements

* **Post-`0C` complete persona handbooks and `--mode full`:** Author `learn/{intern,developer,architect,manager}.md`, register `"learn"` in `srx-docgen` `HEADER_DIRS`, and publish `/specs/<slug>/`, `/adr/<slug>/`, `/features/<slug>/`, `/audit/<slug>/`, `/llms-full.txt`, and `/rss.xml`.
* **Shared `srx-kit` SVG bridge (`v0.2.0`):** Replace manual SVGs with build-time SVGs from `srx-kit`'s pure-Rust Sugiyama engine verified by CI zero-overlap tests.
* **Token source migration:** Switch `crates/srx-site/assets/tokens.css` generation to `brand/tokens.toml` once [brand.md](./brand.md) lands.
* **Post-`v0.3.0` RFCs:** WebAuthn Passkey Relying Party custody and optional managed cloud `Firecracker` microVMs behind `*.sharbh-preview.net`.

---

## Detailed Implementation Plan

Existing repository files use relative Markdown links; new files use exact repository-relative paths.

### Target Files to Create and Modify

#### Phase 0: Pre-Build Hygiene (`0.0.x`)

##### 1. [features/matrix.md](../features/matrix.md) (Modify)
* Update line 12 from `` `FF-001`–`FF-120` `` to `` `FF-001`–`FF-131` `` to match [features/freeze.md](../features/freeze.md) and [dossiers/README.md](../dossiers/README.md).

##### 2. [.gitignore](../.gitignore) (Modify)
* Add `/dist/` to ignore `dist/gh-pages/`, `dist/website/`, `dist/site-a/`, `dist/site-b/`, and dry-run packages.

##### 3. [crates/srx-docgen/src/check.rs](../crates/srx-docgen/src/check.rs) (Modify)
* Add `"dist"` to `SKIP_DIRS` so `srx-docgen check` skips generated output.
* Extract `pub fn check_public_jargon_text(rel: &str, text: &str) -> Vec<Violation>` and call it from private `check_public_jargon` (preserving fenced-code skipping).

##### 4. [NOTICE](../NOTICE) (Modify)
* Add the full `ISC` copyright and permission block for `Lucide` (`v0.511.0`, `Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.`) covering the vendored SVG icon paths in `crates/srx-site`.

---

#### Phase 1: Flat Pure-Rust Static Portal, Persona Hub, Drills, and CI (`0.0.x` — `sharbhdev.github.io/sharbh` and `sharbh.dev`)

##### 5. `crates/srx-site/Cargo.toml` and `crates/srx-site/Cargo.lock` (Create)
* Create a flat standalone crate (`[workspace]` empty) with `version = "0.0.1"`, `edition = "2024"`, `rust-version = "1.92.0"`, and `license = "Apache-2.0"`.
* Set `[lints.rust] unsafe_code = "forbid"`, `rust_2018_idioms = "forbid"`, and `[lints.clippy] unwrap_used = "deny"`, `expect_used = "deny"`, `await_holding_lock = "deny"`, `undocumented_unsafe_blocks = "deny"`.
* Add path dependencies on `srx-docgen = { path = "../srx-docgen" }`, `srx-track = { path = "../srx-track" }`, and `srx-research = { path = "../srx-research" }` (keeping those crates standalone).
* Add pinned external dependencies `pulldown-cmark = "0.13.0"` (`MIT`) and `flate2 = { version = "1.1.0", default-features = false, features = ["rust_backend"] }` (`MIT OR Apache-2.0`, excluding `zlib-rs`).
* Commit `crates/srx-site/Cargo.lock` and verify zero violations against [deny.toml](../deny.toml).

##### 6. `crates/srx-site/src/main.rs`, `crates/srx-site/src/lib.rs`, `crates/srx-site/src/cli.rs`, and `crates/srx-site/src/error.rs` (Create)
* Expose `build_site(opts: &BuildOptions) -> Result<BuildManifest, SiteError>` and `check_site(opts: &CheckOptions) -> Result<CheckReport, SiteError>`.
* Define `SiteError` variants (`Io`, `ParityMismatch`, `InvalidManifest`, `BrokenLink`, `SecurityViolation`, `BudgetExceeded`, `CliUsage`) mapping to exit code `1` (`2` for `CliUsage`).
* Implement one canonical CLI grammar:
  * `srx-site build --target gh-pages|website --repo <dir> --out <dir> --origin <url> --base-path <path> [--mode slim|full] [--release-manifest <file>]`
  * `srx-site check --repo <dir> --verify-target gh-pages|website [--verify-target ...] [--mode slim|full]` (builds each target into a temp dir if `--out` is omitted, then runs all checks).
* Do not build a custom `serve` HTTP server; use `python3 -m http.server` for local preview.

##### 7. `crates/srx-site/src/ingest.rs` (Create)
* Call `srx_docgen::scan::scan_repo(root)` for `RepoFacts`.
* Load `features/ledger.yaml` via `srx_track::model::Ledger::load_from_path`.
* Load `research/catalog.yaml` via `srx_research::model::Catalog::load`.
* Parse `crates/srx-site/scenarios/{cedar,tokens,lattice,undo}.json` via `srx_track::json::JsonValue`.
* Read `VERSION`, [README.md](../README.md), [features/matrix.md](../features/matrix.md), [design/roadmap.md](./roadmap.md), and optional `--release-manifest`.
* Return `SiteError::ParityMismatch` if `facts.dossiers.total != ledger.sources.len()` or verdict totals diverge.

##### 8. `crates/srx-site/src/markdown.rs` (Create)
* Render GFM with `pulldown-cmark` and escape all raw HTML except `<picture>`, `<source>`, local `<img>` under `brand/assets/*`, `<details>`, `<summary>`, and `<sub>`.
* Rewrite relative `brand/assets/*` image paths to `<base_path>/assets/brand/...`.
* Transform `[!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, and `[!CAUTION]` GFM alerts.
* Replace external `shields.io` badge links with local static pill `<span>` tags.
* Generate base heading slugs via `srx_docgen::check::slugify` and append `-1`, `-2` for duplicates.
* Wrap Markdown tables in `<div class="table-scroll" tabindex="0">` with sticky first column.

##### 9. `crates/srx-site/src/theme.rs` and `crates/srx-site/assets/tokens.css` (Create)
* Check in `crates/srx-site/assets/tokens.css` defining all 10 dark/light tokens from [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md) Section 2 plus derived `--srx-border` (`#30363D` / `#D0D7DE`), WCAG AA CTA contrast (`#0D1117` on `#EA580C`, `#FFFFFF` on `#C2410C`), focus rings, reduced motion, and pure-CSS `:checked`/`:has()` rules for `/tools/`, `/research/`, `/brand/`, and `/learn/play/*`.
* Render the `24` portal icons (`check`, `x`, `shield`, `shield-alert`, `layers`, `book-open`, `gamepad-2`, `search`, `external-link`, `github`, `download`, `sun`, `moon`, `sun-moon`, `terminal`, `cpu`, `arrow-right`, `palette`, `file-text`, `compass`, `lock`, `git-branch`, `zap`, and `sparkles`) from the shared `Apache-2.0` vector IR (`crates/srx-icons/src/{ir,ui_icons}.rs`), superseding the initial Phase 0 `Lucide` `v0.511.0` vendoring.
* Copy `brand/assets/*` into `<out>/assets/brand/`.

##### 10. `crates/srx-site/src/learn.rs` and `crates/srx-site/scenarios/{cedar,tokens,lattice,undo}.json` (Create)
* Store the four Phase 1 persona reading tracks as typed Rust slices in `learn.rs` (every step bound to an exact repo path or site route; link the Key Terms glossary section of `/` instead of an uncreated file).
* Author `crates/srx-site/scenarios/cedar.json` (8 rounds), `tokens.json` (6 rounds), `lattice.json` (6 rounds), and `undo.json` (6 rounds) using `schema_version: 1`, `kind: "single_choice"`, and verified `spec_ref` anchors (`specs/sandbox.md#4-security-privacy-and-failure-invariants`, `features/tokens.md#1-six-stage-compression-pipeline`, `specs/collab.md#4-security-privacy-and-failure-invariants`, `features/vcs.md#1-core-mechanisms`).
* Validate every track path and `spec_ref` heading anchor against live repository files.
* Emit `/learn/`, `/learn/{intern,developer,architect,manager}/`, `/learn/play/`, and `/learn/play/{cedar,tokens,lattice,undo}/` as pure HTML/CSS interactive cards with `<details><summary>` fallbacks.

##### 11. `crates/srx-site/src/routes.rs` (Create)
* Implement `UrlResolver { origin, base_path }` for canonical URLs, `og:image`, internal links, and rooted `404.html` assets.
* Emit separate target trees per Section 3:
  * `--target gh-pages`: `.nojekyll`, `/`, `/specs/`, `/adr/`, `/features/`, `/research/`, `references.bib`, `/audit/`, `24` static `/audit/verdict/<tier>/` and `/audit/track/<id>/` pages (`4` verdicts + `20` sub-tracks), `/reference/`, `/llms.txt`, `/robots.txt`, `/sitemap.xml`, `/404.html`, and strict `<meta>` CSP (`script-src 'none'`).
  * `--target website`: `_headers`, `/`, `/surfaces/`, `/tools/`, `24` static `/tools/verdict/<tier>/` and `/tools/track/<id>/` pages, `/matrix/`, `/roadmap/`, `/downloads/`, `/brand/`, `/learn/*`, `/learn/play/*`, `/robots.txt`, `/sitemap.xml`, and `/404.html`.
* Gate `Target Budget — v0.1.0 Pre-Code` badges and `/downloads/` activation strictly on `--release-manifest` presence.
* Reject duplicate route paths and ban `/r/` on both targets.

##### 12. `crates/srx-site/src/verify.rs` and `crates/srx-site/src/manifest.rs` (Create)
* Audit the repository (via `git ls-files` or filesystem walk when `.git` is absent) and each built `dist/<target>` directory for:
  * `0` `.js` files in the repository and in `dist/<target>`, and `0` `.wasm` files in `dist/<target>`.
  * `0` broken internal `href`, `src`, or fragment anchors, and valid `spec_ref` and persona-track targets.
  * Valid rooted asset paths in `404.html` under `--base-path`.
  * `0` external `http(s)://` script, font, stylesheet, or image URLs.
  * `0` `<script>`, `on*=`, `javascript:`, `<iframe>`, or `<object>` tags.
  * `.nojekyll` and `< 25 MB` total size on `gh-pages`; `_headers` (`script-src 'none'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`) on `website`.
  * Static page gzip `<= 150 KB` on `/tools/index.html` measured with `flate2::GzBuilder::new().mtime(0)`.
  * `0` `srx_docgen::check::check_public_jargon_text` violations on rendered template text.
* Write deterministic `build-manifest.json` (`schema_version: 1`, `target`, `git_sha` from `SRX_GIT_SHA` / `GITHUB_SHA` / `git rev-parse HEAD` / fallback `"unknown"`, `version`, `mode`, `origin`, `base_path`, `route_count`, `dossier_count`, `ledger_source_count`, `paper_count`, `subtrack_count`, `scenario_round_count`, `js_file_count`, `wasm_file_count`, `tools_page_gzip_bytes`, `total_bytes`, `release_manifest_sha256`, `broken_link_count`).

##### 13. `crates/srx-site/tests/integration.rs` (Create)
* Test dossier/ledger parity failure, stale `spec_ref` detection, XSS raw-HTML escaping, and `shields.io` replacement.
* Test `gh-pages` and `website` builds, `24` sub-track facet pages, `404.html` rooted paths, `0` `.js`/`.wasm` enforcement, `/r/` ban, pre-GA badge vs. `--release-manifest` switching, and bit-for-bit determinism across two builds (`dist/site-a` and `dist/site-b`).

##### 14. `brand/assets/topology-dark.svg` and `brand/assets/topology-light.svg` (Create)
* Create dark and light SVG diagrams (`viewBox="0 0 880 410"`) with tokens from [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md).
* Show `srxd`, six native surfaces, and three web surfaces with `>= 4.5:1` text contrast plus `<title>` and `<desc>` tags.

##### 15. `crates/srx-xtask/src/main.rs` (Modify)
* Add a `site` subcommand to `cargo xtask` that forwards `build` and `check` arguments to `crates/srx-site` (shell scripts under `scripts/` are forbidden by `srx-docgen`).
* Leave `crates/srx-xtask/src/package/web.rs` (`cargo xtask package --target web`) unchanged for `v0.3.0` `srx-web`.

##### 16. [.github/workflows/docs.yml](../.github/workflows/docs.yml) (Modify)
* Keep `docgen-and-scripts` unchanged and zero-dependency.
* Add a parallel `site-check` job running `cargo fmt --manifest-path crates/srx-site/Cargo.toml -- --check`, `cargo clippy --manifest-path crates/srx-site/Cargo.toml --all-targets -- -D warnings`, `cargo test --manifest-path crates/srx-site/Cargo.toml`, and `cargo xtask site check --verify-target gh-pages --verify-target website`.
* Add `crates/srx-site/Cargo.toml` to the existing `supply-chain` job (`EmbarkStudios/cargo-deny-action@v2` with `--config deny.toml`).
* Leave [.github/workflows/watch.yml](../.github/workflows/watch.yml) and `.githooks/pre-commit` unchanged.

##### 17. `.github/workflows/pages.yml` (Create)
* Trigger on `push: [main]` (paths: `README.md`, `VERSION`, `CHANGELOG.md`, `design/**`, `specs/**`, `adr/**`, `features/**`, `research/**`, `brand/**`, `learn/**`, `crates/srx-site/**`, `crates/srx-xtask/**`, `.github/workflows/pages.yml`) and `workflow_dispatch`.
* Set `concurrency: { group: pages, cancel-in-progress: false }`.
* `build` job (`permissions: { contents: read }`): run `cargo xtask site build --target gh-pages --origin https://sharbhdev.github.io --base-path /sharbh --out dist/gh-pages`, run `cargo xtask site check --verify-target gh-pages`, confirm `dist/gh-pages/.nojekyll` and `< 25 MB`, and upload with `actions/upload-pages-artifact@v5`.
* `deploy` job (`needs: build`, `environment: { name: github-pages, url: page_url }`, `permissions: { pages: write, id-token: write }`): deploy with `actions/deploy-pages@v5`, then verify HTTP `200` on `/sharbh/`, `/sharbh/specs/`, `/sharbh/adr/`, `/sharbh/research/`, `/sharbh/audit/`, `/sharbh/llms.txt`, and `git_sha == github.sha` in `/sharbh/build-manifest.json`.

##### 18. `.github/workflows/website.yml` (Create)
* Trigger on `push: [main]` (matching website/content/site paths), `release: [published]`, and `workflow_dispatch`.
* Set `permissions: { contents: read }` and `concurrency: { group: website, cancel-in-progress: false }`.
* Target `environment: website` (restricted to `main`), run `cargo xtask site build --target website --origin https://sharbh.dev --base-path / --out dist/website` (with verified `--release-manifest` in Phase 2), and run `cargo xtask site check --verify-target website`.
* Deploy `dist/website` with the pure-Rust `srx-site deploy --dir dist/website --project sharbh-web --branch main --commit-hash "${GITHUB_SHA}"` binary (zero Node.js, zero `wrangler`) using `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`.
* Verify HTTP `200` on `/`, `/tools/`, `/learn/`, `/learn/play/cedar/`, `/matrix/`, `/brand/`, and `git_sha` in `/build-manifest.json`.

##### 19. [dossiers/README.md](../dossiers/README.md), [design/roadmap.md](./roadmap.md), [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md), and [scripts/README.md](../scripts/README.md) (Modify)
* Update `design/portal.md` status text in [dossiers/README.md](../dossiers/README.md).
* List all seven standalone tooling crates (`srx-xtask`, `srx-docgen`, `srx-track`, `srx-flow`, `srx-research`, `srx-dossier`, `srx-site`) in [design/roadmap.md](./roadmap.md).
* Register `topology-dark.svg` and `topology-light.svg` (`880x410`) in [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md) Section 3.
* Document `cargo xtask site` in [scripts/README.md](../scripts/README.md), then run `cargo xtask docs sync`.

---

#### Phase 2: Signed Release Downloads, Complete Handbooks, Full Corpus, and `srx-kit` SVGs (`v0.1.0–v0.2.0`)

##### 20. `crates/srx-xtask/src/package/mod.rs` and `.srx/allowed_signers` (Modify / Create at `v0.1.0`)
* Emit `dist/v<VERSION>/releases/v<VERSION>.json` (`schema_version: 1`, `version`, `tag`, `published_at`, `artifacts[]` with `os`, `arch`, `filename`, `bytes`, `sha256`, `url`) next to `SHA256SUMS` and `SHA256SUMS.sig`, supporting `--dry-run`.
* Check in `.srx/allowed_signers` so `website.yml` verifies `SHA256SUMS.sig` with `ssh-keygen -Y verify` before passing `--release-manifest`.

##### 21. `learn/{intern,developer,architect,manager}.md`, [crates/srx-docgen/src/check.rs](../crates/srx-docgen/src/check.rs), `crates/srx-site/src/routes.rs`, and `crates/srx-site/src/markdown.rs` (Create / Modify Post-`0C` and `v0.2.0`)
* Add `"learn"` to `HEADER_DIRS` in [crates/srx-docgen/src/check.rs](../crates/srx-docgen/src/check.rs).
* Create `learn/intern.md`, `learn/developer.md`, `learn/architect.md`, and `learn/manager.md` once Checkpoint `0C` delivers runnable `srx` binaries.
* Enable `--mode full` to emit `/specs/<slug>/`, `/adr/<slug>/`, `/features/<slug>/`, `/audit/<slug>/`, normative-only `/llms-full.txt`, and `/rss.xml` (from [CHANGELOG.md](../CHANGELOG.md)).
* At `v0.2.0`, link `srx-kit`'s pure-Rust Sugiyama engine to replace manual SVGs with CI zero-overlap checks.

---

#### Phase 3: Origin-Isolated Web Workspace (`v0.3.0` — `app.sharbh.dev`)

##### 22. Owning Specs ([design/renderer.md](./renderer.md), [specs/surfaces.md](../specs/surfaces.md), [specs/collab.md](../specs/collab.md)) (Spec complete; runtime gated on `v0.3.0`)
* Normative Document vs. Worker CSP split, `MediaStreamTrack.stop()` teardown, `SRX-WEB-E01..E05`, `/r/<slug>` TTL and rate limits, and `srx-relay` DoS/egress bounds are recorded in [specs/surfaces.md](../specs/surfaces.md#68-origin-isolated-srx-web-appsharbhdev-v030) and [specs/collab.md](../specs/collab.md#65-ephemeral-web-peer-links-and-relay-dos-bounds-v030).
* Enable the `app.sharbh.dev` link in `crates/srx-site/src/routes.rs` once `v0.3.0` ships (`cargo xtask package --target web` (`crates/srx-xtask/src/package/web.rs`) already enforces the `<= 2.0 MiB` gzip cap).

---

### Verification Plan

#### One-Time Host Bootstrap Prerequisites (Outside Automated Verification)
* GitHub Pages: run `gh api -X PUT /repos/SharbhDev/sharbh/pages -f build_type=workflow` and restrict `github-pages` environment deployments to `main`.
* Cloudflare Pages: create project `sharbh-web`, bind `sharbh.dev` DNS/TLS, and add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` to the `main`-restricted `website` environment.

#### Phase 0 and Phase 1 Automated Verification (`0.0.x`)
* Zero-JS check: `test -z "$(git ls-files '*.js')"`
* Rust checks:
  * `cargo fmt --manifest-path crates/srx-site/Cargo.toml -- --check`
  * `cargo clippy --manifest-path crates/srx-site/Cargo.toml --all-targets -- -D warnings`
  * `cargo test --manifest-path crates/srx-site/Cargo.toml`
  * `cargo fmt --manifest-path crates/srx-docgen/Cargo.toml --check`
  * `cargo clippy --manifest-path crates/srx-docgen/Cargo.toml --all-targets -- -D warnings`
  * `cargo test --manifest-path crates/srx-docgen/Cargo.toml`
* Supply chain:
  * `cargo deny --manifest-path crates/srx-site/Cargo.toml check --config deny.toml licenses advisories bans sources`
  * Verify `crates/srx-docgen/Cargo.toml`, `crates/srx-track/Cargo.toml`, and `crates/srx-research/Cargo.toml` keep zero external `[dependencies]`.
* Build, dual-target parity, and determinism:
  * `cargo xtask site build --target gh-pages --origin https://sarvex.github.io --base-path /sharbh --out dist/gh-pages`
  * `cargo xtask site build --target website --origin https://sharbh.dev --base-path / --out dist/website`
  * `cargo xtask site check --verify-target gh-pages --verify-target website`
  * Build `--target website --origin https://sharbh.dev --base-path /` twice (`--out dist/site-a` and `--out dist/site-b`) and verify identical sorted SHA-256 trees and identical `build-manifest.json`.
* Repo hygiene and shell checks:
  * `SRX_NO_PREBUILT=1 cargo xtask docs check`
  * `cargo xtask track check`
  * `cargo xtask validate`
  * Validate XML syntax of all `brand/assets/*.svg` files (covered by `cargo xtask validate`).
* Read-only Pages config check:
  * `gh api /repos/SharbhDev/sharbh/pages --jq '{status, html_url, build_type, https_enforced}'`
* Manual browser check (`python3 -m http.server --directory dist/website 4173`):
  * Inspect `/`, `/tools/`, `/brand/`, `/learn/`, and `/learn/play/cedar/` at `390 px`, `768 px`, and `1440 px` in dark and light modes; verify `0` JS, `0` WASM, `0` external network requests, pure-CSS filtering, keyboard playability, and `<details><summary>` fallback.

#### Phase 2 and Phase 3 Verification (`v0.1.0–v0.3.0`)
* **Phase 2:** Verify `--release-manifest` against dry-run `SHA256SUMS` + `SSHSIG`, `srx-docgen check` on `learn/*.md`, `--mode full` route uniqueness, competitor exclusion in `/llms-full.txt`, and `v0.2.0` `srx-kit` SVG zero-overlap checks.
* **Phase 3:** Run `W5` and `VER-SURF-42`–`44` against `app.sharbh.dev` per [renderer.md](./renderer.md) and [specs/surfaces.md](../specs/surfaces.md).

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar underpins the interactive `/learn/play/cedar/` drill and origin-isolated authorization model. |
| [`2306.05499v3`](https://arxiv.org/abs/2306.05499v3) | `threat` | [security](../research/security.md) | Prompt-injection attacks motivate `0 B` JS static defaults, strict CSP headers, and HTML sanitization. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `baseline` | [editor](../research/editor.md) | Response-time thresholds bound static page byte budgets and instant client-side CSS filter interactions. |
