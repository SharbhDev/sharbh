# Room A Reference Corpus and SharbhLabs Boundary

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-28
* **Version:** `0.0.1`
* **Status:** Implemented (All Stages Complete; 999 Verified SharbhLabs Snapshots Across All 16 Tracks; 539 Offline Bundles; Kernel Read-Deny & Multi-Runtime Hooks Active)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Sovereignty Defense](./sovereignty.md) | [P-01 Clean-Room](../principles/cleanroom.md) | [ADR-0019](../adr/0019-licensing.md) | [ADR-0023](../adr/0023-benchmarks.md) | [ADR-0033](../adr/0033-mandrh.md) | [Dossier Catalog](../dossiers/README.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

This design defines the Room A reference corpus in the `SharbhLabs` GitHub organization and its boundary against `Tantrh/sharbh`. **Room A** is the isolated workspace for competitor source inspection. **Room B** is the clean-room `Tantrh/sharbh` implementation workspace.

`SharbhLabs` holds zero-commit public forks of `999` active open-source tools across Tracks `1` to `16` of [dossiers/README.md](../dossiers/README.md), including `12` UI/toolkit mirrors. Initial targets are `opencode`, `rscode`, `zed`, and `orca`. One standalone index repository (`SharbhLabs/corpus`) tracks these forks in `manifest.yaml` with zero `.gitmodules`.

`Tantrh/sharbh` stays decoupled from `SharbhLabs`. It preserves [ADR-0019](../adr/0019-licensing.md) and its six-submodule HTTPS allowlist (`shulni`, `prangri`, `mandrh`, `gateway`, `hub`, `catalog` per [ADR-0033](../adr/0033-mandrh.md)). All Sharbh components remain pure-Rust rewrites that inspect only observable Room A behavior. Zero code, prompts, templates, or verbatim schemas cross from `SharbhLabs` or Room A checkouts into `sharbh`. Under [design/sovereignty.md](./sovereignty.md) Section 3.1, single-operator Room A/B separation provides procedural hygiene, not legal clean-room immunity.

### Decision Summary

| ID | Scope | Locked Choice (`0.0.1` Lean Scope) |
| :--- | :--- | :--- |
| `D1` | Hosting topology | Existing `SharbhLabs` organization with zero-commit public forks, Actions disabled, and no remote tag pushes. |
| `D2` | `Tantrh` cleanup | Exclude all `12` first-party `Tantrh` repos; replace third-party rival forks with fresh upstream forks and delete old forks. |
| `D3` | Sync and isolation | Standalone `SharbhLabs/corpus` (`manifest.yaml` + 3-command `labs-sync`), ephemeral `SRX_ROOM_A_DIR`, and `deny.toml` `allow-git` check (empty `[]` or scoped `Tantrh/prangri` only). |
| `D4` | Zone 2 reconciliation | Zero code reuse from Room A; keep `ADR-0019` Zone 2 open strictly to audited `crates.io` or canonical permissive patches. |
| `D5` | Corpus taxonomy | Mirror active, non-archived, OSI-licensed individual GitHub repos across all `16` tracks (`Supersede`, `Foundation`, `Interop` Waves 1–3, and catch-up; `999` total). |

### Document Scope Split

| Document or Repository | Single-Source Scope |
| :--- | :--- |
| `design/labs.md` (this document) | External Room A corpus architecture, `SharbhLabs` lockdown, `Tantrh` rival fork cleanup, `STRIDE`/`FMEA`, and `sharbh` isolation checks. |
| [design/recast.md](./recast.md) | Two-phase Room A/B `/recast` workflow, offline `srx-flow recast verify` airlock checks, and `plan/recast/<key>/` handoff to `/ship`. |
| [design/sovereignty.md](./sovereignty.md) | `Tantrh` licensing (`Apache-2.0`), `DCO`, `REUSE.toml`, Zone 1/2 rules, and cold backup custody. |
| [design/business.md](./business.md) and [design/gtm.md](./gtm.md) | Commercial `SWOT`, `TCO`, `JTBD`, and `GTM` frameworks (omitted here because Room A is non-commercial). |
| `SharbhLabs/corpus` (external repository) | Live `manifest.yaml`, one-shot `gh` setup runbook, and standalone 3-command `labs-sync` binary. |

---

## The Problem

Sharbh tracks external tools in [dossiers/README.md](../dossiers/README.md). Architectural study and black-box benchmarks require pinned snapshots of major open-source peers (`opencode`, `rscode`, `zed`, and `orca`). Four defects block safe snapshot management:

1. **Rivals inside `Tantrh/sharbh` violate `ADR-0019` and `P-01`:** [ADR-0019](../adr/0019-licensing.md) evicted `zed`, `rscode`, `opencode`, and `orca` from `.gitmodules`. It locked `ALLOWED_SUBMODULES` in `tools/srx-xtask/src/validate.rs` to six `Tantrh` HTTPS repositories (`shulni`, `prangri`, `mandrh`, `gateway`, `hub`, `catalog`). Third-party forks inside `Tantrh` also break `Tantrh/.github` `org-parity-audit.yml` (sole `Apache-2.0` policy).
2. **`Tantrh` holds mixed repositories:** `Tantrh` is the primary first-party GitHub organization. It holds all `12` first-party public repositories (`sharbh`, `shulni`, `prangri`, `mandrh`, `gateway`, `hub`, `catalog`, `cagebench`, `.github`, `homebrew-tap`, `scoop-bucket`, `tantrh`) alongside legacy third-party rival forks. Bulk transfers into `SharbhLabs` risk misclassifying first-party repositories, create permanent cross-organization redirects, and leak legacy webhooks, deploy keys, secrets, collaborators, and extra branches.
3. **Submodules bloat disks and expose Room B sessions:** Git submodules for `15` to `25` monorepos add `15` to `40 GiB` of disk usage. They break `--depth 1` fetches on active branches and pull untrusted nested submodules. Persistent rival trees beside `~/Knowledge/sharbh` expose Room B agents to rival source.
4. **Fork drift, stale documents, and Zone 2 overlap:** Upstream repositories can flip licenses (`MIT` to `BSL`/`FSL`) or force-push default branches. `dossiers/README.md` and `tools/srx-docgen/src/render.rs` still cite `Checked-Out Workspace Repositories` and `3 workspace audits`. Meanwhile, `REUSE.toml` and `NOTICE` carry `ADR-0019` Zone 2 attributions that overlap `rscode` and `zed` (`gpui` only) and require a clear boundary.

---

## Goals

* Keep `Tantrh/sharbh` decoupled from `SharbhLabs` with zero impact on contributor clones or `Tantrh` CI.
* Exclude all `12` first-party `Tantrh` repositories from `SharbhLabs`, and replace only third-party `Tantrh` rival forks with clean fresh forks in `SharbhLabs`.
* Lock down `SharbhLabs` organization defaults (`Actions` and `Dependabot` disabled) before any fork lands.
* Track all active, non-archived, OSI-licensed individual GitHub repos across Tracks `1` to `4` in `SharbhLabs/corpus/manifest.yaml` (zero `.gitmodules`) with the pure-Rust `labs-sync` CLI.
* Halt sync before `merge-upstream` on any upstream force-push or multi-file license digest change.
* Enforce ephemeral single-target read-only checkouts under `SRX_ROOM_A_DIR`, plus positive `deny.toml` and `Cargo.toml` checks in `validate.rs`.
* Document the boundary between zero-code-reuse Room A and `ADR-0019` Zone 2, and clean stale workspace checkout references in `dossiers/` and `adr/README.md`.

## Non-Goals

* Do not add rival repositories or `SharbhLabs` URLs to `Tantrh/sharbh/.gitmodules`, `Cargo.toml`, or `Tantrh/.github` `org-parity-audit.yml`.
* Do not push commits, patches, or synthetic tags to any `SharbhLabs` rival fork.
* Do not copy code, prompts, templates, or verbatim schemas from `SharbhLabs` or `SRX_ROOM_A_DIR` into `Tantrh/sharbh`.
* Do not move any of the `12` first-party `Tantrh` repositories into `SharbhLabs`.
* Do not mint a dedicated `labs` ADR or rewrite 6-runtime `srx-flow` stdin hooks at `VERSION 0.0.1` (Layer 1 unmount plus workspace rules cover `0.0.1`).
* Do not point `dossiers/*/README.md` or `features/ledger.yaml` upstream fields at `SharbhLabs` forks (`srx-track` polls upstream releases and issues).
* Do not claim legal clean-room immunity for single-operator workflows, and do not require external contributors to mount Room A.

---

## Open Questions

* **`OQ-L1` (Closed — `Tantrh` inventory review):** Audited via `gh api /orgs/Tantrh/repos` on `2026-12-28` (`24` repos total): `12` first-party repos (`first-party-exclude`, including `tantrh`) and `12` third-party forks (`disposable-refork`, all `ahead_by == 0`, zero archived). Snapshot saved to `$SRX_ROOM_A_DIR/tantrh-inventory-2026-12-28.json`.
* **`OQ-L2` (Closed — Full Tracks 1–16B expansion and dossier catch-up):** Expanded `SharbhLabs/corpus/manifest.yaml` to `999` verified active snapshots (`144` from Tracks `1`–`4`, `89` `Supersede` and `49` `Foundation` from Tracks `5`–`16`, `173` Wave 1 `Interop`, `102` Wave 2 Track `10` `Interop`, `357` Wave 3 Track `16B` `Interop`, `10` catch-up snapshots, `7` Wave 117 `Interop` snapshots, `14` `1,198`-dossier catch-up snapshots, `6` `1,206`-dossier catch-up snapshots, `13` `1,222`-dossier catch-up snapshots, `7` `1,230`-dossier catch-up snapshots, `6` `1,240`-dossier catch-up snapshots, and `22` `1,274`-dossier catch-up snapshots; `34` skipped total; `0` failed).

---

## Critical User Journeys (CUJs)

### CUJ 1: Maintainer Replaces `Tantrh` Rival Forks and Seeds `SharbhLabs`

* **Given:** `SharbhLabs` disables Actions and Dependabot defaults organization-wide, and all `11` first-party `Tantrh` repositories are listed under `first-party-exclude`.
* **When:** The maintainer runs the `SharbhLabs/corpus` setup runbook, archives any dirty (`ahead_by > 0`) `Tantrh` rival fork locally, forks clean targets from canonical upstream into `SharbhLabs`, hardens each fork, and deletes obsolete third-party `Tantrh` rival forks.
* **Then:** Zero `HTTP 422` collisions or cross-organization redirects occur, all `11` first-party `Tantrh` repositories stay untouched, every `SharbhLabs` fork satisfies `ahead_by == 0`, and `manifest.yaml` records initial pins and license digests.

### CUJ 2: Maintainer Runs an Ephemeral Room A Audit and Writes a Room B Specification

* **Given:** `SRX_ROOM_A_DIR` points to an unmounted APFS `.sparsebundle` or isolated folder outside `~/Knowledge/sharbh`.
* **When:** The maintainer mounts `SRX_ROOM_A_DIR`, runs `labs-sync open opencode`, disables shared MCP memory writes (`ecc-memory` and `ck` local memory plugins), writes ASD-STE100 notes, runs `labs-sync close opencode`, and unmounts `SRX_ROOM_A_DIR`.
* **Then:** Room B sessions never see unpacked rival source trees, active disk usage stays below `3 GiB`, and only behavioral specifications and black-box tests enter `sharbh`.

### CUJ 3: Upstream Relicense or Force-Push Fails Closed Before Fork Mutation

* **Given:** A tracked upstream changes a license file (for example `MIT` to `BSL`) or force-pushes its default branch.
* **When:** The maintainer runs `labs-sync sync <slug>` in `SharbhLabs/corpus`.
* **Then:** Pre-flight Compare API and upstream Trees/Blobs license checks trip before `merge-upstream`. The `SharbhLabs` fork stays frozen at the last clean OSI commit, `manifest.yaml` sets `status: quarantined`, and `labs-sync` exits with code `2`.

### CUJ 4: External Contributor Clones `Tantrh/sharbh` and Audits Zone 2

* **Given:** An external contributor runs `git clone --recursive https://github.com/Tantrh/sharbh.git` and runs `cargo xtask validate` and `cargo xtask docs check`.
* **When:** The contributor inspects `REUSE.toml`, `NOTICE`, and `design/labs.md`.
* **Then:** Recursive clone fetches only `Tantrh` HTTPS submodules (zero `SharbhLabs` repositories), offline checks pass, and `design/labs.md` reconciles legacy Zone 2 entries against the zero-code-reuse Room A wall.

---

## Technical Plan (Architecture)

```mermaid
flowchart TD
    Up["Upstream OSS Repos (Tracks 1 to 4)"] --> Labs["SharbhLabs Org (Zero-Commit Public Forks)"]
    Tantrh["Tantrh Org Inventory (Runbook)"] --> Filter["Three-Way Classifier"]
    Filter -- "First-Party (12 Tantrh Repos)" --> FirstParty["Tantrh First-Party Repos (Excluded from Labs)"]
    Filter -- "Active Rival (ahead_by == 0)" --> DeleteOld["Fork Fresh from Upstream and Delete Old"]
    Filter -- "Dirty or Orphaned Rival" --> ArchiveDel["Local .bundle Archive and Delete Old"]
    DeleteOld --> Labs
    Corpus["SharbhLabs/corpus (manifest.yaml + labs-sync)"] -. "Pre-flight Check then Sync" .-> Labs
    Labs -- "labs-sync open (depth 1)" --> RoomA["Ephemeral SRX_ROOM_A_DIR (Read-Only)"]
    RoomA --> Spec["ASD-STE100 Specs and Black-Box Tests"]
    Spec --> Sharbh["Tantrh/sharbh (Apache-2.0 Core)"]
    Gate["validate.rs (scoped allow-git + no parent path)"] --> Sharbh
    CratesIo["Audited crates.io / Canonical Permissive Upstreams"] --> Zone2["ADR-0019 Zone 2 (vendor/ + REUSE.toml + NOTICE)"]
    Zone2 --> Sharbh
```

### 1. `SharbhLabs` Organization Lockdown and Zero-Commit Enforcement (`D1`)

Apply organization controls in `SharbhLabs` before any fork creation:

* **Organization-wide defaults:**
  * Disable GitHub Actions (`PUT /orgs/SharbhLabs/actions/permissions` with `enabled_repositories = "none"`). Upstream workflows never execute or touch secrets.
  * Disable organization-level Dependabot alerts, Dependabot security updates, and CodeQL defaults (`PATCH /orgs/SharbhLabs`).
  * Exclude `SharbhLabs` from `Tantrh/.github` `org-parity-audit.yml` (verified to query `Tantrh` repositories only).
  * Document the Room A disclaimer in `SharbhLabs/corpus/README.md` (zero custom commits, upstream license retention, no affiliation, and separation from `Tantrh/sharbh`).
* **Per-fork lockdown (run after each `gh repo fork`):**
  * Send `PATCH /repos/SharbhLabs/{repo}` with `has_issues = false`, `has_wiki = false`, `has_projects = false`, `has_discussions = false`, `allow_merge_commit = false`, `allow_rebase_merge = false`, `allow_auto_merge = false`, and `allow_squash_merge = true`. GitHub REST API returns `HTTP 422` if all three merge methods are `false`.
  * Send `PUT /repos/SharbhLabs/{repo}/topics` with `["read-only-upstream-snapshot", "zero-patches", "not-used-by-tantrh"]`.
  * Call `DELETE /repos/SharbhLabs/{repo}/vulnerability-alerts` and `DELETE /repos/SharbhLabs/{repo}/automated-security-fixes`.
* **Zero-commit protection without remote tag mutation:**
  * Protect `refs/heads/*` with two active per-repository rulesets on public forks (supported on GitHub Free):
    * `zero-commit-read-only-snapshot`: enforce `deletion` and `non_fast_forward` with empty `bypass_actors`.
    * `pr-only-admin-sync`: enforce `pull_request` (`1` approving review) with `RepositoryRole` `5` (Admin) bypass so `labs-sync` can execute fast-forward `POST /merge-upstream`. Upstream commits that edit `.github/workflows/*` require `gh auth refresh -s workflow`.
  * Protect `SharbhLabs/corpus` `main` via active ruleset `protect-main` (`deletion`, `non_fast_forward`, `required_linear_history`, `required_signatures`, empty `bypass_actors`).
  * Set `git config remote.origin.pushurl no_push` and detached `HEAD` on every local checkout.
  * Assert `ahead_by == 0` via `GET /repos/{upstream_owner}/{upstream_repo}/compare/{upstream_branch}...SharbhLabs:{fork_branch}` and verify `branches.len() == 1`.

### 2. Disposable `Tantrh` Rival Fork Cleanup and Corpus Seeding (`D2`)

Do not call `POST /repos/Tantrh/{repo}/transfer` for third-party rival forks. Zero-commit forks hold zero unique Git state, whereas transfers create permanent cross-organization redirects and carry over legacy secrets, deploy keys, webhooks, outside collaborators, and extra branches.

1. **First-party exclusion:** Exclude all `12` first-party `Tantrh` repositories (`sharbh`, `shulni`, `prangri`, `mandrh`, `gateway`, `hub`, `catalog`, `cagebench`, `.github`, `homebrew-tap`, `scoop-bucket`, `tantrh`) from `SharbhLabs` work.
2. **Inventory `Tantrh`:** Run `gh api /orgs/Tantrh/repos --paginate` and save a local JSON snapshot (`name`, `fork`, `parent.full_name`, `private`, `default_branch`, `ahead_by`).
3. **Classify and replace:**
   * `first-party-exclude`: Skip all `12` first-party `Tantrh` repositories.
   * `disposable-refork`: Verify upstream returns `200 OK` and `ahead_by == 0`, run `gh repo fork <upstream> --org SharbhLabs --default-branch-only --clone=false`, run per-fork lockdown, verify SHA parity, and delete the old third-party rival fork `Tantrh/{repo}`.
   * `archive-and-delete`: For any third-party `Tantrh` rival fork with `ahead_by > 0`, `fork == false`, or a vanished upstream, export a local unshallowed `git bundle` onto cold backup storage, fork clean from canonical upstream if alive, and delete `Tantrh/{repo}`.
4. **Seed remaining peers:** Fork any remaining curated Tracks `1` to `4` repositories into `SharbhLabs` with `--default-branch-only --clone=false` and `>= 1.5 s` pacing between mutating calls to avoid GitHub secondary rate limits.

### 3. `SharbhLabs/corpus` Index Repository, `manifest.yaml`, and Lean `labs-sync` (`D3` / `D5`)

`SharbhLabs/corpus` is a standalone `Apache-2.0` index repository (`LICENSE`, `README.md` with Room A disclaimer and one-shot `gh` setup runbook, `.gitignore`). Zero `SharbhLabs` URLs or sync commands exist inside `Tantrh/sharbh/tools/srx-xtask`.

#### 3.1 Corpus Taxonomy and Two-Axis Intake Contract (`D5`)

* **Track scope:** Mirror active, non-archived, OSI-licensed individual GitHub repositories across all `16` tracks (`1` to `16B`) in [dossiers/README.md](../dossiers/README.md), including `12` UI/toolkit mirrors (`999` total). Exclude proprietary tools, grouped clusters, archived repos, stale repos, truncated GitHub trees, and fork-network duplicates.
* **Activity rule:** An entry is `active` if it is non-archived and has at least one upstream commit or release within `12` months.
* **Two-axis license contract:**
  1. *Room A manifest tier (`license_tier`):* Strictly `permissive` (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`) or `copyleft` (`GPL-*`, `AGPL-*`, `LGPL-*`, `MPL-*`, `EPL-*`). Multi-licensed tools declare their strictest public tier: `zed` is `copyleft` (`crates/gpui` is `Apache-2.0`, while the editor is `GPL-3.0-or-later` and collab is `AGPL-3.0-or-later`); `orca` is `permissive` (`MIT`, private `cloud/` connectors excluded); `rscode` is `permissive` (`Apache-2.0`, preserves VS Code `MIT` `NOTICE.txt`).
  2. *Quarantine state (`status`):* Strictly `active`, `quarantined`, or `archived`. Quarantine never mutates `license_tier`, so local checkout paths stay stable.
  3. *Room B consumption:* [P-01](../principles/cleanroom.md) (`Rank 1` hard boundary) governs `Tantrh/sharbh`; `SharbhLabs` membership never authorizes reuse.

#### 3.2 Compact `manifest.yaml` Schema (Zero `.gitmodules`)

`SharbhLabs/corpus/manifest.yaml` (`schema_version: 1`) stores `8` fields per entry (`fork_url` derives deterministically from `https://github.com/SharbhLabs/<slug>.git`, and `slug` matches the dossier slug in `dossiers/`):

```yaml
schema_version: 1
entries:
  - slug: opencode
    upstream_url: https://github.com/anomalyco/opencode.git
    default_branch: dev
    pinned_sha: "0000000000000000000000000000000000000000"
    license_tier: permissive
    license_digest_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
    license_notes: ""
    status: active
```

**Multi-file license digest contract:** `labs-sync` fetches the upstream recursive Git tree at the candidate SHA via GitHub Trees API, selects every non-symlink blob matching root or nested `LICENSE*`, `COPYING*`, `UNLICENSE*`, `NOTICE*`, or `LICENSES/**` (case-insensitive), sorts paths lexicographically, and computes one FIPS 180-4 SHA-256 digest over `"{path}\0{byte_len}\0{bytes}\n"` entries using an internal pure-Rust `sha256` module.

#### 3.3 Lean 3-Command Pure-Rust `labs-sync` CLI

`SharbhLabs/corpus/crates/labs-sync` is a zero-dependency (`std`-only, `#![forbid(unsafe_code)]`) pure-Rust binary (zero `.sh` or `.py` scripts). It shells out to `git` and `gh api -i` (`GH_PROMPT_DISABLED=1`, minimum `gh >= 2.65.0`). It builds on `hardened_git_cmd` from `tools/srx-dossier/src/refresh.rs` (cross-platform `NULL_DEV`, `-c core.fsmonitor=false`, `-c core.hooksPath={NULL_DEV}`, `-c protocol.ext.allow=never`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL={NULL_DEV}`, `GIT_TERMINAL_PROMPT=0`) and adds `-c core.symlinks=false`, `-c submodule.recurse=false`, `-c credential.helper=`, `-c protocol.allow=never`, `-c protocol.https.allow=always`, and `GIT_LFS_SKIP_SMUDGE=1`.

Local directory layout under `SRX_ROOM_A_DIR`:
* `$SRX_ROOM_A_DIR/corpus` — checkout of `SharbhLabs/corpus` (`manifest.yaml` and `crates/labs-sync`).
* `$SRX_ROOM_A_DIR/repos/<license_tier>/<slug>` — ephemeral single-target read-only rival checkout.

`labs-sync` fails closed if `SRX_ROOM_A_DIR` is unset, non-absolute, a symlink, or nested inside any `Tantrh` checkout or worktree. It acquires an exclusive file lock (`$SRX_ROOM_A_DIR/.labs-sync.lock`) around `manifest.yaml` writes (atomic temp-file rename) and checkout operations.

| Subcommand | Mechanism, Pre-Flight Order, and Exit Codes (`0` ok, `1` runtime, `2` policy/drift, `3` rate-limit) |
| :--- | :--- |
| `labs-sync open <slug>` | Requires `status == active`. Fetches exact `pinned_sha` via HTTPS (`--depth 1 --no-tags --no-recurse-submodules`, no `--filter=blob:none` so read-only `git` commands stay offline-safe). Checks out detached `HEAD`, sets `remote.origin.pushurl no_push`, and sets read-only bits via Rust `symlink_metadata` (never follows symlinks). |
| `labs-sync close <slug>` | Restores directory write bits top-down via `symlink_metadata` and removes `$SRX_ROOM_A_DIR/repos/<license_tier>/<slug>`. |
| `labs-sync sync <slug>\|--all` | Pre-flight checks `GET /rate_limit` (`remaining >= estimated + 50`, else exit `3`). Checks canonical upstream Compare API (`behind_by == 0`, else exit `2` on force-push). Computes upstream multi-file `license_digest_sha256` **before** fork mutation (on mismatch, sets `status: quarantined` without calling `merge-upstream` and exits `2`). Calls `POST /repos/SharbhLabs/{slug}/merge-upstream`, asserts `merge_type == "fast-forward"`, re-verifies digest if HEAD advanced past candidate (TOCTOU guard), and updates `manifest.yaml`. Git history on `manifest.yaml` serves as the signed audit ledger. Supports `--approve-license <sha256>` (prints diff for benign copyright-year bumps) and `--verify --json` (checks `ahead_by == 0`, `branches.len() == 1`, Actions/Issues disabled, and parity of any open local directory). |
| `labs-sync bundle <slug>\|--all` | Clones an unshallowed bare mirror, creates and verifies a Git bundle, restores into a clean directory to assert `HEAD == pinned_sha`, writes a FIPS 180-4 `.bundle.sha256` sidecar with `swh:1:rev:<pinned_sha>`, and optionally submits Software Heritage Save Code Now (`--swh`). |
| `labs-sync intake <tsv-file>` | Forks, hardens (two active rulesets, Actions/Issues disabled, topics set), pins, and atomically records eligible candidates from a 4-column TSV (`slug`, `owner/repo`, `tier`, `notes`). Deduplicates identical license blobs and skips stale, archived, duplicate, truncated-tree, or fork-network-colliding repositories. |

### 4. Procedural Room A/B Separation and Zone 2 Reconciliation (`D3` / `D4`)

1. **Layer 1 — OS Boundary:** Store Room A checkouts only under configurable `SRX_ROOM_A_DIR` (example: `~/Knowledge/room-a` or a macOS APFS `.sparsebundle` at `/Volumes/RoomA`), outside `~/Knowledge/sharbh` and `~/Knowledge/worktrees/sharbh-*`. Run `labs-sync close` and unmount `SRX_ROOM_A_DIR` before any Room B session. Disable shared MCP memory writes (`ecc-memory`, `ck`) during Room A audits. External `Tantrh` contributors never mount Room A.
2. **Layer 2 — Agent Rule Hygiene:** Add one concise Room A/B rule in `.agents/rules/sharbh.md` (rendered to `AGENTS.md`, `GEMINI.md`, `.claude/rules/sharbh.md`, and `.cursor/rules/sharbh.mdc` via `cargo xtask flow agents render`). Defer 6-runtime `srx-flow` stdin hook rewrites to `## Future Improvements` because Layer 1 unmounts Room A before Room B sessions open.
3. **Layer 3 — Positive `Tantrh/sharbh` Manifest Gate:** Avoid noisy `crates/**` substring walkers. Extend the `deny.toml` validation block in `tools/srx-xtask/src/validate.rs` to permit only empty `allow-git = []` or first-party `https://github.com/Tantrh/prangri` (with `unknown-git = "deny"`, empty `allow-org`, and `ALLOWED_SUBMODULES`). Restrict `git =` dependencies strictly to one 40-hex `rev`-pinned `pn-web` line inside excluded `tools/srx-site/Cargo.toml`, and forbid any dependency on `srx-site`. Reject every other `git =` dependency and every escaping `path` outside the `sharbh` repository root. Keep `dossiers/*/README.md` and `features/ledger.yaml` `upstream_repo` fields pointed at canonical upstream `owner/repo` so `srx-track` and `.github/workflows/watch.yml` keep polling releases and issues.
4. **Zone 1 vs. Zone 2 Reconciliation (`D4`):** Under [design/sovereignty.md](./sovereignty.md) Section 3.1, **Zone 1** is clean-room first-party Sharbh code, while **Zone 2** is attributed permissive upstream code (`Foundation` crates and patched `vendor/` crates). `SharbhLabs` and `SRX_ROOM_A_DIR` enforce zero code reuse into `sharbh`. `ADR-0019` Zone 2 stays separate and accepts only audited versioned `crates.io` or canonical upstream permissive fixes (`Apache-2.0`/`MIT`). Every Zone 2 file must carry an `Apache-2.0` Section 4(b) modification header citing its exact `crates.io` version or canonical upstream URL (never `SharbhLabs`) plus `REUSE.toml` and `NOTICE` entries. Existing Zone 2 attributions cover `crates/srx-editor/src/{diff,tokens}.rs` (`rscode`, `Apache-2.0`), `vendor/gpui_platform_apple` (`zed-industries/gpui`, `Apache-2.0`), and `vendor/zed-font-kit` (`servo/font-kit`, `MIT OR Apache-2.0`); `NOTICE` also carries a non-code architectural study credit for `Orca` (`stablyai/orca`, `MIT`).

---

## Threat Model (STRIDE) and Failure Modes (FMEA)

### STRIDE Summary

| Threat | Vector | Control |
| :--- | :--- | :--- |
| **Spoofing / Tampering** | Untrusted rival repo ships symlinks, git hooks, or malicious `.gitattributes` filters. | Hardened `git` flags (`core.symlinks=false`, `core.hooksPath={NULL_DEV}`, `protocol.allow=never`, `protocol.https.allow=always`, `GIT_LFS_SKIP_SMUDGE=1`) and symlink-safe Rust chmod/rm. |
| **Tampering (Upstream)** | Upstream relicenses to `BSL`/`FSL` or force-pushes history before sync. | Pre-flight Compare API (`behind_by == 0`) and multi-file license digest check before `merge-upstream`; fail closed with `status: quarantined`. |
| **Information Disclosure** | Room B coding agent reads persistent Room A files or shared MCP memory. | Ephemeral single-target checkout closed and unmounted before Room B sessions; shared MCP memory disabled in Room A; rule in `.agents/rules/sharbh.md`. |
| **Elevation of Privilege** | Upstream GitHub Actions workflow runs in `SharbhLabs` or legacy `Tantrh` deploy key persists. | Organization-wide Actions disabled (`none`), zero org secrets, and disposable fresh forks (never `Tantrh` transfers). |

### FMEA Summary

| Failure Mode | Impact | Mitigation |
| :--- | :--- | :--- |
| GitHub `HTTP 422` during per-fork hardening | Hardening runbook aborts mid-loop | Keep `allow_squash_merge = true` while disabling the other merge methods and blocking PRs via rulesets. |
| Fork-network DMCA takedown disables `SharbhLabs/{repo}` | Loss of remote GitHub snapshot | Optional manual offline unshallowed `git bundle` + `SWHID` archival for critical targets (`Future Improvements`). |
| Accidental `git =` or parent `path = "../"` in `sharbh/Cargo.toml` | Room A or rival code linked into `sharbh` | `validate.rs` scopes `allow-git` strictly to `Tantrh/prangri` for rev-pinned `pn-web` in excluded `tools/srx-site/Cargo.toml`, blocks all other `git =` edges, and rejects escaping paths. |
| Misrouted first-party `Tantrh` repo into `SharbhLabs` | First-party `Apache-2.0` repo quarantined | Hardcoded `first-party-exclude` list of all `12` first-party `Tantrh` repos in the `Tantrh` inventory runbook. |

---

## Alternatives Considered

### Alternative A: Fork Rival IDEs Inside `Tantrh` and Mount in `sharbh/.gitmodules`

* **Pros:** Single GitHub organization; one `git clone --recursive` pulls rival repositories locally.
* **Cons:** Reverses [ADR-0019](../adr/0019-licensing.md), breaks `ALLOWED_SUBMODULES` and `Tantrh/.github` `org-parity-audit.yml`, inflates clones by `15` to `40 GiB`, and places `GPL-3.0`/`AGPL-3.0` (`zed`) inside `sharbh`.
* **Reason for Rejection:** Rejected by author (`D1`): violates the `P-01` `Rank 1` boundary, breaks `ADR-0019` and CI parity, and exposes Room B contributors and agents to copyleft source.

### Alternative B: Aggregate Forks as Git Submodules in `SharbhLabs/corpus/.gitmodules`

* **Pros:** Uses built-in `git submodule` commands with no custom CLI.
* **Cons:** Adds `15` to `40 GiB` of `.git/modules` bloat, breaks `--depth 1` fetches on active branches, pulls untrusted nested submodules, hits LFS quotas, and duplicates metadata across `.gitmodules` and YAML.
* **Reason for Rejection:** Rejected by author (`D3`): declarative `manifest.yaml` plus `labs-sync` delivers single-target shallow pinned checkouts with multi-file license verification and zero recursive submodules.

### Alternative C: Zero Second GitHub Organization (`manifest.yaml` + `SWHID` + Cold `git bundle` Only)

* **Pros:** Avoids second-organization FIDO2 custody, removes public `Sharbh*` fork visibility, and avoids GitHub fork-network DMCA takedowns.
* **Cons:** Loses GitHub web code search and native `"forked from"` provenance in the already-provisioned `SharbhLabs` organization; `SWHID` archival has ingestion lag.
* **Reason for Rejection:** Rejected by author (`D1`): `SharbhLabs` already exists for zero-commit public forks; offline `git bundle` and `SWHID` remain optional backups.

### Alternative D: Private Non-Fork Mirrors Inside `SharbhLabs`

* **Pros:** Removes public fork visibility and GitHub fork-network DMCA linkage while keeping private GitHub search.
* **Cons:** GitHub forbids private forks of public repositories; detached mirrors lose native `"forked from"` provenance and `merge-upstream` sync, and hit private storage and LFS limits.
* **Reason for Rejection:** Rejected by author (`D1`): zero-commit public forks keep native GitHub provenance and fast-forward `merge-upstream` sync without edits to upstream files.

### Alternative E: Freeze Legacy `ADR-0019` Zone 2 Files and Force Immediate Clean-Room Rewrites

* **Pros:** Removes all overlap between `NOTICE`/`REUSE.toml` (`rscode`, `zed`/`gpui`) and `SharbhLabs` slugs.
* **Cons:** Blocks macOS `gpui` bug fixes in `vendor/gpui_platform_apple` before `Prangri` (Sharbh's Track B pure-Rust GUI toolkit) or a clean-room backend ships, which delays `v0.1.0`.
* **Reason for Rejection:** Rejected by author (`D4`): enforcing zero code reuse on Room A while limiting `ADR-0019` Zone 2 to audited `crates.io` or canonical permissive patches keeps `v0.1.0` on schedule.

### Alternative F: Full 9-Command CLI, 6-Runtime `srx-flow` Stdin Hook Rewrite, and Extra ADR at `0.0.1`

* **Pros:** Automates one-shot migration, adds runtime hook interception across six harnesses, and adds formal ADR numbering.
* **Cons:** Triples `VERSION 0.0.1` implementation scope (requires refactoring `doors.rs`, `main.rs`, `guard.rs`, `srx-xtask/dispatch.rs`, building a GitHub App, and maintaining 4 dead migration subcommands) to guard a directory Layer 1 already unmounts.
* **Reason for Rejection:** Rejected by author (`D3` Lean `0.0.1` Scope): 3-command `labs-sync`, a `gh` runbook, Layer 1 unmount, and positive `validate.rs` checks deliver safety at minimal maintenance cost.

---

## Non-Functional Requirements

* **Security:** `SharbhLabs` holds `0` organization secrets and disables Actions organization-wide. `labs-sync` fails closed on symlinked or `Tantrh`-nested `SRX_ROOM_A_DIR`, force-pushes, or multi-file license digest drift (exit code `2`). `validate.rs` restricts `deny.toml` `allow-git` to empty `[]` or `Tantrh/prangri`, limits `git =` strictly to 40-hex `rev`-pinned `pn-web` in excluded `tools/srx-site/Cargo.toml`, forbids dependencies on `srx-site`, and blocks escaping paths.
* **Storage and Quotas:** Active Room A disk usage stays at `1` to `3 GiB` (single shallow checkout, zero recursive submodules, zero LFS smudge). `labs-sync sync` checks `GET /rate_limit` pre-flight (`remaining >= estimated + 50`) and paces mutating API calls (`>= 1.5 s`). `Tantrh/sharbh` adds `0 B` to contributor clones and `0 s` to CI.
* **Rollback:** Pre-cleanup `Tantrh` JSON inventory plus local unshallowed `.bundle` archives preserve any `ahead_by > 0` or orphaned third-party `Tantrh` commits before deletion. Running `labs-sync close` and unmounting `SRX_ROOM_A_DIR` restores a clean workstation. Zero `Tantrh/sharbh` crate APIs or wire protocols change.

---

## Additional Resources

* [Sovereignty Defense](./sovereignty.md) — Room A/B limits, Zone 1/2 rules, `REUSE.toml`, and cold backup custody.
* [ADR-0019: Sole Apache-2.0 Licensing](../adr/0019-licensing.md) — Six-submodule HTTPS allowlist and rival submodule eviction.
* [ADR-0033: Mandrh OS Substrate](../adr/0033-mandrh.md) — Sixth `Tantrh` submodule (`mandrh`) and Sharbh Vyuha boundary.
* [P-01: Pure-Rust Clean-Room Boundary](../principles/cleanroom.md) — `Rank 1` license and unsafe-code boundary.
* [Dossier Catalog Index](../dossiers/README.md) — Tracks `1` to `4` taxonomy and external tool dossiers.
* [ADR-0023: Independent ADE Benchmarks](../adr/0023-benchmarks.md) — Unmounted external repository precedent (`Tantrh/cagebench`).

---

## Future Improvements

None — all Phase `1` and Phase `2` hardening items (`labs-sync bundle` + `SWHID`, `vendor/PROVENANCE.yaml`, macOS Seatbelt `SRX_ROOM_A_DIR` read-deny, and multi-runtime `srx-flow` stdin hooks with exit-code-`2` propagation) are complete.

---

## Detailed Implementation Plan

Execution runs in two stages: Stage `1` locks down `SharbhLabs`, builds `SharbhLabs/corpus`, and replaces third-party `Tantrh` rival forks; Stage `2` lands `Tantrh/sharbh` manifest checks, workspace rules, and dossier/index hygiene.

### Target Files to Create or Modify

#### Stage 1 — `SharbhLabs` Lockdown, `SharbhLabs/corpus`, and Disposable `Tantrh` Cleanup (External)

1. **`SharbhLabs` Organization Settings (Configure via `gh api`):** Disable Actions (`PUT /orgs/SharbhLabs/actions/permissions`, `enabled_repositories = "none"`) and Dependabot/CodeQL defaults before any fork creation.
2. **`SharbhLabs/corpus/LICENSE`, `README.md`, and `.gitignore` (Create):** License index files under `Apache-2.0`, ignore `repos/`, document the Room A disclaimer, and include the one-shot `gh` runbook (`Tantrh` inventory excluding all `11` first-party `Tantrh` repos, local `.bundle` archive for dirty/orphaned rival forks, fresh `gh repo fork --org SharbhLabs --default-branch-only`, per-fork hardening keeping `allow_squash_merge = true`, `PUT /topics`, per-repo ruleset on `refs/heads/*`, `SharbhLabs/corpus` `main` ruleset, and deletion of obsolete third-party `Tantrh` rival forks).
3. **`SharbhLabs/corpus/manifest.yaml` (Create):** Create the `schema_version: 1` registry seeded with `opencode`, `rscode`, `zed`, and `orca` (exact `pinned_sha`, `license_tier`, multi-file `license_digest_sha256`, `status: active`). Expand up to `25` Tracks `1` to `4` entries via manifest commits (`OQ-L2`).
4. **`SharbhLabs/corpus/Cargo.toml`, `crates/labs-sync/src/{main.rs,manifest.rs,sha256.rs,git.rs,github.rs}`, and `crates/labs-sync/tests/sync_tests.rs` (Create):** Build the zero-dependency (`std`-only, `#![forbid(unsafe_code)]`) 3-command pure-Rust CLI (`open`, `close`, `sync` with `--approve-license` and `--verify --json`). Implement hardened `git` flags (`core.symlinks=false`, `protocol.allow=never`, `protocol.https.allow=always`, `GIT_LFS_SKIP_SMUDGE=1`), symlink-safe read-only lockdown/removal, `SRX_ROOM_A_DIR` validation, exclusive `.labs-sync.lock`, `gh api -i` pre-flight Compare + Trees/Blobs multi-file digest check before `merge-upstream`, `merge_type == "fast-forward"` assertion, and unit tests for every invariant.

#### Stage 2 — `Tantrh/sharbh` Guardrails and Documentation Hygiene

5. **`deny.toml` and `tools/srx-xtask/src/validate.rs` (Modify):** Declare `allow-git = []` explicitly in `deny.toml` `[sources]`, enforce empty `allow-git` and `allow-org` in `tools/srx-xtask/src/validate.rs`, and add `check_manifest_path_containment` rejecting escaping dependency or patch `path` entries across root `Cargo.toml`, `fuzz/Cargo.toml`, `crates/*/Cargo.toml`, and `tools/*/Cargo.toml`. Add unit tests covering clean and rejected manifests.
6. **`.agents/rules/sharbh.md` and rendered rule files (`AGENTS.md`, `GEMINI.md`, `.claude/rules/sharbh.md`, `.cursor/rules/sharbh.mdc`) (Modify via `cargo xtask flow agents render`):** Add one Room A/B rule stating that Room B sessions never read `SRX_ROOM_A_DIR` and Room A sessions disable shared MCP memory writes.
7. **`design/sovereignty.md` (Modify):** Add one row in `### Document Scope Split` linking `./labs.md` and clarify in Section `3.1` that `SharbhLabs` is external Room A (separate from `ADR-0019` Zone 2 and excluded from `Tantrh/.github` `org-parity-audit.yml`).
8. **`adr/README.md` (Modify):** Fix the two remaining stale `4-repo` summaries for `ADR-0019` to `6-repo` in `Trade-offs and Future Enhancements Matrix` and `Dependency Map` (`Decision Summary` already states `6-submodule HTTPS allowlist`).
9. **`dossiers/README.md`, `dossiers/opencode/README.md`, `dossiers/rscode/README.md`, `dossiers/orca/README.md`, and `tools/srx-docgen/src/render.rs` (Modify):** Rename `Checked-Out Workspace Repositories (3 Source-Inspected Audits)` to `Room A Source-Inspected Audits (3 Snapshots)` linking `../design/labs.md`. Replace `./opencode/`, `./rscode/`, and `./orca/` local checkout paths with HTTPS Room A snapshot notes plus audited commit SHAs, deduplicate `* **Source / Distribution:**` in `opencode` and `orca`, and update `tools/srx-docgen/src/render.rs` (`"3 workspace audits"` to `"3 Room A source-inspected audits"`). Keep canonical upstream `owner/repo` fields intact for `srx-track` and `.github/workflows/watch.yml`.

### Verification Plan

* **Stage 1 (`SharbhLabs/corpus` standalone):**
  * Build and lint: `cargo test --manifest-path "$SRX_ROOM_A_DIR/corpus/Cargo.toml"` and `cargo clippy --manifest-path "$SRX_ROOM_A_DIR/corpus/Cargo.toml" --all-targets -- -D warnings`.
  * Live organization audit: `labs-sync sync --all --verify --json` asserts `ahead_by == 0`, `branches == 1`, `actions_enabled == false`, `has_issues == false`, and `license_drift == false`.
  * Ephemeral checkout smoke test: run `labs-sync open opencode`, confirm detached `HEAD` at `pinned_sha`, `remote.origin.pushurl == no_push`, read-only working tree, and zero nested submodules; run `labs-sync close opencode` and confirm directory removal.
* **Stage 2 (`Tantrh/sharbh` standalone workspace checks):**
  * Unit tests: `cargo test --manifest-path tools/srx-xtask/Cargo.toml validate` and `cargo test --manifest-path tools/srx-docgen/Cargo.toml`.
  * Agent rules parity: `cargo xtask flow agents render` followed by `cargo xtask flow agents check`.
  * Workspace and documentation gates: `cargo xtask validate`, `cargo run --manifest-path tools/srx-docgen/Cargo.toml -- sync`, `cargo run --manifest-path tools/srx-docgen/Cargo.toml -- check`, `cargo xtask docs check`, and `cargo xtask design check --strict`.

---

## Delivery Ledger

* **Stage 2 (`Tantrh/sharbh` guardrails and docs):** Landed in commits `c7208b619` (`design/labs.md`, `design/README.md`) and `500c07bf6` (`deny.toml` `allow-git = []`, `check_deny_sources_no_git`, `check_manifest_path_containment`, `.agents/rules/sharbh.md`, rendered rules, `design/sovereignty.md`, `adr/README.md`, `dossiers/`, `tools/srx-docgen/src/render.rs`).
* **Stage 1 (`SharbhLabs` org and `SharbhLabs/corpus`):**
  * Disabled GitHub Actions org-wide (`enabled_repositories = "none"`) and Dependabot defaults (`false`).
  * Initialized `SharbhLabs/corpus` (`8944dc6`, protected `main` ruleset `30719540`) with zero-dependency pure-Rust `labs-sync` (`7/7` tests, `clippy -D warnings`, `open`/`close` smoke test on `opencode`).
  * Expanded and verified `25/25` Track `1` to `4` snapshot forks (`0e4c373`): `opencode`, `rscode`, `zed`, `orca`, `gpui`, `rune`, `xilem`, `iced`, `floem`, `makepad`, `vizia`, `ribir`, `freya`, `dioxus`, `blitz`, `waterui`, `ghostty`, `alacritty`, `wezterm`, `helix`, `lapce`, `continue`, `cline`, `codex`, `gemini-cli`.
  * Live `labs-sync sync --all --verify --json` exited `0` (`"ok":true,"count":25`, zero drift, `ahead_by=0`, `branches=1`, `actions_enabled=false`, `has_issues=false`).
* **Workflow fast-forward and `Tantrh` cleanup (Complete):**
  * Fast-forwarded `orca` (`c9ad22ad`), `gpui` (`65540dc3`), and `floem` (`43c9da51`) via `labs-sync` with `workflow` scope (`SharbhLabs/corpus` commit `a13aafd`); all `3` verified `ok: true` with zero license drift.
  * Deleted all `12` verified `ahead_by == 0` old third-party forks from `Tantrh` (`gpui`, `rune`, `xilem`, `iced`, `floem`, `makepad`, `vizia`, `Ribir`, `freya`, `dioxus`, `blitz`, `waterui`) after confirming lowercase counterparts exist in `SharbhLabs`. Exactly `12` first-party repositories (`0` forks) remain in `Tantrh`.
* **Offline bundle archival and Zone 2 provenance verification (Complete):**
  * Added `labs-sync bundle <slug>|--all [--out-dir <dir>] [--swh] [--json]` in `SharbhLabs/corpus` (`48801f2`, `10/10` tests, `clippy -D warnings`). Smoke-tested `vizia` (`vizia-620d1b3f2fcd.bundle`, `13929301` bytes, `sha256 ea001ce6ec6d2f772748e42e96e1d9aff857a29268fc8d77f5a11d45cc46ae4c`, `swh:1:rev:620d1b3f2fcd1cfa07689541649b1d8b05b70d2b`); anonymous Software Heritage submission returned HTTP `403` and degraded cleanly without deleting the verified bundle.
  * Added `vendor/PROVENANCE.yaml` (`gpui_platform_apple` `0.3.0` and `zed-font-kit` `0.3.0` with `crates.io` checksums and live tree digests), `REUSE.toml` annotation, and `check_vendor_provenance` enforcement in `tools/srx-xtask/src/validate.rs`.
* **Full Track 1–4 OSS expansion (Complete):**
  * Added `labs-sync intake` and raw license blob deduplication (`--allow-escape-sequences` for SHA-256-only raw fetches) in `SharbhLabs/corpus` (`b5859e2`, `11/11` tests, `clippy -D warnings`).
  * Processed `124` non-proprietary, OSI-licensed individual GitHub repos across Tracks `1` to `4` (`119` added: Track `1` `+29`, Track `2` `+44`, Track `3` `+9`, Track `4` `+37`; `5` skipped: `openkodo` and `every-code` fork-network collisions, `openclaw` truncated tree, `vscode-copilot-agent` and `kimi-code-cli` archived; `0` failed).
  * Full `labs-sync sync --all --verify --json` exited `0` (`"ok":true,"count":144`, zero drift, `ahead_by=0`, `branches=1`, `actions_enabled=false`, `has_issues=false`, `357` core API calls used).
* **Kernel read-deny sandbox and multi-runtime `srx-flow` stdin hooks (Complete):**
  * Landed `Tantrh/sharbh` commit `6330f14f5`: added `generate_sbpl_profile_with_deny_reads` and `generate_room_b_agent_sbpl_profile` in `crates/srx-sandbox-sys/src/sbpl.rs`, `--room-b-wrap`/`--room-a-deny` in `crates/srx-sandbox/src/bin/srx_jail.rs`, live macOS Seatbelt `EPERM` test, `run_tool_exit_code` in `tools/srx-xtask/src/dispatch.rs`, `HookPayload`/`parse_hook_payload_full`/`eval_hook_guard_with_room_a` in `tools/srx-flow/src/guard.rs`, and read-tool matchers across `.agents/hooks.yaml`, `.claude/settings.json`, `.gemini/settings.json`, and `.codex/hooks.json`.
  * Verified `srx-flow` (`clippy -D warnings`, `50/50` tests), `srx-sandbox-sys` + `srx-sandbox`, `srx-xtask` (`195/195` lib tests, `validate`, `docs check`), and live `HOOK_EXIT=2` on `cargo xtask flow hook-guard --runtime claude`.
* **Tracks 5–16 `Supersede` expansion and full offline bundle archival (Complete):**
  * Expanded `SharbhLabs/corpus` (`4da305f`, `11/11` tests, `clippy -D warnings`) with `89` active OSI-licensed `Supersede` repos from Tracks `5`–`16` (`2` skipped archived: `get-shit-done`, `agentapi`; `0` failed), transient TCP timeout retry, and resumable `labs-sync bundle --all [--force]`.
  * Full `labs-sync sync --all --verify --json` exited `0` (`"ok":true,"count":233`, zero drift, `ahead_by=0`, `branches=1`, `actions_enabled=false`, `has_issues=false`, `4,064/5,000` API calls remaining).
  * Full `labs-sync bundle --all --json` exited `0` (`233/233` verified unshallowed Git bundles + `.bundle.sha256` sidecars with `swh:1:rev:<pinned_sha>`, `1` skipped existing `vizia`, `0` failed, `42G` total in `$SRX_ROOM_A_DIR/bundles/`, `121G` free disk remaining).
* **Tracks 5–16 `Foundation` expansion and offline bundle refresh (Complete):**
  * Expanded `SharbhLabs/corpus` (`5d09b10`) with all `49` active, non-archived, OSI-licensed individual GitHub `Foundation` repos from Tracks `5`–`16` (`0` skipped, `0` failed; `7` excluded pre-intake: Linux kernel `landlock-lsm/linux`, duplicates `opencode-ai` and `local-hybrid-bm25-vector-rrf`, stale `whisper-rs` and `kokoro-82m-tts`, non-GitHub `radicle` and `osc-7501-7577-133`).
  * Full `labs-sync sync --all --verify --json` exited `0` (`"ok":true,"count":282`, zero drift, `ahead_by=0`, `branches=1`, `actions_enabled=false`, `has_issues=false`, `4,427/5,000` API calls remaining).
  * Resumable `labs-sync bundle --all --json` exited `0` (`282/282` verified unshallowed Git bundles + `.bundle.sha256` sidecars with `swh:1:rev:<pinned_sha>`, `233` skipped existing, `49` added, `0` failed, `45G` total in `$SRX_ROOM_A_DIR/bundles/`, `91G` free disk remaining).
* **Scoped `Tantrh/prangri` `pn-web` validation reconciliation (Complete):**
  * Updated `tools/srx-xtask/src/validate.rs` so `deny.toml` `[sources].allow-git` accepts only empty `[]` or `https://github.com/Tantrh/prangri`, while keeping `allow-org` empty.
  * Scoped the `pn-web` exception strictly to an inline 40-hex `rev`-pinned dependency inside excluded `tools/srx-site/Cargo.toml`; blocked all other `git =` dependencies and any dependency on `srx-site`.
* **Wave 1 `Interop` expansion (Tracks `5`–`9` and `11`–`16A`, Complete; bundling deferred):**
  * Expanded `SharbhLabs/corpus` (`e24b461`) with `173` active, non-archived, OSI-licensed individual GitHub `Interop` repos (`8` skipped: `bun` and `rattle` `truncated_tree`, `evalplus` `stale`, `oss-fuzz-gen`, `penpot-mcp`, `storybook-mcp`, `ui-tars`, and `x07` `archived`; `7` excluded pre-intake: grouped clusters `cloud-sandboxes`, `security-benchmarks`, `skill-catalogs`, `design-bridges`, `ci-agent-runners`, duplicate `syft-grype`, and source-available compiler `moonbit`; `0` failed).
  * Verified all `173/173` new snapshots individually via `labs-sync sync <slug> --verify --json` (`ok=173`, `fail=0`; `sync --all --verify` exceeded one `5,000`/hr core window at `5,510` estimated calls, while the prior `282` remained verified).
  * Deferred local offline Git bundling for the `173` additions while disk headroom stays tight (`282` existing bundles, `45G` total in `$SRX_ROOM_A_DIR/bundles/`).
* **`labs-sync` batching and Wave 2 Track `10` `Interop` expansion (Complete; bundling deferred):**
  * Upgraded `SharbhLabs/corpus` `labs-sync` (`616ba4c`, `13/13` tests, `clippy -D warnings`) with `--offset N`, `--limit M`, and `--wait-rate-limit` (`RateLimitStatus`, chunked rate-limit reset waits every `25` repos).
  * Expanded `SharbhLabs/corpus` (`8a069a3`) with `102` active, non-archived, OSI-licensed Track `10` `Interop` repos (`2` skipped: `clickhouse` and `doris` `truncated_tree`; `0` failed; `557` total).
  * Verified all `102/102` new snapshots via `labs-sync sync --all --offset 455 --verify --wait-rate-limit --json` (`"ok":true,"count":102`, zero drift, `ahead_by=0`, `branches=1`, `actions_enabled=false`, `has_issues=false`).
  * Deferred local offline Git bundling for Wave 2 additions (`282` existing bundles, `45G` total in `$SRX_ROOM_A_DIR/bundles/`).
* **Wave 3 Track `16B` (`CNCF`) `Interop` expansion (Complete; bundling deferred):**
  * Added `--wait-rate-limit` to `labs-sync intake` (`ffb6f04`, `13/13` tests, `clippy -D warnings`).
  * Expanded `SharbhLabs/corpus` (`3c36b9c`) with `357` active, non-archived, OSI-licensed Track `16B` `Interop` repos (`4` duplicates/already-present excluded pre-intake: `argo-workflows-tekton`, `spiffe-spire`, `containerd-buildkit-kata-gvisor`, `k3s-kind-cilium-tetragon-prometheus`; `6` skipped: `argocd-autopilot`, `argocd-vault-plugin`, `popeye`, `process-exporter`, and `ssl-exporter` stale, plus `pulumi` `truncated_tree`; `3` transient failures retried and added: `whereabouts`, `zeek`, `ztunnel`; `0` failed; `914` total).
  * Verified all `357/357` new snapshots in `36` resumable `10`-repo chunks via `labs-sync sync --all --offset <off> --limit 10 --verify --wait-rate-limit --json` (`36/36` chunks `ok:true`, `357` repos, `0` failed).
  * Deferred local offline Git bundling for Wave 3 additions (`282` existing bundles, `45G` total in `$SRX_ROOM_A_DIR/bundles/`).
* **Mid-repo HTTP 403 rate-limit hardening and dossier catch-up (Complete; bundling deferred):**
  * Hardened `SharbhLabs/corpus` `labs-sync` (`62e6f7d`, `14/14` tests, `clippy -D warnings`) to sleep until reset and retry on mid-repo HTTP 403 core rate-limit errors when `--wait-rate-limit` is active. Added retries for transient `HTTP 500`/`502`/`503` and truncated JSON responses.
  * Expanded `SharbhLabs/corpus` (`a4d8ff5`) with `10` newly landed active OSS dossiers (`cargo-chef`, `cargo-hack`, `cargo-mutants`, `cargo-zigbuild`, `git-cliff`, `lychee`, `release-plz`, `sigstore-rs`, `typos`, `switchblade`; `7` skipped: `artiphishell`, `agentless`, `devpod`, `lmql`, `plandex`, and `smol-developer` stale, plus `git-appraise` archived; `4` excluded pre-intake: duplicate `pi-roam`, source-available `multica`, unverified `raijin`, archived `atuin-desktop`; `0` failed; `924` total).
  * Verified all `10/10` new snapshots via `labs-sync sync --all --offset 914 --verify --wait-rate-limit --json` (`"ok":true,"count":10`, zero drift, `ahead_by=0`, `branches=1`, `actions_enabled=false`, `has_issues=false`).
* **Disk-guarded bundle archival (`--min-free-gib 20`, Complete):**
  * Upgraded `SharbhLabs/corpus` `labs-sync bundle` (`98df8ff`, `15/15` tests, `clippy -D warnings`) with `--offset N`, `--limit M`, and POSIX `df -kP`-backed `--min-free-gib N` safety halt (`halted_low_disk`, `halted_at`).
  * Archived all `10/10` catch-up snapshots (`--offset 914 --limit 10 --min-free-gib 20`, `"ok":true`, `0` failed; **`292`** total `.bundle` + `292` `.bundle.sha256` sidecars, `45G` total in `$SRX_ROOM_A_DIR/bundles/`).
  * Wave 1 `Interop` bundle batch (`--offset 282 --limit 173 --min-free-gib 20`) halted cleanly before `a2a` when free disk dipped to `19 GiB` (`"ok":true,"halted_low_disk":true,"halted_at":"a2a"`, zero partial writes; `36G` free afterward).
* **Wave 117 catch-up and partial Wave 1 `Interop` bundle archival (Complete):**
  * Expanded `SharbhLabs/corpus` (`5d26cad`) with all `7/7` active Wave 117 `Interop` dossiers (`flamegraph`, `maturin`, `cargo-expand`, `nickel`, `insta`, `cargo-generate`, `cargo-release`; `mdbook` excluded `Disqualified`; `0` skipped; `0` failed; `931` total). Mid-repo HTTP 403 handler slept `384s` until reset automatically.
  * Verified all `7/7` Wave 117 snapshots via `labs-sync sync --all --offset 924 --verify --wait-rate-limit --json` (`"ok":true,"count":7`).
  * Archived all `7/7` Wave 117 snapshots (`--offset 924 --min-free-gib 20`, `"ok":true`) and `10` Wave 1 `Interop` snapshots (`a2a` through `argo-workflows`, `--offset 282 --limit 173 --min-free-gib 20`), then halted cleanly before `artemis` when free disk reached `16 GiB` (`"ok":true,"halted_low_disk":true,"halted_at":"artemis"`, `309` total `.bundle` + `309` `.bundle.sha256` sidecars, `45G` total, `17G` free afterward).
* **Resumed Wave 1 `Interop` bundle archival (Partial; halted by disk guard):**
  * Resumed Wave 1 `Interop` bundle archival (`--offset 292 --limit 163 --min-free-gib 20`) and archived `4` snapshots: `artemis`, `authelia`, `axolotl`, and `baku` (`219.6 MB` total).
  * The run halted cleanly before `bazel` when free disk reached `18 GiB` (`"ok":true,"halted_low_disk":true,"halted_at":"bazel","failed":[]`).
  * Local storage holds `313` `.bundle` files and `313` `.bundle.sha256` sidecars (`45G` total, `14G` free afterward); `159` Wave 1 `Interop` entries remain from offset `296`.
* **Second resumed Wave 1 `Interop` bundle archival (Partial; halted by disk exhaustion):**
  * Resumed Wave 1 `Interop` bundle archival (`--offset 296 --limit 159 --min-free-gib 20`) and archived `2` snapshots: `bazel` (`1,029,908,582` bytes) and `bevy-brp` (`186,143,357` bytes).
  * `bifrost` failed with `No space left on device` during its bare clone; `labs-sync` removed all temp files.
  * The run halted cleanly before `biome` when free disk reached `1 GiB` (`"ok":false,"halted_low_disk":true,"halted_at":"biome"`).
  * Local storage holds `315` `.bundle` files and `315` `.bundle.sha256` sidecars (`46G` total, `5.1G` free afterward); `157` Wave 1 `Interop` entries remain from offset `298` (`bifrost`).
* **`1,198`-dossier catch-up and British `LICENCE*` fallback (Complete; bundling deferred):**
  * Added British `LICENCE*` fallback hashing to `labs-sync` (`is_british_licence_path`) when standard license names match zero files; `16/16` tests and `clippy -D warnings` passed.
  * Expanded `SharbhLabs/corpus` (`5ca7d08`) with `14/14` verified `Interop` snapshots from `1,198` dossiers (`cargo-bloat` skipped stale; `cargo-component` excluded `Disqualified`; `945` total).
  * `tokei` hashed `2` `LICENCE-*` blobs cleanly; `umoci` succeeded on retry after HTTP 500 (`license_files=40`); `sync --all --offset 931 --verify` passed `14/14`.
  * Bundle archival (`--offset 931 --min-free-gib 20`) halted cleanly before `actionlint` at `8.6G` free (`315` `.bundle` files remain, `46G` total).
* **`1,206`-dossier catch-up and `20`-snapshot bundle archival (Complete):**
  * Expanded `SharbhLabs/corpus` (`70a8d87`) with `6/6` verified active `Interop` snapshots (`bootc`, `cargo-bisect-rustc`, `cargo-llvm-lines`, `cargo-make`, `cargo-quickinstall`, `osv-scalibr`; `butane` and `composefs` excluded `Disqualified`; `0` skipped; `0` failed; `951` total).
  * Verified all `6/6` new snapshots via `labs-sync sync --all --offset 945 --verify --wait-rate-limit --json` (`"ok":true,"count":6`).
  * Archived all `20/20` recent catch-up snapshots (`--offset 931 --min-free-gib 20`, `"ok":true,"count":20,"halted_low_disk":false,"failed":[]`).
  * Local storage holds `335` `.bundle` files and `335` `.bundle.sha256` sidecars (`47G` total, `24G` free afterward).
* **`1,222`–`1,231`-dossier catch-up and `20`-snapshot bundle archival (Complete):**
  * Expanded `SharbhLabs/corpus` with `13/13` active `Interop` snapshots (`8d7a78a`, `1,222` dossiers; `ostree`, `cargo-watch`, and `crun` excluded `Disqualified`) and `7/7` active `Interop` snapshots (`0095984`, `1,230`–`1,231` dossiers; `cargo-modules` and `lispm` excluded `Disqualified`; `971` total).
  * Verified all `20/20` new snapshots via `labs-sync sync --all --offset 951` and `--offset 964 --verify --wait-rate-limit --json` (`"ok":true`, `0` drift, `0` failed).
  * Archived all `20/20` catch-up snapshots (`--offset 951 --min-free-gib 20`, `"ok":true,"count":20,"halted_low_disk":false,"failed":[]`).
  * Local storage holds `355` `.bundle` files and `355` `.bundle.sha256` sidecars (`47G` total, `23G` free afterward).
* **Third resumed Wave 1 `Interop` bundle archival (Partial; halted by disk guard):**
  * Resumed Wave 1 `Interop` bundle archival (`--offset 298 --limit 157 --min-free-gib 20`) and archived `bifrost` (`1,334,683,215` bytes).
  * The run halted cleanly before `biome` when free disk reached `15 GiB` (`"ok":true,"count":1,"halted_low_disk":true,"halted_at":"biome","failed":[]`).
  * Local storage holds `356` `.bundle` files and `356` `.bundle.sha256` sidecars (`48G` total, `15G` free afterward); `156` Wave 1 `Interop` entries remain from offset `299` (`biome`).
* **Fourth resumed Wave 1 `Interop` bundle archival (Partial; halted by disk guard):**
  * Resumed Wave 1 `Interop` bundle archival (`--offset 299 --limit 156 --min-free-gib 20`) and archived `17` snapshots: `biome` through `composio` (`0` failed).
  * The run halted cleanly before `copilot-sdk` when free disk reached `14 GiB` (`"ok":true,"count":17,"halted_low_disk":true,"halted_at":"copilot-sdk","failed":[]`).
  * Local storage holds `373` `.bundle` files and `373` `.bundle.sha256` sidecars (`50G` total, `16G` free afterward); `139` Wave 1 `Interop` entries remain from offset `316` (`copilot-sdk`).
* **`1,240`-dossier catch-up and `6`-snapshot bundle archival (Complete):**
  * Expanded `SharbhLabs/corpus` (`5172fec`) with `6/6` verified active snapshots (`1` `Foundation`: `oci-spec-rs`; `5` `Interop`: `cargo-shear`, `cargo-supply-chain`, `kitesurf` `copyleft` tier, `notation`, `python-tuf`; `autocxx`, `cbindgen`, and `uniffi-rs` excluded `Disqualified`; `977` total).
  * Verified all `6/6` new snapshots via `labs-sync sync --all --offset 971 --verify --wait-rate-limit --json` (`"ok":true`, `0` drift) and archived all `6/6` offline bundles (`--offset 971 --min-free-gib 20`, `"ok":true`).
* **Wave 1 `Interop` bundle archival completion (`172/173` archived; `lean-4` deferred):**
  * Archived `38` Wave 1 `Interop` snapshots (`copilot-sdk` through `holmesgpt`, `--offset 316`) plus `100/101` snapshots (`ik-llama-cpp` through `zoekt`, `--offset 354 --limit 101 --min-free-gib 20`).
  * Deferred `lean-4` (`~8.2 GiB` repo) after two `~1 h` HTTPS `fetch-pack` sideband EOF disconnects; zero stale temp directories remain.
  * Local storage holds `517` `.bundle` files and `517` `.bundle.sha256` sidecars (`73G` total, `85G` free afterward).
* **`1,274`-dossier catch-up and `22`-snapshot bundle archival (Complete):**
  * Expanded `SharbhLabs/corpus` (`f349eb7`) with `22` verified active snapshots (`9` `Supersede`, `1` `Foundation`, `12` `Interop`; `9` `Disqualified` excluded; `3` skipped: `ladybird` `truncated_tree`, `cargo-autoinherit` and `cargo-cache` stale; `999` total).
  * Verified all `22/22` new snapshots via `labs-sync sync --all --offset 977 --verify --wait-rate-limit --json` (`"ok":true`, `0` drift; `cargo-sort` has `0` root license files) and archived all `22/22` offline bundles (`--offset 977 --min-free-gib 20`, `"ok":true,"count":22,"halted_low_disk":false,"failed":[]`).
  * Local storage holds `539` `.bundle` files and `539` `.bundle.sha256` sidecars (`76G` total, `90G` free afterward).

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Saltzer and Schroeder fail-safe defaults anchor Room A/B isolation, disabled Actions, and pre-flight quarantine gates. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL capability isolation reinforces strict separation between untrusted Room A repositories and Room B implementation sessions. |
