# Sharbh Marketplace: Federated Catalog and Static Discovery

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Date:** `2026-12-23`
* **Status:** Resolved
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Cross-References:** [Workspace Rules](../AGENTS.md) | [Dedicated Platforms](./platforms.md) | [Plugin Ecosystem](./plugins.md) | [Web Platform Design](./portal.md) | [Go-to-Market Strategy](./gtm.md) | [Business Model](./business.md) | [Brand System](./brand.md) | [Release Roadmap](./roadmap.md) | [Feature Freeze](../features/freeze.md) | [ADR-0007](../adr/0007-sandbox.md) | [ADR-0014](../adr/0014-platforms.md) | [ADR-0015](../adr/0015-plugin.md) | [Normative Specs](../specs/README.md) | [Sandbox Spec](../specs/sandbox.md) | [Protocol Spec](../specs/proto.md) | [Compute Spec](../specs/compute.md)

<!-- srx:sync:start:design_index_stats -->
* **Total Tool Dossiers:** 909 (7 manual source-level audits + 902 track dossiers)
* **Verdict Breakdown:** `Supersede`: 272 | `Foundation`: 64 | `Interop`: 453 | `Disqualified`: 120
* **Roadmap Partition:** `38 + 3 + 0 + 3 = 44` crates (`v0.1.0` through `v1.0.0`)
* **Core Artifacts:** 15 principles | 10 crate specs | 32 ADRs | 20 feature docs (16 subsystem) | 399 papers
<!-- srx:sync:end:design_index_stats -->

---

## Overview

This document defines **Sharbh Marketplace** as **Layer 3** catalog discovery over **Layer 1** (`Sharbh Hub`, `hub.sharbh.dev`, `SharbhDev/hub`, [ADR-0014](../adr/0014-platforms.md)) and **Layer 2** (Unified Plugin Ecosystem, [plugins.md](./plugins.md), [ADR-0015](../adr/0015-plugin.md)).

Layer 3 adds static web discovery across the twelve-origin Trinity matrix (`sharbh.dev`, `shulni.dev`, `prangri.dev`, plus `hub.*`, `market.*`, and `app.*`), canonical browse coordinates, and in-memory catalog search over cached `Sharbh Hub` snapshots.

This design keeps `v0.1.0` free of extra runtime work beyond [ADR-0015](../adr/0015-plugin.md). It preserves the frozen `44`-crate partition (`38 + 3 + 0 + 3 = 44`), `AirgapLocal` defaults, and zero Sharbh billing or DRM custody.

### Phased Rollout Summary

| Milestone | Scope | Freeze ID | Deliverable |
| :--- | :--- | :---: | :--- |
| **`v0.1.0`** | Zero Layer 3 delta | `FF-167`–`FF-169` (`ADR-0015`) | `ADR-0015` ships local plugin contracts. Checkpoint `0G` uses pure-Rust `srx-wasm` (`module.rs`) and `sharbh:core@1.0.0` without `wasmtime` or `.cwasm`. |
| **`v0.2.0`** | Hub catalog and static browse | `FF-173` | Publish display shards and `0 B JS` `hub.sharbh.dev/marketplace/` in `SharbhDev/hub`. Add `srx hub search`, copyable `srx plugin add` commands, and a browse-only `Theme` facet. |
| **`v0.3.0`** | Web catalog browse | `FF-174` | Add live catalog browse in `srx-web` and `app.sharbh.dev` over `srx-proto`. `ADR-0015` owns `FF-106` iframe `ui://`. |
| **`v0.4.0`** | Executable plugins and OCI | `FF-172` (`ADR-0015`) | `ADR-0015` owns `wasmtime >= 48.0.12` AOT, `.cwasm` cache, `HubArtifactClass::WasiPlugin`, OCI transport, CycloneDX 1.6 SBOM, Sigstore roots, and `iroh` CRL gossip. |

### Ideal Final Result

* Every catalog row links to an `ADR-0015` plugin signed under `ADR-0014` `DSSE` and `TUF`. Offline checks verify cached signatures, content hashes, SPDX rules, and witness age-gates without network access.
* Every online shard and blob fetch flows through `srx-sandbox::hub_download` (`srx-proxy`). Zero HTTP, TLS, or YAML crates enter `srxd`, `srx-kernel`, `srx-store`, `srx-policy`, `srx-mcp`, or `srx-vcs`.
* Installed plugins hold zero ambient privileges and add zero `Zone 0` startup tokens by default. Capability frames constrain plugin actions even if `SKILL.md` text contains hostile instructions.
* `hub.sharbh.dev/marketplace/` stays pure HTML and CSS (`0 B JS`, `0 B WASM`, `connect-src 'none'`) inside `SharbhDev/hub`. One static link points from `sharbh.dev`.

---

## Terminology

| Term | Definition |
| :--- | :--- |
| **`CatalogCoordinate`** | Unique browse identifier `<tap_id>/<namespace>/<slug>@<version>` anchored to `ADR-0015` `plugin_taps.tap_id`. |
| **`DisplayShard`** | Static paginated metadata file and HTML fragment (`<= 100` rows, `<= 120 KiB` gzip) decoupled from the `< 2 MiB` trust snapshot. |
| **`HubTrustTier`** | Verifier-computed `ADR-0014` provenance tier mapped through `HubTrustTier::to_policy_trust_rank`. Never placed inside author-signed manifests. |
| **`crlState`** | Three-state `ADR-0015` revocation freshness state (`Fresh`, `Stale`, `UnboundLocal`); `UnboundLocal` remains installable offline. |
| **`AirgapLocal`** | Fail-closed offline egress mode that forbids outbound sockets from `srx-proxy`. |
| **`Zone 0`** | Fixed startup prompt budget in `PromptAssembler` (`<= 8` inline stubs and `<= 600` tokens total). |
| **`TrustedRepoHead`** | Committed repository revision verified before Sharbh reads `.srx/plugins.toml` advisory entries. |
| **`ConfigLayer`** | Precedence stack where root-owned `OrgMdm` (`FF-011`) overrides `UserGlobal` and repository files cannot weaken security. |

See [plugins.md](./plugins.md) and [platforms.md](./platforms.md) for all remaining Layer 1 and Layer 2 terms.

---

## Decision Summary

| Axis | Locked Decision |
| :--- | :--- |
| **Layering** | Layer 3 over [ADR-0014](../adr/0014-platforms.md) (`Sharbh Hub`) and [ADR-0015](../adr/0015-plugin.md) (`plugin.toml`, `plugins.lock`, `plugin_taps`, `plugin_revocations`). Zero new manifest, lockfile, or CLI namespace. |
| **Repository Ownership** | Catalog metadata and static `hub.sharbh.dev/marketplace/` HTML generation live inside sibling repo `SharbhDev/hub` (submodule `hub`). `sharbh.dev` keeps one static link. |
| **Coordinates and CLI** | Use `<tap_id>/<namespace>/<slug>@<version>`. Use `srx hub search` (in-memory over `< 2 MiB` snapshot) and copyable `srx plugin add`. |
| **Static Web Limits** | `0 B JS`, `0 B WASM`, `connect-src 'none'`, `form-action 'none'`, `font-src 'self'`, `<= 100` rows per shard, `<= 120 KiB` gzip per page, compact `.catalog-bar`, self-hosted WOFF 1.0 webfonts, and bounded `/p/<slug>/` detail pages. |
| **Trust and Verification** | `srx-policy::hub` is the sole `DSSE`, `TUF`, revocation, witness age-gate, and base SPDX verifier (`is_allowed_hub_spdx`). Runtime `Quarantined` status stays separate from `HubTrustTier`. |
| **Licensing and Scope** | Keep default `ADR-0014` permissive SPDX checks. Defer commercial vendor registries, proprietary licensing, dynamic policy packs, and billing past `v0.2.0`. |

---

## The Problem

`ADR-0014` defines the signed Hub wire format and `ADR-0015` defines local plugin runtime rules. Three Layer 3 catalog gaps remain:

1. **No unified browse surface:** Users need a static web directory at `hub.sharbh.dev/marketplace/` and local `srx hub search` over cached snapshots without a hosted SaaS backend.
2. **Static-site scale hazard:** Static Sharbh origins forbid JavaScript and WebAssembly. An unpaginated catalog breaks `120 KiB` gzip caps, and unbounded per-pack HTML pages risk the `20,000`-file Cloudflare Pages limit.
3. **Unresolved Layer 1 and Layer 2 prerequisites:** Live codebase checks show four real gaps in `tar.rs`, `sbom.rs`, `HubArtifactClass`, and `hub_download.rs` that must be tracked before `v0.2.0` catalog rollout.

---

## Goals

### Measurable Targets and Hard CI Gates

| Metric | Milestone | Target | Hard CI Gate |
| :--- | :---: | :--- | :--- |
| Runtime crate count | All | `44` (`38 + 3 + 0 + 3`) | Zero new runtime crates in workspace `Cargo.toml`. |
| Web origin count | All | `12` Trinity origins (`apex`, `hub`, `market`, `app` × `3` brands) | Static catalog stays outside `sharbh.dev/marketplace/`. |
| Core crate isolation | All | `0` HTTP, TLS, or YAML edges | `cargo tree` forbids those edges in `srxd`, `srx-kernel`, `srx-store`, `srx-policy`, `srx-mcp`, and `srx-vcs`. |
| `Zone 0` startup cost | All | `0` tokens on install | Operator-only `manual_only: true` default; `<= 8` inline stubs and `<= 600` tokens total. |
| Static shard payload | `v0.2.0` | `0 B JS`, `0 B WASM`, `<= 120 KiB` gzip | `<= 100` rows per shard; `connect-src 'none'`; `form-action 'none'`; `font-src 'self'`; zero `<input type="search">` elements. |
| Trust snapshot size | `v0.2.0` | `< 2 MiB` (`StaticHubSnapshot`) | Display shards stay decoupled from signed snapshot envelopes. |
| Declarative bundle limit | `v0.2.0` | `<= 4 MiB` | Enforced before archive unpack after `tar.rs` hardening completes. |
| Extra SQLite tables | All | `0` beyond `ADR-0015` `v5` | Reuse `plugin_taps` and `plugin_revocations`. |

### Functional Goals

* Serve browse facets at `hub.sharbh.dev/marketplace/` mapped directly to the nine `ADR-0015` contribution types.
* Display copyable version-pinned `srx plugin add` commands and `srx hub search` pointers on every shard page.
* Show `HubTrustTier`, SPDX identifier, `crlState` requirement, and declared capabilities before operator approval.
* Keep `srx hub search` offline inside `srx`, `srx-tui`, and `srx-ui` by reading the verified `< 2 MiB` snapshot in memory.

---

## Non-Goals

* Duplicating `Sharbh Hub` at `sharbh.dev/marketplace/` or adding a third metadata repository (`sharbh-marketplace-index`).
* Editing `crates/srx-site` to render Hub catalog pages.
* Introducing parallel manifests, lockfiles, CLI verbs (`srx pack`, `srx registry`), or SQLite files (`srx-advisory.db`).
* Adding dynamic per-plugin Cedar policy files or `forbid`-only overlay engines.
* Hosting paid vendor billing, subscriptions, creator payouts, or DRM custody.
* Serving `/marketplace/all/` or unbounded per-pack HTML trees that breach the `20,000`-file Cloudflare Pages limit.
* Adding `wasmtime`, `.cwasm`, OCI Distribution v1.1, or offline Sigstore roots before `v0.4.0` (`FF-172`).

---

## Resolved Anchors

* **WIT world version (`0G` vs. `v0.4.0`):** `v0.1.0` Checkpoint `0G` uses live `sharbh:core@1.0.0` with pure-Rust `srx-wasm` (`module.rs`). `wasmtime >= 48.0.12` AOT, `.cwasm`, and `sharbh:core@2.0.0` belong to `v0.4.0` (`FF-172`).
* **Age-gate and revocation freshness:** Reuse `ADR-0015` ranked witness precedence (`rekor_integrated_time > signed_tap_first_seen_ns > local_audit_first_seen_ns`), the `72 h` default age-gate, the `UserGlobal` local-install exemption, and three-state `crlState` (`Fresh`, `Stale`, `UnboundLocal`).
* **`Theme` timing:** Marketplace exposes `Theme` as a browse-only facet in `v0.2.0` until Layer 2 reconciles [brand.md](./brand.md) CUJ 4 (`v0.2.0`) with [plugins.md](./plugins.md) (`v0.1.0` `UserGlobal`).

---

## Critical User Journeys (CUJs)

### CUJ 1: Developer Discovers and Installs a Hub Plugin (`v0.2.0`, `FF-173`)

* **Given**: A developer browses `hub.sharbh.dev/marketplace/` or runs `srx hub search` over a cached snapshot.
* **When**: The developer copies and runs `srx plugin add <tap_id>/<namespace>/<slug>@<version>` and approves the prompt.
* **Then**: `srx-sandbox::hub_download` fetches the blob, and `srx-policy::hub` verifies `DSSE`, `TUF`, SPDX posture, and witness age-gates. `srx-mcp` writes read-only `0o400` CAS storage and updates `plugins.lock`. The plugin defaults to operator-only `manual_only: true` (`0` `Zone 0` startup tokens).

### CUJ 2: Air-Gapped Operator Refreshes a Signed Mirror (`v0.2.0`, `FF-173`)

* **Given**: An `AirgapLocal` workstation holds an older signed mirror snapshot and imports a newer bundle from `[plugins.mirrors]` or `file:///home/user/packs/lint-helper.tar`.
* **When**: The operator imports the refreshed mirror bundle with revoked entries.
* **Then**: `srx-policy::hub` verifies the signature chain without network egress and advances `plugin_taps.crl_epoch`. `srx-store` updates `plugin_revocations`. Already-installed revoked plugins stop within `<= 1 s` (`INV-SURF-08`).

### CUJ 3: Operator Audits Capabilities and Recovers Safely (`v0.2.0`, `FF-173`)

* **Given**: An operator inspects a plugin entry with stale revocation status or unexpected tool permissions.
* **When**: The operator reviews `HubTrustTier`, `crlState`, SPDX license, and capability declarations, or runs `srx --safe-mode` / `srx --no-plugins`.
* **Then**: Sharbh displays verifier-computed metadata and blocks unapproved capabilities under `ADR-0015` fixed `O(1)` Cedar templates. Recovery flags disable plugin hooks without custom overlay engines.

---

## Technical Plan (Architecture)

### 1. System Topology

`SharbhDev/hub` builds both the signed `< 2 MiB` trust snapshot and static `0 B JS` display shards. All online client traffic stops at `srx-sandbox::hub_download`.

```mermaid
flowchart LR
    HubRepo["SharbhDev/hub (submodule hub)"] --> StaticHtml["hub.sharbh.dev/marketplace/ (0 B JS Shards)"]
    SharbhSite["sharbh.dev (static link)"] --> StaticHtml
    HubRepo -->|"HTTPS shards and blobs"| Proxy["srx-sandbox (hub_download / srx-proxy)"]
    Mirror["AirgapLocal Mirror or file:// bundle"] --> Stage["Staged Read-Only File (0o400)"]
    Proxy --> Stage
    Stage --> Verify["srx-policy::hub (DSSE, TUF, SPDX, crlState)"]
    Verify --> Daemon["srxd (IPC over srx-proto)"]
    Daemon --> Surfaces["srx, srx-tui, srx-ui, srx-mobile, srx-kit::tv, v0.3.0 srx-web"]
```

### 2. Zero-New-Crate Component Ownership

Layer 3 reuses existing workspace symbols and adds zero runtime crates.

| Crate / Repo | Existing Anchor | Layer 3 Responsibility | Wall Preserved |
| :--- | :--- | :--- | :--- |
| `SharbhDev/hub` | Submodule `hub` ([ADR-0014](../adr/0014-platforms.md)) | Store catalog metadata; build `<= 100`-row, `<= 120 KiB` gzip `0 B JS` shards for `hub.sharbh.dev/marketplace/`. | Outside `44` runtime crates. |
| `srx-proto` | `crates/srx-proto/src/hub.rs` | Reserve RPC `0x0F80..=0x0F9F` and `CapFlags::MARKET_V1` (`1 << 20`; bit `19` is `BLOB_SWARM_V1`). | `no_std + alloc`; zero HTTP, TLS, or YAML. |
| `srx-sandbox` | `crates/srx-sandbox/src/hub_download.rs`, `types.rs::BlockExplainCard` | Sole HTTPS gateway for snapshot, shard, and blob fetches; emit `BlockExplainCard` on blocked actions. | Isolated `srx-proxy` binary. |
| `srx-policy` | `crates/srx-policy/src/hub.rs` | Sole `DSSE`, `TUF`, `is_allowed_hub_spdx`, `HubTrustTier::to_policy_trust_rank`, witness age-gate, and `crlState` verifier. | Zero HTTP, TLS, or filesystem I/O. |
| `srx-mcp` | `crates/srx-mcp/src/customizations.rs`, `skill.rs` | Reuse `plugin.toml`, `plugins.lock`, and `McpError::ToolRugPullDetected`; keep `manual_only` operator-only. | Zero direct HTTP or TLS. |
| `srx-agent` | `crates/srx-agent/src/prompt.rs` | Keep existing `!manual_only` filter (`<= 8` stubs, `<= 600` tokens). | Zero direct HTTP or DB bypass. |
| `srx`, `srx-tui`, `srx-ui`, `srx-mobile`, `srx-kit::tv`, `srx-web` | Surface crates | In-memory `srx hub search` over `< 2 MiB` snapshot; copyable `srx plugin add`; `v0.3.0` `srx-web` browse (`FF-174`). | IPC to `srxd` only. |

### 3. Catalog Coordinates, Facets, and Static Shards

* **Coordinates and taps:** Every listing uses `<tap_id>/<namespace>/<slug>@<version>` over `ADR-0015` `plugin_taps.tap_id`. Only `UserGlobal` or root-owned `ConfigLayer::OrgMdm` (`FF-011`) can add taps. Repository configs cannot override taps.
* **Canonical manifest reuse:** Listings reference `ADR-0015` `plugin.toml` (`schema_version = 1`, `[ext.<feature>]`) and `plugins.lock`. Author-signed manifests never contain `trust_tier` or override `manual_only`.
* **Contribution facets:** Static browse filters mirror the nine `ADR-0015` contribution types (`Skill`, `Rule`, `Subagent`, `Hook`, `McpServer`, `UiSlot`, `Theme`, `Language`, and `WasmComponent`).
* **Catalog-first layout and filtering:** `hub.*`, `market.*`, shard pages, and `srx-web` `/marketplace` start with a compact `.catalog-bar` instead of a marketing hero. Index pages with `<= 48` items use slot-indexed pure-CSS `:has()` filters (`#flt-s0..15`, `data-fslot="0..15"`) over all items. Larger catalogs use a stratified `24`-card preview and direct shard links.
* **Trinity multi-tap parity:** `hub.*`, `market.*`, shard pages, and `srx-web` `/marketplace` render zero-JS Trinity tap switchers (`hub`, `shulni`, `prangri`). `srx-tui` (`/marketplace tap:<id>`) and `srx-ui` (`MarketplaceSelectTap`, TV kiosk-safe) switch cached taps offline, and `srx hub sync --brand all` populates all three taps. `srx hub status` reports offline health across cached Trinity taps. `list`, `search`, `inspect`, `pull`, and `diff` resolve cached `--brand` snapshots automatically.
* **Pagination and detail disclosure:** `SharbhDev/hub` emits paginated shards (`<= 100` rows, `<= 120 KiB` gzip, `0 B JS`, `0 B WASM`, `connect-src 'none'`, `form-action 'none'`, `font-src 'self'`). Shard rows close by default above three items (`AUTO_OPEN_SHARD_THRESHOLD = 3`). Bounded `/p/<slug>/` and `/marketplace/p/<slug>/` pages stay under the `20,000`-file Cloudflare Pages limit, while `/marketplace/all/` remains forbidden.
* **Typography and digest copy:** All twelve Trinity origins self-host Apache-2.0 `Sharbh Mono Nerd Font` WOFF 1.0 webfonts (`<= 1.5 MiB` budget) with immutable cache headers. SHA-256 table cells use `.sha-cell` (`user-select: all`) so one click selects all 64 characters without JavaScript.
* **Snapshot decoupling:** Display shard metadata lives separately from the `< 2 MiB` `StaticHubSnapshot`. The signed snapshot commits shard digests only so catalog growth does not hit `HUB_MAX_SNAPSHOT_BYTES` near `1,000` packs.
* **Visibility rules:** Static shards mark `Yanked` rows with a warning badge and hide `Tombstone` takedowns from default browse pages (keeping signed records in `plugin_revocations`). Local `Quarantined` status appears only inside client surfaces, never as a publisher-assigned catalog tier.

### 4. Layer 1 and Layer 2 Prerequisites (`ADR-0014` and `ADR-0015`)

The items below are prerequisites outside Layer 3. None are claimed as finished in this document:

* **`ADR-0015` baseline status:** `CapFlags::PLUGIN_V1 = 1 << 18`, RPC `0x0F00..=0x0FFF`, `crates/srx-mcp/src/plugin.rs`, `KERNEL_SCHEMA_VERSION = 5` (`ddl.rs`), `McpError::ToolRugPullDetected` (`crates/srx-mcp/src/policy.rs`, `manager.rs`), and `crates/srx-policy/src/engine.rs` `Srx::Plugin` checks now exist on `main`. All listed Layer 1 and Layer 2 prerequisites are implemented.
* **`crates/srx-sys/src/tar.rs` (`ADR-0015`, `FF-164`, Implemented):** Reject duplicate entry names, add determinism (`uid`, `gid`, `mtime`, sort order) and duplicate PAX `path=` checks, add streaming decompression (`100:1` ratio cap), and re-export `MAX_PAX_PAYLOAD_BYTES` and `MAX_TAR_DECOMPRESS_RATIO` in `crates/srx-sys/src/lib.rs`.
* **`crates/srx-verify/src/sbom.rs` and `crates/srx-policy/src/hub.rs` (`ADR-0014`, `ADR-0015`, Implemented):** Fix SPDX boolean evaluation (`AND = max`, `OR = min`), add `audit_strict_spdx_expression` with zero crate-name exceptions (`"ring"`, `"zlib-rs"`, `"icu_*"`), and unify `CC-BY-4.0` scoping under `srx-policy::hub::is_allowed_hub_spdx`.
* **`crates/srx-proto/src/hub.rs` (`ADR-0014`, [specs/proto.md](../specs/proto.md), Implemented):** Make `HubArtifactClass` forward-compatible across `N-1` to `N-4` version skew with `Unknown(String)` and update exhaustive matches in `srx-policy/src/hub.rs`.
* **`crates/srx-sandbox/src/hub_download.rs` and `ssrf.rs` (`ADR-0014`, [specs/sandbox.md](../specs/sandbox.md), Implemented):** Add `download_hub_artifact` (`0o400`, bounded `max_bytes`) for shard and snapshot fetches, and enforce explicit `redirect_host_allowlist` validation using `check_redirect_with_targets`.

---

## Alternatives Considered

| Alternative | Technical Trade-Off |
| :--- | :--- |
| **Hosted SaaS registry (`registry.sharbh.dev`)** | Requires servers, accounts, and moderation queues before `v0.1.0`; conflicts with `AirgapLocal` and `0 B JS` static hosting. |
| **Peer-to-peer `iroh` catalog** | Complicates enterprise mirror imports, static `hub.sharbh.dev` indexing, and monotonic revocation snapshots. |
| **Third metadata repo (`sharbh-marketplace-index`) plus `srx-site`** | Duplicates `SharbhDev/hub` and pushes Hub routes into `srx-site`, which targets `sharbh.dev` and `GhPages` only. |
| **`/marketplace/all/` plus unbounded per-pack HTML** | Breaches `<= 100`-row and `<= 120 KiB` gzip CI caps and risks the `20,000`-file Cloudflare Pages limit. |
| **Dynamic `forbid`-only Cedar overlay packs** | Prevents `O(1)` SMT proofs required by `ADR-0015` and fails open when diagnostics drop a `forbid` rule (`specs/sandbox.md §3.2`). |

---

## Non-Functional Requirements

* **Security and privacy:** Zero outbound sockets under `AirgapLocal`. Read-only `0o400` CAS storage with zero install scripts. Protect `.srx/plugins.toml` and `plugins.lock` under `Cedar` `Invariant 3c`.
* **Performance and bounds:** `0` `Zone 0` startup tokens on install (`<= 8` stubs, `<= 600` tokens total), `< 2 MiB` trust snapshot, `<= 4 MiB` declarative bundle, `<= 100` rows per shard, `<= 120 KiB` gzip per page, and `0 B JS` / `0 B WASM` on `hub.sharbh.dev/marketplace/`.
* **Compatibility and rollback:** Preserve `0x0F80..=0x0F9F` for `v0.2.0` catalog RPCs inside `ADR-0015`'s plugin range. Keep `plugin_revocations` and `plugin_taps` non-rewindable across `HolisticCheckpoint` restores.

---

## SWOT Analysis

| Dimension | Assessment |
| :--- | :--- |
| **Strengths** | Thin Layer 3 delta over `ADR-0014` and `ADR-0015`; zero new runtime crates (`44`); twelve origins intact; `0 B JS` static shards; `AirgapLocal` compatible. |
| **Weaknesses** | No browser-side fuzzy search on `0 B JS` pages; shard rebuilds lag live mirror updates; commercial billing remains deferred. |
| **Opportunities** | Unified discovery across nine `ADR-0015` plugin contribution types; low-cost static hosting on `SharbhDev/hub`; clear enterprise mirror path. |
| **Threats** | `HubArtifactClass` version skew breaks older clients if unfixed; SPDX algebra bug admits copyleft expressions; `Pages` file cap grows past `5,000` listings. |

---

## STRIDE Threat Model

| Category | Threat Example | Mitigation Control |
| :--- | :--- | :--- |
| **Spoofing** | Listing pretends to carry higher provenance tier. | Never read `trust_tier` from manifests; compute `HubTrustTier` in `srx-policy::hub` from pinned `DSSE` and `TUF` roots. |
| **Tampering** | Shard or bundle altered in transit or on mirror disk. | Verify signed snapshot shard digests and `BLAKE3` / `SHA-256` digests in `srx-policy::hub` before `0o400` CAS swap. |
| **Repudiation** | Unattributed plugin install or revocation event. | Record approvals and revocations in append-only `srx-audit.db` through `ADR-0015` `AuditCategory::PluginEvent`. |
| **Information Disclosure** | Credentials leak on cross-origin redirect. | `srx-sandbox::hub_download` strips auth headers and checks `redirect_host_allowlist` before every redirect. |
| **Denial of Service** | Archive bomb or `Zone 0` slot flood. | Track `tar.rs` `100:1` streaming cap in `ADR-0015`; keep `manual_only: true` operator-only (`<= 8` stubs, `<= 600` tokens). |
| **Elevation of Privilege** | Repo config adds untrusted tap or runs shell launcher. | Restrict tap edits to `UserGlobal` and `OrgMdm` (`FF-011`); enforce `ADR-0015` MCP binary allowlist and `O(1)` Cedar templates. |

---

## Competitive Positioning and TCO

| Capability | Sharbh Marketplace (`SharbhDev/hub`) | VS Code Marketplace | Official MCP Registry | Homebrew Taps |
| :--- | :--- | :--- | :--- | :--- |
| **Backend hosting TCO** | Low (static Hub + R2) | High (hosted API + DB) | Medium (hosted API) | Low (Git-hosted) |
| **`AirgapLocal` support** | Native (`[plugins.mirrors]`, `crlState`) | Limited (manual `.vsix`) | None | Partial |
| **Static web JS payload** | `0 B JS`, `0 B WASM` | Heavy SPA | JS SPA | Static |
| **Runtime confinement** | `ADR-0015` `Cedar` + `0o400` CAS | Process trust | Caller-defined | Unsandboxed OS |

---

## Jobs-to-be-Done, Personas, and Switching Costs

| Persona | Job-to-be-Done | Friction Removed | Switching Cost |
| :--- | :--- | :--- | :--- |
| **Solo Developer** | Find a signed skill or MCP plugin without an account. | Copyable `srx plugin add` commands and `0` `Zone 0` tokens. | Low: single `ADR-0015` `plugin.toml`. |
| **Airgap Operator** | Sync vetted plugins and revocations offline. | `[plugins.mirrors]` and `crlState` without outbound sockets. | Medium: periodic signed mirror import. |
| **OSS Publisher** | List one signed plugin across CLI, TUI, GUI, and web. | Single static catalog in `SharbhDev/hub` without store fees. | Low: standard `DSSE`, `TUF`, and SPDX fields. |

---

## Failure-Mode and Effects Analysis (FMEA)

Severity (`S`), Occurrence (`O`), and Detection (`D`) use a three-level scale: `Low`, `Med`, `High`.

| Failure Mode | Effect | S / O / D | Mitigation | Recovery |
| :--- | :--- | :---: | :--- | :--- |
| **Stale mirror snapshot** | `crlState = Stale` blocks unpinned installs. | Med / Med / Low | Keep pinned plugins runnable; surface status badge. | Import fresh mirror bundle |
| **Oversized shard page** | Page exceeds `120 KiB` gzip CI gate. | Low / Low / Low | Enforce `<= 100` rows per shard and inline `<details>`. | Split shard in `SharbhDev/hub` |
| **Snapshot hits `2 MiB` cap** | New listings fail snapshot packing. | Med / Med / Low | Store display metadata outside `StaticHubSnapshot`. | Commit shard digests only |
| **SPDX `OR` bug admits copyleft** | Non-permissive pack passes check. | High / Med / Low | Fix `AND = max` / `OR = min` prerequisite in `srx-policy::hub`. | Reject until fixed |
| **`tar.rs` duplicate overwrite** | Archive shadows verified file path. | High / Low / Low | Complete `tar.rs` hardening prerequisite (`FF-164`). | Block unpack on duplicate |
| **Remote MCP tool drift** | Tool definition changes post-install. | High / Med / Low | Enforce `ADR-0015` per-tool pin (`McpError::ToolRugPullDetected`). | Re-approve updated digest |

---

## Go-to-Market (GTM) Strategy

Master positioning, pricing boundaries, and launch gates live in [gtm.md](./gtm.md) and [business.md](./business.md).

| Stage | Milestone | Marketplace GTM Role | Proof Artifact |
| :--- | :---: | :--- | :--- |
| **Local Wedge** | `v0.1.0` | Zero-registry local `ADR-0015` plugin installs for solo engineers. | `srx plugin` tests under `AirgapLocal`. |
| **Static Discovery** | `v0.2.0` (`FF-173`) | Public `0 B JS` `hub.sharbh.dev/marketplace/` catalog and `srx hub search`. | CI shard audit (`<= 120 KiB`, `0 B JS`). |
| **Web Parity** | `v0.3.0` (`FF-174`) | Browser catalog browse inside `app.sharbh.dev` paired to local `srxd`. | `srx-web` browse integration tests. |

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` supports bounded `O(1)` template proofs instead of dynamic overlay packs. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Capability-scoped authority separates declared tool bounds from untrusted prose. |

---

## Future Improvements

* **Commercial vendor registries (`CUJ 5`):** Add opt-in private vendor licensing rules after `v0.2.0` without Sharbh billing custody.
* **`Auto-Checked Community` CI clearinghouse:** Staff automated provenance and hygiene checks once `HubTrustTier` adoption justifies CI capacity.
* **`Collection` meta-packs and FTS5 cache:** Evaluate depth-1 bundle lists and rebuildable `srx-catalog.db` only when snapshots outgrow in-memory search.
* **Revocation delta capsules:** Add compact signed deltas only when full snapshots exceed `2 MiB`.
* **Parameterized `O(1)` policy packs:** Allow data parameters into fixed `ADR-0015` templates without dynamic policy files.
* **Cloudflare R2 static HTML hosting:** Move `hub.sharbh.dev/marketplace/` HTML output from Cloudflare Pages to R2 if listings pass `5,000`.
* **`v0.4.0` executable ecosystem (`FF-172`):** Ship `wasmtime`, `.cwasm`, OCI Distribution v1.1, CycloneDX 1.6 SBOM, and offline Sigstore roots per [ADR-0015](../adr/0015-plugin.md).

---

## Additional Resources

* [Dedicated Platforms (`Sharbh Hub` and `Gateway`)](./platforms.md) | [ADR-0014](../adr/0014-platforms.md)
* [Unified Plugin Ecosystem](./plugins.md) | [ADR-0015](../adr/0015-plugin.md)
* [Web Platform Design](./portal.md) | [Brand System](./brand.md) | [Go-to-Market Strategy](./gtm.md) | [Business Model](./business.md)
* [Feature Freeze](../features/freeze.md) | [Normative Specs](../specs/README.md)

---

## Detailed Implementation Plan

### Reserved Feature Freeze Rows (`features/freeze.md`)

| ID | Capability | Owner | Milestone | Security Rule |
| :--- | :--- | :--- | :---: | :--- |
| **`FF-173`** | Hub display shards, `0 B JS` `hub.sharbh.dev/marketplace/`, `srx hub search`, copyable `srx plugin add` | `SharbhDev/hub`, `srx-proto`, `srx` | `v0.2.0` | `<= 100` rows/shard, `<= 120 KiB` gzip, inline `<details>`, `0 B JS`, `0 B WASM`, decoupled from `< 2 MiB` snapshot. |
| **`FF-174`** | Live catalog browse inside `srx-web` / `app.sharbh.dev` | `srx-web`, `srx-proto` | `v0.3.0` | Read-only browse over paired `srxd`; `ADR-0015` owns `FF-106` iframe `ui://`. |

### Target Files by Wave

#### Wave 0 (`v0.0.1` Canonical Docs)

1. [marketplace.md](./marketplace.md) (`Modify — Done`) — Collapsed Layer 3 delta over `ADR-0014` and `ADR-0015` with all four codebase prerequisites recorded.
2. [README.md](./README.md) (`Modify — Done`) — Updated catalog summary line for `marketplace.md`.
3. [freeze.md](../features/freeze.md) (`Modify — Done`) — Appended `FF-173` and `FF-174`; updated Mermaid label from `FF-001..FF-172` to `FF-001..FF-174`.
4. [platforms.md](./platforms.md) and [portal.md](./portal.md) (`Modify — Done`) — Recorded `hub.sharbh.dev/marketplace/` shard rules inside `SharbhDev/hub` and the single static link on `sharbh.dev`.
5. [ste-glossary.toml](../.srx/ste-glossary.toml) (`Modify — Done`) — Registered `CatalogCoordinate`, `DisplayShard`, `HubTrustTier`, and `crlState` as Technical Names.

#### Wave 2 (`v0.2.0` — `FF-173`, After Layer 1 and Layer 2 Prerequisites)

5. `SharbhDev/hub` (submodule `hub`, `Modify — Done`) — Added decoupled `shards/*.json` digest commits, `<= 100`-row and `<= 120 KiB` `0 B JS` `marketplace/` HTML pages with inline `<details id="<slug>">` and CSS `:target`, `Yanked`/`Tombstone` visibility rules, and `pages.yml` CI verification.
6. [hub.rs](../crates/srx-proto/src/hub.rs) and [version.rs](../crates/srx-proto/src/version.rs) (`Modify — Done`) — Reserved RPC `0x0F80..=0x0F9F`, added `CapFlags::MARKET_V1 = 1 << 20`, and added `#![no_std]` display-shard wire types.
7. [hub.rs](../crates/srx/src/hub.rs) (`Modify — Done`) — Implemented offline `srx hub search`, `srx hub search --via-daemon`, `srx hub shards`, `srx-tui` `/marketplace`, `srx-ui` `MarketplacePanelState`, and `DaemonBridge` IPC wrappers over `MARKET_SEARCH` (`0x0F81`) and `MARKET_SHARD_LIST` (`0x0F82`) with copyable `srx plugin add` commands.

#### Wave 3 (`v0.3.0` — `FF-174`)

8. `crates/srx-web/` and `crates/srxd/` (`Modify — Done`) — Added `srxd` `MARKET_SEARCH` (`0x0F81`) and `MARKET_SHARD_LIST` (`0x0F82`) RPC handlers plus `srx-web` live Unix IPC bridging, header navigation link, and standalone read-only catalog browse (`market.rs`, `GET /marketplace`, `GET /api/v1/marketplace/search`, `GET /api/v1/marketplace/shards`) with verified snapshot and display-shard checks, XSS and BiDi sanitization, and `POST` rejection while `ADR-0015` retains `FF-106`.

### Verification Plan

* **Docs and workspace checks:** Run `cargo xtask docs sync`, `cargo xtask docs check`, `cargo xtask track check`, and `cargo xtask validate`.
* **Crate walls:** Confirm runtime workspace crate count equals `44` (`38 + 3 + 0 + 3`) and zero HTTP, TLS, or YAML edges enter restricted crates.
* **Static shards (`SharbhDev/hub`):** Verify zero `.js` and `.wasm` files, zero `<input type="search">` elements, `<= 100` rows per shard, `<= 120 KiB` gzip per page, and valid `<details id="<slug>">` targets.
* **Prerequisites before `v0.2.0`:** Confirm unit and integration tests pass for `tar.rs`, `sbom.rs` / `is_allowed_hub_spdx` (`AND = max`, `OR = min`), `HubArtifactClass` skew, and `hub_download.rs` redirect allowlisting.
