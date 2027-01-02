# Sharbh Business Model and Commercial Boundary

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-23
* **Version:** `0.0.1`
* **Status:** Proposed (Pre-Revenue)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Concept Brief](./sharbh.md) | [Enterprise Architecture](./enterprise.md) | [GTM Strategy](./gtm.md) | [Venture Readiness](./venture.md) | [Narrative Playbook](./narrative.md) | [Pitch Deck](./pitch.md) | [Enterprise FAQ](./faq.md) | [Pilot Kit](./pilot.md) | [Dedicated Platforms](./platforms.md) | [Release Roadmap](./roadmap.md) | [Five-Layer Rings](./rings.md) | [ADR-0034](../adr/0034-rings.md) | [Web Platform](./portal.md) | [Core Principles](../principles/README.md) | [ADR Index](../adr/README.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0010](../adr/0010-pqc.md) | [ADR-0014](../adr/0014-platforms.md) | [ADR-0019](../adr/0019-licensing.md) | [ADR-0020](../adr/0020-commercial.md) | [Shulni Business Model](https://github.com/Tantrh/shulni/blob/main/design/business.md) | [Prangri Business Model](https://github.com/Tantrh/prangri/blob/main/design/business.md) | [DEFERRED.md](../DEFERRED.md) | [Governance](../GOVERNANCE.md) | [Workspace Rules](../AGENTS.md)

<!-- srx:sync:start:design_index_stats -->
* **Total Tool Dossiers:** 1256 (7 manual source-level audits + 1249 track dossiers)
* **Verdict Breakdown:** `Supersede`: 277 | `Foundation`: 67 | `Interop`: 777 | `Disqualified`: 135
* **Roadmap Partition:** `21 + 8 + 5 + 10 = 44` crates (`v0.1.0` through `v1.0.0`)
* **Core Artifacts:** 15 principles | 10 crate specs | 57 ADRs | 38 feature docs (34 subsystem) | 656 papers
<!-- srx:sync:end:design_index_stats -->

> [!NOTE]
> All revenue, pricing, margin, headcount, and deal-count figures in this document represent a **Target Model — Pre-Revenue Hypothesis**. Sharbh claims zero revenue, zero ARR, and zero customers during pre-ADE `0.0.1`.

---

## Overview

<!-- srx:sync:start:narrative_positioning -->
> **Sharbh:** Local-first Rust runtime that isolates code agents from secrets. Apache-2.0. v0.0.1.
>
> One local-first pure-Rust runtime to run, isolate, and verify code agents across six native surfaces with zero Docker and zero leaked secrets.
<!-- srx:sync:end:narrative_positioning -->

Sharbh targets a bootstrapped software company in **Regime 1** (`$1M–$20M` annual recurring revenue (`ARR`), `1–20` staff). It accepts zero venture capital growth mandates. Optional **Regime 2** (`$20M–$200M` ARR, `H3–H5`) scale-up economics live separately in [Enterprise Architecture](./enterprise.md) behind an explicit capital review gate. All planned runtime crates listed in [Release Roadmap](./roadmap.md) stay pure `Apache-2.0`, local-first (`AirgapLocal` default), zero-account, and zero-default-telemetry under [P-01](../principles/cleanroom.md), [P-08](../principles/offline.md), and [P-10](../principles/tokens.md). [ADR-0034](../adr/0034-rings.md) enforces a five-layer (`L0`–`L4`) monotonic dependency graph across all `44` crates (`21 + 8 + 5 + 10 = 44`) and scopes the initial `v0.1.0` `CUJ 1` GA cut to the `21`-crate `L0+L1` core with live `ADEMark` receipts.

Primary commercial revenue comes from a separate, self-hosted offering (`Tantrh/sharbh-enterprise`) sold to regulated enterprises and air-gapped networks. Buyers are Chief Information Security Officers (`CISOs`) and Vice Presidents of Engineering. Zero customer source code, bearer keys, or telemetry leave customer infrastructure.

An optional post-`v0.1.0` general availability (`GA`) convenience service, **Sharbh Gateway** (`Tantrh/gateway`, [Dedicated Platforms](./platforms.md), [ADR-0014](../adr/0014-platforms.md)), stays outside this core enterprise model. It offers prepaid `metered` and quota-capped `pack` inference routing for teams that opt in. It never activates in `AirgapLocal` and never adds markup to Bring Your Own Key (`BYOK`) or local open-weight models. Launch of hosted Gateway operations requires a separate post-GA profit-and-loss brief.

### Wedge-to-Control-Plane Commercial Arc

* **Land wedge (`Apache-2.0` core):** Engineers wrap existing agents (`Claude Code`, `Codex`, `OpenCode`, and `MCP`) with zero editor migration and zero Docker. Offline `srx verify drill` proves 4-layer containment in under `60` seconds.
* **Enterprise control plane (`Tantrh/sharbh-enterprise`):** Paid tiers sell fleet governance rather than support SLAs alone. Phase 1 delivers Git/CI `OrgMdm` policy packs, signed `srx-advisory.db` feeds, and `SOC 2` `DSSE` evidence archives (`Regime 1`). Optional `Regime 2` ([Enterprise Architecture](./enterprise.md)) adds Customer-VPC `srx-control serve`, `<5s` emergency freeze, `2-of-3` policy quorum, `srx-oracle-pool`, and inline FinOps spend breakers.

### Strategic Document Ownership

This document owns commercial strategy and keeps architecture, product-led growth (`PLG`), and wire contracts in their dedicated docs. See [design/README.md](./README.md) for the full design index.

| Document | Single-Source Scope |
| :--- | :--- |
| [Concept Brief](./sharbh.md) | Product concept, `16`-track architecture, idle-RAM targets, dossier verdicts, and local workstation threat model. |
| [GTM Strategy](./gtm.md) | Acquisition channels, PLG flywheel, `16`-track displacement matrix, and `0.0.1` pre-launch posture. |
| [Dedicated Platforms](./platforms.md) | Wire contracts, `The Update Framework (TUF)` and `Dead Simple Signing Envelope (DSSE)` manifest trust, and six-origin isolation ([ADR-0014](../adr/0014-platforms.md)). |
| `business.md` (this doc) | **Regime 1** (`$0–$20M` bootstrapped) commercial model, `Apache-2.0` vs. paid boundary, `H1` pilot terms, unit economics, and risk frameworks. |
| [Enterprise Architecture](./enterprise.md) | **Regime 2** (`$20M–$200M` optional scale-up) economics, `H1–H5` horizons, 3-axis SKU taxonomy, custody matrix, and `SEAM-01`. |
| [Venture Readiness](./venture.md) | Trinity 90/10 priority, `M0`–`M4` proof gates, angel-readiness economics, and bus-factor controls. |
| [Narrative Playbook](./narrative.md) | Trinity `90/10` stop-loss arc, Eight Flight Rules, 3-Rung ladder, cultural airlock, and visual registers. |
| [Pitch Deck](./pitch.md) | Canonical `pitch/deck.yaml`, zero-JS `sharbh.dev/investors/` deck, `16:9` PDF export, and Wave 2 trigger rules. |

Verbal identity rules, locked taglines, phonetics, and bounded copy slots live in [design/voice.md](./voice.md) ([brand/VOICE.md](../brand/VOICE.md)).

### Buyer-Facing Value Translation Table

External sales material explains internal terms in plain outcomes on first use and omits internal principle IDs.

| Internal Term | Plain Buyer Outcome |
| :--- | :--- |
| `srx-oracle` | Isolated evaluation suite that stops AI agents from viewing or modifying acceptance tests. |
| `Cedar` and `cvc5` checks | Mathematical pre-rollout proof that agent rules block secret leaks and unapproved tool calls. |
| `ConfigLayer::OrgMdm` | Signed, root-owned organization policy file deployed by Jamf, Intune, or Ansible that users cannot weaken. |
| `SKILL.md` / `MCP` / `WASI` registry | Signed catalog of approved prompt instructions, tool servers, and sandboxed plugins. |
| `srx-audit.db` / `DSSE` bundle | Tamper-evident, hash-chained record of agent actions exported as audit evidence. |
| `V-INV-21` PR receipt | Open `Apache-2.0` `in-toto` v1 `DSSE` metadata proof (`sharbh.dev/attestation/agent-session/v1`) attached to pull requests. |
| `srx audit roi` | Local, customer-signed FinOps savings receipt from `srx-audit.db` with zero telemetry and zero `BYOK` markup. |
| `AirgapLocal` | Zero-egress mode that operates locally with zero external network calls or vendor servers. |
| `ByoProxyInjected` | Local credential proxy that wraps third-party coding agents without raw API keys in child environments. |

### Developer and Small-Team Permanence Pledge

Individual developers and small teams that share `Cedar` policies in Git and run local audits stay `Apache-2.0` with no feature gates. Paid terms cover enterprise indemnity, warranty, notarized release distribution, curated security feeds, compliance crosswalks, and service-level agreements (`SLAs`).

---

## The Problem

Five economic and procurement contradictions shape this business model:

1. **Free-rider and fork risk:** Pure `Apache-2.0` code lets cloud vendors or platform teams compile `srxd` (the local daemon) themselves. They can connect existing MDM, GitOps, and SIEM tools for `$0`.
2. **Zero frontier model-vendor subsidy:** Model vendors subsidize free command-line clients through proprietary API revenue. Sharbh owns no frontier model API and rejects forced token markups on `BYOK` or local models.
3. **Regulated buyer requirements:** CISOs reject unsigned binaries, uncurated threat feeds, and unverified agent sessions inside regulated networks. Procurement teams require an accountable legal entity with master services agreements (`MSAs`), SLAs, indemnity, insurance, and escrow.
4. **Solo-maintainer bandwidth constraint:** One Lead Maintainer ([Governance](../GOVERNANCE.md)) cannot build the full multi-surface runtime, a persistent enterprise server, and `$150k–$400k+` custom National Institute of Standards and Technology (`NIST`) FIPS 140-3 certification before first revenue.
5. **Headcount compression from autonomous agents:** Pure per-developer seat pricing loses expansion revenue when parallel agent workflows raise output per engineer.

---

## Goals

* **Bootstrapped revenue goal (`Regime 1`):** Reach `$1M–$20M` ARR across `50–400` paying organizations (`$15k–$250k+` annual contract value (`ACV`)) with self-hosted delivery. Optional `Regime 2` (`$20M–$200M` ARR) sits in [Enterprise Architecture](./enterprise.md).
* **Design Partner grandfathering:** Lock Year-1 conversion pricing for `H1` Design Partners (`$15k–$50k` `90`-day pilot, `100%` creditable to Year-1 licensing) to their signed pilot contract terms.
* **Preserve `Apache-2.0` runtime boundary:** Keep all planned runtime crates pure `Apache-2.0` with zero license checks, zero account gates, and zero telemetry defaults. Use Developer Certificate of Origin (`DCO`) sign-off on open-source pull requests.
* **Phase 0 (Pre-Pilot Readiness):**
  * Keep the `v0.1.0` GA partition in [Release Roadmap](./roadmap.md) intact. Run Phase-1 Design Partner pilots on a **dedicated headless CLI pilot track** based on Checkpoint `0C` (CLI/TUI, sandbox, `Cedar`, guest-agent wrapper) plus the lightweight `TUF` and `DSSE` checks placed in `srx-policy` and `srx-proto` by [ADR-0014](../adr/0014-platforms.md). Leave heavy `srx-verify` and `srx-oracle` crates in Checkpoint `0F`.
  * Reuse accepted [ADR-0010](../adr/0010-pqc.md) and [ADR-0014](../adr/0014-platforms.md) (`DSSE v1 PAE Ed25519` and `WeightManifest`). Note that `DEF-004` (`cvc5` proofs) is already closed in [DEFERRED.md](../DEFERRED.md).
  * Fix `DefaultConfigResolver` tighten-only enforcement ([P-02](../principles/confinement.md)) and Windows ACL checks as a standalone `Apache-2.0` security task in `srx-kernel`.
* **Phase 1 (Smallest Viable Commercial Artifact — Zero-Infra Git/CI Control Plane):**
  * Sign `3–5` fixed-scope `90-day` Design Partner pilots (`$15k–$50k`, `100%` creditable to Year-1 licensing).
  * Deliver reproducible, Apple-notarized, Windows Authenticode-signed, post-quantum-ready ([ADR-0010](../adr/0010-pqc.md)), `SLSA`-attested air-gap archives with CycloneDX 1.6 software bills of materials (`SBOMs`) from private `Tantrh/sharbh-enterprise`.
  * Deliver weekly signed `srx-advisory.db` updates with reachability-triaged Vulnerability Exploitability eXchange (`VEX`) data, `MCP`/`SKILL.md` exploit signatures, and **capability-pinned `Cedar` envelopes plus pinned upstream SHA-256 digests for the Top `15–25` enterprise `MCP` servers** (hardening as data; zero third-party binary rebuilds or third-party IP indemnity in `H1`).
  * Deliver a stateless CI validator (`srx-control`) that checks `OrgMdm` rules with `cvc5` and produces unsigned artifacts for signature by an offline or protected organization key.
  * Export `SOC 2` `DSSE` evidence archives and open `Apache-2.0` `V-INV-21` PR receipts (`https://sharbh.dev/attestation/agent-session/v1`, strict metadata allowlist, verified by `srx verify pr-receipt`) into customer Git, object storage, or SIEM tools.
  * Maintain one pinned headless long-term support (`LTS`) branch per year (`6-month` security-only window before `v1.0.0`, `CVSS >= 7.0`) on Linux `x86_64`/`arm64` and macOS `arm64`.
* **Commercial pricing alignment:** Pair an Annual Platform Base (by `Isolated Security Enclaves`) with Tiered Developer Seat Bands. Keep local workstation agents unlimited per licensed developer with zero `BYOK` token markup.

---

## Non-Goals

* Sharbh does not add token markups to `BYOK` or local model routing.
* Sharbh does not add license checks, expiry warnings, or feature gates inside the `Apache-2.0` runtime crates or repository tools.
* Sharbh does not run outbound license telemetry, require vendor accounts, or enforce default telemetry.
* Sharbh does not disable local `srxd`, active policy enforcement, emergency freeze commands, or audit writes when a license expires.
* Sharbh does not claim Year-1 NIST CMVP FIPS 140-3 validation or `FedRAMP` authorization.
* Sharbh does not operate a Year-1 hosted multi-tenant Enterprise Control Plane, managed `srx-relay`, or managed cloud microVM fleet.
* Sharbh does not accept work-for-hire or custom consulting statements of work (`SOWs`) outside the shared roadmap.
* Sharbh does not add JavaScript, cookies, trackers, or checkout widgets to `sharbh.dev` ([Web Platform](./portal.md)).

---

## Open Questions

* **OQ-B1 (AWS Marketplace Contract Private Offer):** Confirm with AWS Marketplace Seller Ops that annual Contract-Only Private Offers satisfy customer Enterprise Discount Program (`EDP`) spend without outbound VPC `RegisterUsage` or `MeterUsage` calls.
* **OQ-B2 (Year-2+ FIPS Provider):** Compare `aws-lc-rs/fips` against OS-native FIPS providers (RHEL OpenSSL FIPS, Windows CNG, macOS CoreCrypto) once a paid customer funds CMVP-backed builds.
* **OQ-B3 (Pillar 1 Price Sheet):** Calibrate Year-1 Platform Base and Seat Band list prices across the first `3–5` Design Partner pilots.

---

## Critical User Journeys (CUJs)

### CUJ 1: Staff Engineer Adopts `Apache-2.0` CLI/TUI and Unblocks Security

* **Given:** A staff engineer runs `Claude Code`, `Codex`, or `OpenCode` inside a restricted repository without Security approval.
* **When:** The engineer installs `Apache-2.0` `srx`, wraps those tools with `ByoProxyInjected`, uses copy-on-write (`CoW`) worktrees and local `Cedar` rules, and runs `srx audit report`.
* **Then:**
  * The engineer obtains parallel worktrees, turn rollback, and local guest-agent metrics (RSS, latency, denials, token count) with zero editor migration.
  * Raw API keys do not enter child process environments.
  * `srx audit report` and planned `srx audit roi --rate-card srx-pricing.yaml` compute a local, tamper-evident `DSSE` savings receipt across three buckets: `Measured Direct API Avoidance` (local or `srx-mesh` `TargetKind::MeshPeer` offloaded tokens plus `prefix_hash` cache hits, marked API-only excluding hardware/power), `Measured Context Pruning Delta` (aligned to `P-10` `hello_tax < 1,000`), and `Prevented Runaway Events (Unpriced)` (exact `spend_lease_halts` count).
  * Per [P-06](../principles/empiricism.md), external material publishes zero `%` savings claims until `M1`/`M2` records signed `ADEMark` net verified-task cost receipts. Enterprise `srx-mesh` FinOps admission targets wired/VPC GPU pools in `H2` (per [ADR-0022](../adr/0022-mesh.md), `TeamPeer` rejects dirty worktrees with `exit 75` and preempts donors via `SIGKILL`).

### CUJ 2: CISO Runs a 15-Minute Zero-Infra Phase-1 Governance Pilot

* **Given:** A regulated enterprise signs a `90-day` fixed-scope Design Partner pilot (`$15k–$50k`, `100%` creditable to Year-1 licensing, capped at `4` hours per week).
* **When:** Platform Security downloads the signed air-gap archive, tests `Cedar` `OrgMdm` rules in existing CI with `cvc5`, signs approved rules with a protected organization key, deploys via Jamf or Intune, and exports `SOC 2` `DSSE` evidence packs.
* **Then:**
  * Policy validation and evidence packaging complete inside existing customer CI in under `15` minutes with zero new VPC servers.
  * Zero customer source code, bearer keys, or telemetry leave customer infrastructure.
  * Endpoints apply tighten-only `OrgMdm` rules (rules that only narrow limits) and report active policy digests in diagnostics.

### CUJ 3: Air-Gap Administrator Imports Signed Offline Updates

* **Given:** An isolated enclave blocks outbound internet traffic and pins Sharbh's detached release trust root inside its internal mirror.
* **When:** The administrator transfers one signed `.tar.zst` archive across the enclave boundary and runs `srx-control bundle verify` and `srx-control bundle import`.
* **Then:**
  * Verification checks the `TUF` and `DSSE v1 PAE Ed25519` chain ([ADR-0014](../adr/0014-platforms.md)) and monotonic anti-rollback epoch counters.
  * `srx-advisory.db` and metadata-only `WeightManifest` digests (verifying external model weights) update atomically.
  * Failed checks stop with no partial writes and keep the previous valid bundle active.

### CUJ 4: Regulated Enterprise Reconciles Seat Bands Contractually

* **Given:** A Phase-1 enterprise (`Customers #1–#25`) licenses a `100`-developer seat band on an annual purchase order (`PO`) and hires `15` engineers mid-year.
* **When:** Annual renewal arrives.
* **Then:**
  * Zero license checks run on local `srxd`, and developers see zero interruption.
  * The enterprise reports updated headcount contractually and completes annual PO reconciliation with zero phone-home telemetry.

---

## Commercial Architecture and Packaging

### 1. Trinity Artifact Taxonomy

Sharbh separates software artifacts across public, Act-2 R&D, opt-in, and private repositories to keep commercial logic out of open workspaces.

| Tier | Location | License | Scope | Commercial Entitlement Code |
| :--- | :--- | :--- | :--- | :--- |
| **Runtime Workspace** | Public repo (`crates/`) | `Apache-2.0` | Planned ADE crates (see [Release Roadmap](./roadmap.md)) | **None (forbidden)** |
| **Repository Tooling** | Public repo (excluded standalone `crates/srx-*`) | `Apache-2.0` | `9` tools (`srx-xtask`, `srx-docgen`, `srx-font`, `srx-track`, `srx-flow`, `srx-research`, `srx-dossier`, `srx-site`, `srx-pitch`) | **None (forbidden)** |
| **Act-2 Systems Language (`Shulni`)** | `Tantrh/shulni` (`./shulni`) | `Apache-2.0` (`sn-base`: `+ LLVM-exception`) | `srx-sn` compiler, `sn-lsp`, `sn-base`, C11 emitter ([ADR-0009](../adr/0009-shulini.md)) | **None (forbidden)** |
| **Act-2 UI Toolkit (`Prangri`)** | `Tantrh/prangri` (`./prangri`) | `Apache-2.0` | `pn-*` crates, `srx-sbc`, `pn-web`, `20`-gate verifier ([ADR-0009](../adr/0009-shulini.md)) | **None (forbidden)** |
| **Opt-In Catalog (`Hub`)** | `Tantrh/hub` | `Apache-2.0` | Static `TUF` + `DSSE` snapshot (`< 2 MiB`, [ADR-0014](../adr/0014-platforms.md)) | **None (forbidden)** |
| **Opt-In Convenience (`Gateway`)** | `Tantrh/gateway` | `Apache-2.0` | Post-GA prepaid `metered`/`pack` router ([ADR-0014](../adr/0014-platforms.md)) | Optional Gateway quota only (exempt from workspace ban) |
| **Commercial Enterprise** | Private repo (`Tantrh/sharbh-enterprise`) | Commercial | `srx-control`, `srx-mirror`, air-gap `.tar.zst` bundles, VEX, compliance packs, LTS builds | **Exclusive owner** |

The private repository consumes versioned `Apache-2.0` `srx-*` crates and `ADR-0014` `TUF`/`DSSE` schemas one-way with `NOTICE` attribution.

### 2. Clean-Room Boundary Diagram

Zero customer source code, bearer keys, or telemetry flow back to Sharbh under the Enterprise offering. Public `Apache-2.0` `Sharbh Hub` stays separate from private commercial `srx-advisory.db` feeds.

```mermaid
flowchart LR
    subgraph Vendor["Sharbh Release Pipeline (One-Way Outbound)"]
        HSM["HSM/KMS Signer + Apple/Windows Notarization"]
        CommFeeds["Commercial VEX + Exploit Feed Builder"]
        PubHub["Sharbh Hub (Apache-2.0, Public TUF + DSSE Catalog)"]
        HSM --> Bundle["Signed Air-Gap .tar.zst + SBOM"]
        CommFeeds --> Adv["Commercial srx-advisory.db"]
        PubHub --> Manifest["Public WeightManifest Snapshot"]
    end

    subgraph Customer["Customer VPC or Air-Gap Enclave"]
        Mirror["Internal Mirror (srx-mirror)"]
        CP1["Phase 1: Stateless CI srx-control (cvc5)"]
        OrgSign["Offline / Protected Org Approval Key"]
        MDM["Enterprise MDM (Jamf / Intune / Ansible)"]
        Fleet["Apache-2.0 srxd Fleet (Zero Entitlement Code)"]

        CP1 -->|"Unsigned validated artifact"| OrgSign
        OrgSign -->|"Signed OrgMdm (tighten-only)"| MDM
        MDM -->|"Sync-interval revocation"| Fleet
        Fleet -->|"DSSE audit exports + diag allowlist"| CP1
    end

    Bundle --> Mirror
    Adv --> Mirror
    Manifest --> Mirror
    Mirror --> CP1
```

### 3. Commercial Interface Summary (Strategy Altitude)

Detailed Rust traits, wire frames, `Cargo.toml` edits, and DDL belong in `specs/` and `adr/` PRs, not in this strategy document. Six concise boundaries connect the `Apache-2.0` runtime to the commercial offering:

1. **Separated Policy Validation and Signing:** CI runners run `cvc5` validation and emit unsigned policy artifacts. An offline or protected organization approval key signs `OrgMdm` bundles. Phase-1 MDM push gives **sync-interval revocation (`15 min`–`24+ hr` check-in latency)**, not an instant kill-switch.
2. **Reuse `ADR-0010` and `ADR-0014` Trust Formats:** Standardize on `DSSE v1 PAE Ed25519`, `TUF` metadata, and `WeightManifest` hoisted into `srx-proto` and `srx-policy` per [ADR-0014](../adr/0014-platforms.md). Do not create a competing `CryptoProvider` trait or duplicate manifest schema. (`BLAKE3` is a cryptographic hash, just non-FIPS.)
3. **Private Air-Gap Bundle Assembly:** Assemble commercial `srx-advisory.db` archives exclusively inside `Tantrh/sharbh-enterprise` (`srx-mirror`). Do not bundle commercial feeds inside public `Apache-2.0` `crates/srx-xtask/src/release.rs`.
4. **Daemon Digest Attribution and Audit Export:** `srxd` populates active `OrgMdm`, policy-bundle, and advisory-database digests on `DaemonStatus`. It serves `CMD_AUDIT_EXPORT` (`0x0076`) and `CMD_DIAG_BUNDLE` (`0x0077`) per [specs/proto.md](../specs/proto.md) with zero license checks.
5. **Strict-Allowlist Air-Gap Diagnostics:** Default support bundles emit only numeric counters, enum codes, version flags, and SHA-256 digests (zero free-form text, zero paths, zero code). Regex matching alone does not guard vendor support transfers.
6. **Standalone `Apache-2.0` Security Fixes:** `DefaultConfigResolver` tighten-only enforcement (`P-02`) and Windows ACL checks live in `srx-kernel` as unconditional `Apache-2.0` security fixes, separate from commercial scope.

### 4. Product Packaging and Pricing (`Target Model`)

| Tier / SKU | Price (`Target Model`) | Deployment | Deliverables |
| :--- | :--- | :--- | :--- |
| **Community `Apache-2.0`** | `$0` | Local laptop / DIY Git | All `Apache-2.0` crates, self-signed `OrgMdm`, local `srx-audit.db`, `V-INV-21` PR receipt CLI, zero accounts. |
| **Design Partner Pilot (`H1`)** | `$15k–$50k` (`90 days`) | Zero-Infra CI/Git | Fixed scope, notarized bundles, VEX/`srx-advisory.db` (Top-`15–25` `MCP` `Cedar`/digest packs), `SOC 2` CLI, `4` hrs/week cap, `100%` Year-1 credit. |
| **Team Self-Serve (`SRX-TEAM`, `H2`-Gated)** | `$499/mo` (`$399/mo` annual, `$4,788/yr` min) | External MoR + CI pull token | Flat up to `20` unique `90`-day committers, `1` enclave; notarized updates, `srx-advisory.db`, metadata-only Vanta/Drata CI action; `90`-day credit to `SRX-ENT`. Zero SLA, indemnity, or calls. |
| **Enterprise VPC (`SRX-ENT`)** | `$25k–$75k` Base + Seat Bands | Self-hosted VPC | Air-gap bundles, LTS SLA, triaged VEX, policy validator, compliance crosswalks, first-party patent grant, indemnity, escrow. |
| **Sovereign Air-Gap (`SRX-SOV`)** | `$100k+` Base + Seat Bands | Disconnected enclave (`SCIF`) | Dedicated offline archive delivery, higher-touch SLA, optional Year-2+ FIPS-provider builds. |

* **`SRX-TEAM` Gate and Guardrails (`H2` or Pivot Gate #2):** Do not launch `SRX-TEAM` in `H1`. Unlock it only after `v0.1.0` GA (`M2`), `>= 3` paid pilot conversions, and `>= 3–6` staff — or as Pivot Gate #2 if pilot renewal ACV falls below `$15k/yr`. Reject uncapped low-seat monthly pricing. Fulfill via an external Merchant of Record (`MoR`) on a disjoint commercial domain outside `sharbh.dev` (preserving `0 B` JS and `form-action 'none'`). A stateless webhook on the commercial mirror origin mints/revokes scoped CI pull tokens; lapsed subscriptions never halt `srxd`, `OrgMdm`, or `srx-audit.db`. Cap async `CMD_DIAG_BUNDLE` support at `<= 0.25 hrs/mo/org` average (`>= 80%` target gross margin). The CI action soft-warns above `20` pseudonymized `90`-day principals, and the EULA bans redistribution beyond licensed count. Reprice to `$999/mo` annual-only or sunset if support exceeds `0.5 hrs/mo/org` or churn exceeds `5%/mo` for `2` quarters.
* **Illustrative Seat Bands (`OQ-B3` calibration pending):** `1–50` devs (included in Base); `51–150` devs (`+$200/dev/yr`); `151–500` devs (`+$150/dev/yr`); `500+` devs (custom). Contractors count when they act as human principals. Shared CI runners and local subagents consume zero developer seats.
* **Isolated Security Enclaves Multiplier:** High-output regulated repositories and business units expand Platform Base bands by count of `Isolated Security Enclaves`.
* **Customers `#1–#25` Enforcement:** Enforce seat bands contractually via annual PO and private release download credentials. No custom license DRM code exists before `$1M` ARR.
* **Paid Moat vs. Free Public Goods:** Raw `OSV`/`RustSec`/`GHSA` feeds and `hub.sharbh.dev` stay free public goods. Enterprises pay for Apple/Windows notarization, SLA CVE turnaround, reachability-triaged VEX, Top-`15–25` `MCP`/`SKILL.md` `Cedar` envelopes and digest pins (`H1`), optional `ADD-CATALOG v1` permissive rebuilds (`H2`), auditor-mapped compliance crosswalks, legal indemnity, and escrow.
* **LTS Scope Cap:** Support one active headless branch before `v1.0.0` (`6-month` security-only, `CVSS >= 7.0`, Linux `x86_64`/`arm64` and macOS `arm64`). Post-`v1.0.0`, cap at two concurrent branches (`12–18` months). Windows, Desktop, and Mobile LTS require `$100k+` contract funding.

### 5. Unit Economics and Quantitative Pivot Gates

Table models the Enterprise offering only. `Infra-only COGS` covers build CI, signing certificates, and mirror storage; founder/support labor, insurance, escrow, legal upkeep, and `~3%` AWS Marketplace fees sit in operating overhead below gross margin.

| Metric | `10` Orgs | `50` Orgs | `150` Orgs | `400` Orgs (`Regime 2` Transition) |
| :--- | ---: | ---: | ---: | ---: |
| **Assumed Mix (VPC / Air-Gap)** | `9 / 1` | `42 / 8` | `120 / 30` | `300 / 100` |
| **Blended ACV** | `$32k` | `$48k` | `$60k` | `$68k` |
| **ARR** | `$320k` | `$2.4M` | `$9.0M` | `$27.2M` |
| **Infra-Only COGS** | `<$5k/yr` | `<$25k/yr` | `<$75k/yr` | `<$200k/yr` |
| **Team Size** | `1–2` | `3–6` | `8–14` | `16–24` |

Note: At `1–2` staff, `3–5` concurrent pilots at `4` hrs/week equal `12–20` hrs/week of support load. Cap simultaneous pilots at `3` during solo build phases.

**Quantitative Go / No-Go Pivot Triggers:**

1. **Pilot conversion gate:** If fewer than `2` paid pilots (`>= $15k`) close within `6` months of Checkpoint `0C` shipping, pause commercial packaging and focus on OSS adoption or pivot buyer wedge.
2. **Willingness-to-pay gate:** If average pilot renewal ACV falls below `$15k/yr`, replace enterprise SLA sales with low-touch `SRX-TEAM` self-serve licensing (`$499/mo` or `$399/mo` annual).
3. **Support-load gate:** If any single pilot exceeds `6` hrs/week after onboarding, tighten scope boundaries or raise Sovereign Air-Gap floor price before signing Customer `#4`.

### 6. Post-Pilot Horizon (Uncommitted Until Revenue Triggers)

These capabilities stay deferred until paid contracts justify dedicated engineering and legal cost:

* **Bounded Hardened Catalog (`ADD-CATALOG v1`, `H2`):** Deferred until `>= $2M` ARR and `>= 2` dedicated supply-chain FTEs. Cap at `<= 15` permissive-licensed (`MIT`/`Apache-2.0`/`BSD`/`ISC`) pure-Rust/`WASI` or hermetic `MCP` packages with automated weekly rebuilds (`<= 72h` `CVSS >= 9.0` best-effort) and capability-diff alerts into `srx-advisory.db`. Exclude third-party upstream `MCP` IP indemnity in EULA. Full `50–100+` daily `WASI 0.3` rebuilds (`ADD-CATALOG v2`) live in `H3` ([Enterprise Architecture](./enterprise.md)).
* **Vanta/Drata Integration & Channels (`H2–H3`):** Keep `H1` at static `SOC 2` `DSSE`/`OSCAL` file exports. Ship metadata-only Vanta/Drata CI uploads in `H2` (official marketplace listing at `>= 10` mutual logos + `SOC 2 Type II`). Delegate MSSP/SI (`H3`) and cyber-insurance underwriting (`H4–H5`) to [Enterprise Architecture](./enterprise.md).
* **Persistent HA Control Plane (`srx-control serve`):** Triggered by `>= 100`-seat paid demand needing `2-of-3` approval quorums, SSO/SCIM, or real-time LAN/VPN revocation.
* **Remote Blind-Holdout Oracle Pools (`srx-oracle-runner`):** Deferred until Checkpoint `0F` and paid demand justify isolated VPC runner infrastructure (macOS/Windows endpoints remain `EgressEnforcement::BestEffort`).
* **Automated Offline Entitlements:** Deferred until Customer `#26+` (`> $1M` ARR); future design must never halt `srxd`, active policy rules, freeze commands, or audit writes.
* **Year-2+ FIPS 140-3 Build Profile:** Deferred until a paid enterprise funds `aws-lc-rs/fips` or OS-native FIPS provider integration and updates `deny.toml` and `crates/srx-verify/src/sbom.rs`.

### 7. Governance, Trademark, Legal, and Web Surface Boundary

* **Sole `Apache-2.0` Trinity + Enterprise MSA Value:** All three Trinity OSS repositories use `Apache-2.0` and `DCO` 1.1 sign-off (zero CLA barrier, per [ADR-0019](../adr/0019-licensing.md)). `Tantrh/shulni` adds `Apache-2.0 WITH LLVM-exception` on `crates/sn-base` so user-compiled binaries carry zero `NOTICE` redistribution duty. Commercial MSAs differentiate on indemnity, warranty, SLA, notarized releases, and escrow inside `Tantrh/sharbh-enterprise`.
* **Brand Protection:** Publish [TRADEMARKS.md](../TRADEMARKS.md) reserving `Sharbh`, `Shulni`, and `Prangri` marks for official signed distributions so modified forks use distinct names. Treat `srx`, `sn`, and `pn` as technical prefixes pending trademark clearance (`OQ-S3`).
* **Pre-Pilot `#1` Signing Checklist (Gated on First Pilot Letter of Intent):** Do not block `0.0.1` engineering on pre-revenue filings. Trigger these steps once Pilot `#1` signs a Letter of Intent (`LOI`):
  * Incorporate operating entity (`EIN`, bank account, `D-U-N-S`) and execute founder IP assignment (preserving `Apache-2.0` grant on OSS crates).
  * Obtain Apple Developer ID certificates (`notarytool`, `$99/yr`), Windows HSM Authenticode (`$300–$600/yr`), dedicated HSM/KMS release keys, and immutable object storage.
  * Purchase `$2M+` Tech E&O and Cyber Liability certificate of insurance (`COI`) and set up reproducible source escrow for `srx-control`.
  * Complete legal counsel review for US export classification (`ECCN 5D002`), trademark registration (Class 9 / Class 42), and the four-document legal kit (Mutual NDA, `90-day` Pilot SOW, Self-Hosted MSA/SLA, Zero-Data-Access Security Addendum).
* **Web Surface Isolation:** The six public/opt-in origins stay isolated as defined in [Web Platform](./portal.md) and [Dedicated Platforms](./platforms.md) (`sharbh.dev` keeps `0 B` JS, zero cookies, `form-action 'none'`, and zero pre-GA checkout CTAs). Post-GA `SRX-TEAM` MoR checkout links and stateless CI pull-token mirror endpoints live on a separate commercial domain outside those six public domains. Private commercial mirrors and paid `srx-advisory.db` feeds live on that separate commercial origin.
* **Community Merchandise Boundary (`sharbh.shop`):** Phase 1 community merchandise runs off-`eTLD+1` on `sharbh.shop` (`Interop` MoR) per [shop.md](./shop.md). Sales open only after a signed binary release ships and piggyback on the Pilot `#1` incorporated entity with a target `25%–35%` gross margin. Phase 1 offers strictly `Sharbh` goods to stay aligned with Section 8 (`M4` gate for `Shulni` and `Prangri`).

### 8. Trinity Commercial Scope: Shulni and Prangri (Act-2 Gated R&D)

Under the 90/10 priority rule ([Venture Readiness](./venture.md)), Act-1 `Sharbh` receives `90%` of focus. `Shulni` (`Tantrh/shulni`) and `Prangri` (`Tantrh/prangri`) form the Act-2 R&D wing (`10%` Sharbh Labs budget) with zero Cargo edges from Track A (`K-INV-15`).

* **Stop-loss gating:** Zero paid SKUs, zero SLAs, and zero paid marketing start before proof gates record a `Measured` pass (`M4`, `G0`, `G2`, and `G14` per [ADR-0009](../adr/0009-shulini.md)).
* **Zero-royalty open core:** Both repositories stay `Apache-2.0` with `DCO` sign-off and zero entitlement code. `Shulni` `crates/sn-base` adds `Apache-2.0 WITH LLVM-exception`. Compiled `.sn` binaries and deployed `Prangri` devices carry zero royalties.
* **Prangri desktop guard:** `Prangri` stays Shulni-exclusive under `ADR-0003`. Desktop `srx-gui` activates only if `P-12` records a `gpui` Hard Fail.
* **Act-2 Enterprise add-ons (`Tantrh/sharbh-enterprise`, `Target Model`):**

| Wing | Post-Gate SKU | Price (`Target Model`) | Gate | Primary Deliverables |
| :--- | :--- | :--- | :--- | :--- |
| **`Shulni`** | Qualified `srx-sn` Toolchain LTS | `+$15k–$40k/yr` add-on (`$25k–$60k/yr` standalone) | `M4` (`G0`/`G2`/`G14`) | Signed reproducible compiler, SBOM, `SLSA`, `CVSS >= 7.0` SLA. |
| **`Shulni`** | Safety & Air-Gap Qualification | `$75k–$150k+/yr` | `G2` + `G5` + `G8` | Signed `DSSE` contract and stack-bound packs, escrow, indemnity. |
| **`Prangri`** | Embedded & Kiosk `srx-sbc` LTS | `+$20k–$50k/yr` add-on (`$35k–$75k/yr` standalone) | `G14` (`512 MiB`) | Signed KMS/DRM bundles, SBOM, `SLSA`, zero per-unit royalties. |
| **`Prangri`** | Regulated HMI Compliance Tier | `$100k+/yr` floor | `G14` + `M4` | Signed `DSSE` `20`-gate packs (`WCAG`/`CVD`, Safety Capsule, CSP). |

Funded board, target, or display sponsorships (`$50k–$150k+`) merge upstream under `Apache-2.0`. Pre-`M4` accepts only passive `< $3k` hardware or bench grants; post-`M2` and `M4` `Measured` pass, non-dilutive OEM/silicon target sponsorships sit in a ring-fenced `Sharbh Labs` ledger paying dedicated Act-2 contractors and hardware benches (`<= 10%` founder hours, zero private forks, zero `K-INV-15` Cargo edges). Read the full frameworks and TRIZ analyses in [Shulni Business Model](https://github.com/Tantrh/shulni/blob/main/design/business.md) and [Prangri Business Model](https://github.com/Tantrh/prangri/blob/main/design/business.md).

---

## Strategic Analysis

### SWOT Analysis

Technical architecture SWOT lives in [Concept Brief](./sharbh.md). This table covers commercial, supply-chain, and procurement factors.

| Quadrant | Evidence-Backed Commercial Assessment |
| :--- | :--- |
| **Strengths** | Low infra-only COGS (`self-hosted` delivery); zero `BYOK` token markup aligns with FinOps; sole `Apache-2.0` core gives exit continuity, explicit patent grant, and zero vendor-imposed expiry. |
| **Weaknesses** | Pre-revenue (`0.0.1`) with zero `ADEMark` runs or paid logos; single Lead Maintainer bus factor; no commercial Apple/Windows signing certs yet. |
| **Opportunities** | Enterprise demand to contain cloud-indexed coding agents; audit demand (`SOC 2`, `ISO 42001`, `EU AI Act`) for signed agent logs; AWS committed-spend Private Offers. |
| **Threats** | Incumbent IDEs bundling free compliance dashboards; hyperscalers forking `Apache-2.0` `srxd`; `12–18` month regulated procurement cycles; CVE spikes straining solo support capacity. |

* **SO:** Market zero-custody, zero-token-tax, `Apache-2.0`-continuity guarantees to regulated teams.
* **WO:** Use Phase-1 Zero-Infra CI `srx-control`, `90-day` fixed-scope pilots, and `TRADEMARKS.md` to clear buyer risk quickly.
* **ST:** Focus the moat on notarized bundles, SLA CVE turnaround, triaged VEX, compliance crosswalks, and indemnity.
* **WT:** Cap concurrent pilots at `3`, cap LTS to `1` headless branch before `v1.0.0`, and defer HA/DRM/FIPS until funded.

### Competitive Positioning and TCO

Unverified rival commercial enterprise pricing is marked `Undisclosed` ([P-06](../principles/empiricism.md)).

| Platform | Commercial Pricing Shape | Token Markup | Hosting / Custody | Air-Gap Support | Audit / Policy Proof | Exit Path |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Sharbh Enterprise** (`Target Model`) | Platform Base + Seat Bands (`$25k–$100k+` base) | `0%` on `BYOK`/local | Self-hosted VPC / enclave | Full (signed archives) | `Cedar`+`cvc5`, `DSSE` chain | Keep `Apache-2.0` `srxd` with zero vendor expiry |
| **Cursor Enterprise** | Per-seat tiers (`Undisclosed`) | Cloud plans (`Undisclosed`) | Cloud index and relay | No full air-gap | Proprietary dashboard | Closed fork |
| **Claude Code Enterprise** | API / seat tiers (`Undisclosed`) | Model-vendor API | Anthropic cloud API | No offline frontier model | Vendor API logs | Closed CLI / API |
| **Codex / OpenAI Enterprise** | API / seat tiers (`Undisclosed`) | Model-vendor API | OpenAI cloud API | No offline frontier model | Vendor API logs | OSS CLI, cloud API |
| **DIY `Apache-2.0` Sharbh** | `$0` + internal staff hours | `0%` | Self-managed | Full (manual build/sign) | Self-authored rules | Full ownership; no SLA/indemnity |

### Jobs-to-be-Done, Personas, and Switching Costs

Developer personas live in [Concept Brief](./sharbh.md) and [GTM Strategy](./gtm.md). These four personas own commercial budget.

| Persona | Primary Job (JTBD) | Friction | Approval Gate | Commercial Wedge |
| :--- | :--- | :--- | :--- | :--- |
| **CISO / Security Architect** | Approve coding agents without secret leaks or prompt injection. | Opaque cloud agents, unsigned builds, no policy proof. | AppSec review of new servers; CVE liability. | Zero-Infra CI validator, `Cedar`+`cvc5`, signed `OrgMdm`, triaged VEX. |
| **VP Engineering** | Scale agent output without surprise token bills or editor migration. | Per-token markups, vendor lock-in, shell wrapper churn. | Developer pushback on editor changes. | Wraps current CLIs; predictable seat bands with `0%` `BYOK` markup. |
| **Compliance Officer** | Prove who approved which AI change under which policy version. | Manual screenshots, mutable local logs. | Auditor acceptance of evidence format. | `DSSE` hash-chained archives mapped to `SOC 2` controls. |
| **Procurement / FinOps** | Sign predictable low-risk contracts with clean exit terms. | Unincorporated vendors, variable token bills, lock-in. | COI, vendor review, security questionnaire. | Zero-Data-Access Addendum, COI, escrow, AWS Private Offer, `Apache-2.0` exit. |

### Go-to-Market (GTM) Strategy

Full acquisition channels, PLG flywheel, and `16`-track displacement matrix live in [GTM Strategy](./gtm.md). Commercial sequencing binds to [Release Roadmap](./roadmap.md):

| Stage | Gate | Commercial Deliverable | Channel |
| :--- | :--- | :--- | :--- |
| **Phase 0** | `0.0.x` (`0C` + `ADR-0014` seams) | Headless CLI/TUI, sandbox, `Cedar`, `ByoProxyInjected`, `srx audit report` | Free `Apache-2.0` install |
| **Phase 1** | CLI Pilot Track (`0C`) | `3–5` Design Partner pilots (`$15k–$50k`), Zero-Infra CI `srx-control`, signed bundles | Direct ACH/wire PO |
| **Phase 1.5** | `v0.1.x` LTS | Regulated VPC annual subscriptions (`FinTech`, `HealthTech`, SaaS) | AWS Contract-Only Private Offer (`~3%` fee) |
| **Phase 2** | `v0.2.0–v0.4.0` + Revenue | Optional HA Control Plane, remote oracle pools, Year-2+ FIPS | AWS Private Offer + direct PO / resellers |

Use the phrase **"Self-Hosted / Customer-VPC Deployment"** instead of `"BYOC"` in buyer material because Enterprise operates zero vendor control-plane tethers.

### Nine TRIZ Contradictions and Unified Ideal Final Result

| # | Contradiction | Pattern | Resolution | Trade-Off |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Sole `Apache-2.0` core vs. paid moat | Extraction | Keep raw feeds open; sell notarization, SLA, triaged VEX, crosswalks, indemnity, escrow. | Continuous curation and HSM discipline. |
| 2 | Offline air-gap vs. seat accuracy | Inversion | Annual PO reconciliation for `#1–#25`; defer offline attestation DRM to `#26+`. | Trust-based reconciliation pre-`$1M` ARR. |
| 3 | `0%` `BYOK` markup vs. agent output | Segmentation | Unlimited local agents; scale Base bands by `Isolated Security Enclaves`. | Clear enclave boundary contract rules. |
| 4 | Solo team vs. enterprise trust | Intermediary | AWS Private Offers, COI, escrow, `Apache-2.0` exit proof; defer FIPS to Year 2+. | `~3%` marketplace fee. |
| 5 | Zero SaaS vs. fast team setup | Self-Service | Zero-Infra CI `srx-control` runs in existing Git/CI in `<15` minutes. | Sync-interval MDM latency (`15m–24h+`). |
| 6 | Guest wrapper vs. ADE sovereignty | Inversion | Host rival CLIs as untrusted guests inside `0C`; surface local benchmarks. | Guest-CLI compatibility maintenance. |
| 7 | Solo founder vs. Chainguard-for-MCP | Preliminary Action | Ship `Cedar`/digest packs as data in `H1`; gate `<= 15` permissive rebuilds to `H2` (`>= 2` FTEs). | No `H1` binary patch SLA on third-party MCPs. |
| 8 | `SRX-TEAM` cashflow vs. `0 B` JS / no DRM | Intermediary + Extraction | Post-GA MoR link on disjoint origin; CI pull-token edge entitlement; zero `srxd` lockouts. | `5%–7%` MoR fee; CI-action soft-cap only. |
| 9 | Honest FinOps ROI vs. `P-06` / zero telemetry | Inversion | Local `srx audit roi` emits signed 3-bucket receipt from `srx-audit.db` instead of hype claims. | Excludes hardware/power unless supplied. |

**Ideal Final Result (`IFR`):** The `Apache-2.0` runtime spreads bottom-up as a local kernel that contains existing coding agents, attaches open `V-INV-21` `in-toto`/`DSSE` PR receipts, and computes local FinOps savings receipts (`srx audit roi`) directly from `srx-audit.db`. Teams graduate in `H2` to `SRX-TEAM` via an external MoR pull-token edge (`0` `srxd` DRM), while enterprises buy notarized releases, `MCP` `Cedar`/digest packs (`H1`) and gated `ADD-CATALOG` rebuilds (`H2–H3`), compliance crosswalks, and SLA accountability with zero custody and zero `BYOK` token tax.

---

## Risks and Mitigations

### STRIDE Threat Model

Local `srxd` threats live in [Concept Brief](./sharbh.md). Gateway threats live in [Dedicated Platforms](./platforms.md). This table covers commercial distribution and control-plane risks.

| Category | Commercial Threat | Controls | Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- | :--- |
| **Spoofing** | Rogue fork poses as Sharbh Enterprise; fake update archive. | `TRADEMARKS.md`, `srx-mirror` | Registered marks; pinned `TUF` + `DSSE v1 PAE Ed25519` root chain. | Compromised customer root setup. |
| **Tampering** | Compromised release CI poisons `.tar.zst` or `srx-advisory.db`. | HSM/KMS, reproducible builds | Offline HSM release key separate from SSH keys; SBOM + `SLSA` proof; anti-rollback epochs. | Build toolchain zero-day. |
| **Repudiation** | Admin alters `OrgMdm` policy without audit record. | Git signing, `srx-audit.db` | Protected org approval key outside CI; active policy digests logged per decision. | Colluding org approvers. |
| **Information Disclosure** | Support bundle leaks secrets or source code. | Allowlist diagnostic bundle | Emit only numeric counters, enum codes, and digests by default (no free-form text). | User-approved opt-in logs. |
| **Denial of Service** | Compromised PR job signs bad policy or maxes `policy_epoch`. | Split CI validation vs. signing | CI runners hold zero signing keys; protected key signs approved artifacts. | Stale policy during key rotation. |
| **Elevation of Privilege** | Commercial license bug locks out safety controls. | Zero-entitlement `Apache-2.0` wall | No license code in `Apache-2.0` crates; future Phase-2 expiry never halts `srxd` or freeze orders. | None in Phase 1 (PO-only). |

### Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection Gate | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Design Partner consulting trap** | High | High | Stalls roadmap | Weekly hours (`>4` hrs/week) | Cap scope in `90-day` SOW; decline bespoke work. |
| **Solo-maintainer overload** | Critical | High | Missed SLA | Slip `>4` weeks; CVE lag | Max `3` active pilots; `1` headless LTS branch pre-`v1.0.0`. |
| **Release signing key compromise** | Critical | Low | All update mirrors | Transparency alerts | Revoke intermediate key via pinned root; rotate keys. |
| **Air-gap support burden** | High | Medium | `>6` hrs/week/pilot | Ticket hours metric | Require allowlist diag bundle first; `$100k+` SCIF floor. |
| **Community open-core backlash** | High | Medium | Lost adoption | Issue/social signal | Enforce Zero-Entitlement-Code-in-Apache-2.0 CI audit + Permanence Pledge. |
| **`SRX-TEAM` support flood / cannibalization** | High | Medium | Stalls GA / erodes `SRX-ENT` floor | `>0.5 hrs/mo/org` or `>5%/mo` churn | Gate to `H2`; `$499/mo` (`$399/mo` annual) floor, async-only, `20`-principal CI soft-warn. |
| **Third-party `MCP` license / IP exposure** | High | Medium | Uninsured indemnity claim | SPDX gate (`MIT`/`Apache-2.0`/`BSD`/`ISC`) | Zero 3P rebuilds in `H1`; exclude upstream 3P `MCP` IP indemnity in `H2` EULA. |

---

## Alternatives Considered

### Alternative A: Venture-Scale Hypergrowth (`$50M–$100M+` ARR)

* **Pros:** Larger budget for sales, compliance staff, and hosted cloud ops.
* **Cons:** Forces dilution and pressure to monetize telemetry, tokens, or open-core locks.
* **Reason for Rejection:** Conflicts with a lean bootstrapped, high-margin software company during `Regime 1` (`$0–$20M`). Optional `Regime 2` (`$20M–$200M` ARR) scale-up is gated separately in [Enterprise Architecture](./enterprise.md).

### Alternative B: Open-Core Runtime Split

* **Pros:** Direct code feature wall inside the workspace.
* **Cons:** Violates [P-01](../principles/cleanroom.md), splits community trust, and increases fork incentives.
* **Reason for Rejection:** Weakens bottom-up developer adoption and complicates `cargo deny` audits.

### Alternative C: Sole `Apache-2.0` Studio With Zero Commercial Product

* **Pros:** Zero private repository or commercial licensing overhead.
* **Cons:** Relies on sponsorships and custom consulting without recurring product revenue.
* **Reason for Rejection:** Does not build repeatable software revenue needed for `$1M–$20M` ARR targets.

### Alternative D: Day-1 Hosted Multi-Tenant SaaS Control Plane and Cloud MicroVMs

* **Pros:** Lower setup friction for non-air-gapped teams.
* **Cons:** Adds 24/7 SRE on-call, `SOC 2` cloud-ops cost, subprocessor DPA liability, and cryptomining abuse risk.
* **Reason for Rejection:** Erodes bootstrapped margins and fails zero-custody buyer rules during `H1–H3`. (Optional post-GA `Sharbh Gateway` stays separate under [ADR-0014](../adr/0014-platforms.md); optional `H4` metadata-only `DEP-CLOUD` is gated in [Enterprise Architecture](./enterprise.md).)

### Alternative E: Mandatory Token Markup and Forced Inference Proxy

* **Pros:** Scales automatically with raw LLM call volume.
* **Cons:** Compresses margins against model vendors, rewards prompt bloat, and breaks `AirgapLocal`.
* **Reason for Rejection:** Violates [P-08](../principles/offline.md) and [P-10](../principles/tokens.md).

### Alternative F: Seat-Only Pricing and Hard Runtime Lockouts

* **Pros:** Simple price sheet and strict technical enforcement.
* **Cons:** Under-prices small high-assurance teams; hard lockouts break air-gapped safety controls during incidents.
* **Reason for Rejection:** Violates [P-08](../principles/offline.md) and incident-safety requirements.

### Alternative G: Year-1 Custom NIST CMVP FIPS 140-3 Validation and `FedRAMP`

* **Pros:** Opens federal contracts earlier.
* **Cons:** Costs `$150k–$400k+` and `18–36` months; clashes with `deny.toml`, [ADR-0010](../adr/0010-pqc.md), and `BLAKE3` hashes.
* **Reason for Rejection:** Unviable for Year-1 bootstrapped economics. Defer upstream CMVP-provider builds until funded in Year 2+.

### Alternative H: Day-1 Multi-Cloud Self-Hosted / Customer-VPC Marketplace Metering

* **Pros:** Broad coverage across AWS, Azure, and GCP.
* **Cons:** Runtime `MeterUsage` calls break air-gap rules; three listings add heavy overhead before buyer pull.
* **Reason for Rejection:** Close Pilots `#1–#3` on direct PO, add AWS Contract-Only Private Offers next, and defer Azure/GCP until demanded.

### Alternative I: `Apache-2.0` / Inbound Patent Grant for OSS Core

* **Pros:** Grants explicit inbound patents from external contributors, simplifying full-codebase commercial indemnity.
* **Cons:** Requires amending [P-01](../principles/cleanroom.md), `LICENSE`, and `AGENTS.md` (completed via [ADR-0019](../adr/0019-licensing.md)).
* **Status:** Adopted sole `Apache-2.0` via [ADR-0019](../adr/0019-licensing.md); commercial boundary accepted via [ADR-0020](../adr/0020-commercial.md).

### Alternative J: GitOps + S3 Object-Lock + DuckDB Instead of Persistent HA Server

* **Pros:** Eliminates PostgreSQL ops and scales object queries cheaply.
* **Cons:** Lacks sub-second quorum workflows, SSO/SCIM admin UI, and real-time revocation.
* **Reason for Rejection:** Actually **adopted for Phase 1** (stateless Git/CI -> S3/SIEM); persistent `srx-control serve` stays deferred to the Post-Pilot Horizon.

---

## Non-Functional Requirements

* **Zero Custody (Enterprise):** Zero customer source code, bearer keys, prompts, or telemetry leave customer VPC or air-gap infrastructure.
* **Zero Entitlement Code in `Apache-2.0`:** CI audits check all `44` workspace crates and `16` excluded first-party crates for zero license, telemetry, or expiry code. (`Tantrh/gateway` quota logic stays in its sibling repo.)
* **Supply-Chain Integrity:** Separate offline HSM/KMS release keys from personal SSH commit keys. Verify offline archives with [ADR-0014](../adr/0014-platforms.md) `TUF` and `DSSE v1 PAE Ed25519` chains plus anti-rollback epoch counters.
* **Phase-1 CI Runtime:** Stateless `cvc5` policy validation finishes in under `15` minutes inside existing customer CI.
* **Local Runtime Impact:** Local `srxd` stays `<50 MB` idle RSS with zero entitlement overhead.
* **Diagnostic Safety:** Default air-gap support bundles emit only allowlisted counters, enum codes, version flags, and SHA-256 digests.
* **Atomic Bundle Updates:** Stage and verify offline archives before swap. Failed checks preserve the prior valid bundle and record drift.

---

## Follow-Up Workstreams

Execution stays split across dedicated docs and PRs to preserve single-source boundaries:

1. **Cross-Doc Ownership Sync (Landed):** Synced [GTM Strategy](./gtm.md) (`Apache-2.0`, `ADR-0019`, `ADR-0020`), [Dedicated Platforms](./platforms.md) §1, [Concept Brief](./sharbh.md) TCO row, `design/venture.md`, and [Release Roadmap](./roadmap.md) (`21 + 8 + 5 + 10`).
2. **Standalone `Apache-2.0` Security Fix (`srx-kernel`, `srx-proto-sys`, Landed):** Enforced `P-02` tighten-only `OrgMdm` precedence, POSIX `uid == 0` / mode `0o022` checks, and Windows `SYSTEM`/`Administrators` owner SID plus DACL checks.
3. **Lightweight `ADR-0014` Seams (Landed):** Shipped `AuditExporter` (7-table hash checks in `srx-store`), `CMD_AUDIT_EXPORT` (`0x0076`), `CMD_DIAG_BUNDLE` (`0x0077`), `DaemonStatus` digests, and `V-INV-21` DSSE export. Added `srx policy keygen`, `srx policy import`, `PricingRateCardV1`, `SpendLeaseV1`, `ServeFinOps`, and `V-INV-21` PR provenance (`srx audit pr-receipt` and `srx verify pr-receipt`). Added `SEAM-04` FinOps ROI receipts (`srx audit roi --cost-center`), `srx audit verify-bundle` (`audit-export/v1` and `audit-roi/v1`), and `srx audit report --via-daemon`. CI gates `9/9` public seams via `cargo xtask enterprise readiness --skip-drill --json`. Verified by `crates/srx/tests/enterprise_cli.rs` (`21/21`), `crates/srxd/tests/enterprise_e2e.rs` (`15/15`), and `crates/srx-llm/tests/pricing_cli.rs` (`2/2`).
4. **Governance, Brand, ADR, and CI Gate (Landed):** Published [TRADEMARKS.md](../TRADEMARKS.md), linked `business.md` from [Governance](../GOVERNANCE.md), and accepted [ADR-0020](../adr/0020-commercial.md). Added `check_zero_entitlement_boundary` in `cargo xtask validate` and sibling `shulni`/`prangri` `gates check`.
5. **Private Repository (`Tantrh/sharbh-enterprise`):** Create `srx-control` (stateless CI validator) and `srx-mirror` (commercial `srx-advisory.db` and air-gap bundle builder) only after Pilot `#1` LOI triggers the Pre-Pilot `#1` Signing Checklist.
6. **Optional Post-GA Work:** Evaluate `Sharbh Gateway` P&L/ops ([ADR-0014](../adr/0014-platforms.md)), Phase-2 HA server, remote oracle pools (`srx-oracle`), offline entitlements (`#26+`), and Year-2+ FIPS (`aws-lc-rs/fips` + `deny.toml` + `sbom.rs` exception) strictly behind revenue triggers.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Model |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar authorization underpins verifiable `OrgMdm` policy bundles and `cvc5` enterprise compliance proofs. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL capability isolation anchors Sharbh's zero-custody containment wedge for regulated enterprise teams. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Saltzer and Schroeder fail-safe defaults ground tighten-only `OrgMdm` precedence and air-gap safety. |

<!-- Provenance: Resolved 5-stage EGM Goldfish review (26 applied, 1 declined C-27) plus 3-way adversarial commercial upgrade audit (egm-design, egm-zoom-out, egm-inventive-catalyst, 2026-12-24) -->
