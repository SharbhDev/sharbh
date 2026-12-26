# Radius

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [radius-project/radius](https://github.com/radius-project/radius) *(`radapp.io`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` and `THIRD-PARTY-NOTICES.txt` verified)
* **Language / Stack:** **Go + TypeScript/Bicep** CNCF portable application platform (`cmd/`, `pkg/`, `internal/`, `bicep-tools/`, `typespec/`, `swagger/`, `deploy/`, `grafana/`, `docs/`, `eng/`, `hack/`, `test/`, `.radius/`, `.mcp.json`, `AGENTS.md`, `GOVERNANCE.md`, `SECURITY.md`, `security-insights.yml`, `THIRD-PARTY-NOTICES.txt`, `bicepconfig.json`, `versions.yaml`, `cliff.toml`, `go.mod`, `go.sum`, `package.json`, `pnpm-lock.yaml`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Radius** (`radius-project/radius`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `radius-project/radius` | SPDX `Apache-2.0` | release `v0.63.0` | stars `1,677` | pushed `2026-12-26` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `rad` Go CLI (`cmd/`, `pkg/`) initializes environments, deploys Bicep recipes, and inspects app graphs. |
| **TUI** | Partial | Interactive CLI setup prompts and structured deployment status output. |
| **Desktop GUI** | None | No bundled desktop UI inside the repo. |
| **IDE** | Partial | Ships `.vscode/`, `.mcp.json`, `AGENTS.md`, and `bicepconfig.json` tooling assets. |
| **Web** | Partial | Ships `grafana/` dashboards and documentation hosted at `radapp.io`. |
| **Mobile** | None | Developer/platform cloud application CLI and control plane only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,677` stars, `150` forks, and `316` open issues on `radius-project/radius` (`main` branch).
* **Verified release cadence:** `v0.63.0` (`2026-12-05`), `v0.63.0-rc.3` (`2026-12-04`, pre-release), `v0.62.0` (`2026-10-27`), and `v0.62.0-rc.6` (`2026-10-27`, pre-release), pushed `2026-12-26`.
* **Exemplary security & AI metadata:** Root includes `SECURITY.md`, `security-insights.yml`, `GOVERNANCE.md`, `THIRD-PARTY-NOTICES.txt`, `.mcp.json`, and `AGENTS.md`.
* **API specification hygiene:** Tracks `typespec/`, `swagger/`, `bicep-tools/`, and `versions.yaml`.

---

## Core Concepts and Technical Mechanisms

* **Application graph model (`cmd/`, `pkg/`, `internal/`):** Connects application containers, databases, queues, and secrets as typed portable relationships rather than raw Kubernetes YAML.
* **Environment Recipes (`bicep-tools/`, `bicepconfig.json`):** Separates developer app definitions from operator-owned Bicep/Terraform infrastructure recipes cleanly.
* **API-first contracts (`typespec/`, `swagger/`):** Generates validated control-plane schemas deterministically using TypeSpec and OpenAPI specs.
* **Agent-native repo assets (`.mcp.json`, `AGENTS.md`):** Exposes structured MCP and assistant conventions directly beside source code.
* **OpenSSF security metadata (`SECURITY.md`, `security-insights.yml`):** Publishes formal project security governance and vulnerability reporting contacts.
* **License transparency (`THIRD-PARTY-NOTICES.txt`, `LICENSE`):** Documents transitive Go and JS attributions explicitly under **`Apache-2.0`**.
* **Cluster deployment packs (`deploy/`, `.radius/`):** Packages control-plane installation charts and workspace defaults reproducibly.
* **Observability dashboards (`grafana/`):** Exports operational control-plane metrics and app-graph health views cleanly.
* **Release automation (`cliff.toml`, `.goreleaser.yaml`, `versions.yaml`):** Produces cross-platform `rad` binaries and RC tags consistently every ~5–6 weeks.
* **Multi-layer test suites (`test/`, `eng/`, `hack/`):** Exercises Bicep compilation, recipe execution, and cloud resource provisioning continuously.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer loops free of cloud control-plane servers, and invokes **`Apache-2.0`** `Radius` strictly out-of-process via `rad` with vaulted provider credentials (`ADR-0008`).

```mermaid
flowchart LR
    Dev["Developer / Sharbh (rad CLI)"] --> App["Bicep App Definition (.radius/)"]
    App --> CP["Radius Control Plane (v0.63.0, Apache-2.0)"]
    Rec["Operator Recipes (Bicep / Terraform)"] --> CP
    CP --> Cloud["K8s / Azure / AWS Resources"]
    Vault["srx-vault (Provider Creds)"] --> CP
```

---

## Release Notes and Feature Evolution

* **`v0.63.0` (`2026-12-05`, pushed `2026-12-26`, `1,677` stars, `Apache-2.0`):** Latest minor release following `v0.63.0-rc.3` (`2026-12-04`) and `v0.62.0` (`2026-10-27`).
* **Consistent RC gating:** Ships release candidates before each stable monthly/bimonthly cut across `150` forks.
* **Growing backlog (`316` open issues):** Reflects expanding multi-cloud recipe scope ahead of `v1.0`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `.radius/` workspace config, `bicepconfig.json`, `versions.yaml`, `deploy/` Helm manifests, and `.mcp.json`.
* **Security scope:** Store cloud provider credentials strictly inside `srx-vault`, audit operator Recipes (Bicep/Terraform modules) before deployment, and restrict `rad` environment access via least-privilege RBAC.
* **Keybindings:** Standard CLI prompts and `.vscode/` editor extensions.

---

## Developer Workflow Analysis

1. **Audit recipe sources:** Pin immutable Git or OCI digests for Bicep/Terraform infrastructure Recipes before running `rad deploy`.
2. **Vault cloud credentials:** Supply Azure/AWS/K8s credentials through `srx-vault` instead of workstation env exports.
3. **Preview app graph:** Validate generated resource connections and parameters inside `.radius/` before applying.
4. **Archive deploy receipts:** Record deployed app digests and recipe versions inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,677` stars, `150` forks, and `316` open issues on `radius-project/radius` (`Apache-2.0`).
* **Control-plane idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Recipe deployment latency:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY.md`, `security-insights.yml`, and NVD for current CVEs (no CVEs invented).
* **Recipe supply-chain risk:** Unpinned Bicep or Terraform Recipes execute arbitrary infrastructure code with cloud-provider credentials during deployments.
* **Pre-1.0 schema drift:** Active `v0.63.x` development and `316` open issues require careful version pinning across `versions.yaml`.
* **Polyglot repo surface:** Mixing Go, TypeScript (`pnpm-lock.yaml`), Python version pins (`.python-version`), and Terraform/Bicep increases build/CVE surface.

---

## Architectural Trade-offs and Limitations

* **Portable app-graph abstraction vs. ecosystem overlap:** Clarifies developer-operator handoffs nicely, yet competes directly with `KubeVela`, `Crossplane`, `Kratix`, and `Score`.
* **Bicep-centered authoring vs. YAML/HCL norms:** Strong fit for Azure/Bicep teams, though adds learning friction for pure Terraform or Helm shops.
* **External `Interop` vs. embedded control plane:** Sharbh keeps `Radius` out-of-process behind `rad` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| CNCF **`Apache-2.0`** platform (`SECURITY.md`, `security-insights.yml`). | Pre-1.0 (`v0.63.0`) with `316` open issues and polyglot stack. |
| Clear app-graph + Recipe split, `typespec/`, `.mcp.json`. | Bicep authoring limits appeal outside Azure/Microsoft circles. |

| Opportunities | Threats |
| :--- | :--- |
| Bridges developer app specs and platform IaC cleanly. | `KubeVela`, `Crossplane`, and `Kratix` compete for IDP adoption. |
| Early `.mcp.json` and `AGENTS.md` boost AI workflow fit. | Multi-cloud recipe parity lags native Terraform modules. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Radius` as an optional cloud-app **`Interop`** target via `rad` while auditing Recipes and vaulting provider creds (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Radius (`v0.63.0`) | Kratix (`latest`) | KubeVela (`v1.12.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go + TS/Bicep | Go (K8s operator) | Go (OAM controller) | Pure Rust (`srx-verify`) |
| Primary focus | App graph + Recipes | Platform `Promise` CRDs | OAM app delivery | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams manage control-plane cluster compute and cloud resources provisioned by Recipes.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants reusable, compliant Bicep/Terraform Recipes enforcing org defaults behind simple app declarations.
* **SRE / operator:** Wants explicit `SECURITY.md` transparency, `grafana/` dashboards, and centralized cloud-resource governance.
* **Developer:** Wants portable app declarations running consistently across local, dev, and cloud environments without authoring raw IaC.
* **Switching costs and lock-in:** Moderate — app definitions written in Bicep require translation if migrating to OAM (`KubeVela`) or Helm.

---

## STRIDE Threat Model

| Category | Risk in Radius (`v0.63.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue MCP or cloud endpoint impersonates CP | Pin TLS endpoints and verify `.mcp.json` allowlists |
| **Tampering** | Unpinned Bicep/Terraform Recipe altered | Pin immutable Git/OCI digests in `srx-verify` |
| **Repudiation** | Unrecorded `rad deploy` parameter override | Track `.radius/` specs and logs in Git |
| **Information Disclosure** | Cloud creds leaked in env or recipe outputs | Inject secrets strictly via `srx-vault` |
| **Denial of Service** | Unbounded recipe loop creates costly resources | Require cost preview and manual approval gates |
| **Elevation of Privilege** | Recipe runs Terraform with cluster-admin IAM | Scope provider IAM roles strictly per environment |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unpinned Recipe pulls malicious module | Critical | Low | Cloud account takeover | Digest/PR review gate | Revoke IAM creds and pin verified commit |
| Pre-1.0 schema break on `v0.63.x` bump | Medium | Medium | Deploy failure | CI schema check | Pin `versions.yaml` to validated release |
| Cloud credential leak in recipe state | High | Medium | Cred compromise | Secret scan (`srx-verify`) | Rotate creds and move state to encrypted backend |
| Recipe drifts from live cloud resource | Medium | High | Rollout failure | Reconciliation diff | Re-apply reviewed Recipe via `rad` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Platform and app-delivery teams standardizing multi-cloud app graphs across Kubernetes and Azure/AWS. |
| **Positioning & Messaging** | Markets "A cloud-native, portable application platform" (`radapp.io`). |
| **Distribution & Acquisition Channels** | Distributed via `radius-project/radius` (`1,677` stars), `rad` CLI, and CNCF community channels. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Quick local `rad` trial and `.vscode/` authoring flow hook developers into platform Recipes. |
| **Ecosystem, Partnerships & Moats** | CNCF stewardship, TypeSpec APIs, `security-insights.yml`, and Microsoft/Bicep backing. |
| **Retention, Expansion & Risks** | Fragmented IDP space (`KubeVela`, `Crossplane`, `Kratix`, `Backstage`) splits buyer attention. |

### Sharbh Counter-GTM Playbook

* **Zero local control-plane tax:** Run daily builds and tests natively without installing platform operators locally.
* **Recipe digest checks:** Verify pinned Bicep/Terraform sources and archive receipts in `srx-verify`.
* **Vaulted provider creds:** Keep cloud credentials exclusively inside `srx-vault` (`ADR-0008`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Radius Effective Today

* Provides an **`Apache-2.0`** CNCF app-graph platform (`1,677` stars, `v0.63.0`) with `typespec/`, `SECURITY.md`, `security-insights.yml`, and `.mcp.json`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Calls `rad` out-of-process without embedding platform servers inside `srxd` (`ADR-0008`).
* **Credential isolation:** Keeps cloud provider secrets strictly inside `srx-vault`.
* **Supply-chain review:** Audits unpinned Recipes and records deployment digests in `srx-verify`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Executing unpinned remote Bicep/Terraform Recipes with broad IAM roles.
* Passing raw cloud credentials through local environment variables.
* Adding multi-runtime polyglot control planes to local developer machines.

---

## Primary Sources

* [radius-project/radius Repository (Apache-2.0)](https://github.com/radius-project/radius)
* [Radius Official Site](https://radapp.io)
* [Radius `v0.63.0` Release Notes](https://github.com/radius-project/radius/releases/tag/v0.63.0)
* [Radius `LICENSE` (Apache-2.0)](https://github.com/radius-project/radius/blob/main/LICENSE)

---

## Cross-References

* [Kratix Dossier](../kratix/README.md)
* [KubeVela Dossier](../kubevela/README.md)
* [kcp Dossier](../kcp/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
