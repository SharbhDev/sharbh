# OpenCost

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [opencost/opencost](https://github.com/opencost/opencost) *(`opencost.io`; formerly `kubecost/opencost`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` and `NOTICE` verified)
* **Language / Stack:** **Go + TypeScript (`ui/`)** CNCF Kubernetes and cloud cost monitoring platform (`cmd/`, `core/`, `pkg/`, `modules/`, `configs/`, `kubernetes/`, `protos/`, `spec/`, `tools/`, `ui/`, `docs/`, `go.mod`, `go.sum`, `justfile`, `Tiltfile`, `Tiltfile.opencost`, `tilt-values.yaml`, `PROMETHEUS.md`, `GOVERNANCE.md`, `ROADMAP.md`, `SECURITY.md`, `NOTICE`, `THIRD_PARTY_LICENSES.txt`, `AGENTS.md`, `CLAUDE.md`, `ADOPTERS.MD`, `sonar-project.properties`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **OpenCost** (`opencost/opencost`, alias `kubecost/opencost`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `opencost/opencost` | SPDX `Apache-2.0` | release `v1.122.0` | stars `6,869` | pushed `2026-12-22` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Go backend binary (`cmd/`), `kubectl cost` companion ecosystem, and `justfile` dev workflows. |
| **TUI** | None | No bundled terminal UI inside the core repository. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md`, `CLAUDE.md`, and `.idea/` developer metadata. |
| **Web** | Full | Ships bundled web dashboard (`ui/`) serving cluster and cloud allocation views. |
| **Mobile** | None | Cluster FinOps server and UI only. |
| **Tablet** | None | Responsive web only; no native tablet app. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `6,869` stars, `1,005` forks, and `264` open issues on `opencost/opencost` (`develop` branch).
* **Verified redirect alias:** `kubecost/opencost` redirects to `opencost/opencost`.
* **Verified release cadence:** `v1.122.0` (`2026-12-17`), `v1.121.5` (`2026-11-25`), `v1.121.4` (`2026-11-10`), and `v1.121.3` (`2026-09-16`), pushed `2026-12-22`.
* **Governance & compliance files:** Root tracks `GOVERNANCE.md`, `ROADMAP.md`, `SECURITY.md`, `NOTICE`, `THIRD_PARTY_LICENSES.txt`, `PROMETHEUS.md`, `spec/`, and `sonar-project.properties`.

---

## Core Concepts and Technical Mechanisms

* **Open cost allocation spec (`spec/`, `protos/`):** Standardizes Kubernetes CPU, GPU, memory, storage, and network cost attribution schemas cleanly across providers.
* **Go allocation engine (`core/`, `pkg/`, `cmd/`):** Combines Kubernetes resource telemetry with cloud billing APIs to compute namespace and workload spend.
* **Modular collectors (`modules/`):** Separates pluggable cloud-cost, Prometheus, and exporter subsystems cleanly.
* **Prometheus integration (`PROMETHEUS.md`):** Queries cluster usage time-series with documented scrape requirements and metric contracts.
* **Bundled web console (`ui/`):** Visualizes cluster cost breakdowns, efficiency ratios, and idle resource waste directly in browser.
* **Pricing configs (`configs/`, `kubernetes/`):** Maps custom on-prem or negotiated cloud SKU pricing without hardcoding vendor rates.
* **Third-party license tracking (`THIRD_PARTY_LICENSES.txt`, `NOTICE`):** Documents transitive Go and UI dependency attributions explicitly.
* **Local dev orchestration (`Tiltfile`, `Tiltfile.opencost`, `tilt-values.yaml`, `justfile`):** Reproduces cluster telemetry stacks quickly for contributors.
* **Multi-arch container builds (`Dockerfile.cross`, `Dockerfile.debug`):** Produces cross-platform production and debug images reproducibly.
* **Quality & agent guidance (`sonar-project.properties`, `AGENTS.md`, `CLAUDE.md`):** Enforces code-quality scans and contributor guidance for AI-assisted edits.
* **Open CNCF governance (`GOVERNANCE.md`, `ROADMAP.md`, `ADOPTERS.MD`, `SECURITY.md`):** Documents vendor-neutral stewardship across `1,005` forks.
* **Why Sharbh uses it as Interop:** Sharbh executes local dev builds free of cluster FinOps servers, and reads **`Apache-2.0`** `OpenCost` strictly out-of-process for pre-burst cost telemetry (`ADR-0008`).

```mermaid
flowchart LR
    Prom["Prometheus (Read-Only Metrics)"] --> OC["OpenCost Engine (v1.122.0, Go)"]
    Bill["Cloud Billing APIs (Vaulted Creds)"] --> OC
    OC --> Spec["spec/ & protos/ (Allocation API)"]
    Spec --> UI["ui/ Web Dashboard"]
    Sharbh["Sharbh / srx-verify (Pre-Burst Budget)"] --> Spec
```

---

## Release Notes and Feature Evolution

* **`v1.122.0` (`2026-12-17`, pushed `2026-12-22`, `6,869` stars, `Apache-2.0`):** Latest minor release continuing steady monthly updates on `develop`.
* **`v1.121.5` (`2026-11-25`), `v1.121.4` (`2026-11-10`), and `v1.121.3` (`2026-09-16`):** Rapid patch cadence across `1,005` forks.
* **Broad adopter base (`ADOPTERS.MD`):** Mature CNCF cost-monitoring standard with `264` open issues.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `configs/` pricing JSONs, `kubernetes/` deployment manifests, `tilt-values.yaml`, and Prometheus connection flags (`PROMETHEUS.md`).
* **Security scope:** Store cloud billing read-only IAM keys strictly inside `srx-vault`, scope Kubernetes RBAC strictly read-only, and avoid exposing the unauthenticated cost API publicly.
* **Keybindings:** None; web dashboard and HTTP API service.

---

## Developer Workflow Analysis

1. **Attach read-only metrics:** Point OpenCost at Prometheus with documented scrape settings (`PROMETHEUS.md`).
2. **Load SKU pricing:** Supply negotiated discount or on-prem rates through `configs/`.
3. **Vault billing creds:** Inject strictly read-only cloud billing credentials via `srx-vault` when external cloud data is enabled.
4. **Inform burst budgets:** Query allocation APIs before approving expensive remote Kubernetes bursts inside Sharbh.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `6,869` stars, `1,005` forks, and `264` open issues on `opencost/opencost` (`Apache-2.0`).
* **Cost reconciliation accuracy vs. invoice:** `Unmeasured` inside the Sharbh benchmark harness.
* **Backend idle RSS & Prometheus storage cost:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Billing API credential scope:** Integrating multi-cloud billing exports requires IAM credentials that must stay strictly read-only to prevent unauthorized billing changes.
* **Unauthenticated API exposure:** Deploying the default `ui/` and HTTP API without ingress auth exposes internal cluster topology, namespace names, and spend figures.
* **Prometheus metric load:** High-cardinality cluster scraping raises TSDB memory and disk costs if retention/labels are untuned.

---

## Architectural Trade-offs and Limitations

* **Open-source core vs. enterprise features:** Core `Apache-2.0` OpenCost delivers allocation APIs and basic UI, while multi-cluster SSO/governance often shifts teams toward paid commercial layers.
* **Estimate-first pricing vs. invoice lag:** List-price fallback helps immediate visibility yet drifts from final negotiated cloud invoices until reconciled.
* **External `Interop` vs. embedded Rust:** Sharbh avoids pulling Go cost engines and TS UI bundles into `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| CNCF **`Apache-2.0`** FinOps standard (`6,869` stars, `1,005` forks). | Default API/UI needs external auth proxy for protection. |
| Clear `spec/`, `protos/`, `THIRD_PARTY_LICENSES.txt`, `SECURITY.md`. | Prometheus cardinality can inflate monitoring overhead. |

| Opportunities | Threats |
| :--- | :--- |
| Feeds real-time namespace spend into Sharbh pre-burst budgets. | Cloud-native vendor billing consoles compete directly. |
| Vendor-neutral `spec/` anchors cross-cloud cost governance. | Commercial upsells blur OSS feature boundaries for enterprises. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `OpenCost` as an optional read-only **`Interop`** telemetry feed for cluster burst cost visibility (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | OpenCost (`v1.122.0`) | Keptn (`keptn-v2.5.0`) | Inspektor Gadget (`v0.59.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** (+ BPF notice) | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go + TS (`ui/`) | Go (K8s operators) | Go + C (eBPF) + Wasm | Pure Rust (`srx-verify`) |
| Primary focus | K8s/cloud FinOps | Lifecycle/SLO gates | eBPF debugging | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams pay for Prometheus storage and lightweight pod compute.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants standardized namespace and workload cost allocation across multi-cloud Kubernetes fleets.
* **SRE / operator:** Wants idle-resource alerts and Prometheus-backed spend visibility without proprietary agents.
* **Developer:** Wants clear cost feedback before launching heavy remote CI or cluster burst jobs.
* **Switching costs and lock-in:** Low — standard Prometheus metrics and open `spec/` schemas avoid vendor lock-in.

---

## STRIDE Threat Model

| Category | Risk in OpenCost (`v1.122.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Spoofed Prometheus endpoint injects bad rates | Enforce TLS and verify endpoint identity |
| **Tampering** | Altered custom pricing file skews budgets | Track `configs/` pricing JSONs in Git review |
| **Repudiation** | Unrecorded burst cost threshold override | Log approved burst estimates inside `srx-verify` |
| **Information Disclosure** | Public OpenCost UI leaks cluster layout/spend | Require auth proxy or loopback-only port forward |
| **Denial of Service** | High-cardinality queries overload Prometheus | Scope query windows and limit concurrent scrapes |
| **Elevation of Privilege** | Over-scoped cloud billing IAM credential | Use strictly read-only billing roles in `srx-vault` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unauthenticated UI exposed publicly | High | Medium | Topology/spend leak | Ingress audit | Restrict behind SSO proxy / internal network |
| Stale fallback pricing misleads budget | Medium | Medium | Budget drift | Reconciliation diff | Refresh `configs/` or billing API sync |
| Prometheus OOM on wide query | High | Low | Monitoring outage | TSDB memory alert | Narrow time range and lower cardinality |
| Over-scoped IAM key compromised | Critical | Low | Cloud account risk | IAM audit / secret scan | Rotate key and replace with read-only role |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | FinOps, platform engineering, and Kubernetes teams controlling multi-cloud cluster spend. |
| **Positioning & Messaging** | Markets "Cost monitoring for Kubernetes workloads and cloud costs" (`opencost.io`). |
| **Distribution & Acquisition Channels** | Distributed via `opencost/opencost` (`6,869` stars), Helm ecosystem, and CNCF FinOps community. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); commercial ecosystem builds enterprise layers outside core repo. |
| **Sales Motion & Adoption Loop** | Connects directly to existing Prometheus to produce instant namespace cost visibility. |
| **Ecosystem, Partnerships & Moats** | CNCF neutrality, `spec/` open standard, `1,005` forks, and `ADOPTERS.MD`. |
| **Retention, Expansion & Risks** | Cloud-native billing tools and commercial FinOps suites compete for executive buyers. |

### Sharbh Counter-GTM Playbook

* **Local-first zero-cloud tax:** Keep everyday developer workflows on local CPU/RAM rather than metered cloud clusters.
* **Pre-burst cost guardrails:** Query optional `OpenCost` telemetry before approving heavy remote bursts (`ADR-0008`).
* **Vaulted read-only creds:** Store billing API keys exclusively inside `srx-vault`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes OpenCost Effective Today

* Establishes the **`Apache-2.0`** CNCF cost-allocation spec (`6,869` stars, `1,005` forks) with Prometheus integration, `ui/`, and `THIRD_PARTY_LICENSES.txt`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` free of Go/TS FinOps servers while reading cost APIs safely (`ADR-0008`).
* **Vaulted billing credentials:** Stores strictly read-only cloud IAM secrets inside `srx-vault`.
* **Local-first avoidance:** Eliminates unnecessary cloud spend by keeping core IDE and agent work local.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Exposing unauthenticated allocation APIs or cluster dashboards to shared networks.
* Supplying write-capable cloud IAM keys to cost-monitoring workloads.
* Allowing unbounded Prometheus cardinality to destabilize monitoring stacks.

---

## Primary Sources

* [opencost/opencost Repository (Apache-2.0)](https://github.com/opencost/opencost)
* [OpenCost Official Site](https://opencost.io)
* [OpenCost `v1.122.0` Release Notes](https://github.com/opencost/opencost/releases/tag/v1.122.0)
* [OpenCost `LICENSE` (Apache-2.0)](https://github.com/opencost/opencost/blob/develop/LICENSE)

---

## Cross-References

* [Inspektor Gadget Dossier](../inspektor-gadget/README.md)
* [Keptn Dossier](../keptn/README.md)
* [Karmada Dossier](../karmada/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
