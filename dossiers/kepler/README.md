# Kepler

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [sustainable-computing-io/kepler](https://github.com/sustainable-computing-io/kepler) *(`sustainable-computing.io`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`, `LICENSES/`, and `DCO` verified)
* **Language / Stack:** **Go** CNCF Kubernetes power and energy monitoring exporter (`cmd/`, `internal/`, `config/`, `compose/`, `manifests/`, `docs/`, `hack/`, `test/`, `LICENSES/`, `DCO`, `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `ADOPTERS.md`, `MAINTAINERS.md`, `AGENTS.md`, `CLAUDE.md`, `CODEOWNERS`, `OWNERS`, `Dockerfile`, `Makefile`, `codecov.yml`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Kepler** (`sustainable-computing-io/kepler`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `sustainable-computing-io/kepler` | SPDX `Apache-2.0` | release `v0.14.3` | stars `1,631` | pushed `2026-12-24` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Go exporter binary (`cmd/`) configured through `config/` files and Kubernetes `manifests/`. |
| **TUI** | None | Headless Prometheus metrics exporter DaemonSet only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md` and `CLAUDE.md` contributor metadata. |
| **Web** | None | Docs hosted at `sustainable-computing.io`; graphs rendered externally via Prometheus/Grafana. |
| **Mobile** | None | Cluster/host power telemetry exporter only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,631` stars, `302` forks, and `56` open issues on `sustainable-computing-io/kepler` (`main` branch).
* **Verified release cadence:** `v0.14.3` (`2026-12-04`), `v0.14.2` (`2026-12-03`), `v0.14.1` (`2026-11-30`), and `v0.14.0` (`2026-11-26`), pushed `2026-12-24`.
* **Exemplary CNCF governance:** Root ships `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `ADOPTERS.md`, `MAINTAINERS.md`, `DCO`, and `LICENSES/`.
* **Contributor quality gates:** Root includes `.commitlintrc.yaml`, `.markdownlint.yaml`, `.yamllint.yaml`, `.pre-commit-config.yaml`, and `codecov.yml`.

---

## Core Concepts and Technical Mechanisms

* **Node/pod/process energy attribution (`cmd/`, `internal/`):** Measures power draw across Kubernetes nodes, GPUs, pods, containers, processes, and VMs.
* **Hardware counter integration:** Reads host energy interfaces such as RAPL and GPU telemetry where available on Linux hosts.
* **Declarative exporter configs (`config/`, `manifests/`):** Packages Kubernetes DaemonSet manifests and Prometheus scrape definitions cleanly.
* **Local compose testbed (`compose/`):** Runs reproducible energy-monitoring stacks quickly outside full clusters.
* **Multi-layer license hygiene (`LICENSE`, `LICENSES/`, `DCO`):** Documents SPDX attributions explicitly alongside DCO-only sign-off governance.
* **Formal CNCF governance (`GOVERNANCE.md`, `ROADMAP.md`, `ADOPTERS.md`, `MAINTAINERS.md`):** Guides vendor-neutral sustainability telemetry across `302` forks.
* **Security disclosure readiness (`SECURITY.md`, `CODEOWNERS`, `OWNERS`):** Defines clear review ownership and vulnerability reporting procedures.
* **Agent-friendly repo metadata (`AGENTS.md`, `CLAUDE.md`):** Gives automated coding assistants verified repository conventions.
* **Automated test & lint suites (`test/`, `hack/`, `Makefile`):** Validates metric accuracy, config parsing, and release builds reproducibly.
* **Rapid patch cadence (`v0.14.0`–`v0.14.3`):** Ships consecutive fixes within days when regressions surface in minor bumps.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer machines free of privileged hardware-counter daemons, and reads **`Apache-2.0`** `Kepler` strictly out-of-process via Prometheus metrics (`ADR-0008`).

```mermaid
flowchart LR
    HW["Linux Host RAPL / GPU Counters"] --> Kep["Kepler DaemonSet (v0.14.3, Apache-2.0)"]
    Kep --> Prom["Prometheus (Watt Metrics)"]
    Prom --> FinOps["OpenCost / Sustainability Dashboards"]
    Sharbh["Sharbh / srx-verify (Read-Only Interop)"] --> Prom
```

---

## Release Notes and Feature Evolution

* **`v0.14.3` (`2026-12-04`, pushed `2026-12-24`, `1,631` stars, `Apache-2.0`):** Latest patch capping rapid `v0.14.0` (`2026-11-26`), `v0.14.1` (`2026-11-30`), and `v0.14.2` (`2026-12-03`) iterations.
* **Tight backlog (`56` open issues):** Focused CNCF sustainability exporter with `302` forks and active commit hygiene.
* **Clean DCO & SPDX posture:** Root maintains `DCO`, `LICENSES/`, and `SECURITY.md`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `config/` exporter templates, `manifests/` Kubernetes DaemonSet YAML, and `compose/` local test files.
* **Security scope:** Restrict host `sysfs`/RAPL and GPU telemetry mounts strictly read-only inside dedicated DaemonSet pods, and keep metrics scraping behind authenticated cluster networks.
* **Keybindings:** None; headless Prometheus exporter.

---

## Developer Workflow Analysis

1. **Verify host hardware support:** Confirm target Linux nodes expose RAPL or GPU energy counters before DaemonSet rollout.
2. **Deploy read-only DaemonSet:** Apply pinned `v0.14.3` manifests with minimal host mounts and restricted ServiceAccount RBAC.
3. **Scrape Prometheus metrics:** Collect watt/joule series alongside `OpenCost` allocation metrics for sustainability reporting.
4. **Archive cluster energy receipts:** Record comparative workload efficiency summaries inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,631` stars, `302` forks, and `56` open issues on `sustainable-computing-io/kepler` (`Apache-2.0`).
* **Energy attribution error vs. wall power meter:** `Unmeasured` inside the Sharbh benchmark harness.
* **DaemonSet idle RSS / CPU overhead:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Host sysfs / privileged access:** Reading kernel energy counters requires elevated node mounts that increase DaemonSet blast radius if misconfigured.
* **Virtualization & cloud blind spots:** Cloud VMs often mask bare-metal RAPL counters, yielding estimated rather than directly measured power figures.
* **Rapid `v0.14.x` patch churn:** Four releases in nine days highlight ongoing pre-1.0 schema and bug stabilization; soak-test upgrades.

---

## Architectural Trade-offs and Limitations

* **Hardware-counter precision vs. cloud VM opacity:** Accurate on bare-metal Linux servers, yet relies on indirect modeling inside restricted public-cloud VMs.
* **Per-node DaemonSet overhead vs. cluster insight:** Adds continuous scraping and pod overhead across every node.
* **External `Interop` vs. embedded exporter:** Sharbh avoids pulling node power-monitoring daemons into `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean CNCF **`Apache-2.0`** exporter (`1,631` stars, `DCO`, `LICENSES/`). | Needs privileged/host `sysfs` mounts on Linux nodes. |
| Measures CPU, GPU, pod, process, and VM energy attribution. | Rapid `v0.14.x` churn; VM power readings are often indirect. |

| Opportunities | Threats |
| :--- | :--- |
| Growing enterprise ESG and AI GPU watt-budget reporting demand. | Cloud provider native carbon dashboards reduce DIY demand. |
| Pairs naturally with `OpenCost` for cost-plus-energy FinOps. | Restricted Zero-Trust clusters block host counter mounts. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Kepler` as an optional cluster-side **`Interop`** sustainability feed scoped strictly to read-only Prometheus metrics (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Kepler (`v0.14.3`) | OpenCost (`v1.122.0`) | Parca (`v0.30.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (K8s exporter) | Go + TS (`ui/`) | Go + TS (`ui/`) | Pure Rust (`srx-verify`) |
| Primary focus | Power/energy watts | Cloud/K8s cost | Continuous profiling | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams pay for Prometheus storage and lightweight DaemonSet compute.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants standardized pod and GPU power attribution exported directly to Prometheus.
* **SRE / operator:** Wants energy-efficiency tracking across bare-metal AI/ML nodes with transparent `GOVERNANCE.md` and `SECURITY.md`.
* **Developer:** Wants visibility into compute energy impact when optimizing heavy batch or inference workloads.
* **Switching costs and lock-in:** Low — standard Prometheus exporter manifests install and remove cleanly without touching workloads.

---

## STRIDE Threat Model

| Category | Risk in Kepler (`v0.14.3`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue exporter serves false watt metrics | Enforce TLS/mTLS scrape authentication |
| **Tampering** | Mutated DaemonSet manifest widens caps | Pin image SHA-256 digests and audit via `srx-verify` |
| **Repudiation** | Unrecorded metric-config change | Track `config/` and `manifests/` inside Git |
| **Information Disclosure** | Host `/proc`/`sysfs` leaks node metadata | Mount strictly minimal paths read-only |
| **Denial of Service** | High pod cardinality inflates Prometheus | Tune scrape intervals and aggregate labels |
| **Elevation of Privilege** | Over-privileged DaemonSet abused by pod | Keep DaemonSet isolated from agent workspaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Missing RAPL counters on cloud VM | Low | High | Estimated/empty watts | Exporter health metric | Document hardware limitation or use bare-metal |
| Pre-1.0 metric rename on `v0.14.x` | Medium | Medium | Broken dashboards | Scrape/alert diff | Pin `v0.14.3` and update PromQL rules |
| Over-mounted host filesystem | High | Low | Node info/risk | PodSecurity admission | Restrict mounts strictly read-only |
| Prometheus TSDB cardinality spike | Medium | Medium | Monitoring slowdown | TSDB memory alert | Filter process-level labels in scrape config |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Sustainability, FinOps, and AI/GPU Kubernetes platform teams tracking energy consumption. |
| **Positioning & Messaging** | Markets "Measure power/energy used by Kubernetes nodes, GPUs, and workloads" (`sustainable-computing.io`). |
| **Distribution & Acquisition Channels** | Distributed via `sustainable-computing-io/kepler` (`1,631` stars), GitHub releases, and CNCF ecosystem. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Plug-and-play Prometheus exporter integrates smoothly with existing Grafana and `OpenCost` stacks. |
| **Ecosystem, Partnerships & Moats** | CNCF neutrality, `DCO`, `LICENSES/`, `ADOPTERS.md`, and GPU/VM coverage. |
| **Retention, Expansion & Risks** | Cloud-vendor carbon tools and hardware-counter limits constrain broad enterprise adoption. |

### Sharbh Counter-GTM Playbook

* **Local-first efficiency:** Lower idle RAM (`<= 180 MiB` PSS) and CPU waste naturally reduces developer workstation energy draw.
* **Read-only Prometheus `Interop`:** Query optional `Kepler` watt metrics without running privileged daemons inside Sharbh (`ADR-0008`).
* **Transparent hardware limits:** Flag indirect VM estimates clearly beside bare-metal measurements.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Kepler Effective Today

* Offers a well-governed **`Apache-2.0`** CNCF power exporter (`1,631` stars, `56` issues) with `DCO`, `LICENSES/`, `SECURITY.md`, and GPU/VM telemetry.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Consumes Prometheus energy metrics out-of-process without elevating `srxd` privileges (`ADR-0008`).
* **Manifest hygiene:** Enforces minimal read-only mounts and pinned SHA-256 digests in `srx-verify`.
* **Built-in efficiency posture:** Cuts idle compute waste directly through pure-Rust low-RSS architecture.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring host `sysfs`/hardware mounts inside developer workspaces.
* Treating modeled VM estimates identically to calibrated hardware meters.
* Unsoaked upgrades during rapid pre-1.0 minor churn.

---

## Primary Sources

* [sustainable-computing-io/kepler Repository (Apache-2.0)](https://github.com/sustainable-computing-io/kepler)
* [Kepler Official Site](https://sustainable-computing.io)
* [Kepler `v0.14.3` Release Notes](https://github.com/sustainable-computing-io/kepler/releases/tag/v0.14.3)
* [Kepler `LICENSE` (Apache-2.0)](https://github.com/sustainable-computing-io/kepler/blob/main/LICENSE)

---

## Cross-References

* [OpenCost Dossier](../opencost/README.md)
* [Parca Dossier](../parca/README.md)
* [Inspektor Gadget Dossier](../inspektor-gadget/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
