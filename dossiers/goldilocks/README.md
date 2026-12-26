# Goldilocks

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [FairwindsOps/goldilocks](https://github.com/FairwindsOps/goldilocks) *(`fairwinds.com`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Go** Kubernetes VPA resource-request rightsizing controller and dashboard (`cmd/`, `pkg/`, `docs/`, `e2e/`, `hack/`, `img/`, `main.go`, `DESIGN.md`, `ROADMAP.md`, `CHANGELOG.md`, `CODEOWNERS`, `CODE_OF_CONDUCT.md`, `Dockerfile`, `.goreleaser.yml`, `renovate.json`, `Makefile`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Goldilocks** (`FairwindsOps/goldilocks`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `FairwindsOps/goldilocks` | SPDX `Apache-2.0` | release `v4.16.6` | stars `3,377` | pushed `2026-12-24` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Go controller and dashboard binaries (`cmd/`, `main.go`) configured via namespace labels and flags. |
| **TUI** | None | Headless Kubernetes controller plus web dashboard. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | Full | Ships built-in dashboard displaying VPA CPU/memory recommendations per deployment. |
| **Mobile** | None | Cluster rightsizing dashboard only. |
| **Tablet** | None | Responsive browser view only; no native tablet app. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `3,377` stars, `183` forks, and `7` open issues on `FairwindsOps/goldilocks` (`master` branch).
* **Verified release cadence:** `v4.16.6` (`2026-12-10`), `v4.16.5` (`2026-11-25`), `v4.16.4` (`2026-11-17`), and `v4.16.3` (`2026-11-03`), pushed `2026-12-24`.
* **Tiny open backlog (`7` open issues):** Mature single-purpose Go controller with `DESIGN.md`, `ROADMAP.md`, `CHANGELOG.md`, and `renovate.json`.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; inspect Fairwinds security docs upstream.

---

## Core Concepts and Technical Mechanisms

* **Automated VPA management (`cmd/`, `pkg/`, `main.go`):** Watches labeled namespaces and creates Kubernetes Vertical Pod Autoscaler (`VPA`) objects in recommendation-only mode.
* **Non-disruptive `Off` mode default:** Collects CPU and memory usage histograms without restarting production pods automatically.
* **Built-in rightsizing dashboard:** Displays Guaranteed and Burstable request/limit suggestions side by side for quick PR sizing edits.
* **Label-based namespace opt-in:** Lets teams trial resource tuning one namespace at a time with zero workload annotation changes.
* **Clean design docs (`DESIGN.md`, `ROADMAP.md`, `CHANGELOG.md`):** Documents controller architecture and release evolution clearly.
* **Automated dependency hygiene (`renovate.json`, `.goreleaser.yml`):** Ships biweekly patch releases keeping Go deps current continuously.
* **E2E cluster verification (`e2e/`, `hack/`):** Tests controller reconciliation and dashboard rendering inside live Kubernetes clusters.
* **Minimalist footprint (`7` open issues):** Narrow scope avoids sprawling CRD hierarchies or proprietary cluster databases.
* **FinOps companion to `OpenCost`:** Converts raw cluster spend awareness into concrete YAML CPU/RAM request patches.
* **Standard container packaging (`Dockerfile`, `Makefile`, `CODEOWNERS`):** Builds reproducible minimal images cleanly.
* **Why Sharbh uses it as Interop:** Sharbh keeps local workspaces free of cluster VPA controllers, and reads **`Apache-2.0`** `Goldilocks` strictly out-of-process over loopback or authenticated dashboards (`ADR-0008`).

```mermaid
flowchart LR
    Label["Namespace Opt-In Label"] --> Ctrl["Goldilocks Controller (v4.16.6, Apache-2.0)"]
    Ctrl --> VPA["VPA Objects (Off / Recommend-Only)"]
    VPA --> Dash["Goldilocks Web Dashboard (Auth-Gated)"]
    Dash --> PR["Reviewed Git Request/Limit PR"]
    Sharbh["Sharbh / srx-verify (FinOps Audit)"] --> PR
```

---

## Release Notes and Feature Evolution

* **`v4.16.6` (`2026-12-10`, pushed `2026-12-24`, `3,377` stars, `Apache-2.0`):** Latest biweekly patch following `v4.16.5` (`2026-11-25`), `v4.16.4` (`2026-11-17`), and `v4.16.3` (`2026-11-03`).
* **Very low backlog (`7` open issues):** Exceptionally clean maintenance across `183` forks.
* **Steady dependency updates:** Automated `renovate.json` keeps Go modules fresh continuously.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Namespace opt-in labels, controller CLI flags, VPA update-mode settings (`Off`), and ingress/port-forward configuration for the dashboard.
* **Security scope:** Keep VPA strictly in recommendation-only (`Off`) mode until changes are PR-reviewed, expose the dashboard only via `kubectl port-forward` or an SSO proxy, and scope controller RBAC strictly to opted-in resources.
* **Keybindings:** Browser navigation shortcuts inside the dashboard.

---

## Developer Workflow Analysis

1. **Label staging namespace:** Opt a single test namespace into `Goldilocks` `v4.16.6` with VPA `Off` mode.
2. **Collect traffic window:** Let VPA observe realistic load peaks before trusting suggested requests.
3. **Inspect via port-forward:** View recommendations privately rather than exposing the dashboard on public ingress.
4. **Apply via Git PR:** Commit approved CPU/memory request updates through Git review and record diffs inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `3,377` stars, `183` forks, and `7` open issues on `FairwindsOps/goldilocks` (`Apache-2.0`).
* **Cluster cost savings percentage:** `Unmeasured` inside the Sharbh benchmark harness.
* **Controller/dashboard idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Unauthenticated dashboard exposure:** The built-in dashboard lacks native SSO/RBAC; exposing it publicly leaks namespace, deployment, and resource topology metadata.
* **Premature rightsizing OOMs:** Applying short-window VPA lower-bound suggestions blindly causes production `OOMKilled` crashes during traffic bursts.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; also note stray build artifact `build_7934_step_107_container_0.txt` visible in root tree.

---

## Architectural Trade-offs and Limitations

* **Simple VPA wrapper vs. full autoscaling suite:** Deliberately easy to deploy and understand (`7` open issues), yet lacks multi-dimensional historical analytics or automatic cost attribution (`OpenCost`).
* **Requires upstream VPA installed:** Cannot generate recommendations until Kubernetes Vertical Pod Autoscaler and `metrics-server` run inside the cluster.
* **External `Interop` vs. embedded tool:** Sharbh avoids embedding Kubernetes rightsizing controllers inside `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Focused **`Apache-2.0`** VPA helper (`3,377` stars, `7` issues). | Dashboard ships without native auth/SSO. |
| Safe `Off` recommend-only default; biweekly patches. | Requires upstream VPA; root lacks `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Fast quick-win companion alongside `OpenCost` and `Kepler`. | Cloud-managed rightsizing and commercial FinOps suites compete. |
| Zero workload annotation edits drive quick opt-in. | Short observation windows mislead teams into under-sizing. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Goldilocks` as a lightweight **`Interop`** rightsizing helper paired with `OpenCost`, keeping the dashboard auth-gated and changes PR-reviewed (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Goldilocks (`v4.16.6`) | OpenCost (`v1.122.0`) | Kepler (`v0.14.3`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (controller + UI) | Go + TS (`ui/`) | Go (exporter) | Pure Rust (`srx-verify`) |
| Primary focus | VPA rightsizing | Cloud/K8s cost | Power/energy watts | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; minimal compute overhead beyond upstream VPA and `metrics-server`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants standardized CPU/memory request recommendations across namespaces without writing raw VPA objects manually.
* **SRE / operator:** Wants non-disruptive `Off`-mode sizing insight before adjusting production requests or limits.
* **Developer:** Wants clear Guaranteed vs. Burstable sizing hints ready to paste into deployment manifests.
* **Switching costs and lock-in:** Very low — removing the namespace label and controller leaves workloads completely untouched.

---

## STRIDE Threat Model

| Category | Risk in Goldilocks (`v4.16.6`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Public dashboard queried without auth | Restrict strictly to port-forward or SSO proxy |
| **Tampering** | Unauthorized VPA mode switched from `Off` | Enforce `Off` mode policy in GitOps checks |
| **Repudiation** | Unreviewed sizing change causes outage | Require Git PR review for request/limit edits |
| **Information Disclosure** | Dashboard leaks cluster deployment names | Never expose dashboard ingress publicly |
| **Denial of Service** | Under-sized limits trigger `OOMKilled` loops | Soak recommendations over full peak windows |
| **Elevation of Privilege** | Broad controller RBAC edits all namespaces | Scope RBAC cleanly and pin `v4.16.6` digest |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Under-sized RAM triggers `OOMKilled` | High | Medium | Pod crash loop | Pod exit code `137` | Revert Git PR to prior requests/limits |
| Unauthenticated UI exposed publicly | High | Medium | Topology disclosure | Ingress audit | Remove public ingress; use port-forward |
| VPA CRDs missing in cluster | Low | Medium | Controller errors | Startup pod log | Install upstream VPA recommender |
| Stale recommendation ignores burst | Medium | High | CPU throttling | Throttling metric | Extend observation window before tuning |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Kubernetes platform and FinOps teams cutting idle CPU/memory waste quickly. |
| **Positioning & Messaging** | Markets "Get your resource requests 'Just Right'" (`fairwinds.com`). |
| **Distribution & Acquisition Channels** | Distributed via `FairwindsOps/goldilocks` (`3,377` stars), GitHub releases, and Fairwinds Helm charts. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); Fairwinds sells commercial Insights governance separately. |
| **Sales Motion & Adoption Loop** | Single namespace label yields instant visual savings insights, funneling teams toward broader FinOps tooling. |
| **Ecosystem, Partnerships & Moats** | Clean `7`-issue codebase, `renovate.json`, and safe `Off`-mode VPA workflow. |
| **Retention, Expansion & Risks** | Very low lock-in lets teams graduate easily to commercial autoscalers or `OpenCost`-driven pipelines. |

### Sharbh Counter-GTM Playbook

* **Low-RSS by construction:** Keep Sharbh desktop/daemon memory strictly within `<= 180 MiB` PSS so dev machines need zero rightsizing tools.
* **PR-reviewed sizing:** Pair optional `Goldilocks` **`Interop`** strictly with `Off` mode and Git reviews (`ADR-0008`).
* **Auth-gated UI posture:** Flag exposed unauthenticated dashboards in `srx-verify`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Goldilocks Effective Today

* Makes Kubernetes VPA recommendations effortless (`3,377` stars, `7` issues, biweekly `v4.16.x` patches) under **`Apache-2.0`** with safe `Off`-mode defaults.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` free of cluster VPA controllers while consuming reviewed recommendations (`ADR-0008`).
* **Auth & PR safety:** Requires private access to the dashboard and Git-reviewed manifest updates via `srx-verify`.
* **Complementary FinOps view:** Pairs cleanly beside `OpenCost` and `Kepler` dossiers.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Exposing unauthenticated topology dashboards on public ingress routes.
* Applying short-window VPA recommendations blindly without burst soaking.
* Shipping without a root-level `SECURITY.md` disclosure file.

---

## Primary Sources

* [FairwindsOps/goldilocks Repository (Apache-2.0)](https://github.com/FairwindsOps/goldilocks)
* [Fairwinds Official Site](https://fairwinds.com)
* [Goldilocks `v4.16.6` Release Notes](https://github.com/FairwindsOps/goldilocks/releases/tag/v4.16.6)
* [Goldilocks `LICENSE` (Apache-2.0)](https://github.com/FairwindsOps/goldilocks/blob/master/LICENSE)

---

## Cross-References

* [OpenCost Dossier](../opencost/README.md)
* [Kepler Dossier](../kepler/README.md)
* [Parca Dossier](../parca/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
