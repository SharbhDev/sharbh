# Kratix

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [syntasso/kratix](https://github.com/syntasso/kratix) *(`kratix.io`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENCE` verified)
* **Language / Stack:** **Go** Kubernetes framework for building internal platforms (`api/`, `cmd/`, `charts/`, `config/`, `internal/`, `lib/`, `sdk/`, `work-creator/`, `samples/`, `docs/`, `hack/`, `scripts/`, `test/`, `tools/`, `util/`, `PROJECT`, `Dockerfile`, `.goreleaser.yaml`, `.golangci.yml`, `.golangci-required.yml`, `go.mod`, `go.sum`, `LICENCE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Kratix** (`syntasso/kratix`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `syntasso/kratix` | SPDX `Apache-2.0` | release `latest` | stars `795` | pushed `2026-12-24` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Driven via Kubernetes CRDs (`Promise`), Helm (`charts/`), and `sdk/` pipeline builders. |
| **TUI** | None | Headless Kubernetes platform operator only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | None | Documentation hosted at `kratix.io`. |
| **Mobile** | None | Platform engineering Kubernetes framework only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `795` stars, `66` forks, and `68` open issues on `syntasso/kratix` (`main` branch).
* **Release-tagging quirk:** Recent GitHub release nodes publish a rolling `latest` tag (`2026-12-24`), while the most recent SemVer tags listed are `v0.125.0` (`2024-07-08`) and `v0.124.0` (`2024-07-08`); pin immutable commit/image digests rather than mutable `latest`.
* **License spelling note:** Root license file is named `LICENCE` (`Apache-2.0` verified).
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; verify reporting steps upstream.

---

## Core Concepts and Technical Mechanisms

* **`Promise` CRD abstraction (`api/`, `cmd/`, `internal/`):** Lets platform teams expose databases, queues, or full environments as self-service Kubernetes APIs.
* **Pipeline worker (`work-creator/`):** Runs containerized reconciliation pipelines generating downstream manifests whenever users request a `Promise` resource.
* **GitOps state-store handoff:** Writes rendered workload manifests to Git or S3-compatible state stores consumed by Flux or Argo CD across target clusters.
* **Platform SDK & libraries (`sdk/`, `lib/`, `util/`):** Simplifies writing custom pipeline stages in Go and integrating cleanly with existing clusters.
* **Helm & Kustomize packaging (`charts/`, `config/`, `PROJECT`):** Installs operator CRDs, RBAC, and webhook settings reproducibly.
* **Runnable examples (`samples/`, `docs/`):** Demonstrates multi-cluster scheduling, destination selectors, and custom `Promise` authoring patterns.
* **Strict Go lint gates (`.golangci.yml`, `.golangci-required.yml`):** Enforces code hygiene checks continuously across `66` forks.
* **Release automation (`.goreleaser.yaml`, `Dockerfile`, `Makefile`):** Builds operator and worker container images cleanly.
* **Automated test suites (`test/`, `hack/`, `scripts/`, `tools/`):** Validates `Promise` lifecycle, scheduling, and state-store writes end to end.
* **Multi-cluster destination routing:** Schedules workloads across cloud, edge, and dev clusters declaratively via label selectors.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer builds free of platform-orchestration operators, and interacts with **`Apache-2.0`** `Kratix` strictly out-of-process with pinned pipeline digests (`ADR-0008`).

```mermaid
flowchart LR
    Dev["Developer Request (Promise CR)"] --> Kratix["Kratix Operator (Apache-2.0)"]
    Kratix --> Work["work-creator/ (Pinned Pipeline Image)"]
    Work --> Store["Git / S3 State Store (Vaulted Creds)"]
    Store --> Dest["Target Clusters (Flux / Argo CD)"]
    Sharbh["Sharbh / srx-verify (Digest Audit)"] --> Work
```

---

## Release Notes and Feature Evolution

* **Rolling `latest` (`2026-12-24`, `795` stars, `Apache-2.0`):** Actively pushed (`2026-12-24`) yet uses mutable `latest` tag in recent GitHub release entries.
* **Historical SemVer tags (`v0.125.0`, `v0.124.0`, `2024-07-08`):** Absence of fresh SemVer tags in recent nodes complicates reproducible upgrades; pin container SHA-256 digests.
* **Focused community (`66` forks, `68` open issues):** Compact single-purpose platform framework maintained by Syntasso.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `charts/` Helm values, `config/` CRD/RBAC manifests, `Promise` specs, and Git/S3 state-store Secret references.
* **Security scope:** Pin every `Promise` pipeline container to immutable SHA-256 digests, store Git/S3 state-store credentials strictly inside `srx-vault`, isolate `work-creator/` RBAC per namespace, and avoid deploying mutable `latest` tags.
* **Keybindings:** None; Kubernetes CRD operator.

---

## Developer Workflow Analysis

1. **Pin operator digest:** Replace mutable `latest` image tags with verified SHA-256 digests before cluster rollout.
2. **Vault state-store creds:** Store Git SSH keys or S3 credentials strictly inside `srx-vault` rather than plain Secret YAML.
3. **Review `Promise` pipelines:** Audit container steps inside `work-creator/` before exposing new self-service CRDs to developers.
4. **Archive catalog receipts:** Record approved `Promise` digests and state-store commits inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `795` stars, `66` forks, and `68` open issues on `syntasso/kratix` (`Apache-2.0`).
* **Pipeline reconciliation latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Operator idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Mutable `latest` release risk:** Pulling a rolling `latest` tag breaks deterministic rollbacks and increases silent breaking-change exposure.
* **Untrusted `Promise` pipeline execution:** Running unreviewed pipeline container images inside `work-creator/` grants write access to GitOps state stores across target clusters.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; verify reporting contacts upstream.

---

## Architectural Trade-offs and Limitations

* **Clean GitOps handoff vs. indirect debugging:** Writing manifests into Git/S3 decouples Kratix from target clusters nicely, yet adds hop latency and indirection when debugging failed requests.
* **Small community vs. mature competitors:** `795` stars and `66` forks trail `Crossplane`, `KubeVela`, and `Radius` significantly.
* **External `Interop` vs. embedded operator:** Sharbh keeps `Kratix` strictly out-of-process (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** `Promise` model (`68` open issues). | Rolling `latest` tag lacks recent SemVer releases. |
| GitOps-native state-store handoff (`Flux`/`Argo CD`). | Small ecosystem (`795` stars); root lacks `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Strong conceptual fit for platform-as-a-product teams. | `Crossplane`, `KubeVela`, and `Radius` hold larger adoption. |
| `sdk/` lets teams package internal policies cleanly. | Single-vendor commercial backing concentrates roadmap risk. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Kratix` as an optional **`Interop`** platform-orchestrator target with strict SHA-256 digest pinning and vaulted state-store creds (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Kratix (`latest`) | Radius (`v0.63.0`) | KubeVela (`v1.12.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (K8s operator) | Go + TS/Bicep | Go (OAM controller) | Pure Rust (`srx-verify`) |
| Primary focus | `Promise` CRD platform | App graph + Recipes | OAM app delivery | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams manage operator compute, Git/S3 state stores, and custom `Promise` pipelines.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants composable `Promise` APIs delivering golden-path infrastructure across multi-cluster fleets via GitOps.
* **SRE / operator:** Wants deterministic state-store output inspectable in Git before Flux/Argo CD reconciles changes.
* **Developer:** Wants simple CRD self-service requests without authoring low-level Helm charts or cluster RBAC.
* **Switching costs and lock-in:** Low-to-moderate — emitted manifests remain standard Kubernetes YAML inside Git/S3 state stores.

---

## STRIDE Threat Model

| Category | Risk in Kratix (`latest`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged `latest` image tag swapped upstream | Pin immutable SHA-256 digests in `srx-verify` |
| **Tampering** | Malicious `Promise` pipeline alters GitOps store | Audit pipeline images and branch-protect state repos |
| **Repudiation** | Unattributed `Promise` request change | Track CRD and state-store commits in Git |
| **Information Disclosure** | State-store Git/S3 creds leaked in Secret YAML | Store credentials exclusively inside `srx-vault` |
| **Denial of Service** | Stuck pipeline job blocks CRD reconciliation | Set job timeouts and resource quotas |
| **Elevation of Privilege** | `work-creator/` holds cluster-wide RBAC | Scope ServiceAccounts strictly per `Promise` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Mutable `latest` tag breaks operator | High | Medium | Platform API stalled | Canary rollout check | Revert to pinned prior image digest |
| State-store credential expires | Medium | Medium | Multi-cluster drift | Reconciliation error | Rotate secret via `srx-vault` |
| Pipeline writes invalid cluster YAML | High | Medium | Failed downstream sync | GitOps dry-run / PR | Revert commit in state-store repo |
| Missing `SECURITY.md` delays triage | Low | Low | Slower advisory path | Governance review | Monitor upstream GitHub releases/issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Internal platform engineering teams building self-service golden paths atop Kubernetes and GitOps. |
| **Positioning & Messaging** | Markets "Kratix is an open-source framework for building platforms" (`kratix.io`). |
| **Distribution & Acquisition Channels** | Distributed via `syntasso/kratix` (`795` stars), `charts/`, and platform-engineering community talks. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); Syntasso offers commercial enterprise platform support separately. |
| **Sales Motion & Adoption Loop** | Sample `Promise` tutorials demonstrate multi-cluster self-service inside an hour. |
| **Ecosystem, Partnerships & Moats** | GitOps-first output model, `sdk/`, and strong alignment with platform-as-a-product practices. |
| **Retention, Expansion & Risks** | Heavy competition from `Crossplane`, `KubeVela`, and `Radius` limits OSS momentum. |

### Sharbh Counter-GTM Playbook

* **Zero local operator tax:** Sharbh keeps local developer builds free of platform-orchestration CRDs.
* **Immutable digest policy:** Reject mutable `latest` tags inside `srx-verify` reviews (`ADR-0008`).
* **Vaulted GitOps creds:** Store Git/S3 state-store credentials strictly inside `srx-vault`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Kratix Effective Today

* Provides a crisp **`Apache-2.0`** `Promise` CRD framework (`795` stars, `68` issues) outputting clean GitOps manifests for target clusters.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` operator-free while auditing `Promise` pipelines out-of-process (`ADR-0008`).
* **Pin & vault hygiene:** Enforces immutable SHA-256 digests and vaulted state-store secrets (`srx-vault`, `srx-verify`).
* **Transparent release caveat:** Flags the rolling `latest` tag quirk explicitly during upgrade audits.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Deploying mutable `latest` tags into production control planes.
* Granting unreviewed pipeline containers write access to fleet GitOps repositories.
* Shipping without a root-level `SECURITY.md` disclosure file.

---

## Primary Sources

* [syntasso/kratix Repository (Apache-2.0)](https://github.com/syntasso/kratix)
* [Kratix Official Site](https://kratix.io)
* [Kratix `LICENCE` (Apache-2.0)](https://github.com/syntasso/kratix/blob/main/LICENCE)

---

## Cross-References

* [Radius Dossier](../radius/README.md)
* [KubeVela Dossier](../kubevela/README.md)
* [kcp Dossier](../kcp/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
