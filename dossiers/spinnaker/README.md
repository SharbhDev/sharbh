# Spinnaker

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [spinnaker/spinnaker](https://github.com/spinnaker/spinnaker) *(`spinnaker.io`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Java/Kotlin (Gradle) + TypeScript (`deck/`) + Go (`spin/`)** multi-cloud continuous delivery platform (`clouddriver/`, `orca/`, `deck/`, `gate/`, `front50/`, `echo/`, `fiat/`, `igor/`, `kayenta/`, `keel/`, `kork/`, `rosco/`, `spin/`, `spinnaker-kustomize/`, `spinnaker-gradle-project/`, `examples/`, `plans/`, `build.gradle`, `kotlin.gradle`, `versions.gradle`, `MONOREPO.md`, `RELEASE.md`, `CODE_STYLE.md`, `AGENTS.md`, `CLAUDE.md`, `.mergify.yml`, `.clog.toml`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Spinnaker** (`spinnaker/spinnaker`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `spinnaker/spinnaker` | SPDX `Apache-2.0` | release `spinnaker-release-2026.2.7` | stars `9,825` | pushed `2026-12-23` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `spin` Go CLI (`spin/`) manages applications, pipelines, and executions over the `gate/` API. |
| **TUI** | None | No bundled terminal UI inside the monorepo. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md`, `CLAUDE.md`, `.run/`, and `.editorconfig` developer metadata. |
| **Web** | Full | Ships `deck/` web console for multi-cloud pipeline management and canary inspection. |
| **Mobile** | None | Enterprise browser CD platform only. |
| **Tablet** | None | No native tablet app. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `9,825` stars, `1,292` forks, and `77` open issues on `spinnaker/spinnaker` (`main` branch).
* **Verified multi-track releases:** `spinnaker-release-2026.2.7` (`2026-12-01`), `spinnaker-release-2026.3.4` (`2026-12-01`), `spinnaker-release-2026.4.3` (`2026-11-30`), and `spinnaker-release-2026.2.6` (`2026-11-20`), pushed `2026-12-23`.
* **Consolidated monorepo (`MONOREPO.md`):** Unifies microservices (`clouddriver/`, `orca/`, `deck/`, `gate/`, `front50/`, `echo/`, `fiat/`, `igor/`, `kayenta/`, `keel/`, `kork/`, `rosco/`, `spin/`).
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` file; check project docs and advisories for reporting rules.

---

## Core Concepts and Technical Mechanisms

* **Multi-cloud driver (`clouddriver/`):** Abstracts deployments, rollbacks, and cloud account caching across AWS, GCP, Azure, and Kubernetes.
* **Pipeline orchestrator (`orca/`):** Executes multi-stage delivery DAGs with manual judgments, retries, and rollback stages reliably.
* **API gateway (`gate/`):** Exposes authenticated REST endpoints consumed by both `deck/` and the `spin/` CLI.
* **Authorization service (`fiat/`):** Enforces fine-grained RBAC across cloud accounts, applications, and pipeline executions.
* **Metadata store (`front50/`):** Persists application configs, pipeline templates, and service account definitions durably.
* **Event & notification hub (`echo/`):** Processes webhooks, cron triggers, Slack/email notifications, and audit events.
* **Automated canary analysis (`kayenta/`):** Compares baseline and canary metric windows statistically before promoting production traffic.
* **CI trigger bridge (`igor/`):** Polls external CI systems, artifact registries, and Docker/Helm repositories to fire pipelines.
* **Image bakery (`rosco/`):** Bakes immutable VM and artifact images reproducibly before cloud rollout stages.
* **Web UI & CLI (`deck/`, `spin/`):** Pairs a visual multi-cloud delivery dashboard with a Go CLI for Git-managed pipeline specs.
* **Shared JVM foundation (`kork/`, `keel/`, `spinnaker-gradle-project/`, `spinnaker-kustomize/`):** Consolidates shared libraries, declarative delivery, Gradle tooling, and Kustomize installs.
* **Why Sharbh uses it as Interop:** Sharbh keeps local workspaces free of heavy JVM CD microservice fleets, and interacts with **`Apache-2.0`** `Spinnaker` strictly out-of-process via `spin` and `gate` (`ADR-0008`).

```mermaid
flowchart LR
    Dev["Developer / Sharbh (spin CLI)"] --> Gate["gate/ (API Gateway)"]
    Gate --> Fiat["fiat/ (RBAC Authz)"]
    Gate --> Orca["orca/ (Pipeline Engine)"]
    Orca --> CD["clouddriver/ (Multi-Cloud IAM)"]
    Orca --> Kay["kayenta/ (Canary Analysis)"]
```

---

## Release Notes and Feature Evolution

* **`spinnaker-release-2026.2.7` (`2026-12-01`, pushed `2026-12-23`, `9,825` stars, `Apache-2.0`):** Latest patch on the `2026.2` track alongside parallel `2026.3.4` (`2026-12-01`) and `2026.4.3` (`2026-11-30`) releases.
* **Active monorepo maintenance (`MONOREPO.md`, `77` open issues):** Consolidated Gradle/Kotlin/Go/TS monorepo simplifies cross-service patches across `1,292` forks.
* **Multi-track support:** Concurrent `2026.2.x`, `2026.3.x`, and `2026.4.x` branches let enterprises pace upgrades safely.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `spinnaker-kustomize/`, `examples/`, `gradle.properties`, `versions.gradle`, `MONOREPO.md`, and `spin` client config.
* **Security scope:** Enforce `fiat/` least-privilege RBAC across all pipelines and cloud accounts, keep `clouddriver/` IAM credentials strictly isolated from developer agents, and terminate TLS + SSO cleanly in front of `gate/`.
* **Keybindings:** None; web console and `spin` CLI.

---

## Developer Workflow Analysis

1. **Authenticate via `spin`:** Connect to `gate/` using SSO/OIDC credentials scoped by `fiat/` roles.
2. **Manage pipelines as code:** Validate pipeline specs and canary configs in Git before updating `front50/`.
3. **Gate production promotions:** Require `kayenta/` statistical checks or explicit human approval stages before rollouts.
4. **Archive release receipts:** Record deployed artifact digests and pipeline IDs inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `9,825` stars, `1,292` forks, and `77` open issues on `spinnaker/spinnaker` (`Apache-2.0`).
* **Full microservice fleet RAM/CPU footprint:** `Unmeasured` inside the Sharbh benchmark harness (historically heavy multi-JVM stack).
* **`spin` CLI cold-start latency:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **High-value `clouddriver/` IAM blast radius:** Broad cloud credentials inside `clouddriver/` turn any `fiat/` RBAC misconfiguration into cross-account production deployment risk.
* **Heavy multi-service CVE surface:** Maintaining over a dozen JVM, TypeScript, and Go microservices multiplies patch and dependency audit workload.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` file; verify current vulnerability reporting procedures upstream.

---

## Architectural Trade-offs and Limitations

* **Multi-cloud maturity vs. operational weight:** Proven across massive AWS/GCP/K8s fleets with `kayenta/` canaries, yet far heavier than GitOps controllers like `Argo CD` or `Flux` for pure Kubernetes teams.
* **UI-driven pipelines vs. pure GitOps:** Imperative edits in `deck/` drift from Git unless enforced through `spin/` and CI checks.
* **External `Interop` vs. embedded runtime:** Sharbh keeps `Spinnaker` strictly external (`ADR-0008`) to protect its `<= 180 MiB` PSS desktop budget.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Mature **`Apache-2.0`** multi-cloud CD (`9,825` stars, `1,292` forks). | Heavy multi-JVM microservice footprint (`12+` services). |
| Built-in `kayenta/` canaries, `fiat/` RBAC, and `MONOREPO.md`. | Root lacks `SECURITY.md`; complex upgrades across tracks. |

| Opportunities | Threats |
| :--- | :--- |
| Fits large enterprises spanning VMs, AWS, GCP, and K8s. | `Argo CD`/`Rollouts`, `Flux`, and `KubeVela` win K8s-first teams. |
| Monorepo consolidation speeds cross-service security fixes. | High ops cost pushes smaller orgs to lighter GitOps stacks. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Spinnaker` strictly as an optional enterprise **`Interop`** CD target via `spin`/`gate`, enforcing `fiat/` RBAC and isolating `clouddriver/` IAM creds (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Spinnaker (`spinnaker-release-2026.2.7`) | Concourse (`v8.3.4`) | Argo Rollouts (`argo-rollouts`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Java/Kotlin + TS + Go | Go + Web UI | Go (K8s controller) | Pure Rust (`srx-verify`) |
| Primary focus | Multi-cloud CD + canaries | Container CI/CD | K8s progressive delivery | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; highest infrastructure and SRE maintenance TCO among peer CD tools due to multi-JVM service fleet.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants unified multi-cloud deployment governance with `kayenta/` canary scoring and `fiat/` RBAC across VM and K8s estates.
* **SRE / operator:** Wants audited rollback pipelines, `echo/` alerting, and parallel release tracks (`2026.2.x`–`2026.4.x`).
* **Developer:** Wants clear stage visibility in `deck/` or automated pipeline triggers through `spin/` without direct cloud IAM keys.
* **Switching costs and lock-in:** High — complex `orca/` JSON pipelines, `rosco/` bakery configs, and `clouddriver/` account mappings require significant effort to migrate.

---

## STRIDE Threat Model

| Category | Risk in Spinnaker (`spinnaker-release-2026.2.7`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged webhook hits `echo/` or `gate/` | Require SSO/OIDC and signed webhook secrets |
| **Tampering** | Unreviewed `deck/` pipeline mutation | Manage specs via Git + `spin/` with `srx-verify` |
| **Repudiation** | Unattributed prod rollout or override | Audit `echo/` events and `fiat/` identity logs |
| **Information Disclosure** | `clouddriver/` caches expose sensitive metadata | Enforce strict `fiat/` read scopes per team |
| **Denial of Service** | `orca/` queue backlog stalls releases | Monitor queue depth and isolate batch pipelines |
| **Elevation of Privilege** | Agent gains write access to `clouddriver/` IAM | Deny direct IAM access; scope `spin` tokens strictly |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `fiat/` RBAC misconfig grants prod deploy | Critical | Low | Cross-account prod | Policy/RBAC audit | Revoke role and enforce least privilege |
| `clouddriver/` cache lag hides rollout | Medium | Medium | Stale UI/deploy errors | Sync latency alert | Restart agent shard and verify cloud state |
| Unpatched JVM dep across microservices | High | Medium | Fleet exposure | SBOM / Trivy scan | Bump to latest `2026.x` release patch |
| Drift between Git and `deck/` pipeline | Medium | High | Unexpected deploy | Git-vs-`front50/` diff | Re-apply declarative pipeline via `spin` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Large enterprises running multi-cloud VM, container, and Kubernetes fleets needing centralized release governance. |
| **Positioning & Messaging** | Markets "Multi-cloud continuous delivery platform for releasing software changes with high velocity and confidence" (`spinnaker.io`). |
| **Distribution & Acquisition Channels** | Distributed via `spinnaker/spinnaker` (`9,825` stars), `spinnaker-kustomize/`, and GitHub releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); enterprise consulting/managed platforms operate externally. |
| **Sales Motion & Adoption Loop** | Adopted top-down by platform teams standardizing `kayenta/` canary checks and multi-cloud RBAC. |
| **Ecosystem, Partnerships & Moats** | Deep cloud integrations (`clouddriver/`), `1,292` forks, and battle-tested `orca/` orchestration. |
| **Retention, Expansion & Risks** | High migration cost retains incumbents, yet heavy ops burden limits net-new greenfield adoption. |

### Sharbh Counter-GTM Playbook

* **Zero local JVM fleet:** Keep Sharbh desktop/daemon memory strictly within `<= 180 MiB` PSS without local CD servers.
* **Scoped `spin` interop:** Trigger approved enterprise pipelines out-of-process with isolated `fiat/` roles (`ADR-0008`).
* **Git-first verification:** Keep release specs, digests, and receipts auditable inside Git and `srx-verify`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Spinnaker Effective Today

* Offers a battle-tested **`Apache-2.0`** multi-cloud CD monorepo (`9,825` stars, `77` issues) unifying `clouddriver/`, `orca/`, `kayenta/`, `fiat/`, `deck/`, and `spin/`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Communicates solely through `spin` / `gate` without pulling JVM CD fleets near `srxd` (`ADR-0008`).
* **Least-privilege isolation:** Keeps `clouddriver/` cloud IAM keys strictly separated from developer agent workspaces.
* **Receipt discipline:** Archives release pipeline IDs and artifact digests inside `srx-verify`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring `12+` heavyweight microservices for standard Kubernetes or local deployments.
* Allowing unreviewed imperative UI edits (`deck/`) to drift from Git truth.
* Shipping without a root-level `SECURITY.md` disclosure file.

---

## Primary Sources

* [spinnaker/spinnaker Repository (Apache-2.0)](https://github.com/spinnaker/spinnaker)
* [Spinnaker Official Site](https://spinnaker.io)
* [Spinnaker `spinnaker-release-2026.2.7` Release Notes](https://github.com/spinnaker/spinnaker/releases/tag/spinnaker-release-2026.2.7)
* [Spinnaker `MONOREPO.md`](https://github.com/spinnaker/spinnaker/blob/main/MONOREPO.md)
* [Spinnaker `LICENSE` (Apache-2.0)](https://github.com/spinnaker/spinnaker/blob/main/LICENSE)

---

## Cross-References

* [Concourse Dossier](../concourse/README.md)
* [Argo Rollouts Dossier](../argo-rollouts/README.md)
* [KubeVela Dossier](../kubevela/README.md)
* [Karmada Dossier](../karmada/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
