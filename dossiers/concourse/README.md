# Concourse

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [concourse/concourse](https://github.com/concourse/concourse) *(`concourse-ci.org`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE.md` and `NOTICE.md` verified)
* **Language / Stack:** **Go + Web UI (`web/`)** container-based CI/CD automation system (`atc/`, `cmd/`, `fly/`, `worker/`, `tsa/`, `skymarshal/`, `go-concourse/`, `go-archive/`, `flag/`, `tracing/`, `vars/`, `web/`, `integration/`, `testflight/`, `topgun/`, `hack/`, `go.mod`, `go.sum`, `docker-compose.yml`, `Dockerfile`, `webpack.config.js`, `package.json`, `yarn.lock`, `SECURITY.md`, `NOTICE.md`, `LICENSE.md`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Concourse** (`concourse/concourse`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `concourse/concourse` | SPDX `Apache-2.0` | release `v8.3.4` | stars `7,950` | pushed `2026-12-26` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `fly` CLI (`fly/`) manages teams, pipelines, builds, hijacks, and encrypted vars interactively. |
| **TUI** | Partial | Terminal build log streaming (`fly watch`) and interactive container attach (`fly intercept`). |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | Full | Ships bundled DAG pipeline visualization UI (`web/`, `webpack.config.js`). |
| **Mobile** | None | Browser-based server/CI platform only. |
| **Tablet** | None | No native tablet app. |
| **TV** | Partial | Pipeline status wallboard grid works well on wide browser displays. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `7,950` stars, `923` forks, and `70` open issues on `concourse/concourse` (`master` branch).
* **Verified release cadence:** `v8.3.4` (`2026-11-24`), `v8.3.3` (`2026-11-03`), `v8.3.2` (`2026-10-23`), and `v8.3.1` (`2026-09-28`), pushed `2026-12-26`.
* **Security & attribution files:** Root tracks `SECURITY.md`, `NOTICE.md`, `LICENSE.md`, `CODE_OF_CONDUCT.md`, and `CONTRIBUTING.md`.
* **Lean backlog (`70` open issues):** Mature Go CI/CD codebase with `testflight/`, `topgun/`, and `integration/` suites.

---

## Core Concepts and Technical Mechanisms

* **Air Traffic Controller (`atc/`):** Schedules declarative YAML pipelines, tracks resource versions, and serves the REST API and web UI.
* **Interactive CLI (`fly/`):** Sets pipelines, triggers jobs, watches logs, and debugs failing containers directly from developer terminals.
* **Ephemeral worker runtime (`worker/`):** Runs every build task inside an isolated clean container with explicit inputs and outputs.
* **SSH worker registration (`tsa/`):** Authenticates and registers remote Concourse workers safely over mutual SSH tunnels.
* **Auth & OIDC gateway (`skymarshal/`):** Enforces team-scoped RBAC and external identity provider login flows.
* **Typed Go SDK (`go-concourse/`):** Exposes programmatic pipeline control for external automation and operators.
* **Credential interpolation (`vars/`):** Separates pipeline YAML definitions from secret managers via `((var))` placeholders.
* **OpenTelemetry tracing (`tracing/`):** Instruments scheduling latency, resource checks, and build execution spans cleanly.
* **Archive & flag helpers (`go-archive/`, `flag/`):** Handles reproducible artifact streaming and structured CLI configuration flags.
* **Bundled web DAG UI (`web/`, `package.json`, `yarn.lock`, `webpack.config.js`):** Renders declarative resource-to-job graphs visually.
* **Multi-tier verification (`integration/`, `testflight/`, `topgun/`):** Tests pipelines, worker failover, and auth boundaries end to end.
* **Why Sharbh uses it as Interop:** Sharbh runs local agent loops natively without server-side CI daemons, and interacts with **`Apache-2.0`** `Concourse` strictly out-of-process via `fly` (`ADR-0008`).

```mermaid
flowchart LR
    Dev["Developer / Sharbh (fly CLI)"] --> ATC["atc/ (Pipeline Scheduler, v8.3.4)"]
    Auth["skymarshal/ (OIDC & Teams)"] --> ATC
    ATC --> TSA["tsa/ (SSH Tunnel)"]
    TSA --> W["worker/ (Ephemeral Containers)"]
    Vars["External Vault (vars/ Placeholders)"] --> ATC
```

---

## Release Notes and Feature Evolution

* **`v8.3.4` (`2026-11-24`, pushed `2026-12-26`, `7,950` stars, `Apache-2.0`):** Latest monthly patch hardening the `v8.3` release line.
* **`v8.3.3` (`2026-11-03`), `v8.3.2` (`2026-10-23`), and `v8.3.1` (`2026-09-28`):** Consistent 3–4 week patch cadence across `923` forks.
* **Active mature maintenance (`70` open issues):** Long-running CI/CD engine with clean `SECURITY.md` and `NOTICE.md`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `flag/` server flags, `docker-compose.yml` reference topology, `vars/` credential templates, and `~/.flyrc` client target config.
* **Security scope:** Never commit pipeline secrets inside plain `vars` YAML files; route secrets strictly through external secret managers or `srx-vault`, enforce team-scoped `skymarshal/` RBAC, and rotate `tsa/` SSH keys regularly.
* **Keybindings:** Standard terminal controls inside `fly watch` and `fly intercept`.

---

## Developer Workflow Analysis

1. **Authenticate scoped target:** Log in to the target Concourse team via `fly login` using OIDC/SSO tokens.
2. **Validate pipeline YAML:** Check declarative resource/job definitions and confirm zero hardcoded secrets in `vars` files.
3. **Trigger and observe build:** Run `fly set-pipeline`, stream logs via `fly watch`, and inspect container state with `fly intercept` when authorized.
4. **Record build receipts:** Archive pipeline digests and release outputs inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `7,950` stars, `923` forks, and `70` open issues on `concourse/concourse` (`Apache-2.0`).
* **Scheduler & worker idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Container startup overhead:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Plaintext `vars` file risk:** Using `--load-vars-from` with local YAML files easily leaks credentials into Git or workstation disks if developers bypass external secret managers.
* **Database & state dependency:** Running `atc/` requires a managed PostgreSQL database and persistent worker cleanup discipline.
* **Frontend build supply chain:** Root `package.json`/`yarn.lock` JS bundle expands transitive vulnerability surface relative to pure-Rust CLIs.

---

## Architectural Trade-offs and Limitations

* **Immutable container reproducibility vs. operational weight:** Strict clean-room container jobs cut "works on my machine" drift, yet require operating PostgreSQL, `atc/`, `tsa/`, and `worker/` fleets.
* **Custom YAML DSL vs. ecosystem plugins:** Declarative resource model stays clean, though teams miss huge turnkey action marketplaces.
* **External `Interop` vs. embedded engine:** Sharbh keeps `Concourse` external via `fly` (`ADR-0008`) to avoid pulling CI servers into `srxd`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** container-first CI (`7,950` stars, `70` issues). | Requires PostgreSQL, `atc/`, `tsa/`, and worker infrastructure. |
| Strong `fly` UX, `skymarshal/` RBAC, and `tracing/` OTel support. | Smaller turnkey plugin marketplace than GitHub Actions. |

| Opportunities | Threats |
| :--- | :--- |
| Reproducible air-gapped CI for regulated enterprise teams. | `Woodpecker CI`, `Tekton`, and hosted CI dominate greenfield teams. |
| `fly intercept` accelerates complex build debugging cleanly. | Heavy worker maintenance drives migration to serverless runners. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Concourse` available as a scoped **`Interop`** CI target via `fly`, enforcing external secret managers and team RBAC (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Concourse (`v8.3.4`) | Woodpecker CI (`v3.21.0`) | Spinnaker (`spinnaker-release-2026.2.7`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go + Web UI | Go (CI server/agent) | Java/Kotlin + TS + Go | Pure Rust (`srx-verify`) |
| Primary focus | Container CI/CD DAGs | Lightweight CI | Multi-cloud CD | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams fund PostgreSQL, `atc/` server compute, and ephemeral CI worker pools.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants immutable, reproducible container CI pipelines with zero hidden workspace state between builds.
* **SRE / operator:** Wants explicit `tsa/` SSH worker auth, `skymarshal/` OIDC team isolation, and OTel `tracing/`.
* **Developer:** Wants rapid terminal log streaming (`fly watch`) and live failing-container inspection (`fly intercept`).
* **Switching costs and lock-in:** Moderate — custom Concourse resource YAML requires translation when moving to Tekton or GitHub Actions.

---

## STRIDE Threat Model

| Category | Risk in Concourse (`v8.3.4`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Stolen `fly` token or `tsa/` worker key | Short-lived OIDC tokens and rotated SSH keys |
| **Tampering** | Unreviewed pipeline YAML update | Require Git PR review and `srx-verify` checks |
| **Repudiation** | Unlogged manual job trigger or hijack | Audit `fly` actions and team logs centrally |
| **Information Disclosure** | Secrets committed in `vars` YAML files | Block plain vars; inject secrets via external Vault/`srx-vault` |
| **Denial of Service** | Heavy build exhausts shared worker disk | Enforce worker quotas and automated volume GC |
| **Elevation of Privilege** | Privileged task container escapes worker | Isolate privileged jobs to dedicated worker pools |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Secret leaked via local `vars` file | High | Medium | Cred compromise | Secret scan (`srx-verify`) | Rotate creds and move to Vault backend |
| PostgreSQL outage halts `atc/` | High | Low | All CI stalled | Healthcheck alert | Restore DB and verify pending resource checks |
| Stale worker key blocks registration | Medium | Medium | Reduced CI capacity | `tsa/` auth error | Rotate worker keypair and re-register |
| Disk exhaustion on worker cache | Medium | Medium | Failed container jobs | Disk usage alert | Prune volumes and expand worker storage |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Platform teams running self-hosted, reproducible, air-gapped CI/CD pipelines. |
| **Positioning & Messaging** | Markets "A container-based automation system written in Go" (`concourse-ci.org`). |
| **Distribution & Acquisition Channels** | Distributed via `concourse/concourse` (`7,950` stars), GitHub releases, Docker images, and `fly` binaries. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Local `docker-compose.yml` trial plus `fly` workflow converts teams valuing reproducibility. |
| **Ecosystem, Partnerships & Moats** | Decade-tested `v8.3.x` stability, `923` forks, and clean `atc/`/`worker/` separation. |
| **Retention, Expansion & Risks** | Hosted CI convenience erodes self-hosted CI share outside regulated teams. |

### Sharbh Counter-GTM Playbook

* **Zero local CI daemon:** Run fast local verification directly inside `srx-verify` and `srx-sandbox`.
* **Vault-only secrets:** Reject plaintext `vars` YAML files and store tokens inside `srx-vault`.
* **Scoped `fly` interop:** Allow optional out-of-process pipeline triggers under team-scoped RBAC (`ADR-0008`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Concourse Effective Today

* Provides a mature **`Apache-2.0`** container-first CI/CD engine (`7,950` stars, `70` issues) with `atc/`, `fly/`, `tsa/`, `skymarshal/`, and `tracing/`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Invokes `Concourse` cleanly through `fly` without embedding server CI stacks into `srxd` (`ADR-0008`).
* **Strict secret hygiene:** Replaces local `vars` YAML files with `srx-vault` / external secret managers.
* **Local-first preflight:** Runs build, lint, and test gates locally before dispatching remote CI pipelines.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring PostgreSQL and multi-service CI servers for local developer verification.
* Encouraging plaintext `vars` credential files beside pipeline YAML.
* Sharing overly broad privileged worker pools across untrusted branches.

---

## Primary Sources

* [concourse/concourse Repository (Apache-2.0)](https://github.com/concourse/concourse)
* [Concourse Official Site](https://concourse-ci.org)
* [Concourse `v8.3.4` Release Notes](https://github.com/concourse/concourse/releases/tag/v8.3.4)
* [Concourse `LICENSE.md` (Apache-2.0)](https://github.com/concourse/concourse/blob/master/LICENSE.md)

---

## Cross-References

* [Spinnaker Dossier](../spinnaker/README.md)
* [Woodpecker CI Dossier](../woodpecker/README.md)
* [werf Dossier](../werf/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
