# Emissary-ingress

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [emissary-ingress/emissary](https://github.com/emissary-ingress/emissary) *(`emissary-ingress.dev/`; formerly `datawire/ambassador`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` and `DEPENDENCY_LICENSES.md` verified)
* **Language / Stack:** **Go + Python + Envoy** CNCF Kubernetes-native API gateway (`api/`, `cmd/`, `pkg/`, `python/`, `charts/`, `deployments/`, `docker/`, `k8s/`, `manifests/`, `docs/`, `releng/`, `test/`, `tools/`, `DEPENDENCIES.md`, `DEPENDENCY_LICENSES.md`, `CHANGELOG.md`, `RELEASE.md`, `pyproject.toml`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Emissary-ingress** (`emissary-ingress/emissary`, alias `datawire/ambassador`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `emissary-ingress/emissary` | SPDX `Apache-2.0` | release `v4.2.0` | stars `4,531` | pushed `2026-12-23` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Driven via Kubernetes CRDs (`Mapping`, `Host`, `AuthService`), Helm (`charts/`), and `cmd/` gateway binary. |
| **TUI** | None | Headless Envoy control plane and proxy only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | Partial | Documentation hosted at `emissary-ingress.dev/`; ships Envoy diagnostics only. |
| **Mobile** | None | Cluster ingress/API gateway only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `4,531` stars, `720` forks, and `363` open issues on `emissary-ingress/emissary` (`main` branch).
* **Verified redirect alias:** `datawire/ambassador` redirects to `emissary-ingress/emissary`.
* **Verified release cadence:** `v4.2.0` (`2026-11-10`), `v4.2.0-rc.0` (`2026-11-06`, pre-release), `v4.1.0` (`2026-05-19`), and `v4.1.0-rc.0` (`2026-05-01`, pre-release), pushed `2026-12-23`.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; inspect CNCF/project docs upstream.

---

## Core Concepts and Technical Mechanisms

* **Envoy-backed Kubernetes ingress (`cmd/`, `pkg/`, `docker/`):** Translates declarative Kubernetes CRDs directly into live Envoy xDS routing configs.
* **Hybrid Go + Python control plane (`python/`, `pyproject.toml`, `go.mod`):** Retains legacy Python configuration translation components beside modern Go controllers.
* **Typed gateway CRDs (`api/`, `k8s/`, `manifests/`):** Configures `Host`, `Mapping`, TLS termination, rate limiting, and external `AuthService` hooks cleanly.
* **Helm & raw manifests (`charts/`, `deployments/`):** Packages cluster installation, RBAC, and webhook setups reproducibly.
* **License inventory (`DEPENDENCIES.md`, `DEPENDENCY_LICENSES.md`, `unparsable-packages.yaml`):** Tracks transitive Go/Python/C++ licenses explicitly.
* **Release engineering (`releng/`, `RELEASE.md`, `cog.toml`, `towncrier.toml`, `make-gorel.py`):** Automates changelogs and container builds across ~6-month minor cycles.
* **Community & contributor guides (`Community/`, `DevDocumentation/`, `docs/`):** Documents architecture internals and contribution workflows across `720` forks.
* **Test harness (`test/`, `tools/`, `.golangci.yml`):** Validates Envoy config generation, CRD conversions, and HTTP/gRPC routing paths.
* **Zero-downtime config reloads:** Updates Envoy listeners dynamically as services and `Mapping` resources scale up or down.
* **Established CNCF lineage:** Rebranded from `datawire/ambassador` to preserve vendor-neutral **`Apache-2.0`** API gateway stewardship.
* **Why Sharbh uses it as Interop:** Sharbh avoids running Envoy/Python control planes on developer workstations, and audits **`Apache-2.0`** `Emissary-ingress` strictly out-of-process for cluster edge routing (`ADR-0008`).

```mermaid
flowchart LR
    Client["External HTTPS / gRPC"] --> Envoy["Envoy Data Plane (Emissary v4.2.0)"]
    CRDs["Host / Mapping / AuthService CRDs"] --> CP["Go + Python Control Plane"]
    CP --> Envoy
    Envoy --> App["Cluster Services"]
    Sharbh["Sharbh / srx-verify (CRD & CVE Audit)"] --> CRDs
```

---

## Release Notes and Feature Evolution

* **`v4.2.0` (`2026-11-10`, pushed `2026-12-23`, `4,531` stars, `Apache-2.0`):** Latest minor release roughly 6 months after `v4.1.0` (`2026-05-19`), each preceded by RC builds (`v4.2.0-rc.0`, `v4.1.0-rc.0`).
* **Large issue backlog (`363` open issues):** Reflects hybrid Go/Python/Envoy maintenance burden across `720` forks.
* **Slower release cadence:** ~6-month gap between `v4.1.0` and `v4.2.0` warrants active Envoy CVE tracking between releases.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `charts/` Helm values, `manifests/` / `k8s/` CRDs (`Host`, `Mapping`, `TLSContext`), and `deployments/` YAML.
* **Security scope:** Vault TLS private keys and `AuthService` secrets strictly inside `srx-vault`, audit `Mapping` rewrites/timeouts in Git, and monitor embedded Envoy security advisories closely between ~6-month releases.
* **Keybindings:** None; Kubernetes CRDs and Envoy proxy.

---

## Developer Workflow Analysis

1. **Review CRD routing specs:** Inspect `Host` and `Mapping` YAML changes in Git to catch accidental public exposure.
2. **Vault TLS & auth secrets:** Keep edge TLS certificates and external auth keys inside `srx-vault` / cert-manager.
3. **Track Envoy CVE patches:** Check upstream Envoy version bundled inside `v4.2.0` against current security advisories.
4. **Archive gateway receipts:** Record deployed chart digests and routing diffs inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `4,531` stars, `720` forks, and `363` open issues on `emissary-ingress/emissary` (`Apache-2.0`).
* **Proxy p99 latency & RPS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Control-plane idle RSS (Go + Python + Envoy):** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Slow Envoy CVE propagation risk:** ~6-month gaps between `v4.1.0` and `v4.2.0` can leave embedded Envoy versions behind upstream urgent patch releases.
* **Dual Go + Python complexity:** Maintaining Python config translation inside a Go/Envoy pod enlarges memory footprint and transitive CVE surface.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` file; verify reporting channels upstream.

---

## Architectural Trade-offs and Limitations

* **Rich legacy `Ambassador` CRD maturity vs. Gateway API:** Proven across years of production clusters (`720` forks), yet carries custom CRD debt as Kubernetes standardizes on Gateway API (`Contour`, `Envoy Gateway`, `APISIX`).
* **Polyglot control plane vs. lean Go/Rust proxies:** Heavier than pure-Go or pure-Rust ingress controllers.
* **External `Interop` vs. embedded proxy:** Sharbh keeps edge gateways strictly out-of-process (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Mature **`Apache-2.0`** Envoy gateway (`4,531` stars, `720` forks). | Hybrid Go + Python control plane; `363` open issues. |
| Tracks `DEPENDENCY_LICENSES.md` and uses RC soak tags. | ~6-month release gaps; root lacks `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Strong installed base migrating off legacy `Ambassador`. | Kubernetes Gateway API (`Envoy Gateway`, `Contour`) wins greenfield. |
| Pairs well with `Coraza` WAF or `CrowdSec` at edge. | Faster-shipping peers close Envoy CVEs sooner. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Emissary-ingress` as a scoped **`Interop`** target for existing clusters while monitoring Envoy CVE freshness closely (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Emissary-ingress (`v4.2.0`) | Coraza (`v3.9.0`) | Contour (`contour`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go + Python + Envoy | Go (WAF library) | Go + Envoy | Pure Rust (`srx-verify`) |
| Primary focus | K8s API gateway | OWASP CRS WAF | K8s ingress/Gateway | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams manage Envoy scaling, TLS rotation, and periodic minor upgrades.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants declarative Kubernetes CRDs configuring Envoy routing, TLS, and external auth services.
* **SRE / operator:** Wants zero-downtime route reloads and license visibility (`DEPENDENCY_LICENSES.md`).
* **Developer:** Wants self-service `Mapping` definitions in namespace repos without editing central proxy configs.
* **Switching costs and lock-in:** High — large estates of custom `Mapping`/`Host`/`Filter` CRDs take effort to migrate to Gateway API.

---

## STRIDE Threat Model

| Category | Risk in Emissary-ingress (`v4.2.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Misconfigured `Host` steals traffic or TLS | Scope namespace CRD ownership via RBAC |
| **Tampering** | Unreviewed `Mapping` exposes internal service | Require Git PR review and `srx-verify` checks |
| **Repudiation** | Unlogged auth bypass or route edit | Audit cluster admission and Envoy access logs |
| **Information Disclosure** | TLS key or auth secret leaked in YAML | Manage certs/keys via cert-manager and `srx-vault` |
| **Denial of Service** | Envoy CVE or missing rate limit crashes edge | Track Envoy advisories and enforce rate caps |
| **Elevation of Privilege** | Bypassed `AuthService` reaches admin API | Keep backend authz strict beyond edge gateway |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Embedded Envoy CVE unpatched | Critical | Medium | Edge compromise/DoS | SBOM / advisory scan | Apply patched image or restrict exposed routes |
| Bad `Mapping` exposes internal API | High | Medium | Data/admin leak | External scan / review | Revert `Mapping` CRD and audit access logs |
| Python translation crash on CRD | High | Low | Config reload stall | Control-plane error log | Roll back offending CRD and check `v4.2.0` logs |
| TLS cert expiry drops traffic | High | Low | Site outage | Cert expiry monitor | Renew cert via automated issuer |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Platform teams running Envoy-based Kubernetes ingress with existing `Ambassador` CRD investments. |
| **Positioning & Messaging** | Markets "Open source Kubernetes-native API gateway for microservices built on the Envoy Proxy" (`emissary-ingress.dev/`). |
| **Distribution & Acquisition Channels** | Distributed via `emissary-ingress/emissary` (`4,531` stars), Helm `charts/`, and CNCF ecosystem. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); commercial edge control products operate outside core repo. |
| **Sales Motion & Adoption Loop** | Namespace `Mapping` CRDs give teams fast self-service route onboarding on Kubernetes. |
| **Ecosystem, Partnerships & Moats** | Deep `720`-fork installed base, Envoy data plane, and CNCF lineage. |
| **Retention, Expansion & Risks** | Slow release cadence and Gateway API shift push greenfield users to alternatives. |

### Sharbh Counter-GTM Playbook

* **Zero local proxy tax:** Keep developer workstations free of Envoy/Python gateway pods.
* **Freshness auditing:** Flag slow ~6-month release gaps and embedded Envoy CVE exposure in `srx-verify`.
* **Defense-in-depth:** Pair optional edge gateways with strict backend authz and `srx-vault` (`ADR-0008`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Emissary-ingress Effective Today

* Combines battle-tested Envoy routing (`4,531` stars, `720` forks) with expressive `Host`/`Mapping` CRDs and `DEPENDENCY_LICENSES.md` under **`Apache-2.0`**.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` pure Rust while auditing cluster gateway CRDs out-of-process (`ADR-0008`).
* **CVE freshness checks:** Tracks embedded Envoy versions explicitly against the ~6-month release rhythm.
* **Secret containment:** Vaults TLS/OIDC credentials inside `srx-vault`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Shipping a hybrid Go + Python control plane where a single lean Rust/Go binary suffices.
* Leaving ~6-month gaps between urgent Envoy data-plane security updates.
* Shipping without a root-level `SECURITY.md` disclosure file.

---

## Primary Sources

* [emissary-ingress/emissary Repository (Apache-2.0)](https://github.com/emissary-ingress/emissary)
* [Emissary-ingress Official Site](https://emissary-ingress.dev/)
* [Emissary-ingress `v4.2.0` Release Notes](https://github.com/emissary-ingress/emissary/releases/tag/v4.2.0)
* [Emissary-ingress `LICENSE` (Apache-2.0)](https://github.com/emissary-ingress/emissary/blob/main/LICENSE)

---

## Cross-References

* [Coraza Dossier](../coraza/README.md)
* [Contour Dossier](../contour/README.md)
* [APISIX Dossier](../apisix/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
