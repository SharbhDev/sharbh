# Pinniped

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [vmware/pinniped](https://github.com/vmware/pinniped) *(`pinniped.dev`; formerly `vmware-tanzu/pinniped`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Go** Kubernetes OIDC/LDAP/Active Directory authentication suite (`apis/`, `cmd/`, `deploy/`, `generated/`, `hack/`, `internal/`, `pkg/`, `proposals/`, `public/`, `site/`, `test/`, `SECURITY.md`, `SCOPE.md`, `GOVERNANCE.md`, `ROADMAP.md`, `ADOPTERS.md`, `MAINTAINERS.md`, `Dockerfile`, `.golangci.yaml`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Pinniped** (`vmware/pinniped`, alias `vmware-tanzu/pinniped`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `vmware/pinniped` | SPDX `Apache-2.0` | release `v0.48.0` | stars `743` | pushed `2026-12-25` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `pinniped` Go client CLI (`cmd/`) plugs into `kubectl` exec-credential flows for short-lived cluster login. |
| **TUI** | None | Browser-based SSO/device flow driven from CLI commands. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | Partial | Supervisor serves OIDC login callbacks and docs hosted at `pinniped.dev`. |
| **Mobile** | None | Cluster authentication infrastructure only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `743` stars, `89` forks, and `102` open issues on `vmware/pinniped` (`main` branch).
* **Verified redirect alias:** `vmware-tanzu/pinniped` redirects to `vmware/pinniped`.
* **Verified release cadence:** `v0.48.0` (`2026-11-13`), `v0.47.0` (`2026-07-08`), `v0.46.0` (`2026-05-11`), and `v0.45.0` (`2026-03-30`), pushed `2026-12-25`.
* **Clear governance & scope files:** Root tracks `SECURITY.md`, `SCOPE.md`, `GOVERNANCE.md`, `ROADMAP.md`, `ADOPTERS.md`, `MAINTAINERS.md`, and `proposals/`.

---

## Core Concepts and Technical Mechanisms

* **Pinniped Supervisor (`apis/`, `internal/`, `pkg/`):** Acts as a central OIDC issuer translating upstream OIDC, LDAP, or Active Directory identities for multi-cluster login.
* **Pinniped Concierge:** Validates short-lived credentials inside workload clusters and issues ephemeral client certificates or impersonation tokens without API server restarts.
* **Dynamic `kubectl` exec plugin (`cmd/`):** Replaces long-lived static admin kubeconfigs with refreshable short-lived user sessions cleanly.
* **Typed Kubernetes APIs (`apis/`, `generated/`):** Configures identity providers, federation domains, and token exchange policies declaratively as CRDs.
* **Impersonation proxy mode:** Authenticates requests safely even on managed clusters where direct API Server OIDC flags cannot be edited.
* **Deployment manifests (`deploy/`, `Dockerfile`):** Packages Supervisor and Concierge controllers cleanly with reproducible container images.
* **Explicit scope boundaries (`SCOPE.md`, `proposals/`):** Documents supported authentication flows and architectural proposals transparently.
* **Security & governance files (`SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `ADOPTERS.md`, `MAINTAINERS.md`):** Guides release triage and disclosure across `89` forks.
* **Verification suites (`test/`, `hack/`, `.golangci.yaml`):** Exercises OIDC/LDAP token exchange, cert rotation, and impersonation RBAC continuously.
* **Public docs site (`site/`, `public/`):** Publishes step-by-step identity-provider integration guides at `pinniped.dev`.
* **Why Sharbh uses it as Interop:** Sharbh keeps developer credentials contained inside `srx-vault` and identity flows clean, and invokes **`Apache-2.0`** `Pinniped` strictly out-of-process for short-lived cluster auth (`ADR-0008`).

```mermaid
flowchart LR
    Dev["Developer / kubectl (pinniped CLI)"] --> Sup["Supervisor (v0.48.0, OIDC Issuer)"]
    IdP["Upstream OIDC / LDAP / AD"] --> Sup
    Sup --> Con["Concierge (Short-Lived Certs / Proxy)"]
    Con --> API["K8s API Server (Zero Static Admin Keys)"]
    Sharbh["Sharbh / srx-vault (Token Scope)"] --> Dev
```

---

## Release Notes and Feature Evolution

* **`v0.48.0` (`2026-11-13`, pushed `2026-12-25`, `743` stars, `Apache-2.0`):** Latest quarterly release following `v0.47.0` (`2026-07-08`), `v0.46.0` (`2026-05-11`), and `v0.45.0` (`2026-03-30`).
* **Steady enterprise cadence:** Consistent ~2–3 month minor releases with active `main`-branch maintenance (`2026-12-25`).
* **Transparent roadmap (`ROADMAP.md`, `SCOPE.md`):** Clear boundaries around authentication vs. authorization across `102` open issues.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `deploy/` Supervisor/Concierge manifests, `FederationDomain` and `JWTAuthenticator` CRDs, and `pinniped` CLI kubeconfig exec sections.
* **Security scope:** Vault upstream OIDC/LDAP bind client secrets strictly inside `srx-vault` (never plaintext YAML), enforce short token lifetimes, rotate Supervisor signing keys, and review impersonation RBAC carefully.
* **Keybindings:** None; CLI exec-credential plugin and web login callback.

---

## Developer Workflow Analysis

1. **Eliminate static admin kubeconfigs:** Replace shared client-cert admin files with `pinniped` `v0.48.0` exec-plugin kubeconfigs.
2. **Vault IdP client secrets:** Keep OIDC client secrets and LDAP bind credentials exclusively inside `srx-vault`.
3. **Authenticate per session:** Complete SSO login once to obtain short-lived scoped cluster tokens.
4. **Audit auth posture:** Verify token lifetimes and Supervisor TLS certs regularly inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `743` stars, `89` forks, and `102` open issues on `vmware/pinniped` (`Apache-2.0`).
* **Token exchange latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Supervisor/Concierge idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **High-value impersonation privilege:** Concierge impersonation mode holds broad Kubernetes impersonation RBAC, making strict input validation and CVE patching essential.
* **Upstream IdP client-secret sprawl:** Misconfigured OIDC or LDAP bind secrets stored in plain Git manifests compromise cluster login federation.
* **Broadcom/VMware ecosystem risk:** Smaller external fork base (`89` forks, `743` stars) concentrates stewardship inside one primary corporate sponsor.

---

## Architectural Trade-offs and Limitations

* **Kubernetes-native CRD auth vs. Dex:** Offers cleaner multi-cluster federation and managed-cluster impersonation than standalone `Dex`, yet carries a smaller community than `Dex`.
* **Authentication only vs. full RBAC:** Deliberately delegates authorization (`SCOPE.md`) to Kubernetes RBAC or external policy engines.
* **External `Interop` vs. embedded auth server:** Sharbh avoids embedding OIDC/LDAP brokers inside `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** K8s auth (`SECURITY.md`, `SCOPE.md`). | Concentrated corporate sponsorship (`89` forks, `743` stars). |
| Works without API Server flag edits via Concierge. | Impersonation proxy holds elevated cluster RBAC. |

| Opportunities | Threats |
| :--- | :--- |
| Replaces risky static admin kubeconfigs across fleets. | `Dex`, `Keycloak`, and cloud IAM login plugins compete. |
| Pairs smoothly with short-lived developer agent workflows. | Vendor roadmap shifts deter multi-year bets. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Pinniped` as an optional **`Interop`** Kubernetes SSO target while vaulting IdP secrets and verifying short token lifetimes (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Pinniped (`v0.48.0`) | CrowdSec (`v1.8.3`) | Coraza (`v3.9.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`MIT`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (K8s controllers) | Go (IDS/IPS + WAF) | Go (WAF library) | Pure Rust (`srx-vault`) |
| Primary focus | K8s OIDC/LDAP login | Collaborative IPS/bot | OWASP CRS HTTP WAF | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams operate tiny Supervisor/Concierge pods and TLS certs.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants standardized OIDC/LDAP cluster login across dozens of clusters without touching API Server flags.
* **SRE / operator:** Wants zero static admin kubeconfigs floating across developer laptops and CI runners.
* **Developer:** Wants seamless `kubectl` SSO login with automatic short-lived token refresh.
* **Switching costs and lock-in:** Low — clients switch back to `Dex` or native cloud exec plugins cleanly by updating kubeconfigs.

---

## STRIDE Threat Model

| Category | Risk in Pinniped (`v0.48.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Phished OIDC callback or forged token | Enforce TLS, strict redirect URIs, and MFA at IdP |
| **Tampering** | Altered `FederationDomain` CRD | Restrict auth CRD writes strictly to cluster admins |
| **Repudiation** | Shared kubeconfig hides operator identity | Map per-user OIDC claims into K8s audit logs |
| **Information Disclosure** | LDAP bind/OIDC client secret leaked | Store secrets exclusively inside `srx-vault` |
| **Denial of Service** | Supervisor outage blocks new logins | Deploy HA replicas and alert on cert expiry |
| **Elevation of Privilege** | Concierge impersonation RBAC abused | Keep Concierge isolated and patched at `v0.48.0+` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Supervisor TLS cert expires | High | Medium | New cluster logins fail | Cert expiry monitor | Renew TLS cert and restart if needed |
| IdP client secret rotated out-of-sync | High | Medium | Auth errors across fleet | Login failure spike | Sync rotated secret through `srx-vault` |
| Concierge impersonation bug | Critical | Low | Cluster privilege risk | Security advisory scan | Patch immediately and audit API server logs |
| Stale static kubeconfig left behind | Medium | High | Bypassed SSO posture | `srx-verify` hygiene | Revoke legacy certs and enforce Pinniped login |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Enterprise Kubernetes platform teams standardizing OIDC/LDAP login across self-managed and managed clusters. |
| **Positioning & Messaging** | Markets "The easy, secure way to log in to your Kubernetes clusters" (`pinniped.dev`). |
| **Distribution & Acquisition Channels** | Distributed via `vmware/pinniped` (`743` stars), GitHub releases, and Tanzu/platform bundles. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Zero API-server-flag deployment makes piloting SSO across existing clusters straightforward. |
| **Ecosystem, Partnerships & Moats** | Clean CRD design, Concierge impersonation mode, `SECURITY.md`, and `SCOPE.md`. |
| **Retention, Expansion & Risks** | Heavy competition from `Dex` and cloud-native IAM auth plugins caps standalone mindshare. |

### Sharbh Counter-GTM Playbook

* **Vault-first local identity:** Keep tokens and secrets strictly scoped inside `srx-vault` with short TTLs.
* **No static admin keys:** Flag long-lived client-cert kubeconfigs during `srx-verify` audits.
* **Vendor-neutral `Interop`:** Treat `Pinniped` and `Dex` interchangeably outside `srxd` (`ADR-0008`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Pinniped Effective Today

* Provides clean **`Apache-2.0`** multi-cluster Kubernetes SSO (`743` stars, `v0.48.0`) with Supervisor, Concierge, `SECURITY.md`, and `SCOPE.md`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Invokes `pinniped` strictly via `kubectl` exec-credential flows (`ADR-0008`).
* **Credential hygiene:** Stores upstream OIDC/LDAP bind secrets inside `srx-vault`.
* **Short-lived session enforcement:** Audits static kubeconfig leftovers and token TTLs via `srx-verify`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Relying on long-lived static admin client certificates on developer machines.
* Storing IdP client secrets in plaintext cluster manifests.
* Concentrating cluster auth architecture inside a single-vendor ecosystem.

---

## Primary Sources

* [vmware/pinniped Repository (Apache-2.0)](https://github.com/vmware/pinniped)
* [Pinniped Official Site](https://pinniped.dev)
* [Pinniped `v0.48.0` Release Notes](https://github.com/vmware/pinniped/releases/tag/v0.48.0)
* [Pinniped `LICENSE` (Apache-2.0)](https://github.com/vmware/pinniped/blob/main/LICENSE)

---

## Cross-References

* [Dex Dossier](../dex/README.md)
* [Coraza Dossier](../coraza/README.md)
* [CrowdSec Dossier](../crowdsec/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
