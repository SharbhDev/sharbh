# CrowdSec

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec) *(`docs.crowdsec.net`)*
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE` verified)
* **Language / Stack:** **Go** open-source IDS/IPS, WAF, and bot detection engine (`cmd/`, `pkg/`, `config/`, `build/`, `scripts/`, `test/`, `wizard.sh`, `debian`, `rpm`, `SECURITY.md`, `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `Makefile`, `.golangci.yml`, `.yamllint`, `azure-pipelines.yml`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **CrowdSec** (`crowdsecurity/crowdsec`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `crowdsecurity/crowdsec` | SPDX `MIT` | release `v1.8.3` | stars `16,343` | pushed `2026-12-25` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `cscli` manages hubs, parsers, scenarios, decisions, allowlists, metrics, and bouncer API keys. |
| **TUI** | Partial | Structured `cscli` tabular dashboards and live alert/metric views in terminal sessions. |
| **Desktop GUI** | None | No bundled desktop UI inside the OSS repo. |
| **IDE** | Partial | Ships `AGENTS.md` and `CLAUDE.md` contributor guidance. |
| **Web** | Partial | Optional external Cloud Console; core repo exposes Local API (LAPI) only. |
| **Mobile** | None | Server/perimeter security engine only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `16,343` stars, `822` forks, and `254` open issues on `crowdsecurity/crowdsec` (`master` branch).
* **Verified release cadence:** `v1.8.3` (`2026-12-07`), `v1.8.3-rc2` (`2026-12-02`, pre-release), `v1.8.3-rc1` (`2026-11-25`, pre-release), and `v1.8.2` (`2026-10-26`), pushed `2026-12-25`.
* **Cross-platform packaging:** Root ships `debian`, `rpm`, `wizard.sh`, `build/`, and `azure-pipelines.yml`.
* **Security & agent docs:** Root includes `SECURITY.md`, `AGENTS.md`, `CLAUDE.md`, `.golangci.yml`, and `.yamllint`.

---

## Core Concepts and Technical Mechanisms

* **Decoupled detection & remediation (`cmd/`, `pkg/`):** Separates log-parsing security engine from enforcement bouncers (firewall, Nginx, Envoy, K8s ingress).
* **Local API (LAPI) architecture:** Coordinates alerts, ban decisions, and allowlists across distributed agents and bouncers cleanly.
* **Interactive admin CLI (`cscli`):** Installs scenarios, inspects active bans, manages machine tokens, and audits bouncer health.
* **Declarative parsers & scenarios (`config/`):** Detects brute-force, scraping, scan, and exploit patterns across Linux, Windows, Docker, and Kubernetes logs.
* **Crowdsourced blocklist integration (opt-in):** Optionally exchanges anonymized attack signals with CrowdSec Central API for shared IP reputation.
* **WAF / AppSec integration:** Supports inline HTTP exploit inspection alongside classic log-based IDS/IPS rules.
* **Multi-OS packaging (`debian`, `rpm`, `wizard.sh`, `build/`):** Simplifies host rollouts across Linux servers and Windows hosts cleanly.
* **Explicit security disclosure (`SECURITY.md`):** Documents reporting procedures and coordinated vulnerability handling.
* **CI & lint hygiene (`.golangci.yml`, `.yamllint`, `azure-pipelines.yml`, `test/`):** Enforces Go static checks, YAML validity, and integration suites.
* **Active RC testing discipline (`v1.8.3-rc1`, `rc2`):** Soaks release candidates before cutting final `v1.8.x` patches.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer machines free of host-banning IPS daemons, and interacts with **`MIT`** `CrowdSec` strictly out-of-process with vaulted LAPI keys and opt-in telemetry (`ADR-0008`).

```mermaid
flowchart LR
    Logs["Host / K8s / HTTP Logs"] --> CS["CrowdSec Engine (v1.8.3, MIT)"]
    CS --> LAPI["Local API (Vaulted Keys)"]
    Allow["Strict Operator Allowlists"] --> LAPI
    LAPI --> Bouncer["Bouncers (Firewall / Proxy / WAF)"]
    CAPI["Central API (Opt-In Only)"] -.-> CS
```

---

## Release Notes and Feature Evolution

* **`v1.8.3` (`2026-12-07`, pushed `2026-12-25`, `16,343` stars, `MIT`):** Latest stable release after `v1.8.3-rc2` (`2026-12-02`), `v1.8.3-rc1` (`2026-11-25`), and `v1.8.2` (`2026-10-26`).
* **Strong OSS momentum (`16,343` stars, `822` forks):** Widely deployed modern alternative to `fail2ban` with `254` open issues.
* **Consistent RC validation:** Publishes release candidates 1–2 weeks before stable tags.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `config/` YAML profiles, LAPI credentials, allowlists, and `cscli` hub configs.
* **Security scope:** Vault LAPI and bouncer API keys strictly inside `srx-vault`, configure explicit operator/VPN allowlists so automated bans cannot lock out admins, and disable Central API sharing in air-gapped or strict-privacy deployments.
* **Keybindings:** None; CLI (`cscli`) and background daemon.

---

## Developer Workflow Analysis

1. **Seed allowlists first:** Add office, VPN, and CI egress CIDRs to explicit allowlists before enabling blocking bouncers.
2. **Start alert-only mode:** Validate custom `config/` scenarios before activating firewall enforcement.
3. **Vault LAPI credentials:** Store machine and bouncer tokens strictly inside `srx-vault`.
4. **Control telemetry posture:** Keep Central API sharing strictly opt-in and record configuration snapshots in `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `16,343` stars, `822` forks, and `254` open issues on `crowdsecurity/crowdsec` (`MIT`).
* **Log-parsing throughput & memory RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **False-positive ban rate:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Self-lockout / DoS risk:** Missing allowlists or spoofed client IPs can trigger automated bans blocking legitimate admins, CI runners, or NAT gateways.
* **Out-of-band telemetry concern:** Opting into the Central API sends attacker IP/scenario signals externally, which violates strict air-gap or confidential network rules unless disabled.
* **Privileged bouncer scope:** Firewall bouncers (`nftables`/`iptables`) modify host networking directly and require strict isolation from untrusted agents.

---

## Architectural Trade-offs and Limitations

* **Collaborative threat intel vs. strict air-gap privacy:** Shared IP blocklists cut internet bot noise dramatically, yet lose their network-effect advantage when running offline.
* **Modern Go LAPI vs. simple `fail2ban`:** Better multi-host scaling and WAF support, though heavier to configure for a single bastion box.
* **External `Interop` vs. embedded daemon:** Sharbh avoids embedding IPS engines or firewall bouncers into `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Popular **`MIT`** IDS/IPS + WAF (`16,343` stars, `822` forks). | Misconfigured allowlists cause self-lockouts or outages. |
| Decoupled LAPI + bouncers across Linux, Windows, K8s. | Central API telemetry requires explicit opt-in governance. |

| Opportunities | Threats |
| :--- | :--- |
| Natural perimeter upgrade path beyond legacy `fail2ban`. | Cloud WAF/CDN bot protection bundles simplify ops. |
| Strong RC discipline (`v1.8.3-rc1`/`rc2`) and `SECURITY.md`. | Commercial console upsells may fragment OSS workflows. |

* **Strategic takeaway:** Keep **`MIT`** `CrowdSec` as an optional perimeter **`Interop`** IPS with vaulted LAPI keys, strict allowlists, and explicit telemetry opt-in (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | CrowdSec (`v1.8.3`) | Coraza (`v3.9.0`) | Pinniped (`v0.48.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (IDS/IPS + WAF) | Go (WAF library) | Go (K8s auth) | Pure Rust (`srx-policy`) |
| Primary focus | Collaborative IPS/bot | OWASP CRS HTTP WAF | K8s OIDC/LDAP login | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`MIT`** OSS cost; commercial tiers monetize managed consoles and extended blocklists outside the core repo.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants multi-host automated IP blocking and bot mitigation across reverse proxies and Kubernetes ingress.
* **SRE / operator:** Wants auditable `cscli` decision history, strict allowlists, and clean separation between log detection and firewall enforcement.
* **Developer:** Wants assurance that CI runners or VPN exits are allowlisted cleanly before blocking goes live.
* **Switching costs and lock-in:** Low — declarative parsers and bouncers remove cleanly without altering application code.

---

## STRIDE Threat Model

| Category | Risk in CrowdSec (`v1.8.3`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Spoofed client IP triggers victim ban | Trust `X-Forwarded-For` strictly from edge proxies |
| **Tampering** | Rogue bouncer API key injects fake bans | Vault keys inside `srx-vault` and rotate regularly |
| **Repudiation** | Unrecorded manual ban removal | Audit `cscli` commands and LAPI decision logs |
| **Information Disclosure** | External Central API leaks internal signals | Disable Central API by default for air-gap/private nets |
| **Denial of Service** | Automated ban locks out admin/NAT IP | Enforce mandatory CIDR allowlists before blocking |
| **Elevation of Privilege** | Firewall bouncer abused to edit host rules | Isolate bouncer hosts/RBAC from dev workspaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Admin/VPN IP banned accidentally | High | Medium | Ops access blocked | Ban alert / `cscli` | Unban via out-of-band console; add allowlist |
| LAPI key leaked to untrusted host | High | Low | Unauthorized decisions | Secret scan (`srx-verify`) | Revoke machine/bouncer key in `cscli` |
| Central API enabled on air-gap net | Medium | Low | Policy violation | Egress audit | Disable CAPI enrollment in config |
| Bouncer stops syncing decisions | Medium | Medium | Enforcement gap | `cscli metrics` alert | Restart bouncer and check LAPI TLS |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Self-hosted Linux, Docker, and Kubernetes operators seeking modern IDS/IPS and bot blocking. |
| **Positioning & Messaging** | Markets "Open-source IDS/IPS, WAF and bot detection ... with a crowdsourced blocklist" (`docs.crowdsec.net`). |
| **Distribution & Acquisition Channels** | Distributed via `crowdsecurity/crowdsec` (`16,343` stars), `debian`/`rpm` packages, containers, and hub. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); CrowdSec sells commercial console seats and enterprise blocklist feeds. |
| **Sales Motion & Adoption Loop** | Single-host `cscli` install proves attack-blocking value immediately, expanding across proxy fleets. |
| **Ecosystem, Partnerships & Moats** | Massive `16,343`-star adoption, broad bouncer ecosystem, and crowdsourced IP reputation flywheel. |
| **Retention, Expansion & Risks** | Cloud-managed WAF/bot platforms compete for teams outsourcing perimeter operations. |

### Sharbh Counter-GTM Playbook

* **Local-first zero-daemon posture:** Sharbh keeps local developer boxes free of host-banning IPS agents.
* **Privacy-first defaults:** Disable external Central API telemetry automatically in air-gapped environments (`ADR-0008`).
* **Allowlist-before-block:** Flag missing CIDR allowlists during `srx-verify` reviews.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes CrowdSec Effective Today

* Offers a mature **`MIT`** IDS/IPS, WAF, and bot-defense engine (`16,343` stars, `822` forks) with clean LAPI/bouncer separation and RC discipline.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` free of firewall/IPS daemons while auditing perimeter setups (`ADR-0008`).
* **Vaulted LAPI credentials:** Stores machine and bouncer keys strictly inside `srx-vault`.
* **Fail-closed privacy:** Requires explicit opt-in before enabling Central API signal sharing.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Enabling automated IP banning without mandatory admin/CI allowlists.
* Sending outbound telemetry automatically from air-gapped or private clusters.
* Storing LAPI or bouncer API keys in plaintext configuration files.

---

## Primary Sources

* [crowdsecurity/crowdsec Repository (MIT)](https://github.com/crowdsecurity/crowdsec)
* [CrowdSec Documentation](https://docs.crowdsec.net)
* [CrowdSec `v1.8.3` Release Notes](https://github.com/crowdsecurity/crowdsec/releases/tag/v1.8.3)
* [CrowdSec `LICENSE` (MIT)](https://github.com/crowdsecurity/crowdsec/blob/master/LICENSE)

---

## Cross-References

* [Coraza Dossier](../coraza/README.md)
* [Pinniped Dossier](../pinniped/README.md)
* [Kubeshark Dossier](../kubeshark/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
