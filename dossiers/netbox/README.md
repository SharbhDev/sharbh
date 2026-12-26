# NetBox

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [netbox-community/netbox](https://github.com/netbox-community/netbox) *(`netboxlabs.com/products/netbox/`; formerly `digitalocean/netbox`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE.txt` and `NOTICE` verified)
* **Language / Stack:** **Python (Django)** network automation, IPAM, and DCIM source of truth (`netbox/`, `contrib/`, `docs/`, `scripts/`, `pyproject.toml`, `requirements.txt`, `base_requirements.txt`, `requirements_testing.txt`, `mkdocs.yml`, `upgrade.sh`, `THREAT_MODEL.md`, `SECURITY.md`, `AI_POLICY.md`, `AGENTS.md`, `CLAUDE.md`, `.claude/`, `CHANGELOG.md`, `NOTICE`, `LICENSE.txt`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **NetBox** (`netbox-community/netbox`, alias `digitalocean/netbox`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `netbox-community/netbox` | SPDX `Apache-2.0` | release `v4.7.8` | stars `22,215` | pushed `2026-12-24` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Django management CLI, upgrade automation (`upgrade.sh`), and `scripts/` operational helpers. |
| **TUI** | None | Web app and REST/GraphQL APIs only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md`, `CLAUDE.md`, and `.claude/` contributor metadata. |
| **Web** | Full | Full Django web UI (`netbox/`) for IPAM, racks, cables, VLANs, and virtual infrastructure. |
| **Mobile** | None | Responsive browser UI only; no native mobile app. |
| **Tablet** | None | Browser UI only; no native tablet app. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `22,215` stars, `3,223` forks, and `250` open issues on `netbox-community/netbox` (`main` branch).
* **Verified redirect alias:** `digitalocean/netbox` redirects to `netbox-community/netbox`.
* **Verified release cadence:** `v4.7.8` (`2026-12-22`), `v4.8.0-beta1` (`2026-12-14`, pre-release), `v4.7.7` (`2026-12-08`), and `v4.7.6` (`2026-11-24`), pushed `2026-12-24`.
* **Exemplary security & AI governance:** Root tracks `THREAT_MODEL.md`, `SECURITY.md`, `AI_POLICY.md`, `AGENTS.md`, `CLAUDE.md`, and `NOTICE`.

---

## Core Concepts and Technical Mechanisms

* **Authoritative IPAM & DCIM data model (`netbox/`):** Models IP prefixes, VLANs, VRFs, racks, cables, power feeds, and devices as structured relational state.
* **REST & GraphQL automation APIs:** Exposes typed read/write endpoints driving Ansible, Terraform, `Salt`, and custom CI automation cleanly.
* **Published threat model (`THREAT_MODEL.md`, `SECURITY.md`):** Documents authentication, plugin execution, and tenant boundary risks explicitly at repo root.
* **Custom scripts & reports (`scripts/`, `contrib/`):** Extends validation checks and operational imports reproducibly alongside Django migrations.
* **Python packaging discipline (`pyproject.toml`, `requirements.txt`, `base_requirements.txt`, `requirements_testing.txt`):** Separates runtime, base, and test dependencies cleanly.
* **Biweekly patch rhythm (`v4.7.6`–`v4.7.8`):** Delivers rapid security and bug fixes while staging `v4.8.0-beta1` transparently.
* **Upgrade tooling (`upgrade.sh`, `CHANGELOG.md`):** Automates virtual-env migrations, static asset collection, and breaking-change checks.
* **AI contribution policy (`AI_POLICY.md`, `AGENTS.md`, `CLAUDE.md`, `.claude/`):** Sets explicit quality and review expectations for agent-assisted contributions.
* **Comprehensive documentation (`docs/`, `mkdocs.yml`, `.readthedocs.yaml`):** Maintains versioned user, API, and plugin guides with translation hooks (`.tx/`).
* **Commercial cloud option without lock-in:** Core stays permissive **`Apache-2.0`** while optional NetBox Cloud operates separately.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer workstations free of Django/PostgreSQL inventory servers, and queries **`Apache-2.0`** `NetBox` strictly out-of-process with vaulted tokens and change-reviewed writes (`ADR-0008`).

```mermaid
flowchart LR
    Eng["Engineer / Sharbh (Read-Only Interop)"] --> API["NetBox REST / GraphQL (v4.7.8, Apache-2.0)"]
    API --> Core["netbox/ (IPAM, DCIM, VLANs)"]
    Core --> DB["PostgreSQL + Redis (Server Fleet)"]
    Auto["Salt / Tinkerbell / Ansible"] --> API
    Vault["srx-vault (Scoped API Tokens)"] --> Eng
```

---

## Release Notes and Feature Evolution

* **`v4.7.8` (`2026-12-22`, pushed `2026-12-24`, `22,215` stars, `Apache-2.0`):** Latest biweekly patch following `v4.7.7` (`2026-12-08`) and `v4.7.6` (`2026-11-24`).
* **`v4.8.0-beta1` (`2026-12-14`, pre-release):** Previews next minor branch ahead of stable promotion.
* **Major OSS adoption (`22,215` stars, `3,223` forks):** Industry-standard network source of truth with `250` open issues.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Django settings inside `netbox/`, `pyproject.toml`, `requirements.txt`, `upgrade.sh`, and `mkdocs.yml`.
* **Security scope:** Store NetBox API tokens strictly inside `srx-vault`, enforce read-only tokens by default for developer/agent queries, restrict plugin installation to audited code, and require change-review approvals before write mutations.
* **Keybindings:** Standard browser navigation inside Django web views.

---

## Developer Workflow Analysis

1. **Issue scoped read token:** Provision least-privilege read-only API tokens inside `srx-vault`.
2. **Query topology cleanly:** Pull subnet, rack, VLAN, or device facts via REST/GraphQL before infra changes.
3. **Gate state mutations:** Route inventory updates through PR-reviewed scripts rather than unreviewed ad-hoc edits.
4. **Archive change receipts:** Record snapshot diffs and automation job IDs inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `22,215` stars, `3,223` forks, and `250` open issues on `netbox-community/netbox` (`Apache-2.0`).
* **GraphQL query latency at enterprise scale:** `Unmeasured` inside the Sharbh benchmark harness.
* **Server idle RSS (Gunicorn + Postgres + Redis):** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `THREAT_MODEL.md`, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Custom script & plugin RCE risk:** Allowing untrusted admins to upload `scripts/` or third-party Django plugins executes arbitrary Python directly inside the NetBox server process.
* **Stale token exposure:** Long-lived write tokens shared across CI pipelines widen network-automation blast radius sharply.
* **Database upgrade friction:** Running `v4.x` minor upgrades requires disciplined PostgreSQL backups and careful plugin compatibility testing (`v4.8.0-beta1`).

---

## Architectural Trade-offs and Limitations

* **Rich relational source of truth vs. server ops burden:** Gives authoritative modeling for IPAM/DCIM across racks and clouds, yet requires operating Django, PostgreSQL, Redis, and background workers.
* **Human-edited UI vs. pure GitOps:** Web UI edits can drift from automated scripts unless change events and webhooks are audited continuously.
* **External `Interop` vs. embedded runtime:** Sharbh keeps `NetBox` strictly out-of-process (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Industry-leading **`Apache-2.0`** SoT (`22,215` stars, `3,223` forks). | Requires Django + PostgreSQL + Redis stack to operate. |
| Ships `THREAT_MODEL.md`, `SECURITY.md`, `AI_POLICY.md`. | Third-party plugins carry arbitrary Python exec risk. |

| Opportunities | Threats |
| :--- | :--- |
| Anchors AI-assisted network automation with structured facts. | Commercial forks (`Nautobot`) and SaaS tools compete directly. |
| Biweekly `v4.7.x` patches keep enterprise trust strong. | Rapid minor bumps strain custom plugin compatibility. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `NetBox` as a read-mostly **`Interop`** inventory API with vaulted tokens and gated write mutations (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | NetBox (`v4.7.8`) | Tinkerbell (`v0.26.0`) | Salt (`v3008.7`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Python (Django) | Go (K8s controllers) | Python (fleet engine) | Pure Rust (`srx-verify`) |
| Primary focus | IPAM/DCIM source of truth | Bare-metal provisioning | Config/remote exec | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams pay for PostgreSQL/Redis hosting, upgrades, and optional commercial cloud plans.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants one authoritative REST/GraphQL inventory linking racks, IP prefixes, VLANs, and VMs.
* **SRE / operator:** Wants explicit `THREAT_MODEL.md` hygiene, safe upgrades (`upgrade.sh`), and webhook audit trails.
* **Developer:** Wants read-only IP/DNS/topology lookups during network debugging without editing spreadsheets.
* **Switching costs and lock-in:** High — large IPAM/DCIM databases and custom plugin workflows demand careful migration planning.

---

## STRIDE Threat Model

| Category | Risk in NetBox (`v4.7.8`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Stolen long-lived API token | Vault short-lived scoped tokens inside `srx-vault` |
| **Tampering** | Unauthorized IPAM/VLAN mutation | Default agents read-only; gate writes via PR review |
| **Repudiation** | Unattributed web UI inventory change | Audit NetBox changelog and export event receipts |
| **Information Disclosure** | Full rack/IP layout exposed publicly | Place behind SSO/VPN and enforce object permissions |
| **Denial of Service** | Heavy GraphQL/script query stalls DB | Rate-limit API queries and isolate worker queues |
| **Elevation of Privilege** | Malicious Django plugin runs Python | Allowlist audited plugins and restrict admin roles |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Write token leaked to agent/CI | High | Medium | Bad infra automation | Secret scan (`srx-verify`) | Revoke token and replace with read-only scope |
| Plugin breaks during `v4.x` upgrade | High | Medium | Server downtime | Staging `upgrade.sh` test | Restore DB backup and pin compatible plugin |
| Untrusted `scripts/` executes code | Critical | Low | Server takeover | Admin/code review | Remove script and restrict execution RBAC |
| SoT drifts from live switch state | Medium | High | Automation conflicts | Periodic reconciliation | Audit diffs and reconcile via reviewed PR |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Network engineering, datacenter ops, and platform teams replacing spreadsheets with structured IPAM/DCIM. |
| **Positioning & Messaging** | Markets "The premier source of truth powering network automation" (`netboxlabs.com/products/netbox/`). |
| **Distribution & Acquisition Channels** | Distributed via `netbox-community/netbox` (`22,215` stars), GitHub releases, and NetBox Cloud trials. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); NetBox Labs monetizes hosted cloud and enterprise extensions separately. |
| **Sales Motion & Adoption Loop** | Self-hosted OSS adoption graduates into managed NetBox Cloud for multi-team enterprises. |
| **Ecosystem, Partnerships & Moats** | Massive `3,223`-fork community, rich plugin ecosystem, `THREAT_MODEL.md`, and Ansible/Terraform integrations. |
| **Retention, Expansion & Risks** | Deep relational data gravity anchors retention; `Nautobot` competes for enterprise support buyers. |

### Sharbh Counter-GTM Playbook

* **Zero local Django/Postgres tax:** Keep developer workstations fast and self-contained inside `srx-verify`.
* **Read-only default `Interop`:** Give agents scoped read access while gating inventory mutations behind approvals (`ADR-0008`).
* **Vaulted API creds:** Keep all NetBox tokens inside `srx-vault`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes NetBox Effective Today

* Sets the **`Apache-2.0`** industry standard (`22,215` stars, `3,223` forks) for IPAM/DCIM with `THREAT_MODEL.md`, `SECURITY.md`, `AI_POLICY.md`, and REST/GraphQL APIs.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Queries topology read-only out-of-process without embedding Python web stacks (`ADR-0008`).
* **Credential containment:** Isolates API tokens strictly inside `srx-vault`.
* **Change-review discipline:** Blocks autonomous write mutations against live source-of-truth records.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Granting long-lived write tokens to local developer tools or agents.
* Allowing unreviewed third-party plugins to execute arbitrary Python.
* Requiring PostgreSQL and Redis daemons for lightweight local lookups.

---

## Primary Sources

* [netbox-community/netbox Repository (Apache-2.0)](https://github.com/netbox-community/netbox)
* [NetBox Product Page](https://netboxlabs.com/products/netbox/)
* [NetBox `v4.7.8` Release Notes](https://github.com/netbox-community/netbox/releases/tag/v4.7.8)
* [NetBox `THREAT_MODEL.md`](https://github.com/netbox-community/netbox/blob/main/THREAT_MODEL.md)
* [NetBox `LICENSE.txt` (Apache-2.0)](https://github.com/netbox-community/netbox/blob/main/LICENSE.txt)

---

## Cross-References

* [Tinkerbell Dossier](../tinkerbell/README.md)
* [Multus CNI Dossier](../multus/README.md)
* [Salt Dossier](../salt/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
