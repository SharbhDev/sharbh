# Metal3 Bare Metal Operator

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [metal3-io/baremetal-operator](https://github.com/metal3-io/baremetal-operator)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` and `DCO` verified)
* **Language / Stack:** **Go** CNCF bare-metal host provisioning operator for Kubernetes (`apis/`, `cmd/`, `config/`, `internal/`, `pkg/`, `ironic-deployment/`, `template/`, `docs/`, `examples/`, `hack/`, `releasenotes/`, `test/`, `tools/`, `main.go`, `DCO`, `SECURITY_CONTACTS`, `OWNERS`, `OWNERS_ALIASES`, `AGENTS.md`, `PROJECT`, `Tiltfile`, `tilt-provider.json`, `.zizmor.yml`, `renovate.json`, `Dockerfile`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Metal3** (`metal3-io/baremetal-operator`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `metal3-io/baremetal-operator` | SPDX `Apache-2.0` | release `v0.15.0` | stars `766` | pushed `2026-12-21` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Driven via Kubernetes `BareMetalHost` CRDs (`apis/`), Kustomize (`config/`), and Cluster API providers. |
| **TUI** | None | Headless Kubernetes operator only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md`, `Tiltfile`, and `tilt-provider.json` developer metadata. |
| **Web** | None | Documentation lives in `docs/`. |
| **Mobile** | None | Datacenter bare-metal Kubernetes operator only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `766` stars, `351` forks, and `64` open issues on `metal3-io/baremetal-operator` (`main` branch).
* **Verified release cadence:** `v0.15.0` (`2026-12-21`), `v0.14.4` (`2026-12-17`), `v0.13.8` (`2026-12-17`), and `v0.15.0-rc.1` (`2026-12-15`, pre-release).
* **CI & supply-chain hygiene:** Root includes `.zizmor.yml` (GitHub Actions security linter), `DCO`, `SECURITY_CONTACTS`, `OWNERS`, `OWNERS_ALIASES`, and `renovate.json`.
* **Multi-branch LTS discipline:** Backports patches simultaneously across `v0.13.x`, `v0.14.x`, and `v0.15.x`.

---

## Core Concepts and Technical Mechanisms

* **`BareMetalHost` CRD controller (`apis/`, `cmd/`, `internal/`, `pkg/`):** Models physical servers declaratively in Kubernetes with inspection, provisioning, and deprovisioning states.
* **OpenStack Ironic integration (`ironic-deployment/`):** Delegates BMC/Redfish/IPMI boot, virtual media, and disk imaging safely to Ironic services.
* **Cluster API synergy (`PROJECT`, `Tiltfile`, `tilt-provider.json`):** Lets enterprises manage bare-metal nodes with the same declarative Cluster API workflows as cloud VMs.
* **GitHub Actions security linting (`.zizmor.yml`):** Audits CI workflow definitions continuously for supply-chain injection flaws.
* **DCO-only open governance (`DCO`, `OWNERS`, `OWNERS_ALIASES`, `SECURITY_CONTACTS`):** Keeps review ownership and security reporting contacts transparent across `351` forks.
* **Structured release notes (`releasenotes/`):** Documents breaking CRD migrations and backport patches across `v0.13.x`–`v0.15.x`.
* **Declarative Kustomize templates (`config/`, `template/`, `examples/`):** Packages operator RBAC, webhooks, and Ironic manifests reproducibly.
* **Automated dependency hygiene (`renovate.json`, `.golangci.yaml`):** Keeps Go modules and lint gates current continuously.
* **End-to-end verification (`test/`, `hack/`, `tools/`):** Tests host state transitions, BMC emulation, and webhook validations reliably.
* **High fork ratio (`351` forks / `766` stars):** Reflects strong telecom, OpenShift, and enterprise bare-metal adoption.
* **Why Sharbh uses it as Interop:** Sharbh keeps developer machines free of Ironic/BMC provisioning stacks, and interacts with **`Apache-2.0`** `Metal3` strictly out-of-process behind human reprovision approvals (`ADR-0008`).

```mermaid
flowchart LR
    Op["Operator / Sharbh (Approval Gate)"] --> BMH["BareMetalHost CRD (v0.15.0, Apache-2.0)"]
    BMH --> BMO["baremetal-operator (Go Controller)"]
    BMO --> Ironic["ironic-deployment/ (Provisioning Net)"]
    Ironic --> BMC["Server BMC / Redfish (Vaulted Creds)"]
    Vault["srx-vault (BMC Secrets)"] --> BMO
```

---

## Release Notes and Feature Evolution

* **`v0.15.0` (`2026-12-21`, `766` stars, `Apache-2.0`):** Latest minor release alongside backport patches `v0.14.4` (`2026-12-17`) and `v0.13.8` (`2026-12-17`).
* **Active RC testing (`v0.15.0-rc.1`, `2026-12-15`):** Disciplined release engineering and multi-branch maintenance.
* **Low backlog (`64` open issues):** Focused CNCF bare-metal project with `.zizmor.yml` CI hardening.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `config/` Kustomize overlays, `ironic-deployment/` manifests, `BareMetalHost` CRD specs, and `examples/`.
* **Security scope:** Store all BMC/Redfish/IPMI credentials strictly inside `srx-vault`, isolate Ironic provisioning networks onto dedicated VLANs, and require explicit human approval before applying destructive host deprovisioning or wipe specs.
* **Keybindings:** None; Kubernetes CRD operator.

---

## Developer Workflow Analysis

1. **Isolate provisioning VLAN:** Keep `ironic-deployment/` network boot and virtual media strictly off production LANs.
2. **Vault BMC credentials:** Bind Redfish/IPMI credentials via `srx-vault` and short-lived secret syncs rather than plaintext YAML.
3. **Verify host selector & image:** Audit target MAC/BMC addresses and OS image SHA-256 digests before applying `BareMetalHost` specs.
4. **Gate deprovisioning:** Require manual sign-off before removing live hosts and archive receipts inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `766` stars, `351` forks, and `64` open issues on `metal3-io/baremetal-operator` (`Apache-2.0`).
* **Server inspect-to-provision latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Operator + Ironic idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY_CONTACTS`, and NVD for current CVEs (no CVEs invented).
* **Irreversible disk-wipe blast radius:** Editing or deleting a `BareMetalHost` spec with wrong selectors can wipe active production disks via Ironic cleaning steps.
* **Ironic operational weight:** Unlike unified `Tinkerbell`, pairing Go controllers with Python/OpenStack Ironic expands runtime complexity and patch surface.
* **BMC credential compromise:** Broad Redfish/IPMI secrets inside cluster namespaces give attackers out-of-band server power and firmware control.

---

## Architectural Trade-offs and Limitations

* **Enterprise Cluster API maturity vs. stack weight:** Proven across OpenShift and telco fleets (`351` forks, 3 active release lines), yet heavier to bootstrap than `Tinkerbell` for small labs.
* **Hardware vendor matrix:** Redfish/IPMI firmware inconsistencies drive persistent edge-case debugging across server vendors.
* **External `Interop` vs. embedded controller:** Sharbh keeps bare-metal provisioning strictly out-of-process (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Mature **`Apache-2.0`** CNCF operator (`351` forks, 3 LTS lines). | Requires OpenStack Ironic stack alongside Go operator. |
| Strong `.zizmor.yml`, `DCO`, `SECURITY_CONTACTS` hygiene. | Wrong `BareMetalHost` edit risks live disk wipe. |

| Opportunities | Threats |
| :--- | :--- |
| De-facto Cluster API bare-metal bridge for telco/edge. | `Tinkerbell`, `MAAS`, and `Talos` compete for simpler labs. |
| Multi-branch patch support reassures regulated buyers. | Hardware firmware bugs raise long-term support cost. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Metal3` as a human-gated bare-metal **`Interop`** target paired with vaulted BMC secrets and VLAN isolation (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Metal3 (`v0.15.0`) | Tinkerbell (`v0.26.0`) | NetBox (`v4.7.8`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (+ Ironic) | Go (unified server) | Python (Django) | Pure Rust (`srx-verify`) |
| Primary focus | CAPI bare-metal host | PXE/BMC workflows | IPAM/DCIM SoT | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams operate management cluster, Ironic pods, and dedicated provisioning VLANs.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants Cluster API-compatible bare-metal lifecycle management unified across enterprise fleets.
* **SRE / operator:** Wants deterministic multi-branch backports (`v0.13.x`–`v0.15.x`) and audited `BareMetalHost` state transitions.
* **Developer:** Wants ephemeral bare-metal test clusters provisioned consistently without manual rack tickets.
* **Switching costs and lock-in:** Moderate-to-high — hardware specs, Ironic configs, and Cluster API templates bind closely to Metal3 CRDs.

---

## STRIDE Threat Model

| Category | Risk in Metal3 (`v0.15.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue boot server answers provisioning VLAN | Isolate `ironic-deployment/` strictly on dedicated VLAN |
| **Tampering** | Altered OS image URL wipes/backdoors host | Pin OS image SHA-256 checksums in `srx-verify` |
| **Repudiation** | Unattributed `BareMetalHost` deletion | Require Git PR review and admission audit logs |
| **Information Disclosure** | BMC passwords exposed in cluster Secrets | Store BMC creds exclusively inside `srx-vault` |
| **Denial of Service** | Automated cleaning cycle drops live host | Enforce `online`/deletion-protection guards |
| **Elevation of Privilege** | Agent triggers Ironic deprovision action | Block autonomous wipe/power edits via `srx-policy` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Wrong host deprovisioned | Critical | Low | Live server erased | Pre-apply review gate | Restore node and enable deletion locks |
| Ironic network leaks to prod VLAN | Critical | Low | Boot/DHCP disruption | Switch port audit | Isolate VLAN trunk immediately |
| BMC secret out of sync | Medium | Medium | Host control stalled | Operator error event | Sync rotated secret from `srx-vault` |
| Redfish vendor quirk stalls inspect | Medium | High | Stuck `inspecting` state | CRD condition timeout | Apply driver override or firmware update |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Telco, OpenShift, edge, and sovereign datacenter teams automating bare-metal via Cluster API. |
| **Positioning & Messaging** | Markets "Bare metal host provisioning integration for Kubernetes" (`metal3-io/baremetal-operator`). |
| **Distribution & Acquisition Channels** | Distributed via GitHub (`766` stars, `351` forks), Cluster API docs, and enterprise K8s distros. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); enterprise platforms bundle support externally. |
| **Sales Motion & Adoption Loop** | Adopted naturally by orgs already standardizing on Cluster API for multi-cloud infra. |
| **Ecosystem, Partnerships & Moats** | Deep OpenShift/telco backing, 3 active release lines, `.zizmor.yml`, and `DCO`. |
| **Retention, Expansion & Risks** | Lighter Go-only tools (`Tinkerbell`) compete in smaller non-CAPI deployments. |

### Sharbh Counter-GTM Playbook

* **Zero local provisioning stack:** Keep developer machines completely free of Ironic or BMC daemons.
* **Vaulted BMC secrets:** Store IPMI/Redfish credentials strictly inside `srx-vault`.
* **Human-gated destructive actions:** Require explicit sign-off before any deprovision or disk-wipe spec (`ADR-0008`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Metal3 Effective Today

* Anchors Cluster API bare-metal management (`766` stars, `351` forks) under **`Apache-2.0`** with `DCO`, `.zizmor.yml`, `SECURITY_CONTACTS`, and 3 maintained branches.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` free of Ironic/BMC stacks while auditing `BareMetalHost` specs (`ADR-0008`).
* **Credential & checksum safety:** Vaults BMC passwords in `srx-vault` and pins OS image checksums in `srx-verify`.
* **Mandatory approval gate:** Blocks autonomous agents from executing destructive host wipes.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Granting automated agents unrestricted access to BMC/Redfish power or wipe actions.
* Running heavy OpenStack Ironic components for simple single-node local dev.
* Storing hardware BMC credentials in plaintext Git YAML.

---

## Primary Sources

* [metal3-io/baremetal-operator Repository (Apache-2.0)](https://github.com/metal3-io/baremetal-operator)
* [Metal3 `v0.15.0` Release Notes](https://github.com/metal3-io/baremetal-operator/releases/tag/v0.15.0)
* [Metal3 `LICENSE` (Apache-2.0)](https://github.com/metal3-io/baremetal-operator/blob/main/LICENSE)

---

## Cross-References

* [Tinkerbell Dossier](../tinkerbell/README.md)
* [NetBox Dossier](../netbox/README.md)
* [kube-vip Dossier](../kube-vip/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
