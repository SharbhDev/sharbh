# Tinkerbell

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [tinkerbell/tinkerbell](https://github.com/tinkerbell/tinkerbell) *(`tinkerbell.org`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Go** CNCF bare-metal provisioning engine (`api/`, `apiserver/`, `cmd/`, `crd/`, `pkg/`, `smee/`, `tink/`, `rufio/`, `tootles/`, `secondstar/`, `ui/`, `helm/`, `docs/`, `script/`, `Dockerfile.tinkerbell`, `Dockerfile.agent`, `docker-compose.yaml`, `buf.yaml`, `buf.gen.yaml`, `buf.lock`, `.fossa.yml`, `.golangci.yml`, `AGENTS.md`, `Makefile`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Tinkerbell** (`tinkerbell/tinkerbell`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `tinkerbell/tinkerbell` | SPDX `Apache-2.0` | release `v0.26.0` | stars `352` | pushed `2026-12-23` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Unified Go binary (`cmd/`, `Dockerfile.tinkerbell`) and Kubernetes CRD workflows (`crd/`, `api/`). |
| **TUI** | None | Headless provisioning services and `secondstar/` SSH-to-BMC console relay. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md` contributor guidance. |
| **Web** | Partial | Ships bundled web UI module (`ui/`) and docs hosted at `tinkerbell.org`. |
| **Mobile** | None | Datacenter/lab bare-metal provisioning engine only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `352` stars, `84` forks, and `35` open issues on `tinkerbell/tinkerbell` (`main` branch).
* **Verified release cadence:** `v0.26.0` (`2026-11-13`), `v0.25.0` (`2026-07-31`), `v0.24.0` (`2026-07-29`), and `v0.23.0` (`2026-03-24`), pushed `2026-12-23`.
* **Consolidated monorepo:** Unifies `smee/`, `tink/`, `rufio/`, `tootles/`, `secondstar/`, `apiserver/`, and `ui/`.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; check project docs upstream.

---

## Core Concepts and Technical Mechanisms

* **Unified bare-metal server (`apiserver/`, `cmd/`, `api/`, `crd/`):** Consolidates previously separate Tinkerbell microservices into one Kubernetes-native control plane.
* **DHCP/TFTP/iPXE boot service (`smee/`):** Handles PXE, HTTP, and ISO network booting across bare-metal rack switches cleanly.
* **Workflow execution engine (`tink/`):** Dispatches multi-step disk-imaging and OS-install containers to booted provisioning agents (`Dockerfile.agent`).
* **BMC/Redfish controller (`rufio/`):** Automates server power, boot-device selection, and out-of-band hardware lifecycle actions safely.
* **Instance metadata service (`tootles/`):** Serves cloud-init style metadata securely to freshly booted bare-metal hosts.
* **SSH-over-BMC serial relay (`secondstar/`):** Proxies authenticated SSH sessions directly into hardware serial consoles.
* **Bundled web UI & Helm charts (`ui/`, `helm/`):** Packages cluster installation manifests and visual hardware status cleanly.
* **Proto contract hygiene (`buf.yaml`, `buf.gen.yaml`, `buf.lock`):** Keeps API schemas pinned and deterministically generated across services.
* **License audit automation (`.fossa.yml`, `.golangci.yml`):** Verifies dependency licenses continuously alongside Go lint checks.
* **Local compose sandbox (`docker-compose.yaml`, `script/`, `docs/`):** Lets lab operators reproduce PXE/BMC flows locally before rack rollouts.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer machines free of DHCP/PXE/BMC servers, and triggers **`Apache-2.0`** `Tinkerbell` strictly out-of-process with vaulted credentials and human wipe approvals (`ADR-0008`).

```mermaid
flowchart LR
    Op["Operator / Sharbh (Approval Gate)"] --> API["apiserver/ (tink/ & rufio/, v0.26.0)"]
    API --> Smee["smee/ (PXE / iPXE / ISO Boot)"]
    API --> Meta["tootles/ (Metadata Service)"]
    API --> BMC["BMC / Redfish (Vaulted Creds)"]
    API --> SSH["secondstar/ (Serial Console)"]
```

---

## Release Notes and Feature Evolution

* **`v0.26.0` (`2026-11-13`, pushed `2026-12-23`, `352` stars, `Apache-2.0`):** Latest quarterly release following `v0.25.0` (`2026-07-31`), `v0.24.0` (`2026-07-29`), and `v0.23.0` (`2026-03-24`).
* **Consolidated architecture:** Monorepo unification reduces microservice deployment sprawl across `84` forks and `35` open issues.
* **Active compliance tooling:** Ships `.fossa.yml` and Buf proto pinning (`buf.lock`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `helm/` chart values, `crd/` hardware/template/workflow specs, `docker-compose.yaml`, and `buf.yaml`.
* **Security scope:** Store all BMC/IPMI/Redfish passwords strictly inside `srx-vault`, isolate `smee/` DHCP/PXE traffic onto dedicated provisioning VLANs, and require explicit human approval before running destructive disk-wipe workflows.
* **Keybindings:** None; Kubernetes CRDs, web UI, and `secondstar/` SSH console.

---

## Developer Workflow Analysis

1. **Isolate provisioning VLAN:** Restrict `smee/` DHCP/PXE announcements strictly away from corporate office or production LANs.
2. **Vault BMC credentials:** Reference Redfish/IPMI credentials through `srx-vault` and Kubernetes secrets rather than plain Git YAML.
3. **Preview hardware workflow:** Validate `tink/` template images, checksums, and target MAC addresses before applying.
4. **Require wipe approval:** Gate bare-metal re-imaging behind explicit operator sign-off and record receipts in `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `352` stars, `84` forks, and `35` open issues on `tinkerbell/tinkerbell` (`Apache-2.0`).
* **Bare-metal boot-to-OS provisioning time:** `Unmeasured` inside the Sharbh benchmark harness.
* **Control-plane idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Catastrophic blast radius:** A wrong MAC selector or rogue `tink/` workflow can erase live production server disks irreversibly via `rufio/` power cycles.
* **Rogue DHCP hazard:** Misconfigured `smee/` broadcasts can hijack PXE boots or leases across unintended L2 VLAN segments.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; verify reporting steps upstream.

---

## Architectural Trade-offs and Limitations

* **Modern K8s-native bare-metal stack vs. smaller community:** Unified **`Apache-2.0`** monorepo improves usability, yet `352` stars trail mature incumbents like `MAAS` or `Metal3`.
* **L2 provisioning requirements vs. cloud simplicity:** Demands dedicated rack VLANs, out-of-band BMC reachability, and physical-lab testing.
* **External `Interop` vs. embedded daemon:** Sharbh keeps bare-metal provisioning strictly out-of-process (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Unified **`Apache-2.0`** CNCF bare-metal engine (`35` open issues). | Small star base (`352` stars) and high physical-lab ops bar. |
| Consolidates `smee/`, `tink/`, `rufio/`, `tootles/`, `secondstar/`. | Root lacks `SECURITY.md`; destructive wipe blast radius. |

| Opportunities | Threats |
| :--- | :--- |
| Strong fit for edge, homelab, and sovereign datacenter fleets. | `MAAS`, `Metal3`, and `Talos` image workflows compete directly. |
| Monorepo design eases single-binary deployments via `helm/`. | Hardware vendor Redfish quirks raise long-tail maintenance. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Tinkerbell` strictly as a human-gated **`Interop`** bare-metal target with vaulted BMC secrets and isolated VLANs (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Tinkerbell (`v0.26.0`) | kube-vip (`v1.3.3`) | RKE2 (`v1.37.4+rke2r1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (K8s controllers) | Go (ARP/BGP VIP) | Go (K8s distro) | Pure Rust (`srx-verify`) |
| Primary focus | Bare-metal provisioning | HA VIP / LB | Hardened K8s | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams manage rack VLANs, BMC networks, and OS image maintenance.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants declarative Kubernetes CRDs for PXE booting, BMC control, and automated bare-metal OS imaging.
* **SRE / operator:** Wants reproducible server recovery and serial console access (`secondstar/`) without manual KVM carts.
* **Developer:** Wants ephemeral bare-metal lab environments spun cleanly when cloud VMs lack hardware parity.
* **Switching costs and lock-in:** Moderate — `tink/` workflow templates and `crd/` hardware specs require translation when switching to `Metal3` or `MAAS`.

---

## STRIDE Threat Model

| Category | Risk in Tinkerbell (`v0.26.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue PXE/DHCP server hijacks boot | Isolate `smee/` strictly to provisioning VLANs |
| **Tampering** | Altered OS image in workflow | Pin OS image SHA-256 digests in `srx-verify` |
| **Repudiation** | Unattributed disk-wipe workflow | Require explicit operator approval and audit logs |
| **Information Disclosure** | BMC passwords leaked in Hardware CRDs | Store BMC secrets strictly inside `srx-vault` |
| **Denial of Service** | Reboot loop via `rufio/` BMC controller | Rate-limit power actions and add maintenance locks |
| **Elevation of Privilege** | Agent triggers destructive `tink/` job | Deny autonomous wipe permissions in `srx-policy` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Wrong MAC wiped by `tink/` | Critical | Low | Data loss on host | Pre-apply review gate | Restore from backup and lock active CRDs |
| `smee/` DHCP leaks onto prod VLAN | Critical | Low | Network boot outage | Switch DHCP snooping | Disable pod immediately and fix VLAN trunk |
| Redfish/BMC credential lockout | Medium | Medium | Host unmanageable | `rufio/` auth error | Rotate BMC password in `srx-vault` |
| OS image checksum mismatch | Medium | Low | Failed install step | Workflow step failure | Re-verify mirror artifact and re-run |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Sovereign datacenter, edge, telecom, and homelab teams automating bare-metal fleets with Kubernetes. |
| **Positioning & Messaging** | Markets "Bare metal provisioning engine" unifying network boot, BMC, and workflows (`tinkerbell.org`). |
| **Distribution & Acquisition Channels** | Distributed via `tinkerbell/tinkerbell` (`352` stars), `helm/` charts, and CNCF community channels. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Single `helm/` install and `docker-compose.yaml` trial let lab teams test PXE/BMC quickly. |
| **Ecosystem, Partnerships & Moats** | CNCF lineage, consolidated monorepo, `.fossa.yml`, and `secondstar/` serial console relay. |
| **Retention, Expansion & Risks** | Competing bare-metal tools (`MAAS`, `Metal3`, `Talos`) hold broader mindshare. |

### Sharbh Counter-GTM Playbook

* **Zero local DHCP/BMC services:** Keep developer machines completely isolated from provisioning traffic.
* **Human-gated destructive actions:** Require explicit sign-off before any `tink/` wipe or `rufio/` power cycle (`ADR-0008`).
* **Vaulted hardware secrets:** Store IPMI/Redfish credentials strictly inside `srx-vault`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Tinkerbell Effective Today

* Unifies PXE/ISO boot (`smee/`), workflows (`tink/`), BMC control (`rufio/`), metadata (`tootles/`), and SSH serial access (`secondstar/`) under **`Apache-2.0`**.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` free of network-boot daemons while allowing gated bare-metal automation (`ADR-0008`).
* **Secret & digest safety:** Vaults BMC credentials in `srx-vault` and verifies OS image digests in `srx-verify`.
* **Mandatory approval boundary:** Blocks autonomous agents from executing destructive wipe workflows.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Letting unreviewed automated workflows issue bare-metal wipes or power cycles.
* Storing IPMI/Redfish passwords in plain Kubernetes YAML files.
* Shipping without a root-level `SECURITY.md` disclosure policy.

---

## Primary Sources

* [tinkerbell/tinkerbell Repository (Apache-2.0)](https://github.com/tinkerbell/tinkerbell)
* [Tinkerbell Official Site](https://tinkerbell.org)
* [Tinkerbell `v0.26.0` Release Notes](https://github.com/tinkerbell/tinkerbell/releases/tag/v0.26.0)
* [Tinkerbell `LICENSE` (Apache-2.0)](https://github.com/tinkerbell/tinkerbell/blob/main/LICENSE)

---

## Cross-References

* [kube-vip Dossier](../kube-vip/README.md)
* [Multus CNI Dossier](../multus/README.md)
* [NetBox Dossier](../netbox/README.md)
* [RKE2 Dossier](../rke2/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
