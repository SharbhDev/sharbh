# Multus CNI

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [k8snetworkplumbingwg/multus-cni](https://github.com/k8snetworkplumbingwg/multus-cni) *(formerly `intel/multus-cni`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` and `NOTICE` verified)
* **Language / Stack:** **Go** Kubernetes CNI meta-plugin for multi-homed pods (`cmd/`, `pkg/`, `deployments/`, `docs/`, `e2e/`, `examples/`, `hack/`, `images/`, `NOTICE`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `.goreleaser.yml`, `.coderabbit.yaml`, `Makefile`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Multus CNI** (`k8snetworkplumbingwg/multus-cni`, alias `intel/multus-cni`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `k8snetworkplumbingwg/multus-cni` | SPDX `Apache-2.0` | release `v4.3.2` | stars `2,987` | pushed `2026-12-21` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Go CNI meta-plugin binary (`cmd/`) invoked by `kubelet`/`containerd` and deployed via `deployments/` YAML. |
| **TUI** | None | Headless Kubernetes CNI plugin only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | None | Documentation lives in `docs/`. |
| **Mobile** | None | Cluster networking plugin only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,987` stars, `689` forks, and `6` open issues on `k8snetworkplumbingwg/multus-cni` (`master` branch).
* **Verified redirect alias:** `intel/multus-cni` redirects to `k8snetworkplumbingwg/multus-cni`.
* **Verified release cadence:** `v4.3.2` (`2026-11-05`), `v4.3.1` (`2026-09-08`), `v4.3.0` (`2026-06-11`), and `v4.2.4` (`2026-02-18`), pushed `2026-12-21`.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; inspect upstream Kubernetes WG docs.

---

## Core Concepts and Technical Mechanisms

* **CNI meta-plugin chaining (`cmd/`, `pkg/`):** Delegates default `eth0` setup to the primary CNI while attaching extra interfaces (`net1`, `net2`) to pods.
* **`NetworkAttachmentDefinition` CRDs:** Declares secondary bridge, macvlan, ipvlan, SR-IOV, or VLAN attachments declaratively per namespace.
* **NFV, AI, and storage isolation:** Separates high-throughput RDMA, storage, or telecom data planes cleanly from cluster control-plane traffic.
* **DaemonSet installation (`deployments/`):** Ships thick and thin deployment profiles supporting modern hardened node paths.
* **Minimal open backlog (`6` open issues):** Tightly scoped single-purpose plugin with `689` forks and mature `v4.3.x` stability.
* **End-to-end validation (`e2e/`, `examples/`, `hack/`):** Tests multi-homed pod creation, IPAM delegation, and CNI error handling automatically.
* **Automated Go releases (`.goreleaser.yml`, `Makefile`):** Produces reproducible cross-arch binaries and containers cleanly.
* **Code attribution & governance (`NOTICE`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `.coderabbit.yaml`):** Tracks licensing and review standards across working-group contributors.
* **Zero replacement for primary CNI:** Pairs alongside existing Calico, Cilium, Flannel, or OVN plugins without replacing cluster routing.
* **Standardized NPWG spec:** Implements the Kubernetes Network Plumbing Working Group multi-network specification cleanly.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer workspaces single-homed and unprivileged, and audits **`Apache-2.0`** `Multus CNI` strictly out-of-process inside specialized clusters (`ADR-0008`).

```mermaid
flowchart LR
    Kube["kubelet / containerd"] --> Multus["Multus Meta-Plugin (v4.3.2, Apache-2.0)"]
    Multus --> Primary["Primary CNI (eth0 + NetworkPolicy)"]
    Multus --> NAD["NetworkAttachmentDefinition CRD"]
    NAD --> Sec["Secondary Interface (net1 / SR-IOV / VLAN)"]
    Sharbh["Sharbh / srx-verify (CRD Policy Audit)"] --> NAD
```

---

## Release Notes and Feature Evolution

* **`v4.3.2` (`2026-11-05`, pushed `2026-12-21`, `2,987` stars, `Apache-2.0`):** Latest stable patch following `v4.3.1` (`2026-09-08`), `v4.3.0` (`2026-06-11`), and `v4.2.4` (`2026-02-18`).
* **Very low open backlog (`6` open issues):** Mature working-group maintenance across `689` forks.
* **Quarterly-to-bimonthly cadence:** Stable predictable upgrades ideal for telco and HPC cluster operators.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `deployments/` DaemonSet YAML, CNI JSON conflists on nodes, and `NetworkAttachmentDefinition` CRDs (`examples/`).
* **Security scope:** Restrict RBAC creation of `NetworkAttachmentDefinition` CRDs strictly to cluster admins, audit secondary interfaces so workloads do not bypass default CNI `NetworkPolicy` isolation, and pin container digests.
* **Keybindings:** None; headless CNI meta-plugin.

---

## Developer Workflow Analysis

1. **Audit primary CNI policy:** Confirm how secondary interfaces interact with default cluster `NetworkPolicy` enforcement.
2. **Restrict CRD writes:** Allow only platform admins to create or modify `NetworkAttachmentDefinition` objects.
3. **Test multi-homed pod specs:** Validate IPAM and routing tables in staging using `examples/` manifests.
4. **Archive network receipts:** Record approved attachment definitions and image digests inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,987` stars, `689` forks, and `6` open issues on `k8snetworkplumbingwg/multus-cni` (`Apache-2.0`).
* **Pod creation latency delta:** `Unmeasured` inside the Sharbh benchmark harness.
* **DaemonSet idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **`NetworkPolicy` bypass hazard:** Secondary interfaces (`net1`, `macvlan`, `SR-IOV`) routinely bypass primary CNI `NetworkPolicy` enforcement, creating unintended lateral-movement paths.
* **Over-scoped CRD permissions:** Letting untrusted tenants author `NetworkAttachmentDefinition` objects enables arbitrary host bridge, VLAN, or CNI plugin invocation.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` file; confirm reporting contacts via working-group docs.

---

## Architectural Trade-offs and Limitations

* **Multi-homed hardware flexibility vs. policy complexity:** Unlocks SR-IOV, DPDK, and isolated storage planes cleanly, yet complicates firewalling, DNS, and zero-trust pod segmentation.
* **Host-level CNI plumbing vs. portability:** Requires node-specific interfaces and CNI binary paths that break across cloud-managed clusters.
* **External `Interop` vs. embedded networking:** Sharbh keeps cluster CNI plumbing strictly out-of-process (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Mature **`Apache-2.0`** NPWG standard (`2,987` stars, `6` open issues). | Secondary interfaces bypass default `NetworkPolicy` rules. |
| Works beside any primary CNI without full replacement. | Root lacks `SECURITY.md`; complex host-node plumbing. |

| Opportunities | Threats |
| :--- | :--- |
| Standard dependency for telco/5G, HPC, and AI RDMA clusters. | Emerging native Kubernetes multi-network APIs may replace CRDs. |
| High fork ratio (`689` forks) signals deep enterprise adoption. | Cloud-managed K8s limits custom host CNI flexibility. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Multus CNI` as a scoped **`Interop`** plugin strictly for specialized multi-homed clusters while auditing `NetworkAttachmentDefinition` RBAC and policy bypasses (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Multus CNI (`v4.3.2`) | Submariner (`v0.25.0`) | kube-vip (`v1.3.3`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (CNI meta-plugin) | Go (cross-cluster L3) | Go (ARP/BGP VIP) | Pure Rust (`srx-verify`) |
| Primary focus | Multi-homed pod NICs | Multi-cluster mesh | HA VIP / LB | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams manage secondary VLAN/IPAM operations and switch configs.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants pods with separate control-plane, storage, and RDMA/SR-IOV network interfaces inside one cluster.
* **SRE / operator:** Wants deterministic multi-network CNI chaining with minimal open bug backlog (`6` issues).
* **Developer:** Wants clear namespace attachment docs without breaking default pod routing or DNS.
* **Switching costs and lock-in:** Moderate — workloads referencing `NetworkAttachmentDefinition` annotations depend on multi-network support.

---

## STRIDE Threat Model

| Category | Risk in Multus CNI (`v4.3.2`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Pod spoofs IP/MAC on shared L2 bridge | Enforce switch port security and IPAM controls |
| **Tampering** | Tenant edits `NetworkAttachmentDefinition` | Restrict CRD writes strictly to cluster admins |
| **Repudiation** | Unrecorded host-bridge attachment change | Track CRDs in Git review and `srx-verify` |
| **Information Disclosure** | Secondary NIC leaks traffic past policy | Audit VLAN segmentation outside default CNI |
| **Denial of Service** | Broken CNI conflist blocks pod creation | Test upgrades on canary nodes before rollout |
| **Elevation of Privilege** | Unsafe plugin config invokes host binary | Allowlist approved CNI plugins on nodes |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Secondary NIC bypasses `NetworkPolicy` | High | High | Lateral movement risk | Policy audit | Add VLAN/L2 ACLs and restrict attachment RBAC |
| Broken CNI chain stalls pod starts | Critical | Low | Node scheduling fail | Pod sandbox error | Roll back conflist and DaemonSet tag |
| IPAM exhaustion on secondary subnet | Medium | Medium | New pod start fail | IP allocation error | Expand subnet pool and reclaim stale leases |
| Wrong host NIC name in CRD | Medium | Medium | Pod fails creation | `kubelet` event log | Correct interface mapping and recreate pod |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Telco, NFV, HPC, AI/GPU, and bare-metal Kubernetes operators requiring multi-homed pods. |
| **Positioning & Messaging** | Markets "A CNI meta-plugin for multi-homed pods in Kubernetes" (`k8snetworkplumbingwg/multus-cni`). |
| **Distribution & Acquisition Channels** | Distributed via GitHub (`2,987` stars, `689` forks), container registries, and OpenShift/NFV distributions. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Installed once per cluster alongside primary CNI to unlock secondary attachment CRDs. |
| **Ecosystem, Partnerships & Moats** | De-facto NPWG standard, `6` open issues, and broad telco/SR-IOV hardware integration. |
| **Retention, Expansion & Risks** | Upstream Kubernetes multi-network standardization could supersede custom annotations over time. |

### Sharbh Counter-GTM Playbook

* **Zero local multi-NIC overhead:** Keep local agent sandboxes isolated inside `srx-sandbox` without host CNI plumbing.
* **Policy-bypass auditing:** Flag `NetworkAttachmentDefinition` manifests that sidestep primary `NetworkPolicy` enforcement.
* **Admin-only CRD scoping:** Enforce strict least-privilege RBAC around multi-network definitions.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Multus CNI Effective Today

* Anchors Kubernetes multi-homed networking (`2,987` stars, `689` forks, `6` issues) cleanly under **`Apache-2.0`** without replacing the primary CNI.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` free of node-level CNI code while supporting specialized cluster audits (`ADR-0008`).
* **CRD & policy auditing:** Flags `NetworkPolicy` bypass risks and over-scoped attachment RBAC in `srx-verify`.
* **Pinned release hygiene:** Verifies container image digests before cluster DaemonSet rollouts.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Letting untrusted tenants attach arbitrary host bridges or VLANs.
* Assuming default `NetworkPolicy` rules protect secondary pod interfaces.
* Shipping without a root-level `SECURITY.md` disclosure file.

---

## Primary Sources

* [k8snetworkplumbingwg/multus-cni Repository (Apache-2.0)](https://github.com/k8snetworkplumbingwg/multus-cni)
* [Multus CNI `v4.3.2` Release Notes](https://github.com/k8snetworkplumbingwg/multus-cni/releases/tag/v4.3.2)
* [Multus CNI `LICENSE` (Apache-2.0)](https://github.com/k8snetworkplumbingwg/multus-cni/blob/master/LICENSE)

---

## Cross-References

* [Submariner Dossier](../submariner/README.md)
* [kube-vip Dossier](../kube-vip/README.md)
* [Tinkerbell Dossier](../tinkerbell/README.md)
* [NetBox Dossier](../netbox/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
