# kube-vip

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [kube-vip/kube-vip](https://github.com/kube-vip/kube-vip) *(`kube-vip.io`; formerly `plunder-app/kube-vip`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Go** Kubernetes control-plane Virtual IP and `LoadBalancer` (`cmd/`, `pkg/`, `demo/`, `example/`, `testing/`, `main.go`, `go.mod`, `go.sum`, `Dockerfile`, `Dockerfile_iptables`, `Makefile`, `skaffold.yaml`, `CHANGELOG.md`, `ROADMAP.md`, `CODEOWNERS`, `CODE_OF_CONDUCT.md`, `.golangci.yml`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **kube-vip** (`kube-vip/kube-vip`, alias `plunder-app/kube-vip`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `kube-vip/kube-vip` | SPDX `Apache-2.0` | release `v1.3.3` | stars `3,031` | pushed `2026-12-23` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `kube-vip` Go CLI (`cmd/`, `main.go`) generates static-pod manifests and runs VIP/LB control loops. |
| **TUI** | None | Headless daemon and manifest-generation CLI only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | None | Documentation hosted at `kube-vip.io`. |
| **Mobile** | None | Bare-metal/edge Kubernetes networking component only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `3,031` stars, `350` forks, and `43` open issues on `kube-vip/kube-vip` (`main` branch).
* **Verified redirect alias:** `plunder-app/kube-vip` redirects to `kube-vip/kube-vip`.
* **Verified release cadence:** `v1.3.3` (`2026-12-21`), `v1.3.2` (`2026-11-20`), `v1.3.1` (`2026-10-19`), and `v1.3.0` (`2026-10-16`), pushed `2026-12-23`.
* **Container variants:** Ships standard `Dockerfile` and `Dockerfile_iptables` plus `skaffold.yaml` dev manifests.

---

## Core Concepts and Technical Mechanisms

* **Control-plane VIP failover (`cmd/`, `pkg/`):** Announces a floating Kubernetes API Server VIP using ARP/NDP or BGP without external hardware load balancers.
* **Service `LoadBalancer` implementation:** Advertises bare-metal and edge `Service` IPs seamlessly inside clusters lacking cloud controllers.
* **Dual container images (`Dockerfile`, `Dockerfile_iptables`):** Supports minimal runtime images and `iptables`-enabled deployments for routing/NAT modes.
* **Leader election over Kubernetes leases:** Coordinates active VIP ownership among control-plane nodes to prevent split-brain ARP flaps.
* **Static-pod manifest generation (`cmd/`):** Outputs bootstrap YAML cleanly for `kubeadm`, `k3s`, `rke2`, and edge installations.
* **Examples & demos (`demo/`, `example/`):** Provides repeatable ARP, BGP, and dual-stack cluster manifests.
* **Local dev workflow (`skaffold.yaml`, `Makefile`):** Streamlines controller builds and in-cluster testing cleanly.
* **Integration test harness (`testing/`):** Validates failover behavior, lease handoff, and `LoadBalancer` routing continuously.
* **Public roadmap & changelog (`ROADMAP.md`, `CHANGELOG.md`):** Documents monthly `v1.3.x` feature additions and breaking changes transparently.
* **Code governance (`CODEOWNERS`, `CODE_OF_CONDUCT.md`, `.golangci.yml`):** Enforces Go lint checks and structured PR review across `350` forks.
* **Focused open backlog (`43` open issues):** Active maintainer responsiveness with monthly patch cadence.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer workstations free of privileged L2/L3 network daemons, and interacts with **`Apache-2.0`** `kube-vip` strictly as an optional bare-metal cluster target (`ADR-0008`).

```mermaid
flowchart LR
    Client["kubectl / External Client"] --> VIP["Floating Control-Plane VIP"]
    VIP --> KV1["kube-vip Active (ARP or BGP, v1.3.3)"]
    KV1 <-->|"K8s Lease Election"| KV2["kube-vip Standby"]
    KV1 --> API["K8s API Server / LoadBalancer Services"]
    Sharbh["Sharbh / srx-verify (Config Audit)"] --> KV1
```

---

## Release Notes and Feature Evolution

* **`v1.3.3` (`2026-12-21`, pushed `2026-12-23`, `3,031` stars, `Apache-2.0`):** Latest monthly patch hardening the `v1.3` release line.
* **`v1.3.2` (`2026-11-20`), `v1.3.1` (`2026-10-19`), and `v1.3.0` (`2026-10-16`):** Consistent monthly stabilization across `350` forks.
* **Lean issue backlog (`43` open issues):** Well-scoped bare-metal networking tool with clear `CHANGELOG.md` history.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration inputs:** CLI flags and env vars in generated static-pod manifests (`vip_interface`, ARP/BGP mode, lease timings), `Dockerfile_iptables`, and `example/`.
* **Security scope:** Vault BGP peer passwords inside `srx-vault`, restrict `NET_ADMIN`/`NET_RAW` capabilities strictly to control-plane/DaemonSet pods, and pin image SHA-256 digests.
* **Keybindings:** None; headless Kubernetes network daemon.

---

## Developer Workflow Analysis

1. **Choose ARP or BGP mode:** Match layer-2 VLAN or layer-3 router peering topology using `example/` manifests.
2. **Generate pinned manifest:** Produce static-pod YAML using digest-pinned `kube-vip` `v1.3.3` images.
3. **Vault peering secrets:** Store any BGP authentication credentials inside `srx-vault` rather than plain Git manifests.
4. **Test failover cleanly:** Run planned node drain tests and verify VIP handoff logs inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `3,031` stars, `350` forks, and `43` open issues on `kube-vip/kube-vip` (`Apache-2.0`).
* **ARP/BGP failover convergence time:** `Unmeasured` inside the Sharbh benchmark harness.
* **Daemon idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Elevated Linux capabilities:** ARP/NDP/BGP announcements require `NET_ADMIN`/`NET_RAW` and host networking, increasing blast radius if compromised.
* **Split-brain ARP risk:** Network partitions or slow lease renewals can trigger temporary dual-announcement flaps across LAN switches.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; verify reporting channels via project docs/GitHub.

---

## Architectural Trade-offs and Limitations

* **In-cluster VIP simplicity vs. hardware LB:** Eliminates external appliance cost for bare-metal/edge clusters, yet couples API HA directly to node health and L2/BGP config accuracy.
* **Host-network privileges vs. sandboxed pods:** Cannot run unprivileged inside strict restricted pod security profiles.
* **External `Interop` vs. embedded Rust:** Sharbh avoids adding privileged host-network code to `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** VIP + LB tool (`3,031` stars, `43` open issues). | Requires `NET_ADMIN`/`NET_RAW` and `hostNetwork: true`. |
| Dual ARP/NDP + BGP support with monthly `v1.3.x` patches. | Root lacks dedicated `SECURITY.md`; ARP flaps hurt partitions. |

| Opportunities | Threats |
| :--- | :--- |
| Default HA building block for bare-metal `k3s`, `rke2`, and edge labs. | `MetalLB`, Cilium L2/BGP, and cloud LBs compete for LB traffic. |
| Replaces separate `keepalived` + `haproxy` setups cleanly. | Complex BGP topologies favor full CNI routing stacks. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `kube-vip` as an optional bare-metal/edge **`Interop`** target while auditing `NET_ADMIN`/`NET_RAW` scopes and vaulting BGP credentials (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | kube-vip (`v1.3.3`) | Submariner (`v0.25.0`) | RKE2 (`v1.37.4+rke2r1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (ARP/BGP VIP) | Go (cross-cluster L3) | Go (K8s distro) | Pure Rust (`srx-verify`) |
| Primary focus | HA VIP and bare-metal LB | Multi-cluster tunnel | Hardened K8s | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; eliminates external hardware load-balancer licensing on bare-metal clusters.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants HA Kubernetes API Server access and `LoadBalancer` IPs on bare-metal or homelab clusters without cloud APIs.
* **SRE / operator:** Wants deterministic ARP/BGP failover with inspectable `CHANGELOG.md` and lease-based elections.
* **Developer:** Wants stable API endpoints during local/lab cluster maintenance without reconfiguring kubeconfigs.
* **Switching costs and lock-in:** Low — replacing `kube-vip` with `MetalLB`, Cilium LB, or an external load balancer only changes IP announcement manifests.

---

## STRIDE Threat Model

| Category | Risk in kube-vip (`v1.3.3`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue ARP/BGP announcement hijacks VIP | Use authenticated BGP peers and VLAN ACLs |
| **Tampering** | Mutated static-pod manifest on host | Pin image SHA-256 digests and audit via `srx-verify` |
| **Repudiation** | Unrecorded VIP interface/mode change | Track static-pod YAML inside Git history |
| **Information Disclosure** | Plaintext BGP peer password in Git | Store peering secrets strictly inside `srx-vault` |
| **Denial of Service** | Split-brain lease flap disrupts API VIP | Tune lease timeouts and test node drains |
| **Elevation of Privilege** | Abuse of `NET_ADMIN`/`NET_RAW` pod | Isolate pod strictly away from agent workspaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Dual-leader ARP flap on partition | High | Low | API Server unreachable | VIP probe alert | Restore network link and verify lease holder |
| Wrong `vip_interface` on node | High | Medium | VIP never announced | Static-pod log error | Correct interface name and re-roll manifest |
| Exposed BGP password in manifest | Medium | Low | Peer hijack risk | Secret scan (`srx-verify`) | Rotate BGP password and move to `srx-vault` |
| Missing `NET_ADMIN`/`NET_RAW` cap | Low | Medium | CrashLoopBackOff | Pod event log | Apply minimal required cap set explicitly |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Bare-metal, edge, and homelab Kubernetes operators needing HA API VIPs and `LoadBalancer` IPs without cloud hardware. |
| **Positioning & Messaging** | Markets "Kubernetes Control Plane Virtual IP and Load-Balancer" (`kube-vip.io`). |
| **Distribution & Acquisition Channels** | Distributed via `kube-vip/kube-vip` (`3,031` stars), container images, and `kubeadm`/`k3s`/`rke2` docs. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Single static-pod manifest gives immediate HA VIP failover on bare-metal clusters. |
| **Ecosystem, Partnerships & Moats** | Broad bare-metal ecosystem guides, dual ARP/BGP support, and steady `v1.3.x` releases. |
| **Retention, Expansion & Risks** | Native Cilium L2/BGP and `MetalLB` overlap on `LoadBalancer` duties. |

### Sharbh Counter-GTM Playbook

* **Zero privileged local host daemons:** Keep everyday developer workflows unprivileged inside `srx-sandbox`.
* **Vaulted BGP peering:** Store peer credentials exclusively inside `srx-vault`.
* **Explicit capability audits:** Flag `hostNetwork` and `NET_ADMIN`/`NET_RAW` manifests during `srx-verify` reviews.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes kube-vip Effective Today

* Combines HA control-plane VIP and bare-metal `LoadBalancer` announcements in one **`Apache-2.0`** Go binary (`3,031` stars, `43` issues).

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` unprivileged while supporting optional bare-metal cluster setups (`ADR-0008`).
* **Credential hygiene:** Moves BGP secrets out of static YAML into `srx-vault`.
* **Digest & cap auditing:** Verifies pinned image digests and capability boundaries inside `srx-verify`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring `NET_ADMIN`/`NET_RAW` or `hostNetwork` inside local developer environments.
* Relying on unauthenticated L2/BGP peering or plaintext YAML secrets.
* Shipping without a root-level `SECURITY.md` disclosure policy.

---

## Primary Sources

* [kube-vip/kube-vip Repository (Apache-2.0)](https://github.com/kube-vip/kube-vip)
* [kube-vip Official Site](https://kube-vip.io)
* [kube-vip `v1.3.3` Release Notes](https://github.com/kube-vip/kube-vip/releases/tag/v1.3.3)
* [kube-vip `LICENSE` (Apache-2.0)](https://github.com/kube-vip/kube-vip/blob/main/LICENSE)

---

## Cross-References

* [Submariner Dossier](../submariner/README.md)
* [RKE2 Dossier](../rke2/README.md)
* [K3s Dossier](../k3s/README.md)
* [Spegel Dossier](../spegel/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
