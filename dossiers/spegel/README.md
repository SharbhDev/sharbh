# Spegel

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [spegel-org/spegel](https://github.com/spegel-org/spegel) *(`spegel.dev`; formerly `XenitAB/spegel`)*
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE` verified)
* **Language / Stack:** **Go** stateless cluster-local OCI registry mirror (`charts/`, `internal/`, `pkg/`, `test/`, `main.go`, `go.mod`, `go.sum`, `Dockerfile`, `Makefile`, `AI_POLICY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.goreleaser.yaml`, `.golangci.yaml`, `codecov.yaml`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Spegel** (`spegel-org/spegel`, alias `XenitAB/spegel`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `spegel-org/spegel` | SPDX `MIT` | release `v0.8.3` | stars `3,867` | pushed `2026-12-21` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Headless Go binary (`main.go`) deployed via Helm (`charts/`) as a Kubernetes DaemonSet. |
| **TUI** | None | DaemonSet mirror service only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | None | Documentation hosted at `spegel.dev`. |
| **Mobile** | None | Cluster-local OCI networking tool only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `3,867` stars, `185` forks, and `15` open issues on `spegel-org/spegel` (`main` branch).
* **Verified redirect alias:** `XenitAB/spegel` redirects to `spegel-org/spegel`.
* **Verified release cadence:** `v0.8.3` (`2026-12-08`), `v0.8.2` (`2026-11-25`), `v0.8.1` (`2026-10-28`), and `v0.8.0` (`2026-10-16`), pushed `2026-12-21`.
* **Lean governance files:** Root includes `AI_POLICY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.goreleaser.yaml`, `.golangci.yaml`, and `codecov.yaml`.

---

## Core Concepts and Technical Mechanisms

* **Stateless P2P OCI mirror (`main.go`, `pkg/`, `internal/`):** Shares already-pulled container image layers directly across Kubernetes nodes without external databases.
* **Local `containerd` content reuse:** Discovers cached layers already stored on peer nodes to avoid repeated external registry downloads.
* **Cluster egress & rate-limit relief:** Serves bursty pod autoscaling from LAN peers instead of hitting upstream registry quotas.
* **Zero persistent storage requirement:** Runs purely statelessly; if a node restarts, peers re-advertise current image layers automatically.
* **Helm packaging (`charts/`):** Deploys node DaemonSets, RBAC, and `containerd` mirror config cleanly into existing clusters.
* **Transparent upstream fallback:** Falls back cleanly to original configured OCI registries when no peer holds a requested digest.
* **Security & AI contribution policies (`SECURITY.md`, `AI_POLICY.md`):** Documents vulnerability disclosure and maintainer review rules transparently.
* **Automated Go release pipeline (`.goreleaser.yaml`, `.golangci.yaml`, `Makefile`):** Ships cross-arch containers and checksums reliably every 2–4 weeks.
* **Container image build (`Dockerfile`, `go.mod`, `go.sum`):** Produces focused minimal mirror binaries with pinned Go module dependencies.
* **Integration test suite (`test/`, `codecov.yaml`):** Tests peer discovery, mirror fallback, and registry allowlist routing continuously.
* **Tight issue backlog (`15` open issues):** Focused single-purpose scope backed by `3,867` stars and `185` forks.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer machines free of cluster mirrors, and invokes **`MIT`** `Spegel` strictly as an optional cluster-side OCI mirror target (`ADR-0008`).

```mermaid
flowchart LR
    Reg["Upstream OCI Registry"] --> NodeA["Cluster Node A (Cached Layer)"]
    NodeA <-->|"Stateless P2P Mirror (v0.8.3, MIT)"| NodeB["Cluster Node B (Spegel Peer)"]
    NodeB --> Pod["Burst Pod Startup"]
    Sharbh["Sharbh / srx-verify (Policy & Digests)"] --> Reg
```

---

## Release Notes and Feature Evolution

* **`v0.8.3` (`2026-12-08`, pushed `2026-12-21`, `3,867` stars, `MIT`):** Latest patch maintaining biweekly release cadence across `v0.8.x`.
* **`v0.8.2` (`2026-11-25`), `v0.8.1` (`2026-10-28`), and `v0.8.0` (`2026-10-16`):** Rapid iterative hardening across `185` forks.
* **Low open backlog (`15` open issues):** Narrow stateless architecture keeps maintenance overhead minimal.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration files:** Helm values (`charts/`), registry mirror allowlists, peer discovery settings, and `containerd` `hosts.toml` configuration.
* **Security scope:** Restrict mirrored registries explicitly to approved domains, block private-image cross-tenant leakage across shared clusters, and enforce pinned SHA-256 digests on every pull.
* **Keybindings:** None; headless Kubernetes DaemonSet.

---

## Developer Workflow Analysis

1. **Allowlist registries:** Configure `charts/` values with an explicit list of permitted public or shared registries.
2. **Deploy DaemonSet:** Roll out `spegel` `v0.8.3` beside `containerd` across cluster worker nodes.
3. **Monitor fallback rate:** Verify burst pulls serve from cluster peers while missing digests fall back cleanly.
4. **Audit digest pinning:** Confirm cluster workloads pull immutable digests tracked inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `3,867` stars, `185` forks, and `15` open issues on `spegel-org/spegel` (`MIT`).
* **Cluster pull latency and egress savings:** `Unmeasured` inside the Sharbh benchmark harness.
* **DaemonSet idle RSS per node:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Cross-tenant private image risk:** Sharing node-cached private layers inside a multi-tenant cluster can bypass per-namespace pull-secret boundaries if private registries are mirrored without strict scoping.
* **Host `containerd` mutation:** Integrating mirror configuration touches node-level `containerd` config paths and requires careful upgrade testing.
* **Plain HTTP / LAN threat model:** Peer traffic on flat cluster networks requires `NetworkPolicy` isolation and strict digest verification.

---

## Architectural Trade-offs and Limitations

* **Stateless simplicity vs. cold-start misses:** Avoids running a persistent registry database, yet offers zero savings on the very first pull of an image inside a cluster.
* **Cluster P2P mirror vs. dedicated cache (`zot`):** Cannot act as a durable backup if upstream registries delete tags permanently.
* **External `Interop` vs. embedded Rust:** Sharbh avoids embedding Kubernetes P2P mirror services inside `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`MIT`** stateless design (`3,867` stars, `15` open issues). | Zero protection against permanent upstream tag deletion. |
| No external DB or persistent volumes needed (`charts/`). | Multi-tenant private registry mirroring needs strict scoping. |

| Opportunities | Threats |
| :--- | :--- |
| Immediate egress and rate-limit relief for autoscaling clusters. | Managed cloud registries and `zot` pull-through caches compete. |
| Pairs cleanly with `nydus` or `k3s`/`rke2` edge clusters. | Tighter node-runtime policies may restrict `containerd` hooks. |

* **Strategic takeaway:** Keep **`MIT`** `Spegel` available as a lean **`Interop`** mirror for single-tenant or public-image clusters while locking registry allowlists and enforcing digest pins (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Spegel (`v0.8.3`) | Nydus (`v3.0.2`) | zot (`v2.1.24`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (P2P mirror) | Rust (+ Go) | Go (OCI registry) | Pure Rust (`srx-verify`) |
| Storage model | Stateless node cache | Object/OCI + RAFS | Persistent OCI store | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`MIT`** OSS cost; low DaemonSet overhead with zero persistent disk bill.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants instant cluster-local OCI caching without operating another stateful database or registry.
* **SRE / operator:** Wants protection against upstream registry rate limits during node scale-out incidents.
* **Developer:** Wants faster CI/preview pod scheduling on shared Kubernetes clusters.
* **Switching costs and lock-in:** Very low — removing the Helm release and `containerd` mirror config restores direct upstream pulls immediately.

---

## STRIDE Threat Model

| Category | Risk in Spegel (`v0.8.3`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue node advertises fake image layer | Verify SHA-256 content digests on every pull |
| **Tampering** | Modified blob served over peer network | Enforce OCI digest pinning inside `srx-verify` |
| **Repudiation** | Unrecorded mirror allowlist edit | Track Helm `charts/` values inside Git review |
| **Information Disclosure** | Private image pulled by unauthorized tenant | Exclude private tenant registries from mirror list |
| **Denial of Service** | Mirror DaemonSet saturates node NIC | Limit peer bandwidth and apply `NetworkPolicy` |
| **Elevation of Privilege** | Node `containerd` socket exposure | Keep socket access strictly scoped outside agent pods |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Private layer leaked across tenants | High | Medium | Authz boundary bypass | Config audit | Remove private registry from allowlist |
| Peer unreachable during node drain | Low | Medium | Extra pull latency | Pull metric spike | Automatic upstream registry fallback |
| Bad `containerd` mirror path on upgrade | High | Low | Node image pull fail | Canary node probe | Revert Helm release and node config |
| Upstream tag deleted permanently | Medium | Low | Cold-node pull fail | 404 pull error | Pin digests and maintain durable mirror (`zot`) |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Kubernetes platform teams hitting registry egress bills and rate limits during cluster scale-outs. |
| **Positioning & Messaging** | Markets "Stateless cluster local OCI registry mirror" (`spegel.dev`). |
| **Distribution & Acquisition Channels** | Distributed via `spegel-org/spegel` (`3,867` stars), Helm `charts/`, and GitHub releases. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); no commercial paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Single Helm install shows immediate peer-hit savings without migrating existing registries. |
| **Ecosystem, Partnerships & Moats** | Minimalist stateless scope (`15` open issues), `AI_POLICY.md`, and `containerd` integration. |
| **Retention, Expansion & Risks** | Zero lock-in works both ways; cloud-managed pull-through caches compete directly. |

### Sharbh Counter-GTM Playbook

* **Zero local mirror overhead:** Sharbh keeps local developer builds independent of cluster DaemonSets.
* **Policy-locked mirror scope:** Exclude private multi-tenant registries and enforce digest pins inside `srx-verify`.
* **Durable fallback pairing:** Pair stateless `Spegel` with durable registries (`zot`) when air-gap retention matters.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Spegel Effective Today

* Offers a focused **`MIT`** stateless OCI mirror (`3,867` stars, `15` issues) with transparent upstream fallback and zero database burden.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` independent of node-level `containerd` mirrors (`ADR-0008`).
* **Digest enforcement:** Tracks immutable image digests cleanly inside `srx-verify`.
* **Tenant isolation checks:** Flags private registry mirroring hazards explicitly in policy audits.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Mirroring private multi-tenant registries without pull-secret isolation.
* Depending on stateless caches as a substitute for durable immutable artifact storage.
* Unreviewed host-level `containerd` configuration edits.

---

## Primary Sources

* [spegel-org/spegel Repository (MIT)](https://github.com/spegel-org/spegel)
* [Spegel Official Site](https://spegel.dev)
* [Spegel `v0.8.3` Release Notes](https://github.com/spegel-org/spegel/releases/tag/v0.8.3)
* [Spegel `LICENSE` (MIT)](https://github.com/spegel-org/spegel/blob/main/LICENSE)

---

## Cross-References

* [Nydus Dossier](../nydus/README.md)
* [zot Dossier](../zot/README.md)
* [containerd Dossier](../containerd/README.md)
* [K3s Dossier](../k3s/README.md)
* [RKE2 Dossier](../rke2/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
