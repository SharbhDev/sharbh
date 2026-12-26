# Nydus

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [dragonflyoss/nydus](https://github.com/dragonflyoss/nydus) *(`nydus.dev/`; formerly `dragonflyoss/image-service`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Rust** on-demand container image filesystem framework plus Go `nydusify` (`nydus/`, `nydus-backend/`, `nydus-config/`, `nydus-core/`, `nydus-error/`, `nydus-format/`, `nydus-snapshotter/`, `nydus-storage/`, `nydus-telemetry/`, `nydus-test-utils/`, `nydusify/`, `config/`, `docs/`, `tests/`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.golangci.yml`, `Makefile`, `codecov.yml`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Nydus** (`dragonflyoss/nydus`, alias `dragonflyoss/image-service`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `dragonflyoss/nydus` | SPDX `Apache-2.0` | release `v3.0.2` | stars `1,739` | pushed `2026-12-25` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `nydus-image`, `nydusd`, and Go `nydusify` convert, serve, and verify on-demand RAFS container images. |
| **TUI** | None | Headless daemon, snapshotter, and image conversion CLIs only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | None | Documentation hosted at `nydus.dev/`. |
| **Mobile** | None | Cluster/host image distribution runtime only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,739` stars, `294` forks, and `10` open issues on `dragonflyoss/nydus` (`main` branch).
* **Verified redirect alias:** `dragonflyoss/image-service` redirects to `dragonflyoss/nydus`.
* **Verified release cadence:** `v3.0.2` (`2026-12-25`), `v3.0.1` (`2026-12-24`), and `v3.0.0` (`2026-12-23`), plus rolling `nightly` pre-release (`2026-12-25`).
* **Very low backlog (`10` open issues):** Tight maintenance across `294` forks and dual Rust/Go crates.

---

## Core Concepts and Technical Mechanisms

* **Workspace daemon & CLI (`nydus/`, `Cargo.toml`, `Cargo.lock`):** Builds `nydusd` and image tools cleanly on a pinned `rust-toolchain.toml`.
* **Content-addressed RAFS format (`nydus-format/`, `nydus-core/`):** Splits metadata bootstrap from deduplicated data blobs for rapid lazy container startups.
* **Plug-in storage backends (`nydus-backend/`, `nydus-storage/`):** Pulls image chunks on demand from OCI registries, object stores, or local caches cleanly.
* **containerd snapshotter (`nydus-snapshotter/`):** Integrates lazy-loaded RAFS images transparently with Kubernetes and `containerd` nodes.
* **Typed config & error layers (`nydus-config/`, `nydus-error/`):** Validates daemon TOML/JSON settings and surfaces explicit storage error codes.
* **Conversion & verification CLI (`nydusify/`, `.golangci.yml`):** Converts standard OCI images to Nydus format and verifies chunk integrity.
* **Telemetry & observability (`nydus-telemetry/`):** Exports chunk-fetch latency, cache-hit ratio, and daemon health metrics.
* **Shared test harness (`nydus-test-utils/`, `tests/`, `codecov.yml`):** Exercises RAFS mounting, backend failover, and data corruption checks.
* **Sample daemon configs (`config/`, `docs/`, `Makefile`):** Documents production EROFS/FUSE deployment profiles reproducibly.
* **Multi-language CI discipline (`Cargo.toml`, `.golangci.yml`):** Enforces Rust workspace checks beside Go linting for `nydusify/`.
* **Rapid v3 patch velocity (`v3.0.0`–`v3.0.2`):** Ships consecutive daily patch releases closing `v3.0` regressions quickly.
* **Why Sharbh uses it as Interop:** Sharbh keeps local workspaces lightweight without image-streaming daemons, and interacts with **`Apache-2.0`** `Nydus` strictly out-of-process for remote container bursts (`ADR-0008`).

```mermaid
flowchart LR
    Reg["OCI Registry (Pinned Digests)"] --> Conv["nydusify (RAFS Format)"]
    Conv --> Store["nydus-backend / nydus-storage"]
    Store --> Daemon["nydusd (v3.0.2, Rust)"]
    Daemon --> Snap["nydus-snapshotter (containerd)"]
    Sharbh["Sharbh / srx-verify (Burst Interop)"] --> Reg
```

---

## Release Notes and Feature Evolution

* **`v3.0.2` (`2026-12-25`, pushed `2026-12-25`, `1,739` stars, `Apache-2.0`):** Latest patch following rapid `v3.0.1` (`2026-12-24`) and major `v3.0.0` (`2026-12-23`) releases.
* **Rolling `nightly` pre-release (`2026-12-25`):** Tracks active `main`-branch validation builds continuously.
* **Low issue count (`10` open issues):** Focused CNCF subproject inside `dragonflyoss` with fast bug triage.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `config/` daemon templates, `rust-toolchain.toml`, and `nydus-config/` schemas for backends, cache directories, and snapshotter sockets.
* **Security scope:** Vault OCI registry credentials inside `srx-vault`, enforce TLS verification, pin RAFS bootstrap digests, and isolate local cache volumes per tenant.
* **Keybindings:** None; headless filesystem daemon and image CLI.

---

## Developer Workflow Analysis

1. **Convert OCI image:** Run `nydusify` in CI to produce content-addressed RAFS images with pinned digests.
2. **Configure backend creds:** Provide read-only registry credentials from `srx-vault` to `nydus-snapshotter/`.
3. **Stream remote bursts:** Mount large ML or toolchain images lazily during remote `containerd` CI or cloud-burst jobs.
4. **Verify cache integrity:** Inspect `nydus-telemetry/` metrics and record image digests inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,739` stars, `294` forks, and `10` open issues on `dragonflyoss/nydus` (`Apache-2.0`).
* **Cold-start pull speedup vs. standard OCI tar layers:** `Unmeasured` inside the Sharbh benchmark harness.
* **`nydusd` idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Major-version churn (`v3.0.0`–`v3.0.2`):** Three releases in three days indicate fresh `v3.0` migration risk; wait or soak-test before production cutover.
* **Runtime network dependency:** Lazy chunk fetching turns registry outages or throttles into mid-execution I/O stalls unless local caching or pre-warming is configured.
* **Shared chunk-cache risk:** Multi-tenant hosts require strict isolation and digest checks so one workload cannot poison cached blobs for another.

---

## Architectural Trade-offs and Limitations

* **On-demand startup speed vs. runtime I/O coupling:** Cuts large-image pull time sharply, yet trades upfront completeness for ongoing backend reachability.
* **Dual-format complexity:** Requires maintaining converted RAFS artifacts alongside standard OCI tar images for incompatible runtimes.
* **External `Interop` vs. embedded daemon:** Sharbh keeps `nydusd` out-of-process (`ADR-0008`) to avoid background FUSE/EROFS complexity inside `srxd`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** Rust core (`nydus-core/`, `nydus-format/`, `10` issues). | Fresh `v3.0.x` major line (`v3.0.0`–`v3.0.2` in 3 days). |
| Integrates with `containerd` (`nydus-snapshotter/`) and `nydusify/`. | Lazy loads risk runtime stalls during registry outages. |

| Opportunities | Threats |
| :--- | :--- |
| Cuts startup lag for huge AI/ML and monorepo CI images. | `eStargz`, `soci-snapshotter`, and `spegel` compete for pull speed. |
| Pairs with `spegel` or Dragonfly P2P mirrors for cluster egress savings. | Standard OCI registries may converge on native chunked formats. |

* **Strategic takeaway:** Treat **`Apache-2.0`** `Nydus` as an optional cluster-burst **`Interop`** target for large container images while pinning verified digests and soaking `v3.0.x` upgrades (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Nydus (`v3.0.2`) | Spegel (`v0.8.3`) | zot (`v2.1.24`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`MIT`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (+ Go `nydusify`) | Go (P2P mirror) | Go (OCI registry) | Pure Rust (`srx-verify`) |
| Primary focus | Lazy-load RAFS FS | Cluster P2P mirror | Standalone OCI store | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams operate image conversion CI, snapshotter DaemonSets, and object-store/registry egress.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants sub-second container startup on large multi-gigabyte ML and build images without pre-pulling whole tarballs.
* **SRE / operator:** Wants chunk-level deduplication, telemetry (`nydus-telemetry/`), and predictable cache sizing across cluster nodes.
* **Developer:** Wants remote CI/sandbox jobs to start rapidly without waiting minutes on image downloads.
* **Switching costs and lock-in:** Moderate — converting images to RAFS adds a pipeline step, though standard OCI images remain intact.

---

## STRIDE Threat Model

| Category | Risk in Nydus (`v3.0.2`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue backend serves fake blobs | Enforce TLS and pinned SHA-256 digests in `srx-verify` |
| **Tampering** | Modified RAFS chunk in local cache | Verify content-addressed chunk digests on read |
| **Repudiation** | Untracked image conversion run | Record `nydusify` artifact digests in CI receipts |
| **Information Disclosure** | Registry creds exposed in daemon config | Inject read-only credentials via `srx-vault` |
| **Denial of Service** | Registry outage stalls lazy container reads | Pre-warm critical images and monitor cache hits |
| **Elevation of Privilege** | Privileged snapshotter socket misuse | Restrict socket access away from agent workspaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `v3.0.x` regression breaks mount | High | Medium | Node pod startup failure | Canary rollout probe | Roll back to pinned prior release |
| Backend registry unreachable | High | Medium | Mid-run container I/O error | `nydus-telemetry/` alert | Switch mirror or fall back to full pull |
| Corrupt blob in shared node cache | High | Low | Workload crash/failure | Digest mismatch error | Evict cache entry and refetch verified chunk |
| Unconverted image misses speedup | Low | High | Standard pull latency | CI conversion audit | Run `nydusify` on high-churn large images |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Large-scale Kubernetes, AI/ML, and CI fleet operators fighting slow multi-gigabyte image pulls. |
| **Positioning & Messaging** | Markets "A reliable, high-performance on-demand load filesystem framework" (`nydus.dev/`). |
| **Distribution & Acquisition Channels** | Distributed via `dragonflyoss/nydus` (`1,739` stars), GitHub releases, and CNCF Dragonfly ecosystem. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repo. |
| **Sales Motion & Adoption Loop** | Pair `nydusify` with `nydus-snapshotter` on one benchmark node pool to prove startup savings. |
| **Ecosystem, Partnerships & Moats** | Rust safety, CNCF Dragonfly backing, EROFS/FUSE support, and `10`-issue triage hygiene. |
| **Retention, Expansion & Risks** | Native registry chunking and competing lazy-pull snapshotters challenge RAFS lock-in. |

### Sharbh Counter-GTM Playbook

* **Local-first zero-daemon speed:** Run everyday coding/testing natively in `srx-sandbox` without image-streaming daemons.
* **Digest-locked bursts:** Pair optional `Nydus` **`Interop`** with pinned digests and vaulted creds (`srx-vault`, `srx-verify`).
* **Upgrade caution:** Flag rapid `v3.0.x` patch releases clearly before enabling on production clusters.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Nydus Effective Today

* Provides an **`Apache-2.0`** Rust-core lazy-loading image framework (`1,739` stars, `10` issues) with `nydus-snapshotter/`, `nydusify/`, and content-addressed RAFS integrity.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` free of FUSE/EROFS daemons while supporting large-image remote bursts (`ADR-0008`).
* **Vaulted registry auth:** Injects read-only registry credentials cleanly through `srx-vault`.
* **Digest verification:** Records immutable bootstrap and image digests inside `srx-verify`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Runtime availability dependence on remote registries during local builds.
* Unaudited adoption of fresh major releases (`v3.0.0`–`v3.0.2` in 72 hours) without soak tests.
* Sharing unisolated mutable blob caches across untrusted tenants.

---

## Primary Sources

* [dragonflyoss/nydus Repository (Apache-2.0)](https://github.com/dragonflyoss/nydus)
* [Nydus Official Site](https://nydus.dev/)
* [Nydus `v3.0.2` Release Notes](https://github.com/dragonflyoss/nydus/releases/tag/v3.0.2)
* [Nydus `LICENSE` (Apache-2.0)](https://github.com/dragonflyoss/nydus/blob/main/LICENSE)

---

## Cross-References

* [Spegel Dossier](../spegel/README.md)
* [youki Dossier](../youki/README.md)
* [containerd Dossier](../containerd/README.md)
* [zot Dossier](../zot/README.md)
* [Skopeo Dossier](../skopeo/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
