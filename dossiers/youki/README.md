# youki

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [youki-dev/youki](https://github.com/youki-dev/youki) *(`youki-dev.github.io/youki/`; formerly `containers/youki`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Rust** OCI container runtime implementing the OCI Runtime Specification (`crates/`, `cross/`, `docs/`, `experiment/`, `hack/`, `scripts/`, `tests/`, `tools/`, `Cargo.toml`, `Cargo.lock`, `Cross.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `justfile`, `THREAT_MODEL.md`, `SECURITY.md`, `MigrationGuide.md`, `CHANGELOG.md`, `CODE-OF-CONDUCT.md`, `.typos.toml`, `.tagpr`, `Vagrantfile`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **youki** (`youki-dev/youki`, alias `containers/youki`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `youki-dev/youki` | SPDX `Apache-2.0` | release `v0.9.0` | stars `7,775` | pushed `2026-12-26` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `youki` Rust binary implements OCI lifecycle commands (`create`, `start`, `state`, `kill`, `delete`, `run`). |
| **TUI** | None | Headless OCI runtime CLI invoked by high-level managers such as `containerd` or `podman`. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | None | Documentation hosted at `youki-dev.github.io/youki/`. |
| **Mobile** | None | Linux container runtime only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `7,775` stars, `519` forks, and `122` open issues on `youki-dev/youki` (`main` branch).
* **Verified redirect alias:** `containers/youki` redirects to `youki-dev/youki`.
* **Verified release cadence:** `v0.9.0` (`2026-12-22`), preceded by `v0.8.0` (`2026-11-23`), `v0.7.0` (`2026-07-25`), and `v0.6.0` (`2026-02-25`), pushed `2026-12-26`.
* **Security & build hygiene:** Root tracks `THREAT_MODEL.md`, `SECURITY.md`, `MigrationGuide.md`, `Cross.toml`, `rust-toolchain.toml`, `.typos.toml`, and `.tagpr`.

---

## Core Concepts and Technical Mechanisms

* **Pure-Rust OCI workspace (`crates/`):** Separates container lifecycle CLI, `libcontainer` core, cgroups, and OCI spec helpers into modular Rust crates.
* **Linux namespace and cgroup isolation:** Uses Linux kernel primitives directly through memory-safe Rust wrappers instead of C-backed `runc` shims.
* **Rootless container posture:** Executes unprivileged user namespaces and cgroup v2 delegation safely on modern Linux hosts.
* **Cross-compilation matrix (`cross/`, `Cross.toml`):** Targets multiple Linux CPU architectures reproducibly through pinned toolchain definitions.
* **Published threat model (`THREAT_MODEL.md`, `SECURITY.md`):** Documents explicit trust boundaries, syscall surfaces, and disclosure procedures at repo root.
* **Upgrade documentation (`MigrationGuide.md`, `CHANGELOG.md`):** Records breaking crate API changes and runtime migrations across minor releases.
* **Pinned Rust toolchain (`rust-toolchain.toml`, `rustfmt.toml`, `Cargo.lock`):** Keeps contributor builds deterministic and reproducible offline.
* **Conformance test harnesses (`tests/`, `hack/`, `scripts/`):** Runs OCI runtime integration checks across Linux kernel environments.
* **Task automation & release tags (`justfile`, `.tagpr`):** Standardizes local checks and automated version-bump pull requests.
* **Experiment & tooling dirs (`experiment/`, `tools/`, `Vagrantfile`):** Provides reproducible VM testbeds and auxiliary inspection binaries.
* **Typo & hygiene gates (`.typos.toml`, `.codecov.yml`, `CODE-OF-CONDUCT.md`):** Keeps code documentation clean and tracks test coverage consistently.
* **Why Sharbh uses it as Interop:** Sharbh executes local agent sandboxes natively in `srx-sandbox`, and invokes **`Apache-2.0`** `youki` strictly as an optional Linux OCI runtime backend (`ADR-0008`).

```mermaid
flowchart LR
    Agent["Sharbh / srx-sandbox (SandboxProvider)"] --> Shim["Optional Linux OCI Shim"]
    Shim --> Youki["youki v0.9.0 (Rust OCI Runtime)"]
    Youki --> Lib["crates/ (libcontainer and cgroups)"]
    Lib --> Kernel["Linux Namespaces, Seccomp, Cgroups v2"]
    Audit["srx-verify (Digest and Policy Check)"] --> Shim
```

---

## Release Notes and Feature Evolution

* **`v0.9.0` (`2026-12-22`, pushed `2026-12-26`, `7,775` stars, `Apache-2.0`):** Latest minor release continuing active monthly stabilization ahead of `1.0`.
* **`v0.8.0` (`2026-11-23`), `v0.7.0` (`2026-07-25`), and `v0.6.0` (`2026-02-25`):** Steady quarterly-to-monthly release rhythm across `519` forks.
* **Focused issue backlog (`122` open issues):** Strong Rust maintainer velocity with dedicated `MigrationGuide.md` tracking.

---

## Application Settings, Keybindings, and Configuration Schema

* **Runtime inputs:** Standard OCI `config.json` bundles, Linux cgroup v2 settings, `Cross.toml`, and `rust-toolchain.toml`.
* **Security scope:** Restrict `youki` invocation inside `srx-sandbox` to pre-validated OCI bundles, read-only rootfs defaults, and strict seccomp profiles without host PID or network sharing.
* **Keybindings:** None; headless OCI runtime CLI.

---

## Developer Workflow Analysis

1. **Select runtime backend:** Opt into `youki` explicitly on Linux hosts via `srx-sandbox` `SandboxProvider` instead of silent default swaps.
2. **Validate OCI bundle:** Inspect `config.json` mounts, capabilities, and seccomp rules before execution.
3. **Run isolated workload:** Execute builds or tests inside rootless namespaces with scoped cgroup limits.
4. **Verify teardown and logs:** Confirm container deletion and archive runtime receipts inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `7,775` stars, `519` forks, and `122` open issues on `youki-dev/youki` (`Apache-2.0`).
* **Cold-start latency vs. `runc` / `crun`:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS overhead:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `THREAT_MODEL.md`, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Shared-kernel boundary:** Like `runc`, `youki` shares the Linux host kernel; untrusted hostile code still requires microVM isolation (`kata-containers` or `cloud-hypervisor`).
* **Pre-1.0 crate churn:** Monthly minor releases (`v0.6.0` through `v0.9.0`) require careful version pinning and reading `MigrationGuide.md`.
* **Host kernel dependency:** Advanced rootless cgroup v2 and seccomp features require current Linux kernel support and fail on macOS/Windows natively.

---

## Architectural Trade-offs and Limitations

* **Rust memory safety vs. shared-kernel exposure:** Eliminates Go garbage-collector overhead and memory-safety bugs in the runtime shim, yet cannot isolate guest-to-host kernel exploits.
* **Linux-only OCI target vs. cross-OS portability:** Runs strictly on Linux hosts, whereas Sharbh serves macOS, Linux, and Windows users.
* **Out-of-process `Interop` vs. embedded crate:** Sharbh keeps `youki` external behind `SandboxProvider` (`ADR-0008`) to avoid pulling kernel-specific runtime dependencies into `srxd`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** Rust OCI runtime (`7,775` stars, `THREAT_MODEL.md`). | Shares Linux host kernel (not a hardware VM boundary). |
| Active monthly cadence (`v0.9.0`, `2026-12-22`) with `MigrationGuide.md`. | Linux-only; pre-1.0 API surface still evolves. |

| Opportunities | Threats |
| :--- | :--- |
| Drop-in safer OCI runtime for `containerd` and `podman` fleets. | `crun` (C) and `kata-containers` compete across speed and isolation tiers. |
| Natural `SandboxProvider` option for memory-safe Linux stacks. | High-severity Linux kernel CVEs shift sensitive workloads to microVMs. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `youki` as an optional Linux OCI runtime **`Interop`** target behind `srx-sandbox`, while routing hostile untrusted code to microVM tiers (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | youki (`v0.9.0`) | gVisor (`release-20261226.0`) | Kata Containers (`4.5.0`) | Sharbh Core (`srx-sandbox`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (OCI runtime) | Go (user-space kernel) | Rust (microVM runtime) | Pure Rust (`srx-sandbox`) |
| Isolation boundary | Linux namespaces/cgroups | User-space syscall kernel | Hardware microVM | Tiered local-first policy |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams manage Linux kernel patching and OCI bundle hardening.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants a memory-safe Rust drop-in replacement for `runc` inside `containerd` or `podman` clusters.
* **SRE / operator:** Wants published `THREAT_MODEL.md` clarity and deterministic cross-compiled Linux binaries.
* **Developer:** Wants low-overhead local Linux container execution with rootless defaults.
* **Switching costs and lock-in:** Low — standard OCI Runtime Specification compliance enables swapping `runc`, `crun`, and `youki` cleanly.

---

## STRIDE Threat Model

| Category | Risk in youki (`v0.9.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Malicious OCI runtime binary on `PATH` | Verify binary path and SHA-256 hash in `srx-verify` |
| **Tampering** | Mutated `config.json` mounts or caps | Validate read-only mounts and drop capabilities via `srx-policy` |
| **Repudiation** | Unrecorded container launch args | Log sanitized bundle digests inside `srx-verify` |
| **Information Disclosure** | Host env/secret leaks into container | Strip host env and inject scoped tokens via `srx-vault` |
| **Denial of Service** | Unbounded container CPU/RAM usage | Enforce explicit cgroup v2 memory and PID limits |
| **Elevation of Privilege** | Container escape via host kernel bug | Route hostile workloads to `kata-containers` or `gvisor` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Misconfigured privileged OCI mount | Critical | Low | Host compromise | Bundle policy check | Reject bundle before launch via `srx-policy` |
| Pre-1.0 CLI/config regression on bump | Medium | Medium | Container start failure | `MigrationGuide.md` + CI | Pin verified release tag (`v0.9.0`) |
| Missing cgroup v2 on older kernel | Medium | Medium | Rootless launch error | Startup capability probe | Fall back or upgrade host kernel |
| Kernel zero-day escapes namespaces | Critical | Low | Host node takeover | Runtime audit / Falco | Escalate untrusted workloads to microVM tier |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux platform teams and cloud-native infrastructure operators replacing `runc` with memory-safe Rust tooling. |
| **Positioning & Messaging** | Markets "A container runtime written in Rust" (`youki-dev.github.io/youki/`). |
| **Distribution & Acquisition Channels** | Distributed via `youki-dev/youki` (`7,775` stars), GitHub releases, and Linux packages. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); community-maintained under `youki-dev`. |
| **Sales Motion & Adoption Loop** | Drop-in OCI runtime compatibility lets operators trial `youki` per node without rewriting workloads. |
| **Ecosystem, Partnerships & Moats** | Rust safety reputation, `THREAT_MODEL.md`, `519` forks, and OCI spec compliance. |
| **Retention, Expansion & Risks** | Easy OCI swapping cuts both ways; `crun` speed and microVM adoption limit share. |

### Sharbh Counter-GTM Playbook

* **Zero-Docker default:** Keep daily local agent sandboxes fast and cross-OS inside `srx-sandbox`.
* **Tiered escalation:** Pair optional `youki` **`Interop`** with microVM backends (`kata-containers`, `cloud-hypervisor`) for untrusted code.
* **Vaulted isolation:** Keep host secrets out of container env vars through `srx-vault`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes youki Effective Today

* Delivers a clean **`Apache-2.0`** pure-Rust OCI runtime (`7,775` stars, `122` open issues) with rootless cgroup v2 posture and `THREAT_MODEL.md`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `youki` behind `SandboxProvider` in `srx-sandbox` without linking kernel-specific crates into `srxd` (`ADR-0008`).
* **Policy-checked bundles:** Audits `config.json` mounts and capabilities via `srx-policy` before launch.
* **Multi-OS coverage:** Provides native macOS, Linux, and Windows containment without requiring Linux-only binaries.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Treating shared-kernel namespaces as safe for hostile untrusted code.
* Passing raw host secrets via container environment variables.
* Running unpinned pre-1.0 runtime versions without bundle verification.

---

## Primary Sources

* [youki-dev/youki Repository (Apache-2.0)](https://github.com/youki-dev/youki)
* [youki Documentation](https://youki-dev.github.io/youki/)
* [youki `v0.9.0` Release Notes](https://github.com/youki-dev/youki/releases/tag/v0.9.0)
* [youki `THREAT_MODEL.md`](https://github.com/youki-dev/youki/blob/main/THREAT_MODEL.md)
* [youki `LICENSE` (Apache-2.0)](https://github.com/youki-dev/youki/blob/main/LICENSE)

---

## Cross-References

* [Nydus Dossier](../nydus/README.md)
* [gVisor Dossier](../gvisor/README.md)
* [Kata Containers Dossier](../kata-containers/README.md)
* [containerd Dossier](../containerd/README.md)
* [Cloud Hypervisor Dossier](../cloud-hypervisor/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
