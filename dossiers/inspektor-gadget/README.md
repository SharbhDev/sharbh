# Inspektor Gadget

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [inspektor-gadget/inspektor-gadget](https://github.com/inspektor-gadget/inspektor-gadget) *(`www.inspektor-gadget.io`; formerly `kinvolk/inspektor-gadget`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` and `LICENSE-bpf.txt` verified)
* **Language / Stack:** **Go + C (eBPF) + Wasm (`wasmapi/`)** CNCF eBPF data collection and system inspection framework (`cmd/`, `pkg/`, `internal/`, `gadgets/`, `gadget-container/`, `wasmapi/`, `charts/`, `include/`, `integration/`, `examples/`, `skills/`, `testdata/`, `tools/`, `Dockerfiles/`, `.vex/`, `.krew.yaml`, `.nfpm_template.yaml`, `.semgrep_rules.yaml`, `Makefile.btfgen`, `rootless.mk`, `minikube.mk`, `AGENTS.md`, `ADOPTERS.md`, `MAINTAINERS.md`, `artifacthub-repo.yml`, `LICENSE`, `LICENSE-bpf.txt`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Inspektor Gadget** (`inspektor-gadget/inspektor-gadget`, alias `kinvolk/inspektor-gadget`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `inspektor-gadget/inspektor-gadget` | SPDX `Apache-2.0` | release `v0.59.1` | stars `2,998` | pushed `2026-12-24` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `ig` standalone Linux CLI and `kubectl gadget` plugin (`.krew.yaml`) execute eBPF inspection gadgets. |
| **TUI** | Partial | Streaming tabular terminal output for live syscalls, DNS, TCP, and exec traces. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md` and `skills/` metadata for AI-assisted inspection workflows. |
| **Web** | None | Docs hosted at `www.inspektor-gadget.io`. |
| **Mobile** | None | Linux/Kubernetes eBPF inspection tool only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,998` stars, `417` forks, and `311` open issues on `inspektor-gadget/inspektor-gadget` (`main` branch).
* **Verified redirect alias:** `kinvolk/inspektor-gadget` redirects to `inspektor-gadget/inspektor-gadget`.
* **Verified release cadence:** `v0.59.1` (`2026-12-11`), `v0.59.0` (`2026-12-07`), `v0.58.1` (`2026-11-26`), and `v0.58.0` (`2026-11-04`), pushed `2026-12-24`.
* **Security & packaging files:** Root tracks `LICENSE-bpf.txt`, `.vex/`, `.semgrep_rules.yaml`, `.krew.yaml`, `.nfpm_template.yaml`, `Makefile.btfgen`, and `artifacthub-repo.yml`.

---

## Core Concepts and Technical Mechanisms

* **OCI-packaged eBPF gadgets (`gadgets/`, `gadget-container/`):** Ships reusable eBPF tracers, top tools, and snapshots as versioned OCI images rather than hardcoded scripts.
* **WebAssembly post-processing (`wasmapi/`):** Filters, enriches, and formats raw kernel events safely inside Wasm modules alongside eBPF probes.
* **Dual CLI entrypoints (`cmd/`, `.krew.yaml`):** Runs both standalone on Linux hosts (`ig`) and cluster-wide via `kubectl gadget`.
* **BTF portability tooling (`Makefile.btfgen`, `include/`):** Generates compact BTF type data so eBPF programs load across heterogeneous Linux kernel versions.
* **Helm DaemonSet packaging (`charts/`, `Dockerfiles/`):** Deploys node collector pods, RBAC, and container runtime hooks reproducibly.
* **Core Go libraries (`pkg/`, `internal/`):** Abstracts Kubernetes pod enrichment, OCI gadget verification, and event streaming cleanly.
* **Static analysis & VEX metadata (`.semgrep_rules.yaml`, `.vex/`):** Tracks custom Semgrep checks and published vulnerability exploitability statements.
* **Agent skills metadata (`AGENTS.md`, `skills/`):** Exposes structured gadget inspection workflows for coding and SRE agents.
* **Cross-environment testing (`integration/`, `minikube.mk`, `rootless.mk`, `testdata/`):** Tests gadget attachment across standard, rootless, and local clusters.
* **Linux packaging templates (`.nfpm_template.yaml`, `tools/`, `examples/`):** Produces `.deb`/`.rpm` bundles and documented custom gadget templates.
* **Dual BPF licensing clarity (`LICENSE`, `LICENSE-bpf.txt`):** Separates userspace **`Apache-2.0`** code explicitly from kernel-side eBPF licensing terms.
* **Why Sharbh uses it as Interop:** Sharbh keeps local developer agents unprivileged, and invokes **`Apache-2.0`** `Inspektor Gadget` strictly out-of-process for sandboxed cluster eBPF diagnostics (`ADR-0008`).

```mermaid
flowchart LR
    CLI["ig / kubectl gadget (v0.59.1)"] --> OCI["OCI Gadget Image (Signed Digest)"]
    OCI --> Daemon["Cluster DaemonSet (eBPF Collector)"]
    Daemon --> Wasm["wasmapi/ (Event Enrichment)"]
    Daemon --> Kernel["Linux Kernel Tracepoints / kprobes"]
    Sharbh["Sharbh / srx-verify (Read-Only Interop)"] --> CLI
```

---

## Release Notes and Feature Evolution

* **`v0.59.1` (`2026-12-11`, pushed `2026-12-24`, `2,998` stars, `Apache-2.0`):** Latest patch closely following `v0.59.0` (`2026-12-07`), `v0.58.1` (`2026-11-26`), and `v0.58.0` (`2026-11-04`).
* **Biweekly-to-monthly CNCF cadence:** Sustained feature velocity across `417` forks and `311` open issues.
* **Rich supply-chain metadata:** Root ships `.vex/`, `.semgrep_rules.yaml`, `artifacthub-repo.yml`, and `ADOPTERS.md`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration inputs:** Helm `charts/` values, `.krew.yaml` plugin install manifest, `ig` runtime flags, and OCI gadget image references.
* **Security scope:** Require signed OCI gadget digests, restrict gadget execution to audited allowlists, isolate privileged DaemonSet RBAC away from agent workspaces, and review `LICENSE-bpf.txt` obligations if extending BPF code.
* **Keybindings:** Standard terminal interrupt/scroll controls during live CLI streams.

---

## Developer Workflow Analysis

1. **Pin verified gadget digest:** Select approved OCI gadgets with explicit SHA-256 digests and signature verification.
2. **Scope target namespace:** Run `kubectl gadget` or `ig` strictly against the failing pod or namespace.
3. **Stream enriched events:** Collect DNS, syscall, or socket traces filtered through `wasmapi/` rules without sidecars.
4. **Archive diagnostic receipts:** Store sanitized findings inside `srx-verify` and close privileged sessions immediately.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,998` stars, `417` forks, and `311` open issues on `inspektor-gadget/inspektor-gadget` (`Apache-2.0`).
* **Per-syscall eBPF probe overhead:** `Unmeasured` inside the Sharbh benchmark harness.
* **DaemonSet idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `.vex/`, and NVD for current CVEs (no CVEs invented).
* **Privileged kernel access:** eBPF DaemonSets require elevated Linux capabilities (`BPF`, `SYS_ADMIN`/related caps), creating a high-value node target if misconfigured.
* **Unverified OCI gadget execution:** Running arbitrary third-party OCI gadget images loads kernel eBPF bytecode directly; strict signature enforcement is mandatory.
* **Large open backlog (`311` open issues):** Broad kernel/runtime matrix drives ongoing BTF and distro compatibility bugs.

---

## Architectural Trade-offs and Limitations

* **Dynamic eBPF observability vs. node privilege:** Gives zero-sidecar visibility across syscalls and network packets, yet expands node kernel attack surface.
* **OCI gadget ecosystem vs. kernel portability:** Packaging gadgets as OCI images simplifies distribution, while older kernels still require `Makefile.btfgen` shims.
* **External `Interop` vs. embedded daemon:** Sharbh keeps `Inspektor Gadget` out-of-process (`ADR-0008`) to avoid privileged eBPF code inside `srxd`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| CNCF **`Apache-2.0`** eBPF framework (`2,998` stars, `.vex/`). | Requires privileged DaemonSet capabilities on Linux nodes. |
| OCI-packaged gadgets + `wasmapi/` + `skills/` metadata. | `311` open issues reflect broad kernel/distro matrix. |

| Opportunities | Threats |
| :--- | :--- |
| Unifies ad-hoc `bpftrace`/`tcpdump` checks for SREs and agents. | `Kubeshark`, `Tetragon`, and `Cilium Hubble` overlap on tracing. |
| Wasm processing keeps custom filters portable across kernels. | Strict Zero-Trust clusters restrict ad-hoc eBPF loading. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Inspektor Gadget` as a tightly gated **`Interop`** debugger requiring signed OCI gadget digests and isolated RBAC (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Inspektor Gadget (`v0.59.1`) | Kubeshark (`v53.6.0`) | Keptn (`keptn-v2.5.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** (+ BPF notice) | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go + C (eBPF) + Wasm | Go (eBPF + MCP) | Go (K8s operators) | Pure Rust (`srx-verify`) |
| Primary focus | General eBPF gadgets | L4/L7 K8s traffic | Lifecycle/SLO gates | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams manage Linux kernel BTF compatibility and privileged DaemonSet RBAC.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants reusable OCI-distributed eBPF diagnostics across clusters without installing SSH debug tools on every node.
* **SRE / operator:** Wants rapid syscall, DNS, and socket root-cause data during production incidents without restarting pods.
* **Developer:** Wants clear container-level failure traces scoped safely to their test namespace.
* **Switching costs and lock-in:** Low — diagnostic-only DaemonSets can be uninstalled cleanly without changing application manifests.

---

## STRIDE Threat Model

| Category | Risk in Inspektor Gadget (`v0.59.1`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged OCI gadget image loaded | Enforce cosign/digest verification on every gadget |
| **Tampering** | Malicious eBPF bytecode alters events | Allowlist signed gadgets strictly via `srx-policy` |
| **Repudiation** | Unrecorded privileged gadget run | Log operator, target namespace, and digest in `srx-verify` |
| **Information Disclosure** | Traces capture plaintext payloads/tokens | Redact outputs and scope traces away from secrets |
| **Denial of Service** | High-rate syscall gadget stalls node CPU | Apply ring-buffer limits and namespace filters |
| **Elevation of Privilege** | Agent invokes privileged DaemonSet | Gate gadget execution behind explicit human approval |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unsigned gadget executed in prod | Critical | Low | Node kernel exposure | Signature policy gate | Block unsigned OCI refs and audit node |
| Missing BTF on older node kernel | Medium | Medium | Gadget fails to load | Probe startup error | Supply BTF via `Makefile.btfgen` or upgrade kernel |
| Unbounded trace floods node CPU | High | Low | Latency spike | Node CPU/drop alert | Terminate gadget run and tighten filters |
| Sensitive payload leaked in stdout | High | Medium | Secret exposure | Output redaction scan | Rotate exposed secrets and purge trace logs |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | CNCF SRE and platform engineering teams debugging live Linux and Kubernetes runtime anomalies. |
| **Positioning & Messaging** | Markets "Data collection and system inspection on Kubernetes clusters and Linux hosts using eBPF" (`www.inspektor-gadget.io`). |
| **Distribution & Acquisition Channels** | Distributed via `inspektor-gadget/inspektor-gadget` (`2,998` stars), Krew (`.krew.yaml`), Helm `charts/`, and Artifact Hub. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repo. |
| **Sales Motion & Adoption Loop** | Zero-sidecar incident debugging wins fast adoption after one `kubectl gadget` trace saves hours. |
| **Ecosystem, Partnerships & Moats** | CNCF backing, OCI gadget registry model, `wasmapi/`, `.vex/`, and `AGENTS.md`/`skills/`. |
| **Retention, Expansion & Risks** | Broad eBPF ecosystem overlap (`Kubeshark`, `Tetragon`, `Hubble`) splits platform mindshare. |

### Sharbh Counter-GTM Playbook

* **Unprivileged local debugging:** Keep developer workstation tracing unprivileged inside `srx-verify`.
* **Signed-gadget gate:** Require pinned SHA-256 digests and human approval before running cluster eBPF probes.
* **Dual-license awareness:** Surface `LICENSE-bpf.txt` clearly during compliance checks.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Inspektor Gadget Effective Today

* Combines OCI-packaged eBPF gadgets (`2,998` stars, `417` forks) with `wasmapi/`, `.vex/`, `LICENSE-bpf.txt`, and `skills/` agent metadata.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` unprivileged while permitting audited read-only cluster diagnostics (`ADR-0008`).
* **Policy-gated invocation:** Requires explicit human approval and signed OCI digests via `srx-policy` and `srx-verify`.
* **Secret redaction posture:** Keeps traces isolated from `srx-vault` credentials and warns against payload leaks.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Allowing autonomous agents to run unverified OCI eBPF gadgets.
* Holding privileged DaemonSet credentials inside developer workspaces.
* Streaming unredacted syscall/network payloads into persistent logs.

---

## Primary Sources

* [inspektor-gadget/inspektor-gadget Repository (Apache-2.0)](https://github.com/inspektor-gadget/inspektor-gadget)
* [Inspektor Gadget Official Site](https://www.inspektor-gadget.io)
* [Inspektor Gadget `v0.59.1` Release Notes](https://github.com/inspektor-gadget/inspektor-gadget/releases/tag/v0.59.1)
* [Inspektor Gadget `LICENSE` (Apache-2.0)](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/LICENSE)
* [Inspektor Gadget `LICENSE-bpf.txt`](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/LICENSE-bpf.txt)

---

## Cross-References

* [Kubeshark Dossier](../kubeshark/README.md)
* [OpenCost Dossier](../opencost/README.md)
* [youki Dossier](../youki/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
