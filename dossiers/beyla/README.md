# Grafana Beyla

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [grafana/beyla](https://github.com/grafana/beyla) *(`grafana.com/oss/beyla-ebpf/`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`, `NOTICE`, and `third_party_licenses.csv` verified)
* **Language / Stack:** **Go + C (eBPF)** zero-code OpenTelemetry auto-instrumentation (`bpf/`, `cmd/`, `pkg/`, `internal/`, `sdk/`, `charts/`, `deployments/`, `contrib/`, `docs/`, `devdocs/`, `examples/`, `hooks/`, `ops/`, `scripts/`, `vendor/`, `Dockerfile`, `debug.Dockerfile`, `javaagent.Dockerfile`, `k8scache.Dockerfile`, `GOVERNANCE.md`, `MAINTAINERS.md`, `CODEOWNERS`, `NOTICE`, `third_party_licenses.csv`, `mise.toml`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Beyla** (`grafana/beyla`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `grafana/beyla` | SPDX `Apache-2.0` | release `v3.46.0` | stars `2,174` | pushed `2026-12-24` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `beyla` Go/eBPF agent (`cmd/`) runs standalone on Linux hosts or as a Kubernetes DaemonSet (`charts/`). |
| **TUI** | None | Headless eBPF telemetry exporter only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | None | Docs hosted at `grafana.com/oss/beyla-ebpf/`; visualizes externally via `OTLP`/Prometheus. |
| **Mobile** | None | Linux/Kubernetes observability agent only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,174` stars, `209` forks, and `97` open issues on `grafana/beyla` (`main` branch).
* **Verified release cadence:** `v3.46.0` (`2026-12-02`), `v3.47.0` (`2026-12-18`, pre-release), `v3.45.0` (`2026-12-01`, pre-release), and `v3.44.0` (`2026-11-25`), pushed `2026-12-24`.
* **License transparency:** Root ships `LICENSE` (`Apache-2.0`), `NOTICE`, and `third_party_licenses.csv` alongside vendored Go deps (`vendor/`).
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; inspect Grafana security docs upstream.

---

## Core Concepts and Technical Mechanisms

* **Zero-code eBPF instrumentation (`bpf/`, `cmd/`, `pkg/`):** Captures HTTP, gRPC, SQL, and network RED metrics automatically without recompiling or modifying app source code.
* **OpenTelemetry & Prometheus output:** Emits standard `OTLP` traces/metrics cleanly to any permissive backend (`Parca`, OTel Collector, Prometheus) rather than forcing `AGPL-3.0` servers.
* **Kubernetes metadata enrichment (`k8scache.Dockerfile`, `charts/`, `deployments/`):** Attaches pod, namespace, and deployment labels accurately via a lightweight cache helper.
* **Multi-target container images (`Dockerfile`, `debug.Dockerfile`, `javaagent.Dockerfile`):** Supports standard production collectors, debug builds, and JVM companion instrumentation.
* **Reusable Go SDK (`sdk/`, `internal/`, `hooks/`):** Exposes programmatic instrumentation hooks and internal pipeline adapters cleanly.
* **Vendored dependency hygiene (`vendor/`, `third_party_licenses.csv`, `NOTICE`):** Pins Go module trees offline with explicit license attribution tables.
* **Community & OpenTelemetry alignment (`GOVERNANCE.md`, `MAINTAINERS.md`, `CODEOWNERS`):** Tracks vendor-neutral evolution closely with OTel eBPF instrumentation work (`.obi-src`).
* **Doc linting discipline (`.rumdl.toml`, `.vale.ini`, `devdocs/`, `docs/`):** Enforces Markdown and prose consistency across user and developer docs.
* **Pinned local tooling (`mise.toml`, `Makefile`, `scripts/`):** Keeps contributor builds deterministic across eBPF and Go toolchains.
* **Permissive Grafana exception:** Ships cleanly under **`Apache-2.0`**, unlike `AGPL-3.0`-disqualified `Pyroscope`.
* **Why Sharbh uses it as Interop:** Sharbh keeps developer machines unprivileged and free of eBPF agents, and consumes **`Apache-2.0`** `Beyla` strictly out-of-process over `OTLP` (`ADR-0008`).

```mermaid
flowchart LR
    Apps["Unmodified Web / gRPC / DB Pods"] --> BPF["bpf/ (eBPF Probes, Beyla v3.46.0)"]
    BPF --> Agent["Beyla Agent (Apache-2.0, Privileged DS)"]
    Agent --> OTLP["OTLP / Prometheus Export"]
    OTLP --> Store["Telemetry Backend (Parca / OTel)"]
    Sharbh["Sharbh / srx-verify (Read-Only Interop)"] --> OTLP
```

---

## Release Notes and Feature Evolution

* **`v3.46.0` (`2026-12-02`, pushed `2026-12-24`, `2,174` stars, `Apache-2.0`):** Latest stable release with `v3.47.0` (`2026-12-18`) staged as pre-release after `v3.45.0` and `v3.44.0`.
* **Fast weekly/biweekly cadence:** High velocity across `209` forks and `97` open issues.
* **Vendored reproducible builds:** `vendor/` and `third_party_licenses.csv` support offline air-gapped audits cleanly.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `charts/` Helm values, `deployments/` DaemonSet YAML, `OTLP` exporter env vars, and route-grouping/redaction patterns.
* **Security scope:** Keep privileged `BPF`/`PERFMON` DaemonSets isolated away from developer agent workspaces, scrub sensitive query strings and HTTP path parameters before `OTLP` export, and vault exporter API tokens in `srx-vault`.
* **Keybindings:** None; headless eBPF observability agent.

---

## Developer Workflow Analysis

1. **Scope target services:** Filter `Beyla` `v3.46.0` discovery selectors strictly to opted-in namespaces or executables.
2. **Scrub sensitive routes:** Configure route normalization and header redaction before exporting spans over `OTLP`.
3. **Vault collector creds:** Store remote `OTLP` endpoint API keys strictly inside `srx-vault`.
4. **Archive perf baselines:** Capture latency/throughput summaries from Prometheus/OTel inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,174` stars, `209` forks, and `97` open issues on `grafana/beyla` (`Apache-2.0`).
* **Per-request eBPF CPU overhead:** `Unmeasured` inside the Sharbh benchmark harness.
* **DaemonSet idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Privileged kernel capabilities:** Zero-code eBPF tracing requires `BPF`, `PERFMON`, or elevated Linux capabilities, raising node blast radius if compromised.
* **Sensitive HTTP route leakage:** Capturing raw URL paths, SQL fragments, or TLS-inspected traffic risks exporting tokens, emails, or tenant IDs to shared telemetry backends.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; also verify `.obi-src` submodule update hygiene.

---

## Architectural Trade-offs and Limitations

* **Zero-code speed vs. deep span fidelity:** Gives instant RED metrics and basic traces without SDK changes, yet lacks business-logic attributes emitted by native `OTLP` SDKs.
* **Linux eBPF only:** Cannot instrument macOS or Windows developer machines natively.
* **External `Interop` vs. embedded agent:** Sharbh avoids embedding privileged eBPF code inside `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** license (`vendor/`, `third_party_licenses.csv`). | Requires privileged Linux eBPF DaemonSet capabilities. |
| Zero-code `OTLP`/Prometheus metrics (`v3.46.0`, `2,174` stars). | Root lacks `SECURITY.md`; Linux-only kernel tracing. |

| Opportunities | Threats |
| :--- | :--- |
| Fast onboarding on legacy polyglot services without SDK edits. | `Inspektor Gadget`, `Cilium`, and native OTel SDKs overlap. |
| Bridges cleanly into OTel eBPF standards (`.obi-src`). | Strict Zero-Trust clusters restrict privileged node probes. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Beyla` as an optional cluster-side **`Interop`** `OTLP` producer while enforcing route scrubbing and isolated DaemonSet RBAC (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Beyla (`v3.46.0`) | Inspektor Gadget (`v0.59.1`) | Parca (`v0.30.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** (+ BPF notice) | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go + C (eBPF) | Go + C (eBPF) + Wasm | Go + TS (`ui/`) | Pure Rust (`srx-verify`) |
| Primary focus | Zero-code `OTLP` metrics | Ad-hoc eBPF gadgets | Continuous profiling | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams pay for `OTLP`/Prometheus backend ingestion and lightweight DaemonSet compute.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants instant RED metrics and distributed trace context across unmodified Go, Rust, Python, and Java services.
* **SRE / operator:** Wants low-friction observability across legacy fleets using open `OTLP` and Prometheus contracts.
* **Developer:** Wants immediate latency baselines in staging without wiring boilerplate SDK spans everywhere first.
* **Switching costs and lock-in:** Very low — standard `OTLP` and Prometheus outputs keep backends completely swappable.

---

## STRIDE Threat Model

| Category | Risk in Beyla (`v3.46.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged `OTLP` stream poisons metrics | Authenticate collector endpoints via mTLS/tokens |
| **Tampering** | Modified DaemonSet widens probe scope | Pin image SHA-256 digests in `srx-verify` |
| **Repudiation** | Unrecorded selector change alters coverage | Track `charts/` values in Git review |
| **Information Disclosure** | Raw URLs/SQL leak PII into traces | Enable route grouping and query scrubbing |
| **Denial of Service** | High-cardinality routes flood TSDB | Bound route normalization and drop noisy labels |
| **Elevation of Privilege** | Compromised privileged eBPF agent | Isolate DaemonSet strictly from agent workspaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unscrubbed PII exported in URLs | High | Medium | Compliance/data leak | Trace sampling audit | Tighten redaction rules and purge bad series |
| Kernel mismatch breaks eBPF load | Medium | Medium | Missing telemetry | Agent startup log | Upgrade kernel or pin compatible release |
| High-cardinality route explosion | Medium | High | TSDB OOM/cost spike | Metric series alert | Add strict route-matching collapse patterns |
| Collector token leaked in Secret YAML | High | Low | Telemetry hijack | Secret scan (`srx-verify`) | Rotate token inside `srx-vault` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | SRE and platform teams seeking instant zero-code OpenTelemetry metrics across polyglot fleets. |
| **Positioning & Messaging** | Markets "eBPF-based autoinstrumentation of web applications and network metrics" (`grafana.com/oss/beyla-ebpf/`). |
| **Distribution & Acquisition Channels** | Distributed via `grafana/beyla` (`2,174` stars), Helm `charts/`, and Grafana/OTel communities. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); Grafana Cloud monetizes hosted OTel storage separately. |
| **Sales Motion & Adoption Loop** | Zero-code deployment produces immediate dashboards, pulling teams into Grafana/OTLP ecosystems. |
| **Ecosystem, Partnerships & Moats** | Clean **`Apache-2.0`** license, OpenTelemetry convergence (`.obi-src`), and `third_party_licenses.csv`. |
| **Retention, Expansion & Risks** | Overlapping eBPF tools (`Inspektor Gadget`, `Pixie`, `Kubeshark`) compete for privileged DaemonSet slots. |

### Sharbh Counter-GTM Playbook

* **Unprivileged local dev:** Emit native Rust telemetry locally without kernel probes inside `srx-verify`.
* **Clean `OTLP` `Interop`:** Consume optional `Beyla` outputs cleanly while keeping **`AGPL-3.0`** Grafana backends excluded (`ADR-0008`).
* **PII-safe tracing:** Audit route scrubbing and exporter secrets strictly.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Grafana Beyla Effective Today

* Delivers fast **`Apache-2.0`** zero-code eBPF `OTLP` instrumentation (`2,174` stars, `v3.46.0`) with `vendor/` reproducibility and `third_party_licenses.csv`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` unprivileged while integrating standard `OTLP` telemetry out-of-process (`ADR-0008`).
* **License-clean pairing:** Routes outputs to permissive backends like `Parca` rather than `AGPL-3.0` servers.
* **Privacy auditing:** Flags unscrubbed URL/SQL spans and hardcoded collector tokens in `srx-verify`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring privileged Linux eBPF capabilities inside developer workstations.
* Exporting raw query strings or SQL fragments without redaction.
* Shipping without a root-level `SECURITY.md` disclosure file.

---

## Primary Sources

* [grafana/beyla Repository (Apache-2.0)](https://github.com/grafana/beyla)
* [Grafana Beyla Overview](https://grafana.com/oss/beyla-ebpf/)
* [Beyla `v3.46.0` Release Notes](https://github.com/grafana/beyla/releases/tag/v3.46.0)
* [Beyla `LICENSE` (Apache-2.0)](https://github.com/grafana/beyla/blob/main/LICENSE)

---

## Cross-References

* [Inspektor Gadget Dossier](../inspektor-gadget/README.md)
* [Parca Dossier](../parca/README.md)
* [Grafana Pyroscope Dossier](../pyroscope/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
