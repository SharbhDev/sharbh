# Parca

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [parca-dev/parca](https://github.com/parca-dev/parca) *(`parca.dev/`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Go + TypeScript (`ui/`)** continuous CPU and memory profiling server (`cmd/`, `pkg/`, `proto/`, `gen/`, `ui/`, `deploy/`, `snap/`, `scripts/`, `parca.yaml`, `buf.gen.yaml`, `buf.work.yaml`, `otel-buf.gen.yaml`, `Tiltfile`, `ADOPTERS.md`, `MAINTAINERS.md`, `RELEASE.md`, `.goreleaser.yml`, `.golangci.yml`, `go.mod`, `go.sum`, `package.json`, `pnpm-lock.yaml`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Parca** (`parca-dev/parca`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `parca-dev/parca` | SPDX `Apache-2.0` | release `v0.30.1` | stars `5,038` | pushed `2026-12-26` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `parca` Go server binary (`cmd/`) accepts scrape configs (`parca.yaml`), flags, and `pprof`/`OTLP` ingestion. |
| **TUI** | None | Headless profiling store and web UI only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No editor extension inside the repository. |
| **Web** | Full | Ships bundled flamegraph and diff-profile web interface (`ui/`, `pnpm-lock.yaml`). |
| **Mobile** | None | Server/browser observability platform only. |
| **Tablet** | None | Responsive browser UI only; no native tablet app. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `5,038` stars, `277` forks, and `174` open issues on `parca-dev/parca` (`main` branch).
* **Verified release cadence:** `v0.30.1` (`2026-12-10`), `v0.30.0` (`2026-11-06`), `v0.29.1` (`2026-09-28`), and `v0.29.0` (`2026-09-23`), pushed `2026-12-26`.
* **Contract & proto hygiene:** Root tracks `proto/`, `gen/`, `buf.gen.yaml`, `buf.work.yaml`, `otel-buf.gen.yaml`, and `parca.yaml`.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; inspect project docs and advisories upstream.

---

## Core Concepts and Technical Mechanisms

* **Permissive continuous profiling server (`cmd/`, `pkg/`):** Ingests, stores, and queries CPU, memory, and contention profiles without `AGPL-3.0` copyleft constraints.
* **Open protobuf contracts (`proto/`, `gen/`, `buf.gen.yaml`, `buf.work.yaml`):** Defines typed gRPC/HTTP profile ingestion and query APIs cleanly via Buf.
* **OpenTelemetry profiles support (`otel-buf.gen.yaml`):** Tracks emerging `OTLP` profiling schemas alongside standard `pprof` formats.
* **Flamegraph web console (`ui/`, `package.json`, `pnpm-lock.yaml`):** Visualizes time-range flamegraphs, top tables, and before/after regression diffs down to line numbers.
* **Declarative scrape config (`parca.yaml`):** Scrapes `pprof` endpoints across Kubernetes pods and Linux hosts using Prometheus-style discovery.
* **Deployment manifests (`deploy/`, `snap/`):** Packages Kubernetes manifests, dashboards, and Linux snap bundles reproducibly.
* **Local dev orchestration (`Tiltfile`, `Makefile`, `scripts/`):** Spins up local profiling stacks cleanly for contributor verification.
* **Automated Go releases (`.goreleaser.yml`, `.golangci.yml`, `RELEASE.md`):** Publishes cross-arch static binaries and containers on a monthly cadence.
* **Community governance (`ADOPTERS.md`, `MAINTAINERS.md`, `CONTRIBUTING.md`):** Documents vendor-neutral stewardship across `277` forks and `5,038` stars.
* **Direct `Apache-2.0` alternative to `pyroscope`:** Provides clean permissive licensing where Grafana `Pyroscope` (`AGPL-3.0`) is disqualified.
* **Why Sharbh uses it as Interop:** Sharbh keeps local profiling lightweight inside pure-Rust `srx-verify`, and pushes or queries **`Apache-2.0`** `Parca` strictly out-of-process over `pprof`/`OTLP` (`ADR-0008`).

```mermaid
flowchart LR
    Target["App / eBPF Agent (pprof or OTLP)"] --> Parca["Parca Server (v0.30.1, Apache-2.0)"]
    Cfg["parca.yaml (Scrape Config)"] --> Parca
    Parca --> Proto["proto/ & gen/ (Query API)"]
    Proto --> UI["ui/ Flamegraph Web Console"]
    Sharbh["Sharbh / srx-verify (Profile Interop)"] --> Proto
```

---

## Release Notes and Feature Evolution

* **`v0.30.1` (`2026-12-10`, pushed `2026-12-26`, `5,038` stars, `Apache-2.0`):** Latest patch following `v0.30.0` (`2026-11-06`), `v0.29.1` (`2026-09-28`), and `v0.29.0` (`2026-09-23`).
* **Steady monthly development:** Active `main`-branch pushes (`2026-12-26`) with `174` open issues across `277` forks.
* **Open standards alignment:** Root `otel-buf.gen.yaml` reflects proactive `OTLP` profiling convergence.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `parca.yaml` scrape targets, CLI storage/retention flags, `deploy/` Kubernetes manifests, and `snap/` package config.
* **Security scope:** Keep the `ui/` and query API behind an authenticated proxy or loopback interface, scrub symbols or sensitive frame metadata where required, and vault remote object-store credentials inside `srx-vault`.
* **Keybindings:** Browser navigation shortcuts inside `ui/` flamegraphs.

---

## Developer Workflow Analysis

1. **Emit open profiles:** Generate standard `pprof` or `OTLP` profiles locally or from CI benchmark runs.
2. **Gate access cleanly:** Run `parca` `v0.30.1` behind TLS + SSO rather than exposing raw endpoints publicly.
3. **Compare regressions:** Diff baseline vs. candidate flamegraphs in `ui/` to pinpoint CPU or allocation spikes.
4. **Archive perf receipts:** Store summary regression metrics inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `5,038` stars, `277` forks, and `174` open issues on `parca-dev/parca` (`Apache-2.0`).
* **Ingestion throughput & compression ratio:** `Unmeasured` inside the Sharbh benchmark harness.
* **Server idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories and NVD for current CVEs (no CVEs invented).
* **Unauthenticated flamegraph UI:** Default server deployments expose internal binary symbols, function names, and infrastructure topology if placed on shared networks without an auth proxy.
* **Debuginfo storage risk:** Uploading unstripped binary debug symbols for symbolization exposes source paths and proprietary logic unless access is strictly restricted.
* **Missing repo `SECURITY.md`:** Root listing lacks a dedicated `SECURITY.md` disclosure file; verify reporting contacts upstream.

---

## Architectural Trade-offs and Limitations

* **Permissive `Apache-2.0` vs. `AGPL-3.0` ecosystem:** Matches Sharbh licensing cleanly compared with disqualified `Pyroscope`, yet has a smaller managed-cloud vendor footprint than Grafana stacks.
* **Continuous fleet profiling vs. local-first simplicity:** Great for production hot-path discovery, yet adds storage and retention overhead unsuitable for always-on developer laptops.
* **External `Interop` vs. embedded Rust:** Sharbh avoids embedding Go profiling servers or JS `ui/` bundles inside `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** profiling server (`5,038` stars, `OTLP`/`pprof`). | Default server lacks built-in SSO/RBAC gateway. |
| Active `v0.30.x` cadence with `proto/` and `ADOPTERS.md`. | Root lacks `SECURITY.md`; debuginfo needs protection. |

| Opportunities | Threats |
| :--- | :--- |
| Clean permissive target replacing `AGPL-3.0` `Pyroscope`. | Managed cloud profilers and Grafana `Pyroscope` hold strong mindshare. |
| Direct synergy with `OTLP` profiling standardization. | Storage costs spike under high-cardinality cluster labels. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Parca` as Sharbh's preferred permissive **`Interop`** continuous-profiling target while keeping `ui/` behind auth proxies (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Parca (`v0.30.1`) | Grafana Pyroscope (`v2.5.1`) | Inspektor Gadget (`v0.59.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`AGPL-3.0`** | **`Apache-2.0`** (+ BPF notice) | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Disqualified`** | **`Interop`** | Core platform |
| Implementation lang | Go + TS (`ui/`) | Go + TS (`ui/`) | Go + C (eBPF) + Wasm | Pure Rust (`srx-verify`) |
| Primary focus | Continuous profiling | Continuous profiling | eBPF debugging | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams pay for object/disk retention and compute for profiling ingestion.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants permissive **`Apache-2.0`** continuous CPU/memory profiling across fleets without `AGPL-3.0` legal risk.
* **SRE / operator:** Wants historical flamegraph diffs during latency regressions and predictable `parca.yaml` retention settings.
* **Developer:** Wants line-level CPU and heap hotspot attribution from `pprof`/`OTLP` profiles without reproducing bugs blindly.
* **Switching costs and lock-in:** Low — standard `pprof` and `OTLP` wire formats keep instrumentation portable across profiling backends.

---

## STRIDE Threat Model

| Category | Risk in Parca (`v0.30.1`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue agent floods fake profile samples | Terminate TLS and authenticate ingest endpoints |
| **Tampering** | Altered `parca.yaml` drops critical targets | Track scrape configs under Git review |
| **Repudiation** | Unrecorded retention/delete policy change | Audit deployment manifests via `srx-verify` |
| **Information Disclosure** | Public `ui/` exposes internal symbols/paths | Place `ui/` behind SSO or loopback tunnel |
| **Denial of Service** | Cardinality explosion fills storage disk | Enforce retention caps and label limits |
| **Elevation of Privilege** | Privileged companion profiler agent exposed | Keep eBPF agents isolated from dev workspaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Public `ui/` leaks binary symbols | High | Medium | IP/topology disclosure | Ingress audit | Move behind auth proxy and scrub public access |
| Storage fills from high label cardinality | High | Medium | Ingest outage | Disk usage alert | Drop noisy labels and tighten retention |
| Missing debuginfo hides line numbers | Low | High | Degraded flamegraphs | Symbolizer log | Upload stripped debuginfo to private store |
| `OTLP` schema drift on upgrade | Medium | Low | Failed agent push | Ingest error spike | Pin `v0.30.1` and align `otel-buf.gen.yaml` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Platform engineering, performance, and SRE teams seeking permissive `Apache-2.0` continuous profiling. |
| **Positioning & Messaging** | Markets "Continuous profiling for analysis of CPU and memory usage, down to the line number" (`parca.dev/`). |
| **Distribution & Acquisition Channels** | Distributed via `parca-dev/parca` (`5,038` stars), GitHub releases, containers, and `snap/`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); commercial hosted offerings operate externally. |
| **Sales Motion & Adoption Loop** | Drop-in `pprof` scraping yields instant flamegraphs on existing Go/Rust services. |
| **Ecosystem, Partnerships & Moats** | Clean **`Apache-2.0`** license, `OTLP` profiling leadership, and `5,038`-star community. |
| **Retention, Expansion & Risks** | Storage tuning burden and Grafana `Pyroscope` bundling challenge standalone adoption. |

### Sharbh Counter-GTM Playbook

* **Zero local server tax:** Emit clean `pprof`/`OTLP` profiles from local Rust runs without running profiling daemons.
* **Clean license alignment:** Route profiling **`Interop`** strictly to **`Apache-2.0`** `Parca` instead of `AGPL-3.0` `Pyroscope`.
* **Auth-gated consoles:** Flag unauthenticated `ui/` deployments during `srx-verify` reviews.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Parca Effective Today

* Provides an **`Apache-2.0`** continuous profiling server (`5,038` stars, `v0.30.1`) supporting `pprof`, `OTLP`, and flamegraph diffs in `ui/`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Emits open `pprof`/`OTLP` data out-of-process without embedding Go/TS servers inside `srxd` (`ADR-0008`).
* **Clean permissive boundary:** Replaces disqualified `AGPL-3.0` `Pyroscope` safely with **`Apache-2.0`** `Parca`.
* **Symbol protection posture:** Stores remote storage creds in `srx-vault` and warns against public `ui/` exposure.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Exposing unauthenticated symbol and flamegraph web consoles to shared networks.
* Depending on `AGPL-3.0` profiling servers inside permissive stacks.
* Shipping without a root-level `SECURITY.md` disclosure file.

---

## Primary Sources

* [parca-dev/parca Repository (Apache-2.0)](https://github.com/parca-dev/parca)
* [Parca Official Site](https://parca.dev/)
* [Parca `v0.30.1` Release Notes](https://github.com/parca-dev/parca/releases/tag/v0.30.1)
* [Parca `LICENSE` (Apache-2.0)](https://github.com/parca-dev/parca/blob/main/LICENSE)

---

## Cross-References

* [Grafana Pyroscope Dossier](../pyroscope/README.md)
* [Kepler Dossier](../kepler/README.md)
* [Inspektor Gadget Dossier](../inspektor-gadget/README.md)
* [OpenCost Dossier](../opencost/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
