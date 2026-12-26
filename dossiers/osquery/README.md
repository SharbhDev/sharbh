# osquery

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [osquery/osquery](https://github.com/osquery/osquery) *(`osquery.io`; formerly `facebook/osquery`)*
* **Access & License:** Dual-licensed open-source, **`Apache-2.0 OR GPL-2.0-only`** (`LICENSE`, `LICENSE-Apache-2.0`, `LICENSE-GPL-2.0` verified — Sharbh elects `Apache-2.0`)
* **Language / Stack:** **C++** SQL-powered OS instrumentation, monitoring, and analytics agent (`osquery/`, `packs/`, `plugins/`, `specs/`, `libraries/`, `external/`, `cmake/`, `docs/`, `tests/`, `tools/`, `CMakeLists.txt`, `CMakePresets.json`, `ASSURANCE.md`, `SECURITY.md`, `SUPPORT.md`, `CHANGELOG.md`, `CODEOWNERS`, `LICENSE`, `LICENSE-Apache-2.0`, `LICENSE-GPL-2.0`, `.agents/`, `.cursor/`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **osquery** (`osquery/osquery`, alias `facebook/osquery`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `osquery/osquery` | SPDX `Apache-2.0 OR GPL-2.0-only` | release `5.24.1` | stars `23,917` | pushed `2026-12-24` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `osqueryi` interactive SQL shell and `osqueryd` scheduled daemon across Linux, macOS, and Windows. |
| **TUI** | Partial | Interactive SQL prompt with tabular/JSON/line output modes inside `osqueryi`. |
| **Desktop GUI** | None | No bundled desktop UI inside the core repo. |
| **IDE** | Partial | Ships `.agents/` and `.cursor/` contributor metadata. |
| **Web** | None | Docs hosted at `osquery.io`; fleet management UIs run externally (e.g., Fleet). |
| **Mobile** | None | Desktop/server endpoint OS instrumentation agent only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `23,917` stars, `2,686` forks, and `434` open issues on `osquery/osquery` (`master` branch).
* **Verified redirect alias:** `facebook/osquery` redirects to `osquery/osquery`.
* **Verified release cadence:** `5.24.1` (`2026-10-29`), `5.25.0` (`2026-12-03`, pre-release), `5.24.0` (`2026-10-09`), and `5.23.1` (`2026-06-24`), pushed `2026-12-24`.
* **Explicit dual-license election:** Root `LICENSE` states users may choose `Apache-2.0` (`LICENSE-Apache-2.0`) or `GPL-2.0-only` (`LICENSE-GPL-2.0`); Sharbh elects **`Apache-2.0`**.

---

## Core Concepts and Technical Mechanisms

* **SQLite virtual table OS model (`osquery/`, `specs/`):** Exposes running processes, sockets, kernel modules, packages, users, and file hashes as relational SQL tables.
* **Interactive & daemon duality (`osqueryi`, `osqueryd`):** Supports zero-daemon ad-hoc incident queries alongside scheduled fleet telemetry collection.
* **Curated query packs (`packs/`):** Bundles reusable security compliance, incident-response, and OS hardening SQL packs out of the box.
* **Extensible plugin bus (`plugins/`):** Supports Thrift IPC extensions for custom tables, loggers, and remote config/enrollment backends.
* **Cross-OS CMake build (`CMakeLists.txt`, `CMakePresets.json`, `cmake/`):** Builds consistent agents for macOS, Linux, and Windows endpoints reproducibly.
* **Security & assurance docs (`ASSURANCE.md`, `SECURITY.md`, `SUPPORT.md`):** Documents threat posture, hardening assumptions, and coordinated disclosure clearly.
* **Vendored dependency tree (`external/`, `libraries/`):** Pins third-party C/C++ libraries cleanly for reproducible enterprise builds.
* **Cross-platform verification (`tests/`, `tools/`):** Runs unit, integration, and table-schema checks continuously across `2,686` forks.
* **AI-assisted dev config (`.agents/`, `.cursor/`, `.cursorignore`):** Provides structured guardrails for agent-assisted C++ maintenance.
* **Clear dual-license text (`LICENSE`, `LICENSE-Apache-2.0`, `LICENSE-GPL-2.0`):** Lets commercial and permissive adopters elect `Apache-2.0` cleanly.
* **Why Sharbh uses it as Interop:** Sharbh keeps local agent sandboxes pure Rust without embedding C++ endpoint daemons, and invokes **`Apache-2.0`**-elected `osqueryi`/`osqueryd` strictly out-of-process for read-only diagnostics (`ADR-0008`).

```mermaid
flowchart LR
    Op["Analyst / Sharbh (osqueryi Read-Only)"] --> Engine["osquery SQL Engine (5.24.1, Apache-2.0)"]
    Specs["specs/ (Virtual OS Tables)"] --> Engine
    Packs["packs/ (Scheduled Queries)"] --> Engine
    Engine --> OS["Linux / macOS / Windows Telemetry"]
    Vault["srx-vault (Enrollment Secrets)"] --> Engine
```

---

## Release Notes and Feature Evolution

* **`5.24.1` (`2026-10-29`, pushed `2026-12-24`, `23,917` stars, `Apache-2.0 OR GPL-2.0-only`):** Latest stable release with `5.25.0` (`2026-12-03`) staged as pre-release after `5.24.0` (`2026-10-09`) and `5.23.1` (`2026-06-24`).
* **Massive mature ecosystem (`23,917` stars, `2,686` forks):** Industry-standard endpoint SQL agent backed by `ASSURANCE.md` and `SECURITY.md`.
* **Steady ~2–3 month release rhythm:** Consistent patching across all three desktop/server OSes (`434` open issues).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `osquery.conf` JSON config, `osquery.flags`, `packs/` query definitions, and `plugins/` extension allowlists.
* **Security scope:** Restrict `osqueryi` and `osqueryd` packs strictly to read-only inspection, vault fleet enrollment secrets inside `srx-vault`, enforce root-owned extension socket permissions, and avoid arbitrary dynamic SQL from untrusted agents.
* **Keybindings:** Standard readline/SQL shell shortcuts inside `osqueryi`.

---

## Developer Workflow Analysis

1. **Run read-only ad-hoc queries:** Use `osqueryi` locally to inspect listening sockets, processes, or installed extensions safely.
2. **Audit query packs:** Review `packs/` SQL schedules in Git to avoid expensive full-disk hashing loops.
3. **Vault fleet enrollment keys:** Store remote TLS enrollment secrets exclusively inside `srx-vault`.
4. **Archive snapshot receipts:** Record sanitized host-audit outputs inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `23,917` stars, `2,686` forks, and `434` open issues on `osquery/osquery` (`Apache-2.0 OR GPL-2.0-only`).
* **C++ `osqueryd` idle RSS & query CPU cost:** `Unmeasured` inside the Sharbh benchmark harness.
* **Table scan latency on large filesystems:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `ASSURANCE.md`, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Privileged daemon footprint:** `osqueryd` commonly runs as root/SYSTEM to inspect kernel and user state, making extension socket hijacking or unsafe query exposure high-impact.
* **C++ memory-safety surface:** Large C++ codebase (`external/`, `libraries/`) requires continuous compiler hardening and timely CVE patching (`5.24.1`+).
* **Unbounded filesystem queries:** Poorly scoped `hash` or `file` table SQL queries can saturate endpoint CPU and disk I/O quickly.

---

## Architectural Trade-offs and Limitations

* **Cross-OS SQL elegance vs. C++ maintenance weight:** Unifies Linux, macOS, and Windows host inspection cleanly behind SQL, yet carries large C++ build/dependency overhead.
* **Read-only visibility vs. active EDR response:** Deliberately focuses on observation rather than process killing or live remediation.
* **External `Interop` vs. embedded agent:** Sharbh avoids linking C++ endpoint agents inside pure-Rust `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Dominant **`Apache-2.0`**-electable endpoint SQL agent (`23,917` stars). | Large C++ codebase (`external/`, `434` open issues). |
| Cross-OS (`Linux`/`macOS`/`Windows`), `ASSURANCE.md`, `SECURITY.md`. | Privileged daemon + unbounded SQL risk CPU/disk spikes. |

| Opportunities | Threats |
| :--- | :--- |
| Powers fleet compliance, IR, and security telemetry cleanly. | Commercial EDR agents and eBPF collectors overlap. |
| Ideal optional read-only diagnostic feed for SRE workflows. | Rust-native OS inspectors could erode C++ agent share. |

* **Strategic takeaway:** Keep **`Apache-2.0`**-elected `osquery` as an optional read-only endpoint **`Interop`** target with strict query packs and vaulted enrollment keys (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | osquery (`5.24.1`) | Zeek (`v9.0.2`) | CrowdSec (`v1.8.3`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0 OR GPL-2.0-only`** | **`BSD-3-Clause`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | C++ (SQL agent) | C++ + Zeek Script | Go (IDS/IPS + WAF) | Pure Rust (`srx-verify`) |
| Primary focus | Endpoint SQL visibility | Passive net analysis | Collaborative IPS | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`**-elected OSS cost; teams manage fleet enrollment backend and query-pack tuning.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants one cross-OS SQL schema gathering inventory, compliance, and drift state across Linux, macOS, and Windows.
* **SRE / operator:** Wants zero-daemon ad-hoc troubleshooting (`osqueryi`) and documented `ASSURANCE.md` safety guarantees.
* **Developer:** Wants quick read-only inspection of local ports, processes, and binaries without juggling platform-specific tools.
* **Switching costs and lock-in:** Low-to-moderate — standard SQL query packs remain portable across osquery-compatible fleet managers.

---

## STRIDE Threat Model

| Category | Risk in osquery (`5.24.1`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue node enrolls with stolen secret | Vault enrollment keys strictly inside `srx-vault` |
| **Tampering** | Untrusted extension hijacks Thrift socket | Enforce root-only socket perms and extension allowlist |
| **Repudiation** | Unlogged ad-hoc query during incident | Record diagnostic SQL hashes in `srx-verify` |
| **Information Disclosure** | SQL queries dump env vars or local tokens | Block secret-bearing tables from agent queries |
| **Denial of Service** | Unbounded `file`/`hash` query pegs CPU | Review `packs/` and enforce query watchdogs |
| **Elevation of Privilege** | Privileged `osqueryd` C++ bug exploited | Patch promptly at `5.24.1+` and limit extensions |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Expensive `hash` query spikes CPU/IO | Medium | High | Endpoint slowdown | Query watchdog kill | Narrow path glob and lower schedule frequency |
| Secret table exposed to remote query | High | Medium | Token/env leak | Query-pack review | Deny sensitive tables and rotate leaked creds |
| Enrollment secret leaked in config | High | Low | Fleet spoofing | Secret scan (`srx-verify`) | Rotate fleet secret via `srx-vault` |
| Extension socket hijack by local user | Critical | Low | Root escalation | Permission audit | Restrict socket perms and disable unused plugins |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Security, IT, and platform engineering teams monitoring cross-OS server and laptop fleets. |
| **Positioning & Messaging** | Markets "SQL powered operating system instrumentation, monitoring, and analytics" (`osquery.io`). |
| **Distribution & Acquisition Channels** | Distributed via `osquery/osquery` (`23,917` stars), OS packages, and fleet-manager bundles. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0 OR GPL-2.0-only`** OSS (`$0`); commercial platforms build fleet control planes separately. |
| **Sales Motion & Adoption Loop** | Zero-setup `osqueryi` SQL wins immediate engineer love, graduating to fleet-wide `osqueryd`. |
| **Ecosystem, Partnerships & Moats** | Huge `23,917`-star ecosystem, `2,686` forks, `ASSURANCE.md`, and cross-OS SQL table specs (`specs/`). |
| **Retention, Expansion & Risks** | Native EDR suites and eBPF platforms compete for endpoint agent budget and RAM slots. |

### Sharbh Counter-GTM Playbook

* **Zero mandatory C++ daemon:** Keep everyday local diagnostics lightweight inside pure-Rust `srx-verify`.
* **License-explicit `Interop`:** Document **`Apache-2.0`** election explicitly (`ADR-0008`).
* **Read-only secret safety:** Block secret-exposing SQL queries and store enrollment keys in `srx-vault`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes osquery Effective Today

* Sets the **`Apache-2.0`**-electable endpoint SQL standard (`23,917` stars, `2,686` forks) across Linux, macOS, and Windows with `ASSURANCE.md` and `SECURITY.md`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Invokes `osqueryi` strictly read-only out-of-process without embedding C++ agents in `srxd` (`ADR-0008`).
* **Secret-table containment:** Prevents agents from querying sensitive env/keychain tables and vaults enrollment secrets.
* **Explicit dual-license record:** Elects `Apache-2.0` cleanly over `GPL-2.0-only`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Running privileged C++ daemons on developer laptops for routine local checks.
* Allowing unrestricted remote SQL queries over secret-bearing OS tables.
* Shipping unreviewed third-party Thrift extensions with root socket access.

---

## Primary Sources

* [osquery/osquery Repository (Apache-2.0 OR GPL-2.0-only)](https://github.com/osquery/osquery)
* [osquery Official Site](https://osquery.io)
* [osquery `5.24.1` Release Notes](https://github.com/osquery/osquery/releases/tag/5.24.1)
* [osquery `LICENSE`](https://github.com/osquery/osquery/blob/master/LICENSE)

---

## Cross-References

* [Zeek Dossier](../zeek/README.md)
* [CrowdSec Dossier](../crowdsec/README.md)
* [Beyla Dossier](../beyla/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
