# Zeek

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [zeek/zeek](https://github.com/zeek/zeek) *(`www.zeek.org`)*
* **Access & License:** Open-source permissive, **`BSD-3-Clause`** (`COPYING` and `COPYING-3rdparty` verified)
* **Language / Stack:** **C++ + Zeek Script** passive network security analysis framework (`src/`, `scripts/`, `auxil/`, `ci/`, `cmake_templates/`, `doc/`, `docker/`, `man/`, `testing/`, `tools/`, `CMakeLists.txt`, `CMakePresets.json`, `COPYING`, `COPYING-3rdparty`, `SECURITY.md`, `SECURITY_MODEL.md`, `AI_POLICY.md`, `AGENTS.md`, `.agents/`, `CHANGES`, `NEWS`, `vcpkg.json`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Zeek** (`zeek/zeek`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `zeek/zeek` | SPDX `BSD-3-Clause` | release `v9.0.2` | stars `8,404` | pushed `2026-12-23` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `zeek` passive analyzer CLI and `zeekctl` cluster manager process live TAP traffic or offline PCAP files. |
| **TUI** | None | Headless sensor CLI and structured JSON/TSV log output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `.agents/`, `AGENTS.md`, `.clang-format`, and `.clang-tidy` contributor metadata. |
| **Web** | None | Docs hosted at `www.zeek.org`; logs exported to external SIEM/search platforms. |
| **Mobile** | None | Network sensor/PCAP analysis framework only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `8,404` stars, `1,504` forks, and `239` open issues on `zeek/zeek` (`master` branch).
* **Verified dual-track releases:** Feature line `v9.0.2` (`2026-12-02`) / `v9.0.1` (`2026-10-26`), alongside LTS line `v8.0.12` (`2026-12-02`) / `v8.0.11` (`2026-10-26`), pushed `2026-12-23`.
* **Exemplary security & AI docs:** Root tracks `SECURITY.md`, `SECURITY_MODEL.md`, `AI_POLICY.md`, `AGENTS.md`, `COPYING`, and `COPYING-3rdparty`.
* **Build & packaging hygiene:** Ships `CMakeLists.txt`, `CMakePresets.json`, `vcpkg.json`, `ruff.toml`, `.typos.toml`, and `docker/`.

---

## Core Concepts and Technical Mechanisms

* **Protocol-parsing core (`src/`):** Reconstructs HTTP, TLS, DNS, SSH, SMB, and industrial protocol metadata passively from live NICs or PCAPs.
* **Event-driven scripting (`scripts/`):** Turns raw network events into custom behavioral detections, anomaly logs, and structured JSON streams cleanly.
* **Dual-track LTS discipline (`v9.0.x` & `v8.0.x`):** Ships synchronized security patches across both current feature and long-term support releases.
* **Explicit security model (`SECURITY_MODEL.md`, `SECURITY.md`):** Clarifies parser threat boundaries, untrusted-packet assumptions, and disclosure channels transparently.
* **Third-party attribution (`COPYING`, `COPYING-3rdparty`):** Documents core **`BSD-3-Clause`** terms separately from bundled helper libraries.
* **Auxiliary tools & analyzers (`auxil/`, `tools/`):** Packages supporting log utilities, protocol compilers, and cluster tooling cleanly.
* **AI contribution policy (`AI_POLICY.md`, `AGENTS.md`, `.agents/`):** Sets explicit maintainer review rules for agent-assisted C++ PRs.
* **Container & cross-platform builds (`docker/`, `vcpkg.json`, `CMakePresets.json`):** Simplifies reproducible Linux and Windows sensor compilation.
* **Extensive regression testing (`testing/`, `ci/`):** Replays curated PCAP corpora continuously to catch parser regressions and crashes.
* **Offline PCAP forensics:** Runs identical detection scripts locally against incident captures without touching live TAP hardware.
* **Why Sharbh uses it as Interop:** Sharbh keeps local workspaces free of passive packet-capture sensors, and runs **`BSD-3-Clause`** `Zeek` strictly out-of-process on isolated TAP feeds or offline PCAPs (`ADR-0008`).

```mermaid
flowchart LR
    Feed["Isolated TAP / Offline PCAP"] --> Zeek["Zeek Analyzer (v9.0.2 / LTS v8.0.12)"]
    Scripts["scripts/ (Protocol & Detection Policy)"] --> Zeek
    Zeek --> Logs["Structured JSON Logs (Redacted PII)"]
    Logs --> SIEM["External SIEM / IR Pipeline"]
    Sharbh["Sharbh / srx-verify (Offline PCAP Interop)"] --> Zeek
```

---

## Release Notes and Feature Evolution

* **`v9.0.2` & LTS `v8.0.12` (`2026-12-02`, pushed `2026-12-23`, `8,404` stars, `BSD-3-Clause`):** Synchronized security and bug-fix releases following `v9.0.1` and `v8.0.11` (`2026-10-26`).
* **Active mature stewardship (`1,504` forks, `239` open issues):** Long-running UC Berkeley/ICSI heritage with `SECURITY_MODEL.md` and `AI_POLICY.md`.
* **Predictable LTS option:** Enterprises can pin `v8.0.x` LTS for multi-year sensor stability.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `scripts/` Zeek policies, `CMakePresets.json`, `vcpkg.json`, and `docker/` sensor configs.
* **Security scope:** Isolate live capture sensors onto passive read-only TAP interfaces outside developer workspaces, scrub PII/credentials/query strings from exported JSON logs, and pin either `v9.0.x` or LTS `v8.0.x` consistently.
* **Keybindings:** None; headless CLI analyzer and sensor daemon.

---

## Developer Workflow Analysis

1. **Choose release track:** Pin LTS `v8.0.12` for stability or `v9.0.2` for latest protocol analyzers.
2. **Test on offline PCAPs:** Validate custom `scripts/` detections against sanitized test captures before touching live sensors.
3. **Scrub log exports:** Redact sensitive DNS/HTTP/URI fields before forwarding JSON logs to shared SIEM storage.
4. **Archive forensic receipts:** Record PCAP SHA-256 digests and summary findings inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `8,404` stars, `1,504` forks, and `239` open issues on `zeek/zeek` (`BSD-3-Clause`).
* **Multi-Gbps packet drop rate & CPU cost:** `Unmeasured` inside the Sharbh benchmark harness.
* **Sensor worker idle RSS:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `SECURITY_MODEL.md`, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Hostile-packet parser surface:** Processing arbitrary untrusted network packets in C++ creates recurring DoS and memory-safety risk (`SECURITY_MODEL.md` documents assumptions).
* **Sensitive metadata capture:** Structured DNS, TLS SNI, HTTP URI, and SSH logs expose internal user behavior and credentials unless redacted and access-controlled.
* **Encrypted traffic blind spots:** Pervasive TLS 1.3 and QUIC encryption limit payload inspection to metadata without separate endpoint visibility (`osquery`, `Beyla`).

---

## Architectural Trade-offs and Limitations

* **Deep protocol semantics vs. signature IPS:** Produces far richer forensic context than simple blocklists (`CrowdSec`), yet operates strictly passively without inline blocking.
* **C++ sensor performance vs. ops complexity:** Handles heavy network throughput well, though tuning worker pinning and capture rings requires skilled network ops.
* **External `Interop` vs. embedded analyzer:** Sharbh keeps passive packet analyzers strictly out-of-process (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Gold-standard **`BSD-3-Clause`** NSM (`8,404` stars, `1,504` forks). | C++ hostile-packet parser surface; TLS 1.3 limits depth. |
| Dual-track LTS (`v8.0.12`), `SECURITY_MODEL.md`, `AI_POLICY.md`. | Passive only; tuning multi-Gbps sensors takes expertise. |

| Opportunities | Threats |
| :--- | :--- |
| Pairs with `osquery` for complete net-plus-host forensics. | Encrypted QUIC/TLS 1.3 shifts teams to eBPF (`Beyla`). |
| Clean offline PCAP mode accelerates incident triage. | High-cost commercial NDR platforms compete for SOC buyers. |

* **Strategic takeaway:** Keep **`BSD-3-Clause`** `Zeek` as a strong passive network-telemetry **`Interop`** target for isolated TAP sensors and offline PCAP triage (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Zeek (`v9.0.2` / LTS `v8.0.12`) | osquery (`5.24.1`) | CrowdSec (`v1.8.3`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`BSD-3-Clause`** | **`Apache-2.0 OR GPL-2.0-only`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | C++ + Zeek Script | C++ (SQL agent) | Go (IDS/IPS + WAF) | Pure Rust (`srx-verify`) |
| Primary focus | Passive net analysis | Endpoint SQL visibility | Collaborative IPS | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`BSD-3-Clause`** OSS cost; teams fund dedicated TAP sensor hardware/VMs and SIEM log storage.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants structured protocol JSON logs from DMZ and datacenter TAPs feeding SIEM pipelines cleanly.
* **SRE / operator:** Wants synchronized LTS security patches (`v8.0.12`), explicit `SECURITY_MODEL.md`, and predictable sensor stability.
* **Developer:** Wants offline PCAP decoding (`zeek -r`) to debug complex TLS, HTTP, or DNS wire failures safely.
* **Switching costs and lock-in:** Moderate — custom Zeek scripts represent specialized detection logic compared with generic SIEM rules.

---

## STRIDE Threat Model

| Category | Risk in Zeek (`v9.0.2`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged packets pollute log streams | Pair net metadata with endpoint telemetry (`osquery`) |
| **Tampering** | Malicious Zeek script alters detections | Track `scripts/` under Git PR review |
| **Repudiation** | Deleted PCAP or log hides breach window | Ship logs append-only to isolated SIEM store |
| **Information Disclosure** | Logs retain URIs, cookies, or internal hosts | Redact sensitive fields and restrict SIEM RBAC |
| **Denial of Service** | Crafted packet crashes C++ parser | Run unprivileged sensors; patch `v9.0.2`/`v8.0.12` promptly |
| **Elevation of Privilege** | Parser exploit on capture host | Use minimal capture caps and drop root privileges |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Parser DoS crash on crafted packet | High | Low | Sensor blind spot | Worker restart alert | Patch to latest `v9.0.x`/`v8.0.x` LTS |
| Packet drops under burst traffic | Medium | Medium | Incomplete logs | `capture_loss.log` spike | Tune worker count and AF_PACKET/RSS rings |
| Unredacted PII shipped to SIEM | High | Medium | Privacy/compliance hit | Log sampling audit | Redact URI/header fields and purge index |
| TLS 1.3 obscures payload anomaly | Low | High | Reduced visibility | Forensic review | Correlate with host telemetry (`osquery`/`Beyla`) |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | SOC, incident-response, university, and enterprise network-security teams running passive NSM. |
| **Positioning & Messaging** | Markets "Zeek is a powerful network analysis framework" (`www.zeek.org`). |
| **Distribution & Acquisition Channels** | Distributed via `zeek/zeek` (`8,404` stars), GitHub releases, `docker/`, and Linux packages. |
| **Pricing, Packaging & Monetization** | Free **`BSD-3-Clause`** OSS (`$0`); enterprise NDR vendors build commercial stacks on top. |
| **Sales Motion & Adoption Loop** | Offline PCAP analysis (`zeek -r`) wins IR teams quickly, expanding to permanent TAP deployments. |
| **Ecosystem, Partnerships & Moats** | 30-year research pedigree, `1,504` forks, `SECURITY_MODEL.md`, and deep protocol parsers. |
| **Retention, Expansion & Risks** | Heavy encryption (TLS 1.3/QUIC) pushes defenders toward complementary endpoint/eBPF sensors. |

### Sharbh Counter-GTM Playbook

* **Zero local capture daemons:** Keep everyday developer workstations free of privileged packet sniffers.
* **Offline PCAP `Interop`:** Invoke `zeek -r` cleanly on isolated incident captures inside `srx-verify` (`ADR-0008`).
* **Privacy-first logs:** Flag unredacted PII/URI exports during security reviews.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Zeek Effective Today

* Anchors permissive **`BSD-3-Clause`** network security monitoring (`8,404` stars, `1,504` forks) with dual-track LTS (`v8.0.12`), `SECURITY_MODEL.md`, and `AI_POLICY.md`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Runs `Zeek` strictly out-of-process on isolated TAP feeds or offline PCAPs (`ADR-0008`).
* **Forensic receipt hygiene:** Archives PCAP SHA-256 digests and redacted summaries in `srx-verify`.
* **Complementary layering:** Pairs cleanly beside endpoint `osquery` and eBPF `Beyla` dossiers.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Attaching privileged packet-capture daemons to developer workstations.
* Exporting unredacted HTTP/DNS/URI metadata into shared log indexes.
* Relying solely on passive network taps where TLS 1.3 hides payload behavior.

---

## Primary Sources

* [zeek/zeek Repository (BSD-3-Clause)](https://github.com/zeek/zeek)
* [Zeek Official Site](https://www.zeek.org)
* [Zeek `v9.0.2` Release Notes](https://github.com/zeek/zeek/releases/tag/v9.0.2)
* [Zeek `COPYING` (BSD-3-Clause)](https://github.com/zeek/zeek/blob/master/COPYING)
* [Zeek `SECURITY_MODEL.md`](https://github.com/zeek/zeek/blob/master/SECURITY_MODEL.md)

---

## Cross-References

* [osquery Dossier](../osquery/README.md)
* [CrowdSec Dossier](../crowdsec/README.md)
* [Beyla Dossier](../beyla/README.md)
* [Kubeshark Dossier](../kubeshark/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
