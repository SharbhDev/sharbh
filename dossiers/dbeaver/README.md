# dbeaver

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Host Apps — DB & Tabular Explorer (`apps/sarni`)
* **Source / Distribution:** [dbeaver/dbeaver](https://github.com/dbeaver/dbeaver) | [dbeaver.io](https://dbeaver.io)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE.md`)
* **Language / Stack:** **Java** universal database client and SQL GUI (`pom.xml`, `plugins/`, `product/`, `features/`, `SECURITY.md`, `AGENTS.md`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **dbeaver** (`dbeaver/dbeaver`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `dbeaver/dbeaver` | SPDX `Apache-2.0` | release `26.3.1` | stars `52870` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Ships Maven build/product tools (`pom.xml`, `tools/`) and launch flags. |
| **TUI** | None | No terminal database UI. |
| **Desktop GUI** | Yes | Eclipse RCP / Java desktop client covering SQL, NoSQL, ERD, and JDBC databases. |
| **IDE** | Partial | Functions as a dedicated SQL IDE with Database Navigator and completion popup. |
| **Web** | None | Separate CloudBeaver product; core `dbeaver/dbeaver` targets desktop. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `52,870` stars, `4,535` forks, and `3,254` open issues on `dbeaver/dbeaver` (pushed `2027-01-02`).
* **Verified releases:** `26.3.1` (`2026-12-20`), `26.3.0` (`2026-11-30`), `26.2.5.2` (`2026-11-24`), `26.2.5` (`2026-11-15`), and `26.2.4` (`2026-11-01`).
* **Root layout:** Ships `SECURITY.md`, `AGENTS.md`, `pom.xml`, `plugins/`, `product/`, `features/`, `project.deps`, `docs/`, `test/`, and `tools/`.
* **Live Security Advisories (`4` published December 2026 GHSAs, verified `2027-01-02`):** Clusters across shell auth, JDBC connection properties, and XML XXE.

---

## Core Concepts and Technical Mechanisms

* **Universal JDBC plugin model:** Eclipse RCP `plugins/`, `features/`, and `product/` load database drivers dynamically across SQL and NoSQL targets.
* **Broad dialect coverage:** Repository topics cover PostgreSQL, MySQL, SQLite, SQL Server, Oracle, DB2, Redshift, Snowflake, and Databricks.
* **Permissive Community license:** Core repository ships under `Apache-2.0` (`LICENSE.md`) with root `SECURITY.md` and `AGENTS.md`.
* **Built-in ERD and export:** Provides entity-relationship diagrams, data import/export, and `XMLPanelEditor`.
* **Shell-auth advisory (`GHSA-g3wj-8cg8-xf44`):** High advisory (`2026-12-23`) reports missing command confirmation in shell-based authentication.
* **Unsafe Doris properties (`GHSA-v8r9-gh6w-39vg`):** Medium advisory (`2026-12-23`) reports inconsistent restriction of unsafe Apache Doris connection properties.
* **Unsafe MySQL properties (`GHSA-gvjw-6x36-9v7c`):** Medium advisory (`2026-12-18`) reports inconsistent restriction of unsafe MySQL connection properties.
* **XML XXE advisory (`CVE-2026-59824`):** `GHSA-fjgx-27v4-9fhf` (LOW, `2026-12-02`) reports XXE vulnerability in `XMLPanelEditor`.
* **SQL editor typing bug (`#43721`):** Open issue (`2026-12-30`) reports fast keystrokes insert out of order while the completion popup is open.
* **XLSX header export bug (`#43712`):** Open issue (`2026-12-30`) reports XLSX export silently omits column headers.
* **Navigator and Excel requests (`#43740`, `#43732`):** Open issues ask for an internal Excel table loader and configurable Database Navigator auto-expansion.
* **Why Sharbh supersedes it:** Heavy JVM/Eclipse RCP memory use and JDBC property injection advisories fail Sharbh's lightweight fail-closed bar; **`apps/sarni`** (`srx-mcp` + `srx-kit`) replaces daily exploration.

```mermaid
flowchart LR
    UI["Eclipse RCP Desktop GUI (Java, Apache-2.0)"] --> Core["plugins/ + features/ (pom.xml)"]
    Core --> JDBC["JDBC Drivers (Postgres, MySQL, Doris, Oracle)"]
    Core --> Auth["Shell Auth (GHSA-g3wj-8cg8-xf44)"]
    Core --> XML["XMLPanelEditor (CVE-2026-59824 XXE)"]
    Core -. "Hardening lessons" .-> Sarni["Sharbh apps/sarni (srx-mcp + DbIntrospect)"]
```

---

## Release Notes and Feature Evolution

* **`26.3.1` (`2026-12-20`):** Latest patch release during the December 2026 security advisory cluster.
* **`26.3.0` (`2026-11-30`):** Major late-2026 minor release.
* **`26.2.5.2` (`2026-11-24`), `26.2.5` (`2026-11-15`), `26.2.4` (`2026-11-01`):** High-frequency maintenance patches ahead of `26.3.x`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Maven build schema:** `pom.xml` and `project.deps` define Eclipse RCP plugin bundles and JDBC driver targets.
* **Connection property allowlists:** Driver properties govern TLS, auth commands, and local file reads; gaps caused `GHSA-v8r9-gh6w-39vg` and `GHSA-gvjw-6x36-9v7c`.
* **Trust scope:** Shell-based auth executes external OS commands; `GHSA-g3wj-8cg8-xf44` underscores the need for explicit user confirmation.
* **Keybindings:** Eclipse RCP SQL editor bindings; completion popup timing glitches tracked in `#43721`.

---

## Developer Workflow Analysis

1. **Restrict unsafe driver parameters:** Allowlist connection properties explicitly across every DB driver (`GHSA-v8r9-gh6w-39vg`, `GHSA-gvjw-6x36-9v7c`).
2. **Confirm every shell auth command:** Never run connection-embedded shell commands silently (`GHSA-g3wj-8cg8-xf44`).
3. **Disable XML external entities:** Parse structured configs without XXE (`CVE-2026-59824`).
4. **Explore schemas inside Sharbh:** Route `DbIntrospect` and tabular inspection through **`apps/sarni`** (`srx-mcp` + `srx-kit`) with `Cedar` policies and `AirgapLocal`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `52,870` stars, `4,535` forks, and `3,254` open issues on `dbeaver/dbeaver` (`Apache-2.0`).
* **Advisory count:** `4` published December 2026 GHSAs (`1` HIGH, `2` MEDIUM, `1` LOW / `CVE-2026-59824`).
* **JVM idle RSS and query grid throughput:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-g3wj-8cg8-xf44` (HIGH, `2026-12-23`):** Missing command confirmation in shell-based authentication.
* **`GHSA-v8r9-gh6w-39vg` (MEDIUM, `2026-12-23`):** Inconsistent restriction of unsafe Apache Doris connection properties.
* **`GHSA-gvjw-6x36-9v7c` (MEDIUM, `2026-12-18`):** Inconsistent restriction of unsafe MySQL connection properties.
* **`GHSA-fjgx-27v4-9fhf` / `CVE-2026-59824` (LOW, `2026-12-02`):** XXE vulnerability in `XMLPanelEditor`.
* **Open UX issues:** Fast typing scrambled during completion popup (`#43721`), XLSX export silently drops headers (`#43712`), Excel loader request (`#43740`), Navigator auto-expansion (`#43732`).

---

## Architectural Trade-offs and Limitations

* **JVM and Eclipse RCP overhead:** High memory footprint and slower cold start compared with pure-Rust ADE panels.
* **JDBC attack surface:** Supporting dozens of arbitrary driver connection strings multiplies property-injection flaws (`Doris`, `MySQL`).
* **Large backlog:** `3,254` open issues reflect wide driver sprawl and export edge cases (`#43712`).
* **Desktop-only core:** Requires separate tooling for CLI, TUI, or agent-invoked `DbIntrospect` workflows.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, `52,870` stars, universal JDBC. | `4` Dec 2026 GHSAs (shell auth, JDBC, XXE). |
| Frequent releases (`26.3.1`); `SECURITY.md`. | Heavy JVM/Eclipse RCP; `3,254` open issues. |

| Opportunities | Threats |
| :--- | :--- |
| `AGENTS.md` shows early agent readiness. | Lightweight Rust TUIs (`rainfrog`, `sarni`). |
| Mature ERD, export, and navigator UX. | Repeated driver property injection defects. |

* **Strategic takeaway:** Keep **`dbeaver`** as the **`Apache-2.0`** universal-DB benchmark, and **`Supersede`** its heavy JVM client with **`apps/sarni`** (`srx-mcp` + `srx-kit`).

---

## Competitive Positioning and TCO

| Dimension | dbeaver (`26.3.1`) | rainfrog (`v0.4.7`) | Sharbh `apps/sarni` (`srx-mcp` + `srx-kit`) |
| --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`MIT`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Supersede`** | Host engine (`ADR-0056`) |
| Primary language | Java (Eclipse RCP) | Rust (`edition = "2024"`) | Pure Rust (`Track A`) |
| Surface coverage | Desktop GUI | TUI only | Unified 6-surface + `DbIntrospect` |
| Recent GHSAs | `4` (Dec 2026) | `0` GitHub GHSAs | `Cedar`-gated + `AirgapLocal` |
| Pricing / cost | `$0` OSS + paid PRO/Team | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` Community Edition, yet JVM RAM overhead, monthly JDBC patch churn, and `4` Dec 2026 advisories increase security ops cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Connects across Postgres, MySQL, Snowflake, and SQLite while locking down unsafe driver flags.
* **Security engineer:** Audits shell-auth execution (`GHSA-g3wj-8cg8-xf44`), MySQL/Doris JDBC properties, and XXE (`CVE-2026-59824`).
* **SRE / operator:** Runs quick production inspections and verifies export integrity (`#43712`).
* **Developer:** Writes SQL with autocomplete (`#43721`), views ERDs, and browses tabular results.
* **Switching costs and lock-in:** Moderate — saved connections, driver JARs, and export presets anchor users to `dbeaver`.

---

## STRIDE Threat Model

| Category | Risk in dbeaver (`26.3.1`) | Mitigation in Sharbh (`apps/sarni` / `srx-mcp`) |
| :--- | :--- | :--- |
| **Spoofing** | Malicious connection strings redirect auth | Pin origins and ports in `AirgapLocal` policy |
| **Tampering** | Unsafe Doris/MySQL driver props | Strict allowlist per DB driver (`DbIntrospect`) |
| **Repudiation** | Silent shell-auth execution (`GHSA-g3wj-8cg8-xf44`) | Require explicit prompt + `srxd` audit log |
| **Information Disclosure** | XXE in `XMLPanelEditor` (`CVE-2026-59824`) | Zero external-entity XML parsing; `K-INV-12` |
| **Denial of Service** | Heavy JVM/driver allocations stall desktop | Bounded paging + lazy worker isolation |
| **Elevation of Privilege** | Unconfirmed shell auth RCE vector | Gate external commands with `Cedar` policies |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Silent shell-auth exec (`GHSA-g3wj-8cg8-xf44`) | Critical | Medium | Arbitrary local command exec | Security audit / tests | Require confirmation + `Cedar` allow |
| Unsafe MySQL/Doris JDBC prop | High | Medium | Local file read or RCE | Driver property allowlist | Strip unapproved connection options |
| XXE in `XMLPanelEditor` (`CVE-2026-59824`) | Medium | Low | Local file disclosure | XML fuzzing | Disable DTD/external entities |
| XLSX header drop (`#43712`) | Low | Medium | Corrupted data export | Export round-trip tests | Schema-driven header writer |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Developers, DBAs, and analysts juggling heterogeneous SQL, NoSQL, and warehouse engines. |
| **Positioning & Messaging** | Free universal database tool and SQL client covering every major database over JDBC. |
| **Distribution & Acquisition Channels** | `dbeaver.io`, GitHub (`52,870` stars, `26.3.1`), Homebrew, installers, and enterprise marketplaces. |
| **Pricing, Packaging & Monetization** | `Apache-2.0` Community (`$0`) driving paid DBeaver PRO, Lite, Enterprise, and Team editions. |
| **Sales Motion & Adoption Loop** | Dominant free download funnel across multi-DB engineering teams upgrading for NoSQL/cloud features. |
| **Ecosystem, Partnerships & Moats** | `52,870` stars, broad JDBC compatibility, ERD tools, and years of DBA habit. |
| **Retention, Expansion & Risks** | JVM weight, `3,254` open issues, and `4` December 2026 advisories eroding security confidence. |

### Sharbh Counter-GTM Playbook

* **Keep DB inspection lightweight:** Deliver **`apps/sarni`** (`libsarni_*`, `srx-mcp`, `srx-kit`, `DbIntrospect`) inside the ADE with zero JVM overhead.
* **Default to read-only & fail-closed:** Gate external DB access through `AirgapLocal` and `Cedar` policies with strict property allowlists.
* **Support agents and humans together:** Expose the same tabular schema view to interactive UI panes and MCP queries.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes dbeaver Effective Today

* Universal **`Apache-2.0`** JDBC database client (`52,870` stars, `26.3.1` cadence) with root `SECURITY.md`, `AGENTS.md`, ERD views, and wide dialect support.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/sarni`** (`libsarni_*` across `srx-mcp` and `srx-kit` with `DbIntrospect`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Fail-closed DB policy:** Eliminates silent shell-auth commands (`GHSA-g3wj-8cg8-xf44`), unsafe driver properties (`Doris`/`MySQL`), and XXE parsers (`CVE-2026-59824`).
* **Pure-Rust footprint:** Replaces Eclipse RCP/JVM bloat with fast, paged tabular grids across `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`, and `TV`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `4` December 2026 security advisories across shell auth, JDBC properties, and XML XXE.
* Heavy JVM/Eclipse RCP memory use and `3,254` open issues.
* SQL editor typing glitches (`#43721`) and silent XLSX header loss (`#43712`).

---

## Primary Sources

* [dbeaver/dbeaver Repository (`Apache-2.0`)](https://github.com/dbeaver/dbeaver)
* [DBeaver Official Website](https://dbeaver.io)
* [GHSA-g3wj-8cg8-xf44: Missing confirmation in shell-based auth](https://github.com/dbeaver/dbeaver/security/advisories/GHSA-g3wj-8cg8-xf44)
* [GHSA-fjgx-27v4-9fhf (`CVE-2026-59824`): XXE in `XMLPanelEditor`](https://github.com/dbeaver/dbeaver/security/advisories/GHSA-fjgx-27v4-9fhf)
* [Issue `#43721`: SQL editor completion keystroke reordering](https://github.com/dbeaver/dbeaver/issues/43721)
* [Issue `#43712`: XLSX export omits column headers](https://github.com/dbeaver/dbeaver/issues/43712)

---

## Cross-References

* [rainfrog Dossier](../rainfrog/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
