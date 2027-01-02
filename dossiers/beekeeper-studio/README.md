# beekeeper-studio

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Host Apps — DB & Tabular Explorer (`apps/sarni`)
* **Source / Distribution:** [beekeeper-studio/beekeeper-studio](https://github.com/beekeeper-studio/beekeeper-studio) | [beekeeperstudio.io](https://www.beekeeperstudio.io)
* **Access & License:** Strong copyleft + commercial split, **`GPL-3.0-or-later`** (`LICENSE.md`) plus **`LICENSE-COMMERCIAL.md`** (`src-commercial`)
* **Language / Stack:** **TypeScript / Electron** SQL client (`pnpm-workspace.yaml`, `apps/`, `bin/`, `SECURITY.md`, `CLAUDE.md`, `ATTRIBUTIONS.md`, `mise.toml`, `vetur.config.js`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **beekeeper-studio** (`beekeeper-studio/beekeeper-studio`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `beekeeper-studio/beekeeper-studio` | SPDX `GPL-3.0-or-later` | release `v6.3.7` | stars `24028` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Workspace tooling under `bin/` and `mise.toml` tasks. |
| **TUI** | None | No terminal SQL interface. |
| **Desktop GUI** | Yes | Electron desktop SQL client for Linux, macOS, and Windows. |
| **IDE** | Partial | Dedicated SQL editor with tabs, schema browser, and query history. |
| **Web** | None | Desktop-first Electron architecture. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `24,028` stars, `1,734` forks, and `1,279` open issues on `beekeeper-studio/beekeeper-studio` (pushed `2027-01-02`).
* **Verified releases:** `v6.3.7` (`2026-12-24`), `v6.3.6` (`2026-12-21`), `v6.3.5` (`2026-12-04`), `v6.3.4` (`2026-11-30`), and `v6.3.3` (`2026-11-19`).
* **Dual license boundary:** `LICENSE.md` declares `GPL-3.0` (`or later`) while `src-commercial` uses `LICENSE-COMMERCIAL.md` (source-available/commercial).
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Open critical security issue **`#5284`** reports SSH tunnels never verify host keys (MITM).

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `GPL-3.0-or-later` and `LICENSE-COMMERCIAL.md` both fail the Sharbh allowlist in `AGENTS.md`, mandating **`Disqualified`**.
* **Electron and Vue monorepo:** Uses `pnpm-workspace.yaml`, `apps/`, `vetur.config.js`, `postcss.config.js`, and `tsconfig.base.json`.
* **Broad SQL dialect support:** Topics cover PostgreSQL, MySQL, MariaDB, SQLite, SQL Server, ClickHouse, CockroachDB, and Firebird.
* **Commercial split inside repo:** `LICENSE.md` routes `src-commercial` code to `LICENSE-COMMERCIAL.md`, complicating downstream license audits.
* **Docs and dev tooling:** Root ships `SECURITY.md`, `CLAUDE.md`, `ATTRIBUTIONS.md`, `mise.toml`, `mkdocs.yml`, `docker-compose.yml`, and `requirements.txt`.
* **SSH tunnel MITM bug (`#5284`):** Open security issue (`2026-12-23`) reports SSH tunnels never verify host keys, exposing credentials and DB traffic to interception.
* **CSV encoding corruption (`#5285`):** Open issue (`2026-12-23`) reports CSV import silently damages non-UTF-8 text.
* **MongoDB refresh stall (`#5296`):** Open issue (`2026-12-27`) reports Refresh is ignored while MongoDB schema validation loads.
* **Vault auth request (`#5308`):** Open request (`2026-12-30`) asks for HashiCorp Vault authentication for PostgreSQL and MySQL.
* **Rapid `v6.3.x` cadence:** Five patch releases between `2026-11-19` and `2026-12-24` indicate active maintenance across `1,279` open issues.
* **Why Sharbh disqualifies it:** Beyond `GPL-3.0-or-later` + commercial licensing and Electron overhead, unverified SSH host keys (`#5284`) violate fail-closed transport security; **`apps/sarni`** replaces it cleanly.

```mermaid
flowchart LR
    UI["Electron / Vue Desktop (apps/)"] --> Split["GPL-3.0-or-later + LICENSE-COMMERCIAL.md"]
    Split --> SSH["SSH Tunnel (#5284 no host-key check!)"]
    Split --> CSV["CSV Import (#5285 UTF-8 damage)"]
    Split --> DB["Postgres, MySQL, SQLite, ClickHouse, MSSQL"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (GPL-3.0 + Commercial)" .-> Split
```

---

## Release Notes and Feature Evolution

* **`v6.3.7` (`2026-12-24`) and `v6.3.6` (`2026-12-21`):** Year-end patch releases inside the `v6.3.x` series.
* **`v6.3.5` (`2026-12-04`), `v6.3.4` (`2026-11-30`), `v6.3.3` (`2026-11-19`):** Frequent late-2026 stabilization releases.

---

## Application Settings, Keybindings, and Configuration Schema

* **Workspace configs:** `pnpm-workspace.yaml`, `mise.toml`, `tsconfig.base.json`, `.eslintrc.js`, and `.nvmrc`.
* **License split rules:** Community features under `LICENSE.md`; `src-commercial` gated by `LICENSE-COMMERCIAL.md`.
* **Trust scope:** Built-in SSH tunneling skips host-key verification per `#5284`, exposing DB passwords on untrusted networks.
* **Keybindings:** Desktop SQL editor shortcuts configured within Electron UI.

---

## Developer Workflow Analysis

1. **Reject `GPL-3.0-or-later` + commercial mixed repos:** Keep Sharbh `Apache-2.0` pure via `deny.toml` and `ratchet check`.
2. **Always verify SSH host keys:** Never allow silent TOFU/no-verify tunnels like `#5284`.
3. **Validate import character encodings:** Reject or convert non-UTF-8 CSV files explicitly instead of corrupting text (`#5285`).
4. **Use `apps/sarni` in Sharbh:** Keep credentials inside `srxd` and query schemas through `Cedar`-gated `srx-mcp` (`DbIntrospect`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `24,028` stars, `1,734` forks, and `1,279` open issues on `beekeeper-studio/beekeeper-studio`.
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`, with open security bug `#5284` (`2026-12-23`) documenting unverified SSH host keys.
* **Electron idle RSS and query grid latency:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Open security issue `#5284` (`2026-12-23`):** SSH tunnel never verifies host keys, permitting MITM interception of credentials and DB traffic.
* **Open issue `#5285` (`2026-12-23`):** CSV import silently corrupts non-UTF-8 input bytes.
* **Open issue `#5296` (`2026-12-27`):** Refresh ignored while MongoDB schema validation loads.
* **Open request `#5308` (`2026-12-30`):** Requests HashiCorp Vault auth integration for Postgres and MySQL.

---

## Architectural Trade-offs and Limitations

* **Mixed licensing friction:** `GPL-3.0-or-later` combined with `LICENSE-COMMERCIAL.md` blocks clean permissive reuse or single-license audits.
* **Electron footprint:** Bundles Chromium and Node for tabular SQL viewing rather than a lightweight pure-Rust grid.
* **Transport verification gap:** Skipping SSH host-key validation (`#5284`) breaks basic zero-trust guarantees.
* **Backlog weight:** `1,279` open issues across wide database dialect coverage.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Polished UI (`24,028` stars); `v6.3.7` cadence. | **`GPL-3.0-or-later` + commercial split**. |
| Wide SQL support + root `SECURITY.md`. | SSH MITM (`#5284`); Electron RAM weight. |

| Opportunities | Threats |
| :--- | :--- |
| Strong UX alternative to legacy `dbeaver`. | Pure-Rust DB tools (`rainfrog`, `sarni`). |
| Vault auth demand (`#5308`) for enterprise. | Unverified tunnels damage security trust. |

* **Strategic takeaway:** Keep **`beekeeper-studio`** strictly **`Disqualified`** under `GPL-3.0-or-later` + commercial split, and build fail-closed **`apps/sarni`** (`srx-mcp`).

---

## Competitive Positioning and TCO

| Dimension | beekeeper-studio (`v6.3.7`) | harlequin (`v2.18.0`) | Sharbh `apps/sarni` (`srx-mcp`) |
| --- | --- | --- | --- |
| Primary license | **`GPL-3.0-or-later`** + commercial | **`MIT`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Supersede`** | Host engine (`ADR-0056`) |
| Runtime stack | TypeScript / Electron | Python / Textual TUI | Pure Rust (`Track A`) |
| Tunnel/transport | SSH without host-key check (`#5284`) | Python DB adapters (`#1254`) | `AirgapLocal` + verified TLS/SSH |
| Pricing / cost | `$0` CE + paid commercial | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` Community Edition, yet commercial feature splits, Electron memory, and `#5284` MITM risk raise security and licensing TCO.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Rejects dual-licensed `GPL-3.0` + commercial Electron tools from company fleets.
* **Security engineer:** Flags unverified SSH host keys (`#5284`) and requests Vault auth (`#5308`).
* **SRE / operator:** Imports CSV datasets safely without silent UTF-8 corruption (`#5285`).
* **Developer:** Wants a modern SQL editor faster and cleaner than Java/Eclipse RCP (`dbeaver`).
* **Switching costs and lock-in:** Moderate — saved connections, tabs, and commercial features tie teams to `beekeeper-studio`.

---

## STRIDE Threat Model

| Category | Risk in beekeeper-studio (`v6.3.7`) | Mitigation in Sharbh (`apps/sarni` / `srx-mcp`) |
| :--- | :--- | :--- |
| **Spoofing** | SSH tunnel accepts any host key (`#5284`) | Enforce strict host-key and TLS pinning |
| **Tampering** | CSV import silently alters non-UTF-8 (`#5285`) | Fail explicitly on invalid UTF-8 bytes |
| **Repudiation** | Ad-hoc SQL queries lack ADE audit links | Log `DbIntrospect` calls inside `srxd` |
| **Information Disclosure** | MITM steals DB passwords in tunnel (`#5284`) | Keep credentials inside `srxd` vault |
| **Denial of Service** | MongoDB refresh ignored during load (`#5296`) | Cancelable async query tasks |
| **Elevation of Privilege** | Mixed `GPL-3.0` / commercial license breach | Enforce `deny.toml` + `ratchet check` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| SSH host-key MITM (`#5284`) | Critical | Medium | Compromised DB credentials | Network security audit | Strict known-hosts verification |
| Silent CSV corruption (`#5285`) | Medium | Medium | Bad rows committed to DB | UTF-8 validation tests | Reject non-UTF-8 unless transcode chosen |
| Refresh lock in MongoDB (`#5296`) | Low | Medium | Stale schema navigator | Async UI tests | Timeout + abortable refresh |
| License split violation | Critical | Low | Compliance failure | `ratchet check` | Keep `apps/sarni` pure `Apache-2.0` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Developers and data analysts seeking a sleeker desktop alternative to `dbeaver` and DataGrip. |
| **Positioning & Messaging** | Modern, easy-to-use cross-OS database GUI supporting Postgres, MySQL, SQLite, and ClickHouse. |
| **Distribution & Acquisition Channels** | `beekeeperstudio.io`, app stores, Homebrew, and GitHub (`24,028` stars). |
| **Pricing, Packaging & Monetization** | `GPL-3.0-or-later` Community (`$0`) paired with paid `LICENSE-COMMERCIAL.md` editions. |
| **Sales Motion & Adoption Loop** | UX-first desktop downloads converting teams needing Vault, SSO, or advanced DB engines. |
| **Ecosystem, Partnerships & Moats** | `24,028` stars, broad dialect support, and multi-language README reach. |
| **Retention, Expansion & Risks** | Electron overhead, `1,279` open issues, and `#5284` SSH security gap. |

### Sharbh Counter-GTM Playbook

* **Zero license ambiguity:** Ship **`apps/sarni`** (`libsarni_*`, `srx-mcp`, `srx-kit`) as clean single-license `Apache-2.0`.
* **Verify every tunnel:** Enforce strict TLS and SSH host-key checks by default (`#5284`).
* **Respect encoding integrity:** Fail closed on non-UTF-8 CSV imports instead of silently corrupting data (`#5285`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes beekeeper-studio Effective Today

* Clean SQL GUI ergonomics (`24,028` stars, `v6.3.7` cadence) spanning Postgres, MySQL, SQLite, MSSQL, and ClickHouse with root `SECURITY.md`.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `beekeeper-studio` due to `GPL-3.0-or-later` and `LICENSE-COMMERCIAL.md`; it ships zero code or schemas.
* **Dedicated Host engine:** Sharbh builds **`apps/sarni`** (`libsarni_*` across `srx-mcp` and `srx-kit` with `DbIntrospect`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Fail-closed transport & encoding:** Requires strict host-key verification, `srxd` secret custody, and explicit UTF-8 validation.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Mixed `GPL-3.0-or-later` and commercial (`src-commercial`) repository licensing.
* SSH tunnels that skip host-key verification (`#5284`).
* Silent non-UTF-8 CSV corruption (`#5285`) and Electron memory overhead.

---

## Primary Sources

* [beekeeper-studio/beekeeper-studio Repository (`GPL-3.0-or-later` / Commercial)](https://github.com/beekeeper-studio/beekeeper-studio)
* [Beekeeper Studio Official Website](https://www.beekeeperstudio.io)
* [Issue `#5284`: SSH tunnel never verifies host keys](https://github.com/beekeeper-studio/beekeeper-studio/issues/5284)
* [Issue `#5285`: CSV import silently damages non-UTF-8](https://github.com/beekeeper-studio/beekeeper-studio/issues/5285)
* [Issue `#5308`: HashiCorp Vault auth request](https://github.com/beekeeper-studio/beekeeper-studio/issues/5308)

---

## Cross-References

* [harlequin Dossier](../harlequin/README.md)
* [dbeaver Dossier](../dbeaver/README.md)
* [rainfrog Dossier](../rainfrog/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
