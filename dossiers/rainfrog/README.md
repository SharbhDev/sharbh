# rainfrog

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Host Apps — DB & Tabular Explorer (`apps/sarni`)
* **Source / Distribution:** [achristmascarl/rainfrog](https://github.com/achristmascarl/rainfrog) | [crates.io/crates/rainfrog](https://crates.io/crates/rainfrog)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.89"`, `version = "0.4.7"`) database management TUI (`ratatui`, `crossterm 0.29`, `clap 4.4.5`, `color-eyre`, `config 0.14.1`, `better-panic`, `lto = "fat"`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **rainfrog** (`achristmascarl/rainfrog`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `achristmascarl/rainfrog` | SPDX `MIT` | release `v0.4.7` | stars `5457` | pushed `2026-12-01` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Launches configured DB sessions via `clap 4.4.5` flags and `config 0.14.1` files. |
| **TUI** | Yes | Primary `ratatui` + `crossterm 0.29` terminal database explorer. |
| **Desktop GUI** | None | No native desktop window shell. |
| **IDE** | None | No IDE extension. |
| **Web** | None | No browser target. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `5,457` stars, `106` forks, and `22` open issues on `achristmascarl/rainfrog` (pushed `2026-12-01`).
* **Verified releases:** `v0.4.7` (`2026-11-11`), `v0.4.6` (`2026-09-24`), `v0.4.5` (`2026-08-25`), `v0.4.4` (`2026-08-17`), and `v0.4.3` (`2026-08-08`).
* **Root layout:** Includes `Cargo.toml`, `Cargo.lock`, `build.rs`, `src/`, `tests/`, `dev/`, `vhs/`, `Dockerfile`, `docker-compose.yml`, `Makefile`, and `install.sh`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Compact Rust codebase with low open issue count (`22`).

---

## Core Concepts and Technical Mechanisms

* **Modern Rust baseline:** `Cargo.toml` targets `edition = "2024"`, `rust-version = "1.89"`, and `version = "0.4.7"` under `MIT`.
* **Aggressive release profile:** Enables `strip = "debuginfo"`, `lto = "fat"`, and `codegen-units = 1` for compact fast binaries.
* **Ratatui terminal shell:** Pairs `ratatui` with `crossterm = "0.29.0"` (`event-stream`, `bracketed-paste`, `serde`, `libc`).
* **CLI and config crates:** Combines `clap = "4.4.5"` (`derive`, `wrap_help`, `unicode`, `unstable-styles`) with `config = "0.14.1"`.
* **Error diagnostics:** Uses `color-eyre = "0.6.2"` and `better-panic = "0.3.0"` for readable crash reports.
* **Multi-DB focus:** Repository topics highlight `postgresql`, `mysql`, `sqlite`, `sql`, and `database-management`.
* **Demo and container assets:** Ships `vhs/` terminal demo tapes, `Dockerfile`, `docker-compose.yml`, and `tests/`.
* **SQL formatting gap (`#367`):** Open request (`2026-12-04`) asks for built-in SQL formatting inside the query editor.
* **OracleDB password bug (`#364`):** Open issue (`2026-12-01`) reports login failure when connecting to OracleDB with complex passwords.
* **Editor search request (`#358`):** Open request (`2026-11-11`) asks for Vim-style `/`, `n`, and `N` search in the query editor.
* **History scoping gap (`#355`):** Open issue (`2026-11-06`) requests scoping query history and favorites to the active connection.
* **Why Sharbh supersedes it:** `rainfrog` is a standalone TUI-only client with no ADE integration, `DbIntrospect` MCP surface, or `Cedar` policy wall; **`apps/sarni`** covers all six surfaces.

```mermaid
flowchart LR
    CLI["clap 4.4.5 + config 0.14.1"] --> RF["rainfrog v0.4.7 (Rust 2024, MIT)"]
    RF --> TUI["ratatui + crossterm 0.29 (bracketed-paste)"]
    RF --> DB["PostgreSQL / MySQL / SQLite"]
    Gaps["#367 fmt, #364 Oracle, #358 search, #355 scope"] -. "Parity target" .-> Sarni["Sharbh apps/sarni (srx-mcp)"]
```

---

## Release Notes and Feature Evolution

* **`v0.4.7` (`2026-11-11`):** Latest stable release (`pushed_at: 2026-12-01`).
* **`v0.4.6` (`2026-09-24`) and `v0.4.5` (`2026-08-25`):** Late-summer and autumn feature releases.
* **`v0.4.4` (`2026-08-17`) and `v0.4.3` (`2026-08-08`):** Rapid August patch cadence.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration loading:** Managed via `config = "0.14.1"` and CLI overrides from `clap = "4.4.5"`.
* **Connection secrets:** Complex passwords trigger OracleDB login errors (`#364`), showing why URI encoding and vault custody matter.
* **History scope:** Issue `#355` notes query history and favorites are not yet strictly scoped to the active connection.
* **Terminal input:** Enables `bracketed-paste` inside `crossterm 0.29.0` to protect pasted SQL queries.
* **Keybindings:** Keyboard-driven `ratatui` shortcuts; missing `/` `n` `N` search in the query editor (`#358`).

---

## Developer Workflow Analysis

1. **Scope history per connection:** Prevent accidental query replay against the wrong environment (`#355`).
2. **Pass credentials safely:** Handle special characters cleanly without raw URI interpolation (`#364`) and keep secrets inside `srxd`.
3. **Reuse editor search and formatting:** Share `srx-editor` search and formatting inside **`apps/sarni`** instead of rebuilding them (`#358`, `#367`).
4. **Add MCP and policy gates:** Pair interactive SQL grids with `Cedar`-gated `DbIntrospect` queries in `srx-mcp`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `5,457` stars, `106` forks, and `22` open issues on `achristmascarl/rainfrog` (`MIT`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Binary size, idle RSS, and query render latency:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Clean advisory record on a compact `Rust 2024` codebase.
* **Open issue `#364` (`2026-12-01`):** OracleDB login fails with complex passwords.
* **Open issue `#355` (`2026-11-06`):** Query history and favorites lack active-connection scoping, creating cross-environment replay risk.
* **Open usability requests (`#367`, `#358`):** Missing SQL formatter and Vim-style query editor search.

---

## Architectural Trade-offs and Limitations

* **TUI-only scope:** No desktop GUI, Web `wasm32`, or structured MCP `DbIntrospect` tool surface.
* **Standalone query editor:** Re-implements text editing inside `ratatui`, leading to missing search (`#358`) and formatting (`#367`).
* **Limited enterprise DB breadth:** Narrower dialect coverage than `dbeaver` (OracleDB password edge case `#364`).
* **No daemon vault:** Lacks `TrustedChromeVault` / `srxd` separation of credentials from interactive panes.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, Rust `2024`, `5,457` stars, `0` GHSAs. | TUI-only; no GUI, Web, or MCP surface. |
| Lean binary (`lto = "fat"`), `22` open issues. | History unscoped (`#355`); Oracle bug (`#364`). |

| Opportunities | Threats |
| :--- | :--- |
| Clean UX reference for `sarni` TUI mode. | Full ADEs share `srx-editor` + `srx-mcp`. |
| Strong `crates.io` adoption for fast DB TUIs. | Small maintainer bus factor (`106` forks). |

* **Strategic takeaway:** Emulate **`rainfrog`**'s fast Rust `2024` TUI feel inside **`apps/sarni`**, and **`Supersede`** its TUI-only boundary across all six surfaces.

---

## Competitive Positioning and TCO

| Dimension | rainfrog (`v0.4.7`) | dbeaver (`26.3.1`) | Sharbh `apps/sarni` (`srx-mcp` + `srx-kit`) |
| --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Supersede`** | Host engine (`ADR-0056`) |
| Primary stack | Rust (`edition = "2024"`) | Java (Eclipse RCP) | Pure Rust (`Track A`) |
| Surface coverage | TUI only | Desktop GUI | Unified 6-surface + `DbIntrospect` |
| Recent GHSAs | `0` GitHub GHSAs | `4` (Dec 2026) | `Cedar`-gated + `AirgapLocal` |
| Pricing / cost | `$0` OSS | `$0` OSS + paid PRO/Team | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS with tiny resource usage, yet teams still add a GUI and MCP server for full ADE database workflows.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Runs lightweight SQL checks against Postgres, MySQL, and SQLite inside SSH sessions.
* **Security engineer:** Reviews credential encoding (`#364`) and cross-connection history hygiene (`#355`).
* **SRE / operator:** Inspects tables rapidly in terminals without launching a JVM desktop GUI.
* **Developer:** Wants familiar editor search (`#358`), formatting (`#367`), and fast keyboard navigation.
* **Switching costs and lock-in:** Very low — minimal config files (`config 0.14.1`) ease transition to `apps/sarni`.

---

## STRIDE Threat Model

| Category | Risk in rainfrog (`v0.4.7`) | Mitigation in Sharbh (`apps/sarni` / `srx-mcp`) |
| :--- | :--- | :--- |
| **Spoofing** | Cross-connection query replay (`#355`) | Scope history and favorites strictly by connection ID |
| **Tampering** | Pasted SQL injection via terminal | Use `DropPasteGuard` + `bracketed-paste` |
| **Repudiation** | Unaudited ad-hoc SQL writes | Emit `srxd` audit receipts with DB target |
| **Information Disclosure** | Complex password handling errors (`#364`) | Store credentials outside UI in `srxd` vault |
| **Denial of Service** | Unbounded query result tables | Virtualize/page result rows in `apps/sarni` |
| **Elevation of Privilege** | Accidental prod write from shared history | Enforce read-only default + `Cedar` policy |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unscoped history replay (`#355`) | High | Medium | Query executed on wrong DB | Connection-tag UI tests | Scope history per connection ID |
| Complex password failure (`#364`) | Low | Medium | Failed DB login | Password encoding tests | Structured auth structs (no URI hack) |
| Missing editor search/fmt (`#358`, `#367`) | Low | High | Slow SQL editing | UX parity checklist | Reuse `srx-editor` pane component |
| Unbounded result memory | Medium | Medium | TUI slowdown on huge tables | Paging tests | Cursor-based LIMIT/fetch windowing |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Terminal-first developers and SREs wanting a fast Rust alternative to `dbeaver` for daily SQL. |
| **Positioning & Messaging** | Minimalist, blazing-fast Rust database management TUI with `ratatui` ergonomics. |
| **Distribution & Acquisition Channels** | `crates.io`, Homebrew, `install.sh`, `vhs/` demos, and GitHub (`5,457` stars). |
| **Pricing, Packaging & Monetization** | Free `MIT` open source; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Developer word-of-mouth fueled by `vhs/` GIFs and Rust `2024` speed. |
| **Ecosystem, Partnerships & Moats** | Modern `ratatui` community visibility, `22` open issues, and zero JVM startup lag. |
| **Retention, Expansion & Risks** | TUI-only ceiling, small contributor pool (`106` forks), and missing MCP/GUI synergy. |

### Sharbh Counter-GTM Playbook

* **Share the editor core:** Reuse `srx-editor` inside **`apps/sarni`** so SQL formatting (`#367`) and search (`#358`) work out of the box.
* **Default to connection-scoped safety:** Scope every query history entry (`#355`) and enforce `Cedar` read-only defaults.
* **Unify TUI, GUI, and MCP:** Run the same `libsarni_*` tabular explorer across terminal, desktop, web, and agent tools.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes rainfrog Effective Today

* Crisp **`MIT`** Rust `2024` TUI (`5,457` stars, `0` GHSAs, `22` open issues) built on `ratatui`, `crossterm 0.29`, `lto = "fat"`, and `vhs/` visual demos.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/sarni`** (`libsarni_*` across `srx-mcp` and `srx-kit` with `DbIntrospect`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Shared editor + 6 surfaces:** Inherits `srx-editor` search/format primitives and serves TUI, GUI, Web, Mobile, CLI, and TV.
* **Policy-enforced connections:** Adds `srxd` credential custody, strict connection scoping (`#355`), and `Cedar` read/write gates.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Unscoped query history and favorites across active DB connections (`#355`).
* Complex password authentication edge cases (`#364`).
* TUI-only isolation without `DbIntrospect` MCP integration.

---

## Primary Sources

* [achristmascarl/rainfrog Repository (`MIT`)](https://github.com/achristmascarl/rainfrog)
* [rainfrog on crates.io](https://crates.io/crates/rainfrog)
* [Issue `#367`: Format SQL in query editor](https://github.com/achristmascarl/rainfrog/issues/367)
* [Issue `#364`: OracleDB complex password error](https://github.com/achristmascarl/rainfrog/issues/364)
* [Issue `#355`: Scope history and favorites to active connection](https://github.com/achristmascarl/rainfrog/issues/355)

---

## Cross-References

* [dbeaver Dossier](../dbeaver/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
