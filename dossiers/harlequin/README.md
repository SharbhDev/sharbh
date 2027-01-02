# harlequin

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Host Apps — DB & Tabular Explorer (`apps/sarni`)
* **Source / Distribution:** [tconbeer/harlequin](https://github.com/tconbeer/harlequin) | [harlequin.sh](https://harlequin.sh)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Python and Textual** SQL TUI IDE plus `hsql` agent SQL CLI (`pyproject.toml`, `uv.lock`, `.claude-plugin`, `AGENTS.md`, `CLAUDE.md`, `src/`, `stubs/`, `packaging/`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **harlequin** (`tconbeer/harlequin`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `tconbeer/harlequin` | SPDX `MIT` | release `v2.18.0` | stars `6580` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Ships `hsql` agent-focused SQL CLI alongside `harlequin` launcher flags. |
| **TUI** | Yes | Primary Textual terminal SQL IDE with schema catalog, query editor, and results grid. |
| **Desktop GUI** | None | No native desktop window shell. |
| **IDE** | Partial | Positions itself as a terminal SQL IDE plus `.claude-plugin` integration. |
| **Web** | None | Docs hosted at `harlequin.sh` only. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `6,580` stars, `198` forks, and `57` open issues on `tconbeer/harlequin` (pushed `2027-01-02`).
* **Verified releases:** `v2.18.0` (`2026-11-25`), `v2.17.0` (`2026-10-26`), `v2.16.2` (`2026-10-18`), `v2.16.1` (`2026-10-02`), and `v2.16.0` (`2026-10-01`).
* **Agent-era layout:** Root includes `.claude-plugin/`, `.claude/`, `AGENTS.md`, `CLAUDE.md`, `pyproject.toml`, `uv.lock`, `stubs/`, `packaging/`, `scripts/`, `src/`, and `tests/`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Open issue **`#1254`** reports SQLite `--read-only` is ignored for `file:` URIs.

---

## Core Concepts and Technical Mechanisms

* **Terminal SQL IDE plus `hsql`:** Combines an interactive Textual TUI with the `hsql` non-interactive agent SQL client.
* **Plug-in adapter model:** Topics cover `duckdb`, `postgres`, `sqlite`, `mysql`, `mariadb`, `mssql`, `odbc`, `redshift`, and `snowflake`.
* **Agent integration assets:** Ships `.claude-plugin/`, `.claude/`, `AGENTS.md`, and `CLAUDE.md` in the root repository.
* **Modern Python packaging:** Uses `pyproject.toml`, `uv.lock`, `.python-version`, `.pre-commit-config.yaml`, and `stubs/`.
* **Permissive license:** Ships under `MIT` (`LICENSE`) with low issue backlog (`57`).
* **Read-only bypass bug (`#1254`):** Open issue (`2026-12-03`) reports SQLite adapter ignores `--read-only` when given `file:` URIs.
* **Lost-write SQLite bug (`#1253`):** Open issue (`2026-12-03`) reports SQLite writes are lost on Python `3.10` and `3.11` plus two connect-time bugs.
* **Plugin crash bug (`#1263`):** Open issue (`2026-12-29`) reports adapter plugins raising non-`ImportError` crash `hsql` with exit `70`.
* **IPv6 fallback bug (`#1262`):** Open issue (`2026-12-28`) reports IPv6 connect failures followed by v4 timeout shut down Harlequin.
* **Packaging and docs:** Maintains `CHANGELOG.md`, `CONTRIBUTING.md`, `Makefile`, `packaging/`, `docs/`, `static/`, and `tests/`.
* **Why Sharbh supersedes it:** Python/Textual overhead and `--read-only` URI bypass (`#1254`) fail Sharbh's pure-Rust fail-closed policy bar; **`apps/sarni`** pairs TUI, GUI, Web, and `Cedar`-gated `srx-mcp`.

```mermaid
flowchart LR
    Agent["Agent (.claude-plugin) -> hsql"] --> Core["harlequin v2.18.0 (Python + Textual, MIT)"]
    Core --> Plug["Adapter Plugins (#1263 exit 70)"]
    Plug --> SQLite["SQLite (#1254 --read-only bypass, #1253 lost writes)"]
    Plug --> DB["DuckDB, Postgres, MySQL, Snowflake"]
    SQLite -. "Hardening lesson" .-> Sarni["Sharbh apps/sarni (srx-mcp + Cedar)"]
```

---

## Release Notes and Feature Evolution

* **`v2.18.0` (`2026-11-25`):** Latest minor release alongside active `hsql` agent SQL development (`pushed_at: 2027-01-02`).
* **`v2.17.0` (`2026-10-26`), `v2.16.2` (`2026-10-18`), `v2.16.1` (`2026-10-02`), `v2.16.0` (`2026-10-01`):** High-velocity monthly cadence.

---

## Application Settings, Keybindings, and Configuration Schema

* **Python tooling:** Managed via `pyproject.toml`, `uv.lock`, and `.python-version`.
* **Adapter selection:** Runtime flags choose database adapters and safety options (`--read-only`, bypassed on SQLite `file:` URIs in `#1254`).
* **Trust scope:** Plugin adapters execute arbitrary Python code during discovery (`#1263`), and `--read-only` cannot be trusted on `file:` URIs (`#1254`).
* **Keybindings:** Textual SQL IDE shortcuts for executing queries and navigating schema catalogs.

---

## Developer Workflow Analysis

1. **Enforce read-only at the DB handle, not URI flags:** Prevent `#1254` bypasses by setting driver-level read-only flags after parsing.
2. **Isolate agent SQL behind `Cedar`:** Expose Sharbh's **`apps/sarni`** / `DbIntrospect` through `srx-mcp` rather than Python plugins (`#1263`).
3. **Avoid Python version drift:** Eliminate `#1253`-style Python `3.10`/`3.11` behavioral differences with a single pure-Rust binary.
4. **Unify human and agent SQL:** Mirror the `harlequin` + `hsql` pairing cleanly inside Sharbh's 6-surface **`apps/sarni`**.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `6,580` stars, `198` forks, and `57` open issues on `tconbeer/harlequin` (`MIT`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`; `#1254` documents a `--read-only` safety bypass for SQLite `file:` URIs.
* **Startup latency and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Open safety bypass `#1254` (`2026-12-03`):** SQLite `--read-only` flag is ignored for `file:` URIs, allowing unintended writes.
* **Open data-loss bug `#1253` (`2026-12-03`):** SQLite writes are lost on Python `3.10` and `3.11` alongside two connect-time bugs.
* **Open crash `#1263` (`2026-12-29`):** Non-`ImportError` exceptions during plugin load crash `hsql` (exit `70`) and misname the plugin.
* **Open network bug `#1262` (`2026-12-28`):** IPv6 connection failure plus IPv4 timeout shuts down Harlequin.

---

## Architectural Trade-offs and Limitations

* **Python runtime dependency:** Requires Python interpreter, `uv.lock`, and version-specific DB drivers (`#1253`).
* **Fail-open read-only parsing:** Checking URI strings naively led to `#1254`.
* **In-process plugin discovery:** Loading third-party Python adapters crashes `hsql` on arbitrary exceptions (`#1263`).
* **TUI/CLI only:** No native desktop GUI, Web `wasm32`, or integrated ADE editor buffer sharing.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `6,580` stars, `57` issues, `0` GHSAs. | SQLite `--read-only` bypass (`#1254`)! |
| Clean `harlequin` + `hsql` agent pairing. | Python runtime (`#1253`, `#1263`); TUI-only. |

| Opportunities | Threats |
| :--- | :--- |
| Strong blueprint for human+agent SQL UX. | Rust DB TUIs (`rainfrog`, `apps/sarni`). |
| `.claude-plugin` + `AGENTS.md` reach. | Safety bugs undermine agent SQL trust. |

* **Strategic takeaway:** Emulate **`harlequin`**'s human-TUI plus `hsql` agent-CLI synergy inside **`apps/sarni`**, while eliminating Python runtime drift and `#1254` read-only bypasses.

---

## Competitive Positioning and TCO

| Dimension | harlequin (`v2.18.0`) | beekeeper-studio (`v6.3.7`) | Sharbh `apps/sarni` (`srx-mcp`) |
| --- | --- | --- | --- |
| Primary license | **`MIT`** | **`GPL-3.0-or-later`** + commercial | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Disqualified`** | Host engine (`ADR-0056`) |
| Runtime stack | Python / Textual + `hsql` | TypeScript / Electron | Pure Rust (`Track A`) |
| Safety guardrails | `#1254` `--read-only` bypass | `#5284` SSH MITM | `Cedar` + `AirgapLocal` + OS flags |
| Pricing / cost | `$0` OSS | `$0` CE + paid commercial | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS, yet Python environment management and plugin crash triage (`#1263`) add overhead compared with a static Rust binary.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates terminal SQL clients and agent SQL CLIs (`hsql`) with strict read-only guarantees (`#1254`).
* **Security engineer:** Audits `--read-only` enforcement on `file:` URIs (`#1254`) and untrusted adapter plugin loading (`#1263`).
* **SRE / operator:** Connects cleanly across IPv4/IPv6 endpoints (`#1262`) to inspect live databases.
* **Developer:** Uses one interface for interactive DuckDB/Postgres TUI queries and scripted agent checks.
* **Switching costs and lock-in:** Low — standard SQL files and CLI flags make moving to `apps/sarni` straightforward.

---

## STRIDE Threat Model

| Category | Risk in harlequin (`v2.18.0`) | Mitigation in Sharbh (`apps/sarni` / `srx-mcp`) |
| :--- | :--- | :--- |
| **Spoofing** | Plugin warning misnames faulty adapter (`#1263`) | Typed Rust adapter registry with exact IDs |
| **Tampering** | `--read-only` ignored on SQLite `file:` URI (`#1254`) | Open DB with OS/engine read-only mode flag |
| **Repudiation** | Agent `hsql` runs lack ADE audit chain | Record `DbIntrospect` calls inside `srxd` |
| **Information Disclosure** | Unscoped adapter reads leak secrets | Enforce `K-INV-12` `LinearSecretMatcher` |
| **Denial of Service** | Plugin crash exits `70` (`#1263`); IPv6 shutdown (`#1262`) | Isolate workers + bounded connect timeouts |
| **Elevation of Privilege** | Arbitrary Python plugin exec during scan | Use `WASI 0.3` / `Cedar` gated plugins |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--read-only` ignored (`#1254`) | Critical | Medium | Agent mutates read-only DB | URI + write-attempt tests | Open with `SQLITE_OPEN_READONLY` flag |
| Silent lost writes (`#1253`) | High | Medium | Dropped DB changes (Py 3.10/3.11) | Commit round-trip CI | Explicit Rust `rusqlite` transactions |
| Adapter crashes `hsql` (`#1263`) | Medium | Medium | Broken agent SQL workflow | Plugin error isolation | Catch all errors per adapter safely |
| IPv6 fallback shutdown (`#1262`) | Low | Medium | Failed startup | Dual-stack network tests | Proper Happy Eyeballs connect fallback |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Data engineers, Python developers, and AI-agent builders running DuckDB, Postgres, and SQLite. |
| **Positioning & Messaging** | The SQL IDE for your terminal, now paired with `hsql` for coding agents. |
| **Distribution & Acquisition Channels** | `harlequin.sh`, PyPI/`uv`, `.claude-plugin`, and GitHub (`6,580` stars). |
| **Pricing, Packaging & Monetization** | Free `MIT` open source; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Rapid viral growth among Textual/DuckDB users now extending into agent CLIs (`hsql`). |
| **Ecosystem, Partnerships & Moats** | Broad adapter ecosystem (`duckdb`, `postgres`, `snowflake`), `v2.18.0` cadence, `57` open issues. |
| **Retention, Expansion & Risks** | Python dependency friction, `#1254` read-only safety gap, and Rust TUI competition. |

### Sharbh Counter-GTM Playbook

* **Deliver unbypassable read-only mode:** Enforce engine-level read-only flags in **`apps/sarni`** (`srx-mcp`, `DbIntrospect`) so URI tricks (`#1254`) cannot write.
* **Keep agent + human unified:** Expose identical tabular schemas in `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`, and `TV` with zero Python runtime.
* **Isolate adapters cleanly:** Replace arbitrary Python plugin scanning (`#1263`) with `Cedar`-gated pure-Rust or `WASI 0.3` adapters.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes harlequin Effective Today

* Thoughtful **`MIT`** terminal SQL IDE (`6,580` stars, `0` GHSAs, `v2.18.0`) pairing Textual TUI ergonomics with `hsql` and `.claude-plugin`.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/sarni`** (`libsarni_*` across `srx-mcp` and `srx-kit` with `DbIntrospect`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Engine-enforced safety:** Closes `#1254` read-only URI bypasses and pairs every agent query with `Cedar` policies and `srxd` receipts.
* **Zero Python drift:** Ships one pure-Rust binary across six surfaces free of Python `3.10`/`3.11` transaction bugs (`#1253`).

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Ignored `--read-only` flag on SQLite `file:` URIs (`#1254`).
* Lost SQLite writes on older Python versions (`#1253`).
* In-process plugin load crashes (`#1263`) and IPv6 fallback shutdowns (`#1262`).

---

## Primary Sources

* [tconbeer/harlequin Repository (`MIT`)](https://github.com/tconbeer/harlequin)
* [Harlequin Official Website](https://harlequin.sh)
* [Issue `#1254`: SQLite `--read-only` ignored for `file:` URIs](https://github.com/tconbeer/harlequin/issues/1254)
* [Issue `#1253`: SQLite writes lost on Python `3.10`/`3.11`](https://github.com/tconbeer/harlequin/issues/1253)
* [Issue `#1263`: Adapter plugin crash in `hsql` (exit `70`)](https://github.com/tconbeer/harlequin/issues/1263)

---

## Cross-References

* [beekeeper-studio Dossier](../beekeeper-studio/README.md)
* [rainfrog Dossier](../rainfrog/README.md)
* [dbeaver Dossier](../dbeaver/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
