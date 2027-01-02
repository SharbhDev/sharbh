# tig

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — VCS & Worktrees (`apps/shakh`)
* **Source / Distribution:** [jonas/tig](https://github.com/jonas/tig) | [jonas.github.io/tig](https://jonas.github.io/tig/)
* **Access & License:** Strong copyleft, **`GPL-2.0`** (`COPYING`)
* **Language / Stack:** **C and `ncurses`** text-mode Git interface (`src/`, `include/`, `compat/`, `contrib/`, `tigrc`, `Makefile`, `configure.ac`, `autogen.sh`, `snap/`, `test/`, `tools/`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **tig** (`jonas/tig`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `jonas/tig` | SPDX `GPL-2.0` | release `tig-2.6.1` | stars `13405` | pushed `2026-12-13` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Wraps `git` subcommands and custom pager modes via `tig` flags. |
| **TUI** | Yes | Primary `ncurses` text-mode repository browser, commit graph, and staging UI. |
| **Desktop GUI** | None | No desktop GUI shell. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Documentation site only (`book.md`, `doc/`). |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `13,405` stars, `693` forks, and `246` open issues on `jonas/tig` (pushed `2026-12-13`).
* **Verified releases:** `tig-2.6.1` (`2026-06-13`), `tig-2.6.0` (`2025-09-16`), `tig-2.5.12` (`2025-02-06`), `tig-2.5.11` (`2025-01-30`), and `tig-2.5.10` (`2024-05-10`).
* **Root layout:** Includes `COPYING`, `INSTALL.adoc`, `NEWS.adoc`, `README.adoc`, `Makefile`, `configure.ac`, `autogen.sh`, `tigrc`, `src/`, `include/`, `compat/`, `contrib/`, `snap/`, `test/`, and `tools/`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present; open issue `#1485` (`2026-12-29`) asks for a private security contact for `tig 2.6.1`.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `GPL-2.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **C and `ncurses` frontend:** Renders commit logs, trees, diffs, and staging views directly in terminal grids using C and `ncurses`.
* **Autotools build chain:** Ships `Makefile`, `config.make.in`, `configure.ac`, `autogen.sh`, and `appveyor.yml`.
* **Configuration grammar:** Default views, colors, and keybindings live in `tigrc` with user overrides.
* **Shell-out Git integration:** Invokes the external `git` CLI (`GPL-2.0`) rather than a pure-Rust object store.
* **Packaging targets:** Includes `snap/`, `doc/`, `book.json`, `book.md`, and `INSTALL.adoc`.
* **Long-line split-pane bug (`#1486`):** Open issue (`2026-12-30`) asks `tig` to respect split-pane width when wrapping long diff lines.
* **Missing private disclosure channel (`#1485`):** Open issue (`2026-12-29`) requests a private contact to report a security issue in `tig 2.6.1`.
* **Ref filtering gap (`#1476`):** Open issue (`2026-12-12`) notes no way to exclude `git-annex` refs.
* **Background command bug (`#1468`):** Open issue (`2026-11-18`) reports `@` fails to run commands in the background as expected.
* **Why Sharbh disqualifies it:** `GPL-2.0` copyleft, C memory surface, and missing `SECURITY.md` (`#1485`) conflict with Sharbh; **`apps/shakh`** (`srx-vcs`) delivers pure-Rust VCS and worktree control.

```mermaid
flowchart LR
    Key["User Keymaps (tigrc)"] --> Tig["tig-2.6.1 (C + ncurses, GPL-2.0)"]
    Tig --> Git["External git CLI (GPL-2.0)"]
    Tig --> Views["Log, Diff (#1486), Status, Refs (#1476)"]
    Sec["#1485 no SECURITY.md contact"] -. "Hardening lesson" .-> Tig
    Gate["AGENTS.md Allowlist"] -. "Disqualified (GPL-2.0)" .-> Tig
```

---

## Release Notes and Feature Evolution

* **`tig-2.6.1` (`2026-06-13`):** Latest stable tag; `#1485` requests private security disclosure contact for this version.
* **`tig-2.6.0` (`2025-09-16`):** Major 2025 release updating views and `tigrc` options.
* **`tig-2.5.12` (`2025-02-06`), `tig-2.5.11` (`2025-01-30`), `tig-2.5.10` (`2024-05-10`):** Annual maintenance cadence.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration file:** System `tigrc` and user `~/.tigrc` define color pairs, view columns, bindings, and external shell commands.
* **External command prefix (`@`):** Runs user-configured shell actions (`#1468` flags background execution mismatch).
* **Trust scope:** Executes arbitrary commands from `tigrc` and passes ref/diff inputs to external `git` CLI; lacks root `SECURITY.md` (`#1485`).
* **Keybindings:** Single-letter `ncurses` chords (`j`/`k`, `m`, `s`, `Enter`, `q`) customizable in `tigrc`.

---

## Developer Workflow Analysis

1. **Block `GPL-2.0` reuse:** Do not vendor or link `tig` C sources into `Apache-2.0` Sharbh.
2. **Always publish `SECURITY.md`:** Avoid `#1485` disclosure friction by maintaining clear private vulnerability reporting.
3. **Wrap diff lines to viewport width:** Prevent `#1486`-style horizontal truncation inside split panes.
4. **Use pure-Rust `apps/shakh`:** Drive worktrees, commit graphs, and staging through `srx-vcs` (`gix` / `zlib-rs` with `NOTICE`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `13,405` stars, `693` forks, and `246` open issues on `jonas/tig` (`GPL-2.0`).
* **Advisory history:** `0` published GitHub GHSAs, though `#1485` (`2026-12-29`) seeks a private security contact for `tig 2.6.1`.
* **Repo graph render latency and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Missing `SECURITY.md` (`#1485`, `2026-12-29`):** Reporter had to open a public issue asking for a private contact to disclose a `tig 2.6.1` security bug.
* **Open issue `#1486` (`2026-12-30`):** Split-pane long diff lines do not respect pane width.
* **Open issue `#1476` (`2026-12-12`):** Cannot exclude `git-annex` refs from view.
* **Open issue `#1468` (`2026-11-18`):** `@` background command modifier fails to background commands.

---

## Architectural Trade-offs and Limitations

* **Copyleft license:** `GPL-2.0` bars code linkage inside Sharbh's `Apache-2.0` core.
* **Legacy C and `ncurses`:** Manual memory management and Unix-only `ncurses` limit Windows/Web/`wasm32` parity.
* **Missing worktree DAG support:** Built around single-checkout `git` browsing rather than parallel agent worktree graphs.
* **Disclosure gap:** Absent `SECURITY.md` delays coordinated vulnerability handling (`#1485`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Fast, mature C TUI (`13,405` stars). | **`GPL-2.0`** excluded from Sharbh allowlist. |
| Low overhead; familiar `tigrc` model. | No `SECURITY.md` (`#1485`); `ncurses`-only. |

| Opportunities | Threats |
| :--- | :--- |
| Minimal log/diff ergonomics inform `shakh`. | Pure-Rust Git TUIs (`gitui`, `apps/shakh`). |
| Stable annual release cadence (`tig-2.6.1`). | Parallel agent worktrees require DAG UX. |

* **Strategic takeaway:** Keep **`tig`** strictly **`Disqualified`** under `GPL-2.0`, and build multi-surface worktree/VCS UX in **`apps/shakh`** (`srx-vcs`).

---

## Competitive Positioning and TCO

| Dimension | tig (`tig-2.6.1`) | gitui (peer dossier) | Sharbh `apps/shakh` (`srx-vcs`) |
| --- | --- | --- | --- |
| Primary license | **`GPL-2.0`** | Permissive Rust | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | Tracked peer | Secondary engine (`ADR-0056`) |
| Primary language | C + `ncurses` | Rust | Pure Rust (`gix` + `zlib-rs`) |
| Security policy | Missing (`#1485`) | Repo-tracked | Root `SECURITY.md` + `srx-policy` |
| Surface coverage | TUI only | TUI only | Unified 6-surface + worktree DAG |
| Pricing / cost | `$0` OSS (`GPL-2.0`) | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS, yet `GPL-2.0` obligations, Windows friction, and uncoordinated security triage (`#1485`) add operational cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Rejects `GPL-2.0` C tools lacking `SECURITY.md` (`#1485`) from hardened developer images.
* **Security engineer:** Notes the public `#1485` contact request and reviews shell-out `tigrc` command hooks.
* **SRE / operator:** Inspects commit history and diffs rapidly over SSH terminals.
* **Developer:** Browses Git logs, refs (`#1476`), and split-pane diffs (`#1486`) from the keyboard.
* **Switching costs and lock-in:** Low — `tigrc` keymaps are simple and easy to remap inside `apps/shakh`.

---

## STRIDE Threat Model

| Category | Risk in tig (`tig-2.6.1`) | Mitigation in Sharbh (`apps/shakh` / `srx-vcs`) |
| :--- | :--- | :--- |
| **Spoofing** | Ambiguous unverified commit metadata | Verify SSH/GPG signatures in `srx-vcs` |
| **Tampering** | Shell-out command injection via `tigrc` | Typed Rust `gix` APIs; zero shell eval |
| **Repudiation** | Ad-hoc `@` actions bypass ADE ledger (`#1468`) | Log operations with `HolisticCheckpoint` |
| **Information Disclosure** | Unreported `tig 2.6.1` vuln (`#1485`) | Maintain `SECURITY.md` + private reporting |
| **Denial of Service** | Unwrapped long diffs break layout (`#1486`) | Viewport-aware wrapping in `srx-editor::diff` |
| **Elevation of Privilege** | C parser / `git` CLI invocation risk | Pure-Rust `gix` + `srx-sandbox` isolation |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Uncoordinated vuln report (`#1485`) | High | Medium | Delayed fix for `tig 2.6.1` | Issue tracker monitoring | Enforce `SECURITY.md` + GitHub PVR |
| Split-pane wrap truncation (`#1486`) | Low | High | Unreadable long diff lines | Layout width tests | Wrap strictly to pane column count |
| Background `@` command bug (`#1468`) | Low | Medium | Blocked TUI during action | Task runner tests | Async worker queue in `srxd` |
| `GPL-2.0` contamination | Critical | Low | Repository license breach | `ratchet check` | Block import; use `apps/shakh` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux/macOS CLI engineers wanting a minimal pager/browser over `git`. |
| **Positioning & Messaging** | Classic, lightweight text-mode interface for Git repositories. |
| **Distribution & Acquisition Channels** | Distro packages, Homebrew, `jonas.github.io/tig`, and GitHub (`13,405` stars). |
| **Pricing, Packaging & Monetization** | Free `GPL-2.0` open source; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Decades of CLI habit and inclusion across OS package managers. |
| **Ecosystem, Partnerships & Moats** | `13,405` stars and simple `tigrc` customization. |
| **Retention, Expansion & Risks** | Annual release pace, `ncurses`-only reach, and absent `SECURITY.md` (`#1485`). |

### Sharbh Counter-GTM Playbook

* **Ship pure-Rust `apps/shakh`:** Unify Git browsing, worktree DAGs, and staging inside **`apps/shakh`** (`libshakh_*`, `srx-vcs`) with zero `GPL-2.0` code.
* **Keep `gix` + `zlib-rs` primary:** Reserve external `git` CLI strictly as an optional `Interop` fallback.
* **Publish clear security channels:** Maintain active `SECURITY.md` and private reporting across all `Tantrh` repos.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes tig Effective Today

* Lean, familiar **`GPL-2.0`** C/`ncurses` Git browser (`13,405` stars, `tig-2.6.1`) with compact `tigrc` keymaps.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `tig` due to `GPL-2.0` copyleft; it ships zero `tig` code or scripts.
* **Dedicated Secondary engine:** Sharbh builds **`apps/shakh`** (`libshakh_*` paired with `srx-vcs`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Multi-surface worktree DAG:** Supports parallel agent worktrees, signature checks, ref filters, and proper pane wrapping across six surfaces.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `GPL-2.0` copyleft and C/`ncurses` platform limits.
* Missing `SECURITY.md` private disclosure policy (`#1485`).
* Split-pane long-line wrapping defects (`#1486`) and lack of ref-exclusion filters (`#1476`).

---

## Primary Sources

* [jonas/tig Repository (`GPL-2.0`)](https://github.com/jonas/tig)
* [Tig Documentation](https://jonas.github.io/tig/)
* [Issue `#1486`: Split-pane width wrapping for long diff lines](https://github.com/jonas/tig/issues/1486)
* [Issue `#1485`: Private contact for security issue in `tig 2.6.1`](https://github.com/jonas/tig/issues/1485)
* [Issue `#1476`: Exclude `git-annex` refs](https://github.com/jonas/tig/issues/1476)

---

## Cross-References

* [gitbutler Dossier](../gitbutler/README.md)
* [gitui Dossier](../gitui/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
