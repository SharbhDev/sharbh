# appflowy

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — Outliner & Notes (`apps/kramh`)
* **Source / Distribution:** [AppFlowy-IO/AppFlowy](https://github.com/AppFlowy-IO/AppFlowy) | [appflowy.com](https://appflowy.com)
* **Access & License:** Strong copyleft, **`AGPL-3.0`** (`LICENSE`)
* **Language / Stack:** **Dart / Flutter and Rust** collaborative workspace (`frontend/`, `CHANGELOG.md`, `ROADMAP.md`, `codemagic.yaml`, `commitlint.config.js`, `project.inlang/`, `doc/`, `install.sh`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **appflowy** (`AppFlowy-IO/AppFlowy`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `AppFlowy-IO/AppFlowy` | SPDX `AGPL-3.0` | release `0.16.0` | stars `81183` | pushed `2026-12-23` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Provides `install.sh` helper and build automation scripts under `frontend/`. |
| **TUI** | None | No terminal outliner interface. |
| **Desktop GUI** | Yes | Flutter desktop workspace shipped via `frontend/` and `codemagic.yaml`. |
| **IDE** | None | No native code IDE extension. |
| **Web** | Partial | Positioned as a collaborative wiki and Confluence/Notion alternative with web clients. |
| **Mobile** | Yes | Flutter mobile builds coordinated through `codemagic.yaml`. |
| **Tablet** | Partial | Shares responsive Flutter layouts across larger touch devices. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `81,183` stars, `6,560` forks, and `824` open issues on `AppFlowy-IO/AppFlowy` (pushed `2026-12-23`).
* **Verified releases:** `0.16.0` (`2026-12-23`), `0.15.3` (`2026-12-11`), `0.15.2` (`2026-12-07`), `0.15.1` (`2026-11-15`), and `0.15.0` (`2026-11-02`).
* **Root layout:** Ships `CHANGELOG.md`, `ROADMAP.md`, `CODE_OF_CONDUCT.md`, `codemagic.yaml`, `commitlint.config.js`, `doc/`, `frontend/`, `install.sh`, and `project.inlang/`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Copyleft `AGPL-3.0` mandates **`Disqualified`** independently of advisory count.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `AGPL-3.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **Hybrid Flutter and Rust client:** Uses Dart/Flutter UI (`frontend/`) backed by native workspace logic rather than pure-Rust `srx-ui`.
* **CI and release pipeline:** Uses `codemagic.yaml` for multi-platform builds and `commitlint.config.js` for commit hygiene.
* **Localization pipeline:** Configures internationalization catalogs through `project.inlang.json` and `project.inlang/`.
* **Documentation and roadmap:** Maintains `CHANGELOG.md`, `ROADMAP.md`, `CODE_OF_CONDUCT.md`, and `doc/`.
* **Database and wiki positioning:** Targets `notion-alternative`, `confluence-alternative`, `project-management`, and `team-collaboration` workflows.
* **Table attachment bug (`#9214`):** Open issue (`2027-01-02`) reports users cannot copy a file into a table.
* **Form paywall bug (`#9213`):** Open issue (`2026-12-31`) reports deleting a Form leaves a `Respondent` column and blocks creating a new one without paying.
* **macOS panel reopen bug (`#9207`):** Open issue (`2026-12-29`) reports reopening on macOS displays hidden spelling and substitutions panels.
* **Code-block copy bug (`#9206`):** Open issue (`2026-12-29`) reports copying part of a code block adds Markdown fences to the plain-text clipboard.
* **Why Sharbh disqualifies it:** Beyond `AGPL-3.0` and commercial form gating (`#9213`), Flutter runtime weight does not fit Sharbh; **`apps/kramh`** (`srx-editor`) delivers clean dual-grammar outlining.

```mermaid
flowchart LR
    UI["frontend/ (Dart / Flutter)"] --> Core["Workspace Logic (AGPL-3.0)"]
    Core --> I18n["project.inlang/ + codemagic.yaml"]
    Core --> Docs["Wikis, Tables, Forms (#9213, #9214)"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (AGPL-3.0)" .-> Core
```

---

## Release Notes and Feature Evolution

* **`0.16.0` (`2026-12-23`):** Latest stable minor release on `AppFlowy-IO/AppFlowy`.
* **`0.15.3` (`2026-12-11`) and `0.15.2` (`2026-12-07`):** December stabilization patches.
* **`0.15.1` (`2026-11-15`) and `0.15.0` (`2026-11-02`):** November minor release cycle.

---

## Application Settings, Keybindings, and Configuration Schema

* **Build and localization config:** `codemagic.yaml`, `commitlint.config.js`, and `project.inlang.json` drive builds, commits, and translations.
* **Feature gating:** Issue `#9213` highlights commercial plan checks tied to Forms and table columns.
* **Clipboard behavior:** Issue `#9206` exposes plain-text copy wrapping with unintended Markdown fences.
* **Trust scope:** Workspace stores local and cloud-synced team documents; sync permissions require explicit review outside Sharbh.
* **Keybindings:** Rich-text desktop shortcuts inside Flutter; exact default table is `Undisclosed` in root summary.

---

## Developer Workflow Analysis

1. **Reject `AGPL-3.0` embedding:** Keep `AppFlowy` code, schemas, and templates outside Sharbh's `Apache-2.0` workspace.
2. **Avoid paywall regressions:** Never block deleting or recreating local workspace objects (`#9213`).
3. **Keep plain-text copy clean:** Verify code-block selections copy raw text without synthetic Markdown fences (`#9206`).
4. **Build local-first dual-grammar notes:** Implement `Markdown` and `Org-mode` parsing inside `apps/kramh` (`srx-editor`, `design/outliner.md`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `81,183` stars, `6,560` forks, and `824` open issues on `AppFlowy-IO/AppFlowy` (`AGPL-3.0`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Idle RSS and Flutter bundle size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** `AGPL-3.0` still mandates **`Disqualified`** status.
* **Open issue `#9214` (`2027-01-02`):** Cannot copy a file into a table.
* **Open issue `#9213` (`2026-12-31`):** Deleting a Form leaves the `Respondent` column and triggers a paywall when creating another Form.
* **Open issue `#9207` (`2026-12-29`):** macOS reopen displays hidden spelling and substitutions panels.
* **Open issue `#9206` (`2026-12-29`):** Copying partial code blocks adds Markdown fences to plain-text clipboard output.

---

## Architectural Trade-offs and Limitations

* **Copyleft license:** `AGPL-3.0` creates network-copyleft risk incompatible with Sharbh's `Apache-2.0` core.
* **Dual-runtime stack:** Dart/Flutter plus native libraries complicate build chains (`codemagic.yaml`) compared with single-language Rust.
* **Commercial entitlement drift:** Paid Form limits (`#9213`) introduce friction inside an open-source workspace.
* **Desktop polish bugs:** Clipboard formatting (`#9206`) and macOS panel persistence (`#9207`) remain open.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `81,183` stars; cross-OS Flutter + mobile reach. | **`AGPL-3.0`** excluded from Sharbh allowlist. |
| Active releases (`0.16.0`); Notion/wiki breadth. | Paywall friction (`#9213`); `824` open issues. |

| Opportunities | Threats |
| :--- | :--- |
| High demand for open-source local-first notes. | Plain-file tools (`silverbullet`, `apps/kramh`). |
| Strong brand in self-hosted workspace market. | Dart/Flutter weight vs. pure-Rust ADE panes. |

* **Strategic takeaway:** Keep **`appflowy`** strictly **`Disqualified`** under `AGPL-3.0`, and build plain-text dual-grammar **`apps/kramh`** (`srx-editor`).

---

## Competitive Positioning and TCO

| Dimension | appflowy (`0.16.0`) | silverbullet (`3.0.1`) | Sharbh `apps/kramh` (`srx-editor`) |
| --- | --- | --- | --- |
| Primary license | **`AGPL-3.0`** | **`MIT`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Supersede`** | First-party engine (`ADR-0056`) |
| Primary stack | Dart / Flutter + Rust | TypeScript + Rust (`server-*`) | Pure Rust (`Markdown` + `Org-mode`) |
| Storage model | AppFlowy workspace DB | Markdown files + Lua plugs | Plain text + `srx-index` graph |
| Pricing / cost | `$0` OSS (`AGPL-3.0`) + paid tiers | `$0` OSS (`MIT`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** Zero base license fee, yet `AGPL-3.0` compliance checks and paid Form entitlements (`#9213`) raise enterprise total cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates self-hosted wiki alternatives while excluding `AGPL-3.0` dependencies.
* **Security engineer:** Audits cloud/sync data custody and local workspace boundaries.
* **SRE / operator:** Tracks `824` open issues and Flutter desktop/mobile build stability (`codemagic.yaml`).
* **Developer:** Wants clean plain-text code-block copy (`#9206`) and durable project documentation.
* **Switching costs and lock-in:** High — proprietary database tables, Forms, and workspace metadata resist plain Git diffing.

---

## STRIDE Threat Model

| Category | Risk in appflowy (`0.16.0`) | Mitigation in Sharbh (`apps/kramh` / `srx-editor`) |
| :--- | :--- | :--- |
| **Spoofing** | Cloud workspace auth mismatch outside local mode | Keep notes local-first under Git/DCO custody |
| **Tampering** | Partial code-block copy mutates pasted text (`#9206`) | Preserve exact raw bytes in `srx-editor` |
| **Repudiation** | Hidden DB table edits lack Git history | Store `Markdown` / `Org-mode` files in Git |
| **Information Disclosure** | Unintended cloud sync or form residue (`#9213`) | Enforce `AirgapLocal` and `K-INV-12` scrubbing |
| **Denial of Service** | Paywall lock blocks recreating deleted Form (`#9213`) | Zero entitlement gates in local `apps/kramh` |
| **Elevation of Privilege** | `AGPL-3.0` network-copyleft legal exposure | Enforce `ratchet check` and `Apache-2.0` walls |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Form delete leaves paywall block (`#9213`) | Medium | Medium | Blocked table/form editing | UI state tests | Local schema cleanup; zero paywalls |
| Code copy inserts Markdown fences (`#9206`) | Low | High | Broken snippet pasted to shell | Clipboard unit tests | Copy exact buffer slice |
| File copy into table fails (`#9214`) | Low | Medium | Broken attachment workflow | Drag/drop regression tests | Keep attachments as relative repo paths |
| `AGPL-3.0` contamination | Critical | Low | Workspace license breach | `deny.toml` / `ratchet check` | Block import; clean-room design |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Teams and individuals seeking an open-source Notion or Confluence replacement with local control. |
| **Positioning & Messaging** | Leading AI collaborative workspace where teams keep control of wikis, projects, and data. |
| **Distribution & Acquisition Channels** | `appflowy.com`, GitHub (`81,183` stars), app stores, and `install.sh`. |
| **Pricing, Packaging & Monetization** | `AGPL-3.0` core (`$0`) paired with commercial cloud and feature entitlements (e.g. Forms in `#9213`). |
| **Sales Motion & Adoption Loop** | Massive top-of-funnel Notion-alternative search traffic converting to hosted team plans. |
| **Ecosystem, Partnerships & Moats** | `81,183` stars, Flutter mobile parity, and `project.inlang` community localization. |
| **Retention, Expansion & Risks** | Heavy stack, `824` open issues, and community friction around paid-gate UX (`#9213`). |

### Sharbh Counter-GTM Playbook

* **Zero paywalls on local files:** Ship **`apps/kramh`** (`libkramh_*` inside `srx-editor`) as pure `Apache-2.0` local `Markdown` and `Org-mode` notes.
* **Git-native diffs:** Keep every outline and note inside version-controlled text files indexed by `srx-index`.
* **Clean clipboard contract:** Never mutate copied code blocks with synthetic Markdown fences (`#9206`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes appflowy Effective Today

* High community reach (`81,183` stars), active `0.16.0` cadence, cross-OS Flutter desktop and mobile apps, and rich database/wiki UX.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `appflowy` due to `AGPL-3.0` copyleft; it ships zero `appflowy` code or schemas.
* **Dedicated Secondary engine:** Sharbh plans **`apps/kramh`** (`libkramh_*`, dual `Markdown` and `Org-mode` parser in `srx-editor` with `srx-index` graph) under `Apache-2.0`, [design/outliner.md](../../design/outliner.md), and [ADR-0056](../../adr/0056-apps.md).
* **Plain-file transparency:** Zero proprietary workspace DB, zero Form paywalls (`#9213`), and exact raw clipboard fidelity (`#9206`).

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `AGPL-3.0` network-copyleft license and heavy Dart/Flutter build pipeline.
* Commercial gating leaks on deleted local workspace objects (`#9213`).
* Code-block plain-text clipboard corruption (`#9206`) and macOS panel glitches (`#9207`).

---

## Primary Sources

* [AppFlowy-IO/AppFlowy Repository (`AGPL-3.0`)](https://github.com/AppFlowy-IO/AppFlowy)
* [AppFlowy Official Website](https://appflowy.com)
* [Issue `#9214`: Impossible to copy a file into a table](https://github.com/AppFlowy-IO/AppFlowy/issues/9214)
* [Issue `#9213`: Deleting a Form blocks creating a new one](https://github.com/AppFlowy-IO/AppFlowy/issues/9213)
* [Issue `#9206`: Code block copy adds Markdown fences](https://github.com/AppFlowy-IO/AppFlowy/issues/9206)

---

## Cross-References

* [silverbullet Dossier](../silverbullet/README.md)
* [Outliner Draft Design (`design/outliner.md`)](../../design/outliner.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
