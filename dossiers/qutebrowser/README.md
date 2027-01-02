# qutebrowser

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Browser Engine (`apps/netrh`)
* **Source / Distribution:** [qutebrowser/qutebrowser](https://github.com/qutebrowser/qutebrowser) | [qutebrowser.org](https://www.qutebrowser.org/)
* **Access & License:** Strong copyleft, **`GPL-3.0`** (`LICENSE`)
* **Language / Stack:** **Python and Qt / `QtWebEngine`** keyboard-driven browser (`qutebrowser/`, `qutebrowser.py`, `pyproject.toml`, `AI_POLICY.md`, `tox.ini`, `pytest.ini`, `tests/`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **qutebrowser** (`qutebrowser/qutebrowser`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `qutebrowser/qutebrowser` | SPDX `GPL-3.0` | release `v3.7.0` | stars `11824` | pushed `2027-01-01` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Supports `:command` launch args and IPC automation scripts via `qutebrowser.py`. |
| **TUI** | None | Graphical Qt shell only (`QtWebEngine`). |
| **Desktop GUI** | Yes | Keyboard-driven Vim-like desktop browser built on Python, Qt, and `QtWebEngine`. |
| **IDE** | None | No IDE extension. |
| **Web** | Partial | Wraps Chromium-based `QtWebEngine` rendering engine. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `11,824` stars, `1,171` forks, and `1,375` open issues on `qutebrowser/qutebrowser` (pushed `2027-01-01`).
* **Verified releases:** `v3.7.0` (`2026-04-03`), `v3.6.3` (`2025-11-30`), `v3.6.2` (`2025-11-27`), `v3.6.1` (`2025-11-03`), and `v3.6.0` (`2025-10-24`).
* **Root layout:** Ships `AI_POLICY.md`, `LICENSE`, `README.asciidoc`, `pyproject.toml`, `pyrightconfig.json`, `pytest.ini`, `tox.ini`, `.mypy.ini`, `.pylintrc`, `qutebrowser/`, `qutebrowser.py`, `misc/`, `doc/`, `scripts/`, `tests/`, and `www/`.
* **Live Security Advisories (`2` published GHSAs, verified `2027-01-02`):** Historical Windows URL handler RCE (`CVE-2021-41146`) and cert-error green URL bug (`CVE-2020-11054`).

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `GPL-3.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **Modal Vim-like navigation:** Link hinting, command mode (`:open`, `:tab-close`), and keyboard-first browsing without heavy mouse chrome.
* **Python plus `QtWebEngine` wrapper:** Pairs a Python UI controller (`qutebrowser/`) with external Qt/Chromium (`QtWebEngine`) rendering.
* **Static-analysis discipline:** Root includes `.mypy.ini`, `pyrightconfig.json`, `.flake8`, `.pylintrc`, `.yamllint`, and `tox.ini`.
* **Governance clarity:** Root ships `AI_POLICY.md` alongside `README.asciidoc` and `.bumpversion.toml`.
* **Windows URL handler RCE (`CVE-2021-41146`):** `GHSA-vw27-fwjf-5qxm` (HIGH, `2021-10-21`) enabled arbitrary command execution via URL handling on Windows.
* **TLS indicator bug (`CVE-2020-11054`):** `GHSA-4rcq-jv2f-898j` (LOW, `2020-05-07`) showed a green URL bar after reloading a page with certificate errors.
* **Arch media bug (`#9092`):** Open issue (`2027-01-01`) reports YouTube playback stops around 40 seconds with `spsrejectfailure`.
* **Blank page regression (`#9090`):** Open issue (`2026-12-29`) reports blank pages for all sites under affected configs.
* **Tab and session bugs (`#9085`, `#9084`):** Open issues track unexpected `Ctrl-tab` behavior and windows restoring after `sway` closes without `auto_save.session`.
* **Why Sharbh disqualifies it:** `GPL-3.0` copyleft and heavy Python + Qt + Chromium (`QtWebEngine`) dependencies violate Sharbh's pure-Rust posture; **`apps/netrh`** (`srx-webview`) replaces it cleanly.

```mermaid
flowchart LR
    Keys["Vim-Style Keybinds (:cmd / hints)"] --> Py["qutebrowser v3.7.0 (Python, GPL-3.0)"]
    Py --> Qt["Qt / QtWebEngine (Chromium)"]
    Py --> Sec["CVE-2021-41146 URL RCE, CVE-2020-11054 TLS"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (GPL-3.0)" .-> Py
```

---

## Release Notes and Feature Evolution

* **`v3.7.0` (`2026-04-03`):** Latest tagged minor release while `main` stays active (`pushed_at: 2027-01-01`).
* **`v3.6.3` (`2025-11-30`), `v3.6.2` (`2025-11-27`), `v3.6.1` (`2025-11-03`), `v3.6.0` (`2025-10-24`):** Autumn 2025 release cluster.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `config.py` / `autoconfig.yml` control settings, ad-blocking, keybinds, and URL handlers.
* **Developer tooling:** `pyproject.toml`, `setup.py`, `MANIFEST.in`, `requirements.txt`, and `tox.ini`.
* **Trust scope:** Wrapping `QtWebEngine` inherits Chromium security cadence while `config.py` executes arbitrary Python; URL handlers require strict quoting (`CVE-2021-41146`).
* **Keybindings:** Comprehensive Vim-style navigation, link hints (`f`/`F`), tabs, and yank chords.

---

## Developer Workflow Analysis

1. **Block `GPL-3.0` reuse:** Do not vendor or embed `qutebrowser` code into `Apache-2.0` Sharbh.
2. **Emulate keyboard-first link hinting:** Adapt observable link-hinting and command-palette ergonomics into **`apps/netrh`** (`srx-webview`).
3. **Avoid stale `QtWebEngine` coupling:** Isolate browser workers cleanly and enforce `AirgapLocal` defaults.
4. **Preserve TLS error state on reload:** Never flip an error origin badge green on reload (`CVE-2020-11054`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `11,824` stars, `1,171` forks, and `1,375` open issues on `qutebrowser/qutebrowser` (`GPL-3.0`).
* **Advisory history:** `2` published GitHub GHSAs (`CVE-2021-41146` HIGH, `CVE-2020-11054` LOW).
* **Idle RSS and startup latency:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-vw27-fwjf-5qxm` / `CVE-2021-41146` (HIGH, `2021-10-21`):** Arbitrary command execution on Windows via URL handler.
* **`GHSA-4rcq-jv2f-898j` / `CVE-2020-11054` (LOW, `2020-05-07`):** Reloading a page with certificate errors displayed a green URL bar.
* **Open issues (`#9092`, `#9090`, `#9085`, `#9084`):** Arch `spsrejectfailure` media stops, blank-page regressions, `Ctrl-tab` quirks, and unexpected `sway` session restores.

---

## Architectural Trade-offs and Limitations

* **Copyleft license:** `GPL-3.0` blocks clean integration into `Apache-2.0` Sharbh core crates.
* **Heavy Qt + Python + Chromium stack:** Inheriting `QtWebEngine` brings massive native dependency weight and distro coupling (`#9092`).
* **Slow release cadence:** `9` months since `v3.7.0` (`2026-04-03`) alongside `1,375` open issues.
* **No headless agent API:** Built for human desktop browsing rather than deterministic agent snapshots.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Beloved Vim-style UX (`11,824` stars). | **`GPL-3.0`** excluded from Sharbh allowlist. |
| Strong mypy/pyright/pytest hygiene. | Heavy Python + Qt/`QtWebEngine`; `1,375` issues. |

| Opportunities | Threats |
| :--- | :--- |
| Hint-based keyboard UX guides `apps/netrh`. | Distro QtWebEngine lag & breakage (`#9092`). |
| Clear `AI_POLICY.md` governance stance. | Rust ADEs integrate keyboard browsing natively. |

* **Strategic takeaway:** Keep **`qutebrowser`** strictly **`Disqualified`** under `GPL-3.0`, and bring clean keyboard hinting into **`apps/netrh`** (`srx-webview`).

---

## Competitive Positioning and TCO

| Dimension | qutebrowser (`v3.7.0`) | lightpanda (`1.0.12`) | Sharbh `apps/netrh` (`srx-webview`) |
| --- | --- | --- | --- |
| Primary license | **`GPL-3.0`** | **`AGPL-3.0`** + `CLA.md` | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | Core 4 engine (`ADR-0056`) |
| Primary stack | Python + Qt/`QtWebEngine` | Zig headless engine | Pure Rust (`Track A`) |
| Default egress | Open web browsing | Open headless automation | `AirgapLocal` default (`ssrf.rs`) |
| Pricing / cost | `$0` OSS (`GPL-3.0`) | `$0` OSS (`AGPL-3.0`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS, yet tracking distro `QtWebEngine` Chromium updates across `1,375` open issues creates ongoing maintenance drag.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates keyboard-driven browsers while excluding `GPL-3.0` and `QtWebEngine` weight.
* **Security engineer:** Reviews URL-handler command exec (`CVE-2021-41146`), TLS state bugs (`CVE-2020-11054`), and `config.py` execution.
* **SRE / operator:** Tracks Arch/Wayland/`sway` regressions (`#9092`, `#9084`).
* **Developer:** Browses documentation rapidly with zero mouse use via link hints.
* **Switching costs and lock-in:** Low-to-moderate — Vim chords transfer directly to other keyboard-first browsers.

---

## STRIDE Threat Model

| Category | Risk in qutebrowser (`v3.7.0`) | Mitigation in Sharbh (`apps/netrh` / `srx-webview`) |
| :--- | :--- | :--- |
| **Spoofing** | Green URL shown on cert error (`CVE-2020-11054`) | Persist TLS verdict in host across reloads |
| **Tampering** | URL handler executes command (`CVE-2021-41146`) | Ban shell URL handlers; strict scheme allowlist |
| **Repudiation** | Unlogged session restores (`#9084`) | Explicit session state in `srxd` |
| **Information Disclosure** | Unrestricted egress & cookies | Default to `AirgapLocal` + `TrustedChromeVault` |
| **Denial of Service** | Blank-page / media decode stalls (`#9090`, `#9092`) | Out-of-process `srx-webview::worker` restart |
| **Elevation of Privilege** | Arbitrary Python in `config.py` | Declarative TOML/YAML config; zero eval |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| URL handler RCE (`CVE-2021-41146`) | Critical | Low | Host command execution | URL scheme tests | Strict allowlist; zero shell dispatch |
| False-green TLS badge (`CVE-2020-11054`) | Medium | Low | Phished user trust | Reload TLS test suite | Re-verify cert state on every commit |
| `QtWebEngine` media/blank bug (`#9092`, `#9090`) | Low | Medium | Unusable site rendering | Cross-OS smoke CI | Decouple worker from host ADE |
| Unintended session restore (`#9084`) | Low | Medium | Stale tabs/cookies reopened | Session config tests | Honor explicit `auto_save` opt-in |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux/tiling-WM power users and Vim enthusiasts wanting keyboard-only browsing. |
| **Positioning & Messaging** | Keyboard-driven, Vim-like browser powered by Python and Qt with minimal UI clutter. |
| **Distribution & Acquisition Channels** | Distro repos, `qutebrowser.org`, Homebrew, and GitHub (`11,824` stars). |
| **Pricing, Packaging & Monetization** | Free `GPL-3.0` open source with community donations; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Strong word-of-mouth inside `i3`/`sway`/NixOS/Arch developer circles. |
| **Ecosystem, Partnerships & Moats** | `11,824` stars, `config.py` flexibility, and mature link-hint UX. |
| **Retention, Expansion & Risks** | Heavy `QtWebEngine` dependency, `1,375` issues, and `9`-month tag gaps. |

### Sharbh Counter-GTM Playbook

* **Deliver keyboard-first Rust browsing:** Add fast link-hinting ergonomics inside **`apps/netrh`** (`srx-webview`) with zero Python or Qt weight.
* **Default to declarative configs:** Avoid Python `config.py` execution; enforce `AirgapLocal` and `TrustedChromeVault` in `srxd` per `ADR-0037` and `ADR-0056`.
* **Keep `Apache-2.0` pure:** Eliminate `GPL-3.0` and distro `QtWebEngine` coupling.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes qutebrowser Effective Today

* Proven **`GPL-3.0`** Vim-like link-hint UX (`11,824` stars) with strong Python static-analysis checks (`mypy`, `pyright`, `pytest`).

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `qutebrowser` due to `GPL-3.0` copyleft; it ships zero `qutebrowser` code or configs.
* **Dedicated Core 4 engine:** Sharbh builds **`apps/netrh`** (`libnetrh_*` paired with `srx-webview`) under `Apache-2.0`, [ADR-0037](../../adr/0037-browser.md), and [ADR-0056](../../adr/0056-apps.md).
* **Hardened defaults:** Enforces `AirgapLocal` egress, host-held `TrustedChromeVault`, and declarative configs with zero shell URL dispatch.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `GPL-3.0` copyleft and heavy Python + Qt/`QtWebEngine` runtime stack.
* URL-handler command execution (`CVE-2021-41146`) and reload TLS badge regression (`CVE-2020-11054`).
* Distro-coupled blank-page (`#9090`), media (`#9092`), and session-restore (`#9084`) regressions.

---

## Primary Sources

* [qutebrowser/qutebrowser Repository (`GPL-3.0`)](https://github.com/qutebrowser/qutebrowser)
* [qutebrowser Official Website](https://www.qutebrowser.org/)
* [GHSA-vw27-fwjf-5qxm (`CVE-2021-41146`): URL handler RCE](https://github.com/qutebrowser/qutebrowser/security/advisories/GHSA-vw27-fwjf-5qxm)
* [GHSA-4rcq-jv2f-898j (`CVE-2020-11054`): Reload cert error green URL](https://github.com/qutebrowser/qutebrowser/security/advisories/GHSA-4rcq-jv2f-898j)
* [Issue `#9092`: Arch `spsrejectfailure` playback stop](https://github.com/qutebrowser/qutebrowser/issues/9092)

---

## Cross-References

* [lightpanda Dossier](../lightpanda/README.md)
* [ladybird Dossier](../ladybird/README.md)
* [servo Dossier](../servo/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0037: Browser Architecture](../../adr/0037-browser.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
