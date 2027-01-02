# meld

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — Diff & Merge (`apps/bhedh`)
* **Source / Distribution:** [GNOME/meld](https://github.com/GNOME/meld) | [gitlab.gnome.org/GNOME/meld](https://gitlab.gnome.org/GNOME/meld)
* **Access & License:** Strong copyleft, **`GPL-2.0-or-later`** (`COPYING`)
* **Language / Stack:** **Python `>= 3.10` and GTK4** visual diff and merge tool (`meson.build` `3.99.0`, `gtk4 >= 4.20`, `glib-2.0 >= 2.80`, `gtksourceview-5 >= 5.0`, `libadwaita-1 >= 1.8`, `pygobject-3.0 >= 3.46`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **meld** (`GNOME/meld`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `GNOME/meld` | SPDX `GPL-2.0-or-later` | release `3.99.0` | stars `1385` | pushed `2026-12-28` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Launches file, directory, and VCS comparisons through `bin/meld`. |
| **TUI** | None | No terminal diff UI. |
| **Desktop GUI** | Yes | Visual 2-way and 3-way GTK4/libadwaita diff and merge application (`meld/`). |
| **IDE** | None | No IDE extension; invoked externally by Git mergetool configs. |
| **Web** | None | No web UI. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,385` stars, `318` forks, and `0` GitHub mirror issues (read-only mirror of `gitlab.gnome.org/GNOME/meld`, pushed `2026-12-28`).
* **Verified version:** `meson.build` declares version `3.99.0` under `GPL-2.0-or-later`.
* **Root layout:** Ships `meson.build`, `meson_options.txt`, `pyproject.toml`, `meld.doap`, `COPYING`, `NEWS`, `meld/`, `bin/`, `data/`, `help/`, `windows/`, and `test/`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Copyleft `GPL-2.0-or-later` mandates **`Disqualified`**.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `GPL-2.0-or-later` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **GTK4 modernization (`3.99.0`):** `meson.build` requires `gtk4 >= 4.20`, `glib-2.0 >= 2.80`, `gtksourceview-5 >= 5.0`, and `libadwaita-1 >= 1.8`.
* **Python runtime stack:** Requires `python3 >= 3.10` and `pygobject-3.0 >= 3.46` alongside `pyproject.toml`.
* **Meson build graph:** Uses `meson.build` (`>= 1.2.0`), `meson_options.txt`, and `meson_shebang_normalisation.py`.
* **Visual comparison modes:** Supports 2-way, 3-way, directory, and VCS diff/merge windows inside `meld/`.
* **Windows packaging directory:** Root maintains `windows/` build assets beside `build-aux/` and `data/`.
* **Localization and docs:** Includes `gettext/`, `po/`, `help/`, `docs/`, and `NEWS`.
* **Read-only GitHub mirror:** Primary issues, merge requests, and CI run on `gitlab.gnome.org/GNOME/meld` (`.gitlab-ci.yml`).
* **Test and hygiene config:** Root provides `.editorconfig`, `.pre-commit-config.yaml`, `meld.doap`, and `test/`.
* **No headless engine split:** Couples diff/merge logic directly to Python `PyGObject`, `GTK4`, and `GtkSourceView 5` widgets.
* **Why Sharbh disqualifies it:** Strong copyleft (`GPL-2.0-or-later`) and Python/GTK4 desktop coupling violate Sharbh's pure-Rust Layer 0 architecture; **`apps/bhedh`** (`srx-editor::diff`) replaces it cleanly.

```mermaid
flowchart LR
    Bin["bin/meld"] --> Py["meld/ (Python >= 3.10, PyGObject)"]
    Py --> GTK["GTK4 >= 4.20 + GtkSourceView 5 + libadwaita"]
    Py --> Meson["meson.build 3.99.0 (GPL-2.0-or-later)"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (GPL-2.0-or-later)" .-> Py
```

---

## Release Notes and Feature Evolution

* **`3.99.0` (`meson.build`, pushed `2026-12-28`):** Active GTK4/libadwaita modernization branch transitioning beyond legacy GTK3 releases (`release-1_4_0` historical tags mirrored on GitHub).
* **GitLab upstream:** Current releases and bug triage publish on `gitlab.gnome.org/GNOME/meld`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Desktop GSettings/GTK preferences managed inside the GUI application.
* **Build options:** `meson_options.txt` and `pyproject.toml` configure packaging and Python tooling.
* **Mergetool launch:** Invoked via `bin/meld` from Git `difftool` / `mergetool` configuration.
* **Trust scope:** Executes Python interpreter plus GTK4/C libraries directly on local repositories; zero sandboxing isolates malformed inputs.
* **Keybindings:** Standard GTK desktop merge/navigation shortcuts; exact table is `Undisclosed` in root summary.

---

## Developer Workflow Analysis

1. **Reject `GPL-2.0-or-later` reuse:** Do not vendor, port, or link `meld` source code into Sharbh.
2. **Preserve 2-way and 3-way merge ergonomics:** Study visual chunk arrows and directory comparison UX as observable references for `apps/bhedh`.
3. **Avoid GTK/Python runtime overhead:** Keep diff state headless inside `srx-editor::diff` (`ropey`, `ADR-0004`).
4. **Ship across all six surfaces:** Render `apps/bhedh` in `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`, and `TV` without GTK4.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,385` stars and `318` forks on the read-only GitHub mirror `GNOME/meld` (`GPL-2.0-or-later`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02` (GitLab hosts primary issue tracking).
* **Large-file diff speed and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Primary tracker resides on `gitlab.gnome.org/GNOME/meld`.
* **Native GUI stack surface:** Combines Python `>= 3.10`, `PyGObject`, `GTK4`, `glib-2.0`, `GtkSourceView 5`, and `libadwaita-1` C libraries.
* **Cross-platform friction:** Shipping GTK4 (`>= 4.20`) and `libadwaita` (`>= 1.8`) complicates non-Linux desktop packaging (`windows/`).

---

## Architectural Trade-offs and Limitations

* **Copyleft license:** `GPL-2.0-or-later` prohibits direct integration into Sharbh's `Apache-2.0` core.
* **Heavy GTK4/Python dependency tree:** Requires system GTK4 `4.20`, `gtksourceview-5`, `libadwaita-1`, and `pygobject-3.0`.
* **No TUI, Web, or agent API:** Built strictly as a human desktop GUI with zero headless `wasm32` or structured JSON mode.
* **GitHub mirror opacity:** Read-only mirror shows `0` issues, hiding live GitLab backlog.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Mature 2/3-way visual diff & merge UX. | **`GPL-2.0-or-later`** excluded by allowlist. |
| Active GTK4 port (`3.99.0`, `2026-12-28`). | Python + GTK4 weight; non-Linux friction. |

| Opportunities | Threats |
| :--- | :--- |
| Strong UX benchmark for `apps/bhedh`. | Rust ADE review panes and `difftastic`. |
| Linux GNOME default developer familiarity. | No agent/JSON or TUI/Web diff surface. |

* **Strategic takeaway:** Keep **`meld`** strictly **`Disqualified`** under `GPL-2.0-or-later`, and deliver pure-Rust 2/3-way visual diffs in **`apps/bhedh`** (`srx-editor::diff`).

---

## Competitive Positioning and TCO

| Dimension | meld (`3.99.0`) | difftastic (`0.72.0`) | Sharbh `apps/bhedh` (`srx-editor::diff`) |
| --- | --- | --- | --- |
| Primary license | **`GPL-2.0-or-later`** | **`MIT`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Supersede`** | First-party engine (`ADR-0056`) |
| Primary stack | Python `>= 3.10` + GTK4 | Rust + vendored C | Pure Rust (`ropey` + `ADR-0004`) |
| Interaction model | Desktop 2/3-way merge GUI | Read-only CLI + JSON | Interactive 6-surface review + diff |
| OS portability | Linux-first (complex `windows/`) | Cross-OS single binary | Cross-OS + `wasm32` |
| Pricing / cost | `$0` OSS (`GPL-2.0-or-later`) | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS on Linux, yet cross-OS deployment (`GTK4 >= 4.20`) and missing headless automation add maintenance cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Excludes `GPL-2.0-or-later` and heavy GTK4 runtimes from cross-OS developer images.
* **Security engineer:** Reviews native C library dependencies (`glib`, `gtk4`, `gtksourceview-5`) on workstations.
* **SRE / operator:** Compares config directories visually on Linux desktops.
* **Developer:** Resolves 3-way Git merge conflicts with side-by-side editing arrows.
* **Switching costs and lock-in:** Low — standard `git mergetool` integration makes switching to `apps/bhedh` straightforward.

---

## STRIDE Threat Model

| Category | Risk in meld (`3.99.0`) | Mitigation in Sharbh (`apps/bhedh` / `srx-editor::diff`) |
| :--- | :--- | :--- |
| **Spoofing** | Ambiguous repo/branch context in external GUI | Bind diffs to typed `srx-vcs` `Oid` provenance |
| **Tampering** | Manual merge edits lack atomic checkpointing | Record `HolisticCheckpoint` before apply |
| **Repudiation** | External GUI edits outside ADE audit trail | Log merge resolutions inside `srxd` |
| **Information Disclosure** | Side-by-side viewer displays raw secrets | Apply `K-INV-12` `LinearSecretMatcher` |
| **Denial of Service** | Python/GTK4 stalls on very large generated files | Rope-backed lazy rendering (`ADR-0004`) |
| **Elevation of Privilege** | `GPL-2.0-or-later` licensing compliance breach | Enforce `deny.toml` + `ratchet check` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `GPL-2.0-or-later` contamination | Critical | Low | Repository license breach | `ratchet check` | Block import; clean-room rewrite |
| Missing GTK4 `4.20` on host OS | Medium | High | Tool fails to launch | Environment checks | Ship self-contained pure-Rust binary |
| Merge conflict mishandling | Medium | Medium | Broken working tree | Merge unit tests | Rewind via `HolisticCheckpoint` |
| Large-file UI freeze | Low | Medium | Stalled merge window | Perf benchmarks | Virtualized `ropey` viewport |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux desktop developers and GNOME users seeking a classic visual diff and merge tool. |
| **Positioning & Messaging** | Simple, trusted visual diff and 3-way merge GUI for files, directories, and Git repos. |
| **Distribution & Acquisition Channels** | Linux distro repos, Flathub, `gitlab.gnome.org/GNOME/meld`, and GitHub mirror (`1,385` stars). |
| **Pricing, Packaging & Monetization** | Free `GPL-2.0-or-later` open source; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Installed by default in Linux engineering guides and `git mergetool` tutorials. |
| **Ecosystem, Partnerships & Moats** | Decades of GNOME desktop integration and straightforward 3-way merge UI. |
| **Retention, Expansion & Risks** | Narrow macOS/Windows polish, heavy GTK4 migration, and zero agentic ADE workflow. |

### Sharbh Counter-GTM Playbook

* **Zero GTK/Python dependencies:** Ship **`apps/bhedh`** (`srx-editor::diff`) inside one pure-Rust binary across macOS, Linux, Windows, and `wasm32`.
* **Built-in 2/3-way merge + review:** Combine visual chunk controls with `srx-vcs` worktrees and agent critique.
* **Keep `Apache-2.0` clean:** Avoid `GPL-2.0-or-later` licensing friction for commercial teams.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes meld Effective Today

* Trusted visual 2-way, 3-way, and directory diff/merge UX actively modernized to `GTK4 >= 4.20` and `libadwaita-1 >= 1.8` (`3.99.0`).

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `meld` due to `GPL-2.0-or-later` copyleft; it ships zero `meld` code or UI definitions.
* **Dedicated Secondary engine:** Sharbh develops **`apps/bhedh`** (`libbhedh_*` inside `srx-editor::diff`) under `Apache-2.0`, [ADR-0004](../../adr/0004-buffer.md), and [ADR-0056](../../adr/0056-apps.md).
* **Headless multi-surface reach:** Serves interactive diff/merge across `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`, and `TV` with `Oid` and `TrustRank` metadata.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `GPL-2.0-or-later` copyleft licensing obligations.
* Heavy Python `>= 3.10` + `GTK4 >= 4.20` + `libadwaita-1 >= 1.8` runtime coupling.
* Lack of TUI, Web, or structured machine-readable diff interfaces.

---

## Primary Sources

* [GNOME/meld Read-Only GitHub Mirror (`GPL-2.0-or-later`)](https://github.com/GNOME/meld)
* [GNOME Meld Upstream GitLab](https://gitlab.gnome.org/GNOME/meld)
* [Meld `meson.build` (`3.99.0`)](https://github.com/GNOME/meld/blob/main/meson.build)

---

## Cross-References

* [difftastic Dossier](../difftastic/README.md)
* [delta Dossier](../delta/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0004: Buffer Architecture](../../adr/0004-buffer.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
