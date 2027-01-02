# kakoune

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Code Editor (`apps/granth`)
* **Source / Distribution:** [mawww/kakoune](https://github.com/mawww/kakoune) | [kakoune.org](http://kakoune.org)
* **Access & License:** Open-source permissive, **`Unlicense`** (`UNLICENSE`)
* **Language / Stack:** **C++** selection-first modal terminal editor (`src/`, `rc/`, `libexec/`, `colors/`, `doc/`, `contrib/`, `gdb/`, `test/`, `Makefile`, `VIMTOKAK`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **kakoune** (`mawww/kakoune`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `mawww/kakoune` | SPDX `Unlicense` | release `v2026.05.21` | stars `11201` | pushed `2026-12-31` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Client-server `kak` binary invoked directly from shells and pipelines. |
| **TUI** | Yes | Primary selection-first, multi-cursor modal terminal editor. |
| **Desktop GUI** | None | No native GUI; relies on terminal or `tmux`/window-manager integration. |
| **IDE** | Partial | Extensible via `rc/` scripts and external LSP/helper binaries (`libexec/`). |
| **Web** | None | No web editor target. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `11,201` stars, `791` forks, and `928` open issues on `mawww/kakoune` (pushed `2026-12-31`).
* **Verified releases:** `v2026.05.21` (`2026-05-21`), `v2026.04.12` (`2026-04-12`), `v2025.06.03` (`2025-06-03`), `v2024.05.18` (`2024-05-18`), and `v2024.05.09` (`2024-05-09`).
* **Root structure:** Ships `Makefile`, `UNLICENSE`, `VIMTOKAK`, `src/`, `rc/`, `libexec/`, `colors/`, `doc/`, `contrib/`, `gdb/`, and `test/`.
* **Live Security Advisories (`1` HIGH 2026 GHSA, verified `2027-01-02`):** `GHSA-h99r-h8cp-vwcq` (`CVE-2026-48120`, critical RCE via autorestore backup filename injection, patched in `2026.05.21`).

---

## Core Concepts and Technical Mechanisms

* **Selection-first grammar:** Reverses Vim verb-object order into object-then-verb so selections stay visible before edits mutate buffers.
* **Native multiple selections:** Every editing command applies uniformly across one or many active selections without plugins.
* **Client-server architecture:** One daemon process hosts buffers and windows while thin terminal clients attach over local sockets.
* **Unix-shell extensibility:** Instead of embedding a VM, `rc/` scripts invoke external POSIX tools and helper programs in `libexec/`.
* **Permissive public-domain license:** `UNLICENSE` allows clean study of modal selection concepts with zero copyleft constraints.
* **Autorestore RCE (`CVE-2026-48120`):** `GHSA-h99r-h8cp-vwcq` (HIGH, `2026-05-21`) documents critical RCE via autorestore backup filename injection before `2026.05.21`.
* **Build and migration aids:** Root provides `Makefile`, `VIMTOKAK` transition guide, `colors/`, `gdb/` helpers, and `test/` fixtures.
* **Extended keyboard request (`#5598`):** Open issue (`2026-12-11`) requests `Super` and `Meta` modifier support in extended keyboard protocols.
* **Non-ASCII title request (`#5581`):** Open issue (`2026-11-20`) asks to allow non-ASCII characters inside the terminal title.
* **Governance policy debate (`#5584`):** Open issue (`2026-11-23`) requests an explicit AI/LLM contribution policy.
* **Why Sharbh supersedes it:** Shell-out `rc/` extensibility risks filename/command injection (`CVE-2026-48120`) and stays C++ terminal-only; **`apps/granth`** (`srx-editor`) delivers a pure-Rust rope engine across all six surfaces.

```mermaid
flowchart LR
    Cli["kak Client (TUI)"] --> Srv["kak Server (C++, Unlicense)"]
    Srv --> Sel["Selection-First Multi-Cursor Engine (src/)"]
    Srv --> RC["rc/ Scripts + libexec/ Shell-Outs"]
    Srv --> Bak["Autorestore Backup Handler"]
    CVE["GHSA-h99r-h8cp-vwcq (CVE-2026-48120 RCE)"] -. "Filename injection (<2026.05.21)" .-> Bak
    CVE -. "Hardening lesson" .-> Granth["Sharbh apps/granth (srx-editor)"]
```

---

## Release Notes and Feature Evolution

* **`v2026.05.21` (`2026-05-21`):** Security release patching `GHSA-h99r-h8cp-vwcq` (`CVE-2026-48120`, autorestore backup filename injection RCE).
* **`v2026.04.12` (`2026-04-12`):** Spring 2026 minor feature and fix release before the May security patch.
* **`v2025.06.03` (`2025-06-03`):** Annual 2025 release tag.
* **`v2024.05.18` (`2024-05-18`) and `v2024.05.09` (`2024-05-09`):** Prior stable release cluster.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `kakrc` and `rc/` runtime scripts configure options, hooks, and external integrations.
* **Keybindings:** Selection-first modal bindings documented in `VIMTOKAK` and `doc/` pages.
* **Color schemes:** Theme definitions live under `colors/`.
* **Trust scope:** Shell expansions in `rc/` hooks execute with user privileges; unescaped filenames caused `CVE-2026-48120` in autorestore backups.
* **Precedence order:** Runtime `rc/` scripts followed by user `kakrc` and buffer-local hook overrides.

---

## Developer Workflow Analysis

1. **Select then transform:** Highlight structural matches across a file with multiple cursors before applying one atomic edit.
2. **Compose with POSIX pipes:** Filter selections through external CLI tools via `rc/` commands and `libexec/`.
3. **Patch immediately past `2026.05.21`:** Never deploy `kakoune` versions `<2026.05.21` due to `CVE-2026-48120`.
4. **Replace shell-out hooks in Sharbh:** Move modal editing and buffer state to `apps/granth` (`srx-editor`) with pure-Rust rope storage and zero shell interpolation.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `11,201` stars, `791` forks, and `928` open issues on `mawww/kakoune` (`Unlicense`).
* **Advisory history:** `1` HIGH published GHSA (`GHSA-h99r-h8cp-vwcq` / `CVE-2026-48120`, `2026-05-21`).
* **Large-file edit latency and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-h99r-h8cp-vwcq` / `CVE-2026-48120` (HIGH, `2026-05-21`):** Critical RCE via autorestore backup filename injection affecting versions `<2026.05.21`; patched in `2026.05.21`.
* **Open issue `#5598` (`2026-12-11`):** Requests `Super` and `Meta` modifiers in extended keyboard protocols.
* **Open issue `#5584` (`2026-11-23`):** Requests explicit AI/LLM contribution policy.
* **Open issue `#5581` (`2026-11-20`):** Requests non-ASCII characters in terminal titles.
* **Shell-injection class:** Relying on shell-evaluated `rc/` hooks turns filenames and buffer metadata into injection vectors unless rigorously escaped.

---

## Architectural Trade-offs and Limitations

* **Shell-out fragility:** Delegating plugin logic to `%sh{...}` shell scripts trades embedded VM weight for injection risk (`CVE-2026-48120`).
* **C++ memory surface:** Native C++ core lacks Rust ownership guarantees across buffers and client sockets.
* **Terminal-only UI:** No desktop GUI, web `wasm32`, mobile, or structured diff/review canvas inside the core editor.
* **Extended-key gaps:** Modern `Super` and `Meta` protocol requests (`#5598`) remain open.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Unlicense`**, `11,201` stars, clean modal model. | **`CVE-2026-48120`** RCE (`<2026.05.21`). |
| Native multi-cursor + client-server design. | C++ shell-out hooks; TUI-only; `928` issues. |

| Opportunities | Threats |
| :--- | :--- |
| Selection-first grammar inspires Rust editors. | Helix and `apps/granth` ship pure-Rust cores. |
| `VIMTOKAK` eases modal migration onboarding. | Extended-key (`#5598`) and GUI expectations. |

* **Strategic takeaway:** Learn from **`kakoune`**'s selection-first grammar, reject shell-out hooks (`CVE-2026-48120`), and **`Supersede`** it with **`apps/granth`** (`srx-editor`).

---

## Competitive Positioning and TCO

| Dimension | kakoune (`v2026.05.21`) | micro (`v2.0.15`) | Sharbh `apps/granth` (`srx-editor`) |
| --- | --- | --- | --- |
| Primary license | **`Unlicense`** | **`MIT`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Supersede`** | First-party engine (`ADR-0056`) |
| Primary language | C++ | Go `1.19` | Pure Rust (rope + `wasm32`) |
| Extension model | Shell-out `rc/` scripts | `gopher-lua` plugins | Sandboxed `WASI 0.3` / `WIT` |
| Known 2026 CVEs | `1` HIGH (`CVE-2026-48120`) | `0` GitHub GHSAs | Zero shell-eval hooks |
| Pricing / cost | `$0` OSS | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` license cost, yet patching `CVE-2026-48120` and maintaining external LSP/plugin glue raise team support overhead.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates minimal modal editors while enforcing patch baselines (`>= 2026.05.21`).
* **Security engineer:** Audits shell-out filename injection (`CVE-2026-48120`) in developer editor plugins and backup hooks.
* **SRE / operator:** Uses lightweight client-server terminal editing over SSH hosts.
* **Developer:** Edits code rapidly with visible selection-first multi-cursor transforms.
* **Switching costs and lock-in:** Moderate — `kakrc` scripts and selection-first muscle memory tie power users to `kakoune`.

---

## STRIDE Threat Model

| Category | Risk in kakoune (`v2026.05.21`) | Mitigation in Sharbh (`srx-editor` / `apps/granth`) |
| :--- | :--- | :--- |
| **Spoofing** | Ambiguous terminal titles (`#5581`) or socket access | Typed IPC frames anchored in `srxd` |
| **Tampering** | Filename injection in autorestore (`CVE-2026-48120`) | Typed Rust APIs; zero shell interpolation |
| **Repudiation** | External `%sh{}` edits bypass undo provenance | Atomic `HolisticCheckpoint` history in `srx-store` |
| **Information Disclosure** | Unscoped backup files expose secrets on disk | Keep backups scoped and scrubbed (`K-INV-12`) |
| **Denial of Service** | Heavy external shell hooks block session loop | Pure-Rust rope ([10.1002/spe.4380251203](https://doi.org/10.1002/spe.4380251203)) |
| **Elevation of Privilege** | Arbitrary shell RCE (`GHSA-h99r-h8cp-vwcq`) | Sandbox extensions under `WASI 0.3` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Autorestore filename RCE (`CVE-2026-48120`) | Critical | Medium | Arbitrary user-privilege RCE | Security scanner / version check | Upgrade to `>= 2026.05.21` or use `granth` |
| Shell-hook quoting bug in `rc/` | High | Medium | Corrupted files or command exec | Fuzzing special filenames | Eliminate shell-eval hook model |
| Missing `Super`/`Meta` keys (`#5598`) | Low | High | Degraded shortcut ergonomics | Input protocol tests | Support full Kitty keyboard protocol |
| Non-ASCII title failure (`#5581`) | Low | Medium | Broken tab labeling | UTF-8 title test suite | Native UTF-8 strings in Rust |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Terminal-first engineers and Vim veterans seeking simpler, selection-first multi-cursor editing. |
| **Positioning & Messaging** | Minimalist modal editor replacing Vim's quirky grammar with orthogonal selections and Unix pipes. |
| **Distribution & Acquisition Channels** | OS package managers, `kakoune.org`, GitHub releases (`v2026.05.21`, `11,201` stars). |
| **Pricing, Packaging & Monetization** | Free public-domain `Unlicense` open source; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Organic power-user advocacy and `VIMTOKAK` migration guides. |
| **Ecosystem, Partnerships & Moats** | Clean conceptual influence over newer Rust modal editors (including Helix). |
| **Retention, Expansion & Risks** | Annual release pace, `928` open issues, `CVE-2026-48120`, and lack of GUI/ADE integration. |

### Sharbh Counter-GTM Playbook

* **Keep editing pure Rust:** Build **`apps/granth`** (`srx-editor`) on immutable ropes ([10.1002/spe.4380251203](https://doi.org/10.1002/spe.4380251203)) with zero C++ or shell-out hooks.
* **One engine across six surfaces:** Drive `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`, and `TV` from headless `apps/granth`.
* **Eliminate filename RCE by design:** Never pass buffer or backup paths through shell interpreters.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes kakoune Effective Today

* Clean **`Unlicense`** selection-first modal model (`11,201` stars), native multi-cursor editing, client-server sockets, and fast `2026.05.21` security response for `CVE-2026-48120`.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/granth`** (`libgranth_*` paired with `srx-editor`) under `Apache-2.0`, [ADR-0004](../../adr/0004-buffer.md), and [ADR-0056](../../adr/0056-apps.md).
* **Pure-Rust rope storage:** `srx-editor` uses immutable, logarithmic-edit rope buffers ([10.1002/spe.4380251203](https://doi.org/10.1002/spe.4380251203)) with `wasm32` compatibility.
* **Safe extensibility:** Replaces `%sh{}` shell hooks with typed Rust APIs and sandboxed `WASI 0.3` / `WIT` extensions.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Shell-evaluated backup and hook logic that produced `GHSA-h99r-h8cp-vwcq` (`CVE-2026-48120` RCE).
* C++ memory-safety exposure and terminal-only rendering limits.
* Open extended-keyboard (`#5598`) and non-ASCII title (`#5581`) friction.

---

## Primary Sources

* [mawww/kakoune Repository (`Unlicense`)](https://github.com/mawww/kakoune)
* [Kakoune Official Website](http://kakoune.org)
* [GHSA-h99r-h8cp-vwcq (`CVE-2026-48120`): Autorestore Backup Filename Injection RCE](https://github.com/mawww/kakoune/security/advisories/GHSA-h99r-h8cp-vwcq)
* [Issue `#5598`: `Super` and `Meta` extended keyboard request](https://github.com/mawww/kakoune/issues/5598)
* [Ropes: an Alternative to Strings (`doi:10.1002/spe.4380251203`)](https://doi.org/10.1002/spe.4380251203)

---

## Cross-References

* [micro Dossier](../micro/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0004: Buffer Architecture](../../adr/0004-buffer.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
