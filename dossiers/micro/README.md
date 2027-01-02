# micro

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Code Editor (`apps/granth`)
* **Source / Distribution:** [micro-editor/micro](https://github.com/micro-editor/micro) | [micro-editor.github.io](https://micro-editor.github.io) *(formerly `zyedidia/micro`)*
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`, `LICENSE-THIRD-PARTY`)
* **Language / Stack:** **Go `1.19`** terminal text editor (`cmd/`, `internal/`, `pkg/`, `runtime/`, `assets/`, `data/`, `tools/`, `micro-editor/tcell/v2`, `micro-editor/terminal`, `micro-editor/json5`, `yuin/gopher-lua`, `layeh.com/gopher-luar`, `zyedidia/clipper`, `creack/pty`, `sergi/go-diff`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **micro** (`micro-editor/micro`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `micro-editor/micro` | SPDX `MIT` | release `v2.0.15` | stars `30181` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Single-binary `micro` launcher invoked directly in shells and as `$EDITOR`. |
| **TUI** | Yes | Mouse-aware, standard-keybinding terminal text editor backed by `tcell/v2`. |
| **Desktop GUI** | None | No native desktop window shell. |
| **IDE** | Partial | Embedded terminal pane (`micro-editor/terminal`, `creack/pty`) plus Lua plugins. |
| **Web** | None | No browser target. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `30,181` stars, `1,439` forks, and `926` open issues on `micro-editor/micro` (formerly `zyedidia/micro`, pushed `2027-01-02`).
* **Verified releases:** `v2.0.15` (`2025-12-31`), `v2.0.15-rc1` (`2025-12-13`), `v2.0.14` (`2024-08-27`), and `v2.0.14-rc1` (`2024-08-19`), plus rolling `nightly`.
* **Packaging metadata:** Root includes `Makefile`, `snapcraft.yaml`, `LICENSE-THIRD-PARTY`, `cmd/`, `internal/`, `pkg/`, `runtime/`, `assets/`, `data/`, and `tools/`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Active pushes on `master` through `2027-01-02`.

---

## Core Concepts and Technical Mechanisms

* **Familiar non-modal ergonomics:** Targets users expecting `Ctrl+S`, `Ctrl+C`, `Ctrl+V`, mouse selection, and drag support inside terminals.
* **Custom terminal abstraction:** Forks `micro-editor/tcell/v2` (`v2.0.13`) and `micro-editor/terminal` with `creack/pty` for embedded terminal panes.
* **Lua plugin runtime:** Embeds `yuin/gopher-lua` (`v1.1.1`) and `layeh.com/gopher-luar` (`v1.0.11`) for runtime extensions.
* **JSON5 configuration parser:** Uses forked `micro-editor/json5` (`v1.0.1-micro`) to accept comments and trailing commas in settings.
* **Clipboard abstraction:** Uses `zyedidia/clipper` (`v0.1.1`) for cross-OS system clipboard integration.
* **Diff and glob helpers:** `go.mod` wires `sergi/go-diff` (`v1.1.0`), `zyedidia/glob`, `blang/semver`, and `dustin/go-humanize`.
* **Older Go toolchain floor:** `go.mod` still targets `go 1.19` alongside `golang.org/x/sys v0.30.0` and `golang.org/x/term v0.29.0`.
* **Multi-cursor paste gap (`#4345`):** Open issue (`2026-12-16`) reports multi-cursor paste friction with `Ctrl+Shift+V`.
* **Windows spellcheck CRLF bug (`#4342`):** Open issue (`2026-12-13`) breaks spellchecking past line 1 on Windows CRLF output from Aspell.
* **Rectangle selection gap (`#4337`):** Open issue (`2026-12-09`) requests rectangle (block) selection support.
* **Why Sharbh supersedes it:** `micro` ships a Go `1.19` terminal-only editor with Lua plugins and no `wasm32`, rope, or ADE integration; **`apps/granth`** (`srx-editor`) delivers headless pure-Rust editing across all six surfaces.

```mermaid
flowchart LR
    Term["micro-editor/tcell/v2 + terminal (creack/pty)"] --> Core["micro v2.0.15 (Go 1.19, MIT)"]
    Core --> Lua["gopher-lua + gopher-luar (runtime/)"]
    Core --> Cfg["micro-editor/json5 + clipper"]
    Core --> Diff["sergi/go-diff + zyedidia/glob"]
    Gaps["#4345 multi-cursor, #4342 CRLF, #4337 rect"] -. "Parity target" .-> Granth["Sharbh apps/granth (srx-editor)"]
```

---

## Release Notes and Feature Evolution

* **`v2.0.15` (`2025-12-31`):** Latest stable tag after a `16`-month gap from `v2.0.14`, continuing steady maintenance (`pushed_at: 2027-01-02`).
* **`v2.0.15-rc1` (`2025-12-13`):** Release candidate validating the `v2.0.15` cycle.
* **`v2.0.14` (`2024-08-27`) and `v2.0.14-rc1` (`2024-08-19`):** Previous stable release line.
* **`nightly`:** Rolling prerelease channel maintained alongside tagged builds.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration format:** JSON5 settings parsed via `micro-editor/json5` allowing comments and relaxed syntax.
* **Runtime assets:** Bundled syntax files, color schemes, and default Lua plugins live under `runtime/`, `assets/`, and `data/`.
* **Keybindings:** Familiar desktop-style bindings (`Ctrl+S`, `Ctrl+Q`, `Ctrl+C`, `Ctrl+V`) rather than Vim modal chords.
* **Trust scope:** `gopher-lua` plugins execute with user privileges inside the editor process; no sandbox isolates untrusted plugins.
* **Precedence order:** Default runtime config overridden by user JSON5 settings and per-filetype rules.

---

## Developer Workflow Analysis

1. **Drop-in `$EDITOR` replacement:** Edit config files over SSH immediately with familiar desktop shortcuts and mouse support.
2. **Extend via Lua:** Add syntax helpers, linters, or commands inside `gopher-lua` scripts.
3. **Track multi-cursor and Windows gaps:** Watch `#4345` (`Ctrl+Shift+V` paste), `#4342` (Aspell CRLF), and `#4337` (rectangle selection).
4. **Upgrade to `apps/granth`:** Use Sharbh's pure-Rust `srx-editor` for rope performance, `WASI 0.3` plugins, and unified GUI/TUI/Web surfaces.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `30,181` stars, `1,439` forks, and `926` open issues on `micro-editor/micro` (`MIT`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Large-file edit latency and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Clean advisory record backed by `LICENSE-THIRD-PARTY` attribution.
* **Open issue `#4345` (`2026-12-16`):** Multi-cursor paste behavior with `Ctrl+Shift+V` needs fixes.
* **Open issue `#4342` (`2026-12-13`):** Spellchecking fails past line 1 on Windows due to CRLF output from Aspell.
* **Open issue `#4337` (`2026-12-09`):** Missing rectangle (block) selection feature.
* **Unsandboxed Lua plugins:** `yuin/gopher-lua` plugins run in-process without capability limits.

---

## Architectural Trade-offs and Limitations

* **Go `1.19` baseline:** Stays compatible with older toolchains while pinning legacy dependencies (`testify v1.4.0`, `yaml.v2 v2.2.8`).
* **Slow stable cadence:** `16` months between `v2.0.14` (`2024-08-27`) and `v2.0.15` (`2025-12-31`).
* **No ADE/LSP core:** Built as a lightweight file editor rather than an agentic multi-surface workspace.
* **Forked dependencies:** Maintains forks of `tcell/v2`, `json5`, and `go-shellquote` (`replace` directives in `go.mod`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `30,181` stars, zero modal barrier. | `go 1.19`, `16`-month tag gap, `926` issues. |
| Single binary; `tcell/v2`, Lua, `creack/pty`. | TUI-only; `#4345`/`#4342`/`#4337` gaps. |

| Opportunities | Threats |
| :--- | :--- |
| Strong onboarding model for `granth` defaults. | Pure-Rust editors (`helix`, `apps/granth`). |
| Embedded terminal via `micro-editor/terminal`. | Unsandboxed `gopher-lua` plugin risk. |

* **Strategic takeaway:** Emulate **`micro`**'s zero-learning-curve defaults inside **`apps/granth`** (`srx-editor`), and **`Supersede`** its Go `1.19` TUI-only design.

---

## Competitive Positioning and TCO

| Dimension | micro (`v2.0.15`) | kakoune (`v2026.05.21`) | Sharbh `apps/granth` (`srx-editor`) |
| --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Unlicense`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Supersede`** | First-party engine (`ADR-0056`) |
| Primary language | Go `1.19` | C++ | Pure Rust (rope + `wasm32`) |
| Keybinding style | Desktop-standard | Selection-first modal | Configurable (modal + standard) |
| Extension model | `gopher-lua` (in-process) | Shell-out `rc/` scripts | Sandboxed `WASI 0.3` / `WIT` |
| Pricing / cost | `$0` OSS | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` license cost and minimal training cost, yet missing native IDE, LSP, and agent workflows push teams toward a full ADE.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Recommends an approachable `$EDITOR` default for teammates who dislike Vim chords.
* **Security engineer:** Reviews unsandboxed `gopher-lua` plugins and `go.mod` dependency freshness (`go 1.19`).
* **SRE / operator:** Edits remote YAML/TOML configs cleanly over SSH with mouse and clipboard support.
* **Developer:** Expects reliable multi-cursor paste (`#4345`), rectangle selection (`#4337`), and cross-OS CRLF handling (`#4342`).
* **Switching costs and lock-in:** Low — standard shortcuts and JSON5 settings make switching to `apps/granth` effortless.

---

## STRIDE Threat Model

| Category | Risk in micro (`v2.0.15`) | Mitigation in Sharbh (`srx-editor` / `apps/granth`) |
| :--- | :--- | :--- |
| **Spoofing** | Forked `tcell`/`go-shellquote` supply-chain drift | Enforce `deny.toml` + `allow-git = []` |
| **Tampering** | Unsandboxed `gopher-lua` plugin modifies files | Gate plugins with `WASI 0.3` capabilities |
| **Repudiation** | Local edits lack workspace checkpoint receipts | Record `HolisticCheckpoint` history in `srx-store` |
| **Information Disclosure** | Clipboard helper (`clipper`) leaks secrets | Scrub sensitive copies via `K-INV-12` |
| **Denial of Service** | Unbounded line/CRLF edge cases (`#4342`) | Immutable rope buffers ([10.1002/spe.4380251203](https://doi.org/10.1002/spe.4380251203)) |
| **Elevation of Privilege** | Embedded `creack/pty` pane shares editor process | Isolate PTYs inside `apps/shankh` (`srx-pty`) |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Multi-cursor paste mismatch (`#4345`) | Low | Medium | Corrupted edits across cursors | Multi-cursor unit tests | Atomic undo + rope transaction |
| Windows CRLF spellcheck break (`#4342`) | Low | High | Broken Windows editing UX | Cross-OS CI matrix | Normalize line endings cleanly |
| Malicious Lua plugin | High | Low | Full user-privilege code exec | Plugin review | Replace with `WASI 0.3` sandbox |
| Legacy `go 1.19` dep CVEs | Medium | Medium | Outdated runtime surface | Dependency scanner | Migrate to active Rust crates |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Developers, sysadmins, and students wanting a modern `nano` replacement with desktop keys. |
| **Positioning & Messaging** | Zero-dependency single-binary terminal editor that feels familiar on the very first launch. |
| **Distribution & Acquisition Channels** | Homebrew, `snapcraft.yaml`, OS packages, `micro-editor.github.io`, and GitHub (`30,181` stars). |
| **Pricing, Packaging & Monetization** | Free `MIT` open source; `$0` per seat with zero commercial tier. |
| **Sales Motion & Adoption Loop** | Strong word-of-mouth as the approachable SSH editor for teams outside Vim/Emacs culture. |
| **Ecosystem, Partnerships & Moats** | `30,181` stars, built-in `tcell/v2` mouse UX, and easy `gopher-lua` plugin ecosystem. |
| **Retention, Expansion & Risks** | Slow `16`-month stable release cycle, `926` open issues, and absence of native IDE/AI workflows. |

### Sharbh Counter-GTM Playbook

* **Offer zero-friction defaults:** Match `micro`'s familiar shortcut accessibility inside **`apps/granth`** alongside optional modal bindings.
* **Fix missing editing primitives:** Build rectangle selection (`#4337`), reliable multi-cursor paste (`#4345`), and CRLF-safe parsing into `srx-editor` from day one.
* **Sandbox every extension:** Replace in-process `gopher-lua` scripts with `WASI 0.3` / `WIT` capability isolation.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes micro Effective Today

* Approachable **`MIT`** single-binary editor (`30,181` stars, `0` GitHub GHSAs) combining familiar desktop shortcuts, mouse support, `json5` settings, and `gopher-lua` plugins.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/granth`** (`libgranth_*` paired with `srx-editor`) under `Apache-2.0`, [ADR-0004](../../adr/0004-buffer.md), and [ADR-0056](../../adr/0056-apps.md).
* **Multi-surface pure-Rust rope:** One headless `srx-editor` engine powers `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`, and `TV` with logarithmic-edit ropes ([10.1002/spe.4380251203](https://doi.org/10.1002/spe.4380251203)).
* **Strict process separation:** Keeps terminal PTYs inside `apps/shankh` (`srx-pty`) instead of embedding `creack/pty` inside the editor.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `go 1.19` baseline with forked `tcell/v2`, `json5`, and `go-shellquote` replace directives.
* Unsandboxed in-process `gopher-lua` extensions.
* Open CRLF spellcheck (`#4342`), multi-cursor paste (`#4345`), and missing rectangle selection (`#4337`) defects.

---

## Primary Sources

* [micro-editor/micro Repository (`MIT`, formerly `zyedidia/micro`)](https://github.com/micro-editor/micro)
* [micro Official Website](https://micro-editor.github.io)
* [Issue `#4345`: Multi cursor paste with `Ctrl+Shift+V`](https://github.com/micro-editor/micro/issues/4345)
* [Issue `#4342`: Windows CRLF spellcheck bug](https://github.com/micro-editor/micro/issues/4342)
* [Issue `#4337`: Rectangle selection](https://github.com/micro-editor/micro/issues/4337)
* [Ropes: an Alternative to Strings (`doi:10.1002/spe.4380251203`)](https://doi.org/10.1002/spe.4380251203)

---

## Cross-References

* [kakoune Dossier](../kakoune/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0004: Buffer Architecture](../../adr/0004-buffer.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
