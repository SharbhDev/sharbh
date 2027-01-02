# d2

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Host Apps — Doc & Diagram Preview (`apps/chitr`)
* **Source / Distribution:** [d2lang/d2](https://github.com/d2lang/d2) | [d2lang.com](https://d2lang.com) *(formerly `terrastruct/d2`)*
* **Access & License:** Weak copyleft, **`MPL-2.0`** (`LICENSE.txt`, `THIRD_PARTY_NOTICES.txt`)
* **Language / Stack:** **Go `1.27.5`** diagram scripting language (`d2ast`, `d2compiler`, `d2exporter`, `d2format`, `d2graph`, `d2ir`, `d2js`, `d2layouts`, `d2lib`, `d2lint`, `d2lsp`, `d2oracle`, `d2parser`, `d2renderers`, `d2target`, `d2themes`, `modelcontextprotocol/go-sdk`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **d2** (`d2lang/d2`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `d2lang/d2` | SPDX `MPL-2.0` | release `v0.12.2` | stars `26340` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Primary `d2` compiler CLI (`main.go`, `pflag`, `fsnotify` watch mode). |
| **TUI** | None | No terminal diagram UI. |
| **Desktop GUI** | None | Renders SVG/PDF/PNG outputs for external viewers or browsers. |
| **IDE** | Yes | Ships `d2lsp` language server plus `.claude-plugin` and `skills/`. |
| **Web** | Partial | Exports SVG/HTML targets and embeds JS runtime components (`d2js`). |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `26,340` stars, `831` forks, and `237` open issues on `d2lang/d2` (formerly `terrastruct/d2`, pushed `2027-01-02`).
* **Verified releases:** `v0.12.2` (`2026-12-31`), `v0.12.1` (`2026-12-26`), `v0.12.0` (`2026-12-19`), `v0.11.0` (`2026-12-09`), and `v0.10.1` (`2026-11-30`).
* **Agent/MCP integration:** Root includes `github.com/modelcontextprotocol/go-sdk v1.9.1`, `.claude-plugin/`, `skills/`, and `server.json`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Copyleft `MPL-2.0` mandates **`Disqualified`** independently of advisory count.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `MPL-2.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **Full compiler pipeline:** Separates `d2ast`, `d2parser`, `d2compiler`, `d2ir`, `d2graph`, `d2format`, and `d2oracle` Go packages.
* **Layout and rendering engines:** Modularizes `d2layouts`, `d2renderers`, `d2target`, `d2themes`, `d2exporter`, and `d2js`.
* **Built-in LSP and linter:** Ships `d2lsp` and `d2lint` alongside `d2lib` for programmatic embedding.
* **Go `1.27.5` ecosystem deps:** `go.mod` wires `goldmark/v2`, `chroma/v2`, `go-pdf/fpdf`, `d2lang/mathjax-go`, `d2lang/rough-go`, `goquery`, `coder/websocket`, and `go-text/typesetting`.
* **MCP and agent packaging:** Includes `github.com/modelcontextprotocol/go-sdk v1.9.1`, `server.json`, `.claude-plugin/`, and `skills/`.
* **Tala layout slowness (`#3617`):** Open issue (`2027-01-01`) reports Tala is `55x` slower than ELK on tested diagrams.
* **Glob expansion limit (`#3599`):** Open issue (`2026-12-28`) asks why `v0.12.1` fails with `"glob expansion exceeds limit of 65536 work units"`.
* **Strict compiler request (`#3534`):** Open issue (`2026-12-24`) requests opt-in strict mode reporting undeclared shapes.
* **Theme override request (`#3253`):** Open issue (`2026-12-07`) asks to expose `theme-overrides` via CLI flag and env var.
* **Why Sharbh disqualifies it:** `MPL-2.0` prohibits linking `d2` into Sharbh's `Apache-2.0` core; **`apps/chitr`** delivers clean-room Rust diagram rendering without Go/MPL baggage.

```mermaid
flowchart LR
    Src["D2 Source + d2lsp / MCP (server.json)"] --> Comp["d2parser -> d2ast -> d2compiler -> d2ir"]
    Comp --> Lay["d2layouts (ELK / Tala #3617) + d2themes"]
    Lay --> Out["d2renderers (SVG, PDF, PNG, d2js)"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (MPL-2.0)" .-> Comp
```

---

## Release Notes and Feature Evolution

* **`v0.12.2` (`2026-12-31`) and `v0.12.1` (`2026-12-26`):** Rapid late-December patch releases (`#3599` tracks `v0.12.1` glob limit).
* **`v0.12.0` (`2026-12-19`), `v0.11.0` (`2026-12-09`), `v0.10.1` (`2026-11-30`):** High-velocity monthly/weekly releases across late 2026.

---

## Application Settings, Keybindings, and Configuration Schema

* **CLI flags and hooks:** Driven by `pflag`, `Makefile`, `.pre-commit-hooks.yaml`, and `server.json`.
* **Theme customization:** Users request CLI/env `theme-overrides` (`#3253`) to avoid mutating diagram sources per theme.
* **Compliance files:** Root includes `LICENSE.txt`, `THIRD_PARTY_NOTICES.txt`, and `CODE_OF_CONDUCT.md`.
* **Trust scope:** Compiler parses untrusted diagram scripts, globs (capped at `65,536` work units in `#3599`), and MCP tool inputs via `modelcontextprotocol/go-sdk`.
* **Keybindings:** Managed externally by IDE extensions connecting to `d2lsp`.

---

## Developer Workflow Analysis

1. **Block `MPL-2.0` embedding:** Keep `d2` code and Go packages out of Sharbh's `Apache-2.0` core.
2. **Study compiler-grade diagram ergonomics:** Observe how `d2ast`, `d2ir`, `d2lint`, `d2lsp`, and strict-mode requests (`#3534`) improve reliability.
3. **Cap layout and glob work budgets:** Follow `d2`'s bounded glob expansion concept (`#3599`) inside **`apps/chitr`** to prevent DoS.
4. **Support runtime theme overrides:** Apply light/dark palettes from `brand/tokens.toml` without modifying diagram source (`#3253`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `26,340` stars, `831` forks, and `237` open issues on `d2lang/d2` (`MPL-2.0`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Layout benchmark claim:** Open issue `#3617` (`2027-01-01`) reports Tala `55x` slower than ELK; independent Sharbh verification is `Unmeasured`.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Copyleft `MPL-2.0` still mandates **`Disqualified`** status.
* **Open issue `#3617` (`2027-01-01`):** Tala layout engine reported `55x` slower than ELK.
* **Open issue `#3599` (`2026-12-28`):** Glob expansion hits `65,536` work-unit cap in `v0.12.1`.
* **Open issues `#3534` and `#3253`:** Missing opt-in strict mode for undeclared shapes and CLI/env `theme-overrides`.

---

## Architectural Trade-offs and Limitations

* **Copyleft license:** `MPL-2.0` blocks clean linking inside `Apache-2.0` core crates.
* **Go + JS runtime:** Requires Go `1.27.5` plus embedded JS layout dependencies (`d2js`) instead of pure-Rust `wasm32`.
* **Layout engine performance variance:** Wide spread between ELK and Tala runtimes (`#3617`).
* **Silent undeclared shapes:** Lack of strict compiler mode (`#3534`) hides typos in text-to-diagram files.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `26,340` stars; full `d2ast`/`d2ir`/`d2lsp`. | **`MPL-2.0`** excluded from Sharbh allowlist. |
| Fast releases (`v0.12.2`); MCP `go-sdk` built in. | Tala `55x` slower (`#3617`); glob cap (`#3599`). |

| Opportunities | Threats |
| :--- | :--- |
| Early `.claude-plugin` + `skills/` adoption. | `excalidraw` (`138k` stars) & Mermaid ubiquity. |
| Text-to-diagram fits Git-tracked RFCs. | Pure-Rust diagram renderers (`apps/chitr`). |

* **Strategic takeaway:** Keep **`d2`** strictly **`Disqualified`** under `MPL-2.0`, and adopt its bounded-work, LSP-friendly text-to-diagram principles inside **`apps/chitr`**.

---

## Competitive Positioning and TCO

| Dimension | d2 (`v0.12.2`) | excalidraw (`v0.18.1`) | Sharbh `apps/chitr` (`srx-editor` + `srx-webview`) |
| --- | --- | --- | --- |
| Primary license | **`MPL-2.0`** | **`MIT`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Supersede`** | Host engine (`ADR-0056`) |
| Primary stack | Go `1.27.5` + `d2js` | TypeScript / React | Pure Rust (`Track A` + `wasm32`) |
| Diagram paradigm | Text-to-diagram + LSP/MCP | Interactive whiteboard | Unified doc + diagram plate preview |
| Recent security | `0` GitHub GHSAs | `3` XSS CVEs (2023–2026) | `AirgapLocal` sandboxed preview |
| Pricing / cost | `$0` OSS (`MPL-2.0`) | `$0` OSS + Excalidraw+ | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS CLI, yet `MPL-2.0` legal review and commercial Tala licensing friction increase enterprise TCO.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Generates reproducible architecture diagrams from Git-tracked text in CI pipelines.
* **Security engineer:** Reviews `MPL-2.0` boundary rules, glob DoS caps (`#3599`), and MCP server exposure (`server.json`).
* **SRE / operator:** Tracks compiler latency (`#3617`) and watches live diagram changes via `fsnotify`.
* **Developer:** Authors text diagrams with `d2lsp` diagnostics and strict shape checks (`#3534`).
* **Switching costs and lock-in:** Moderate — D2 syntax and `d2themes` scripts require conversion to move to Mermaid or `apps/chitr`.

---

## STRIDE Threat Model

| Category | Risk in d2 (`v0.12.2`) | Mitigation in Sharbh (`apps/chitr` / `srx-webview`) |
| :--- | :--- | :--- |
| **Spoofing** | Unauthenticated MCP server invocation | Gate MCP calls via `Cedar` in `srxd` |
| **Tampering** | Typo silently creates phantom shape (`#3534`) | Enable strict declaration checking in preview |
| **Repudiation** | Ad-hoc rendered SVGs detached from source | Track source + plate hashes in Git |
| **Information Disclosure** | SVG embeds or external assets fetch network data | Render under `AirgapLocal` (`ssrf.rs`) |
| **Denial of Service** | Glob blowup (`#3599`) or slow Tala layout (`#3617`) | Enforce strict work-unit and timeout budgets |
| **Elevation of Privilege** | `MPL-2.0` license violation in core crate | Enforce `deny.toml` + `ratchet check` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Tala layout `55x` slowdown (`#3617`) | Low | Medium | Stalled CI or preview render | Latency budget watchdog | Fall back to fast deterministic layout |
| Glob expansion limit hit (`#3599`) | Low | Medium | Failed diagram compile | Work-unit counter | Keep bounded cap with clear diagnostic |
| Undeclared shape typo (`#3534`) | Low | High | Misleading architecture diagram | Strict lint pass | Emit warning/error on unknown IDs |
| `MPL-2.0` contamination | Critical | Low | Repository license breach | `ratchet check` | Block import; clean-room implementation |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Software architects, technical writers, and developers building version-controlled diagrams. |
| **Positioning & Messaging** | Modern diagram scripting language turning clean text into polished architecture diagrams. |
| **Distribution & Acquisition Channels** | `d2lang.com`, `install.sh`, Homebrew, `.claude-plugin`, `server.json`, and GitHub (`26,340` stars). |
| **Pricing, Packaging & Monetization** | Free `MPL-2.0` CLI (`$0`) paired with commercial layout/licensing offerings. |
| **Sales Motion & Adoption Loop** | Side-by-side visual comparisons against Mermaid and PlantUML driving developer adoption. |
| **Ecosystem, Partnerships & Moats** | `d2lsp`, `d2lint`, `modelcontextprotocol/go-sdk`, and rapid weekly release pace (`v0.12.2`). |
| **Retention, Expansion & Risks** | `MPL-2.0` friction, Tala speed complaints (`#3617`), and dominant Mermaid GitHub rendering. |

### Sharbh Counter-GTM Playbook

* **Deliver `Apache-2.0` text-to-diagram preview:** Ship **`apps/chitr`** (`srx-editor::markdown` + `srx-webview`) with zero `MPL-2.0` obligations.
* **Theme from tokens, not edits:** Apply `brand/tokens.toml` palettes dynamically without rewriting diagram sources (`#3253`).
* **Enforce strict mode + bounded layout:** Catch typos early (`#3534`) and bound expansion work cleanly (`#3599`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes d2 Effective Today

* High-craft **`MPL-2.0`** diagram compiler (`26,340` stars, `0` GHSAs, `v0.12.2` cadence) with modular `d2ast`/`d2ir`/`d2lsp`/`d2lint` stages and built-in MCP (`server.json`).

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `d2` due to `MPL-2.0` copyleft; it ships zero `d2` code or Go dependencies.
* **Dedicated Host engine:** Sharbh builds **`apps/chitr`** (`libchitr_*` across `srx-editor::markdown` and `srx-webview`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Token-driven & sandboxed:** Applies runtime theme overrides (`brand/tokens.toml`), bounded layout budgets, and `AirgapLocal` isolation.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `MPL-2.0` copyleft obligations and Go `1.27.5` + `d2js` dependency stack.
* Severe layout latency disparity (`#3617`, Tala `55x` slower than ELK).
* Missing strict shape checking (`#3534`) and CLI/env theme override controls (`#3253`).

---

## Primary Sources

* [d2lang/d2 Repository (`MPL-2.0`, formerly `terrastruct/d2`)](https://github.com/d2lang/d2)
* [D2 Official Website](https://d2lang.com)
* [Issue `#3617`: Tala `55x` slower than ELK](https://github.com/d2lang/d2/issues/3617)
* [Issue `#3599`: Glob expansion `65536` work-unit limit](https://github.com/d2lang/d2/issues/3599)
* [Issue `#3534`: Strict mode for undeclared shapes](https://github.com/d2lang/d2/issues/3534)
* [Issue `#3253`: CLI/env `theme-overrides`](https://github.com/d2lang/d2/issues/3253)

---

## Cross-References

* [excalidraw Dossier](../excalidraw/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
