# difftastic

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — Diff & Review (`apps/bhedh`)
* **Source / Distribution:** [Wilfred/difftastic](https://github.com/Wilfred/difftastic) | [difftastic.wilfred.me.uk](https://difftastic.wilfred.me.uk/)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2021"`, `rust-version = "1.85.0"`, `Cargo.toml` version `0.73.0`) tree-sitter structural diff (`src/`, `vendored_parsers/`, `build.rs`, `difft.1`, `AI_POLICY.md`, `CITATION.cff`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **difftastic** (`Wilfred/difftastic`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `Wilfred/difftastic` | SPDX `MIT` | release `0.72.0` | stars `26444` | pushed `2026-12-28` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Primary `difft` binary invoked directly or as `GIT_EXTERNAL_DIFF`, plus `--display json`. |
| **TUI** | Partial | Outputs colorized inline and side-by-side terminal diffs (`side_by_side.rs`). |
| **Desktop GUI** | None | No native GUI viewer. |
| **IDE** | None | No first-party IDE extension. |
| **Web** | None | Documentation site only (`homepage/`). |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `26,444` stars, `578` forks, and `302` open issues on `Wilfred/difftastic` (pushed `2026-12-28`).
* **Verified releases:** `0.72.0` (`2026-10-29`), `0.71.0` (`2026-09-18`), `0.70.0` (`2026-08-07`), `0.69.0` (`2026-04-30`), and `0.68.0` (`2026-03-16`).
* **Manifest & policy files:** `Cargo.toml` targets `0.73.0` (`edition = "2021"`, `rust-version = "1.85.0"`); root includes `AI_POLICY.md`, `CITATION.cff`, `AGENTS.md`, `CLAUDE.md`, `clippy.toml`, and `justfile`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Active panic/OOB bugs tracked directly in GitHub issues (`#1133`, `#1123`).

---

## Core Concepts and Technical Mechanisms

* **Syntax-aware AST diffing:** Compares `tree-sitter` syntax trees instead of raw text lines, ignoring pure whitespace or formatting churn.
* **Vendored C parser set:** `vendored_parsers/` bundles C grammar sources (`*-src/**/*.c`, `*.h`) and highlight queries (`highlights/*.scm`) compiled via `build.rs`.
* **Rust toolchain floor:** `Cargo.toml` pins `edition = "2021"` and `rust-version = "1.85.0"` to match Debian stable packaging.
* **Structured JSON output:** `--display json` exports structural diff hunks for downstream review tools and scripts.
* **Side-by-side renderer:** `side_by_side.rs` formats aligned two-column terminal comparisons with syntax highlights.
* **Repository governance files:** Includes `AI_POLICY.md`, `CITATION.cff`, `AGENTS.md`, `CLAUDE.md`, `difft.1.md`, and `.typos.toml`.
* **Containerfile OOB panic (`#1133`):** Open issue (`2026-12-21`) reports diffing `Containerfiles` in directories can trigger an index OOB in `side_by_side.rs`.
* **JSON display panic (`#1123`):** Open issue (`2026-12-08`) reports `--display json` panics with `"Hunk lines should be present in matched lines"` on a 3-line file in `0.72.0`.
* **Missing language grammars (`#1132`, `#1122`):** Open requests ask for Odin (`#1132`) and `.vue` (`#1122`) parser support.
* **Multi-line test fixtures:** Ships `demo_files/`, `sample_files/`, `manual/`, `tests/`, and `translation/` suites.
* **Why Sharbh supersedes it:** `difftastic` is a read-only CLI printer with vendored C parsers and open panics (`#1133`, `#1123`); **`apps/bhedh`** (`srx-editor::diff`) provides interactive, rope-backed review across six surfaces.

```mermaid
flowchart LR
    Git["Git / Files (GIT_EXTERNAL_DIFF)"] --> Parse["vendored_parsers/ + build.rs (tree-sitter)"]
    Parse --> Diff["difftastic 0.72.0 / 0.73.0 (Rust MIT)"]
    Diff --> SBS["side_by_side.rs (#1133 OOB)"]
    Diff --> JSON["--display json (#1123 panic)"]
    SBS -. "Hardening lesson" .-> Bhedh["Sharbh apps/bhedh (srx-editor::diff)"]
```

---

## Release Notes and Feature Evolution

* **`0.72.0` (`2026-10-29`):** Latest tagged release; `Cargo.toml` on `master` advances to `0.73.0` (`pushed_at: 2026-12-28`).
* **`0.71.0` (`2026-09-18`) and `0.70.0` (`2026-08-07`):** Active monthly-to-bimonthly cadence throughout 2026.
* **`0.69.0` (`2026-04-30`) and `0.68.0` (`2026-03-16`):** Earlier 2026 releases refining grammar coverage and display modes.

---

## Application Settings, Keybindings, and Configuration Schema

* **CLI and env interface:** Driven via `difft` flags (such as `--display json`), `GIT_EXTERNAL_DIFF`, and `difft.1` manual options.
* **Build inputs:** `build.rs` compiles `vendored_parsers/*-src/**/*.c` directly into the binary.
* **Trust scope:** Untrusted files are parsed by native C `tree-sitter` grammars inside the `difft` process; panics occur on edge-case inputs (`#1133`, `#1123`).
* **Keybindings:** Non-interactive printer (no built-in pager or interactive staging keymap).

---

## Developer Workflow Analysis

1. **Invoke as a read-only AST viewer:** Run `difft` during code review to spot semantic changes hidden by reformatting.
2. **Guard `--display json` callers:** Handle non-zero exits on edge-case short files (`#1123`) until patched past `0.72.0`.
3. **Avoid panics on malformed indices:** Enforce checked bounds inside `srx-editor::diff` to prevent `#1133`-style OOB crashes.
4. **Integrate interactive review in Sharbh:** Pair **`apps/bhedh`** (`srx-editor::diff`) with `srx-vcs` worktrees and `HolisticCheckpoint` rewinds.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `26,444` stars, `578` forks, and `302` open issues on `Wilfred/difftastic` (`MIT`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **AST diff graph latency and memory ceiling:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Clean advisory record, though C grammar parsing shares process memory.
* **Open issue `#1133` (`2026-12-21`):** Directory diff of `Containerfiles` triggers an index out-of-bounds panic in `side_by_side.rs`.
* **Open issue `#1123` (`2026-12-08`):** `--display json` panics on a 3-line file in `0.72.0` (`"Hunk lines should be present in matched lines"`).
* **Open requests `#1132` and `#1122`:** Missing grammar support for Odin and `.vue`.

---

## Architectural Trade-offs and Limitations

* **Vendored C grammar bloat:** Shipping raw C sources in `vendored_parsers/` expands compile times and native parser attack surface.
* **Print-only scope:** Cannot interactively accept/reject hunks, resolve 3-way merges, or drive GUI review panes.
* **Panic-on-edge-case logic:** Both `side_by_side.rs` (`#1133`) and `--display json` (`#1123`) panic rather than returning typed fallback errors.
* **Graph search limits:** Syntax diffing inherently trades speed for accuracy on large generated files compared with Myers/histogram line diffs.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `26,444` stars, `0` GHSAs. | Print-only CLI; no interactive merge UI. |
| Best-in-class tree-sitter AST diff UX. | Open panics (`#1133`, `#1123`); vendored C. |

| Opportunities | Threats |
| :--- | :--- |
| `--display json` inspires structured diff APIs. | Integrated ADE review panes (`apps/bhedh`). |
| `AI_POLICY.md` + `CITATION.cff` build trust. | Heavy vendored-parser maintenance burden. |

* **Strategic takeaway:** Emulate **`difftastic`**'s structural AST clarity inside **`apps/bhedh`** (`srx-editor::diff`) while eliminating panics, C bloat, and print-only limits.

---

## Competitive Positioning and TCO

| Dimension | difftastic (`0.72.0`) | meld (`3.99.0`) | Sharbh `apps/bhedh` (`srx-editor::diff`) |
| --- | --- | --- | --- |
| Primary license | **`MIT`** | **`GPL-2.0-or-later`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Disqualified`** | First-party engine (`ADR-0056`) |
| Primary language | Rust + vendored C | Python + GTK4 | Pure Rust (`ropey` + `ADR-0004`) |
| Interaction model | Read-only CLI + JSON | Desktop 2/3-way merge GUI | Interactive 6-surface review + diff |
| Known defects | `#1133` OOB, `#1123` panic | GitLab-only tracker | Checked Rust fallbacks; zero panics |
| Pricing / cost | `$0` OSS | `$0` OSS (`GPL-2.0-or-later`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS binary, yet adding interactive staging, PR comments, or agent-patch approval requires separate review tools.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Reviews Terraform, YAML, and Rust diffs cleanly without formatting noise.
* **Security engineer:** Audits native C `vendored_parsers/` exposure when diffing untrusted PR inputs.
* **SRE / operator:** Uses `--display json` or CLI output in automated drift pipelines (guarding `#1123`).
* **Developer:** Inspects structural code edits directly inside `git diff` and ADE review panels.
* **Switching costs and lock-in:** Very low — stateless CLI wrapper over standard files and Git diffs.

---

## STRIDE Threat Model

| Category | Risk in difftastic (`0.72.0`) | Mitigation in Sharbh (`apps/bhedh` / `srx-editor::diff`) |
| :--- | :--- | :--- |
| **Spoofing** | Spoofed filenames confuse terminal output | Sanitize escapes (`vt_core`) in diff display |
| **Tampering** | Malformed input triggers C parser bugs | Bound grammar execution; avoid vendored C forks |
| **Repudiation** | CLI print leaves no approval receipt | Tie accepted hunks to `HolisticCheckpoint` |
| **Information Disclosure** | Diff prints secrets to stdout or JSON | Run `K-INV-12` `LinearSecretMatcher` before display |
| **Denial of Service** | OOB (`#1133`) or JSON panic (`#1123`) | Return typed `Result` and fall back to line diff |
| **Elevation of Privilege** | Memory bug in native C grammar parser | Sandbox untrusted parsing outside `srxd` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `side_by_side.rs` index OOB (`#1133`) | Medium | Medium | Aborted diff command | Fuzz / directory tests | Checked indexing + line-diff fallback |
| `--display json` panic (`#1123`) | Medium | High | Broken JSON automation | Short-file unit tests | Typed error return; zero `unwrap()` |
| Missing grammar (Odin, `.vue`) | Low | Medium | Plain text fallback only | Extension coverage list | Modular `tree-sitter` registry |
| C grammar memory fault | High | Low | Process crash on hostile PR | ASan / fuzz CI | Worker isolation + timeout |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Developers frustrated by noisy line-based `git diff` output on refactored code. |
| **Positioning & Messaging** | Structural diff tool that understands syntax trees across dozens of languages. |
| **Distribution & Acquisition Channels** | Homebrew, Cargo, OS repos, `difftastic.wilfred.me.uk`, and GitHub (`26,444` stars). |
| **Pricing, Packaging & Monetization** | Free `MIT` open source; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Viral screenshot demos of red/green structural diffs on Hacker News and GitHub. |
| **Ecosystem, Partnerships & Moats** | `26,444` stars, `tree-sitter` breadth, `delta` comparisons, and clean CLI ergonomics. |
| **Retention, Expansion & Risks** | Print-only ceiling, vendored-parser build cost, and open panics (`#1133`, `#1123`). |

### Sharbh Counter-GTM Playbook

* **Make structural diff interactive:** Ship **`apps/bhedh`** (`srx-editor::diff`) for side-by-side editing, hunk staging, and agent critique inside every pane.
* **Never panic on edge cases:** Guarantee typed fallbacks to line diffs so short files (`#1123`) and Containerfiles (`#1133`) never abort review.
* **Couple with `srx-vcs`:** Link every diff directly to `HolisticCheckpoint` rollback receipts.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes difftastic Effective Today

* High-signal **`MIT`** structural AST diff (`26,444` stars, `0` GHSAs) with `tree-sitter` awareness, `--display json`, `AI_POLICY.md`, and Debian-friendly `rust-version = "1.85.0"`.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/bhedh`** (`libbhedh_*` backed by `srx-editor::diff`) under `Apache-2.0`, [ADR-0004](../../adr/0004-buffer.md), and [ADR-0056](../../adr/0056-apps.md).
* **Rope-backed interactive review:** Connects diffs directly to `ropey` buffers, `Oid` provenance, and `TrustRank` metadata across all six surfaces.
* **Zero-panic contract:** Eliminates `side_by_side.rs` OOB (`#1133`) and `--display json` panic (`#1123`) failure modes via typed line-diff fallback.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Read-only CLI scope lacking interactive hunk editing or 3-way merge workflows.
* Vendored C parser sprawl inside `vendored_parsers/`.
* Unchecked panics on Containerfiles (`#1133`) and 3-line JSON diffs (`#1123`).

---

## Primary Sources

* [Wilfred/difftastic Repository (`MIT`)](https://github.com/Wilfred/difftastic)
* [Difftastic Official Website](https://difftastic.wilfred.me.uk/)
* [Issue `#1133`: Containerfile index OOB in `side_by_side.rs`](https://github.com/Wilfred/difftastic/issues/1133)
* [Issue `#1123`: `--display json` panic on 3-line file](https://github.com/Wilfred/difftastic/issues/1123)
* [Ropes: an Alternative to Strings (`doi:10.1002/spe.4380251203`)](https://doi.org/10.1002/spe.4380251203)

---

## Cross-References

* [meld Dossier](../meld/README.md)
* [delta Dossier](../delta/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0004: Buffer Architecture](../../adr/0004-buffer.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
