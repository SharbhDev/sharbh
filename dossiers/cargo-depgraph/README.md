# cargo-depgraph

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [jplatte/cargo-depgraph on Codeberg](https://codeberg.org/jplatte/cargo-depgraph) | [Archived GitHub Mirror](https://github.com/jplatte/cargo-depgraph)
* **Access & License:** Strong copyleft, **`GPL-3.0-or-later`** (verified in Codeberg `Cargo.toml`; excluded by Sharbh license allowlist)
* **Language / Stack:** **Rust** (`edition = "2024"`, `version = "1.6.0"` on Codeberg) Graphviz DOT dependency graph generator (`cargo_metadata 0.18.0`, `petgraph 0.6.0`, `clap 4.0.18`, `anyhow 1.0.38`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **cargo-depgraph** (`jplatte/cargo-depgraph`, migrated from GitHub to Codeberg)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `jplatte/cargo-depgraph` | SPDX `GPL-3.0-or-later` | release `1.6.0` | stars `222` | pushed `2026-05-13` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo depgraph` emitting Graphviz DOT dependency graphs from `cargo metadata`. |
| **TUI** | None | Non-interactive CLI piping DOT text to `dot` / Graphviz only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No IDE extension. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `222` stars, `12` forks, and `11` open issues on the **archived GitHub mirror** (`notice` default branch, pushed `2026-05-13`, redirecting solely to Codeberg).
* **Verified version:** Codeberg `Cargo.toml` declares `version = "1.6.0"` (`edition = "2024"`, `GPL-3.0-or-later`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md`; GitHub mirror holds only a single `README.md` redirect notice.

---

## Core Concepts and Technical Mechanisms

* **Graphviz DOT dependency emitter:** Consumes `cargo metadata` JSON via `cargo_metadata 0.18.0` and writes Graphviz DOT diagrams illustrating crate relationships.
* **Compact `petgraph` core:** Uses `petgraph 0.6.0` (`default-features = false, features = ["stable_graph"]`) to build and prune the dependency graph cleanly.
* **Minimal 4-crate dependency footprint:** Relies exclusively on `anyhow 1.0.38`, `cargo_metadata 0.18.0`, `clap 4.0.18`, and `petgraph 0.6.0`.
* **Host migration to Codeberg:** GitHub repo `jplatte/cargo-depgraph` was archived on branch `notice` (`pushed_at: 2026-05-13`) pointing solely to `https://codeberg.org/jplatte/cargo-depgraph`.
* **Strong copyleft license (`GPL-3.0-or-later`):** Codeberg `Cargo.toml` declares **`GPL-3.0-or-later`**, which Sharbh's allowlist (`AGENTS.md` Section 1) strictly excludes.
* **GitHub `NONE` license trap:** Automated scanners hitting only the archived GitHub mirror see `license: NONE` and miss the `GPL-3.0-or-later` declaration on Codeberg.
* **Edition 2024 modernization:** Active Codeberg source tracks `edition = "2024"` at `version = "1.6.0"` with strict `rust` and `clippy` lints.
* **Strict compiler lint posture:** Enables `rust_2018_idioms`, `missing_debug_implementations`, `unused_qualifications`, `dbg_macro`, and `branches_sharing_code` warnings.
* **External Graphviz rendering:** Requires users to install external `dot` (`graphviz`) binaries to rasterize emitted DOT output into SVG or PNG.
* **Why Sharbh marks it Disqualified:** **`GPL-3.0-or-later`** is excluded from Sharbh's Cargo allowlist, and the original GitHub repository is archived.

```mermaid
flowchart LR
    Meta["cargo metadata JSON"] --> Dg["cargo-depgraph 1.6.0 (Codeberg, GPL-3.0-or-later)"]
    Dg --> Pet["petgraph 0.6.0 (stable_graph)"]
    Pet --> Dot["Graphviz DOT Output"]
    Dot --> Svg["SVG / PNG via external dot"]
    Sharbh["Sharbh Core (Apache-2.0, Disqualified)"] -. "No linkage" .-> Dg
```

---

## Release Notes and Feature Evolution

* **`1.6.0` (`edition = "2024"`, `GPL-3.0-or-later`, Codeberg):** Latest verified manifest version after migrating canonical development off GitHub.
* **GitHub mirror archival (`2026-05-13`):** Replaced default branch with `notice` holding only a redirect `README.md`.
* **Ongoing forge split:** Consumers tracking GitHub releases miss Codeberg updates unless pinned explicitly.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration surface:** CLI flags parsed via `clap 4.0.18` controlling depth, deduplication, dev/build edges, and workspace scoping.
* **Trust scope:** Read-only visualizer over `cargo metadata` output; emits plain DOT text to stdout.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Avoid adding to Sharbh:** Blocked by **`GPL-3.0-or-later`** license policy and archived GitHub mirror.
2. **Use native `cargo tree` / Mermaid:** Sharbh inspects dependency graphs with built-in `cargo tree` and pure-Rust `cargo xtask` architecture checks.
3. **Verify off-GitHub mirrors:** Always inspect canonical forge `Cargo.toml` files whenever a GitHub repo shows `notice` or `NONE` license.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `222` stars, `12` forks, and `11` open issues on the archived GitHub mirror.
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Graph generation latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** No formal advisories filed, though GitHub mirror receives zero code updates after `2026-05-13`.
* **Strong copyleft (`GPL-3.0-or-later`):** Excluded by Sharbh's Cargo allowlist (`AGENTS.md` Section 1).
* **Stale `cargo_metadata 0.18.0` / `petgraph 0.6.0` pins:** Older crate versions lag current `0.23` / `0.8` ecosystem releases.
* **Mirror confusion:** Tools pointing at `github.com/jplatte/cargo-depgraph` see only a redirect `README.md`.

---

## Architectural Trade-offs and Limitations

* **Focused DOT output vs. external renderer:** Requires separate Graphviz `dot` installation to render images instead of emitting standalone SVG/Mermaid.
* **`GPL-3.0-or-later` policy barrier:** Blocks embedding or copying code into Sharbh's **`Apache-2.0`** workspace.
* **Forge migration overhead:** Moving off GitHub reduces automated GHSA and Renovate/Dependabot visibility.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Tiny 4-dep Rust tool; `edition = "2024"`. | **`GPL-3.0-or-later`** excluded by Sharbh. |
| Strict `rust`/`clippy` lint discipline. | Archived GitHub mirror; requires Graphviz `dot`. |

| Opportunities | Threats |
| :--- | :--- |
| Clean DOT concept informs `srx` graph tools. | Built-in `cargo tree` covers most queries. |
| Codeberg preserves independent hosting. | `NONE` GitHub API traps naive license scans. |

* **Strategic takeaway:** Keep **`cargo-depgraph`** **`Disqualified`** under `GPL-3.0-or-later`; rely on built-in `cargo tree` and pure-Rust `cargo xtask arch check` inside Sharbh.

---

## Competitive Positioning and TCO

| Dimension | cargo-depgraph (`1.6.0`) | cargo-modules (ref) | cargo-hakari (`0.9.40`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`GPL-3.0-or-later`** | **`MPL-2.0`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Graphviz dep graph CLI | Module/orphan graph | Feature unifier | Local-first ADE |
| Published GHSAs | `0` | Refer to dossier | `0` | N/A |

* **Operational TCO:** High legal compliance risk if inadvertently linked into permissive workspaces; zero cost to stay on built-in `cargo tree`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Enforces crate-layering boundaries using Sharbh's pure-Rust `cargo xtask arch check` instead of copyleft graphers.
* **Security engineer:** Detects `GPL-3.0-or-later` declarations even when GitHub mirrors return `license: NONE`.
* **SRE / operator:** Tracks off-GitHub forge migrations (`codeberg.org`) inside dependency audits.
* **Developer:** Inspects transitive dependency edges using built-in `cargo tree -e edges`.
* **Switching costs and lock-in:** Negligible — built-in `cargo tree` requires zero external installation.

---

## STRIDE Threat Model

| Category | Risk in cargo-depgraph (`1.6.0`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Mirror redirects obscure true upstream repo | Record canonical Codeberg URL in catalog |
| **Tampering** | Copyleft contamination if code copied | Block `GPL-3.0-or-later` via `cargo deny` |
| **Repudiation** | Missing GHSA coverage on non-GitHub forge | Track crates.io / RustSec advisories directly |
| **Information Disclosure** | None (local `cargo metadata` visualizer) | No runtime inclusion inside Sharbh |
| **Denial of Service** | Giant workspace DOT crashes `dot` viewer | Use bounded `cargo tree --depth N` queries |
| **Elevation of Privilege** | License non-compliance across Track A | Keep **`Disqualified`** permanently |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `GPL-3.0-or-later` enters workspace | High | Low | License policy failure | `cargo deny` gate | Remove dependency immediately |
| GitHub mirror misread as permissive | Medium | Medium | False audit verdict | Read canonical `Cargo.toml` | Update verdict to `Disqualified` |
| Missing `dot` binary breaks export | Low | High | Command fails | CLI check | Switch to `cargo tree` / Mermaid |
| Huge DOT file stalls renderer | Low | Medium | Slow diagram export | Depth limit flag | Filter graph with `--depth` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust developers preferring Graphviz visualizations of Cargo dependency trees. |
| **Positioning & Messaging** | Minimal GPL-licensed Cargo plugin turning `cargo metadata` into Graphviz DOT files. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, Codeberg (`jplatte/cargo-depgraph`), and archived GitHub mirror. |
| **Pricing, Packaging & Monetization** | Free **`GPL-3.0-or-later`** OSS (`$0`); independent solo maintainer. |
| **Sales Motion & Adoption Loop** | Organic discovery for visualizing tricky transitive dependency diamonds. |
| **Ecosystem, Partnerships & Moats** | Simple `petgraph` core; no enterprise sponsorship or multi-tool suite. |
| **Retention, Expansion & Risks** | Steady hobby usage, narrowed by built-in `cargo tree` and GPL/mirror friction. |

### Sharbh Counter-GTM Playbook

* **Built-in pure-Rust graph checks:** Use `cargo xtask arch check` and `cargo tree` for layering audits without GPL dependencies.
* **Canonical-forge license audits:** Always inspect moved Codeberg/GitLab repos directly instead of trusting archived GitHub API responses.
* **Mermaid-first diagrams:** Emit GitHub-compatible Mermaid graphs directly rather than requiring external Graphviz `dot`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-depgraph Effective Today

* Clean 4-dependency `edition = "2024"` Rust CLI (`1.6.0` on Codeberg, `222` mirror stars) transforming `cargo metadata` into Graphviz DOT graphs.

### 2. How Sharbh Outperforms or Uses It

* **Excluded (`Disqualified`):** Strong copyleft **`GPL-3.0-or-later`** license blocks linkage, vendoring, or copying into Sharbh.
* **First-party layering checks:** Sharbh enforces its `44`-crate architecture boundaries directly via `cargo xtask arch check` (zero external crates).

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Strong copyleft **`GPL-3.0-or-later`** dependency contamination.
* External Graphviz `dot` runtime requirement instead of self-contained Mermaid/SVG output.
* Opaque GitHub `notice` mirror hiding canonical Codeberg source and license metadata.

---

## Primary Sources

* [jplatte/cargo-depgraph on Codeberg (`GPL-3.0-or-later`)](https://codeberg.org/jplatte/cargo-depgraph)
* [Codeberg `Cargo.toml` (`version = "1.6.0"`)](https://codeberg.org/jplatte/cargo-depgraph/raw/branch/main/Cargo.toml)
* [Archived GitHub Mirror (`notice` branch)](https://github.com/jplatte/cargo-depgraph)

---

## Cross-References

* [cargo-modules Dossier](../cargo-modules/README.md)
* [cargo-hakari Dossier](../cargo-hakari/README.md)
* [cargo-sort Dossier](../cargo-sort/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
