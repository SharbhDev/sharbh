# cargo-sort

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [DevinR528/cargo-sort](https://github.com/DevinR528/cargo-sort)
* **Access & License:** Open-source permissive, dual **`Apache-2.0`** and **`MIT`** verified in `Cargo.toml` (`MIT/Apache-2.0`; GitHub API returns `NONE` with no root `LICENSE` file)
* **Language / Stack:** **Rust** (`edition = "2021"`, MSRV `1.82`) lexical TOML table and dependency sorter (`toml_edit 0.25`, `clap 4.0.10`, `glob 0.3`, `termcolor 1.1`, `tomlfmt.toml`, `.pre-commit-hooks.yaml`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-sort** (`DevinR528/cargo-sort`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `DevinR528/cargo-sort` | SPDX `Apache-2.0` | release `v2.1.5` | stars `298` | pushed `2026-11-28` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo sort` (`default-run = "cargo-sort"`) to verify or rewrite lexical ordering inside `Cargo.toml` files. |
| **TUI** | None | Non-interactive CLI with `termcolor` output only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `298` stars, `53` forks, and `26` open issues on `DevinR528/cargo-sort` (`main` branch, pushed `2026-11-28`).
* **Verified releases:** Latest **`v2.1.5`** (`2026-11-19`), after **`v2.1.4`** (`2026-10-23`), **`v2.1.3`** (`2026-03-18`), **`v2.1.2`** (`2026-03-17`), and **`v2.1.1`** (`2026-03-06`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `LICENSE` or `SECURITY.md` file present; dual license declared in `Cargo.toml`.

---

## Core Concepts and Technical Mechanisms

* **Lexical `Cargo.toml` sorter:** Checks and reorders tables, keys, and dependency arrays in `Cargo.toml` without stripping comments via `toml_edit 0.25`.
* **Ultra-lean dependency tree:** Depends strictly on `clap 4.0.10` (`wrap_help`, `cargo`, `derive`), `glob 0.3`, `termcolor 1.1`, and `toml_edit 0.25`.
* **Format-preserving edits:** Keeps inline formatting and comments intact when sorting `[dependencies]`, `[dev-dependencies]`, and `[workspace.dependencies]`.
* **Custom ordering rules (`tomlfmt.toml`):** Reads repository-level `tomlfmt.toml` configuration to tune section grouping and sort rules.
* **Pre-commit hook integration:** Ships `.pre-commit-hooks.yaml` for automated manifest checks across developer commits.
* **Containerized distribution:** Includes a repository `Dockerfile` alongside crates.io binaries (`rust-version = "1.82"`, `edition = "2021"`).
* **No root `LICENSE` file quirk:** GitHub API reports `NONE`, yet `Cargo.toml` explicitly states `license = "MIT/Apache-2.0"`.
* **Regression history (`#143`):** Open issue (`2026-11-20`) notes `-w` (`--workspace`) behavior changed unexpectedly in `v2.1.5`.
* **CLI ergonomics backlog:** Tracks `#125` (more CLI options) and `#120` (passing `--workspace` inside `.pre-commit-hooks.yaml`).
* **Why Sharbh uses it as Interop:** Sharbh validates manifests natively via `cargo xtask`; **`cargo-sort`** serves as an optional **`Interop`** CI formatter reducing merge conflicts across `44`-crate workspaces.

```mermaid
flowchart LR
    Toml["Cargo.toml (44-crate workspace)"] --> Edit["toml_edit 0.25 CST Parser"]
    Cfg["tomlfmt.toml"] --> Sort["cargo-sort v2.1.5"]
    Edit --> Sort
    Sort --> Out["Lexically Sorted Cargo.toml (Comments Kept)"]
    Sharbh["Sharbh / cargo xtask (Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v2.1.5` (`2026-11-19`, `Apache-2.0` and `MIT`):** Latest patch release after `v2.1.4` (`2026-10-23`); reported `-w` flag change tracked in `#143`.
* **Spring 2026 patch burst:** Shipped `v2.1.1` (`2026-03-06`), `v2.1.2` (`2026-03-17`), and `v2.1.3` (`2026-03-18`).
* **Stable MSRV baseline:** Maintains `edition = "2021"` and `rust-version = "1.82"` with zero breaking feature additions.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration files:** Optional `tomlfmt.toml` controls section ordering and workspace sorting rules; `.pre-commit-hooks.yaml` integrates into pre-commit checks.
* **Trust scope:** Reads and optionally rewrites local `Cargo.toml` manifests only; performs zero network requests.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Check in CI:** Run `cargo sort --check --workspace` (pinning tested version due to `#143`) to catch unsorted dependency tables.
2. **Format locally:** Run `cargo sort --workspace` inside a clean worktree before opening a commit.
3. **Review comment preservation:** Confirm `toml_edit 0.25` kept intentional ordering comments intact in `git diff`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `298` stars, `53` forks, and `26` open issues on `DevinR528/cargo-sort`.
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Format latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02`.
* **Missing root `LICENSE` file:** GitHub reports `NONE`; downstream legal bots must read `Cargo.toml` (`MIT/Apache-2.0`).
* **`-w` regression (`#143`, open `2026-11-20`):** Flag behavior change in `v2.1.5` disrupts workspace check scripts.
* **Pre-commit workspace ambiguity (`#120`):** Open question on defaulting `.pre-commit-hooks.yaml` to `--workspace`.

---

## Architectural Trade-offs and Limitations

* **Minimal 4-crate scope vs. full TOML formatting:** Sorts tables cleanly via `toml_edit` but does not replace full TOML linters such as `taplo`.
* **Patch flag drift (`#143`):** Minor/patch updates changed `-w` semantics unexpectedly.
* **Missing `LICENSE` / `SECURITY.md` files:** Minor governance hygiene gaps despite active commits.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Tiny 4-dep tree (`toml_edit 0.25`, `clap 4`). | Missing root `LICENSE` and `SECURITY.md` files. |
| Preserves comments; dual **`Apache-2.0`**/`MIT`. | `-w` behavior regression in `v2.1.5` (`#143`). |

| Opportunities | Threats |
| :--- | :--- |
| Cuts merge conflicts in `44`-crate workspaces. | Full formatters (`taplo`) overlap table sorting. |
| Easy check step in `cargo xtask` pipelines. | Unpinned upgrades break CI flag assumptions. |

* **Strategic takeaway:** Use **`cargo-sort`** strictly as an optional **`Interop`** formatter pinned to a verified version rather than coupling it into Sharbh's runtime.

---

## Competitive Positioning and TCO

| Dimension | cargo-sort (`v2.1.5`) | cargo-autoinherit (`v0.1.6`) | cargo-shear (`v1.14.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Lexical `Cargo.toml` sorter | Workspace dep hoister | Unused dep linter | Local-first ADE |
| Published GHSAs | `0` | `0` | `0` | N/A |

* **Operational TCO:** `$0` dual-permissive OSS; minimal compile footprint and zero runtime maintenance cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Standardizes dependency ordering across `44`-crate workspaces to reduce rebase conflicts.
* **Security engineer:** Reviews clean, deterministic `Cargo.toml` diffs without unrelated line shuffling.
* **SRE / operator:** Runs read-only `--check` gates inside CI pipelines.
* **Developer:** Formats manifests automatically with comments preserved before committing.
* **Switching costs and lock-in:** Negligible — outputs plain valid `Cargo.toml` files consumable by any Rust tool.

---

## STRIDE Threat Model

| Category | Risk in cargo-sort (`v2.1.5`) | Mitigation in Sharbh (`srx` CI) |
| :--- | :--- | :--- |
| **Spoofing** | GitHub API `NONE` license obscures policy | Verify `Cargo.toml` (`MIT/Apache-2.0`) |
| **Tampering** | Rewrite accidentally reorders comments | Run `--check` in CI; review write diffs |
| **Repudiation** | Silent hook mutation alters staged manifest | Keep commits signed and diff-reviewed |
| **Information Disclosure** | None (offline local TOML file tool) | Run strictly offline inside worktrees |
| **Denial of Service** | `-w` change breaks CI scripts (`#143`) | Pin exact version in CI tool installs |
| **Elevation of Privilege** | Untrusted `.pre-commit-hooks.yaml` exec | Keep `.githooks/*` calling `cargo xtask` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `-w` behavior change (`#143`) | Low | High | CI check failure | Version pin test | Pin `v2.1.4` or pass explicit paths |
| Legal bot flags missing `LICENSE` | Low | Medium | Policy warning | `cargo deny` / audit | Cite `Cargo.toml` `MIT/Apache-2.0` |
| Comment misplaced near moved entry | Low | Low | Minor readability diff | `git diff` review | Restore comment manually |
| Pre-commit scope misses subcrates (`#120`) | Low | Medium | Unsorted member TOML | Explicit `--workspace` | Pass workspace flag explicitly |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Multi-crate Rust workspace maintainers tired of noisy `Cargo.toml` merge conflicts. |
| **Positioning & Messaging** | Minimal, comment-preserving lexical sorter for `Cargo.toml` tables and items. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `DevinR528/cargo-sort` (`298` stars), and `.pre-commit-hooks.yaml`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community maintained. |
| **Sales Motion & Adoption Loop** | Lightweight drop-in sibling to `rustfmt` and `cargo clippy` in CI checks. |
| **Ecosystem, Partnerships & Moats** | Tiny 4-dependency install (`toml_edit 0.25`) compiles rapidly anywhere. |
| **Retention, Expansion & Risks** | Steady utility adoption; `taplo` and patch churn (`#143`) are mild headwinds. |

### Sharbh Counter-GTM Playbook

* **Optional check-only CI:** Run read-only manifest order checks as opt-in **`Interop`** without rewriting files automatically.
* **Verify license metadata:** Document `Cargo.toml`'s dual license clearly despite missing root `LICENSE`.
* **Pin CLI versions:** Lock tool versions inside CI so patch updates like `#143` cannot disrupt builds.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-sort Effective Today

* Tiny 4-dependency dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust CLI (`298` stars, `v2.1.5`, `0` GHSAs) preserving comments via `toml_edit 0.25`.

### 2. How Sharbh Outperforms or Uses It

* **Optional CI `Interop`:** Cuts `Cargo.toml` merge conflicts across large workspaces with zero Sharbh runtime dependency.
* **Strict hook hygiene:** Keeps `.githooks/*` calling `cargo xtask` instead of external hook wrappers.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Missing root `LICENSE` and `SECURITY.md` files causing automated `NONE` SPDX results.
* Breaking `-w` CLI flag behavior inside a patch release (`#143`).
* Unclear default `--workspace` behavior inside bundled hook configs (`#120`).

---

## Primary Sources

* [DevinR528/cargo-sort Repository (MIT / Apache-2.0 in Cargo.toml)](https://github.com/DevinR528/cargo-sort)
* [cargo-sort `v2.1.5` Release Notes](https://github.com/DevinR528/cargo-sort/releases/tag/v2.1.5)
* [Issue `#143`: `-w` changed in `2.1.5`](https://github.com/DevinR528/cargo-sort/issues/143)
* [Issue `#120`: Pre-commit hook `--workspace` flag](https://github.com/DevinR528/cargo-sort/issues/120)

---

## Cross-References

* [cargo-autoinherit Dossier](../cargo-autoinherit/README.md)
* [cargo-shear Dossier](../cargo-shear/README.md)
* [cargo-hakari Dossier](../cargo-hakari/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
