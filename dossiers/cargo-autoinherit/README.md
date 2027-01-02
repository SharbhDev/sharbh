# cargo-autoinherit

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [mainmatter/cargo-autoinherit](https://github.com/mainmatter/cargo-autoinherit)
* **Access & License:** Open-source permissive, dual **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2021"`) Cargo workspace dependency-inheritance helper (`guppy 0.17.5`, `toml_edit 0.22.6`, `toml 0.8.10`, `cargo-manifest 0.19.1`, `fs-err 2.11.0`, `semver 1.0.22`, `pathdiff 0.2.1`, `clap 4`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-autoinherit** (`mainmatter/cargo-autoinherit`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `mainmatter/cargo-autoinherit` | SPDX `Apache-2.0` | release `v0.1.6` | stars `244` | pushed `2025-02-13` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo autoinherit` hoisting member dependencies into root `[workspace.dependencies]`. |
| **TUI** | None | Non-interactive CLI binary only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `244` stars, `18` forks, and `23` open issues on `mainmatter/cargo-autoinherit` (`main` branch, **quiet since `2025-02-13`**, not archived).
* **Verified releases:** Latest **`v0.1.6`** (`2025-02-12`), after **`v0.1.5`** (`2024-04-30`), **`v0.1.4`** (`2024-03-29`), **`v0.1.3`** (`2024-03-21`), and **`v0.1.2`** (`2024-03-21`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present; ships `dist-workspace.toml` for prebuilt releases.

---

## Core Concepts and Technical Mechanisms

* **Automated DRY workspace inheritance:** Scans every member `Cargo.toml` and moves shared crate declarations into root `[workspace.dependencies]`, replacing member lines with `workspace = true`.
* **Graph analysis via `guppy 0.17.5`:** Uses `guppy` to inspect workspace dependency topology before rewriting manifest tables.
* **Comment-preserving edits:** Rewrites TOML files through `toml_edit 0.22.6` alongside `toml 0.8.10` and `cargo-manifest 0.19.1` parsing.
* **Semantic version reconciliation:** Uses `semver 1.0.22` to detect compatible and conflicting dependency constraints across workspace crates.
* **Friendly filesystem errors:** Wraps file I/O with `fs-err 2.11.0` and `anyhow 1.0.80` plus `pathdiff 0.2.1` for clear error paths.
* **Dual permissive licensing:** Root `LICENSE-APACHE`, `LICENSE-MIT`, and `Cargo.toml` confirm **`Apache-2.0`** and **`MIT`**.
* **`cargo-dist` packaging:** Ships `dist-workspace.toml` and thin-LTO `[profile.dist]` builds for prebuilt binary distribution.
* **Nested-crate exclude bug (`#49`):** Open issue (`2025-07-08`) reports `exclude-members` ignores nested crates inside monorepos.
* **Feature preservation defect (`#47`, `#46`):** Open bugs document member features being dropped when a dependency already exists in `[workspace.dependencies]` and un-deduplicated features.
* **Why Sharbh uses it as Interop:** Sharbh maintains `[workspace.dependencies]` directly inside `44`-crate reviews; **`cargo-autoinherit`** serves strictly as an optional one-shot **`Interop`** migration helper.

```mermaid
flowchart LR
    Mem["Member Cargo.toml Files"] --> Gup["guppy 0.17.5 Graph Scan"]
    Gup --> Sem["semver 1.0.22 Constraint Check"]
    Sem --> Edit["toml_edit 0.22.6 Rewriter"]
    Edit --> Root["Root [workspace.dependencies]"]
    Sharbh["Sharbh / Human-Reviewed Diff (Interop)"] --> Root
```

---

## Release Notes and Feature Evolution

* **`v0.1.6` (`2025-02-12`, `Apache-2.0` and `MIT`):** Latest release after a `10`-month pause following `v0.1.5` (`2024-04-30`).
* **Initial launch sprint (`2024-03`):** Shipped `v0.1.2`–`v0.1.4` rapidly within one week, authored by Luca Palmieri (`mainmatter`).
* **Quiet maintenance window:** Nearly two years since the `2025-02-13` push, leaving `#46`, `#47`, and `#49` open.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration surface:** CLI flags (`clap 4`) and `exclude-members` configuration (`#49` notes nested-crate blind spot).
* **Trust scope:** Mutates root and member `Cargo.toml` files in place; always run inside a clean Git worktree and review diffs carefully (`#47`).
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Snapshot in clean worktree:** Never run `cargo autoinherit` on a dirty working tree.
2. **Execute one-shot hoist:** Run `cargo autoinherit` to consolidate duplicate version strings into `[workspace.dependencies]`.
3. **Audit feature flags manually:** Check `git diff` carefully for dropped member features (`#47`) and excluded nested crates (`#49`).
4. **Verify workspace build:** Run `cargo check --workspace --all-targets` before committing.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `244` stars, `18` forks, and `23` open issues (`pushed_at: 2025-02-13`).
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Rewrite latency:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory history verified `2027-01-02`.
* **Silent feature loss (`#47`, open `2025-05-27`):** Drops member features when the dependency already exists in `[workspace.dependencies]`.
* **Nested exclude bug (`#49`, open `2025-07-08`):** `exclude-members` skips nested crates, mutating manifests users explicitly excluded.
* **Duplicate feature clutter (`#46`, open `2025-05-09`):** Fails to deduplicate features across workspace and member tables.

---

## Architectural Trade-offs and Limitations

* **One-shot automation vs. correctness edge cases:** Saves repetitive edits on initial consolidation yet drops subtle feature tables (`#47`).
* **Aging dependency pins:** Pinned to `guppy 0.17.5` (`2025`), `toml 0.8.10`, and `toml_edit 0.22.6` vs. current `0.19` / `0.9` / `0.25`.
* **Quiet since `2025-02-13`:** Bug reports from mid-`2025` remain unaddressed by `2027-01-02`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Dual **`Apache-2.0`**/`MIT`; `dist-workspace.toml`. | Drops member features (`#47`); quiet `2025-02`. |
| Automates DRY `[workspace.dependencies]`. | `exclude-members` ignores nested crates (`#49`). |

| Opportunities | Threats |
| :--- | :--- |
| Handy one-time migration aid for new monorepos. | Native Cargo tooling or `cargo xtask` lints. |
| Pairs with `cargo-sort` for clean diffs. | Stale `guppy 0.17.5` lags Edition 2024 changes. |

* **Strategic takeaway:** Keep **`cargo-autoinherit`** strictly as an optional human-reviewed **`Interop`** migration helper — never run it blindly in automated CI.

---

## Competitive Positioning and TCO

| Dimension | cargo-autoinherit (`v0.1.6`) | cargo-sort (`v2.1.5`) | cargo-hakari (`0.9.40`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Workspace dep hoister | Lexical TOML sorter | Feature unifier | Local-first ADE |
| Published GHSAs | `0` | `0` | `0` | N/A |

* **Operational TCO:** `$0` permissive license; manual diff review mitigates `#47` / `#49` rewrite bugs cleanly.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Migrates duplicated crate version pins across legacy multi-crate repos into `[workspace.dependencies]`.
* **Security engineer:** Verifies single-source-of-truth version pinning reduces forgotten vulnerable crates.
* **SRE / operator:** Verifies dependency upgrades touch one root manifest line instead of dozens.
* **Developer:** Avoids hand-editing `40+` `Cargo.toml` files during initial workspace cleanup.
* **Switching costs and lock-in:** Negligible — produces standard Cargo workspace inheritance syntax with zero runtime coupling.

---

## STRIDE Threat Model

| Category | Risk in cargo-autoinherit (`v0.1.6`) | Mitigation in Sharbh (`srx` CI) |
| :--- | :--- | :--- |
| **Spoofing** | Ambiguous version hoist selects wrong range | Review `Cargo.lock` diff after rewrite |
| **Tampering** | Feature loss (`#47`) or unwanted edit (`#49`) | Run full `cargo check --all-features` |
| **Repudiation** | Bulk unreviewed manifest edits | Require signed commits inside clean worktree |
| **Information Disclosure** | None (local manifest refactor CLI) | Run strictly offline with local files |
| **Denial of Service** | Broken build from dropped feature flags | Test all targets before merging |
| **Elevation of Privilege** | Hoisted default feature widens crate surface | Inspect `git diff` feature arrays line by line |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Dropped member features (`#47`) | Medium | High | Build or test failure | `cargo check --all-targets` | Restore feature array in member TOML |
| Nested crate mutated despite exclude (`#49`) | Medium | Medium | Unintended manifest edit | `git diff` review | `git checkout -- <excluded>` |
| Duplicate feature entries (`#46`) | Low | Medium | Noisy `Cargo.toml` | Manual review | Deduplicate or run `cargo-sort` |
| Stale `guppy 0.17` chokes on new Cargo | Low | Medium | CLI exit error | Local run | Update root workspace manually |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust consultancies and backend teams adopting Cargo workspace inheritance. |
| **Positioning & Messaging** | Auto-DRY Cargo subcommand hoisting duplicated dependencies into `[workspace.dependencies]`. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `cargo-dist`, and `mainmatter/cargo-autoinherit` (`244` stars). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); backed by Mainmatter consultancy. |
| **Sales Motion & Adoption Loop** | Shared via Rust backend training materials and blog posts (`Zero To Production` author). |
| **Ecosystem, Partnerships & Moats** | Clean `guppy` + `toml_edit` core; lacks active ongoing maintenance since `2025-02`. |
| **Retention, Expansion & Risks** | Used once per repo migration; open bugs (`#46`, `#47`, `#49`) limit repeat CI use. |

### Sharbh Counter-GTM Playbook

* **One-shot migration only:** Run **`cargo-autoinherit`** manually inside a clean worktree when onboarding messy workspaces, never in CI.
* **Verify features post-edit:** Require `cargo check --all-targets` and full diff inspection to catch `#47` and `#49`.
* **Native version discipline:** Enforce Sharbh workspace version alignment directly with `cargo xtask version check`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-autoinherit Effective Today

* Convenient dual-permissive (**`Apache-2.0`** and **`MIT`**) Cargo subcommand (`244` stars, `v0.1.6`, `0` GHSAs) automating `[workspace.dependencies]` refactoring.

### 2. How Sharbh Outperforms or Uses It

* **Optional migration `Interop`:** Helps consolidate inherited versions once without introducing runtime dependencies.
* **Continuous drift checks:** Sharbh relies on `cargo xtask version check` and `cargo deny` for ongoing hygiene instead of mutating manifests automatically.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Silently dropping member feature flags when hoisting dependencies (`#47`).
* Ignoring nested crates declared inside `exclude-members` (`#49`).
* Stalled maintenance since `2025-02-13` on older `guppy 0.17.5` and `toml 0.8` pins.

---

## Primary Sources

* [mainmatter/cargo-autoinherit Repository (Apache-2.0 / MIT)](https://github.com/mainmatter/cargo-autoinherit)
* [cargo-autoinherit `v0.1.6` Release Notes](https://github.com/mainmatter/cargo-autoinherit/releases/tag/v0.1.6)
* [Issue `#49`: `exclude-members` ignores nested crates](https://github.com/mainmatter/cargo-autoinherit/issues/49)
* [Issue `#47`: Features dropped when dep already in workspace](https://github.com/mainmatter/cargo-autoinherit/issues/47)

---

## Cross-References

* [cargo-sort Dossier](../cargo-sort/README.md)
* [cargo-hakari Dossier](../cargo-hakari/README.md)
* [cargo-shear Dossier](../cargo-shear/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
