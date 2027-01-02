# Trika TDD, Security Hardening, and Defect-Prevention Architecture

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Implemented (Phases 0–4 Core Tooling, `cdp.rs`, and Metrics Engine Live; [ADR-0028](../adr/0028-testing.md) Accepted)
* **Date:** 2026-12-25
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)

---

## Overview

This document defines a phased defect-prevention and test-driven development (TDD) architecture for the Trika repositories (`sharbh`, `prangri`, and `shulni`).
Proposed `adr/0028-testing.md` amends accepted [ADR-0026](../adr/0026-tdd.md), which uses the legacy title `Trinity` (`adr/0027-vaults.md` is accepted as `ADR-0027`).
Companion records live in the submodule repositories:

* **Sharbh (`sharbh`):** Primary Agentic Development Environment (ADE) workspace (`44` workspace members and `17` excluded standalone first-party crates under `tools/`, `61` total). Owns Track A specs and cross-repository orchestration.
* **Prangri (`https://github.com/Tantrh/prangri`):** Rust GUI toolkit submodule (`prangri/adr/0010-testing.md`; `0008` and `0009` are accepted). Owns toolkit designs and hit-test suites.
* **Shulni (`https://github.com/Tantrh/shulni`):** Compiler submodule that emits strict ISO C11 (`shulni/adr/0008-testing.md`, preserving accepted `shulni/adr/0007-seam-contracts.md`). Owns language specs and `sn_diff.rs`.

Four defect classes drive bug reports and pull-request rework:

1. **Class 1 defect (security, I/O, and boundary):** Unsafe `O_NOFOLLOW`, `O_NONBLOCK`, `fstat`, `0600` mode, bound, or constant-time digest code.
2. **Functional regression:** Broken invariants in core runtime crates.
3. **Surface gap:** Stubbed or untested UI flows across `srx-ui`, `srx-tui`, `srx-web`, the three arcades (`srx-arcade`, `pn-arcade`, `sn-arcade`), `prangri`, and `shulni`.
4. **Weak test:** Agent-written tests that pass trivially or test stubs instead of real behavior.

Defects enter through four paths: autonomous agent sessions (`/ship`, `/fix`, `/land`), external GitHub pull requests, direct human pushes to `main`, and parallel `Refinery` waves.

This architecture stops defects at the lowest-cost boundary.
It reuses `srx-sys`, `srx-proto`, `clippy.toml`, and `srx-verify`.
It preserves [ADR-0019](../adr/0019-licensing.md) Decision #6 (flat SSH-signed linear history on `main`, zero `web-flow` commits) and [ADR-0024](../adr/0024-fix.md) Decision #3 (single-writer `Refinery`, read-only external PR review, no automated fork `pr merge`).
All three repositories keep sole `Apache-2.0` licensing (`sn-base` adds `LLVM-exception` for runtime library linking) and separate `std`-only `xtask` crates.

---

### Glossary

* **`adversarial test template`:** Checklist or scaffold (planned in `specs/verify.md`) covering bounds, symlink/TOCTOU races, `0600` modes, RTL/CJK text, concurrency, and `proptest` seeds.
* **`AirgapLocal`:** Offline execution profile with zero network access and cached dependencies only.
* **`assertion-drop`:** Net loss of effective test checks, or replacement with tautologies like `assert!(true)`, inside modified test files.
* **`assertion-integrity`:** Automated checks that detect skipped, deleted, tautological, or weakened assertions.
* **`behavior change`:** Change to observable outputs, error variants, side effects, file modes, wire frames, CLI text, panics, or documented invariants.
* **`CDP`:** Chrome DevTools Protocol, used by `crates/srx-xtask/src/cdp.rs` to automate headless Chromium.
* **`CiTier 1`:** Path-scoped Linux checks for pull requests and `refs/heads/refinery/verified` (`<= 4 min` p95 per shard, `< 5 min` total).
* **`CiTier 2`:** Asynchronous nightly or release-candidate checks, including `cargo-mutants` (`VerifyLane::Lane2`, `V-INV-19`) and deferred software-GPU tests.
* **`Core 7 runtimes`:** Claude Code, Codex, Cursor, Gemini, Grok Build, OpenCode, and Antigravity.
* **`crate tier`:** Closed risk classification across all `58` first-party `sharbh` crates:
  * **`Tier 1` (default):** Every crate not listed in `Tier 2` requires external `tests/*.rs` Red-First replay. Includes `srx-pqc-sys` and all runtime, security, IPC, daemon, and surface crates.
  * **`Tier 2` (closed allowlist):** Inline `#[cfg(test)]` tests suffice for these exact crates only: `srx-docgen`, `srx-dossier`, `srx-font`, `srx-icons`, `srx-pitch`, `srx-site`, `srx-track`, `srx-xtask`, `srx-arcade-sys`, and `srx-island-sys`. Security and OS FFI crates (`srx-pqc-sys`, `srx-sandbox-sys`, `srx-pty-sys`, `srx-proto-sys`, `srx-index-sys`) stay in `Tier 1`.
* **`CSP`:** Content Security Policy HTTP header. `srx-web` document routes enforce `script-src 'self' 'wasm-unsafe-eval'`; static `0 B` JavaScript routes enforce `script-src 'none'`.
* **`doors`:** Short Markdown agent commands under `.agents/doors/*.md` (`/ship`, `/fix`, `/land`, `/promote`). `MAX_DOOR_BYTES = 3,500` limits prompt size (`ADR-0024` caps `/fix` at `<= 2,800 B`).
* **`IME`:** Input Method Editor for composed text such as CJK (Chinese, Japanese, Korean) and preedit strings.
* **`K-INV-15`:** Dependency wall that bans async, HTTP, TLS, `postage`, `futures-concurrency`, and `test-support` crates from production surface builds.
* **`merge_base`:** Common ancestor commit computed by `git merge-base <base> <head>`. Diff sets: `ΔP` = production `src/` diff; `ΔT` = test file diff.
* **`POSIX I/O flags`:** `O_NOFOLLOW` rejects symlinks, `O_NONBLOCK` avoids blocking on FIFOs, `O_CLOEXEC` closes descriptors on exec, `openat` opens relative to a directory FD, `fstat` inspects the opened FD, `0600` restricts access to owner read/write, and `0644` allows world read.
* **`PTY`:** Pseudo-terminal used by `srx-tui` tests with `AlacrittyVtBackend`.
* **`pure refactor`:** Change to `src/` that preserves outputs, errors, side effects, schemas, and invariants with zero test edits (`ΔT == ∅`).
* **`real-surface oracle`:** Test that runs the real boundary: `VisualTestContext` (`srx-ui`), `TestBackend` plus Unix PTY (`srx-tui`), Chromium (`srx-web`/arcades), `OverlayDispatcher` (`prangri`), `sn_diff.rs` (`shulni`), or live IPC/files.
* **`Red-Compile`:** Compile failure on `merge_base + ΔT` for `rustc` codes `E0425`, `E0432`, `E0599`, `E0609`, or `E0616` referencing new public APIs. Deferred from automated Phase 2 matching.
* **`Refactor-Only`:** Maintainer-labeled `pure refactor` (`ΔP != ∅`, `ΔT == ∅`) whose unchanged `tests/*.rs` suite passes.
* **`Refinery`:** Parallel worktree workflow defined in [workflows.md](./workflows.md). `refs/refinery/staging/*` holds local unsigned worker branches (never pushed); `refs/heads/refinery/verified` receives unsigned atomic candidate commits for remote CI.
* **`SecretDigest`:** Constant-time, zeroizing byte-digest wrapper placed in `crates/srx-proto` (`subtle::ConstantTimeEq` and `zeroize::ZeroizeOnDrop`).
* **`T1`:** Prefix for `CiTier 1` diagnostic codes (for example, `[T1:TDD]`, `[T1:CLIPPY]`, `[T1:TRUST]`).
* **`TOCTOU`:** Time-of-check to time-of-use race between inspecting a path and opening it.
* **`unverified main landing`:** Any commit on `refs/heads/main` whose `(tree_oid, base_oid)` lacked passing `CiTier 1` checks on an external PR or `refs/heads/refinery/verified`.
* **`V-INV-17` to `V-INV-21` / `VerifyLane`:** Verification invariants in [specs/verify.md](../specs/verify.md): diff scope (`17`), assertion balance (`18`), mutation testing in `Lane2` (`19`), policy gates (`20`), and Red-to-Green bug refutation (`21`). `Lane0` is fast static checks, `Lane1` is runtime tests, and `Lane2` is async deep checks.

Other acronyms expanded on first use: `ASAN` (AddressSanitizer), `DCO` (Developer Certificate of Origin), `DPI` (dots per inch), `LOC` (lines of code), `MSVC` (Microsoft Visual C++), `p95` (95th percentile), `RAII` (resource acquisition is initialization), `RTL` (right-to-left text), `SSA IR` (Static Single Assignment Intermediate Representation), `TLA+` (Temporal Logic of Actions).

---

## The Problem

Desktop Phase 0 fixes and accepted [ADR-0026](../adr/0026-tdd.md) landed on `origin/main`:

* `crates/srx-ui/Cargo.toml:25,48` defines `gpui-headless` and `proptest.workspace = true`.
* `crates/srx-ui/src/lib.rs:10-13` gates `gpui` and `gpui_app` on `any(feature = "gpui-native", feature = "gpui-headless")`.
* `crates/srx-ui/tests/gpui_headless_e2e.rs` tests click isolation and IME input.
* `crates/srx-ui/src/gpui/palette.rs:115` (`palette-card`) and `crates/srx-ui/src/gpui/code.rs:100-106` (`code-tab-close-{rel}`) call `cx.stop_propagation()`.
* `crates/srx-xtask/src/gui.rs:275` (`check_gpui_native_features_text`) rejects `test-support` in `srx-ui[gpui-native]`, and `gui.rs:124-126` bans `postage` and `futures-concurrency`.
* `.github/workflows/ci.yml:418-424` checks `srx-ui --features gpui-headless` against root `deny.toml`.

Four root causes remain outside accepted [ADR-0026](../adr/0026-tdd.md), which also cites occupied `shulni/adr/0007-testing.md` (taken by `shulni/adr/0007-seam-contracts.md`) and `DeterministicMutationRunner`:

1. **Unverified direct `main` pushes and prose-only TDD.**
   `.agents/doors/land.md` and `.agents/doors/ship.md` push straight to `origin/main` without remote staging CI.
   `crates/srx-flow/src/guard.rs:431-483` (`check_pre_push`) permits unverified fast-forward pushes to `refs/heads/main` and blocks `refs/heads/refinery/*` (`guard.rs:446-455`).
   External PRs run zero `tdd-replay` checks.
   `crates/srx-xtask/src/hook.rs` runs zero code tests.
   `.agents/doors/fix.md` asks for Red-First tests only in prose, and `.agents/doors/ship.md` omits Red-First rules.

2. **Live CI and multi-crate gaps.**
   `.github/workflows/ci.yml:356-359` runs `gpui-headless`, `journeys_desktop`, and `journeys verify --surface desktop --surface tv` only on `macos-latest`.
   Private PRs run only `ubuntu-latest` (`ci.yml:29`), so those checks never run on private PRs.
   `.github/workflows/ci.yml:173-348` duplicates dependency walls in bash across all `44` workspace crates plus feature and env checks.
   `deny.toml` checks in `ci.yml` omit excluded crates such as `srx-arcade*` and `srx-island*`.
   `track-b-sn` keeps `continue-on-error: true` (`.github/workflows/ci.yml:481-484`).
   Root `Cargo.toml` covers `44` workspace members and excludes `14` standalone crates, `prangri`, and `shulni` from root lint configs.

3. **Class 1 defects depend on manual discipline.**
   No root `clippy.toml` exists to ban unsafe `std::fs` or permission calls.
   `clippy::disallowed_methods` cannot detect binary `==` or `!=` operators on digests or tokens.
   `crates/srx-sys/src/fs.rs:385-409` already exports `NativeFs::open_read_nofollow_under` and `OsFs::{read_capped_under, write_atomic_under}`, and `srx-verify/src/main.rs:301` already calls `write_atomic_under`.
   However, `read_capped_under` (`fs.rs:195`) truncates silently at `max_bytes`, whereas `srx-verify/src/main.rs:241-285` (`read_capped_file`) fails closed with an error.
   `depot::{open_new_private_file, read_regular_file_capped}` (`lib.rs:51-62`) sit behind `feature = "depot"`, which pulls `blake3`, `serde`, `sha2`, and `toml` and stays off in `srx-verify` and `srxd`.
   So `crates/srx-verify/src/main.rs:125-204,241-285` still duplicates raw `O_NOFOLLOW`/`O_NONBLOCK` and fail-closed read helpers even though `srx-verify` already depends on `srx-sys`.

4. **Unwired assertion-integrity scanners and missing surface oracles.**
   `crates/srx-verify/src/lanes.rs` already defines `StructuralAssertionScanner` (`403-409`), `find_assert_eq_tautology` (`411-442`), `is_real_assertion_line` (`444-450`), `scan_blocked_patterns` (`452-484`), `compute_file_assertion_delta` (`561-588`), and `evaluate_bug_refutation` (`843-900`).
   `crates/srx-verify/src/gates.rs:180-230` defines `evaluate_assertion_balance`.
   None of these functions have CLI subcommands, and the three line scanners fail on multi-line comments, raw strings, and wrapped macros.
   `DeterministicMutationRunner` (`lanes.rs:954-1051`) is an in-memory line replacer with no Rust parser or `cargo test` runner.
   `crates/srx-tui/Cargo.toml` omits `srx-pty` and `srx-pty-sys` from `[dev-dependencies]`.
   `crates/srx-xtask/src/cdp.rs` does not exist yet.
   `prangri/.github/workflows/ci.yml` reportedly hardcodes `SHULNI_SHA` (pending submodule checkout verification).

---

## Goals

* **External-only PRs and staging gate:** Non-maintainer accounts use PRs only, while maintainer, agent, and `Refinery` commits pass `CiTier 1` on `refs/heads/refinery/verified` before `/promote` pushes `origin/main` (target: `0` unverified `main` landings).
* **Proactive Class 1 prevention:** Zero duplicate raw `O_NOFOLLOW` helpers in `srx-verify`, constant-time `SecretDigest` in `srx-proto`, and `clippy.toml` bans across workspace, excluded, and submodule crates.
* **Close live CI gaps:** Linux PR and staging runs execute `gpui-headless`, `journeys_desktop`, consolidated dependency walls, `deny.toml` for excluded crates, `srx-tui` PTY smoke tests, and `srx-web`/arcade checks.
* **Trusted `Tier 1` replay:** Judge binaries run from trusted `merge_base`, verify `Tier 1` diff shapes, and emit one `< 20`-line `[T1:*]` report.
* **Fast budgets:** Local checks finish in `< 30 s`, each `CiTier 1` shard finishes in `<= 4 min` p95, and total CI finishes in `< 5 min`.
* **Door hygiene and offline parity:** Doors stay under `MAX_DOOR_BYTES = 3,500` (`/fix <= 2,800 B`), and `AirgapLocal` offline checks report `AvailabilityHold` or `Skipped` when caches are absent.
* **Normalized defect reduction (provisional):** Target a `>= 70%` drop in escaped defects per `100` merged landings and per `10k` non-doc LOC over `60–90` days after freezing the Phase 0A baseline. Track reopened `Bug` rate, landing lead time, CI p95, and revert rate separately as guardrails.

---

## Non-Goals

* Do not amend [ADR-0019](../adr/0019-licensing.md) Decision #6 or [ADR-0024](../adr/0024-fix.md) Decision #3.
* Do not require GitHub PRs, `web-flow` merge commits, or Merge Queues (`merge_group:`) for maintainer or `Refinery` landings.
* Do not run mutation testing inside synchronous `CiTier 1`.
* Do not build an automated `new pub item` AST checker inside `std`-only `srx-xtask`.
* Do not require external `tests/*.rs` replay for `Tier 2` crates on the closed allowlist.
* Do not add Rust static analysis to `srx-lint` (it stays the ASD-STE100 Markdown prose linter).
* Do not duplicate `srx-sys` safe I/O or `srx-verify` scanners inside `srx-xtask`.
* Do not embed adversarial test templates inside `.agents/doors/{ship,fix}.md`.
* Do not add Node.js, Playwright, `chromiumoxide`, whole-screen PNG diffs, or shared cross-repository runtime crates.
* Do not treat `eval_hook_guard` or client-side Git hooks as fail-closed security boundaries.

---

## Open Questions

* **Question 1 (Phase 0A Linux build gate):** Does `cargo deny check --config deny.toml --manifest-path crates/srx-ui/Cargo.toml --features gpui-headless` and `cargo test -p srx-ui --features gpui-headless` pass on `ubuntu-latest` without display libraries? If not, isolate headless tests in excluded `crates/srx-ui-harness`.
* **Question 2 (Phase 0A timing and lint count gate):** What are (a) cold and warm `merge_base + ΔT` replay timings on `srx-ui`, `srxd`, and `srx-proto` on `ubuntu-latest`, and (b) exact `clippy.toml` violation counts per crate? Those numbers decide whether CI needs extra sharding and whether a ratchet file is needed.

---

## Critical User Journeys (CUJs)

### CUJ 1: Maintainer or Agent Fixes a `Tier 1` Bug Red-First

* **Given:** A contributor works in a dedicated worktree on a `Tier 1` crate (`srxd`, `srx-collab`, or `srx-ui`).
* **When:** The contributor adds a failing test in `tests/*.rs`, fixes the code with `srx-sys` and `SecretDigest`, runs the `< 30 s` local check, and pushes the unsigned commit to `refs/heads/refinery/verified`.
* **Then:** `CiTier 1` passes on that commit. `/promote` adds one SSH signature and fast-forwards `origin/main` after `check_pre_push` matches `(tree_oid, base_oid)` to the passing `origin/refinery/verified` tip.

### CUJ 2: External PR or Staging Push Fails a Defect Gate

* **Given:** An external PR or `refs/heads/refinery/verified` push adds raw `std::fs::write`, drops assertions, adds `#[ignore]`, uses `assert!(true)`, or submits a `tests/*.rs` test that passes on `merge_base`.
* **When:** `CiTier 1` executes ordered checks from lowest cost to highest cost.
* **Then:** The first failing check stops promotion or merge and prints one `< 20`-line `[T1:*]` report with the file, rule, fix pointer, and reproduction command. Agents stop and escalate to the maintainer after `2` consecutive failures on the same gate code.

### CUJ 3: `pure refactor` or `Tier 2` Helper Change

* **Given:** A contributor refactors `Tier 1` internals (`ΔP != ∅`, `ΔT == ∅`) or edits a `Tier 2` math helper.
* **When:** The contributor adds the `Refactor-Only` maintainer label for `Tier 1`, or adds an inline `#[cfg(test)]` test for an allowlisted `Tier 2` crate.
* **Then:** CI checks that unchanged `tests/*.rs` pass with zero dropped assertions. Zero artificial `pub` exports are needed.

### CUJ 4: Parallel `Refinery` Wave and `AirgapLocal` Offline Staging

* **Given:** Multiple workers run in parallel under `Refinery`, or the maintainer works offline under `AirgapLocal`.
* **When:** Workers push atomic per-task commits (not squashed) to `refs/heads/refinery/verified`, or offline work runs `cargo xtask check --offline --base <sha>` and keeps commits on local `refs/refinery/staging/*`.
* **Then:** Remote CI checks each commit independently so Task 1 cannot mask Tasks 2–5. Offline runs report `passed`, `failed`, or `UnknownReason::AvailabilityHold` / `Skipped` without touching `main`. Online sync rebases onto `origin/main`, pushes to `refs/heads/refinery/verified`, and promotes after passing CI.

### CUJ 5: Surface Regression Triage

* **Given:** A change breaks `srx-ui` layout or IME, `srx-tui` cells or PTY output, `srx-web` CSP headers, an arcade WebGL2 frame, `prangri` `OverlayDispatcher`, or `shulni` `sn_diff.rs`.
* **When:** The affected path-scoped Linux check executes.
* **Then:** It prints a `< 20`-line `[T1:*]` counterexample, saves diagnostics under `target/ui-artifacts/<surface>/<test-id>/`, and prints one reproduction command.

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
    EXT["External Contributor PR"] --> CI["Linux CiTier 1"]
    DEV["Maintainer, Agent, or Refinery Wave"] --> STG["refs/heads/refinery/verified (atomic commits)"]
    AIR["AirgapLocal refs/refinery/staging/*"] --> STG
    STG --> CI
    CI -->|"PR passing and reviewed"| EXT_OK["Rebased and SSH-signed locally"]
    CI -->|"Passing (tree_oid, base_oid)"| PROMOTE["SSH-signed /promote + pre-push check"]
    EXT_OK --> PROMOTE
    CI -->|"Fail"| REPORT["Counterexample under 20 lines"]
    REPORT -.->|"Fix or halt after 2"| DEV
    PROMOTE --> MAIN["origin/main (linear SSH-signed)"]
    MAIN --> AUDIT["Post-push audit-main.yml"]
    MAIN --> LANE2["Nightly CiTier 2 (cargo-mutants to lane2)"]
```

### 1. Landing Boundary, Signing Identity, and Local Hooks

* **External contributor PRs:** A GitHub ruleset on `refs/heads/main` blocks non-maintainer direct pushes. Maintainer approval gates CI on first-time or untrusted forks. After code-review approval, the maintainer rebases and SSH-signs commits locally.
* **Staging branch (`refs/heads/refinery/verified`) and `(tree_oid, base_oid)` matching:**
  * Update `check_pre_push` in `crates/srx-flow/src/guard.rs` and `VERIFIED_REF` in `crates/srx-flow/src/queue.rs`: keep `refs/refinery/staging/*` blocked from remote push, and serialize pushes of unsigned atomic per-task commits onto `refs/heads/refinery/verified` through `Refinery` (single writer prevents Git non-fast-forward collisions).
  * Do not squash multi-task waves before remote CI finishes. Remote CI evaluates every non-merge commit in `base_oid..staging_tip` so one passing test cannot mask weak tasks.
  * Add `push: branches: [refinery/verified]` to `.github/workflows/ci.yml`. Key `concurrency.group` on `${{ github.ref }}-${{ github.sha }}` (`cancel-in-progress: false` for `refinery/verified`) so concurrent runs do not cancel each other.
  * During `/promote`, `queue.rs` creates one SSH-signed wave commit (`git commit-tree {tree} -p origin/main -S`). That works for both single commits (`N = 1`) and multi-commit waves (`N >= 2`) because `local_oid^{tree} == staging_tip^{tree}` and `local_oid^ == base_oid == origin/main`.
  * `check_pre_push` resolves the remote `refs/heads/refinery/verified` tip SHA with `git ls-remote` or `gh api`, checks that `(tree_oid, base_oid)` matches `local_oid`, and queries GitHub check runs by that `staging_tip` `head_sha` (zero log scraping).
  * **Check-run rule:** Every required `CiTier 1` job must report `conclusion == "success"`. Path-scoped jobs may report `skipped` only when listed in the explicit path-filter allowlist.
  * **Fail closed:** If `gh` is missing, unauthenticated, offline, or rate-limited, `check_pre_push` refuses pushes to `refs/heads/main`.
* **Post-push audit (`audit-main.yml`):** Run on `push: branches: [main]` with scoped `issues: write` permission. Flag any commit whose `(tree_oid, base_oid)` lacked passing `refinery/verified` or external-PR checks by opening a GitHub tracking issue.
* **`AirgapLocal` offline profile:** Add `cargo xtask check --offline --base <sha>`, invoking `cargo` with `--offline --locked`. It runs the offline-safe subset of local lints, unit tests, and `tdd verify-range`. When cargo caches, `srx-verify`, Chromium, or `gh` are absent, it emits `UnknownReason::AvailabilityHold` or `Skipped` (matching [specs/verify.md](../specs/verify.md)). Verified offline commits stay on local `refs/refinery/staging/*`, rebase onto `origin/main` when online, and push to `refs/heads/refinery/verified`.
* **Local hook boundaries:** `eval_hook_guard` (`guard.rs:216-255`) checks worktree ownership and optional `SRX_FLOW_GUARD=1` primary-checkout writes; it is not a fail-closed security boundary. Keep `pre-commit` under `30 s` (docs, agents, and metadata only). Preserve `SRX_WORKER=1`, which skips global `srx-docgen sync` on parallel worker commits so `Refinery` runs sync once per batch.

### 2. Class 1 Security, I/O, and Constant-Time Hardening

* **Reuse `crates/srx-sys` (fix truncation and feature gate):** `NativeFs::open_read_nofollow_under` and `OsFs::{read_capped_under, write_atomic_under}` are already public, but `read_capped_under` truncates silently and `depot` helpers pull heavy deps. Move fail-closed `open_new_private_file` and `read_regular_file_capped` into core `crates/srx-sys/src/fs.rs` (outside `feature = "depot"`).
* **Constant-time `SecretDigest` in `crates/srx-proto`:** `crates/srx-proto/Cargo.toml` already depends on `subtle` and `zeroize` and stays `no_std`-compatible. Place `SecretDigest` there with private inner bytes, redacted `Debug`, zero `PartialEq`, `Eq`, `Ord`, `PartialOrd`, `Hash`, `Deref`, `AsRef<[u8]>`, or `Display`, plus `ct_eq(&self, other: &Self) -> bool` and explicit `expose_secret()`. Migrate existing raw `[u8; 32]` token/digest comparisons incrementally.
* **Remove duplicates:** Delete raw `O_NOFOLLOW`/`O_NONBLOCK` and fail-closed read helpers in `crates/srx-verify/src/main.rs` and route them through core `srx-sys`.
* **Two `clippy.toml` profiles (no 17-file copy):**
  * Keep `crates/srx-lint` strictly as the ASD-STE100 Markdown prose linter (zero Rust AST parsing).
  * Maintain root `clippy.toml` for the `44` workspace members (`reason` strings cite `srx-sys` replacements).
  * Maintain one standalone `std`-only profile at `.srx/clippy-std/clippy.toml` supplied through `CLIPPY_CONF_DIR=.srx/clippy-std` for the `17` excluded crates (Clippy loads only `clippy.toml` or `.clippy.toml` inside `CLIPPY_CONF_DIR`).
  * Restrict `.srx/clippy-std/clippy.toml` to dangerous primitives with safe `std` alternatives (such as `Permissions::from_mode` and `symlink`); exempt `std`-only build/dev tools from blanket `std::fs::{read, write, OpenOptions::open, create_dir_all, rename}` bans because they cannot import `srx-sys`.
  * Define `prangri` and `shulni` parity by equivalent banned-API intent, not byte-identical files.
* **Expanded workspace banned calls:** In root `clippy.toml` (for the `44` workspace members), ban raw `std::fs::{File::open, File::create, File::create_new, OpenOptions::open, read, write, create_dir_all, remove_file, remove_dir_all, rename, copy, hard_link, set_permissions}`, `std::fs::Permissions::from_mode`, `std::os::unix::fs::symlink`, and `tokio::fs` equivalents outside `srx-sys` and tests. Do not attempt to ban `==` / `!=` operators in Clippy.
* **Conditional ratchet and `#[allow]` enforcement:** Measure exact Phase 0A violation counts first. If low, fix violations directly and enable `deny` with zero ratchet file. Otherwise track counts **per crate and per rule** in `.srx/lint-baseline.yaml` (never a single global sum that allows shifting violations between crates). Enforce `#[allow(clippy::disallowed_methods)]` restrictions through Clippy `forbid` / `allow_attributes` or a `srx-verify` lexical scan across `src/`, not whitespace-stripped text matching in `validate.rs`.

### 3. Trusted `srx-verify` Execution and Diff-Shape Replay (`Tier 1`)

* **Separate judge from code under test:** Build `srx-xtask` and the `srx-verify` assertion-scanner CLI from trusted `merge_base` into `$RUNNER_TEMP/srx-gate/`, never from PR `HEAD`. Pre-build gate binaries on `main` pushes keyed by full local dependency cone (`Cargo.lock`, `rustc --version`, `srx-verify`, `srx-proto`, `srx-proto-sys`, `srx-policy`, `srx-sys`, `srx-lint`, `srx-xtask`) — or expose the scanner behind a minimal `--no-default-features` target to skip compiling `cedar-policy`, bundled SQLite, and `ed25519-dalek` — and download read-only on PRs (`save-if: false`). Flag edits to `.cargo/config.toml`, `build.rs`, `crates/srx-xtask/`, and `crates/srx-verify/` as `[T1:TRUST]`, requiring explicit maintainer review before fork CI runs.
* **Fix all three `srx-verify` scanners and expose CLIs:** Replace single-line substring matching in `find_assert_eq_tautology`, `is_real_assertion_line`, and `scan_blocked_patterns` with a ~150-line zero-dependency Rust lexical scanner that skips `//`, nested `/* */`, `"..."`, and `r#"..."#`. Validate with a `V-INV-04` clean-twin fixture containing doc strings `"assert!(true)"` and multi-line tautologies. Expose assertion-delta, balance, and `evaluate_bug_refutation` (`V-INV-21`) as `srx-verify` CLI subcommands.
* **Diff-shape replay contract (`cargo xtask tdd verify-range --base <sha>`):**
  * Compute `merge_base` with `git merge-base <base> <head>`. Track renames with `git diff -M`.
  * Exempt doc-only edits, `plan/`, `CHANGELOG.d/`, `dossiers/`, `srx-docgen sync` output, and `Cargo.lock`-only bumps.
  * Derive minimum checks from diff shape (`ΔP`, `ΔT`, `crate tier`), never from commit prefix. Prefixes may only raise strictness (for example, `fix:` forbids exemptions).
  * **`Tier 1` + `ΔP != ∅` + `ΔT != ∅` (external `tests/*.rs`):** Copy `merge_base` into a temporary worktree, apply only `ΔT` (and matching `tests/common/` or fixtures), strip `.git`, scrub `CI` and `GITHUB_*` env vars, and run affected crate tests with `--offline` (Cargo skips registry fetches; note `--offline` does not block arbitrary outbound TCP from test/build code). Require test failure (`Verdict::Fail` from `cargo test` exit `101` assertion/panic). Then run on `HEAD` and require exit `0`.
  * **Quarantine `[dev-dependencies]`:** Do not splice PR `[dev-dependencies]` changes into `merge_base`. When `Cargo.toml` changes dependencies, require `HEAD` pass, assertion-balance pass, and `[T1:TRUST]` review.
  * **`Tier 1` + `ΔP != ∅` + `ΔT == ∅`:** Require unchanged `tests/*.rs` pass with zero dropped assertions plus a maintainer `Refactor-Only` label.
  * **Deleted `tests/*.rs`:** Treat removed test files as `after_assertions = 0`.
  * **New crates and submodules:** Exempt newly created crates from `merge_base` replay (require `HEAD` pass plus assertion balance). For `160000` gitlink bumps (`prangri`, `shulni`), validate pin match and run cross-repo smoke checks.
  * **`Tier 2` crates:** Allow inline `#[cfg(test)]` tests; still run assertion-balance checks on modified test files.
  * **Infra vs. defect codes:** Map OOM (`137`), timeouts, apply conflicts, and offline cache misses to `[T1:TDD-INFRA]`, distinct from `[T1:TDD]`.
  * **Deferral:** Automated `Red-Compile` symbol-to-diff matching and automated public schema-change detection wait until dry-run data justifies AST analysis in `srx-verify`.
* **Untrusted PR isolation:** Run `tdd-replay` only on `pull_request` (never `pull_request_target`) with `permissions: contents: read`, zero secrets, `persist-credentials: false`, `save-if: false`, bounded timeouts, and capped stdout/stderr.

### 4. Real-Surface Oracles, Dependency Walls, and Nightly Mutation (`CiTier 2`)

* **Desktop (`srx-ui`):** Move `gpui-headless`, `journeys_desktop`, and `journeys verify --surface desktop --surface tv` onto `ubuntu-latest` PR and staging CI once Phase 0A passes. Do not duplicate the existing `gpui-headless` `cargo deny` job.
* **Dependency walls and `deny.toml`:** Move the full `44`-crate bash `K-INV-15` wall (plus feature and env walls) from `.github/workflows/ci.yml` into `crates/srx-xtask/src/validate.rs` (keeping GUI surface walls in `gui.rs`). Add excluded crates `srx-arcade*` and `srx-island*` to `supply-chain` `cargo deny` checks. Set `persist-credentials: false` on touched `ci.yml` checkouts.
* **Headless `srx-kit` `proptest` state-machine sweeps:** Run pure-Rust `proptest` enum state-machine tests for editor and workbench transitions inside `crates/srx-kit`. Gate them behind `#[cfg(feature = "editor")]` so editor-free `wasm32` builds stay clean. Drive time steps with deterministic `VirtualClock` values and shrinking replay seeds.
* **Strict C ABI harness compiler flags:** Pass `-Wall -Wextra -Wconversion -Wshadow -Werror` on Clang and GCC (and `/W4 /WX` on MSVC) alongside `-std=c11 -pedantic-errors` when `tools/srx-xtask/src/pqc.rs::verify_linked_c_harness` compiles `tools/srx-pqc-sys/tests/c_abi_harness.c`.
* **CI topology:** Keep existing job topology until Phase 0A timing data identifies lanes exceeding `4 min` p95; split only slow or path-scoped jobs afterward.
* **Terminal (`srx-tui`):** Add `srx-pty` and `srx-pty-sys` to `crates/srx-tui/Cargo.toml` `[dev-dependencies]` (checked against `FORBIDDEN_TUI_CRATES`). Run `TestBackend` cell checks plus `2–3` Unix real-PTY `AlacrittyVtBackend` smoke tests with predicate waits and process-group cleanup.
* **Web and Arcades:** Verify exact `srx-web` CSP headers in a `< 1 s` Rust integration test during Phase 1. Defer building `std`-only `crates/srx-xtask/src/cdp.rs` (`--remote-debugging-port=0` reading `DevToolsActivePort` from a `0700` temp profile dir, pinned Chromium, `--no-sandbox` CI note, `CDP_GATE_MODE=warn` until flake rate stays `< 2%` over `50` runs) until interactive DOM and WebGL2 tests land.
* **Prangri and Shulni:** Add `OverlayDispatcher` hit-tests in `prangri/crates/pn-shell/tests/hittest_and_overlay.rs`, replace hardcoded `SHULNI_SHA` with `prangri/.srx/shulni.lock`, and remove the duplicate cache key (verify exact lines once submodule is checked out). Extend `shulni/crates/sn-xtask/src/sn_diff.rs` with SSA IR (Static Single Assignment Intermediate Representation) comparison where absent, target-triple and compiler tags, OS-gated sanitizers (`ASAN` omitted on `MSVC`, `ASAN_OPTIONS=detect_leaks=0` where unsupported), and `10 s` timeouts. Keep `shulni` `hook pre-tool` intact. In `sharbh` CI, `sharbh-sn-differential` replaces `track-b-sn`'s `continue-on-error: true` job after `14` consecutive passing runs.
* **Nightly Mutation (`CiTier 2`, `VerifyLane::Lane2`, `V-INV-19`):** Run external MIT-licensed `cargo-mutants` (registered in `specs/verify.md` Gate 3) nightly or on opt-in labels across `srx-policy`, `srx-sandbox`, `srx-proto`, and `srxd`. Feed JSON reports into `srx-verify lane2 --mutation-json`. Deprecate or remove `DeterministicMutationRunner` after moving any `MutationReport` unit tests to static JSON fixtures.

### 5. External Templates, Failure Envelope, Controls, and Metrics

* **Doors and templates:** Store full adversarial test templates in `specs/verify.md` (planned in Phase 0A). Add `1–2` short pointer lines in `.agents/doors/fix.md` and `ship.md`, keeping both under `MAX_DOOR_BYTES = 3,500` (`/fix <= 2,800 B`). Re-render across the Core `6` runtimes with `cargo xtask flow agents render` and verify with `cargo xtask flow agents check`.
* **Failure envelope:** Order checks lowest-cost first (`clippy.toml` -> assertion-integrity scan -> local tests -> `tdd-replay` -> surface tests). Emit `< 20` lines per failure with `[T1:CODE]`, file/symbol, broken rule, fix pointer, and reproduction command (surface bundles under `target/ui-artifacts/<surface>/<test-id>/`). Doors instruct agents to stop and escalate to the human maintainer after `2` consecutive failures on the same gate code.
* **Controls:** Set `TDD_GATE_MODE`, `CLIPPY_RATCHET_MODE`, `CDP_GATE_MODE`, and `MUTATION_GATE_MODE` (`off | warn | enforce`) as maintainer-only GitHub repository variables, never PR-editable files (`AGENTS.md` untrusted-config rule).
* **Metrics:** Count non-doc LOC with `tokei` (or a pure-Rust counter) excluding docs, generated code, and submodules. Compute reopened `Bug` rate as reopened `Bug` issues divided by closed `Bug` issues in the `60–90`-day window. Maintainers or `/fix` add `Regressed-Commit:` trailers when fixing post-rollout regressions.

---

## Alternatives Considered

### Alternative A: Strict PR-Only Ruleset on `main` for Maintainer and `Refinery`

* **Pros:** Blocks unverified direct pushes server-side for every actor, including a maintainer key using `--no-verify`.
* **Cons:** Requires PRs for maintainer and `Refinery` commits, introduces `web-flow` merge signatures, and amends [ADR-0019](../adr/0019-licensing.md) Decision #6 and [ADR-0024](../adr/0024-fix.md) Decision #3.
* **Reason for Rejection:** Scope constraint: pull requests serve external contributors only. Maintainer, agent, and `Refinery` commits use `refs/heads/refinery/verified`, SSH-signed `/promote`, and `audit-main.yml` to preserve linear SSH-signed history.

### Alternative B: Direct Maintainer Pushes to `main` With Local Hooks Only

* **Pros:** Lowest push latency with zero staging-branch wait.
* **Cons:** `--no-verify` bypasses local hooks, local environments diverge from Linux CI, and `Tier 1` regressions hit `main` before post-push CI catches them.
* **Reason for Rejection:** Remote Linux `CiTier 1` and `tdd-replay` must pass on `refs/heads/refinery/verified` before `/promote` moves `origin/main`.

### Alternative C: Local Hash-Bound `session.yaml` Receipt Database

* **Pros:** Gives local Red-First proof without a `merge_base` worktree in CI.
* **Cons:** Autonomous agents can spoof local files, and hashes break under `rebase`, `cargo fmt`, `srx-docgen sync`, and wave promotion.
* **Reason for Rejection:** High spoof risk and maintenance cost; stateless CI replay on `merge_base + ΔT` replaces local receipts.

### Alternative D: Prose-Only TDD Rules in `.agents/doors/*`

* **Pros:** Zero implementation code and zero CI runtime cost.
* **Cons:** `.agents/doors/fix.md` already requests failing tests first, yet stubbed tests and live `srx-ui` bugs passed existing checks.
* **Reason for Rejection:** Prose alone does not prevent tautological, deleted, or skipped tests under automated edits.

### Alternative E: Mergeable `--visual-spike` and Free-Form PR-Body Bypass Flags

* **Pros:** Lowers friction for experiments, new APIs, and refactors.
* **Cons:** Autonomous agents select exemption flags when tests are hard to write.
* **Reason for Rejection:** Experiments use `spike/*` branches and draft PRs; `Refactor-Only` requires a maintainer label.

### Alternative F: External `tests/*.rs` and `pub`-Item AST Checks Across All `58` Crates

* **Pros:** Single uniform rule across all crates.
* **Cons:** Forces unnecessary `pub` exports in `Tier 2` crates, exceeds `std`-only `srx-xtask` parsing limits, and rewards trivial `let _ = fn();` calls.
* **Reason for Rejection:** Closed `Tier 2` allowlist keeps pure helpers private and avoids brittle AST theater.

### Alternative G: Mutation Testing Inside `CiTier 1` or `DeterministicMutationRunner`

* **Pros:** Catches weak assertions before merge.
* **Cons:** `DeterministicMutationRunner` (`lanes.rs:954-1051`) has no Rust parser or `cargo test` runner, and mutant rebuilds break `< 5 min` `CiTier 1`.
* **Reason for Rejection:** External `cargo-mutants` runs nightly or opt-in in `CiTier 2` (`VerifyLane::Lane2`).

### Alternative H: `clippy::disallowed_methods` for `==` and Rust Rules in `srx-lint`

* **Pros:** Aims to place all Class 1 checks in one tool.
* **Cons:** `disallowed_methods` cannot match binary `==` / `!=`, and `srx-lint` is the ASD-STE100 Markdown prose linter with zero Rust parser.
* **Reason for Rejection:** `SecretDigest` in `crates/srx-proto` enforces constant-time equality at compile time; `srx-lint` stays prose-only.

### Alternative I: Whole-Screen PNG Diffs, Node/Playwright, and Separate Submodule CDP Clients

* **Pros:** Reuses third-party browser stacks or full-window screenshots.
* **Cons:** PNG diffs flake across font drivers and bloat Git; Node/Playwright violate zero-dependency `xtask` and `K-INV-15`; duplicate CDP clients triple maintenance.
* **Reason for Rejection:** Use structural surface checks, a Rust CSP integration test, and one `std`-only `cdp.rs` runner.

### Alternative J: Inline Adversarial Templates in `.agents/doors/{ship,fix}.md`

* **Pros:** Keeps checklists inside always-loaded prompts.
* **Cons:** Exceeds `MAX_DOOR_BYTES = 3,500` (`ADR-0024` caps `/fix` at `<= 2,800 B`) and adds prompt noise across the Core `6` runtimes.
* **Reason for Rejection:** Templates live in `specs/verify.md` with `1–2` line pointers in doors.

### Alternative K: Duplicating Safe I/O or Assertion Scanners in `srx-xtask`

* **Pros:** Avoids invoking `srx-verify` from `srx-xtask`.
* **Cons:** Duplicates existing `srx-sys` and `srx-verify` engines and drifts security rules.
* **Reason for Rejection:** Reuse `srx-sys` and invoke cached trusted `srx-verify` binaries from `srx-xtask`.

### Alternative L: Treating `eval_hook_guard` or Git Hooks as Fail-Closed Security

* **Pros:** Suggests hard enforcement before push.
* **Cons:** `guard.rs:216-255` is best-effort checkout isolation, and Git hooks are bypassed with `--no-verify`.
* **Reason for Rejection:** Server-side rulesets block non-maintainer pushes; `audit-main.yml` detects maintainer bypasses.

### Alternative M: GitHub Merge Queues (`merge_group:`)

* **Pros:** Serializes concurrent PR merges with speculative CI runs.
* **Cons:** Requires GitHub PRs and `web-flow` merge commits for every landing, conflicting with [ADR-0019](../adr/0019-licensing.md) Decision #6 and org-plan constraints.
* **Reason for Rejection:** Pull requests serve external contributors only; SHA-keyed `refinery/verified` runs handle concurrency without merge queues.

### Alternative N: Pre-Signed Immutable Per-Wave Refs (`refs/heads/refinery/verify/<wave-id>`)

* **Pros:** `/promote` fast-forwards the exact signed commit SHA that passed CI.
* **Cons:** Requires the maintainer to SSH-sign twice on every failed CI run and adds ref-deletion cleanup for every wave.
* **Reason for Rejection:** Matching `(tree_oid, base_oid)` across unsigned staging CI and one SSH-signed `/promote` wave commit eliminates double-signing while preserving rebase safety.

---

## Risks & Limits

Strategic frameworks (`SWOT`, `TCO`, `JTBD`, `GTM`) live in [sharbh.md](./sharbh.md) and [gtm.md](./gtm.md). The table below maps `STRIDE` and `FMEA` failure modes for this testing architecture.

| Risk / Failure Mode | Class | Impact / Limit | Mitigation |
| :--- | :--- | :--- | :--- |
| PR edits `srx-verify` or `srx-xtask` to self-pass replay | `STRIDE: Elevation` | Defeats all TDD and assertion checks | Build judge strictly from `merge_base` in `$RUNNER_TEMP/srx-gate/`; tag `[T1:TRUST]`. |
| Fork `build.rs` or proc-macro exfiltrates code during replay | `STRIDE: Info Disclosure` | Cargo `--offline` does not block arbitrary outbound TCP | Require maintainer fork approval, zero secrets, `persist-credentials: false`, stripped `.git`, scrubbed `CI`/`GITHUB_*`, and `[dev-dependencies]`/`[T1:TRUST]` quarantine. |
| Maintainer runs `git push --no-verify` straight to `main` | `STRIDE: Repudiation` | Server ruleset cannot stop maintainer key | `audit-main.yml` (`issues: write`) opens a tracking issue on any unverified `(tree_oid, base_oid)`. |
| `refinery/verified` CI cancellations under parallel pushes | `FMEA: Availability` | Drops valid CI results | Key concurrency on `${{ github.ref }}-${{ github.sha }}`; keep `cancel-in-progress: false`. |
| `gh` API lag, outage, or rate limit during `/promote` | `FMEA: Deadlock` | Blocks legitimate promotion | `check_pre_push` fails closed with clear retry message; never silently permits push. |
| GitHub `10 GB` cache eviction or cold `srx-ui` replay > `4 min` | `FMEA: Latency` | Exceeds `CiTier 1` budget | `main` warms read-only caches; Phase 0A measures timings and moves slow crates to nightly if needed. |
| PTY or SwiftShader flake blocks wave promotions | `FMEA: Flake` | Erodes gate trust | Keep `CDP_GATE_MODE=warn` until `< 2%` flake over `50` runs; separate `[T1:TDD-INFRA]`. |
| Inline `#[cfg(test)]` deletion on `Tier 1` crate | `FMEA: Coverage Gap` | Replay targets `tests/*.rs` only | Pair with lexical `assertion-integrity` scans on all modified test code and nightly `cargo-mutants`. |
| Deleted `tests/*.rs` bypasses assertion delta | `FMEA: Bypass` | Silently removes regression checks | Count deleted files as `after_assertions = 0` inside `compute_file_assertion_delta`. |
| `AirgapLocal` offline divergence from Linux CI | `FMEA: Parity Drift` | Offline passes fail later on staging | Stage offline work on `refs/refinery/staging/*`; require passing remote CI before `/promote`. |

---

## Non-Functional Requirements

* **Security:** Follow Technical Plan §§1–3 (`merge_base` judge, `--offline`, scrubbed env, `persist-credentials: false` on touched `ci.yml` checkouts, maintainer-only repo variables, `DOCUMENT_CSP` and `script-src 'none'`, `0700` temp profile dir with `RAII` kill-on-drop for `cdp.rs`). Preserve sole `Apache-2.0`, `deny.toml`, `K-INV-15`, and `unsafe_code = "forbid"` in `xtask`.
* **Performance and Cost:** Local checks `< 30 s`; `CiTier 1` shards `<= 4 min` p95 and `< 5 min` total across `20` consecutive runs. Phase 0A records runner-minute delta and GitHub `10 GB` cache usage before sharding.
* **Rollout and Rollback:** Promote one variable (`TDD_GATE_MODE`, `CLIPPY_RATCHET_MODE`, `CDP_GATE_MODE`, `MUTATION_GATE_MODE`) from `warn` to `enforce` after `14` consecutive passing runs and `< 5%` false positives. Roll back instantly by resetting that GitHub repository variable to `warn` or `off`.

---

## Additional Resources

* [Design Index](./README.md) — Technical design document catalog.
* [Parallel Workflows](./workflows.md) — Worktree and `Refinery` rules (reconciled in Phase 0A).
* [ADR-0026: Trinity TDD and Real-Surface UI Testing](../adr/0026-tdd.md) — Accepted baseline ADR amended by proposed `adr/0028-testing.md`.
* [Verification Specification](../specs/verify.md) — `VerifyLane 0/1/2`, `V-INV-17` through `V-INV-21`, Gate 3 tools, and `VerificationEnvelope`.
* [Surfaces Specification](../specs/surfaces.md) — Desktop, TUI, web, and mobile surface contracts.
* [ADR-0019](../adr/0019-licensing.md) and [ADR-0024](../adr/0024-fix.md) — Preserved licensing, history, and `/fix` decisions.
* [Core Principles](../principles/README.md) — `P-01` through `P-15` (do not add `P-16`).
* [Research Index](../research/README.md) — Verified literature catalog and `12` domain briefs.

---

## Future Improvements

* **Dynamic diff hints (`srx-verify hint --diff`):** Emit `3–5` diff-scoped adversarial prompts once CLI contract and latency cap are designed.
* **Runtime mutant schemata:** Evaluate single-compile schemata in `srx-verify` if nightly `cargo-mutants` exceeds `45 min`.
* **Deferred `CiTier 2` suite:** Hosted nightly software-GPU runners (Lavapipe, WARP, macOS offscreen), off-Git SHA-256 visual baselines, and pre-release attestation signed by maintainer hardware (`crates/srx-xtask/src/release.rs`).
* **Cross-surface frame auditor:** Extract shared layout checks after `srx-ui` invariants reach `0` false positives over `14` consecutive runs.
* **Windows `ConPTY` and `prangri` OS-leaf checks:** Add after `pn-platform` stabilizes.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) (*Investigating Test Overfitting on SWE-bench*) | `threat` | [agents](../research/agents.md) | Motivates stateless `merge_base + ΔT` replay and lexical `assertion-integrity` scans. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) (*Who Checks the Model Checkers: Hardened Testing of TLA+ Tools*) | `adopt` | [verification](../research/verification.md) | Grounds `sn_diff.rs` SSA IR versus strict ISO C11 differential checks. |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) (*QuickCheck*) | `adopt` | [fuzzing](../research/fuzzing.md) | Grounds `proptest` sweeps across viewports, DPI, font scales, `srx-sys`, and RTL/CJK/IME inputs. |
| [`2612.11350v1`](https://arxiv.org/abs/2612.11350v1) (*SWE-Fuzz: Coding Agents Are Autonomous Software Fuzzers*) | `baseline` | [fuzzing](../research/fuzzing.md) | Informs `< 20`-line counterexample reports for automated repair loops. |
| [`2612.00173v1`](https://arxiv.org/abs/2612.00173v1) (*TerminalWorld Multimodal: Agentic Terminal Use Is Visual*) | `baseline` | [terminal](../research/terminal.md) | Grounds parsed cell-grid assertions over empty smoke strings. |
| [`2608.03743v1`](https://arxiv.org/abs/2608.03743v1) (*Can LLMs Test Terminal User Interfaces?*) | `adopt` | [terminal](../research/terminal.md) | Grounds `(row, col)` cell-grid counterexamples and live Unix PTY smoke tests. |

---

## Detailed Implementation Plan

Land documentation references in `sharbh` first (`Phase 0A`).
Land code changes inside-out (`shulni`, then `prangri`, then `sharbh`) in dedicated worktrees: `~/Knowledge/worktrees/shulni-<slug>`, `~/Knowledge/worktrees/prangri-<slug>`, and `~/Knowledge/worktrees/sharbh-<slug>`.
Run `git submodule update --init shulni prangri` before executing submodule steps or verification commands.
Out of scope: `crates/srx-xtask/src/hook.rs` (`std`-only; cannot import `srx-sys`) and `crates/srx-proto/src/auth.rs` (already defines `CapabilityToken` and `ReconnectSecret` with `ZeroizeOnDrop` and `ct_eq`).

### Landed Baseline (Desktop Phase 0 — Complete under [ADR-0026](../adr/0026-tdd.md))

* Verified on `origin/main`: `crates/srx-ui/Cargo.toml:25,48`, `crates/srx-ui/src/lib.rs:10-13`, `crates/srx-ui/src/gpui/palette.rs:103,115-116`, `crates/srx-ui/src/gpui/code.rs:100-106`, `crates/srx-ui/tests/gpui_headless_e2e.rs`, `crates/srx-xtask/src/gui.rs:124-127,275-276`, and `.github/workflows/ci.yml:418-424`.

### Phase 0A — Amendment Preparation, Reconciliation, and Baselines (Zero Breaking Changes)

1. **`adr/0028-testing.md` (Create), `adr/0026-tdd.md` (Modify), `adr/README.md` (Modify):**
   Create `adr/0028-testing.md` with `Amends: ADR-0026`.
   Mark `shulni/adr/0007-testing.md` and `DeterministicMutationRunner` superseded in `adr/0026-tdd.md`.
   Run `cargo xtask docs sync` to update `adr/README.md`.
2. **`design/workflows.md` (Modify):**
   Update the promotion flow section for unsigned atomic commits on `refs/heads/refinery/verified`.
   Document single-writer `Refinery` pushes and `(tree_oid, base_oid)` checks during `/promote`.
3. **`shulni/adr/0008-testing.md` (Create), `shulni/adr/README.md` (Modify), `shulni/specs/sn.md` (Modify), `shulni/.srx/ste-glossary.toml` (Modify):**
   Create the adoption ADR referencing `sharbh/adr/0028-testing.md`.
   Add differential check rules to `shulni/specs/sn.md` and new terms to `shulni/.srx/ste-glossary.toml`.
   Keep `shulni/.srx/gates.yaml` (`18` core and `7` adoption gates) and `shulni/.srx/tasks.yaml` (`30` tasks) unchanged.
4. **`prangri/adr/0010-testing.md` (Create), `prangri/adr/README.md` (Modify), `prangri/specs/renderer.md` (Modify), `prangri/.srx/shulni.lock` (Create), `prangri/.srx/ste-glossary.toml` (Modify):**
   Create the adoption ADR referencing `sharbh/adr/0028-testing.md`.
   Document `OverlayDispatcher` hit-test rules in `prangri/specs/renderer.md` and new terms in `prangri/.srx/ste-glossary.toml`.
   Create `prangri/.srx/shulni.lock` containing one line: `sha=<40-hex-commit>` (no comments, trailing newline).
   Keep `prangri/.srx/gates.yaml` (`20` core and `8` adoption gates) unchanged.
5. **`specs/verify.md` (Modify), `specs/surfaces.md` (Modify), `principles/determinism.md` (Modify), `principles/toolkit.md` (Modify), `.srx/ste-glossary.toml` (Modify):**
   Add the adversarial test template section to `specs/verify.md` (bounds, symlink/TOCTOU, `0600` mode, RTL/CJK, concurrency, `proptest` seeds).
   Register `cargo-mutants` (`MIT`) in Gate 3 of `specs/verify.md`.
   Add `[T1:SHULNI]` to the diagnostic code table in `specs/verify.md`.
   Align `V-INV-17` through `V-INV-21` references in `specs/surfaces.md`, `principles/determinism.md`, and `principles/toolkit.md`.
   Register `SecretDigest` in `.srx/ste-glossary.toml` (`CdpOracle`, `CiTier`, and `TddReplay` already exist at lines `46`, `49`, and `209`).
6. **Baselines and measurements (No code change):**
   Record the `30`-day pre-rollout defect baseline in `plan/testing-baseline.md`.
   Measure cold and warm `merge_base + ΔT` replay timings on `srx-ui`, `srxd`, and `srx-proto` on `ubuntu-latest`.
   Record runner-minute delta and GitHub `10 GB` cache usage for `CiTier 1`.
   Count `clippy.toml` violations per crate to decide if Phase 1 creates `.srx/lint-baseline.yaml`.
   Run `cargo deny check --config deny.toml --manifest-path crates/srx-ui/Cargo.toml --features gpui-headless` and `cargo test -p srx-ui --features gpui-headless` on `ubuntu-latest`.

* **Phase 0A checkpoint:** `cargo xtask docs check && cargo xtask research check --strict`

### Phase 1 — Proactive Safety, CI Fixes, and Reusable Engines (`warn`-First)

7. **`crates/srx-proto/src/secret.rs` (Create), `crates/srx-proto/src/lib.rs` (Modify), `crates/srx-proto/tests/secret_digest.rs` (Create):**
   Define `pub struct SecretDigest<const N: usize>([u8; N]);` (`no_std`, derives `ZeroizeOnDrop`, private inner array).
   Implement redacted `Debug`, `from_bytes([u8; N])`, `ct_eq(&self, other: &Self) -> bool`, and `expose_secret(&self) -> &[u8; N]`.
   Omit `PartialEq`, `Eq`, `Ord`, `PartialOrd`, `Hash`, `Deref`, `AsRef<[u8]>`, and `Display`.
   Export `SecretDigest` from `crates/srx-proto/src/lib.rs`.
   Add property tests for `ct_eq`, redaction, and zeroization in `crates/srx-proto/tests/secret_digest.rs`.
8. **`crates/srx-sys/src/fs.rs` (Modify), `crates/srx-sys/src/depot.rs` (Modify), `crates/srx-sys/src/lib.rs` (Modify), `crates/srx-sys/Cargo.toml` (Modify), `crates/srx-sys/tests/confined_io.rs` (Create):**
   Move `open_new_private_file`, `read_regular_file_capped`, `validate_clean_dir_path`, and `open_regular_read_nofollow` from `depot.rs` into `fs.rs` (outside `feature = "depot"`).
   Add `(meta.dev(), meta.ino()) == (pre_meta.dev(), pre_meta.ino())` TOCTOU checks inside `read_regular_file_capped`.
   Keep public re-exports inside `crates/srx-sys/src/depot.rs` for `--features depot` callers.
   Keep `OsFs::read_capped_under` unchanged on Unix (`fs.rs:186-197`) and Windows (`fs.rs:328-339`) for existing truncating callers.
   Add `#[allow(clippy::disallowed_methods)]` solely on `Permissions::from_mode(0o600)` inside `crates/srx-sys/src/fs.rs`.
   Add `proptest.workspace = true` under `[dev-dependencies]` in `crates/srx-sys/Cargo.toml`.
   Add property tests for symlink swaps, `0644` rejections, and oversized reads in `crates/srx-sys/tests/confined_io.rs`.
9. **`crates/srx-verify/src/main.rs` (Modify), `crates/srx-verify/src/lanes.rs` (Modify), `crates/srx-verify/src/gates.rs` (Modify), `crates/srx-verify/tests/lexical_scanner.rs` (Create):**
   Delete `ensure_existing_regular_file`, `unix_o_nofollow`, `unix_o_nonblock`, and `read_capped_file` (`main.rs:120-203,241-285`).
   Route those callers and `read_regular_text_bounded` (six callers in `main.rs`) through `srx_sys::read_regular_file_capped`.
   Update `batch_af_tests` (`main.rs:2780-2805`) to test the `srx-sys` path.
   Upgrade `find_assert_eq_tautology` (`lanes.rs:411-442`), `is_real_assertion_line` (`lanes.rs:444-450`), and `scan_blocked_patterns` (`lanes.rs:452-484`) with a ~150-line zero-dependency Rust lexical scanner skipping `//`, nested `/* */`, `"..."`, and `r#"..."#`.
   Add a `V-INV-04` clean-twin fixture in `crates/srx-verify/tests/lexical_scanner.rs` covering doc strings `"assert!(true)"` and multi-line tautologies.
   Add four CLI subcommands on the full `srx-verify` binary (no `[features]` split):
   * `srx-verify assert-delta --before <path> --after <path> --json` (returns exit `0` pass, `2` drop/tautology; deleted files pass `after = ""`, yielding `after_assertions = 0`).
   * `srx-verify assert-balance --report-json <path>` (evaluates `gates.rs:180-233`; exit `0` pass, `2` fail).
   * `srx-verify bug-refute --base-json <path> --head-json <path>` (evaluates `lanes.rs:843-899`; exit `0` pass, `2` fail).
   * `srx-verify lane2 --cargo-mutants-json <path> --change-id <id> --tree-oid <oid>` (converts `mutants.out/outcomes.json` into `MutationReport`: `caught` to `killed`, `missed` to `survived`, `timeout` to `survived` with timeout flag, `unviable` excluded from `total_mutants`).
   Add `srx-verify scan-allow --root <path>` to reject `#[allow(clippy::disallowed_methods)]` outside `crates/srx-sys/src/fs.rs`, `#[cfg(test)]`, and `tests/`.
10. **`clippy.toml` (Create), `.srx/clippy-std/clippy.toml` (Create), `Cargo.toml` (Modify), `.srx/lint-baseline.yaml` (Create if Phase 0A counts > `0`), `crates/srx-xtask/tests/clippy_std_smoke.rs` (Create):**
    Add `disallowed_methods = "deny"` and `allow_attributes = "deny"` under `[workspace.lints.clippy]` in root `Cargo.toml`.
    Add workspace `clippy.toml` banning raw `std::fs::{File::open, File::create, File::create_new, OpenOptions::open, read, write, create_dir_all, remove_file, remove_dir_all, rename, copy, hard_link, set_permissions}`, `std::fs::Permissions::from_mode`, `std::os::unix::fs::symlink`, and `tokio::fs` equivalents (each `reason` names its `srx-sys` replacement).
    Add `.srx/clippy-std/clippy.toml` banning `std::fs::Permissions::from_mode` and `std::os::unix::fs::symlink` only (loaded through `CLIPPY_CONF_DIR=.srx/clippy-std`).
    Add a planted-positive check in `crates/srx-xtask/tests/clippy_std_smoke.rs` confirming Clippy rejects a temporary violating snippet.
    If Phase 0A counts exceed `0`, create `.srx/lint-baseline.yaml` with schema `{ crates: { <crate>: { <method>: <u32> } } }`.
11. **`crates/srx-xtask/src/validate.rs` (Modify), `crates/srx-xtask/src/lib.rs` (Modify), `crates/srx-xtask/src/main.rs` (Modify):**
    Export `capture_cargo_stdout` from `crates/srx-xtask/src/main.rs:599` into `crates/srx-xtask/src/lib.rs` so `validate.rs`, `gui.rs`, and `tdd.rs` share it.
    Move the full `44`-crate dependency wall rules (plus feature and environment checks) from `.github/workflows/ci.yml:155-348` into `validate.rs`.
    Reuse `gui::run_command_bounded` and `dispatch::read_regular_utf8_capped`; keep GUI walls inside `gui.rs`.
    Check `.srx/clippy-std/clippy.toml` parity across the `17` excluded crates, and check banned-API intent when `prangri` and `shulni` are checked out (emit `AvailabilityHold` if absent).
12. **`crates/srx-tui/Cargo.toml` (Modify), `crates/srx-tui/tests/grid_and_pty.rs` (Create):**
    Add `srx-pty` and `srx-pty-sys` under `[dev-dependencies]` in `crates/srx-tui/Cargo.toml` (verified against `FORBIDDEN_TUI_CRATES` at `crates/srx-xtask/src/gui.rs:167`).
    Add `TestBackend` cell-grid assertions in `crates/srx-tui/tests/grid_and_pty.rs`.
    Add three `#[cfg(unix)]` real-PTY `AlacrittyVtBackend` smoke tests (`pty_echo_80x24`, `pty_resize_120x40`, `pty_ansi_clear`) with `5 s` predicate waits and process-group cleanup.
13. **`crates/srx-web/src/csp.rs` (Modify), `crates/srx-web/tests/csp_headers.rs` (Create):**
    Define `pub const STATIC_NO_JS_CSP: &str` (`script-src 'none'`) in `crates/srx-web/src/csp.rs` and apply it on static `0 B` JavaScript routes.
    Add `< 1 s` assertions for `DOCUMENT_CSP` and `STATIC_NO_JS_CSP` in `crates/srx-web/tests/csp_headers.rs`.
    Defer `crates/srx-xtask/src/cdp.rs` (`--remote-debugging-port=0`, `DevToolsActivePort` in a `0700` temporary directory, `RAII` kill-on-drop, pinned Chromium, `--no-sandbox` CI note) to a follow-up plan for interactive DOM and WebGL2 tests.
14. **`prangri/crates/pn-shell/tests/hittest_and_overlay.rs` (Create), `prangri/.github/workflows/ci.yml` (Modify):**
    Add `OverlayDispatcher` hit-tests against `pn-render::SoftwareCompositor` and `pn-diff`.
    Check out `prangri`, replace any hardcoded `SHULNI_SHA` with `prangri/.srx/shulni.lock`, and remove any duplicate cache key.
15. **`shulni/crates/sn-xtask/src/sn_diff.rs` (Modify), `shulni/.github/workflows/ci.yml` (Modify):**
    Add SSA IR comparison for cases that lack it in `sn_diff.rs` after inspecting the `shulni` checkout.
    Add target-triple tags, compiler tags, OS-gated `ASAN` (`ASAN_OPTIONS=detect_leaks=0` where unsupported; omitted on `MSVC`), `10 s` timeouts, and `[T1:SHULNI]` reproducers.
    Keep `shulni` `hook pre-tool` unchanged.
    Update `prangri/.srx/shulni.lock` only when `shulni` commits a change that `prangri` consumes.
16. **`.agents/doors/fix.md` (Modify), `.agents/doors/ship.md` (Modify), `.agents/doors/land.md` (Modify), `.agents/doors/promote.md` (Modify):**
    Add one pointer line to `specs/verify.md` templates and the `2`-failure human-escalation rule in `fix.md` and `ship.md`.
    Keep every door under `MAX_DOOR_BYTES = 3,500` (`/fix <= 2,800 B`).
    Update `land.md`, `ship.md`, and `promote.md` to use `srx-flow stage-push` and `(tree_oid, base_oid)` `/promote`.
    Run `cargo xtask flow agents render`.
    Run `cargo xtask flow agents check`.

* **Phase 1 checkpoint:** `cargo test -p srx-proto -p srx-sys -p srx-verify -p srx-tui -p srx-web --offline && cargo xtask validate && cargo xtask flow agents check`

### Phase 2 — Trusted Replay, `srx-flow` Staging Push, and CI Workflows (`14`-Run Warn Window)

17. **`crates/srx-flow/src/guard.rs` (Modify), `crates/srx-flow/src/queue.rs` (Modify), `crates/srx-flow/src/main.rs` (Modify):**
    Change `VERIFIED_REF` (`queue.rs:18`) from `refs/refinery/staging/verified` to `refs/heads/refinery/verified` and update error text (`queue.rs:914`).
    Update `step_queue` (`queue.rs:777,833`) to write unsigned atomic commits to `refs/heads/refinery/verified`.
    Delete any stale local `refs/refinery/staging/verified` ref on first run.
    Add `srx-flow stage-push` (calls `git push origin refs/heads/refinery/verified` while holding the `Refinery` lock and setting `SRX_STAGE_PUSH=1`).
    Keep `promote_manifest` (`queue.rs:912-980`) as a manifest formatter; add `srx-flow promote-execute` to run `git commit-tree {tree} -p origin/main -S` and push `refs/heads/main`.
    Update `check_pre_push` (`guard.rs:436-486`): block `refs/refinery/staging/*`, permit `refs/heads/refinery/verified` only when `SRX_STAGE_PUSH=1` or the `Refinery` lock is held, query `git ls-remote origin refs/heads/refinery/verified` to obtain `staging_tip`, confirm `local_oid^{tree} == staging_tip^{tree}` and `local_oid^ == base_oid`, and call `gh api --paginate repos/<owner>/<repo>/commits/<staging_tip>/check-runs`.
    Require `conclusion == "success"` for every job in `REQUIRED_CITIER1_JOBS` (allowing `skipped` only for jobs listed in `ALLOWED_SKIPPED_JOBS`, defined in `crates/srx-flow/src/guard.rs`).
    Fail closed on missing, unauthenticated, offline, or rate-limited `gh`.
18. **`crates/srx-xtask/src/tdd.rs` (Create), `crates/srx-xtask/src/main.rs` (Modify), `crates/srx-xtask/src/lib.rs` (Modify):**
    Reuse `dispatch::read_regular_utf8_capped`, `gui::run_command_bounded`, and `lib::capture_cargo_stdout`.
    Expose `cargo xtask tdd verify-range --base <sha>` (exit `0` pass, `2` `[T1:TDD]` defect, `3` `[T1:TDD-INFRA]` infrastructure error, `4` `[T1:TRUST]` review required).
    Expose `cargo xtask check --offline --base <sha>` (runs local `clippy`, `validate`, crate tests, and offline `tdd verify-range`; prints `UnknownReason::AvailabilityHold` or `Skipped` when prerequisites are absent).
    Store the closed `10`-crate `TIER2_CRATES` allowlist as a constant slice in `tdd.rs`.
    Read `SRX_REFACTOR_ONLY=1` from CI workflow environment (derived from the PR maintainer label; returns `AvailabilityHold` offline).
    Copy changed `tests/*.rs` plus every sibling file under `<crate>/tests/common/` and `<crate>/tests/fixtures/` into the `merge_base` worktree; strip `.git`; scrub `CI` and `GITHUB_*`.
    Set a `300 s` per-crate timeout; classify exit `101` runtime assertion/panic as `Verdict::Fail`, and classify compile errors, `137`, timeouts, apply conflicts, and cache misses as `[T1:TDD-INFRA]`.
    Invoke the full trusted `merge_base` `srx-verify` binary from `$RUNNER_TEMP/srx-gate/` (zero `srx-verify` Cargo linkage).
19. **`.github/workflows/ci.yml` (Modify), `.github/workflows/audit-main.yml` (Create):**
    Add `push: branches: [refinery/verified]` with `concurrency.group: ${{ github.ref }}-${{ github.sha }}` and `cancel-in-progress: false` for `refinery/verified`.
    Keep `pull_request` (never `pull_request_target`) with `permissions: contents: read`, zero secrets, `persist-credentials: false`, `save-if: false`, and `300 s` step timeouts.
    Pre-build `srx-xtask` and `srx-verify` on `main` pushes keyed by `Cargo.lock`, `rustc --version`, `crates/srx-verify`, `crates/srx-proto`, `crates/srx-proto-sys`, `crates/srx-policy`, `crates/srx-sys`, `crates/srx-lint`, and `crates/srx-xtask`.
    Move `gpui-headless`, `journeys_desktop`, and `journeys verify --surface desktop --surface tv` (`ci.yml:356-359`) onto `ubuntu-latest` once Phase 0A passes (remove duplicate macOS-only gate once Linux is verified).
    Add `cargo deny` checks for `crates/srx-arcade/Cargo.toml`, `crates/srx-arcade-sys/Cargo.toml`, `crates/srx-island/Cargo.toml`, and `crates/srx-island-sys/Cargo.toml`.
    Delete the bash `K-INV-15` step (`.github/workflows/ci.yml:155-348`); existing `cargo xtask validate` (`ci.yml:368`) and `cargo xtask gui wall` (`ci.yml:373`) already run right below it.
    Set `persist-credentials: false` on touched checkout steps.
    Add `tdd-replay` with `TDD_GATE_MODE=warn` and create `audit-main.yml` (`permissions: issues: write`) on `push: branches: [main]` to open a tracking issue for any unverified `(tree_oid, base_oid)`.
20. **`.github/workflows/nightly-mutants.yml` (Create), `crates/srx-verify/src/lanes.rs` (Modify), `crates/srx-verify/src/lib.rs` (Modify), `crates/srx-verify/src/main.rs` (Modify), `crates/srx-verify/tests/lanes.rs` (Modify):**
    Schedule nightly `cargo-mutants` across `srx-policy`, `srx-sandbox`, `srx-proto`, and `srxd`, sending `mutants.out/outcomes.json` to `srx-verify lane2 --cargo-mutants-json` (`MUTATION_GATE_MODE=warn`).
    Remove `DeterministicMutationRunner` (`lanes.rs:954-1066`), its re-export (`lib.rs:70`), and its `main.rs:19,1805` caller; update `crates/srx-verify/tests/lanes.rs:558-611` to use static JSON fixtures.

* **Phase 2 checkpoint:** `cargo test --manifest-path crates/srx-flow/Cargo.toml --offline && cargo test --manifest-path crates/srx-xtask/Cargo.toml --offline && cargo xtask docs check`

### Phase 3 — Staged Enforcement Cutover

21. **GitHub ruleset, repository variables, and `.github/workflows/ci.yml` (Modify):**
    Enable the ruleset that blocks non-maintainer pushes to `refs/heads/main`.
    Promote one variable at a time after `14` consecutive successful runs and `< 5%` false positives: first `CLIPPY_RATCHET_MODE=enforce`, then `TDD_GATE_MODE=enforce`, then `MUTATION_GATE_MODE=enforce` (nightly warning gate).
    Keep `CDP_GATE_MODE` inactive until the follow-up plan delivers `crates/srx-xtask/src/cdp.rs`.
    Replace `track-b-sn` (`continue-on-error: true`, `.github/workflows/ci.yml:481`) with `sharbh-sn-differential`.

* **Phase 3 checkpoint:** Confirm `14` consecutive passing runs per promoted variable and zero unexpected `audit-main.yml` issues.

### Phase 4 — `60–90`-Day Evaluation

22. **Baseline comparison (No code change):**
    Compare escaped defects per `100` merged landings and per `10k` non-documentation LOC (measured with `tokei`, excluding docs, generated code, and submodules) against the Phase 0A baseline (provisional target: `>= 70%` drop).
    Report reopened `Bug` rate, `audit-main.yml` bypass issues, landing lead time, CI p95, and revert rate.

### Verification Plan

* **Build and isolation:**
  * `cargo check --workspace --offline`
  * `cargo check -p srx-ui --features gpui-headless --offline`
  * `cargo tree --prefix none -f "{p} {f}" -p srx-ui --features gpui-native` (confirm `test-support` is absent)
  * `cargo check --manifest-path prangri/Cargo.toml --offline`
  * `cargo check --manifest-path shulni/Cargo.toml --offline`
* **Unit and integration tests:**
  * `cargo test -p srx-proto -p srx-sys -p srx-verify -p srx-tui -p srx-web --offline`
  * `cargo test -p srx-ui --features gpui-headless --test gpui_headless_e2e --offline`
  * `cargo test --manifest-path crates/srx-xtask/Cargo.toml --offline`
  * `cargo test --manifest-path crates/srx-flow/Cargo.toml --offline`
  * `cargo test --manifest-path crates/srx-arcade/Cargo.toml --offline`
  * `cargo test --manifest-path prangri/Cargo.toml -p pn-shell --offline`
  * `cargo test --manifest-path prangri/crates/pn-xtask/Cargo.toml --offline`
  * `cargo test --manifest-path prangri/crates/pn-arcade/Cargo.toml --offline`
  * `cargo test --manifest-path shulni/Cargo.toml -p srx-sn --offline`
  * `cargo test --manifest-path shulni/crates/sn-xtask/Cargo.toml --offline`
  * `cargo test --manifest-path shulni/crates/sn-arcade/Cargo.toml --offline`
* **Static, license, and policy checks:**
  * `cargo fmt --all -- --check`
  * `cargo clippy --workspace --all-targets --offline -- -D warnings`
  * Run `CLIPPY_CONF_DIR=.srx/clippy-std cargo clippy --manifest-path <crate>/Cargo.toml --offline -- -D warnings` on all `17` excluded crates (`srx-brand`, `srx-docgen`, `srx-dossier`, `srx-flow`, `srx-font`, `srx-pitch`, `srx-research`, `srx-site`, `srx-track`, `srx-xtask`, `srx-pqc-sys`, `srx-arcade`, `srx-arcade-sys`, `srx-flagship`, `srx-flagship-sys`, `srx-island`, `srx-island-sys`)
  * Verify `tools/srx-xtask/src/pqc.rs::verify_linked_c_harness` builds `tools/srx-pqc-sys/tests/c_abi_harness.c` with `-std=c11 -pedantic-errors -Wall -Wextra -Wconversion -Wshadow -Werror` (MSVC `/W4 /WX`).
  * Run `cargo test -p srx-kit --features editor --offline` to execute deterministic `VirtualClock` `proptest` state-machine sweeps.
  * `cargo deny check --config deny.toml --manifest-path crates/srx-ui/Cargo.toml --features gpui-headless`
  * `cargo deny check --config deny.toml --manifest-path crates/srx-arcade/Cargo.toml` (repeat for `srx-arcade-sys`, `srx-island`, `srx-island-sys`)
  * `cargo xtask gui wall && cargo xtask validate && cargo xtask docs check && cargo xtask research check --strict && cargo xtask backlog check && cargo xtask flow agents check`
  * `cargo run --manifest-path prangri/crates/pn-xtask/Cargo.toml --offline -- docs check && cargo run --manifest-path prangri/crates/pn-xtask/Cargo.toml --offline -- gates check`
  * `cargo run --manifest-path shulni/crates/sn-xtask/Cargo.toml --offline -- docs check && cargo run --manifest-path shulni/crates/sn-xtask/Cargo.toml --offline -- gates check`
* **End-to-end replay, offline, and promotion checks:**
  * Reject fixtures: tautological test (`exit 2`), assertion drop (`exit 2`), deleted `tests/*.rs` (`exit 2`), `[T1:TRUST]` self-edit (`exit 4`), `[dev-dependencies]` quarantine, and `[T1:TDD-INFRA]` timeout (`exit 3`).
  * Pass fixtures: real `Tier 1` fix, `Refactor-Only` label, new crate, doc-sync commit, submodule bump, single-commit `/promote`, and multi-commit (`N >= 2`) `(tree_oid, base_oid)` wave `/promote`.
  * Verify `check_pre_push` rejects an unverified push locally, and verify `audit-main.yml` opens an issue on a simulated bypassed push.
  * Verify `cargo xtask check --offline --base origin/main` reports `AvailabilityHold` or `Skipped` when optional tools are absent.
  * Run one nightly `cargo-mutants` smoke check into `srx-verify lane2 --cargo-mutants-json` and verify `MutationReport` output.
  * Confirm `CiTier 1` stays `<= 4 min` p95 and `< 5 min` total across `20` consecutive runs.

---

## Delivery Ledger

* **Status summary:** Phases 0–4 core tooling, `tools/srx-xtask/src/cdp.rs`, and `tools/srx-xtask/src/tdd_metrics.rs` are live. The `60–90`-day rolling window continues in [plan/testing-baseline.md](../plan/testing-baseline.md).
* **Delivered scope:**
  * `d56ab760c`, `4e901e46c`, `7cb3d0811`, `fdfa85f45`, `6f3de6730`, `4810bfc23`, `75fc0e8eb`, and `132812ee3` deliver replay checks, clippy ratchets, nightly `cargo-mutants`, and `refinery/verified` CI.
  * `c91f576a8` and `d4eb77a36` deliver `web_cdp_live_e2e`, hardened `tools/srx-xtask/src/cdp.rs` (`--runs`, `--check-env`, flake budget), and `tools/srx-xtask/src/tdd_metrics.rs` (`cargo xtask tdd metrics`).
* **Live verification:**
  * `srx-xtask --test tdd` passes `7/7`.
  * `srx-xtask --lib tdd_metrics` passes `4/4` and `srx-xtask --lib cdp` passes `4/4`.
  * `srx-xtask --test ratchet` passes `5/5`.
  * `srx-verify --lib lanes` passes `2/2`.
  * `cargo xtask tdd cdp --offline` passes `5/5` real Chromium journeys (`31.18s`, `flake_rate=0.00%`, `mode=warn`).
  * `cargo xtask tdd metrics --since-ref 66ee35c3c --markdown` records live LOC, landing, fix, revert, and GitHub guardrail values in [plan/testing-baseline.md](../plan/testing-baseline.md).
* **ADR gate:** [ADR-0028](../adr/0028-testing.md) is `Accepted`.
