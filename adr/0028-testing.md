# ADR-0028: Trika TDD, Security Hardening, and Staging Verification

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-26`
* **Amends:** [ADR-0026](./0026-tdd.md)
* **Scope:** External-only PRs and `refs/heads/refinery/verified` `(tree_oid, base_oid)` staging, `srx-sys` core fail-closed I/O, `SecretDigest` in `srx-proto`, two `clippy.toml` profiles, `srx-verify` lexical scanners and CLI reuse, trusted `merge_base` replay judge, Linux `gpui-headless`, `srx-tui` PTY tests, `srx-web` CSP header tests, pure-Rust `tools/srx-xtask/src/cdp.rs` Web CDP runner, `tools/srx-xtask/src/tdd_metrics.rs` Phase 4 defect metrics engine, `shulni/adr/0008-testing.md`, `prangri/adr/0010-testing.md`, nightly `cargo-mutants` (`VerifyLane::Lane2`), and `[T1:*]` diagnostics.

## Context

Accepted [ADR-0026](./0026-tdd.md) landed desktop Phase 0 (`gpui-headless` and `VisualTestContext`) and preserved `K-INV-15` isolation.
Four gaps remain on `origin/main`:

1. **Unverified direct `main` landings:** `crates/srx-flow/src/guard.rs` permits unverified fast-forward pushes to `refs/heads/main`, while blocking `refs/heads/refinery/*`.
2. **Duplicate I/O and missing Class 1 guards:** `srx-verify/src/main.rs` duplicates `O_NOFOLLOW`/`O_NONBLOCK` helpers because `srx-sys::OsFs::read_capped_under` truncates silently and `depot` helpers sit behind `feature = "depot"`. No `clippy.toml` or `SecretDigest` enforces safe I/O or constant-time digest comparison.
3. **Unwired scanners and stale ADR references:** `srx-verify/src/lanes.rs` scanners are single-line substring checks with no CLI subcommands. `DeterministicMutationRunner` lacks a Rust parser or test runner. [ADR-0026](./0026-tdd.md) also cites occupied `shulni/adr/0007-testing.md` (taken by `shulni/adr/0007-seam-contracts.md`).
4. **Linux CI and surface gaps:** `gpui-headless` runs only on `macos-latest`, bash `K-INV-15` walls duplicate `validate.rs`, excluded crates lack `deny.toml` checks, and `srx-tui` lacks `srx-pty` dev-dependencies.

This record freezes the amendment specified in [design/testing.md](../design/testing.md).

## Decision

1. **External-only PRs and `refs/heads/refinery/verified` staging:**
   Preserve [ADR-0019](./0019-licensing.md) Decision #6 (flat SSH-signed linear history on `main`, zero `web-flow` commits) and [ADR-0024](./0024-fix.md) Decision #3 (single-writer `Refinery`, read-only external PR review).
   Non-maintainer accounts submit pull requests only.
   Maintainer, agent, and `Refinery` waves push unsigned atomic per-task commits onto `refs/heads/refinery/verified` via `srx-flow stage-push`.
   `CiTier 1` runs on `pull_request` (never `pull_request_target`) and `push: branches: [refinery/verified]` with `concurrency.group` keyed by `${{ github.ref }}-${{ github.sha }}` and `cancel-in-progress: false`.
   `/promote` creates one SSH-signed wave commit (`git commit-tree {tree} -p origin/main -S`).
   `check_pre_push` matches `(tree_oid, base_oid)` against the remote `refs/heads/refinery/verified` tip and fails closed if `gh` checks are missing, non-passing, or unavailable.
   Post-push `audit-main.yml` opens a tracking issue on any unverified `main` landing.

2. **Class 1 hardening via `srx-sys`, `SecretDigest`, and two `clippy.toml` profiles:**
   Move fail-closed `open_new_private_file`, `read_regular_file_capped`, `validate_clean_dir_path`, and `open_regular_read_nofollow` into core `crates/srx-sys/src/fs.rs` (outside `feature = "depot"`) with `(dev, ino)` TOCTOU checks.
   Keep `OsFs::read_capped_under` unchanged for existing truncating callers.
   Define `SecretDigest<const N: usize>` (`no_std`, `ZeroizeOnDrop`, `subtle::ConstantTimeEq`, redacted `Debug`, zero `PartialEq`/`Eq`/`Hash`/`Deref`/`Display`) in `crates/srx-proto/src/secret.rs`.
   Keep `crates/srx-lint` strictly as the ASD-STE100 Markdown prose linter.
   Add root `clippy.toml` for the `44` workspace members and `.srx/clippy-std/clippy.toml` (`CLIPPY_CONF_DIR=.srx/clippy-std`) for the `14` excluded standalone crates.

3. **Trusted `merge_base` judge and `srx-verify` CLI reuse:**
   Upgrade `find_assert_eq_tautology`, `is_real_assertion_line`, and `scan_blocked_patterns` in `crates/srx-verify/src/lanes.rs` to a zero-dependency Rust lexical scanner.
   Expose `assert-delta`, `assert-balance`, `bug-refute`, `scan-allow`, and `lane2 --cargo-mutants-json` on the full `srx-verify` binary.
   Build `srx-xtask` and `srx-verify` judge binaries strictly from trusted `merge_base` in `$RUNNER_TEMP/srx-gate/` (pre-built on `main`, `save-if: false` on PRs).
   Flag edits to `.cargo/config.toml`, `build.rs`, `crates/srx-xtask/`, and `crates/srx-verify/` as `[T1:TRUST]`.
   Enforce external `tests/*.rs` Red-First replay on `Tier 1` crates (default), allowing inline `#[cfg(test)]` only on the closed `10`-crate `Tier 2` allowlist (`srx-docgen`, `srx-dossier`, `srx-font`, `srx-icons`, `srx-pitch`, `srx-site`, `srx-track`, `srx-xtask`, `srx-arcade-sys`, `srx-island-sys`).
   Quarantine `[dev-dependencies]` edits from `merge_base` splicing, count deleted `tests/*.rs` as `after_assertions = 0`, and emit `[T1:TDD-INFRA]` separately from `[T1:TDD]`.

4. **Real-surface oracles, consolidated walls, and live `cdp.rs`:**
   Move `gpui-headless`, `journeys_desktop`, and `journeys verify --surface desktop --surface tv` to `ubuntu-latest` once Phase 0A passes.
   Consolidate the `44`-crate bash `K-INV-15` wall from `.github/workflows/ci.yml` into `tools/srx-xtask/src/validate.rs` and add excluded crate `cargo deny` checks (`srx-arcade*`, `srx-island*`).
   Add `srx-pty` and `srx-pty-sys` to `crates/srx-tui/Cargo.toml` `[dev-dependencies]` for `TestBackend` and Unix PTY smoke tests.
   Test `DOCUMENT_CSP` and `STATIC_NO_JS_CSP` (`script-src 'none'`) in `crates/srx-web/tests/csp_headers.rs`.
   Deliver pure-Rust `tools/srx-xtask/src/cdp.rs` (`cargo xtask tdd cdp --runs <N> --check-env`) and `crates/srx-web/tests/web_cdp_live_e2e.rs` (`--remote-debugging-port=0`, `0700` profile dir, `RAII` kill-on-drop, `< 2%` flake budget).
   Deliver pure-Rust `tools/srx-xtask/src/tdd_metrics.rs` (`cargo xtask tdd metrics`) for non-doc LOC, landing, fix, revert, `Regressed-Commit:`, and GitHub guardrail tracking.

5. **Submodule ADRs and nightly `cargo-mutants`:**
   Supersede `shulni/adr/0007-testing.md` with `shulni/adr/0008-testing.md` (`sn_diff.rs` SSA IR comparison, OS-gated `ASAN`, `10 s` timeouts, `[T1:SHULNI]`).
   Record `prangri/adr/0010-testing.md` (`OverlayDispatcher` hit-tests, `prangri/.srx/shulni.lock`; `prangri` already accepted `0008-abi-parity-and-snapshot-replay.md` and `0009-morph.md`).
   Supersede `DeterministicMutationRunner` with nightly external `cargo-mutants` (`MIT`, registered in `specs/verify.md` Gate 3) feeding `srx-verify lane2 --cargo-mutants-json` (`VerifyLane::Lane2`, `V-INV-19`).

6. **Staged rollout via maintainer-only repository variables:**
   Store adversarial test templates in `specs/verify.md` with short pointers in `.agents/doors/{fix,ship}.md` (`<= 3,500 B`; `/fix <= 2,800 B`).
   Emit `< 20`-line `[T1:*]` diagnostics and escalate after `2` consecutive failures on the same gate code.
   Promote `CLIPPY_RATCHET_MODE`, `TDD_GATE_MODE`, and `MUTATION_GATE_MODE` one variable at a time after `14` consecutive passing runs and `< 5%` false positives.
   Keep `CDP_GATE_MODE` at `warn` until `50` CI runs hold `< 2%` flake rate.

## Consequences

* **Positive:** Preserves flat SSH-signed linear history on `main` while blocking unverified landings and Class 1 I/O defects.
  Reuses existing `srx-sys`, `srx-proto`, `srx-verify`, and `clippy.toml` tooling with zero Node.js or duplicate crates.
  Replaces brittle line scanners and stub mutation testing with lexical checks and nightly `cargo-mutants`.
* **Trade-off:** External-only PRs rely on `audit-main.yml` rather than blocking a maintainer key using `--no-verify`.
  `cargo test --offline` prevents registry fetches but does not block arbitrary outbound TCP during untrusted build scripts; fork approval and scrubbed environments remain mandatory.
* **Deferred:** Automated `Red-Compile` symbol-to-diff matching, dynamic `srx-verify hint --diff`, runtime mutant schemata, and `CiTier 2` hosted software-GPU runners.

## Alternatives Considered

* **Strict PR-only ruleset for maintainer and `Refinery`:** Rejected to keep PRs strictly for external contributors and avoid `web-flow` commits ([ADR-0019](./0019-licensing.md), [ADR-0024](./0024-fix.md)).
* **Local `session.yaml` TDD receipt database:** Rejected due to spoof risk and rebase fragility.
* **Mutation testing inside `CiTier 1` or `DeterministicMutationRunner`:** Rejected due to `< 5 min` CI budgets and missing Rust parser/runner support.
* **Rust rules inside `srx-lint`:** Rejected because `srx-lint` stays the ASD-STE100 Markdown prose linter.

## Exit Trigger

Revisit this ADR when:

* Phase 0A shows `srx-ui --features gpui-headless` requires display libraries on `ubuntu-latest` (isolate in excluded `crates/srx-ui-harness`).
* Follow-up work activates `CiTier 2` software-GPU runners or adds automated `Red-Compile` symbol-to-diff matching.
* Phase 4 `60–90`-day metrics miss the provisional `>= 70%` escaped-defect reduction target.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Stateless `merge_base + ΔT` replay and lexical `assertion-integrity` scans counter test overfitting. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) | `adopt` | [verification](../research/verification.md) | Hardened differential oracle checks ground `sn_diff.rs` SSA IR versus strict ISO C11 comparison. |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | Property-based testing grounds `proptest` sweeps across `srx-sys`, `SecretDigest`, and UI viewports. |
| [`2612.11350v1`](https://arxiv.org/abs/2612.11350v1) | `baseline` | [fuzzing](../research/fuzzing.md) | Compact counterexamples inform the `< 20`-line `[T1:*]` failure envelope. |
| [`2608.03743v1`](https://arxiv.org/abs/2608.03743v1) | `adopt` | [terminal](../research/terminal.md) | TUI oracle findings ground `(row, col)` cell-grid checks and live Unix PTY smoke tests. |

## Cross-References

* [ADR Index](./README.md)
* [ADR-0026: Trinity TDD and Real-Surface UI Testing](./0026-tdd.md)
* [Trika TDD and Security Hardening Design](../design/testing.md)
* [Parallel Workflows](../design/workflows.md)
* [Verification Specification](../specs/verify.md)
* [Surfaces Specification](../specs/surfaces.md)
* [ADR-0019: Sole Apache-2.0 Licensing, DCO, and Sovereignty Boundary](./0019-licensing.md)
* [ADR-0024: Lean Unified /fix Workflow](./0024-fix.md)
