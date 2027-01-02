# Phase 0A Testing and Defect Baseline

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Updated (Phase 4 Metrics Engine and Live CDP Gate Verified)
* **Date:** `2026-12-25`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Testing Design](../design/testing.md) | [ADR-0026](../adr/0026-tdd.md) | [ADR-0028](../adr/0028-testing.md)

This document records the measured Phase 0A baseline at commit `66ee35c3c` on `Tantrh/sharbh` (`origin/main`).
All numbers below come directly from live local commands or GitHub API queries on `2026-12-25` UTC.
Items that require an `ubuntu-latest` CI runner are marked pending.

## 1. Thirty-Day Repository Activity Snapshot

| Metric | Measured Value | Command / Source |
| :--- | :--- | :--- |
| Commits in last `30` days (`origin/main`) | `2799` | `git log --since="30 days ago" --oneline` |
| Commits starting with `fix` in last `30` days | `580` | `git log --since="30 days ago" --grep="^fix" --oneline` |
| Open issues (`Tantrh/sharbh`) | `565` | `gh api search/issues (type:issue is:open)` |
| Closed issues (`Tantrh/sharbh`) | `5` | `gh api search/issues (type:issue is:closed)` |
| Open / closed issues with label `Bug` | `0` / `0` | `gh api search/issues (label:Bug)` — issues do not use `Bug` labels yet; Phase 4 must query native Issue Types |
| Open pull requests | `256` | `gh api search/issues (type:pr is:open)` |
| Merged pull requests | `9` | `gh api search/issues (type:pr is:merged)` |
| Closed unmerged pull requests | `446` | `gh api search/issues (type:pr is:closed is:unmerged)` |

## 2. Raw Filesystem API Lexical Pre-Count (Phase 1 `clippy.toml` Input)

Lexical `rg` scan over `crates/*/src/**/*.rs` excluding `srx-sys` and the `14` excluded standalone crates (`srx-docgen`, `srx-dossier`, `srx-flow`, `srx-font`, `srx-pitch`, `srx-research`, `srx-site`, `srx-track`, `srx-xtask`, `srx-pqc-sys`, `srx-arcade`, `srx-arcade-sys`, `srx-island`, `srx-island-sys`):

* **Files searched:** `530`
* **Files with matches:** `116`
* **Matched lines:** `844` (`876` total matches)
* **Note:** This lexical scan includes inline `#[cfg(test)]` code inside `src/*.rs` (for example, `crates/srx-ui/src/gpui/tests.rs` has `78` matches). Exact production violation counts require Phase 1 `clippy.toml`.
* **Phase 1 decision:** Counts exceed `0` across dozens of crates, so Phase 1 must create `.srx/lint-baseline.yaml` (`{ crates: { <crate>: { <method>: <u32> } } }`) and burn down counts per crate.

Top hotspot files by matched lines:

| File | Matched Lines |
| :--- | :--- |
| `crates/srx-ui/src/gpui/tests.rs` | `78` (test file; exempt from production ban) |
| `crates/srxd/src/lib.rs` | `69` |
| `crates/srx-llm/src/fit.rs` | `47` |
| `crates/srx/src/hub.rs` | `47` |
| `crates/srxd/src/antigravity.rs` | `42` |
| `crates/srx-llm/src/cas.rs` | `29` |
| `crates/srx/src/main.rs` | `29` |
| `crates/srx/src/gateway.rs` | `21` |
| `crates/srx-collab/src/bin/blob.rs` | `20` |
| `crates/srx-ui/src/workspace.rs` | `19` |
| `crates/srx-drive/src/workloads.rs` | `17` |
| `crates/srxd/src/orchestration.rs` | `16` |

## 3. Local Tooling and `srx-ui` `gpui-headless` Measurement (macOS Host)

| Check | Status | Measured Result |
| :--- | :--- | :--- |
| `cargo test -p srx-ui --features gpui-headless --test gpui_headless_e2e --offline` | Pass | `7` passed, `0` failed, `0` ignored (`1m 20s` cold compile, `0.27s` test runtime) |
| `cargo deny check --config deny.toml --manifest-path crates/srx-ui/Cargo.toml --features gpui-headless` | Unavailable locally | `cargo-deny` is not installed on this macOS host (`exit 101`) |
| `tokei` non-doc LOC count | Unavailable locally | `tokei` is not installed on this macOS host |

## 4. Pending `ubuntu-latest` CI Runner Measurements

These Phase 0A items remain open until executed on an `ubuntu-latest` GitHub Actions runner:

* `cargo deny check --config deny.toml --manifest-path crates/srx-ui/Cargo.toml --features gpui-headless` on `ubuntu-latest`.
* `cargo test -p srx-ui --features gpui-headless` on `ubuntu-latest` (determines whether headless tests need excluded `crates/srx-ui-harness`).
* Cold and warm `merge_base + ΔT` replay timings on `srx-ui`, `srxd`, and `srx-proto` on `ubuntu-latest`.
* `CiTier 1` runner-minute delta and GitHub `10 GB` cache usage baseline.
* Exact Clippy `disallowed_methods` count per crate after Phase 1 adds root `clippy.toml`.

## 5. Live CI, Burn-Down, and Phase 3 Cutover Updates (2026-12-26 to 2026-12-31)

These measured values update pending Phase 0A items from live CI runs and local checks.

| Check | Status | Measured Result |
| :--- | :--- | :--- |
| `supply-chain` `cargo deny` (`srx-ui --features gpui-headless` and `4` excluded arcade/island crates) | Pass | All checks passed on `ubuntu-latest` (runs `51954706683`, `52059352979`, and post-`zbus 6.9.0` run `52163059428`, job `161300367685`) |
| `tdd-replay` (`merge_base + ΔT` replay) | Pass | Passed on `ubuntu-latest` (runs `52107509824`, `52163059428`, job `161300367554`) |
| `audit-main.yml` (push audit) | Pass | `60/60+` consecutive passes on `ubuntu-latest` through `2026-12-30` (`52680182810`, `0` failures) |
| `cargo xtask validate --k-inv-15` (`4740bbbf7`) | Pass | `0` errors across all `44` workspace crates |
| `cargo xtask tdd clippy-ratchet --offline` (`6a1d82f16`) | Pass | `live=790`, `baseline=817`, `headroom=27` (`17s` warm) |
| `srx-tui` and `srx-web` `srx-sys` burn-down (`fb76a11a0`) | Pass | `srx-tui` = `0` disallowed methods, `srx-web` = `1`, `srx-verify scan-allow` = `0` violations |
| `srx-index`, `srx-wasm`, `srx-kernel`, and `srx-bots` `srx-sys` burn-down (`a95e71627`, `02fdcab78..2c15827f2`) | Pass | `srx-index` raw `read`/`read_to_string` = `0`, `srx-wasm` `OpenOptions::open` = `1`, `srx-kernel` `OpenOptions::open` = `1`, `srx-bots` = `0` (removed from `.srx/lint-baseline.yaml`) |
| `srx-kit`, `srx-store`, `srx-drive`, and `srxd` `cuj1.rs` `srx-sys` burn-down (`de44411c8`, `71a60da24`, `14e176e88`, `f5ec390ae`) | Pass | `srx-kit` `18 -> 2`, `srx-store` `15 -> 3`, `srx-drive` raw `read`/`read_to_string` = `0`, `srxd` `cuj1.rs` migrated `31/32` calls |
| `srx-verify scan-allow` and `clippy-ratchet` snapshot (`611e99b94`) | Warn | `scan-allow` = `0` violations; `clippy-ratchet` exited `2` with `14` crates above baseline during `warn` window |
| Prior `cargo-mutants` `srx-policy` (`52107542027`, `8/8` shards, `38–44 min`) | Measured | `1,129` caught, `419` missed, `80` unviable, `18` timeouts (`1,646` tested, `72.9%` caught/(caught+missed)) |
| Prior `cargo-mutants` `srx-proto` (`52107542027`, `6/6` shards, `36–49 min`) | Measured | `823` caught, `463` missed, `72` unviable, `6` timeouts (`1,364` tested, `64.0%` caught/(caught+missed)) |
| Prior `cargo-mutants` `srx-sandbox` (`52107542027`, `4/4` shards, `8–18 min`, default features) | Measured | `467` caught, `1,392` missed, `39` unviable, `3` timeouts (`1,901` tested, `25.1%` caught/(caught+missed)) |
| `cargo-mutants` `srx-sandbox` (`52226604319`, `10/10` shards, `8–41 min`, `proxy,jail,oci-fetch`) | Measured | `1,035` caught, `645` missed, `157` unviable, `65` timeouts (`1,902` tested, `61.6%` caught/(caught+missed)) |
| `cargo-mutants` `srx-proto` (`52226604319`, `8/8` shards, `20–53 min`) | Measured | `825` caught, `902` missed, `72` unviable, `6` timeouts (`1,805` tested, `47.8%` caught/(caught+missed)) |
| `cargo-mutants` `srx-policy` (`52226604319`, `7/8` shards, `38–55 min`, `4/8` timed out) | Measured | `914` caught, `385` missed, `66` unviable, `18` timeouts (`1,383` tested, `70.4%` caught/(caught+missed)) |
| `cargo-mutants` `srxd` (`52226604319`, `8/10` shards, `43–55 min`, `3/10` and `9/10` timed out) | Measured | `596` caught, `437` missed, `94` unviable, `1` timeout (`1,128` tested, `57.7%` caught/(caught+missed)) |
| `cargo-mutants` `42`-shard run (`52320560897`, `a95e71627`) | Partial | `39/42` completed in `60 min` (`srx-sandbox` `10/10` in `12–52 min`; `srx-proto` `6/8`, `0/8` and `7/8` timed out; `srx-policy` `9/10`, `7/10` timed out; `srxd` `14/14` exited `4` on `identity_rpc` lock fixed in `44f3051b2`) |
| `cargo-mutants` `srx-sandbox` (`52386113669`, `1df2ef68c`, `10/10` shards, `12–51 min`, `proxy,jail,oci-fetch`) | Pass | `1,235` caught, `826` missed, `172` unviable, `62` timeouts (`2,295` tested, `59.9%` caught/(caught+missed)) |
| `cargo-mutants` `srx-proto` (`52386113669`, `1df2ef68c`, `12/12` shards, `9–50 min`) | Pass | `877` caught, `912` missed, `80` unviable, `6` timeouts (`1,875` tested, `49.0%` caught/(caught+missed)) |
| `cargo-mutants` `srx-policy` (`52386113669`, `1df2ef68c`, `12/12` shards, `33–49 min`) | Pass | `1,176` caught, `563` missed, `80` unviable, `28` timeouts (`1,847` tested, `67.6%` caught/(caught+missed)) |
| `cargo-mutants` `srxd` (`52386113669`, `1df2ef68c`, `14/14` shards, `34–55 min`, `8` security files) | Pass | `623` caught, `697` missed, `133` unviable, `1` timeout (`1,454` tested, `47.2%` caught/(caught+missed)) |
| Multi-wave `srx-sys` burn-down (`263fcd195` to `24f2bd27b`) | Pass | Cleared `srx-sys` (incl. `depot`), `srx-ui`, `srx-remote`, `srx-store`, `srx-bots`, `srx-tui`, `srx-web`, `srx-verify`, `srx-vcs`, `srx-relay`, `srx-agent`, `srx-dream`, `srx-webview`, and `srx-mcp`; `43/44` clean pre-rebase (`scan-allow` = `0`, `K-INV-15` = `0`) |
| `srx-drive` symlink fixture authorization (`VER-SURF-73`) | Approved | Authorized `srx-drive: std::os::unix::fs::symlink: 1` in `.srx/lint-baseline.yaml` for `crates/srx-drive/src/workloads.rs:6379` |
| `cargo-mutants` `48`-shard run (`52516463947`, `7b32ad575`) | Partial | `46/48` shards passed; `srx-policy 8/12` and `srxd 12/14` hit `60 min` timeout (`MUTATION_GATE_MODE` stays `warn`) |
| Phase 3 staged CI gate cutover (`2026-12-30`) | Active | `AUDIT_MAIN_MODE=enforce`, `TDD_GATE_MODE=enforce`, `CLIPPY_RATCHET_MODE=warn`, `MUTATION_GATE_MODE=warn`, `CDP_GATE_MODE=off` |
| `audit-main.yml` and `tdd-replay` post-cutover enforcement (`2026-12-30`) | Pass | `audit-main.yml` passed `9/9` completed runs (`52825939916..52832474974`); `ci.yml` `52823982309` `tdd-replay` (`163517739841`) passed in `enforce` mode |
| `cargo-mutants` `48`-shard run (`52741825778`, `62f3df607`) | Pass | `48/48` passed (`srx-sandbox` `13–44 min`, `srx-proto` `8–58 min`, `srx-policy` `25–59 min`, `srxd` `31–51 min`) |
| `nightly-mutants.yml` shard expansion (`48 -> 60` shards) | Applied | Expanded `srx-proto` (`16`), `srx-policy` (`16`), and `srxd` (`18`) to keep each shard under `45 min` |
| `srx-store` `aes-gcm` migration (`632522a39`) and `srx` `online-update` gate | Partial | Cleared `K-INV-15` in `srx` and `srx-store`; upstream `46a567e1d` added `3` `K-INV-15` errors in `srx-llm` (`cedar-policy`, `srx-store`, `rusqlite`) |
| `clippy-ratchet` Wave 1–3 burn-down (`f575e6928`, `dfdfc59b0`, `37ae9acd3`) | Pass | Cleared `44/44` crates (`live=639`, `baseline=695`, `headroom=56`) before upstream drift on `32c911e79` |
| `cargo xtask tdd clippy-ratchet --offline` (`32c911e79`) | Warn | `66` excess call sites across `7` crates (`srx` `+20`, `srxd` `+20`, `srx-sys` `+14`, `srx-sandbox` `+7`, `srx-store` `+2`, `srx-llm` `+2`, `srx-tui` `+1`) |
| `cargo-mutants` `60`-shard run (`52960389627`, `78656ed41`) | Partial | `59/60` passed (`srx-sandbox` `15–54 min`, `srx-proto` `16–59 min` with `7/16` at `60 min`, `srx-policy` `24–57 min`, `srxd` `31–48 min`) |
| `nightly-mutants.yml` shard and timeout update (`60 -> 64` shards, `90 min`) | Applied | Expanded `srx-proto` from `16` to `20` shards and raised `timeout-minutes` from `60` to `90` |
| `cargo xtask validate --k-inv-15` (`4ed0debbe`) | Pass | `0` errors across all `44` workspace crates after upstream removed `srx-kernel` and `srx-store` from `srx-llm` |
| Waves A–C `srx-sys` burn-down (`e71a1c83e`, `f93ddf669`, `5988b08c1`) | Pass | `44/44` crates clean under `clippy-ratchet` (`live=607`, `baseline=695`, `headroom=88`, `scan-allow` = `0`, `arch check --strict` = `0`) |
| `cargo-mutants` `64`-shard run (`53018571791`, `570e5b4a2`) | Pass | `64/64` shards succeeded on `ubuntu-latest` (`2026-12-31T18:38:59Z` to `2026-12-31T23:35:00Z`) |
| `desktop_live_e2e` (`srx-ui` + live `srxd`, zero mocks) | Pass | `7/7` full-stack journeys passed locally (`4.97s` runtime); gated in `.github/workflows/ci.yml` on macOS and Linux |

Workflow `nightly-mutants.yml` passed `48/48` shards in run `52386113669` and `64/64` shards in run `53018571791`.
Check `K-INV-15` passes with `0` errors across all `44` workspace crates.
Gate `CLIPPY_RATCHET_MODE` stays `warn` until the user approves cutover to `enforce` (`44/44` crates clean, `headroom=88`).
Gate `MUTATION_GATE_MODE` stays `warn` until the user approves cutover to `enforce` (`64/64` shards green).

## 6. Live Desktop E2E Defects Found and Fixed (2027-01-01)

Suite `crates/srx-ui/tests/desktop_live_e2e.rs` spawns a real `srxd` binary and drives `SharbhDesktopView` with zero mocks.
This suite exposed four production wiring defects that mocked and static tests missed:

1. **Status message clobber (`crates/srx-ui/src/gpui/rpc.rs`, `crates/srx-ui/src/gpui/session.rs`):** Action handlers called `refresh_daemon()` after status updates, which replaced action confirmations with `Synced` text. Handlers `decide_approval` and `resolve_gate` also ran `minimize_approval_capsule()` after setting status text. Added `refresh_daemon_with_status` in `preferences.rs` and restored resolution text after capsule minimize.
2. **Dropped initial thread hydration (`crates/srx-ui/src/gpui_app.rs`):** `SharbhDesktopView::with_workspace_inner` synced `srxd` when `defer_initial_sync` was `false`, but left `oc` at default empty state. Added initial hydration for `threads`, `thread_checkpoints`, `thread_queue`, and `active_thread_id`.
3. **Outliner root mismatch (`crates/srx-ui/src/gpui/rpc.rs`):** `open_outliner_page_by_rel_path` ignored `self.workspace.root` when `self.outliner.vault_root` was `None`. It loaded a blank buffer with an empty BLAKE3 hash and caused silent CAS conflicts on save. Aligned disk reads with `outliner_vault_root_string()`.
4. **Silent outliner save dispatch error (`crates/srx-ui/src/gpui/rpc.rs`):** `request_outliner_save` ignored errors from `submit_daemon_action`. It now records dispatch errors in `self.outliner.last_error`.

Worktree workspace re-rooting landed upstream (`942aa9de7`, `apply_worktree_workspace_scope`).
Suite `desktop_live_e2e` now verifies same-view worktree isolation, live `srxd` diff, and primary-root restoration (`8/8` passing).

## 7. Live TUI and CLI E2E Suites and Editor Save Wiring (2027-01-01)

| Check | Status | Measured Result |
| :--- | :--- | :--- |
| `tui_live_e2e` (`srx-tui` + live `srxd`, zero mocks) | Pass | `6/6` journeys passed locally (`0.67s` runtime); gated in `.github/workflows/ci.yml` on Unix |
| `live_control_e2e` (`srx-tui` + live `srxd`) | Pass | `8/8` tests passed locally (`1.35s` runtime); gated with pre-built `srxd` in `.github/workflows/ci.yml` |
| `cli_live_e2e` (`srx` CLI + live `srxd`, zero mocks) | Pass | `5/5` journeys passed locally (`1.69s` runtime); gated in `.github/workflows/ci.yml` on Unix |
| `live_cli` (`srx` CLI + live `srxd`) | Pass | `7/7` tests passed locally (`1.61s` runtime); gated with pre-built `srxd` in `.github/workflows/ci.yml` |

Audit gap found and fixed in `srx-tui`:

* **Missing code-editor disk open and save (`crates/srx-tui/src/editor.rs`, `crates/srx-tui/src/runtime.rs`):** `TuiEditorState` had no disk open or save methods, and `file.save_all` only set status text. Added confined `open_workspace_file` and `save_to_disk` using `srx_sys::ConfinedDir`, `OsFs`, and `LinearSecretMatcher`. Wired `/editor <rel_path>`, `/save`, and `Ctrl+S` inside `TuiPane::Editor`.

Noted pre-existing gap outside this batch: `crates/srx-tui/src/{render.rs, runtime.rs}` unit tests on `4d2b84edb` omit `session_overrides` in `PoolStatusResp` literals.
Also note that `live_cli` skips its `srx-agent` streaming test when sibling `srx-agent` is not built.

## 8. Live Web CDP E2E Suite and Runner (2027-01-01)

| Check | Status | Measured Result |
| :--- | :--- | :--- |
| `web_cdp_live_e2e` (`srx-web` + live `srxd` + Chromium) | Pass | `5/5` real browser journeys passed locally (`9.59s` runtime); gated in `live-daemon-e2e` |
| `cargo xtask tdd cdp` (`tools/srx-xtask/src/cdp.rs`) | Active | Pure `std` Chromium runner honoring `CDP_GATE_MODE` (`off`, `warn`, `enforce`); set to `warn` |

Server `srx-web` now returns HTTP `204 No Content` for `GET /favicon.ico` with `nosniff`, `same-origin`, and `no-store` headers.
The `web_cdp_live_e2e` client fails closed on all HTTP `>= 400`, CSP, and console errors with zero exemptions (`5/5` passing).

## 9. Phase 4 Defect Evaluation and Guardrail Report (`2027-01-02`)

Pure-Rust `cargo xtask tdd metrics --since-ref 66ee35c3c --markdown` (`tools/srx-xtask/src/tdd_metrics.rs`, commit `d4eb77a36`) measured the values below against Phase 0A commit `66ee35c3c`.

| Metric | Measured Value |
| :--- | :--- |
| Window / range | `66ee35c3c..HEAD` |
| Non-doc LOC (`crates/` + `tools/`) | `1673688` (`1826` files; `crates=1403860`, `tools=269828`) |
| Non-merge landings | `3873` |
| `fix` commits | `1492` (`38.52` per `100` landings, `8.91` per `10k` non-doc LOC) |
| `fix` rate change vs. Phase 0A (`20.72/100`) | `+85.91%` |
| `Regressed-Commit:` trailers | `0` |
| Revert commits | `1` (`0.03%` revert rate) |
| Tracked escaped defects (`Regressed-Commit` + `Revert`) | `1` (`0.03` per `100` landings, `0.01` per `10k` non-doc LOC) |
| Lead time (`ct - at`) | `p50=300s`, `p95=85461s` |
| GitHub guardrails status | `ok` |
| `Bug` issues (closed / reopened) | `40` / `0` (`0.00%` reopen rate) |
| `audit-main.yml` bypass issues (total / open) | `100` / `1` |
| `ci.yml` sampled runs / p95 duration | `17` / `1117s` |

Live `cargo xtask tdd cdp --offline` executed `web_cdp_live_e2e` with `/Applications/Chromium.app/Contents/MacOS/Chromium`:

* Result: `5/5` browser journeys passed (`31.18s` runtime).
* Summary: `runs=1 passed=1 failed=0 infra=0 flake_rate=0.00% within_budget=true mode=warn`.

The `60–90`-day Phase 4 evaluation window continues forward from this checkpoint.
Maintainers should add `Regressed-Commit:` trailers on regression fixes so future `tdd metrics` runs track escaped defects with full fidelity.
Gate `CDP_GATE_MODE` stays `warn` until `50` CI runs hold `< 2%` flake rate.

## 10. Test Tier Segregation (`smoke`, `sanity`, `regression`)

File `.srx/test-tiers.yaml` (`schema_version: 1`) partitions every `crates/*/tests/*.rs` integration test target into three active tiers plus an explicit exclusion list:

| Tier | Command | Contents | Execution Cadence |
| :--- | :--- | :--- | :--- |
| `smoke` | `cargo xtask test smoke` | `19` fast boot, wire, confinement, Layer-0, handshake, CSP, and core surface targets | Every `push`, `pull_request`, release, nightly schedule, and `workflow_dispatch` |
| `sanity` | `cargo xtask test sanity` | `19` live-daemon E2E, Web CDP, Desktop GPUI, TUI, CLI, Web, Relay, and contract journey targets | Every release (`release.yml`), nightly schedule, and `workflow_dispatch` (`tier=sanity|regression`) |
| `regression` | `cargo xtask test regression` | Full workspace unit (`--lib`) and remainder integration test suite (`default_remainder: true`) | Nightly schedule (`0 3 * * *` UTC) and `workflow_dispatch` (`tier=regression`) |
| `excluded` | `cargo xtask test list --tier excluded` | `3` opt-in screenshot and scheduled soak targets (`visual_capture`, `srx-collab/soak`, `srxd/soak`) | Dedicated opt-in or `soak.yml` workflows |

Command `cargo xtask test check` (also wired into `cargo xtask validate`) rejects empty tiers, duplicates, cross-tier overlaps, and stale target entries.
Workflow `ci.yml` keeps the development cycle fast by gating heavy matrix and E2E jobs behind `test-smoke` on nightly, manual dispatch, and `refinery/verified` runs.
Workflow `release.yml` enforces both `smoke` and `sanity` (with `CDP_GATE_MODE=enforce`) before publishing release artifacts.
