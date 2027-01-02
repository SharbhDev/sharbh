<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a293eb-acad-774c-b924-34f81fcbfdf9"
key = "t-crate-srx-ui"
kind = "task"
title = "Implement srx-ui gpui workbench, srx-kit, srx-icons, and srx-drive"
status = "blocked"
priority = "p1"
epic = "e-cp0d-desktop"
depends_on = ["t-crate-srx-editor", "t-crate-srx-tui"]
labels = ["checkpoint-0d", "ui"]

[ext]
checkpoint = "0D"
crates = ["srx-icons", "srx-kit", "srx-ui", "srx-drive"]
freeze = ["FF-053", "FF-058", "FF-067", "FF-068"]
milestone = "v0.2.0"
spec = "specs/surfaces.md"
```

# Implement srx-ui gpui workbench, srx-kit, srx-icons, and srx-drive

## Status Evidence

The [surface workloads](../../crates/srx-drive/src/workloads.rs) and [icon manifest](../../crates/srx-icons/Cargo.toml) give partial evidence. `srx-drive cold-start` and the `cold-start` job in [ci.yml](../../.github/workflows/ci.yml) enforce the `< 100 ms` OS process budget (`VER-SURF-71`). `srx-drive ver-surf-gate` and the `ver-surf-gates` job in [ci.yml](../../.github/workflows/ci.yml) execute all `23` Track A desktop ADE suites (`VER-SURF-13`, `24`, `26`–`36`, `69`–`78`) and upload `ver-surf-gate-report.json`. Closed gaps: [#1512](https://github.com/Tantrh/sharbh/issues/1512), [#1556](https://github.com/Tantrh/sharbh/issues/1556).

Open gaps: [#1498](https://github.com/Tantrh/sharbh/issues/1498), [#1503](https://github.com/Tantrh/sharbh/issues/1503), [#1504](https://github.com/Tantrh/sharbh/issues/1504), [#1506](https://github.com/Tantrh/sharbh/issues/1506), [#1507](https://github.com/Tantrh/sharbh/issues/1507), [#1508](https://github.com/Tantrh/sharbh/issues/1508), [#1559](https://github.com/Tantrh/sharbh/issues/1559).

## Scope

Add the headless workbench host, landmark focus ring, and live-region sanitizer.
Add pixel-diff heatmaps and `VER-SURF-55` latency checks across `srx-icons`, `srx-kit`, `srx-ui`, and `srx-drive`.
Keep `srx-kit` free of wall-clock calls.
Do not add external dependencies to any crate.

## Acceptance Criteria

* Satisfy linked specification invariants with fail-closed defaults.
* Enforce read-only guards on TV kiosks for `morph_workspace`, `cycle_focus_landmark`, and `DriveOpcode::MorphWorkspace`.
* Sanitize live-region text for ANSI escapes, secrets, control bytes, and bidi controls.
* Validate pixel-diff inputs before allocation. Emit an opaque heatmap with inclusive bounds.
* Keep all crates compliant with the Cargo license allowlist and isolation walls.

## Extensive Verification Plan

* Add unit tests for core logic, boundary inputs, and error paths.
* Add integration tests for normal paths, idempotency, and security checks.
* Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cargo xtask gui` checks.
