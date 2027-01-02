<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2a21b-7d67-738f-b5e4-2037ae93eb6a"
key = "t-rscode-w6-ui-debug-test-nb-ext"
kind = "task"
title = "Wire DAP debug, Test Explorer, Notebooks, out-of-process Webview, and WASI plugins into srx-ui"
status = "blocked"
priority = "p1"
epic = "e-cp0g-rscode-parity"
depends_on = ["t-rscode-w4-tasks-i18n-trust", "t-rscode-w5-ui-workbench-editor", "t-crate-srx-debug", "t-crate-srx-webview", "t-crate-srx-wasm-wit"]

[ext]
checkpoint = "0G"
crates = ["srx-ui", "srx-debug", "srx-webview", "srx-wasm", "srx-drive"]
freeze = ["FF-054", "FF-055", "FF-056", "FF-095", "FF-116", "FF-153", "FF-154"]
milestone = "v0.2.0"
spec = "specs/surfaces.md"
```

# Wire DAP debug, Test Explorer, Notebooks, out-of-process Webview, and WASI plugins into srx-ui

## Status Evidence

The [desktop models](../../crates/srx-ui/src/subsystems.rs) now discover Rust tests, run `cargo test` in confined `srxd` PTY sessions, stream pass/fail/skip output, rerun failed or last tests, and filter results. Live tests in [live_desktop.rs](../../crates/srx-ui/tests/live_desktop.rs) and [desktop_live_e2e.rs](../../crates/srx-ui/tests/desktop_live_e2e.rs) verify this flow. The debug, notebook, browser, and plugin paths remain open. [ADR-0007](../../adr/0007-sandbox.md) and [roadmap.md](../../design/roadmap.md) move the signed `WASI 0.3` plugin gate to `v0.4.0` (`L4`) with capability-checked execution in `srx-wasm`. Multi-page PDF visual previews render through out-of-process `srx-webview` (`hayro`) in `srx-ui`. Closed gaps: [#1526](https://github.com/Tantrh/sharbh/issues/1526), [#1536](https://github.com/Tantrh/sharbh/issues/1536).

Open gaps: [#1532](https://github.com/Tantrh/sharbh/issues/1532), [#1534](https://github.com/Tantrh/sharbh/issues/1534), [#1537](https://github.com/Tantrh/sharbh/issues/1537), [#1538](https://github.com/Tantrh/sharbh/issues/1538).

## Scope

Wire interactive `srx-ui` views for Checkpoint `0G` IDE subsystems (`FF-054`, `FF-055`, `FF-056`, `FF-095`, `FF-116`, `FF-153`, `FF-154`):
* DAP Debug (`Variables`, `Watch`, `Call Stack`, `Breakpoints`, `Disassembly`, `Debug Console`, `Inline Values`).
* Test Explorer (`Tree`, `Peek`, `Coverage Gutter`) and Jupyter Notebooks (`Cells`, `Kernel Picker`, `Outputs`, `Outline`, `Variables`).
* Out-of-process `srx-webview` panels/views, Simple Browser, visual PDF, Markdown scroll sync, Media Carousel, and `WASI 0.3` `srx-wasm`/`srx-wit` Plugins view.

## Acceptance Criteria

* Keep `srx-webview` out of process (`srx-ui` holds zero WebView OS linkage).
* Gate notebook kernels behind trust grants and plugin installs behind signed manifests.

## Verification

* `cargo test -p srx-ui -p srx-debug -p srx-webview -p srx-wasm -p srx-drive`
* `cargo clippy -p srx-ui -p srx-debug -p srx-webview -p srx-wasm --all-targets -- -D warnings`
