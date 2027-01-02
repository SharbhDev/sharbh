<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2982b-4d7d-79ec-a8af-8f7073f3d2a8"
key = "t-crate-srx-webview"
kind = "task"
title = "Implement out-of-process srx-webview browser, PDF view, vault, and @eN refs"
status = "blocked"
priority = "p1"
epic = "e-v02-browser-design"
depends_on = ["t-v02-schema-v2-loop"]
labels = ["v0.2.0", "webview", "sandbox"]

[ext]
checkpoint = "2B"
crates = ["srx-webview", "srx-sandbox", "srx-ui", "srx"]
freeze = ["FF-008", "FF-095", "FF-096", "FF-097"]
milestone = "v0.4.0"
spec = "specs/surfaces.md"
```

# Implement out-of-process srx-webview browser, PDF view, vault, and @eN refs

## Status Evidence

The [PDF security tests](../../crates/srx-webview/tests/pdf_security.rs) cover parser safeguards, and `hayro` rasterizes multi-page PDFs in [pdf.rs](../../crates/srx-webview/src/pdf.rs). `srx-proto` and `srxd` forward `page_count`, `VisualPdfViewerState::apply_render_preview` tracks rendered pages in `srx-ui`, and [pdf_preview_live.rs](../../crates/srx-ui/tests/pdf_preview_live.rs) verifies live multi-page rendering. The browser flow to add a selection to chat remains open. Closed gap: [#1526](https://github.com/Tantrh/sharbh/issues/1526).

Open gaps: [#1527](https://github.com/Tantrh/sharbh/issues/1527).

## Scope

Create the isolated out-of-process `srx-webview` crate and binary for embedded browsing, visual PDFs, password vault, and `@eN` refs.

* Partition cookies, cache, and storage per profile and route loopback traffic through `PreviewProxy` (`INV-GUI-07`).
* Add visual PDF rendering moved out of `srx-ui` (`FF-095`).
* Add fail-closed password vault autofill scoped to verified top-frame origin, human gesture, and `Zeroizing<String>` (`FF-096`).
* Add `agent-browser` `@eN` refs bound to `frame_epoch` (`FF-097`) and SSRF-guarded link previews via `srx-proxy` (`FF-008`).

## Acceptance Criteria

* Keep `libwebkit*`, `libgtk*`, and `WebView2` completely outside `srx-ui`.
* Expose zero agent-reachable password vault APIs.
* Require user approval for cross-origin submit or file upload through `@eN` refs.

## Extensive Verification Plan

* Add unit tests for profile isolation, `frame_epoch` staleness, top-frame origin checks, and SSRF IP denial.
* Add integration tests for out-of-process IPC, `PreviewProxy` routing, and vault zeroization.
* Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.

## Verification

* Pending `cargo fmt -p srx-webview -- --check`.
* Pending `cargo clippy -p srx-webview --all-targets -- -D warnings`.
* Pending `cargo test -p srx-webview` (`7` integration tests covering profile isolation, `PreviewProxy`, `@eN` `frame_epoch`, visual PDF preview, trusted vault, SSRF denial, and `0600` UDS IPC).
* Pending `cargo run -p srx-webview -- --self-test`.
* Pending `srx-ui` wall, `srx-webview` wall, and `cargo xtask gui wall`.
