<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a293f0-0004-7000-8000-000000000004"
key = "t-zed-wave3-dap-remote-wasm"
kind = "task"
title = "Wire DAP debugger UI, REPL, SSH/WSL/DevContainer remote, and WASM extensions"
status = "blocked"
priority = "p0"
epic = "e-cp0h-zed-parity"
depends_on = ["t-zed-wave1-editor-lsp"]
labels = ["checkpoint-0h", "zed-parity", "wave-3"]

[ext]
checkpoint = "0H"
crates = ["srx-debug", "srx-remote", "srx-wasm", "srx-wit", "srx-sandbox", "srx-ui"]
freeze = ["FF-110", "FF-111", "FF-113", "FF-162", "FF-164", "FF-166"]
milestone = "v0.2.0"
spec = "features/freeze.md"
```

# Wire DAP debugger UI, REPL, SSH/WSL/DevContainer remote, and WASM extensions

## Status Evidence

The [Zed runtime model](../../crates/srx-ui/src/zed_runtime.rs) and [SSH adapter](../../crates/srx-remote/src/ssh.rs) do not establish live debug, remote, and plugin paths.

The interactive REPL runs selections and fenced cells inside a trust-gated, confined `srxd` PTY and displays live output (`e2e_interactive_repl_runs_selection_in_confined_pty_and_shows_output`). [ADR-0007](../../adr/0007-sandbox.md) and [roadmap.md](../../design/roadmap.md) align the signed `WASI 0.3` plugin gate to `v0.4.0` (`L4`). Closed gap: [#1536](https://github.com/Tantrh/sharbh/issues/1536).

Open gaps: [#1532](https://github.com/Tantrh/sharbh/issues/1532), [#1534](https://github.com/Tantrh/sharbh/issues/1534), [#1546](https://github.com/Tantrh/sharbh/issues/1546), [#1547](https://github.com/Tantrh/sharbh/issues/1547).

## Scope

Wire `srx-debug`, `srx-remote`, `srx-wasm`, and `srx-wit` crates into live `srx-ui` workflows for `v0.1.0`.

## Acceptance Criteria

* Render DAP breakpoints, conditional/logpoints, call stack, variables, watch, step controls, and debug console.
* Connect trust-gated interactive REPL and `devcontainer.json` sessions alongside SSH and WSL 2 remote projects.
* Load sandboxed `WASI 0.3` extensions with symlink-safe tar extraction (`CVE-2026-27976` mitigation).

## Summary of Changes

* Added clean-room USTAR `tar` extractor (`srx-wasm::archive`) blocking symlinks, hardlinks, device nodes, FIFOs, PAX/GNU overrides, traversal paths, duplicates, and size bombs (`CVE-2026-27976`).
* Added passive `devcontainer.json` JSONC parser and trust-gated session planner (`srx-remote::devcontainer`) rejecting privileged flags, host namespaces, and Docker socket mounts.
* Added `K-INV-15`-compliant `DapWorkbenchModel`, `ReplWorkbenchModel`, `RemoteWorkbenchModel`, and `ExtensionWorkbenchModel` in `srx-ui::zed_runtime` with palette entries in `gpui_app.rs`.
