<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a299a0-2007-7000-8000-000000000417"
key = "t-crate-srx-wasm-wit"
kind = "task"
title = "Implement srx-wasm and srx-wit WASI 0.3 plugin host and Codemode chaining"
status = "blocked"
priority = "p2"
epic = "e-v04-debug-wasm"
depends_on = ["t-v04-schema-v4-mdm"]
labels = ["v0.4.0", "wasm", "wit", "plugins"]

[ext]
checkpoint = "4C"
crates = ["srx-wasm", "srx-wit", "srx-agent"]
freeze = ["FF-039", "FF-116"]
milestone = "v0.4.0"
spec = "specs/sandbox.md"
```

# Implement srx-wasm and srx-wit WASI 0.3 plugin host and Codemode chaining

## Status Evidence

The [WASI module](../../crates/srx-wasm/src/module.rs) and [WIT crate](../../crates/srx-wit/src/lib.rs) do not establish the required default host and generated bindings. [ADR-0007](../../adr/0007-sandbox.md) and [roadmap.md](../../design/roadmap.md) align the signed `WASI 0.3` plugin release gate to `v0.4.0` (`L4`). `crates/srx-wasm/src/aot.rs` pins `wasmtime` `52.0.1`, and `signed_sample_wasi03_plugin_runs_with_capability_checks` verifies signed plugin execution with capability checks. Closed gap: [#1536](https://github.com/Tantrh/sharbh/issues/1536).

Open gaps: [#1537](https://github.com/Tantrh/sharbh/issues/1537).

## Scope

Create `srx-wasm` and `srx-wit` for `WASI 0.3` AOT plugin hosting and sandboxed Codemode tool chaining.

* Host signed `wasmtime` (`WASI 0.3` AOT) plugins with strict fuel limits and typed WIT capabilities (`FF-116`).
* Implement Codemode sandboxed multi-step tool chaining over typed WIT interfaces (`FF-039`).

## Acceptance Criteria

* Keep `wasmtime` outside `srxd`, `srx-editor`, and `srx-web`.
* Reject unsigned plugins and undeclared host capabilities before instantiation.
* Halt execution cleanly when fuel or memory ceilings trigger.

## Extensive Verification Plan

* Add unit tests for WIT capability validation, manifest signature checks, and fuel exhaustion.
* Add integration tests for Codemode chained tool calls and `cargo tree` isolation verification.
* Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
