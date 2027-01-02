<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a293eb-aa00-72f4-9aee-40a501592439"
key = "t-cp0b-sandbox-pty"
kind = "task"
title = "Implement Checkpoint 0B sandbox, PTY, srxd daemon, and srx CLI"
status = "blocked"
priority = "p0"
epic = "e-cp0b-runtime"
depends_on = ["t-cp0a-foundation"]
labels = ["checkpoint-0b", "sandbox", "pty"]

[ext]
checkpoint = "0B"
crates = ["srx-sandbox-sys", "srx-sandbox", "srx-pty-sys", "srx-pty", "srxd", "srx"]
freeze = ["FF-059", "FF-060", "FF-061", "FF-062"]
milestone = "v0.0.x"
spec = "specs/sandbox.md"
```

# Implement Checkpoint 0B sandbox, PTY, srxd daemon, and srx CLI

## Status Evidence

The [IPC](../../crates/srx-proto/src/ipc.rs), [CLI client](../../crates/srx/src/client.rs), and [PTY manager](../../crates/srxd/src/pty_mgr.rs) do not establish the three-OS checkpoint. The [confinement gate](../../crates/srx/src/confinement_ack.rs) and `KERNEL_V18_DDL` enforce one-time `UserGlobal` acknowledgment for `BestEffort` confinement. `cargo xtask bench budgets` and the `runtime-budgets` job in [ci.yml](../../.github/workflows/ci.yml) enforce `srxd` startup (`< 150 ms`), `srxd` idle RSS (`< 50 MB`), and `srx-pty` idle RSS (`< 15 MB`). `cargo xtask bench confinement` and the `confinement-3os` job in [ci.yml](../../.github/workflows/ci.yml) run `srx doctor` in a clean `HOME`, print `EgressEnforcement`, and run `srx-sandbox` (`proxy,jail`) tests on three OSes. Closed gaps: [#1497](https://github.com/Tantrh/sharbh/issues/1497), [#1501](https://github.com/Tantrh/sharbh/issues/1501).

Open gaps: [#1480](https://github.com/Tantrh/sharbh/issues/1480), [#1493](https://github.com/Tantrh/sharbh/issues/1493), [#1494](https://github.com/Tantrh/sharbh/issues/1494), [#1495](https://github.com/Tantrh/sharbh/issues/1495), [#1496](https://github.com/Tantrh/sharbh/issues/1496).

## Scope

Implement the pure-Rust change for this backlog item.

## Acceptance Criteria

* Satisfy linked specification invariants with fail-closed defaults.
* Keep the Cargo license allowlist and crate isolation walls green.

## Extensive Verification Plan

* Add unit tests for core logic, boundary inputs, and error paths.
* Add integration tests for happy paths, idempotency, and security checks.
* Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace`.
