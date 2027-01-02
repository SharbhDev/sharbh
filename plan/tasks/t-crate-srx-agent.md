<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a293eb-abf0-7a73-a64a-b15071217234"
key = "t-crate-srx-agent"
kind = "task"
title = "Implement srx-agent loop, goal, btw, and compaction"
status = "blocked"
priority = "p0"
epic = "e-cp0c-selfhost"
depends_on = ["t-crate-srx-vcs", "t-crate-srx-llm", "t-crate-srx-mcp"]
labels = ["checkpoint-0c", "agent"]

[ext]
checkpoint = "0C"
crates = ["srx-agent"]
freeze = ["FF-019", "FF-023", "FF-024", "FF-026"]
milestone = "v0.0.x"
spec = "specs/agent.md"
```

# Implement srx-agent loop, goal, btw, and compaction

## Status Evidence

The [agent loop tests](../../crates/srx-agent/tests/live_loop.rs) do not establish a self-hosted turn against a live provider. The [agent tests](../../crates/srx-agent/tests/agent.rs) and `cargo xtask validate` verify all `V-AGT-01..12` gate IDs. The [live pivot test](../../crates/srxd/tests/live_ipc.rs) verifies `FencedSessionPivot` handoff to `srx-pty --resume` and back with zero lost turns. Closed gap: [#1488](https://github.com/Tantrh/sharbh/issues/1488).

Open gaps: [#1482](https://github.com/Tantrh/sharbh/issues/1482), [#1484](https://github.com/Tantrh/sharbh/issues/1484).

## Scope

Implement `FF-019`, `FF-023`, `FF-024`, and `FF-026` inside `crates/srx-agent`.
Add no external Cargo dependencies.
Keep `#![forbid(unsafe_code)]`, `#![deny(rust_2018_idioms)]`, and zero `unwrap` or `expect` calls.

## Summary of Changes

* Add `crates/srx-agent/src/goal.rs` with mode audit records, `TranscriptEntry`, `SteerHandle`, `/goal` contracts, `BtwOutcome`, `CompactionReport`, and `AgentSessionSnapshot`.
* Harden `BuiltinWorkspaceTools`. Deny symlink writes and non-regular files. Bound reads and writes. Write files atomically. Require a sandboxed `CommandRunner`.
* Add `apply_patch` and `read_cas_span` tools with per-file `stale_retries` escalation (`V-AGT-17`).
* Harden `AgentLoopRunner`. Match only `PolicyVerdict::Permit`. Resolve canonical paths before Cedar checks. Connect live `TaintTracker`. Scrub secrets (`K-INV-12`). Reject duplicate journal keys (`V-AGT-20`).
* Implement audited `set_agent_mode` with a read-only tool allowlist (`FF-019`).
* Implement `run_goal` with explicit opt-in, clamped caps (`10` rounds, `3` stalls), `BreakerLedger` checks, and edit-revert checks (`FF-023`, `V-AGT-22`, `V-AGT-25`). Add atomic snapshot save and load methods.
* Implement `run_btw(&self, ...)` with `CacheRetention::None`, zero tools, and zero transcript mutation (`FF-024`, `V-AGT-04`).
* Implement `compact_context` with a proportional saturation threshold and preserved Zone 0 entries (`FF-026`, `V-AGT-12`). Isolate three taint lanes and apply four overflow retry steps (`V-AGT-15`).
* Add `compaction-budget` and `mode-check` subcommands to `srx-agent`.
* Keep `MemoryCasStore` byte-bounded and restore the earliest pre-image per path in `CheckpointLedger::undo_turn`.

## Acceptance Criteria

* Satisfy linked specification invariants with fail-closed defaults.
* Keep the Cargo license allowlist and crate isolation boundaries valid.
* Preserve existing `tests/agent.rs`, `tests/live_loop.rs`, and CLI commands.

## Verification

* `cargo test -p srx-agent`
* `cargo clippy -p srx-agent --all-targets -- -D warnings`
* `cargo tree -p srx-agent --depth 1`
* New integration suite: `crates/srx-agent/tests/agent_runtime.rs`.
