<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-9c39-7b93-9275-d804ec0694b5"
key = "t-ade-resume"
kind = "task"
title = "Reconcile CLI and TUI views across a daemon restart"
status = "todo"
priority = "p0"
epic = "e-ade-continuity"
depends_on = ["t-ade-decisions"]
labels = ["ade", "phase-0"]

[ext]
crates = ["srx-proto", "srxd", "srx-kit", "srx", "srx-tui"]
spec = "specs/proto.md"
```

# Reconcile CLI and TUI views across a daemon restart

## Status Evidence

P0 proposal. Reuse [daemon RPCs](../../crates/srx-proto/src/daemon_rpc.rs) and [task views](../../specs/surfaces.md#task-views).
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-proto`. Follow the [proto contract](../../specs/proto.md#task-replay) and [phase gates](../epics/e-ade-continuity.md).
Implement scoped replay, snapshot watermarks and bounded output. Keep attention separate from execution. Redact before export.

## Acceptance Criteria

Recover the same decision and revision on CLI and TUI.
Pass [case-10](../recast/t-ade-continuity/oracle.yaml#L59), [case-32](../recast/t-ade-continuity/oracle.yaml#L191), [case-33](../recast/t-ade-continuity/oracle.yaml#L197), [case-34](../recast/t-ade-continuity/oracle.yaml#L203), [case-44](../recast/t-ade-continuity/oracle.yaml#L263), [case-45](../recast/t-ade-continuity/oracle.yaml#L269), [case-48](../recast/t-ade-continuity/oracle.yaml#L287).

## Extensive Verification Plan

* Run the [first local test](../../design/continuity.md#first-local-test). Force compaction and concurrent updates. Compare confirmed cursors and histories after restart.
* Flood progress and inspect stop latency. Search every export for a synthetic credential. Check that read and hold preserve worker state.
