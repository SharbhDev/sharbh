<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-9aac-78c7-abd6-8b59ce1da4d2"
key = "t-ade-continuity"
kind = "task"
title = "Persist task revisions and recover dispatch intents"
status = "todo"
priority = "p0"
epic = "e-ade-continuity"
labels = ["ade", "phase-0"]

[ext]
crates = ["srx-kernel", "srx-store", "srxd"]
spec = "specs/kernel.md"
```

# Persist task revisions and recover dispatch intents

## Status Evidence

P0 proposal. Reuse the [kernel store](../../crates/srx-store/src/kernel_db.rs) and [lease generation](../../crates/srx-kernel/src/lease.rs).
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-kernel`. Follow the [kernel contract](../../specs/kernel.md#task-commit-and-recovery) and [phase gates](../epics/e-ade-continuity.md).
Commit admission, revision, intent and request result together. Fence stale completions. Return unknown for an uncertain effect.

## Acceptance Criteria

Recover one task and dispatch intent after a lost reply.
Pass [case-29](../recast/t-ade-continuity/oracle.yaml#L173), [case-30](../recast/t-ade-continuity/oracle.yaml#L179), [case-31](../recast/t-ade-continuity/oracle.yaml#L185), [case-42](../recast/t-ade-continuity/oracle.yaml#L251).

## Extensive Verification Plan

* Drop the admission reply. Retry the same key. Crash after a simulated remote write. Compare task and invocation counts before and after restart.
* Reject a future revision and a changed payload under the same key. Confirm zero extra transitions.
