<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-a2d1-7720-a842-c7017ea8633a"
key = "t-ade-schedules"
kind = "task"
title = "Record scheduled occurrences and recheck grants"
status = "backlog"
priority = "p3"
epic = "e-ade-continuity"
depends_on = ["t-ade-comparison"]
labels = ["ade", "phase-4"]

[ext]
crates = ["srx-kernel", "srx-store", "srxd"]
spec = "specs/kernel.md"
```

# Record scheduled occurrences and recheck grants

## Status Evidence

P4 proposal. Use the [kernel store](../../crates/srx-store/src/kernel_db.rs) for occurrence identity.
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-kernel`. Follow the [kernel contract](../../specs/kernel.md#task-commit-and-recovery) and [phase gates](../epics/e-ade-continuity.md).
Define host, owner, deadline, time zone, cost and overlap policy. Suspend revoked work and preserve history after disablement.

## Acceptance Criteria

Persist one occurrence and recheck authority at dispatch.
Pass [case-11](../recast/t-ade-continuity/oracle.yaml#L65), [case-37](../recast/t-ade-continuity/oracle.yaml#L221), [case-38](../recast/t-ade-continuity/oracle.yaml#L227), [case-47](../recast/t-ade-continuity/oracle.yaml#L281).

## Extensive Verification Plan

* Restart across a due instant with two clients. Count one occurrence and at most one dispatch. Skip a missed deadline by default.
* Revoke a grant before launch. Disable the schedule during another run. Reopen the view and verify no future dispatch.
