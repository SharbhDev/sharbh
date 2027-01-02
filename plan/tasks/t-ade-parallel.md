<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-9fa3-7acc-ac93-705b95e614dc"
key = "t-ade-parallel"
kind = "task"
title = "Fence child writers and check the combined tree"
status = "backlog"
priority = "p2"
epic = "e-ade-continuity"
depends_on = ["t-ade-candidate"]
labels = ["ade", "phase-2"]

[ext]
crates = ["srx-kernel", "srx-vcs", "srx-verify"]
spec = "specs/kernel.md"
```

# Fence child writers and check the combined tree

## Status Evidence

P2 proposal. Extend the [DAG](../../crates/srx-kernel/src/dag.rs) and [candidate checks](../../specs/verify.md#candidate-evidence).
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-kernel`. Follow the [kernel contract](../../specs/kernel.md#task-commit-and-recovery) and [phase gates](../epics/e-ade-continuity.md).
Queue conflicting writers or isolate them. Reserve child capacity. Serialize integration and preserve all attempts.

## Acceptance Criteria

Enforce child leases and test the combined result.
Pass [case-04](../recast/t-ade-continuity/oracle.yaml#L23), [case-25](../recast/t-ade-continuity/oracle.yaml#L149), [case-39](../recast/t-ade-continuity/oracle.yaml#L233).

## Extensive Verification Plan

* Run the same trace with 1, 10 and 100 tasks. Cancel a child after partial spend. Verify exclusive writes and exact cost.
* Combine two children that pass alone with a joint failure. Block integration and retain both original results.
