<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-a1a3-70c4-9daf-c58b96a33fb5"
key = "t-ade-comparison"
kind = "task"
title = "Compare attempts with fixed inputs and independent checks"
status = "backlog"
priority = "p3"
epic = "e-ade-continuity"
depends_on = ["t-ade-surfaces"]
labels = ["ade", "phase-4"]

[ext]
crates = ["srx-agent", "srx-verify"]
spec = "specs/verify.md"
```

# Compare attempts with fixed inputs and independent checks

## Status Evidence

P4 proposal. Use the [verification engine](../../crates/srx-verify/src/engine.rs) for each attempt.
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-agent`. Follow the [verify contract](../../specs/verify.md#candidate-evidence) and [phase gates](../epics/e-ade-continuity.md).
Capture inputs before launch. Compare check results, scope, time and cost. Keep judge advice separate from release authority.

## Acceptance Criteria

Freeze inputs and report failures separately from absent checks.
Pass [case-23](../recast/t-ade-continuity/oracle.yaml#L137), [case-24](../recast/t-ade-continuity/oracle.yaml#L143).

## Extensive Verification Plan

* Change an attachment between launches. Require identical bytes or an invalid comparison.
* Recommend an attempt with a failed check against an unchecked peer. Block both. Test any synthesis as a new candidate.
