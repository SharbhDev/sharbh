<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-9b6a-7eb8-86e8-14a7d99b6ad2"
key = "t-ade-decisions"
kind = "task"
title = "Bind approvals and turn controls to the original effect"
status = "todo"
priority = "p0"
epic = "e-ade-continuity"
depends_on = ["t-ade-continuity"]
labels = ["ade", "phase-0"]

[ext]
crates = ["srxd", "srx-agent", "srx-policy", "srx-sandbox", "srx-llm"]
spec = "specs/agent.md"
```

# Bind approvals and turn controls to the original effect

## Status Evidence

P0 proposal. Extend the [live turn](../../crates/srxd/src/cuj1.rs) at safe tool boundaries.
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srxd`. Follow the [agent contract](../../specs/agent.md#effect-authority) and [phase gates](../epics/e-ade-continuity.md).
Expose provider limits and untrusted tool origins. Persist the first authorized decision. Keep follow-ups and corrections separate from stop.

## Acceptance Criteria

Bind an answer to one invocation, tool digest and root.
Pass [case-06](../recast/t-ade-continuity/oracle.yaml#L35), [case-07](../recast/t-ade-continuity/oracle.yaml#L41), [case-08](../recast/t-ade-continuity/oracle.yaml#L47), [case-09](../recast/t-ade-continuity/oracle.yaml#L53), [case-12](../recast/t-ade-continuity/oracle.yaml#L71), [case-13](../recast/t-ade-continuity/oracle.yaml#L77), [case-26](../recast/t-ade-continuity/oracle.yaml#L155), [case-27](../recast/t-ade-continuity/oracle.yaml#L161), [case-28](../recast/t-ade-continuity/oracle.yaml#L167).

## Extensive Verification Plan

* Race two answers, swap the tool and disconnect the owner. Count one dispatch at most. Reject a substitute with the same name.
* Queue, steer and stop during a simulated effect. Inspect its original identity and unresolved status. Deny workspace network access without a grant.
