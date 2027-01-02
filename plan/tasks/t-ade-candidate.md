<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-9ecd-7d61-a33f-2a6cbc2055ff"
key = "t-ade-candidate"
kind = "task"
title = "Check the exact destination candidate before apply"
status = "todo"
priority = "p1"
epic = "e-ade-continuity"
depends_on = ["t-ade-review"]
labels = ["ade", "phase-1"]

[ext]
crates = ["srx-verify", "srx-vcs", "srxd"]
spec = "specs/verify.md"
```

# Check the exact destination candidate before apply

## Status Evidence

P1 proposal. Extend [review evidence](../../crates/srx-verify/src/review_proof.rs) with exact candidate identity.
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-verify`. Follow the [verify contract](../../specs/verify.md#candidate-evidence) and [phase gates](../epics/e-ade-continuity.md).
Bind evidence to each root and test context. Require human approval. Record independent publication outcomes in order.

## Acceptance Criteria

Recheck selected bytes against the current destination.
Pass [case-15](../recast/t-ade-continuity/oracle.yaml#L89), [case-16](../recast/t-ade-continuity/oracle.yaml#L95), [case-46](../recast/t-ade-continuity/oracle.yaml#L275).

## Extensive Verification Plan

* Run the [first file test](../../design/continuity.md#first-file-test). Select one dependent edit. Move the destination after a pass. Check that both actions invalidate evidence.
* Fail publication on root two. Restart and retry. Count one publication on root one and retain root two for review.
