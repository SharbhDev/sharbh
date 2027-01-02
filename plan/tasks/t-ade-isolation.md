<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-9d1b-7455-a91d-cb44a02d68d1"
key = "t-ade-isolation"
kind = "task"
title = "Protect each root before the first write"
status = "todo"
priority = "p1"
epic = "e-ade-continuity"
depends_on = ["t-ade-resume"]
labels = ["ade", "phase-1"]

[ext]
crates = ["srx-vcs", "srxd", "srx-sandbox"]
spec = "specs/collab.md"
```

# Protect each root before the first write

## Status Evidence

P1 proposal. Extend the worktree plan in [live turns](../../crates/srxd/src/cuj1.rs).
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-vcs`. Follow the [collab contract](../../specs/collab.md#root-protection-and-restore) and [phase gates](../epics/e-ade-continuity.md).
Resolve each root. Keep the selected scope. Capture local state and absent paths. Refuse unsafe fallback.

## Acceptance Criteria

Protect dirty, plain and unborn roots before any write.
Pass [case-01](../recast/t-ade-continuity/oracle.yaml#L5), [case-02](../recast/t-ade-continuity/oracle.yaml#L11), [case-03](../recast/t-ade-continuity/oracle.yaml#L17), [case-05](../recast/t-ade-continuity/oracle.yaml#L29), [case-22](../recast/t-ade-continuity/oracle.yaml#L131), [case-43](../recast/t-ade-continuity/oracle.yaml#L257).

## Extensive Verification Plan

* Start inside a dirty parent. Add a plain folder and an unborn repository. Fill storage during capture. Count zero unprotected writes.
* Start twice on one branch. Compare tree identities. Move the root and reject the previous grant.
