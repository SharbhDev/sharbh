<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-9e12-74cc-9016-d4ff4d4bad5d"
key = "t-ade-review"
kind = "task"
title = "Reconcile actual files and preview a selective restore"
status = "todo"
priority = "p1"
epic = "e-ade-continuity"
depends_on = ["t-ade-isolation"]
labels = ["ade", "phase-1"]

[ext]
crates = ["srx-vcs", "srxd", "srx-kit"]
spec = "specs/collab.md"
```

# Reconcile actual files and preview a selective restore

## Status Evidence

P1 proposal. Extend [Restore Points](../../crates/srxd/src/cuj1.rs) with per-root evidence.
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-vcs`. Follow the [collab contract](../../specs/collab.md#root-protection-and-restore) and [phase gates](../epics/e-ade-continuity.md).
Compare turn, task and destination. Separate attribution. Preview three-way restore and prevent destructive cleanup.

## Acceptance Criteria

Scan actual files and preserve later edits on restore.
Pass [case-14](../recast/t-ade-continuity/oracle.yaml#L83), [case-17](../recast/t-ade-continuity/oracle.yaml#L101), [case-18](../recast/t-ade-continuity/oracle.yaml#L107), [case-19](../recast/t-ade-continuity/oracle.yaml#L113), [case-20](../recast/t-ade-continuity/oracle.yaml#L119), [case-21](../recast/t-ade-continuity/oracle.yaml#L125).

## Extensive Verification Plan

* Disable notifications. Generate binary and untracked files from a terminal. Rename and delete paths. Compare the scan with the fixture manifest.
* Introduce overlapping edits before restore. Compare the retained bytes. Archive a hidden owner and refuse cleanup of its unique file.
