<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-a0c7-7a1e-b665-00fb50f318d5"
key = "t-ade-surfaces"
kind = "task"
title = "Resume across desktop, editor and paired devices"
status = "backlog"
priority = "p3"
epic = "e-ade-continuity"
depends_on = ["t-ade-parallel"]
labels = ["ade", "phase-3"]

[ext]
crates = ["srx-kit", "srx-ui", "srx-editor", "srx-remote", "srx-pair", "srx-web", "srx-mobile"]
spec = "specs/surfaces.md"
```

# Resume across desktop, editor and paired devices

## Status Evidence

P3 proposal. Extend the local view contract through [shared components](../../crates/srx-kit/src/chat_ade.rs).
The [verified study](../recast/t-ade-continuity/spec.md) defines the scope. The [oracle](../recast/t-ade-continuity/oracle.yaml) contains no test results.

## Scope

Owner `srx-kit`. Follow the [surfaces contract](../../specs/surfaces.md#task-views) and [phase gates](../epics/e-ade-continuity.md).
Add desktop and editor links first. Add web, mobile, tablet and TV views within their release layers.

## Acceptance Criteria

Keep task ownership across views and restrict remote control.
Pass [case-35](../recast/t-ade-continuity/oracle.yaml#L209), [case-36](../recast/t-ade-continuity/oracle.yaml#L215), [case-40](../recast/t-ade-continuity/oracle.yaml#L239), [case-41](../recast/t-ade-continuity/oracle.yaml#L245).

## Extensive Verification Plan

* Switch focus before an archive rejection. Rotate the tablet and return from a phone. Compare the selected task and worker count.
* Attempt approval from stale web data and a TV. Require denial and verify redaction. Test step-up on a private device.
