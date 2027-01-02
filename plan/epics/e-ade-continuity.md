<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a2d7bd-999f-761f-af48-a9472cf5801b"
key = "e-ade-continuity"
kind = "epic"
title = "Recover agent tasks and verify exact changes"
status = "todo"
priority = "p0"
labels = ["ade"]

[ext]
spec = "design/continuity.md"
```

# Recover agent tasks and verify exact changes

## Scope

Implement [task continuity](../../design/continuity.md) in dependency order.
The [verified handoff](../recast/t-ade-continuity/spec.md) and [acceptance cases](../recast/t-ade-continuity/oracle.yaml) define proposed behavior.
Each task links its primary cases. No result follows from the presence of a case.

| Phase | Task | Lead | Cases |
| :--- | :--- | :--- | :--- |
| P0 | [Task identity](../tasks/t-ade-continuity.md) | `srx-kernel` | 29, 30, 31, 42 |
| P0 | [Approval recovery](../tasks/t-ade-decisions.md) | `srxd` | 06, 07, 08, 09, 12, 13, 26, 27, 28 |
| P0 | [Client replay](../tasks/t-ade-resume.md) | `srx-proto` | 10, 32, 33, 34, 44, 45, 48 |
| P1 | [Root protection](../tasks/t-ade-isolation.md) | `srx-vcs` | 01, 02, 03, 05, 22, 43 |
| P1 | [Complete review](../tasks/t-ade-review.md) | `srx-vcs` | 14, 17, 18, 19, 20, 21 |
| P1 | [Checked result](../tasks/t-ade-candidate.md) | `srx-verify` | 15, 16, 46 |
| P2 | [Parallel work](../tasks/t-ade-parallel.md) | `srx-kernel` | 04, 25, 39 |
| P3 | [Desktop and remote](../tasks/t-ade-surfaces.md) | `srx-kit` | 35, 36, 40, 41 |
| P4 | [Comparison](../tasks/t-ade-comparison.md) | `srx-agent` | 23, 24 |
| P4 | [Schedules](../tasks/t-ade-schedules.md) | `srx-kernel` | 11, 37, 38, 47 |

The backlog accepts priorities through `p3`. P4 uses `p3` with the `phase-4` label.
Keep P2 through P4 in the backlog until their predecessors pass.

## Verification Gates

* P0 must pass the [local restart test](../../design/continuity.md#first-local-test) with a deterministic recipient and two clients.
* P1 must pass the [file test](../../design/continuity.md#first-file-test) with zero lost edits or stale publications.
* Run the [measurement plan](../../design/continuity.md#measurement-plan) before parallel work. Add concurrency samples in P2.
* Record each case ID, fixture revision, expected outcome, actual outcome, error class and invariant result before closure.
* Attach redacted receipts and the test path to each task. Mark a task done only after its cases pass.

## Related release work

Local fixtures can run independently of live providers and cross-platform certification.
Retain the separate [foundation](../tasks/t-cp0a-foundation.md), [sandbox](../tasks/t-cp0b-sandbox-pty.md) and [agent](../tasks/t-crate-srx-agent.md) gates.
Reuse the [Thread Hub](../tasks/t-t3code-w1-proto-kernel-daemon.md) transport where compatible. Keep task identity independent of a thread.
The [VCS checkpoint](../tasks/t-crate-srx-vcs.md) tracks Windows clone support in [#1502](https://github.com/Tantrh/sharbh/issues/1502).
The [verification checkpoint](../tasks/t-crate-srx-verify-index.md) retains its own GA checks. This plan closes no issue or release gate.
