# Task continuity and verified changes

* **Author:** Codex for Sharbh
* **Version:** `0.0.1`
* **Status:** Draft
* **Standard:** ASD-STE100 Issue 9
* **References:** [Roadmap](./roadmap.md#65-task-continuity) | [Matrix](../features/matrix.md#6-task-continuity) | [Implementation plan](../plan/epics/e-ade-continuity.md)

## Decision

**Supersede** the VS Code agent workflow with the native Rust task model.
The [verified study](../plan/recast/t-ade-continuity/spec.md) describes source contracts, with experimental paths.
It does not establish release coverage or performance.
The [oracle](../plan/recast/t-ade-continuity/oracle.yaml) defines proposed acceptance cases. No case result follows from intake.

A host can outlive a window. Provider history alone cannot tell a second client whether a command ran.
A session diff can omit a terminal edit. A branch diff can include work from before the task.
Sharbh will answer two separate questions.

1. Which effects did the worker attempt, and which effects have a confirmed result?
2. Which bytes will reach the destination if the user accepts this change?

Keep one coordinator in `srxd`. Load one worker on demand for P0 and P1.
Use no new crate, provider runtime or external host protocol for the local path.
Keep MCP and optional ACP adapters outside the authority boundary.

## Current scope

| Existing Sharbh code | Additional contract to prove |
| :--- | :--- |
| [Task DAG](../crates/srx-kernel/src/dag.rs), [leases](../crates/srx-kernel/src/lease.rs) and [kernel store](../crates/srx-store/src/kernel_db.rs) | Recover a task revision, effect intent and one decision across clients and restarts. |
| [Audit relay](../crates/srx-store/src/outbox.rs) and [shadow outbox](../crates/srx-kernel/src/replay_outbox.rs) | Keep audit delivery separate from external dispatch. An audit record cannot prove a remote write. |
| [Live turns](../crates/srxd/src/cuj1.rs) plan a worktree from a local `.git` entry and support Restore Points. | Resolve subfolders, protect uncommitted roots and reconcile actual files across turns. |
| [Review evidence](../crates/srx-verify/src/review_proof.rs) | Bind a human decision and test evidence to the exact candidate at publication. |

## P0 Local continuity

A task owns its goal, constraints and checks. A revision fixes these values.
A session can expose several conversations. A turn groups requests. An attempt fixes the inputs, lease, sandbox and budget.
Each effect has its own identity. A provider change starts a new attempt with explicit context.
Record a draft separately until the host accepts it. A failed history load cannot discard an existing task.

```mermaid
flowchart TD
    Request["CLI or TUI request"] --> Admit["Check caller and expected revision"]
    Admit --> Commit["Commit task revision and intent"]
    Commit --> Grant["Confirm grant and worker lease"]
    Grant --> Execute["Dispatch one invocation"]
    Execute --> Result["Persist outcome"]
    Execute --> Unknown["Outcome unknown"]
    Unknown --> Inspect["Reconcile with recipient"]
    Inspect --> Result
    Result --> View["Replay confirmed state to authorized clients"]
```

The [kernel](../specs/kernel.md#task-commit-and-recovery) owns transitions.
The [agent](../specs/agent.md#effect-authority) must retain the original target through a focus change.
The [protocol](../specs/proto.md#task-replay) separates durable decisions from transient output.
The [clients](../specs/surfaces.md#task-views) keep attention, execution, connectivity and layout independent.

### First local test

1. Admit a local task from the CLI with a deterministic provider and a bounded worker.
2. Disconnect the CLI at a network prompt. Deny the request in the TUI.
3. Reconnect the CLI. Compare the decision, revision and caller. Count zero network calls.
4. Approve a separate fixture call. Stop the daemon after dispatch and before receipt storage.
5. Restart without a model call. Show the unresolved effect until the recipient confirms it.
6. Check both clients for one outcome and one invocation. Repeat with a lost admission reply.

Use a disposable recipient for this test. Keep live writes disabled until P1 protects the root.

## P1 File safety and integration

A workspace selects paths. The repository determines the base. The selected scope still limits access.
A worktree isolates edits. The sandbox limits operations. A Restore Point protects prior content.
Require [root protection](../specs/collab.md#root-protection-and-restore) for each write.

| View | Compare | Decision |
| :--- | :--- | :--- |
| Turn | Before and after one turn | Inspect the latest step. |
| Task | Captured start and current files per root | Find all changes, even after a watcher outage. |
| Attribution | Actual changes and effect receipts | Distinguish known tool changes, external edits and unknown origins. |
| Integration | Current destination and selected result | Review the bytes that the check will test. |

### First file test

1. Start in a subfolder with a dirty parent. Inspect the resolved root, local edits and write scope.
2. Edit one file through a tool. Create another file from a terminal without a tool receipt.
3. Restart the daemon. Reconcile both paths. Mark the second origin unknown.
4. Select a subset. Show excluded dependencies. Build and check the [destination candidate](../specs/verify.md#candidate-evidence).
5. Change the destination. Reject the old receipt. Rebuild the candidate and repeat the check before human review.
6. Add an overlapping user edit. Preview a restore. Preserve the later edit and the original local changes.

## Measurement plan

Use a Rust fixture with a fake clock, two clients and disposable roots.
Run the reducer first. Repeat across a real daemon restart at each durable boundary.
Record raw samples, versions, final revisions, decisions, recipient counts, path sets and bytes.
These targets supplement the [release gates](./roadmap.md#63-v010-exit-addendum).

| Target | Proposed pass condition |
| :--- | :--- |
| Idle coordinator | After 90 seconds, `srxd` uses less than 50 MiB RSS with no active model worker. Report process tree memory separately. |
| Local response | With 100 entries, p95 stays below 100 ms across 30 warm requests without model time. Report cold starts separately. |
| Recovery | Interrupt at 30 positions. Require p95 below one second for both short replay and full refresh. |
| Safety | Require zero duplicate effects, lost decisions, false clean reports and overwritten user edits. Repeat with 1, 10 and 100 tasks in P2. |

## SWOT Analysis

A single ledger lets clients agree after a restart. Snapshot storage adds cost.
A complete comparison can expose hidden edits. Provider drift can invalidate a resume path.

## STRIDE Threat Model

| Threat | Control and test |
| :--- | :--- |
| Spoofing | Authenticate the tool owner. Disconnect the owner during a call. |
| Tampering | Replace an approved tool. Reject its old grant. |
| Repudiation | Race two answers. Replay one decision with its caller. |
| Information disclosure | Insert a synthetic secret. Inspect exports, summaries and remote views. |
| Denial of service | Flood progress. Retain stop and approval capacity. |
| Elevation of privilege | Move the root. Require a new grant before any write. |

## Competitive Positioning and TCO

Compare equivalent tasks with identical inputs and host conditions. Separate unsupported paths.
Measure missed files, correct decisions and total cost per accepted change.
Include storage, provider fees, retries, review time and recovery.

## Jobs-to-be-Done, Personas, and Switching Costs

Developers resume without a second model call. Reviewers need the exact destination diff.
Keep local Git commands and existing checks. Offer read-only inspection before any write.

## Failure-Mode and Effects Analysis (FMEA)

| Failure | Risk | Required response |
| :--- | :--- | :--- |
| Storage fills before capture | Critical data loss | Block dispatch and retain earlier records. |
| Recipient reply disappears | Critical duplicate effect | Suspend retry and inspect the original invocation. |
| Review misses a root | High risk of incomplete approval | Name the gap and block a clean result. |
| Destination changes | High risk of stale evidence | Reject publication and test the revised candidate. |

## Go-to-Market (GTM) Strategy

Start with local CLI and TUI maintainers. Publish reproducible recovery traces before any comparative claim.
Gate parallel execution on both local tests. Add remote clients before comparison and schedules.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| [`10.1145/2465351.2465386`](https://doi.org/10.1145/2465351.2465386) | `adopt` | [orchestration](../research/orchestration.md) | Test concurrent changes against the expected revision. Reject results from an older worker generation. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Show the grant scope and the effect after stop. Test what the second client can confirm. |
