# Agent sessions and verified changes in Sharbh

* **Author:** Codex for Sharbh
* **Version:** 0.0.1
* **Status:** Draft
* **Standard:** ASD-STE100 Issue 9
* **Study date:** 2027-01-02
* **Verdict:** Supersede

## Overview

Build one durable task in Sharbh. Let each client show the same work, permissions, changes and test results. Make the next decision clear even if the agent stops or the user changes devices.

Start with one local task, a terminal edit and a second client. Prove that the user can recover the work and review the complete candidate. Add parallel agents after this path passes.

### Scope and evidence

This study covers the VS Code Agents window, the editor Chat view and the local and remote Agent Host. The intake receipt identifies the MIT source revision. The review covers architecture documents, selected implementation paths and test assertions. It includes experimental features. A source contract does not establish availability in a particular release, account or environment.

No live provider ran. No test result, performance advantage or defect frequency follows from this review. The study excludes hosted service internals. All Sharbh behavior below is a proposal. The companion cases specify acceptance criteria for Sharbh.

### Principal findings

| Decision | VS Code baseline | Sharbh proposal |
| --- | --- | --- |
| What owns work? | The host can serve several windows. Providers retain their own execution history. | Give a task an identity independent of the provider, chat, device and worker. |
| What changed? | Scope affects the answer. Tracked edits and Git differences can disagree. | Compare actual files against a saved start state. Keep attribution separate. |
| What can run? | Tool policy, workspace trust and client capabilities affect each request. | Show the effective authority, cost ceiling and isolation per root before dispatch. |
| Which attempt wins? | A judge can recommend one of several attempts. | Test each exact candidate under the same contract. Show missing evidence. |
| What can resume? | State recovery, provider history and client tools have distinct lifetimes. | Show which effects completed, which remain uncertain and which actions need a new grant. |
| What can land? | The user reviews a scope and selects an integration action. | Require a receipt for the exact combined change against the current destination. |

## Observable Behavior

This section describes the upstream baseline. The subsequent sections define the proposed Sharbh behavior.

### Entry and layout

The editor supports chat beside code and inline edits. The Agents window adds a work area across projects. A title bar action, command palette action or CLI launch can open it. The CLI accepts the agents option and retains an older sessions alias.

The left side lists work. The center holds a composer or one or more chats. The right side can show changes, checks, files or a browser. The user can hide the detail pane and editor independently. The terminal panel can stay out of view. Chat windows and separate canvases add destinations outside the main grid.

A visible chat need not have focus. One chat owns the current interaction. The layout can remember editors, panel selection and pane visibility at different scopes. An asynchronous open can lose its place to a later navigation request. A restored tab must retain the correct owner even if the user switches tasks during load.

A phone shows one active conversation. Drawers and full-screen views replace persistent columns. Back closes the top layer first. A narrow viewport can preserve the wider split layout for later use. This behavior does not imply a native phone application.

### Discovery, attention and draft state

The list can group work by repository, workspace, environment or date. Archive status takes precedence over a pin. A pin can override visible group placement without loss of membership. Hidden sessions can still own a worktree.

Inbox mode has separate order and triage rules. A read does not acknowledge an item. A hold survives new activity. A snooze can expire on time or activity. Neither action stops a worker. A comparison group inherits the most urgent participant state.

The user selects a location, workspace, isolation mode, agent, model, effort and permissions where available. The composer can hold attachments and references. A draft can exist before the host commits a session. The first send waits for the relevant configuration. A provider can prepare resources early. A cancelled draft and an empty history from a failed load require different treatment.

### Session identity and provider boundaries

The window separates provider discovery, model operations and presentation. A provider can offer a new destination or only serve existing work. The selected provider resolves the execution options. A connection can disappear while its catalogue remains visible. Cached rows give fast access to prior work. Live state can supersede them.

A session can contain several chats. A chat can have a different effective folder from its peers. A side conversation can link back to a source without all its context. A move can change the parent while the underlying conversation persists. A subagent has its own tool history and need not appear as another top-level session.

The local host supports distinct agent backends such as Copilot, Claude and Codex. A remote provider represents an execution host. The Copilot Chat provider in this window covers the separate cloud path. A cloud dispatch acknowledgement alone cannot identify a completed run. Feature support varies by backend and negotiated capability.

### The host and its clients

The desktop can connect to a separate local process through a private message channel. Other local clients can discover an authenticated socket or pipe. Remote connections can use SSH, tunnels and container environments. A host can outlive the window that issued a task. A host restart requires a different recovery path from a client reconnect.

The Agent Host Protocol exposes state. A client negotiates compatibility and subscribes to selected resources. A list summary can exist without an open transcript. Changes, chat history and annotations can load separately. The host orders updates. A client can show a tentative change and reconcile it after acceptance or rejection.

A late subscriber receives a baseline. Updates that arrive during load must survive if they follow that baseline. A short disconnect permits replay. The inspected server retains a finite replay buffer of 1,000 actions. A large gap requires new snapshots. Some views also need fresh history pages. A notification alone cannot reconstruct state.

The host separates central metadata, chat history, provider state and local presentation caches. It can release idle state under pressure and load it again. Active work and pending input constrain release. A compatibility period for prior disk formats adds extra identity and migration rules.

### Tools, control and output

A turn can emit text, progress, file edits, usage, questions, tool requests and child work. A queued message waits for the active turn. A correction can redirect the agent at a tool boundary. Stop can interrupt a request. No conversation action alone proves that a command left no effects.

Some tools run on the host. Others need a particular client. A second client can answer a tool confirmation in a supported session. Some trust requests belong to the original connection. A client tool can wait for its owner to reconnect and then time out. Another client with the same tool name does not prove that the first call had no effect.

Policy distinguishes reads, edits, shell commands, URLs and MCP tools. Rules can require confirmation even when a default would allow a call. Session grants can affect peer chats. The customization interface distinguishes who supplied an item from the scope where it applies. Tools, agents, skills and instructions can differ across hosts.

Terminal and browser resources retain owners across focus changes. A background page can wait until the user opens its session. A development server can expose a port through the host. Review comments, annotations, plans, canvases, diagnostic logs and voice input extend the conversation. They require different retention and disclosure policies.

### File review and integration

Branch, uncommitted, session and last-turn views answer different questions. A protocol test models an edit outside the file tool. The branch diff includes it. The session diff omits it. A folder summary can therefore omit a terminal edit. A worktree summary can include a commit that predates the session. Both results follow the selected scope.

The host can capture a turn baseline for each repository. A change in a multi-root workspace can require separate repository actions. A file review marker can refer to content the user already saw. The user can send feedback, inspect checks, apply changes or use a pull request where available.

Archive, recovery and deletion have separate effects. Cleanup tracks shared owners and can defer removal. Explicit force can override use checks in some cases. A visible list alone cannot prove a checkout has no owners.

### Comparisons and automation

The comparison feature can launch attempts in separate worktrees. It supports a judge and optional synthesis. The recommendation is advisory. An unsuccessful launch need not destroy other attempts. A comparison records model choices and attachment references. A referenced file can change after launch. Two attempts can therefore read different content.

The host owns local schedules and run history. The browser does not act as the clock. A scheduled request can target an existing conversation. A separate run can allocate its own session. A host can record an allocation before creation and link the run before dispatch. Restart and missed deadlines require explicit policies. Cloud history and local history have separate authorities.

### Evidence map for review

| Area | Evidence in the inspected revision | Conclusion limit |
| --- | --- | --- |
| Sessions | Architecture, list, desktop, layout controller and mobile contracts. Terminal, browser and phone tests. | Layout modes and feature gates vary. |
| Providers | Local, remote and cloud provider contracts. Draft lifecycle and workspace conversion rules. | A registered provider need not be ready. |
| Host | Local endpoint and startup documents. Protocol handler, subscription logic and state store. | An ordered update need not persist across a process loss. |
| Control | Multi-client, permission, lifecycle and turn protocol tests. | Tests describe expected outcomes for their fixtures. |
| Review | Session diff integration tests, checkpoint tests, review references and worktree cleanup tests. | File attribution is scope dependent. |
| Comparison | Comparison lifecycle rules and layout tests. | Model judgment cannot prove correctness. |
| Automation | Schedule contract and restart tests with simulated time. | Hosted execution was outside this study. |

## Inputs and Outputs

### Proposed Sharbh experience

Start with a task, a goal, a location and acceptance checks. Show the resolved root, base, execution host, write scope, model and budget. Offer safe defaults. Expand details only for an exception or a user request.

Give each task a persistent header. It shows the owner, location, current step, elapsed time, cost and next decision. Show unknown cost when the provider lacks a price. A change of focus cannot retarget an open action.

| View | Primary question | User action and result |
| --- | --- | --- |
| Inbox | What needs me now? | Select a blocked task. Show the exact question, risk, deadline and affected files. |
| Task | What did I ask for? | Inspect the goal, constraints, dependencies, input versions and checks. Amend the goal as a new revision. |
| Timeline | What happened? | Expand a step to see a tool, its owner, its result and the files it affected. |
| Workspace | Where did it happen? | Open a file, terminal, preview or port at the original root. Display the effective sandbox separately. |
| Review | What will change? | Select a root and compare the start state, current files and proposed destination. Explain unattributed differences. |
| Decisions | What needs authority? | Grant one bounded action, deny it or narrow the scope. Display who resolved it on every client. |
| Attempts | Which result passes? | Compare checks, changed scope, time and cost. Preserve failed attempts and missing evidence. |
| Recovery | What can I undo? | Preview a three-way restore. Preserve later edits and show conflicts before a write. |

Sort urgent decisions ahead of routine progress. Group repeated observations under their cause. Keep a blocked child visible from its parent. Provide separate actions to read, defer, pause, cancel, archive and remove. Never infer acknowledgement from focus.

### A concrete first journey

1. Open a project subfolder from the CLI. Resolve its repository and inspect local edits.
2. Start a task with a check for a parser fix. Capture the exact input and create an isolated writable tree.
3. Edit one file with a tool. Let a terminal generator create a second file.
4. Disconnect the desktop during a request for network access. Open the same task in the TUI.
5. Deny the request. Verify that the worker receives one decision and that both clients show it.
6. Restart the daemon. Reopen the task without a model call. Show both files and their evidence.
7. Change a destination file outside the task. Select the earlier candidate for integration.
8. Block the stale candidate. Rebuild the proposed result against the new destination and show the changed region.
9. Run the check again. Present its receipt and the exact candidate for human review.
10. Restore the task in a separate preview. Verify that the prior local edits remain intact.

### Pure Rust ownership

Use the existing Sharbh crate boundaries as design targets. Verify the current implementation in a fresh Room B session. Keep one long-lived coordinator. Load expensive workers on demand. Add no rival runtime or new crate for the first slice.

```mermaid
flowchart TD
    Clients["CLI, TUI, desktop and companion views"] --> View["srx-kit projects task state"]
    View --> Protocol["srx-proto carries commands and cursors"]
    Protocol --> Daemon["srxd checks the caller and routes commands"]
    Daemon --> Kernel["srx-kernel owns task transitions and leases"]
    Kernel --> Store["srx-store records intent and outcomes"]
    Kernel --> Guard["srx-policy and srx-sandbox limit each attempt"]
    Guard --> Agent["srx-agent executes bounded work"]
    Agent --> Tools["srx-llm, srx-mcp and srx-pty"]
    Agent --> Files["srx-vcs tracks actual changes and restore points"]
    Files --> Verify["srx-verify checks the exact candidate"]
    Verify --> Kernel
    Store --> Protocol
```

| Boundary | Proposed responsibility | Exclusion |
| --- | --- | --- |
| srxd and srx-kernel | Admit commands, enforce expected revisions, assign a lease, track dependencies and dispatch durable work. | No dependency on a particular renderer or agent SDK. |
| srx-store | Persist task revisions, effect intents, decisions, outcomes and an outbox. Keep large artifacts behind restricted references. | No independent mutable task copy for each surface. |
| srx-proto and srx-kit | Supply typed Rust commands, bounded pages, projections, accessible labels and shared action rules. | The client cannot assert success or mint authority. |
| srx-agent and srx-llm | Run the first-party loop. Report model capabilities, usage, limits and continuation support. | A transcript cannot substitute for provider state. |
| srx-policy and srx-sandbox | Check principal, scope, paths, tool identity, network and expiry. Enforce the result at execution. | An instruction file cannot expand a grant. |
| srx-mcp and srx-pty | Mediate tools and terminals. Label the execution host and retain the result of each invocation. | A tool description does not confer permission. |
| srx-vcs and srx-verify | Reconcile actual files, construct candidates, check exact contents and record results. | A successful turn cannot authorize publication. |
| srx-editor, srx-ui, srx-tui and srx | Render the same decisions through code lenses, panes, keyboard actions and structured output. | No client-specific task scheduler. |
| srx-web, srx-mobile, srx-pair and srx-remote | Send bounded views to authorized devices. Recheck grants after reconnect. | No implicit remote control from device presence. |

Keep the native protocol independent of provider conventions. Use ACP only at an optional agent boundary. Use MCP for tool access. Treat the Agent Host Protocol as a public reference for interoperability. Add an adapter only for a demonstrated external need. No Electron, Node, extension host or external agent must start for the local path.

### Task state and recovery

A task owns the user goal and acceptance criteria. A revision fixes their values. An attempt owns its input snapshot, sandbox, worker lease and output. A conversation is a view of collaboration on a task. A turn groups work under one user request. One turn can produce several effects. A child receives a smaller or equal scope and an explicit budget.

Keep execution state separate from attention, connectivity, layout and retention. A task can require a decision while another child runs. A stale screen shows its last confirmed revision and cannot approve an obsolete request.

```mermaid
flowchart LR
    Draft["Draft"] --> Ready["Admitted"]
    Ready --> Run["Active attempt"]
    Run --> Need["Decision required"]
    Need --> Run
    Run --> Lost["Outcome unknown"]
    Lost --> Reconcile["Inspect effect evidence"]
    Reconcile --> Review["Candidate review"]
    Reconcile --> Need
    Run --> Review
    Review --> Check["Check exact destination candidate"]
    Check --> Human["Human decision"]
    Human --> Done["Integrated"]
    Human --> Review
    Check --> Review
```

A failed check returns the candidate to review. A changed base invalidates the result. A cancellation stops new dispatch. Record outstanding effects until the host can establish an outcome. A task can close without integration.

1. Accept a command only for the expected task revision and an authorized caller. Associate a retry with the original request.
2. Commit the transition and dispatch intent together in the kernel store. Use an outbox across separate stores.
3. Recheck the worker lease and grant at dispatch. Fence the old worker after lease loss.
4. Append the result once for that invocation. Reject a late result as current authority and retain its diagnostic record.
5. After a crash, inspect outstanding intents. Query a downstream receipt when possible. Stop on an uncertain external effect.
6. Publish only confirmed facts to the durable stream. Batch transient text and progress separately. Keep terminal bytes out of the task ledger.
7. Reconnect with a host generation and cursor. Refresh the authorized snapshot after a gap or generation change. Drop duplicate updates.
8. Apply new events after the snapshot watermark. Retain pending local edits separately. Reconcile a rejected command without a second dispatch.

An external side effect cannot have a universal exactly-once guarantee. Prefer a recipient that accepts a stable request identity. Otherwise require reconciliation or a human decision. A new model can receive authorized context, but it starts a new attempt.

### Complete review and restore

Capture each root before the first write. Record the base revision, index state, local modifications, relevant untracked files, modes and absent paths. Use a separate writable tree for concurrent tasks. If a root lacks a commit, offer a bounded private copy or a verified restore point. Refuse writes if neither option protects the requested scope.

Give the user four distinct comparisons.

| Comparison | Baseline and result | Decision |
| --- | --- | --- |
| Turn | Files before and after one turn | Inspect the latest step. |
| Task | Captured start and current files for every root | Detect the full effect, regardless of tool. |
| Attribution | Tool receipts and observed filesystem differences | Label each path as attributed, external or unknown. |
| Integration | Current destination and proposed combined tree | Review the exact candidate that checks will test. |

Use file notifications to refresh the preview. Reconcile the complete allowed scope at review time even after a watcher gap. Include deletions, renames, binary files, permissions and new files. Report inaccessible paths and excluded roots. Never mark an incomplete scan clean. Keep ignored secrets out of previews and receipts. Refuse an unprotected write outside the captured set.

For a restore, compare the pre-image, task output and current content. Restore only where the current value still matches the task output. Preserve later user edits and show overlaps. A restore cannot refund cost, undo a remote request or erase audit history.

Bind review marks to content. Bind each check to the candidate, destination base, test inputs, command, environment and policy revision. Recheck the destination immediately before integration. Invalidate stale evidence after a partial selection, synthesis or rebase. Test the combined result even when every child passed alone.

For multiple repositories, prepare one candidate per root. Show the integration order and partial outcomes. Do not promise an atomic update across independent remotes. Stop at the first failure and retain the remaining candidates.

### Comparison and automation

Freeze the goal, base, selected attachment bytes, tool versions, limits and acceptance checks before a comparison. Exclude secrets. If a reference must stay live, label the run non-reproducible. Track all attempts separately. Let a judge explain trade-offs after the checks. A judge cannot grant permission or override a failed check. Treat synthesis as a new candidate.

Give a schedule an owner, target, policy revision, time zone, missed-run rule, overlap rule and maximum cost. Record one occurrence before dispatch. Check the grant again at run time. Make skip the default after downtime. Never transfer a local schedule to another host without a user decision. Keep historical results after the user disables a schedule.

## Edge Cases

| Event | Required behavior |
| --- | --- |
| A provider returns after a draft was abandoned | Release only resources that still belong to the unused draft. Preserve existing sessions with empty history. |
| A client loses the original terminal | Mark the tool unavailable. Do not redirect input to another terminal with the same label. |
| Two devices answer one request | Accept the first valid decision for that revision. Return the recorded outcome to both clients. |
| A child needs more access | Show the resource and reason. Require a new decision from an authorized principal. |
| A worktree cannot start | Explain the failure before the first write. Offer read-only work or protected recovery. |
| A worker loses its lease during a write | Fence later effects. Inspect current files before another attempt starts. |
| A retry follows a lost response | Reuse the recorded request. If an external outcome remains unknown, block automatic repetition. |
| A session moves to another repository | Preserve the previous root and its changes. Recompute trust, tools, grants and checks. |
| A remote task is offline | Show cached status with its age. Queue no privileged action against stale state. |
| A provider omits token usage | Mark cost unknown. Apply a hard local time or request limit before further work. |
| Storage fills before the first edit | Stop before dispatch. Retain existing recovery material. |
| History compaction removes old events | Retain the pending decision, candidate, restore point and required evidence. Supply a fresh view to old clients. |
| A user archives the last visible owner | Check hidden owners, active processes, untracked files and recovery records before cleanup. |

### Surface coverage

| Surface | VS Code evidence or limit | Sharbh target |
| --- | --- | --- |
| CLI | Launch into an agent workspace. External local clients can connect to the host. | Start, inspect, answer, resume, check and restore with stable machine output. |
| TUI | No standalone terminal equivalent of the full grid established in this scope. | Keyboard inbox, task timeline, tool decisions and paged diffs. |
| Desktop GUI | Multi-session grid, terminal, browser, changes and checks. | Show the candidate and unresolved decisions beside the selected task. |
| IDE | Inline edits, chat and handoff to the Agents window. | Link a file region to an attempt, review decision and check. |
| Web | Remote host connections and browser views. | Resume through a scoped device grant. Bound memory and redact sensitive artifacts. |
| Mobile | Phone web layout, navigation and notifications. | Show the exact effect and principal. Require step-up for sensitive actions. |
| Tablet | Viewport adaptation. A dedicated tablet contract was outside the evidence. | Show the decision and diff side by side. Preserve navigation on rotation. |
| TV | No dedicated TV flow established. | Redacted read-only progress. Send decisions to a paired private device. |

A community wrapper can present a different interface through the local endpoint. This review did not certify a third-party wrapper. Treat each wrapper as a separate client with explicit authority.

### STRIDE Threat Model

| Threat | Example | Control and evidence |
| --- | --- | --- |
| Spoofing | A replacement client claims a pending tool. | Bind the owner and invocation to an authenticated principal. Test disconnect and replacement. |
| Tampering | A repository changes its tool after approval. | Bind the grant to the resolved tool and arguments. Invalidate it on change. |
| Repudiation | Two clients disagree about a decision. | Record caller, revision, decision and result. Replay the confirmed record. |
| Information disclosure | A preview or log exposes a credential. | Redact before storage and delivery. Test every export with synthetic markers. |
| Denial of service | A worker emits unlimited terminal output. | Limit memory and disk per stream. Reserve capacity for stop and approval events. |
| Elevation of privilege | A child or schedule inherits a broader grant. | Intersect scopes at admission and execution. Reject escalation. |

### Failure-Mode and Effects Analysis (FMEA)

| Failure | Severity and effect | Detection and response |
| --- | --- | --- |
| Missing baseline | Critical. The user can lose local work. | Require a verified pre-image before dispatch. |
| Ambiguous external result | Critical. A second call can repeat the effect. | Hold the attempt until reconciliation. |
| Stale destination | High. Checks no longer cover the change. | Compare revisions at publication. Rebuild and retest. |
| Incomplete attribution | High. A generated file escapes review. | Compare the complete scope and surface unknown paths. |
| Lost tool client | High. The task can wait without explanation. | Expire the wait and name the missing owner. |
| Excess history | Medium. A client stalls on resume. | Load summaries first. Page detail and test memory under pressure. |

## Invariants

* One authority commits task state. Every client can reconstruct its authorized view.
* A session, chat, tab, worker, attempt and filesystem root have distinct identities.
* The owner of a visible pane cannot confer permission through focus.
* A worktree separates edits. A sandbox limits access. A restore point protects prior content.
* A retry cannot authorize a duplicate effect. Unknown results remain visible.
* A test result belongs to a specific candidate. A model verdict cannot replace it.
* A successful restore retains later edits, spent budget and audit history.
* A closed view cannot cancel work or delete recovery data.

### Delivery order

| Stage | Deliverable | Exit test |
| --- | --- | --- |
| 1. Local continuity | One task, two clients, one bounded worker, durable approvals and an offline replay fixture. | Disconnect during approval. Restart after dispatch. See one outcome or an explicit unknown. |
| 2. File safety | Per-root snapshots, full reconciliation, selective review and restore. | Detect a terminal edit and a new file. Preserve concurrent user edits through restore. |
| 3. Parallel work | Dependency graph, isolated attempts, resource limits and a single integration queue. | Two green children conflict together. Block integration until the combined candidate passes. |
| 4. Desktop and remote | Shared projections, editor links, remote resume and narrow layouts. | Switch clients during a task. Confirm identical authorized state and zero cross-task actions. |
| 5. Comparison and schedules | Fixed inputs, independent checks, advisory judge and durable occurrences. | Change an attachment during launch. Restart across a deadline. Detect drift and prevent duplicate work. |

### Measurement plan

These are proposed gates, not observed results. Run a deterministic local fixture before any live model comparison. Use the same repository, edit sequence, host, warm state and provider settings. Record versions and raw samples. Compare identical work where both products support it. Report unsupported paths separately.

| Workload | Proposed gate | Measurement |
| --- | --- | --- |
| Idle coordinator | Less than 50 MiB RSS for srxd. No active model worker. | Sample after 90 seconds. Report the complete process tree separately for both products. |
| Local interaction | p95 below 100 ms from input to confirmed task row. | Use 30 warm runs with 100 catalogue entries. Exclude model latency and report cold startup separately. |
| Reconnect | p95 below one second to a consistent local decision view. | Interrupt the stream at 30 positions. Test short replay and a forced full refresh separately. |
| Parallel work | Zero crossed roots, duplicate effects or lost decisions. | Repeat the same trace at 1, 10 and 100 tasks. Record queue delay and peak memory. |
| Recovery | Zero overwritten user edits and zero false clean reports. | Inject a stop before and after each durable boundary. Compare path sets and file contents. |
| Human review | Fewer missed files and lower median time to a correct decision. | Counterbalance the tool order. Record task accuracy, time, prompts and interventions per accepted candidate. |

Use a pure Rust fixture with a fake clock, deterministic provider, two clients and a disposable filesystem. Run the state traces against the reducer first. Repeat the critical traces across a real daemon restart. Compare final state, external invocation count, decision records and file contents. The companion YAML defines outcomes. It does not run tests.

### SWOT Analysis

VS Code has integrated navigation, provider choice and mature host recovery. Its many scopes can complicate a review. Sharbh can make complete change evidence available on each surface. Provider drift and the cost of native client parity remain risks.

### Competitive Positioning and TCO

Measure cost per accepted change. Include provider fees, repeated attempts, storage, CPU time, human review and recovery. Track idle cost separately from active work. A lower daemon footprint alone does not prove lower total cost.

### Jobs-to-be-Done, Personas, and Switching Costs

A developer wants to resume safely after interruption. A reviewer wants the exact candidate and failed checks. A maintainer needs concurrent work without repeated effects. Preserve existing Git repositories, commands and test workflows. Offer a read-only first run. A move between providers must disclose unavailable context.

### Go-to-Market (GTM) Strategy

Start with maintainers who already use terminal agents and Git worktrees. Demonstrate the interrupted task with an untracked file and a stale destination. Publish comparable receipts before any performance claim. Expand to teams after independent reviewers can reproduce the recovery result.
