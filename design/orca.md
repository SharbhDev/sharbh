# Sharbh Clean-Room Orca Surface and Workflow Parity

* **Author:** Sarvex ☠ Jatasra (`@sarvex`)
* **Version:** `0.0.1`
* **Status:** Active (Wave 0 In Progress)
* **Date:** 2027-01-02
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Desktop Workbench](./workbench.md) | [Minimal Interface](./minimal.md) | [Minimal Canvas](./canvas.md) | [View Routing](./view.md) | [Settings](./settings.md) | [Bots](./bots.md) | [Spaces](./spaces.md) | [OpenCode Surfaces](./opencode.md) | [Multica Parity](./multica.md) | [Convergence Architecture](./convergence.md) | [Labs Isolation](./labs.md) | [Feature Freeze](../features/freeze.md) | [Journeys Catalog](../journeys/README.md) | [Orca Dossier](../dossiers/orca/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary and Local Domain Vocabulary (`TN`)

This table sets one meaning for each term across all six Sharbh surfaces.

| Term (`TN`) | Symbol or Owner | Definition |
| :--- | :--- | :--- |
| **Workspace** | `primary_workspace_root` | Repository root directory or plain project folder. |
| **Worktree** | `WorktreeRecord` | Isolated Git checkout bound to a Workspace. |
| **Space** | `Space*` (`ADR-0036`) | Scoped team or project context with its own window or route. |
| **Terminal** | `srx-pty` | Raw PTY shell session. Never call a PTY a `Session`. |
| **Session** | `ChatSessionRecord` | Durable agent conversation thread. Unifies `THREADS` and `SESSIONS`. |
| **Issue** | External tracker item | GitHub, Linear, or Jira work item synced by an opt-in worker. |
| **Task** | `TaskRecord` / `dag_nodes` | Local orchestration node, build command, or verification run. |
| **Plan** | `PlanDagLayout` | Ordered DAG of Tasks with explicit dependencies and gates. |
| **App Rail** | `TopLevelView` host | Single primary left navigation strip in `Workbench` and `ThreadFirst`. |
| **Right Sidebar** | `ToolId` drawer host | On-demand inspector drawer with at most six default visible tabs. |
| **DesktopAppHub** | `gpui::Global` | Process-global GPUI hub that owns one daemon socket and event bus. |
| **SurfaceNode IR** | `srx-kit` projection | Pure-Rust semantic UI tree projected onto all six surfaces. |
| **AirgapLocal** | `EgressTier` | Default offline posture that permits loopback traffic only. |
| **TrustRank 0** | `UntrustedExternal` | Taint rank for external webhooks, issues, and bot messages. |
| **Dormant0Hz** | `srx-ui` / `srxd` rule | Zero background polling when a tab is closed or occluded. |
| **HostRouteFrame** | `srx-mobile` envelope | Single multiplexed envelope on frozen `SRX_MOBILE_ABI_VERSION = 1`. |
| **SRX-YAML-1** | `tools/srx-xtask/src/journeys/yaml.rs` | Zero-dependency strict YAML subset parsed by `cargo xtask`. |

User-facing labels, CLI help, and error text must omit competitor and internal names. Remove `OpenCode`, `LOGSEQ`, `T3`, `CoW`, `Ckpt`, `L3`, and `L4` from visible copy.

---

## Overview

This draft defines clean-room `Apache-2.0` parity between Sharbh and Orca observable workflows. Sharbh copies zero code, prompts, templates, or schemas from external repositories. Note that [dossiers/orca/README.md](../dossiers/orca/README.md) contains stale `"MIT core"` prose. Sharbh core code stays `Apache-2.0` per [AGENTS.md](../AGENTS.md) Section 1.

All work stays inside the current `46`-crate workspace enforced by `tools/srx-xtask/src/arch.rs` (`L0=11`, `L1=10`, `L2=9`, `L3=6`, `L4=10`). The workspace adds zero net-new crates. Strategic frameworks (`SWOT`, `STRIDE`, `TCO`, `JTBD`, `FMEA`, `GTM`) stay in [dossiers/orca/README.md](../dossiers/orca/README.md).

```mermaid
flowchart LR
    Catalog["Static .rodata Capability Registry"] --> State["srxd State and IPC (under 50 MiB RSS)"]
    State --> Ir["srx-kit SurfaceNode IR and CommandRegistry"]
    Ir --> Desktop["Desktop GPUI (DesktopAppHub)"]
    Ir --> Cli["CLI and TUI"]
    Ir --> Web["Web SSR (0 B JS) and Mobile (ABI v1)"]
    State --> Edges["Lazy Zero-Secret Edge Workers (srx-proxy)"]
```

---

## Single-Authority Shell Reconciliation

[workbench.md](./workbench.md) remains the sole desktop shell authority. This draft aligns Orca workflows with [view.md](./view.md), [minimal.md](./minimal.md), and [canvas.md](./canvas.md) without flat chrome sprawl.

* **One left rail at a time:** The App Rail replaces `ActivityBarView` in `Workbench` and `ThreadFirst`. Optional `IDE` mode swaps the rail through one explicit toggle. One left-edge auto-hide state machine removes the `8 px` hot-zone collision. Fold `MainStageOverlay` and `outliner.active` into `SrxRefUri` and `Cmd+K` / `Cmd+Shift+P`.
* **Signal-driven materialization:** Under `AirgapLocal`, the resting shell shows only active core destinations under `ChromePosture::Canvas`. Secondary views appear when a live signal or user grant exists. A `"Pin All / Full Rail"` preset serves users who want every rail button visible.
* **Right Sidebar (`<= 6` visible default tabs):** Pin `Zone-0` `Cedar` `Approvals` above overflow. Unify Sharbh's `11` inspector tabs and Orca's `13` static tabs into six orthogonal jobs:
  1. `Review and Approvals` (diff, hash-anchored comments, PR checks, `Approvals`).
  2. `Files and Search` (file tree and project search).
  3. `Runs and Tasks` (agents, local checks, automations, and bot items or runs).
  4. `Vault and Notes` (session history search, notebooks, and outliner notes).
  5. `Ports and Preview` (local ports, lazy browser, and media preview).
  6. `Plugins` (retained declarative `UiSlotTree` `plugin:<id>` panels).
  Hide `bot-*`, `pr-checks`, `browser`, `emulator`, and `plugin:<id>` tabs until their worker or grant is active.
* **Multi-window GPUI (`DesktopAppHub`):** Extract one process-global `DesktopAppHub` (`gpui::Global`) before any second window opens. It owns one `DaemonWorker`, one multiplexed push stream, and one `HotExitCoordinator` keyed by `(window_id, buffer_path)`. Keep `workbench-layout.v2.json` unchanged on disk. Store additive window and space geometry in `srx-kernel.db` (`KERNEL_V28+`). Enforce `Zone-0` `SafetyCapsule` non-occlusion across every popout and floating overlay. Space and popout windows omit the global App Rail and show a parent-context breadcrumb.
* **Locked timing decision:** Amend [workbench.md](./workbench.md) and deliver `DesktopAppHub` multi-window popouts, Spaces, and floating overlays in Wave 4 while preserving `ChromePosture::Canvas` at rest and `Zone-0` non-occlusion.

---

## Complete Orca Surface and Workflow Inventory

This table summarizes audited Orca capabilities as clean-room behavioral rows. It references zero external source paths and copies zero schemas.

| Domain | Audited Scale | Sharbh Disposition | Owner / Target |
| :--- | :--- | :--- | :--- |
| **Top-Level Views** | `10` rail views (`terminal`, `activity`, `tasks`, `automations`, `artifacts`, `skills`, `plugins`, `mobile`, `space`, `settings`) | Reuse shell and add missing views (`activity`, `automations`, `artifacts`, `skills`, `space`, `mobile`, `tasks`) | `srx-kit`, `srx-ui`, `srx-web` |
| **Right-Sidebar Tabs** | `13` static (`explorer`, `search`, `vault`, `workspaces`, `pr-checks`, `source-control`, `checks`, `ports`, `bot-activity`, `bot-automations`, `bot-connectors`, `bot-chats`, `bot-people`) + `plugin:<id>` | Consolidate into `6` default jobs plus lazy retained `UiSlotTree` `plugin:<id>` | `srx-ui/src/gpui/inspector.rs` |
| **Window Modes** | `4` modes (`main`, `popout`, `space`, `floating`) | `DesktopAppHub` (Wave 4 or post-`0D` per user decision); exclude `pet-window` | `srx-ui/src/gpui/window.rs` |
| **Live Runtime Panes** | `browser`, `emulator`, `computer` | Opt-in lazy edge workers under `AirgapLocal` deny-by-default with `60 s` idle reap | `srx-webview`, `srx-remote`, `srx-computer` |
| **Status Bar** | `18` configurable segments plus plugin items | Native `srx-agent`/`ACP`, `ssh`, `resource-usage`, `ports`, `git-blame`, `caffeinate`, `cleanup`, `plugin` | `srx-ui` status strip |
| **Workflow Modals** | `~20` core dialogs | Cleanup, delete worktree, branch review, base fallback, jump, close guards, `.srx/` trust, plugin trust, SSH passphrase, setup | `srx-ui` overlays |
| **Settings** | `23` pages, `5` groups, `~40` sub-areas | Fold portable knobs into `16` `.srx/config.toml` categories with search, `trust_scope`, and `egress_req`; refuse `~70%` Electron/wrapper/cookie knobs | [settings.md](./settings.md), `srx import orca` |
| **CLI Commands** | `102` flat aliases, `57` specs, `29` help groups | Reuse `~85` `srx` commands; add `cleanup`, `worktree ps/show/current/set/activate`, `ports`, `artifacts`, `window`, `host`/`vm`, `emulator`, `webhooks`, `search` | `crates/srx/src/domains/` |
| **SaaS Office / Chat CLIs** | `15+` (`slack`, `discord`, `lark`, `telegram`, `teams`, `google*`, `jira`, `linear`) | Collapse into `MCP` servers and `srx-bots` connector profiles; do not build bespoke Rust CLIs | [bots.md](./bots.md), `srx-mcp` |
| **Mobile Routes** | `25` native + `12` web settings + `~18` per-host routes | Keep frozen 8-symbol `SRX_MOBILE_ABI_VERSION = 1`; multiplex per-host routes via `HostRouteFrame` | `srx-mobile`, `app/{apple,android}` |
| **Agent Runtimes** | `30+` external CLI adapters | Native `srx-agent` + `srx-llm`, `ACP` v1/v2 + `MCP 2025-11-25`, and declarative `srx-pty` launch profiles | `srx-agent`, `srx-pty` |
| **Excluded Novelties** | `pet-window`, `star-nag`, `Composio` | Refused anti-features verified absent by `cargo xtask` denylist | CI negative invariant |

### Tiered Six-Surface Contract

| Surface | Role and Degradation Rule |
| :--- | :--- |
| **Desktop GPUI** | Full interactive workbench, App Rail, consolidated Right Sidebar, lazy edge panes, and optional popouts. |
| **CLI (`srx`)** | Full scriptable control over core nouns (`--json` schemas) and opt-in worker namespaces. |
| **TUI (`srx-tui`)** | Keyboard-first parity across core sessions, worktrees, diffs, tasks, checks, ports, and settings search. |
| **Web (`srx-web`)** | Literal `0 B JS` SSR with chunked streaming HTML, PRG forms, and native `<dialog>` overlays. |
| **Mobile (`srx-mobile`)** | Encrypted supervision, approvals, steering, diff review, and cursor-paginated `HostRouteFrame` routes. |
| **TV (`--kiosk-tv`)** | Strictly read-only wallboard KPIs (`INV-SURF-10`) with zero mutation routes and zero secret leakage. |

---

## Multi-Lens Goldfish Analysis and TRIZ Resolutions

Seven parallel Goldfish reviewers audited the hypothesis. They found four structural contradictions and resolved them with concrete transforms.

### TRIZ Contradiction Resolutions

| Contradiction | Conflict | Inventive Transform |
| :--- | :--- | :--- |
| **A: Surface Breadth vs. RSS and Crate Budget** | Full catalog parity vs. `< 50 MiB` `srxd` RSS, `46` crates, and quiet canvas | Static `.rodata` descriptors (`ViewDescriptor`, `PanelDescriptor`, `SettingSchema`, `CommandSpec`) plus one generic settings engine, lazy idle-reaped edge workers, and signal-driven disclosure. |
| **B: Six Surfaces vs. Maintenance and `0 B JS`** | Native multi-window parity across six surfaces vs. single-maintainer velocity | Extract headless `SurfaceNode` IR and single `CommandRegistry` into `srx-kit`; store `ViewportAttachment` in `srxd`; render Web via streaming HTML5 and PRG forms (`0 B JS`). |
| **C: Parity Proofs vs. Clean-Room Offline CI** | Machine-checked parity vs. Room A/B isolation and offline CI without external checkouts | One-way Room A to Room B behavioral ledger hygiene gate plus offline `cargo xtask parity check` against source/test anchors and `Refused-AntiFeature` negative invariants. |
| **D: 30+ Runtimes and Connectors vs. `AirgapLocal`** | External agents, trackers, and bots vs. pure-Rust zero-trust defaults | Three open wire contracts (`srx-agent`, `ACP`/`MCP`, declarative `srx-pty` profiles) plus host-side `srx-proxy` secret injection and `TrustRank 0` webhook/bot intake. |

### Hard Platform Constraints From Goldfish Reviews

* **Room A/B Airlock (Blocker):** External reference checkouts must reside inside `SRX_ROOM_A_DIR` outside `sharbh` and its worktrees per [labs.md](./labs.md). Remove any untracked rival directory from the repository root and run `srx-flow recast verify` before Room B implementation. Add a `cargo xtask validate` check that fails if rival checkouts appear under root.
* **Daemon Connections, Lanes, and Wire Limits (Blocker):** `crates/srxd/src/server.rs` caps total IPC connections at `MAX_CONCURRENT_CONNS = 64`. Partition connection slots by `SocketPlane` and multiplex all GPUI windows over one connection hub. `crates/srxd/src/rpc_lanes.rs` gives only `2` permits to `Git`/`Sdlc`/`Routine`/`Index` and `1` permit to `Serial`. Add a test that maps every `CMD_*` opcode explicitly in `Lane::for_kind`. `CapFlags` consumes `52` of `64` bits; negotiate new capabilities only through `EXT_TAG_CAP_EXT_V2` (`0x0009`). Paginate list, diff, and settings RPCs at `<= 48 KiB` or spill to CAS.
* **Zero-Poll `Dormant0Hz` and Quota Guards:** Drive sidebars from push events (`fsnotify`, webhook ingest, PTY exit hooks). Run zero background polls for closed or occluded tabs. Coalesce forge PR/check polls per repository with `ETag` caching (`>= 60 s` floor, backoff on `403`/`429`). Add a unified `SpendAndQuotaLedger` covering interactive chat, `srx-bots`, automations, and opaque `BYO ACP` children (`<= 2` active per session).
* **Storage Authority and Migrations (Blocker):** Freeze `srx-audit.db` at `user_version = 1`. Freeze `srx-orchestration.db` schema (add `PRAGMA user_version = 1` and a `.bak` guard if Wave 0 changes a column). Put all net-new parity tables in `srx-kernel.db` (`KERNEL_V28+`) with backup-before-migrate and `KERNEL_TABLE_PARTITIONS` registration.
* **Mobile ABI v1 and `srx-web` Bounds (Blocker):** Keep `SRX_MOBILE_ABI_VERSION = 1` and its 8 exported C symbols unchanged. Append one `HostRouteFrame` variant at the end of `MobileRequest`, `MobileResponse`, and `MobileEvent`. Lock existing discriminant indices with golden `postcard` tests. Cap `srx-web` to one multiplexed SSE stream per session.
* **Actionable Disabled / Empty-State Contract:** When `AirgapLocal` or a dormant worker blocks a surface, show three items: plain status (`Disabled in Local-Only mode`), short reason, and one concrete action (exact `srx` command or Settings link; omit actions on TV).
* **God-File Modularization:** Split `srx-web/src/server.rs`, `srxd/src/lib.rs`, `srx/src/main.rs`, `srx-relay/src/gateway.rs`, and `srx-ui/src/gpui/inspector.rs` into domain submodules inside the existing `46` crates before Wave 1+.
* **3 AM SRE Observability:** Add `srx diag worktrees|remote|connectors|ui`, `srxd_worktree_scope_fallback_total`, `RemoteBridgeHealthDto`, `ConnectorHealthRollup`, `.srxcap` stamps `(window_id, hub_epoch, last_daemon_seq, ipc_drop_count)`, and end-to-end `trace_id` propagation across `Mobile -> srx-relay -> srx-web -> srxd`.

---

## Goals vs. Non-Goals

### In-Scope Goals

* Deliver clean-room behavioral parity for Orca's core daily workflows across all six Sharbh surfaces.
* Fix all verified Wave 0 `worktree_id` isolation, crash-safety, and validation defects before Wave 1 UI work.
* Preserve `< 50 MiB` `srxd` idle RSS, `0 B JS` `srx-web`, `AirgapLocal` fail-closed defaults, `INV-SURF-02`, `INV-SURF-10`, and `SRX_MOBILE_ABI_VERSION = 1`.
* Enforce parity offline in CI with zero dependency on any external rival checkout.
* Reuse existing Sharbh primitives (`srx-kit`, `orca_cli.rs`, `srx-bots`, `srx-store`, `SRX-YAML-1` parser, `features/freeze.md`, `journeys/`).

### Out-of-Scope Non-Goals

* Adding any net-new workspace crate beyond the current `46` crates in `tools/srx-xtask/src/arch.rs`.
* Copying Orca source code, prompts, templates, internal paths, route strings, or verbatim schemas.
* Implementing `pet-window`, `star-nag`, `Composio`, or 14 rival-agent status bar usage meters.
* Building bespoke Rust CLIs for SaaS office or chat products (`slack`, `discord`, `lark`, `telegram`, `teams`, `google*`, `jira`, `linear`).
* Cloning Electron, `@xterm/xterm`, cookie-scraping, or CLI-wrapper workaround knobs in Settings.
* Weakening `AirgapLocal` or allowing untrusted repo configs to elevate permissions.

---

## Alternatives Weighed

| Alternative | Status | Technical Reason |
| :--- | :--- | :--- |
| **Strict 1:1 Electron chrome port (`10` permanent rail icons, `24+` right tabs, `40+` raw settings pages)** | Rejected | Breaks [workbench.md](./workbench.md), [minimal.md](./minimal.md), [canvas.md](./canvas.md), and `Dormant0Hz`; creates duplicate left rails and buries `Zone-0` `Approvals`. |
| **Mint new `CapFlags` bits or bump `SRX_MOBILE_ABI_VERSION` to `2`** | Rejected | Only `12` `CapFlags` bits remain (`52/64` used); breaking Mobile ABI v1 breaks `N-4` App Store/MDM clients. Use `EXT_TAG_CAP_EXT_V2` and `HostRouteFrame`. |
| **Build bespoke Rust CLI domains for 15+ SaaS apps** | Rejected | Violates [AGENTS.md](../AGENTS.md) Sections 1–2 and bloats `srx --help`; route SaaS connectors through `MCP` and `srx-bots`. |
| **Extend `features/ledger.yaml` with parity rows** | Rejected | `features/ledger.yaml` is owned by automated `srx-track` dossier scraping; hand edits create merge conflicts. |
| **Parity ledger choice: dedicated `SRX-YAML-1` `features/parity/orca.yaml` vs. extend `features/freeze.md` + `journeys/`** | Decided (`features/parity/orca.yaml`) | Dedicated `SRX-YAML-1` `features/parity/orca.yaml` plus `cargo xtask parity check|verify` enforces anchor proofs and `--base-ref` ratchets offline. |
| **Multi-window timing: Wave 4 `DesktopAppHub` popouts vs. defer past Checkpoint `0D`** | Decided (Wave 4) | Wave 4 amends [workbench.md](./workbench.md) to deliver `DesktopAppHub` popouts, Spaces, and floating overlays with `ChromePosture::Canvas` at rest and `Zone-0` non-occlusion. |

---

## Wave 0 Security Fixes and Phased Delivery Staging

### Wave 0 — Verified Worktree Execution and Validation Bugs (Hard Security Gate)

Wave 0 fixes ten verified defects across `srxd`, `srx-ui`, `srx-web`, and `srx-relay` before Wave 1 starts:

1. **`crates/srxd/src/cuj1.rs` (`resolve_session_workspace`):** Resolve `row.worktree_id` through managed worktrees instead of ignoring it; fail closed on unresolvable bound IDs and emit fallback span metrics.
2. **`crates/srxd/src/opencode.rs` (`handle_chat_session_create`):** Verify `req.worktree_id` exists in `self.orch.worktree_list()` and reject `/`, `\`, and `..`.
3. **`crates/srx-ui/src/gpui/opencode.rs` (`oc_create_and_send_prompt`):** Pass `worktree_id: self.selected_worktree.clone()` on first-prompt auto-create.
4. **`crates/srx-ui/src/gpui/opencode.rs` (`oc_fork_session`):** Pass explicit `worktree_id` paired with its matching `repo_id` when forking sessions.
5. **`crates/srx-web/src/server.rs` (`/roam/session/new`, `/roam/chat`):** Propagate and validate `worktree_id` when creating chat sessions.
6. **`crates/srx-ui/src/gpui/{daemon_bridge.rs,session.rs,gpui_app.rs}` (`prefer_main_repo`):** Persist explicit `Main Repo` choice so daemon refresh ticks never overwrite `None` back to `first_wt`.
7. **`crates/srx-ui/src/gpui/daemon_bridge.rs` (scope divergence):** Call `apply_worktree_workspace_scope` whenever fallback selects a worktree so the rail highlight matches `workspace.root`.
8. **`crates/srx-relay/src/gateway.rs` and `crates/srx-web/src/{daemon.rs,server.rs}`:** Reject whitespace, control chars, `/`, `\`, and `..` in `worktree_id` on all chat, session, diff-comment, worktree, and run endpoints.
9. **`crates/srxd/src/orchestration.rs` (create/remove atomicity):** Add crash-safe startup reconciliation between Git and SQLite and replace global `git worktree prune` during `worktree_remove` with path-scoped cleanup.
10. **`crates/srxd/src/orchestration.rs` (confinement and stale locks):** Canonicalize paths before parent checks (macOS `/var` vs `/private/var`) and check live PTY session state before `worktree-owners` blocks writes.

### Phased Waves and Exit Gates

| Wave | Scope | Hard Exit Gate |
| :--- | :--- | :--- |
| **Wave 0** | Fix all `10` worktree bugs plus `srx diag worktrees` and `Lane` hold-time counters | Red-first tests (`cargo xtask tdd verify-range`); `srxd` idle RSS under `50 MiB`. |
| **Wave 1** | Finalize parity ledger (`features/parity/orca.yaml` or `freeze.md` + `journeys/`), reserve `EXT_TAG_CAP_EXT_V2` tokens, add `Lane::for_kind` test, land `KERNEL_V28+` DDL, freeze `srx-orchestration.db` | `cargo xtask arch check --strict`; `cargo xtask wall check`; parity check green offline. |
| **Wave 2** | Extract `DesktopAppHub` (`gpui::Global`), single multiplexed socket, shared `HotExitCoordinator`, `.srxcap` window stamps, `srx diag ui` | Headless GPUI sync, crash-hotexit, and IPC-drop resync tests. |
| **Wave 3** | Build headless `srx-kit` models (`wasm32`-clean) and GPUI presenters for `10` App Rail destinations and `6` consolidated Right Sidebar jobs plus retained `plugin:<id>` `UiSlotTree` | `wasm32` check plus headless GPUI render, focus, a11y, and `Dormant0Hz` tests. |
| **Wave 4** | Grouped Settings UI with ranked search and `trust_scope`; optional multi-window popouts, Spaces, and floating overlays with `Zone-0` non-occlusion (if approved for Wave 4) | Untrusted repo ratchet (`INV-SURF-02`); `Zone-0` non-occlusion tests. |
| **Wave 5** | Modularize `crates/srx/src/domains/` for missing core CLI domains (`--json`); unify `srx-agent`, `ACP` v1/v2, and declarative `srx-pty` profiles | Clap tree snapshot test; offline ACP tests; zero bundled rival wrappers. |
| **Wave 6** | Wire `browser`, `emulator`, `computer`, remote hosts, trackers, and bots strictly as lazy edge workers under `AirgapLocal` with `60 s` idle reap plus `srx diag remote|connectors` | `0` edge workers spawned at idle; `AirgapLocal` deny tests; `cargo xtask airgap check`. |
| **Wave 7** | Append `HostRouteFrame` on `SRX_MOBILE_ABI_VERSION = 1` for per-host mobile routes; finish tiered `0 B JS` Web SSR, TUI, and read-only TV tiles | Golden `postcard` plus `N-4` compat tests; `cargo xtask journeys check`; `cargo xtask release readiness`. |

---

## Key Decisions and Staging for Next Steps

* **Resolved in Step 1:** Core clean-room parity (excluding `pet-window`, `star-nag`, `Composio`, and bundled CLI wrappers); tiered six-surface roles; unified Orca-first App Rail with optional `IDE` mode; grouped Settings with full portable knob parity; opt-in lazy workers under `AirgapLocal`; Wave 0 bug fixes first.
* **Resolved in Step 3:**
  1. **Room A eviction (Complete):** Moved untracked rival checkout to external `SRX_ROOM_A_DIR` (`/Users/sarvex/Knowledge/room-a/repos/orca`) and added the `cargo xtask validate` root-hygiene guard.
  2. **Multi-window timing (Locked):** Amend [workbench.md](./workbench.md) and deliver Wave 4 `DesktopAppHub` popouts, Spaces, and floating overlays with `ChromePosture::Canvas` at rest and `Zone-0` non-occlusion.
  3. **Parity ledger shape (Locked):** Use dedicated zero-dep `SRX-YAML-1` `features/parity/orca.yaml` plus `cargo xtask parity check|verify`.
  4. **Wave 0 start (Active):** Fix all `10` verified worktree bugs first across `srxd`, `srx-ui`, `srx-web`, and `srx-relay`.

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This Design |
| :--- | :--- | :--- | :--- |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Separates `TrustRank 0` external webhooks, issues, and bot messages from trusted control flow. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Grounds strict `Cedar` rules for `AirgapLocal` defaults, `INV-SURF-02`, and `worktree_id` approval receipts. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Grounds the `100 ms` response target for `DesktopAppHub` multiplexing and `Dormant0Hz` sidebars. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Requires BiDi and control-character scrubbing in `worktree_id` checks, `UiSlotTree` plugins, and all six surfaces. |
| [`2612.09306v1`](https://arxiv.org/abs/2612.09306v1) | `counterpoint` | [orchestration](../research/orchestration.md) | Bounds automated bots, schedules, and opaque `BYO ACP` loops with `SpendAndQuotaLedger` caps. |
