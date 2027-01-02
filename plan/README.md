# Sharbh Feature Backlog

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active Backlog (generated at merge boundary)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Plan Spec](../features/plan.md) | [Feature Freeze](../features/freeze.md) | [Release Roadmap](../design/roadmap.md)

This dashboard summarizes the Git-native Sharbh feature backlog under `plan/`.
Run `cargo xtask backlog next` to view the highest-priority ready feature.
Run `cargo xtask backlog sync` after edits to files under `plan/epics/` or `plan/tasks/`.

Each task has a Status Evidence section. `done` identifies code or tests for the stated scope. It does not certify a release.
A linked open gap prevents `done`. A task stays `todo` if the evidence is incomplete and no separate issue covers the gap.
An epic stays `blocked` if a task has an open gap.

## Summary

<!-- srx:plan:start:summary -->
* **Epics:** 21 | **Tasks:** 71 (`22` done, `0` in progress, `0` in review, `38` blocked, `7` todo, `4` backlog, `0` cancelled)
* **Next Ready Feature:** [`t-ade-continuity`](./tasks/t-ade-continuity.md) (`p0`, Persist task revisions and recover dispatch intents)
<!-- srx:plan:end:summary -->

## Epics

<!-- srx:plan:start:epics -->
| Epic | Status | Priority | Milestone | Progress | Title |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`e-ade-continuity`](./epics/e-ade-continuity.md) | `todo` | `p0` | `-` | `0/10` | Recover agent tasks and verify exact changes |
| [`e-cp0a-kernel`](./epics/e-cp0a-kernel.md) | `blocked` | `p0` | `v0.0.x` | `0/1` | Core Protocol, Policy, Sys, Kernel, and Store |
| [`e-cp0b-runtime`](./epics/e-cp0b-runtime.md) | `blocked` | `p0` | `v0.0.x` | `0/1` | 3-OS Sandbox, PTY, Daemon, and CLI |
| [`e-cp0c-selfhost`](./epics/e-cp0c-selfhost.md) | `blocked` | `p0` | `v0.0.x` | `4/8` | Self-Hosting TUI, LLM, Agent, VCS, and Lint |
| [`e-cp0d-desktop`](./epics/e-cp0d-desktop.md) | `blocked` | `p1` | `v0.2.0` | `1/2` | 3-OS Native Desktop Workbench |
| [`e-cp0e-mobile`](./epics/e-cp0e-mobile.md) | `blocked` | `p1` | `v0.3.0` | `0/1` | Mobile Companion and Self-Hosted Relay |
| [`e-cp0f-verify`](./epics/e-cp0f-verify.md) | `blocked` | `p1` | `v0.1.0` | `0/1` | v0.1.0 srx-verify GA |
| [`e-cp0g-rscode-parity`](./epics/e-cp0g-rscode-parity.md) | `blocked` | `p0` | `v0.2.0` | `2/6` | RSCode Pure-Rust IDE Parity after v0.1.0 |
| [`e-cp0h-zed-parity`](./epics/e-cp0h-zed-parity.md) | `blocked` | `p0` | `v0.2.0` | `4/11` | Zed Editor Parity after v0.1.0 |
| [`e-cp0j-t3code-parity`](./epics/e-cp0j-t3code-parity.md) | `blocked` | `p0` | `v0.2.0` | `0/2` | T3 Code Control-Plane Parity after v0.1.0 |
| [`e-def-gates`](./epics/e-def-gates.md) | `blocked` | `p1` | `v0.1.0` | `0/2` | Close Deferred Enforcement Register (DEF-004 and DEF-005) |
| [`e-v01-antigravity`](./epics/e-v01-antigravity.md) | `blocked` | `p0` | `v0.2.0` | `0/1` | Antigravity ADE, IDE, and CLI Parity after v0.1.0 |
| [`e-v01-opencode`](./epics/e-v01-opencode.md) | `blocked` | `p0` | `v0.2.0` | `1/3` | OpenCode, Desktop, and Mobile Parity after v0.1.0 |
| [`e-v02-bots-dream`](./epics/e-v02-bots-dream.md) | `done` | `p1` | `v0.2.0` | `2/2` | Self-Hosted Bots and Offline Self-Refine Dream (srx-bots, srx-dream) |
| [`e-v02-browser-design`](./epics/e-v02-browser-design.md) | `blocked` | `p1` | `v0.4.0` | `1/2` | Out-of-Process WebView and Design Mode (srx-webview, srx-design) |
| [`e-v02-platform`](./epics/e-v02-platform.md) | `blocked` | `p1` | `v0.2.0` | `2/4` | v0.2.0 Schema v2, Semantic Call Graph, Multi-Forge, and Plan UI |
| [`e-v03-collab-web`](./epics/e-v03-collab-web.md) | `blocked` | `p2` | `v0.3.0` | `1/3` | Team Collab, Schema v3, Web WASM, and TV Parity (srx-collab, srx-web) |
| [`e-v04-debug-wasm`](./epics/e-v04-debug-wasm.md) | `blocked` | `p2` | `v0.4.0` | `0/2` | DAP Debugger and WASI 0.3 WASM Plugin Host (srx-debug, srx-wasm, srx-wit) |
| [`e-v04-remote-cluster`](./epics/e-v04-remote-cluster.md) | `blocked` | `p2` | `v0.4.0` | `2/3` | Remote Hosts, Cluster Scheduler, Telemetry, and Schema v4 |
| [`e-v04-voice-computer`](./epics/e-v04-voice-computer.md) | `blocked` | `p2` | `v0.4.0` | `1/2` | Local Voice Dictation and Three-OS Computer Use (srx-voice, srx-computer) |
| [`e-v10-ga-graduation`](./epics/e-v10-ga-graduation.md) | `blocked` | `p2` | `v1.0.0` | `1/4` | v1.0.0 General Availability Freeze, Fuzz, Miri, Soak, and Release Attestations |
<!-- srx:plan:end:epics -->

## Dependency Graph

<!-- srx:plan:start:dag -->
```mermaid
flowchart TD
    n_t_ade_candidate["[TODO] Check the exact destination candidate before apply"]
    n_t_ade_comparison["[BKLG] Compare attempts with fixed inputs and independent checks"]
    n_t_ade_continuity["[TODO] Persist task revisions and recover dispatch intents"]
    n_t_ade_decisions["[TODO] Bind approvals and turn controls to the original effect"]
    n_t_ade_isolation["[TODO] Protect each root before the first write"]
    n_t_ade_parallel["[BKLG] Fence child writers and check the combined tree"]
    n_t_ade_resume["[TODO] Reconcile CLI and TUI views across a daemon restart"]
    n_t_ade_review["[TODO] Reconcile actual files and preview a selective restore"]
    n_t_ade_schedules["[BKLG] Record scheduled occurrences and recheck grants"]
    n_t_ade_surfaces["[BKLG] Resume across desktop, editor and paired devices"]
    n_t_cli_plan_sync["[DONE] Wire srx plan check Tarjan cycle validation and srx plan sync"]
    n_t_cli_report_flow["[DONE] Wire srx report CLI to ReportEngine and AuditStore outbox"]
    n_t_cp0a_foundation["[BLK] Implement Checkpoint 0A kernel, proto, policy, sys, and store"]
    n_t_cp0b_sandbox_pty["[BLK] Implement Checkpoint 0B sandbox, PTY, srxd daemon, and srx CLI"]
    n_t_crate_srx_agent["[BLK] Implement srx-agent loop, goal, btw, and compaction"]
    n_t_crate_srx_bots["[DONE] Implement srx-bots runtime, SOUL/MEMORY upkeep, HMAC webhooks, a"]
    n_t_crate_srx_cluster_telemetry["[DONE] Implement srx-cluster K8sJobTarget and local-first srx-telemetry"]
    n_t_crate_srx_collab["[BLK] Implement srx-collab loro CRDT workspaces, SSHSIG COBs, and P2P "]
    n_t_crate_srx_computer["[DONE] Implement srx-computer three-OS accessibility and verified emula"]
    n_t_crate_srx_debug["[BLK] Implement srx-debug DAP debugger, disassembly view, and probe st"]
    n_t_crate_srx_design["[DONE] Implement srx-design overlays, workspace source-map inspect, and"]
    n_t_crate_srx_dream["[DONE] Implement srx-dream offline self-refine worker with Bucket D adm"]
    n_t_crate_srx_editor["[DONE] Implement srx-editor rope buffer, diff, TokenStore, and search"]
    n_t_crate_srx_lint["[DONE] Implement pure-Rust ASD-STE100 Issue 9 linter in srx-lint"]
    n_t_crate_srx_llm["[BLK] Implement bounded srx-llm router and quota tracker"]
    n_t_crate_srx_mcp["[BLK] Implement srx-mcp manager and transactional SKILL.md installer"]
    n_t_crate_srx_mobile_relay["[BLK] Implement srx-relay and srx-mobile E2EE companion"]
    n_t_crate_srx_remote["[BLK] Implement srx-remote SSH servers, WSL 2 vsock, cloud VMs, and fe"]
    n_t_crate_srx_tui["[DONE] Implement srx-tui workspace, srx mini, themes, and report compos"]
    n_t_crate_srx_ui["[BLK] Implement srx-ui gpui workbench, srx-kit, srx-icons, and srx-dri"]
    n_t_crate_srx_vcs["[BLK] Implement srx-vcs with gix reads, CoW worktrees, and ghost commi"]
    n_t_crate_srx_verify_index["[BLK] Implement srx-verify GA lanes"]
    n_t_crate_srx_voice["[BLK] Implement srx-voice local dictation and TTS over srx-onnx"]
    n_t_crate_srx_wasm_wit["[BLK] Implement srx-wasm and srx-wit WASI 0.3 plugin host and Codemode"]
    n_t_crate_srx_webview["[BLK] Implement out-of-process srx-webview browser, PDF view, vault, a"]
    n_t_def_004_cvc5_proofs["[BLK] Close DEF-004 with optional cvc5 Cedar formal policy proofs"]
    n_t_def_005_gpu_a11y_gates["[BLK] Close DEF-005 with real-GPU W1-W4, W5 Web, and AccessKit latency"]
    n_t_rscode_w1_editor_core["[DONE] Implement srx-editor undo history, find/replace, folding, bracke"]
    n_t_rscode_w2_lsp_client["[BLK] Implement pure-Rust JSON-RPC 2.0 LSP client in srx-index over De"]
    n_t_rscode_w3_workbench_kit["[DONE] Implement srx-kit EditorGrid, QuickInput palette, panels, breadc"]
    n_t_ade_review --> n_t_ade_candidate
    n_t_ade_surfaces --> n_t_ade_comparison
    n_t_ade_continuity --> n_t_ade_decisions
    n_t_ade_resume --> n_t_ade_isolation
    n_t_ade_candidate --> n_t_ade_parallel
    n_t_ade_decisions --> n_t_ade_resume
    n_t_ade_isolation --> n_t_ade_review
    n_t_ade_comparison --> n_t_ade_schedules
    n_t_ade_parallel --> n_t_ade_surfaces
    n_t_cp0b_sandbox_pty --> n_t_cli_plan_sync
    n_t_cp0b_sandbox_pty --> n_t_cli_report_flow
    n_t_cp0a_foundation --> n_t_cp0b_sandbox_pty
    n_t_crate_srx_llm --> n_t_crate_srx_agent
    n_t_crate_srx_mcp --> n_t_crate_srx_agent
    n_t_crate_srx_vcs --> n_t_crate_srx_agent
    n_t_crate_srx_remote --> n_t_crate_srx_cluster_telemetry
    n_t_crate_srx_webview --> n_t_crate_srx_design
    n_t_crate_srx_verify_index --> n_t_crate_srx_dream
    n_t_crate_srx_vcs --> n_t_crate_srx_editor
    n_t_cp0b_sandbox_pty --> n_t_crate_srx_lint
    n_t_cp0b_sandbox_pty --> n_t_crate_srx_llm
    n_t_cp0b_sandbox_pty --> n_t_crate_srx_mcp
    n_t_crate_srx_ui --> n_t_crate_srx_mobile_relay
    n_t_crate_srx_agent --> n_t_crate_srx_tui
    n_t_crate_srx_editor --> n_t_crate_srx_ui
    n_t_crate_srx_tui --> n_t_crate_srx_ui
    n_t_cp0b_sandbox_pty --> n_t_crate_srx_vcs
    n_t_crate_srx_agent --> n_t_crate_srx_verify_index
    n_t_crate_srx_vcs --> n_t_crate_srx_verify_index
    n_t_crate_srx_verify_index --> n_t_def_004_cvc5_proofs
    n_t_crate_srx_ui --> n_t_def_005_gpu_a11y_gates
    n_t_crate_srx_editor --> n_t_rscode_w1_editor_core
    n_t_crate_srx_verify_index --> n_t_rscode_w2_lsp_client
    n_t_rscode_w1_editor_core --> n_t_rscode_w2_lsp_client
    n_t_crate_srx_ui --> n_t_rscode_w3_workbench_kit
    n_t_rscode_w1_editor_core --> n_t_rscode_w3_workbench_kit
```

Note: Mermaid DAG truncated to stay within 40 nodes and 32 KiB.
<!-- srx:plan:end:dag -->

## Feature Board

<!-- srx:plan:start:kanban -->
| Key | Status | Priority | Epic | Milestone | Depends On | Title |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [`t-ade-continuity`](./tasks/t-ade-continuity.md) | `todo` (ready) | `p0` | `e-ade-continuity` | `-` | - | Persist task revisions and recover dispatch intents |
| [`t-ade-decisions`](./tasks/t-ade-decisions.md) | `todo` | `p0` | `e-ade-continuity` | `-` | t-ade-continuity | Bind approvals and turn controls to the original effect |
| [`t-ade-resume`](./tasks/t-ade-resume.md) | `todo` | `p0` | `e-ade-continuity` | `-` | t-ade-decisions | Reconcile CLI and TUI views across a daemon restart |
| [`t-cp0a-foundation`](./tasks/t-cp0a-foundation.md) | `blocked` | `p0` | `e-cp0a-kernel` | `v0.0.x` | - | Implement Checkpoint 0A kernel, proto, policy, sys, and store |
| [`t-cp0b-sandbox-pty`](./tasks/t-cp0b-sandbox-pty.md) | `blocked` | `p0` | `e-cp0b-runtime` | `v0.0.x` | t-cp0a-foundation | Implement Checkpoint 0B sandbox, PTY, srxd daemon, and srx CLI |
| [`t-crate-srx-agent`](./tasks/t-crate-srx-agent.md) | `blocked` | `p0` | `e-cp0c-selfhost` | `v0.0.x` | t-crate-srx-vcs, t-crate-srx-llm, t-crate-srx-mcp | Implement srx-agent loop, goal, btw, and compaction |
| [`t-crate-srx-llm`](./tasks/t-crate-srx-llm.md) | `blocked` | `p0` | `e-cp0c-selfhost` | `v0.0.x` | t-cp0b-sandbox-pty | Implement bounded srx-llm router and quota tracker |
| [`t-crate-srx-vcs`](./tasks/t-crate-srx-vcs.md) | `blocked` | `p0` | `e-cp0c-selfhost` | `v0.0.x` | t-cp0b-sandbox-pty | Implement srx-vcs with gix reads, CoW worktrees, and ghost commits |
| [`t-rscode-w2-lsp-client`](./tasks/t-rscode-w2-lsp-client.md) | `blocked` | `p0` | `e-cp0g-rscode-parity` | `v0.2.0` | t-rscode-w1-editor-core, t-crate-srx-verify-index | Implement pure-Rust JSON-RPC 2.0 LSP client in srx-index over DefaultLspPool |
| [`t-rscode-w5-ui-workbench-editor`](./tasks/t-rscode-w5-ui-workbench-editor.md) | `blocked` | `p0` | `e-cp0g-rscode-parity` | `v0.2.0` | t-rscode-w2-lsp-client, t-rscode-w3-workbench-kit | Wire full RSCode workbench, EditorGrid, LSP overlays, Find/Replace, 3-way merge, and SCM graph into srx-ui |
| [`t-t3code-w1-proto-kernel-daemon`](./tasks/t-t3code-w1-proto-kernel-daemon.md) | `blocked` | `p0` | `e-cp0j-t3code-parity` | `v0.2.0` | - | Add Thread Hub RPCs, fail-closed t3.json importer, and srxd handlers |
| [`t-t3code-w2-cli-web-relay-ui`](./tasks/t-t3code-w2-cli-web-relay-ui.md) | `blocked` | `p0` | `e-cp0j-t3code-parity` | `v0.2.0` | t-t3code-w1-proto-kernel-daemon | Wire srx lifecycle CLI, srx-web/relay routes, and TUI/Desktop controls |
| [`t-v01-antigravity-parity`](./tasks/t-v01-antigravity-parity.md) | `blocked` | `p0` | `e-v01-antigravity` | `v0.2.0` | t-crate-srx-verify-index | Implement Antigravity ADE, IDE, and CLI parity after v0.1.0 |
| [`t-v01-opencode-core`](./tasks/t-v01-opencode-core.md) | `blocked` | `p0` | `e-v01-opencode` | `v0.2.0` | t-v01-antigravity-parity | Implement OpenCode core RPCs, LLM catalog, tools, CLI, and TUI parity |
| [`t-v01-opencode-mobile`](./tasks/t-v01-opencode-mobile.md) | `blocked` | `p0` | `e-v01-opencode` | `v0.3.0` | t-v01-opencode-core | Implement OpenCode Mobile parity, E2EE push decrypt, and signed approvals |
| [`t-zed-security-collab`](./tasks/t-zed-security-collab.md) | `blocked` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | - | Harden Zed security boundaries, PDF action scan, and Multiplayer Threads |
| [`t-zed-wave1-editor-lsp`](./tasks/t-zed-wave1-editor-lsp.md) | `blocked` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-crate-srx-ui, t-crate-srx-editor, t-crate-srx-verify-index | Implement GPUI editor canvas, multibuffer, splits, palette, LSP, and Vim/Helix engine |
| [`t-zed-wave2-tasks-git-ai`](./tasks/t-zed-wave2-tasks-git-ai.md) | `blocked` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave1-editor-lsp | Implement Zed tasks runner, Git hunk UI, edit prediction, Agent Panel, and CLI flags |
| [`t-zed-wave3-dap-remote-wasm`](./tasks/t-zed-wave3-dap-remote-wasm.md) | `blocked` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave1-editor-lsp | Wire DAP debugger UI, REPL, SSH/WSL/DevContainer remote, and WASM extensions |
| [`t-zed-wave5-configs`](./tasks/t-zed-wave5-configs.md) | `blocked` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave4-collab-polish | Implement Zed JSONC configs, styles, settings UI, and CLI DX |
| [`t-zed-wave8-e2e-mobile-parity`](./tasks/t-zed-wave8-e2e-mobile-parity.md) | `blocked` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave7-live-parity | Zed Delta Persistence, Live CLI/TUI/GPUI/Web RPCs, and Apple/Android Parity |
| [`t-cli-plan-sync`](./tasks/t-cli-plan-sync.md) | `done` | `p0` | `e-cp0c-selfhost` | `v0.0.x` | t-cp0b-sandbox-pty | Wire srx plan check Tarjan cycle validation and srx plan sync |
| [`t-cli-report-flow`](./tasks/t-cli-report-flow.md) | `done` | `p0` | `e-cp0c-selfhost` | `v0.0.x` | t-cp0b-sandbox-pty | Wire srx report CLI to ReportEngine and AuditStore outbox |
| [`t-crate-srx-tui`](./tasks/t-crate-srx-tui.md) | `done` | `p0` | `e-cp0c-selfhost` | `v0.0.x` | t-crate-srx-agent | Implement srx-tui workspace, srx mini, themes, and report composer |
| [`t-rscode-w1-editor-core`](./tasks/t-rscode-w1-editor-core.md) | `done` | `p0` | `e-cp0g-rscode-parity` | `v0.2.0` | t-crate-srx-editor | Implement srx-editor undo history, find/replace, folding, brackets, wrap, snippets, and 3-way merge |
| [`t-rscode-w3-workbench-kit`](./tasks/t-rscode-w3-workbench-kit.md) | `done` | `p0` | `e-cp0g-rscode-parity` | `v0.2.0` | t-rscode-w1-editor-core, t-crate-srx-ui | Implement srx-kit EditorGrid, QuickInput palette, panels, breadcrumbs, settings/keybindings, and VS Code importer |
| [`t-v01-opencode-desktop`](./tasks/t-v01-opencode-desktop.md) | `done` | `p0` | `e-v01-opencode` | `v0.2.0` | t-v01-opencode-core | Implement OpenCode Desktop OS shell, UI state, and strict-CSP web shell |
| [`t-zed-wave10-complete-parity`](./tasks/t-zed-wave10-complete-parity.md) | `done` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave9-ux-schemas-polish | Complete 8/8 Delta RPC Write-Through, Kiosk Hardening, Player Colors, and CLI/Web Parity |
| [`t-zed-wave6-delta`](./tasks/t-zed-wave6-delta.md) | `done` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave5-configs | Implement clean-room Zed Delta provenance, web view, and website hub |
| [`t-zed-wave7-live-parity`](./tasks/t-zed-wave7-live-parity.md) | `done` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave6-delta | Live Zed Delta RPCs, GPUI, TUI, Web, Mobile, and design/zed.md |
| [`t-zed-wave9-ux-schemas-polish`](./tasks/t-zed-wave9-ux-schemas-polish.md) | `done` | `p0` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave8-e2e-mobile-parity | GPUI Delta Inspector Controls, Zero-JS Web Filters, and Zed/Delta JSON Schemas |
| [`t-ade-candidate`](./tasks/t-ade-candidate.md) | `todo` | `p1` | `e-ade-continuity` | `-` | t-ade-review | Check the exact destination candidate before apply |
| [`t-ade-isolation`](./tasks/t-ade-isolation.md) | `todo` | `p1` | `e-ade-continuity` | `-` | t-ade-resume | Protect each root before the first write |
| [`t-ade-review`](./tasks/t-ade-review.md) | `todo` | `p1` | `e-ade-continuity` | `-` | t-ade-isolation | Reconcile actual files and preview a selective restore |
| [`t-v10-fuzz-miri-suite`](./tasks/t-v10-fuzz-miri-suite.md) | `todo` | `p1` | `e-v10-ga-graduation` | `v1.0.0` | t-cp0a-foundation, t-crate-srx-verify-index | Add fuzz harnesses for frame_codec, osc_parser, policy_eval, cas_ref and Miri checks |
| [`t-crate-srx-mcp`](./tasks/t-crate-srx-mcp.md) | `blocked` | `p1` | `e-cp0c-selfhost` | `v0.2.0` | t-cp0b-sandbox-pty | Implement srx-mcp manager and transactional SKILL.md installer |
| [`t-crate-srx-mobile-relay`](./tasks/t-crate-srx-mobile-relay.md) | `blocked` | `p1` | `e-cp0e-mobile` | `v0.3.0` | t-crate-srx-ui | Implement srx-relay and srx-mobile E2EE companion |
| [`t-crate-srx-ui`](./tasks/t-crate-srx-ui.md) | `blocked` | `p1` | `e-cp0d-desktop` | `v0.2.0` | t-crate-srx-editor, t-crate-srx-tui | Implement srx-ui gpui workbench, srx-kit, srx-icons, and srx-drive |
| [`t-crate-srx-verify-index`](./tasks/t-crate-srx-verify-index.md) | `blocked` | `p1` | `e-cp0f-verify` | `v0.1.0` | t-crate-srx-agent, t-crate-srx-vcs | Implement srx-verify GA lanes |
| [`t-crate-srx-webview`](./tasks/t-crate-srx-webview.md) | `blocked` | `p1` | `e-v02-browser-design` | `v0.4.0` | t-v02-schema-v2-loop | Implement out-of-process srx-webview browser, PDF view, vault, and @eN refs |
| [`t-def-004-cvc5-proofs`](./tasks/t-def-004-cvc5-proofs.md) | `blocked` | `p1` | `e-def-gates` | `v0.1.0` | t-crate-srx-verify-index | Close DEF-004 with optional cvc5 Cedar formal policy proofs |
| [`t-def-005-gpu-a11y-gates`](./tasks/t-def-005-gpu-a11y-gates.md) | `blocked` | `p1` | `e-def-gates` | `v0.2.0` | t-crate-srx-ui | Close DEF-005 with real-GPU W1-W4, W5 Web, and AccessKit latency gates |
| [`t-rscode-w4-tasks-i18n-trust`](./tasks/t-rscode-w4-tasks-i18n-trust.md) | `blocked` | `p1` | `e-cp0g-rscode-parity` | `v0.2.0` | t-rscode-w3-workbench-kit | Implement Tasks runner, Output channels, Process Explorer, multi-root workspaces, profiles, trust, and i18n |
| [`t-rscode-w6-ui-debug-test-nb-ext`](./tasks/t-rscode-w6-ui-debug-test-nb-ext.md) | `blocked` | `p1` | `e-cp0g-rscode-parity` | `v0.2.0` | t-rscode-w4-tasks-i18n-trust, t-rscode-w5-ui-workbench-editor, t-crate-srx-debug, t-crate-srx-webview, t-crate-srx-wasm-wit | Wire DAP debug, Test Explorer, Notebooks, out-of-process Webview, and WASI plugins into srx-ui |
| [`t-v02-forges-trackers`](./tasks/t-v02-forges-trackers.md) | `blocked` | `p1` | `e-v02-platform` | `v0.2.0` | t-v02-schema-v2-loop | Add GitLab, Bitbucket, Azure DevOps, Gitea, and bidirectional tracker providers |
| [`t-v10-sbom-release-attest`](./tasks/t-v10-sbom-release-attest.md) | `blocked` | `p1` | `e-v10-ga-graduation` | `v1.0.0` | t-crate-srx-verify-index, t-crate-srx-cluster-telemetry | Wire CycloneDX 1.6 SBOM, cargo-about, and sigstore/DSSE release attestations |
| [`t-zed-wave4-collab-polish`](./tasks/t-zed-wave4-collab-polish.md) | `blocked` | `p1` | `e-cp0h-zed-parity` | `v0.2.0` | t-zed-wave2-tasks-git-ai, t-zed-wave3-dap-remote-wasm | Wire P2P loro CRDT editing, follow mode, channels, and iroh calls |
| [`t-crate-srx-bots`](./tasks/t-crate-srx-bots.md) | `done` | `p1` | `e-v02-bots-dream` | `v0.4.0` | t-v02-schema-v2-loop | Implement srx-bots runtime, SOUL/MEMORY upkeep, HMAC webhooks, and bridges |
| [`t-crate-srx-design`](./tasks/t-crate-srx-design.md) | `done` | `p1` | `e-v02-browser-design` | `v0.4.0` | t-crate-srx-webview | Implement srx-design overlays, workspace source-map inspect, and DOM scrubbing |
| [`t-crate-srx-dream`](./tasks/t-crate-srx-dream.md) | `done` | `p1` | `e-v02-bots-dream` | `v0.2.0` | t-crate-srx-verify-index, t-v02-schema-v2-loop | Implement srx-dream offline self-refine worker with Bucket D admission gates |
| [`t-crate-srx-editor`](./tasks/t-crate-srx-editor.md) | `done` | `p1` | `e-cp0d-desktop` | `v0.1.0` | t-crate-srx-vcs | Implement srx-editor rope buffer, diff, TokenStore, and search |
| [`t-crate-srx-lint`](./tasks/t-crate-srx-lint.md) | `done` | `p1` | `e-cp0c-selfhost` | `v0.0.x` | t-cp0b-sandbox-pty | Implement pure-Rust ASD-STE100 Issue 9 linter in srx-lint |
| [`t-v02-index-vault-graph`](./tasks/t-v02-index-vault-graph.md) | `done` | `p1` | `e-v02-platform` | `v0.2.0` | t-v02-schema-v2-loop | Expand srx-index SCIP semantic call graphs and ai-vault transcript search |
| [`t-v02-schema-v2-loop`](./tasks/t-v02-schema-v2-loop.md) | `done` | `p1` | `e-v02-platform` | `v0.2.0` | t-crate-srx-verify-index | Migrate srx-kernel.db to user_version 2 with unified /loop and usage parsers |
| [`t-crate-srx-collab`](./tasks/t-crate-srx-collab.md) | `blocked` | `p2` | `e-v03-collab-web` | `v0.2.0` | t-v03-schema-v3-sync | Implement srx-collab loro CRDT workspaces, SSHSIG COBs, and P2P sync |
| [`t-crate-srx-debug`](./tasks/t-crate-srx-debug.md) | `blocked` | `p2` | `e-v04-debug-wasm` | `v0.2.0` | t-v04-schema-v4-mdm | Implement srx-debug DAP debugger, disassembly view, and probe store |
| [`t-crate-srx-remote`](./tasks/t-crate-srx-remote.md) | `blocked` | `p2` | `e-v04-remote-cluster` | `v0.3.0` | t-v04-schema-v4-mdm | Implement srx-remote SSH servers, WSL 2 vsock, cloud VMs, and federated dispatch |
| [`t-crate-srx-voice`](./tasks/t-crate-srx-voice.md) | `blocked` | `p2` | `e-v04-voice-computer` | `v0.4.0` | t-v04-schema-v4-mdm | Implement srx-voice local dictation and TTS over srx-onnx |
| [`t-crate-srx-wasm-wit`](./tasks/t-crate-srx-wasm-wit.md) | `blocked` | `p2` | `e-v04-debug-wasm` | `v0.4.0` | t-v04-schema-v4-mdm | Implement srx-wasm and srx-wit WASI 0.3 plugin host and Codemode chaining |
| [`t-v02-editor-plan-ui`](./tasks/t-v02-editor-plan-ui.md) | `blocked` | `p2` | `e-v02-platform` | `v0.2.0` | t-v02-index-vault-graph | Add interactive Plan DAG canvas, SCM swimlane, notebooks, and Test Explorer |
| [`t-v03-web-tv-parity`](./tasks/t-v03-web-tv-parity.md) | `blocked` | `p2` | `e-v03-collab-web` | `v0.3.0` | t-v03-schema-v3-sync, t-v02-editor-plan-ui | Complete srx-web wasm32 client and 10-foot TV focus parity |
| [`t-v10-schema-wire-freeze`](./tasks/t-v10-schema-wire-freeze.md) | `blocked` | `p2` | `e-v10-ga-graduation` | `v1.0.0` | t-crate-srx-debug, t-v10-fuzz-miri-suite, t-v10-sbom-release-attest, t-v10-soak-rss-harness | Freeze wire protocol 1.0 golden frames and primary SQLite schemas |
| [`t-ade-parallel`](./tasks/t-ade-parallel.md) | `backlog` | `p2` | `e-ade-continuity` | `-` | t-ade-candidate | Fence child writers and check the combined tree |
| [`t-crate-srx-cluster-telemetry`](./tasks/t-crate-srx-cluster-telemetry.md) | `done` | `p2` | `e-v04-remote-cluster` | `v0.4.0` | t-crate-srx-remote | Implement srx-cluster K8sJobTarget and local-first srx-telemetry OTLP/SARIF |
| [`t-crate-srx-computer`](./tasks/t-crate-srx-computer.md) | `done` | `p2` | `e-v04-voice-computer` | `v0.4.0` | t-v04-schema-v4-mdm | Implement srx-computer three-OS accessibility and verified emulator interop |
| [`t-v03-schema-v3-sync`](./tasks/t-v03-schema-v3-sync.md) | `done` | `p2` | `e-v03-collab-web` | `v0.3.0` | t-v02-schema-v2-loop | Migrate srx-kernel.db to user_version 3 with sync_queue table |
| [`t-v04-schema-v4-mdm`](./tasks/t-v04-schema-v4-mdm.md) | `done` | `p2` | `e-v04-remote-cluster` | `v0.4.0` | t-v03-schema-v3-sync | Migrate srx-kernel.db to user_version 4 with OrgMdm, tar archive, and updater |
| [`t-v10-soak-rss-harness`](./tasks/t-v10-soak-rss-harness.md) | `done` | `p2` | `e-v10-ga-graduation` | `v1.0.0` | t-crate-srx-collab, t-crate-srx-cluster-telemetry | Build deterministic multi-surface soak and RSS leak-slope harness |
| [`t-ade-comparison`](./tasks/t-ade-comparison.md) | `backlog` | `p3` | `e-ade-continuity` | `-` | t-ade-surfaces | Compare attempts with fixed inputs and independent checks |
| [`t-ade-schedules`](./tasks/t-ade-schedules.md) | `backlog` | `p3` | `e-ade-continuity` | `-` | t-ade-comparison | Record scheduled occurrences and recheck grants |
| [`t-ade-surfaces`](./tasks/t-ade-surfaces.md) | `backlog` | `p3` | `e-ade-continuity` | `-` | t-ade-parallel | Resume across desktop, editor and paired devices |
<!-- srx:plan:end:kanban -->
