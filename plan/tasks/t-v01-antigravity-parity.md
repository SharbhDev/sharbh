<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a29f00-1111-7000-8000-000000000002"
key = "t-v01-antigravity-parity"
kind = "task"
title = "Implement Antigravity ADE, IDE, and CLI parity after v0.1.0"
status = "blocked"
priority = "p0"
epic = "e-v01-antigravity"
depends_on = ["t-crate-srx-verify-index"]
labels = ["antigravity", "ade", "ide", "cli", "v0.2.0"]

[ext]
checkpoint = "0F"
crates = ["srx-proto", "srx-store", "srx-webview", "srxd", "srx-agent", "srx-mcp", "srx-editor", "srx-kit", "srx-tui", "srx", "srx-ui"]
freeze = ["FF-034", "FF-095", "FF-096", "FF-097", "FF-137", "FF-138", "FF-139", "FF-140", "FF-141", "FF-142", "FF-143", "FF-144"]
milestone = "v0.2.0"
```

# Implement Antigravity ADE, IDE, and CLI parity after `v0.1.0`

## Status Evidence

The [ACP entry point](../../crates/srx/src/acp.rs) and [desktop models](../../crates/srx-ui/src/antigravity.rs) give partial evidence. Live agent and editor use remains open.

Live Unix-socket tests verify swarm RPCs (`0x0133`, `0x0137`, `0x0138`, `0x0139`, `0x0800`) and push streams (`0x013A`/`0x013B`) across `srxd`, `srx`, `srx-tui`, and `srx-ui`. Multi-page PDF previews render through `srx-webview --mode media` and `CMD_MEDIA_RENDER_PREVIEW`. Closed gap: [#1526](https://github.com/Tantrh/sharbh/issues/1526).

Open gaps: [#1486](https://github.com/Tantrh/sharbh/issues/1486), [#1530](https://github.com/Tantrh/sharbh/issues/1530).

## Scope

* Keep `srx-webview` and `/schedule` automations on the backlog after the lean `v0.1.0` cut.
* Implement `srx acp` JSON-RPC 2.0 server, full slash commands, `@` mentions, and CLI flags/subcommands.
* Implement Tab Supercomplete/Jump/Import, `Cmd+I` inline command, code lenses, visual diff overlays, and diagnostic auto-fix in `srx-editor`.
* Implement plan-execute orchestrator, dynamic subagents, `/learn`, plugin bundles, hooks, and sidecar validation in `srx-agent` and `srx-mcp`.
* Implement ADE Chat Canvas, collapsible Auxiliary Pane, Schedules, Plugins, Browser IPC, and searchable Settings in `srx-kit` and `srx-ui`.
