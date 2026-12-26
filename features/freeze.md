# Sharbh Full Feature Freeze Ledger (ORCA + RSCode + OpenCode + Zed + T3 Code)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Feature Freeze Reconciled (5-lens cold `/egm-review` resolved)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Matrix](./matrix.md) | [Plan Spec](./plan.md) | [Unified Tracker](./unified.md) | [Normative Specs](../specs/README.md) | [Release Roadmap](../design/roadmap.md)

This ledger locks the Sharbh feature scope across `ORCA`, `RSCode`, `OpenCode v2.6.4`, `Zed`, and `T3 Code v0.1.17`.
All items map onto the `44`-crate roadmap without a `45`th crate.
Excluded Track B packages (`crates/srx-sn` and future `srx-sbc` or `srx-gui`, [ADR-0009](../adr/0009-shulini.md)) sit outside the `44`-crate Track A runtime freeze. Track A `srx-pqc-sys` stays an external pre-linked archive outside the `44`-crate freeze under [ADR-0010](../adr/0010-pqc.md).
Each row lists source lineage, owner crates, milestone, reuse posture, and security rules.
The repository stays at the current `VERSION` until Checkpoint `0A` starts.

```mermaid
flowchart LR
    O["ORCA (MIT, 1.4.214)"] --> F["features/freeze.md (FF-001..FF-240)"]
    R["RSCode (Apache-2.0, 1.151.0.4)"] --> F
    C["OpenCode v2.6.4 (MIT)"] --> F
    Z["Zed (Clean-Room Apache-2.0 Spec)"] --> F
    T["T3 Code v0.1.17 (Clean-Room Apache-2.0 Spec)"] --> F
    F --> W1["v0.1.0: 38 crates (0A-0J)"]
    F --> W2["v0.2.0: 3 crates"]
    F --> W3["v0.3.0: 0 crates"]
    F --> W4["v0.4.0: 3 crates"]
    F --> X["Section 12: Cut Anti-Features"]
```

---

## 1. Workspace, Multi-Repo, Projects, Profiles, and Storage

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-001` | Project groups and multi-repo projects (nested repo scan) | ORCA `src/main/project-groups`, `src/cli/projects` | `srx-kernel`, `srx-store`, `srx-ui` | `v0.1.0` | Supersede. Persist in `project_groups` and `multi_repo_projects` (`BLOB(16)` `STRICT` SQLite). Reject symlink escapes outside root. |
| `FF-002` | Native `.srx/config.toml` and `.worktreeinclude` loader (`orca.yaml` import in `v0.2.0`) | ORCA `orca.yaml`, `.worktreeinclude`, `src/main/workspace-hooks` | `srx-kernel`, `srx-policy` | `v0.1.0` | Supersede. Zero YAML parser in `srx-kernel`. Read `.srx/config.toml` from committed `HEAD` only. Untrusted repo configs never raise sandbox tiers. |
| `FF-003` | Loopback port discovery (LAN paired forwards in `v0.4.0`) | ORCA `src/main/ports`, `src/cli/workspace-ports` | `srx-sys`, `srx-kernel`, `srx-ui` | `v0.1.0` | Supersede. Fold discovery into `PortLeaseRegistry` (`worktree_ports`). Bind loopback only. Defer paired LAN forwards to `v0.4.0` `srx-remote`. |
| `FF-004` | Unified worktree rollback (`FileTurnCheckpoint` + `HolisticCheckpoint`/`write_ghost_commit`) | ORCA `src/main/workspaces`, `src/main/git`; OpenCode `packages/core` | `srx-vcs`, `srx-kernel` | `v0.1.0` | Supersede. Store shadow commits in `0700` `ghost-odb`. Check `expected_tree_oid: Oid` before revert so rollback preserves uncommitted edits. |
| `FF-005` | Multi-CLI session history (`ai-vault`, `20+` CLIs) and FTS5 search | ORCA `src/main/ai-vault`, `src/main/ai-vault-search`, `src/cli/session-search` | `srx-index`, `srx-store`, `srx-agent` | `v0.2.0` | Supersede. Store manifests in `imported_transcript_manifests` (`trust_rank = 0`). Scrub secrets pre-index. Never read browser cookies or foreign DBs. |
| `FF-006` | Activity Center with cross-device read and clear sync | ORCA `src/main/notifications`, `src/main/persistence` | `srx-store`, `srx-relay`, `srx-ui` | `v0.1.0` | Supersede. Persist in `activity_events` with `(origin_node_id, causal_seq)`. Pair read/clear sync with signed `PushEventKind::Clear`. |
| `FF-007` | Tab reference UUIDv7 resolution and workspace selection | ORCA `src/cli/tab-reference`, `src/cli/workspace-selection` | `srx-kernel`, `srx-proto` | `v0.1.0` | Supersede. Resolve `srx_proto::TabRef` inside one workspace UUIDv7 scope. Reject stale or cross-workspace IDs. |
| `FF-008` | SSRF-guarded link previews | ORCA `src/main/link-preview` | `srx-sandbox`, `srx-ui` | `v0.2.0` | Supersede. Route fetch through `srx-proxy` only (zero HTTP in `srx-sys`). Pin resolved IPs at dial time and block private/metadata ranges. |
| `FF-009` | Repository icon auto-detection | ORCA `src/main/repository-icons` | `srx-icons`, `srx-ui` | `v0.2.0` | Supersede. Reject SVG DTDs, entity bombs, external fetches, and rasters above `4096x4096`. |
| `FF-010` | Deterministic USTAR/PAX tar archive writer | ORCA `src/main/archive` | `srx-sys`, `srx-remote` | `v0.4.0` | Supersede. Normalize timestamps, UID/GID, and entry order. Block path traversal, absolute paths, and symlink escapes on extract. |
| `FF-011` | Fail-closed OS MDM policy loader (`ConfigLayer::OrgMdm = 4`) | ORCA `src/main/remote-policies`; OpenCode `packages/core` | `srx-policy`, `srx-kernel` | `v0.4.0` | Supersede. Reserve `OrgMdm = 4` in `v0.1.0`. Read root-owned OS MDM paths with `O_NOFOLLOW` and Ed25519 pins in `v0.4.0`. |
| `FF-012` | Per-workspace OS-keychain env refs (`aws`/`op` in `v0.2.0`) | ORCA `src/main/credentials`, `macos-keychain`, `linux-secret-service`, `windows-dpapi` | `srx-store`, `srx-sandbox` | `v0.1.0` | Supersede. Store backend names only in `workspace_env_refs`. Resolve inside `srx-proxy --broker` for `UserGlobal` dev tools, never agent panes. |
| `FF-013` | Isolated profile roots and workspace switcher | ORCA `src/main/orca-profiles`, `src/cli/profiles` | `srx-kernel`, `srx-store`, `srx-sys`, `srx-ui` | `v0.1.0` | Supersede. Namespace DBs, sockets (`sun_path <= 104 B`), locks, and keyring slots by 8-hex `profile_hash`. Reject traversal names. |
| `FF-014` | Preflight checks and environment doctor | ORCA `src/main/preflight`, `src/main/environment-doctor`, `src/cli/diagnostics` | `srx-sys`, `srx` | `v0.1.0` | Supersede. Report OS sandbox tier, daemon health, tool versions, and disk space. Do not mutate host state. |
| `FF-015` | Native OS Copy-on-Write worktree clones | ORCA `native/worktree-cow-clone` | `srx-vcs`, `srx-sys` | `v0.1.0` | Supersede. Use APFS `clonefile`, Linux `FICLONE`, and Windows Dev Drive ReFS CoW with fallback copy. Never hardlink writable files. |
| `FF-016` | Durable crash-safe SQLite storage with hash-chained audit DB | ORCA `src/main/sqlite`; OpenCode `packages/effect-drizzle-sqlite` | `srx-store` | `v0.1.0` | Foundation (`rusqlite`, `WAL`, `STRICT`). Split mutable `srx-kernel.db` (`57` tables across `user_version = 1..4`; `62` at `v5` with `FF-168`) from `7`-table `srx-audit.db`. |
| `FF-017` | Trigram and hybrid semantic code index | RSCode `docs/files-and-search.md`; ORCA `src/main/ripgrep` | `srx-index`, `srx-index-sys`, `srx-onnx` | `v0.2.0` | Supersede + Foundation (`ort = "=2.0.0-rc.15"`). Checkpoint `0F` ships `GraphCompleteness::Partial` hybrid search and `/map` in `v0.1.0`; `FF-017` expands full semantic call graphs in `v0.2.0`. Respect `.gitignore` and never index `.env` files. |
| `FF-018` | Ephemeral artifact store and quota eviction | ORCA `src/main/artifacts`, `src/cli/artifacts`, `src/cli/screenshots` | `srx-store`, `srx-kernel` | `v0.1.0` | Supersede. Address artifacts by BLAKE3 digest and evict oldest unpinned entries past workspace quota. |

---

## 2. Agents, Accounts, Usage, Rate Limits, Tools, and Orchestration

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-019` | Built-in `AgentMode` (`Build`, `Plan`, `General`, `Explore`) | OpenCode `packages/core` | `srx-proto`, `srx-agent`, `srx-policy` | `v0.1.0` | Supersede. Enforce read-only tool allowlists for `Plan` and `Explore` inside `Cedar` Invariant 9. Log mode changes in `srx-audit.db`. |
| `FF-020` | Three-value `ToolOutputEnvelope` (`ephemeral_cas`, `durable_summary`, `metadata_jcs`) | OpenCode `packages/core` | `srx-proto`, `srx-agent` | `v0.1.0` | Supersede. Unify with `ToolResult`. Keep oversized ephemeral output out of prompt history. |
| `FF-021` | `Cedar` 4-state `PolicyVerdict` over closed `ConfigLayer` lattice | OpenCode `packages/core`; ORCA `src/main/agent-hooks` | `srx-policy`, `srx-sandbox` | `v0.1.0` | Supersede (`cedar-policy`). Order `BuiltIn < UserGlobal < TrustedRepoHead < Cli < OrgMdm`. Lower-trust layers only narrow permissions. |
| `FF-022` | Durable SQLite `session_inbox` (`steer` or `queue`) | OpenCode `packages/core` | `srx-store`, `srx-agent` | `v0.1.0` | Supersede. Persist inbox items across daemon restarts. Keep `instruction_blob` Zstd sync cut in `v0.1.0` per `specs/agent.md` Section 5.1. |
| `FF-023` | `/goal` loop (`10` generations in `v0.1.0`, `50` in `v0.2.0`; `V01_GOAL_MAX_STALLS = 3`) | OpenCode `packages/core` | `srx-agent`, `srx-kernel` | `v0.1.0` | Supersede. Require explicit user start. Persist `GoalLoopGuard` and `LoopThrashGuard` across restarts; unify into `/loop` in `v0.2.0` (`FF-135`). |
| `FF-024` | `btw` side questions with zero main transcript mutation | OpenCode `packages/core`, `packages/tui` | `srx-agent`, `srx-tui`, `srx-ui` | `v0.1.0` | Supersede. Run on a read-only context snapshot. Do not invoke write tools or append to the main transcript. |
| `FF-025` | Session `fork`, `move`, `export --sanitize`, `import`, and `stats` | OpenCode `packages/core`, `packages/cli` | `srx-store`, `srx-agent`, `srx` | `v0.1.0` | Supersede. `export --sanitize` strips secrets via `SecretMatcher`, auth headers, and local user paths before write. |
| `FF-026` | Proportional background compaction (`V-AGT-15`) and overflow retries | OpenCode `packages/core` | `srx-agent`, `srx-llm` | `v0.1.0` | Supersede. Trigger at `clamp(round(effective * 0.20), 4_096, 60_000)`. Retry at `[0.85, 0.7, 0.5, 0.35]`. Preserve pinned policy rules. |
| `FF-027` | Three-tier `ByoExecutionTier` for external CLI agents | ORCA `src/main/agent-launch`, `src/main/acp`, `native/provider-exec` | `srx-sandbox`, `srx-agent` | `v0.1.0` | Supersede. Default to fail-closed sandbox tier. Log every escalation and user grant in `srx-audit.db`. |
| `FF-028` | `FencedSessionPivot` across workspace and trust transitions | ORCA `src/main/agent-launch`, `src/main/providers` | `srx-sandbox`, `srx-pty`, `srx-agent` | `v0.1.0` | Supersede. Close inherited descriptors and revoke old tokens before session pivot across trust zones. |
| `FF-029` | `ProviderRelay` daemon-hosted agent multiplex | ORCA `src/main/provider-relay`, `src/main/provider-process` | `srxd`, `srx-kernel`, `srx-agent` | `v0.1.0` | Supersede. Keep child transports inside `srxd` with `postcard` IPC only. Reattach UI clients without session loss. |
| `FF-030` | Multi-account switch (`Claude`/`Codex`/`OpenCode` `v0.1.0`; `Agy`/`Devin`/`Cursor`/`Grok` API keys `v0.2.0`) | ORCA `src/main/*-accounts`, `managed-data-accounts` | `srx-sandbox`, `srx-store`, `srx-ui` | `v0.1.0` | Supersede. Hold tokens strictly inside `srx-proxy --broker`. Zero plaintext secrets in SQLite or `srx-agent`. Zero foreign DB scraping. |
| `FF-031` | Quota tracker (standard headers `v0.1.0`; `13`-provider exotic credits `v0.2.0`) | ORCA `src/main/rate-limits`, `src/cli/accounts` | `srx-llm`, `srx-agent`, `srx-ui` | `v0.1.0` | Supersede. Track `Retry-After` and `x-ratelimit-*` locally. Pause or prompt fallback before quota runs dry. |
| `FF-032` | Local usage log parsers (`claude`, `codex`, `opencode`, `muse`) | ORCA `src/main/*-usage`, `usage`, `stats` | `srx-store`, `srx-agent`, `srx-ui` | `v0.1.0` | Supersede. Read local logs with bounded memory and redact via `SecretMatcher`. Keep metrics local unless user exports them. |
| `FF-033` | Unified Run, Task, Dispatch, Mailbox, and DecisionGate orchestration | ORCA `src/cli/orchestration`, `src/cli/dispatch`; OpenCode `packages/core` | `srx-kernel`, `srx-store`, `srx-agent` | `v0.1.0` | Supersede. Use `orchestration_runs`, `task_leases`, `run_mailbox`, and `decision_gates`. Enforce lease epochs and single-writer ownership. |
| `FF-034` | Local cron and event automations (`local_automations`) | ORCA `src/main/automations`, `src/cli/automations` | `srx-kernel`, `srx-store`, `srxd`, `srx-ui` | `v0.1.0` | Supersede. Run inside workspace sandbox tier. Apply rate limits and audit every trigger fire. |
| `FF-035` | Centralized shared-process MCP manager (`rmcp 3.15.x`) | ORCA `src/main/mcp-servers`, `src/cli/mcp` | `srx-mcp`, `srx-sandbox` | `v0.1.0` | Foundation (MCP spec) + Supersede host. Isolate stdio servers in `srx-sandbox` and grant each tool explicitly. |
| `FF-036` | Transactional `SKILL.md` installer and verifier | ORCA `src/main/skills`, `src/cli/skills` | `srx-mcp`, `srx-policy` | `v0.1.0` | Supersede. Stage in temp dirs, check schema and SHA-256, and swap atomically. Run zero scripts during install. |
| `FF-037` | Managed CLI registry and age-gated updater | ORCA `src/main/managed-agent-cli`, `src/main/agent-cli-update` | `srx-agent`, `srx-sys` | `v0.2.0` | Supersede. Enforce highest-assurance witness age delay (`ADR-0015` / `FF-170`), `--ignore-scripts`, `DSSE`/`TUF` check, `AirgapLocal` block, and user opt-in. |
| `FF-038` | Lean LLM router (Phase 1 `Interop` HTTP/UDS; gated `--features local-infer` Phase 2 `srx-llm-local` `[[bin]]`) | OpenCode `packages/ai-rs`, `packages/ai`; ORCA `src/main/text-generation` | `srx-llm` | `v0.1.0` | Phase 1 `Interop` (`hyper 1.x`, empty `cloud-transport = []`). Keep `v0.1.0` below `25 MiB` RSS. Isolate `srx-llm-local` (`mistralrs-core` and `llguidance`) behind `--features local-infer` to preserve the 44-crate cap. |
| `FF-039` | Codemode sandboxed tool chaining | OpenCode `packages/codemode` | `srx-agent`, `srx-wasm`, `srx-proto`, `srxd`, `srx-policy`, `srx-kit`, `srx-llm` | `v0.1.0` | Supersede. `0G` read-only `srx-ptc` ([ADR-0029](../adr/0029-ptc.md)); `v0.2.0` `PTC_V2` adds sequential mutations with LIFO rollback, AEAD `CMD_PTC_RESUME`, 5-surface `PtcTraceViewModel`, opt-in BYO MCP, and `ptc_grammar.lark` ([ADR-0032](../adr/0032-codemode.md)). |
| `FF-040` | Formal verification and self-refine oracle pipeline | Sharbh core (`research/verification.md`) | `srx-verify`, `srx-oracle`, `srx-dream` | `v0.2.0` | Supersede + Interop (`cvc5`, Lean 4, Kani). Keep verifier output deterministic and isolated from model prompts. |

---

## 3. Editor, Code Intelligence, Diff Review, Notebooks, and Test Explorer

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-041` | Rope text buffer and zero-dependency line/word diff engine | RSCode `port/ledger` (`diff`); Sharbh `adr/0004-buffer.md` | `srx-editor` | `v0.1.0` | Foundation (`ropey`) + Apache-2.0 clean-room `diff` port. Cap allocations on large diffs. |
| `FF-042` | Native `tree-sitter` `TokenStore` (`min_quality`, `MirrorText`, `1 ms` slice) | RSCode `docs/tree-sitter.md` | `srx-editor` | `v0.1.0` | Foundation (`tree-sitter`) + Apache-2.0 design port. Native compiled grammars only; zero `wasmtime` in editor path. |
| `FF-043` | Two-pass `!`-exclude `WorkspaceSearch` with bounded concurrency | RSCode `docs/files-and-search.md`; ORCA `src/main/ripgrep` | `srx-editor`, `srx-sys` | `v0.1.0` | Supersede + Apache-2.0 pattern port. Respect `.gitignore`, skip binaries, and enforce byte caps. |
| `FF-044` | `75 ms` file-event coalescer (`EventCoalescer`) and glob matcher | RSCode `docs/files-and-search.md` | `srx-sys`, `srx-editor` | `v0.1.0` | Supersede + Apache-2.0 pattern port. Collapse burst build events before UI notify. |
| `FF-045` | Pure-Rust JSONC comment-preserving editor (`json_edit`) | RSCode `docs/settings-and-storage.md` | `srx-editor`, `srx-store` | `v0.1.0` | Supersede + Apache-2.0 pattern port. Validate edits against strict schema before atomic write (use `toml_edit` for `.srx/config.toml`). |
| `FF-046` | SCM swimlane history graph and interactive `3`-way merge view | RSCode `docs/scm.md`; ORCA `src/main/source-control` | `srx-editor`, `srx-vcs`, `srx-ui` | `v0.1.0` | Supersede + Foundation (`gix`). Never run untrusted Git hooks. |
| `FF-047` | Diff review, side-by-side image diff (`v0.1.0`; swipe/onion-skin `v0.2.0`), and `HashAnchoredAnnotation` | ORCA `src/main/editor`, `src/main/source-control` | `srx-editor`, `srx-store`, `srx-ui` | `v0.1.0` | Supersede. Anchor comments to content hashes in `diff_annotations`. Cap image pixel dimensions. |
| `FF-048` | AI blame spans linked to run and dispatch provenance | Sharbh `specs/kernel.md` | `srx-store`, `srx-editor`, `srx-vcs` | `v0.1.0` | Supersede. Persist `ai_blame_spans` tied to verified commit and run IDs. |
| `FF-049` | CSV and TSV tabular previewer | ORCA `src/main/editor` | `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Stream rows lazily with bounded memory and disable formula eval. |
| `FF-050` | Sandboxed auto-formatter runner (`5` core presets `v0.1.0`; `26` in `v0.2.0`) | OpenCode `packages/core` | `srx-editor`, `srx-sandbox` | `v0.1.0` | Supersede + Interop. Run via stdin/stdout in `SandboxTier 2` (zero net, RO repo). Block repo-local JS plugins unless `TrustedRepoHead`. |
| `FF-051` | Rich Markdown (`600 KB` guard), Mermaid, WYSIWYG, and LaTeX preview | ORCA `src/main/editor`; OpenCode `packages/merman`, `packages/latex` | `srx-editor`, `srx-kit`, `srx-ui` | `v0.1.0` | Supersede. Drop to raw editor above `600 KB`. Block raw HTML and JS eval. |
| `FF-052` | Capability-grant `srx-media://` byte-range stream protocol | ORCA `src/main/media` | `srx-ui`, `srx-kit`, `srx-policy` | `v0.1.0` | Supersede. Require scoped per-file capability tokens. Block arbitrary paths and validate byte ranges. |
| `FF-053` | Visual pixel-diff engine for headless UI checks | RSCode `port/tools` (`pixeldiff`) | `srx-drive` | `v0.1.0` | Apache-2.0 clean-room port into dev/CI crate `srx-drive` only. Exclude from release binaries. |
| `FF-054` | Jupyter Python notebook viewer and runner with trust gate | RSCode `docs/notebooks.md`; ORCA `src/main/notebook` | `srx-editor`, `srx-sandbox`, `srx-ui` | `v0.1.0` | Supersede. Open untrusted notebooks read-only with sanitized outputs. Require trust grant before kernel spawn. |
| `FF-055` | Test Explorer with coverage prefix tree | RSCode `docs/test-explorer.md` | `srx-editor`, `srx-ui`, `srx-kernel` | `v0.1.0` | Supersede + Apache-2.0 prefix-tree design. Parse `lcov` or LLVM JSON without script exec. |
| `FF-056` | DAP debugger, disassembly view, and ANSI debug console | RSCode `docs/debug.md`; Sharbh `specs/kernel.md` | `srx-debug`, `srx-editor`, `srx-ui` | `v0.1.0` | Foundation (DAP) + Supersede. Store `debug_hypotheses` and `debug_probes`. Sandbox local adapters. |
| `FF-057` | ASD-STE100 Issue 9 linter and term checker | Sharbh `AGENTS.md` | `srx-lint` | `v0.1.0` | Supersede (`harper-core` optional). Load user-supplied ASD dictionary at runtime only. |
| `FF-058` | `PartView` isolated workbench region render | RSCode `docs/workbench.md` | `srx-kit`, `srx-ui` | `v0.1.0` | Supersede + Apache-2.0 pattern. Guarantee `0` uninvolved part redraws during editor or PTY updates. |

---

## 4. Terminal (`srx-pty`), CLI (`srx`), and TUI (`srx-tui`)

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-059` | Native PTY host (`FlowControl` `100 KB`/`5 KB`, `2 ms` slice, `<= 4 KiB` `DA`/`DSR` cap) | RSCode `docs/terminal.md`; ORCA `native/orca-terminal-host` | `srx-pty`, `srx-pty-sys`, `srxd` | `v0.1.0` | Foundation (`alacritty_terminal`). Disable `OSC 10/11/12`, `CSI 21t`, `DECRQSS`, and `XTGETTCAP`. Flush replies on `fg_pgid` change. |
| `FF-060` | Hardened `OSC 133/633/7501/7577/1337/7/52/99` plus Kitty `t=d` | ORCA `src/main/pty`, `src/main/ghostty`; OpenCode `packages/tui` | `srx-pty`, `srx-ui`, `srx-tui` | `v0.1.0` | Supersede. Disable `OSC 52;?` reads permanently. Keep `OSC 52` writes OFF on agent panes (`64 KiB` cap). Separate Kitty `t=d` from `OSC 1337`. |
| `FF-061` | Windows ConPTY, Job Objects, and `CVE-2024-24576` arg checks | ORCA `native/windows-agent-hook`, `windows-cli-launcher`; Sharbh `specs/pty.md` | `srx-pty-sys`, `srx-sandbox-sys` | `v0.1.0` | Supersede. Spawn executables directly with typed arg arrays. Never pass untrusted input to `cmd.exe /c`. |
| `FF-062` | `srx` CLI subcommands for active milestone crates only | ORCA `src/cli/*`; OpenCode `packages/cli`, `packages/cli-rs` | `srx` | `v0.1.0` | Supersede. Expose JSON and human outputs. Ship `bots`/`browser`/`computer`/`emulator`/`hosts` subcommands when their crates ship. |
| `FF-063` | Compact `srx mini` TUI mode and full TUI workspace | OpenCode `packages/tui` | `srx-tui` | `v0.1.0` | Supersede. Stay responsive over SSH and `80x24` terminals. Share daemon protocol with desktop and mobile. |
| `FF-064` | JSON theme schema (`33+` themes) and `<leader>` key | OpenCode `packages/theme`, `packages/tui`; ORCA `src/main/theme`, `keybindings` | `srx-kit`, `srx-tui`, `srx-ui` | `v0.1.0` | Supersede. Validate themes as strict data JSON with zero script exec. |
| `FF-065` | `Single-Encode SSE` fanout with byte-bounded backpressure | OpenCode `packages/server` | `srx-relay` | `v0.1.0` | Supersede. Keep HTTP/SSE fanout outside `srxd`. Drop slow clients by exact byte ceiling. |
| `FF-066` | Optional `ghostty-vt` feature flag (non-default) | RSCode `docs/terminal.md`; ORCA `src/main/ghostty` | `srx-pty` | `v0.2.0` | Foundation default is `alacritty_terminal`. Defer Zig `0.17` optional `--features ghostty-vt` CI build to `v0.2.0`. |
| `FF-121` | Two-layer PTY hibernation (idle suspend + compressed scrollback) | ORCA `src/main/pty` | `srx-pty` | `v0.1.0` | Supersede. Keep base RSS below `15 MB` across multi-worktree loads. |
| `FF-123` | Dual-channel local agent hook receiver (`hooks > OSC 7501` fallback) | ORCA `src/main/agent-hooks` | `srxd`, `srx-pty` | `v0.1.0` | Supersede. Authenticate local UDS/pipe hook endpoint with nonce. Fall back to `OSC 7501` after `2 min` silence. |

---

## 5. Desktop Workbench, Accessibility, OS Shell, and Performance Gates

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-067` | Latency gates (`<8 ms` scroll, `<16 ms` `50k`-line type/echo, `<150 ms` `100k` quick-open, `0` extra redraws) | RSCode `docs/performance.md`, `port/budgets.json` | `srx-editor`, `srx-pty`, `srx-ui`, `srx-drive` | `v0.1.0` | Supersede. Run isolated CI benchmarks with recorded hardware tier metadata. |
| `FF-068` | `AccessKit` tree, `38` signals, `F6` nav, roving tabindex, live-region counter, HC border | RSCode `docs/accessibility.md` | `srx-kit`, `srx-ui` | `v0.1.0` | Foundation (`accesskit`) + Apache-2.0 patterns. Zero `NSApplication` Objective-C swizzles. |
| `FF-069` | `Os`-as-value deterministic test harness | RSCode `docs/testing.md` | `srx-sys`, `srx-drive` | `v0.1.0` | Supersede + Apache-2.0 pattern. Inject fake clock, filesystem, clipboard, and alert backends in tests. |
| `FF-070` | Narrow `<768 px` drawer layout + i18n display language lookup and packs | OpenCode `packages/locale`, `packages/desktop`; ORCA `src/main/i18n` | `srx-kit`, `srx-ui`, `srx-mobile` | `v0.1.0` | Supersede. Share breakpoint tokens across desktop, web, and mobile. Load non-active locales outside `srx-kit` core. |
| `FF-071` | Tray, macOS menu bar, dock/launcher badges, dynamic menus | ORCA `src/main/tray`, `menu`, `dock`, `native/menu-bar-macos`, `native/linux-launcher-badge` | `srx-ui`, `srx-sys` (`desktop`) | `v0.1.0` | Supersede. Gate OS shell APIs behind `srx-sys/desktop`. Zero AppKit swizzles or private symbols. |
| `FF-072` | DND-aware alerts and keep-awake power assertions | ORCA `src/main/notifications`, `power`, `native/notification-status-macos`, `windows-*` | `srx-sys` (`desktop`), `srx-ui` | `v0.1.0` | Supersede. Release sleep assertions on cancel, exit, or timeout. Scrub secrets from alert bodies. |
| `FF-073` | Hang watchdog, GPU crash circuit breaker, and disk-space notices | ORCA `src/main/hang-watchdog`, `crash-reporting`, `perf-notices` | `srx-ui`, `srxd`, `srx-sys` | `v0.1.0` | Supersede. Fall back to CPU-boot render tier after repeated GPU crashes. Keep crash dumps local. |
| `FF-074` | Guided uninstall with `UnverifiedTerminalDaemonError` guard | ORCA `src/main/uninstall` | `srx`, `srx-sys`, `srx-ui` | `v0.1.0` | Supersede. Verify daemon ownership via `SocketOwnershipProbe` before stop or delete actions. |
| `FF-075` | External editor launch plus one-way VS Code and `4` terminal config importers | ORCA `src/main/terminal-config-import`, `warp-themes`, `kitty`, `external-editors`; RSCode `settings_import` | `srx-kit`, `srx-ui`, `srx` | `v0.1.0` | Supersede. Parse imported configs (`VS Code`, `Ghostty`, `Kitty`, `Warp`, `Conductor`, `orca.yaml`) as passive data only. |
| `FF-076` | Windows thin-exe plus DLL split (`MADV_NOHUGEPAGE` on Linux in `v0.1.0`) | OpenCode `packages/desktop` (`rune`) | `srx-ui`, `srx-sys` | `v0.1.0` | Supersede. Ship one signed `srx-ui.exe` in `v0.1.0`; defer DLL split until profiles prove a cold-start gap. |
| `FF-077` | Declarative `rune-parts` cards unified into `srx-kit` card AST | OpenCode `packages/desktop` (`rune`), `packages/ui` | `srx-kit`, `srx-ui` | `v0.1.0` | Supersede. Unify with `TuiFallbackNode`. Zero embedded arbitrary JS exec. |
| `FF-078` | `ocpatch-v1` Zstd delta auto-updater (opt-in, signed) | OpenCode `packages/desktop`; ORCA `src/main/updater` | `srx-sandbox`, `srx-ui` | `v0.1.0` | Supersede. Fetch via `srx-proxy` and check Ed25519 signatures over base and target hashes. Stay disabled until opt-in. |
| `FF-079` | Wayland clipboard helper and macOS dead-key fixes | ORCA `native/wayland-clipboard`, `native/keyboard-layout-macos`, `native/macos-history-swipe` | `srx-kit`, `srx-sys` (`desktop`) | `v0.1.0` | Supersede. Use documented OS APIs only and scope clipboard access to window focus. |
| `FF-124` | UTF-8 BOM/CRLF preservation and `HostSync` edit-before-query flush | RSCode `docs/editor.md` | `srx-editor` | `v0.1.0` | Supersede. Flush buffered edits before `HashAnchoredEdit`, search, or LSP query. Preserve original line endings on write. |

---

## 6. Unified 5-Forge and Issue Tracker Matrix

All HTTPS forge and tracker requests run strictly inside `srx-agent` through `srx-proxy`. `srx-vcs` stays offline with zero HTTP/TLS dependencies.

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-081` | GitHub `ForgeProvider`: PRs, Actions (`v0.1.0`); Projects v2, Stacks "Merge through" (`v0.2.0`) | ORCA `src/main/github`, `src/main/source-control` | `srx-agent`, `srx-sandbox` | `v0.1.0` | Supersede. Resolve tokens in `srx-proxy --broker` only. Require `ApprovalReceipt` on merges and force pushes. |
| `FF-082` | Read-only Linear and Jira context fetch | ORCA `src/main/linear`, `src/main/jira`, `src/cli/linear`, `src/cli/jira` | `srx-agent`, `srx-sandbox` | `v0.1.0` | Supersede. Scope `v0.1.0` tokens to read-only queries. Tag ticket text as `TrustRank::UntrustedExternal`. |
| `FF-083` | GitLab `ForgeProvider`: MRs, child pipelines, `GITLAB_HOST` self-managed | ORCA `src/main/gitlab` | `srx-agent`, `srx-sandbox` | `v0.2.0` | Supersede. Pin tokens strictly to `GITLAB_HOST` origin. Block cross-origin auth redirects. |
| `FF-084` | Bitbucket Cloud `ForgeProvider`: PRs, pipelines, comments | ORCA `src/main/bitbucket` | `srx-agent`, `srx-sandbox` | `v0.2.0` | Supersede. Hold tokens in `srx-proxy --broker` and scrub all request logs. |
| `FF-085` | Azure DevOps `ForgeProvider` (`7.1 -> 6.1 -> 5.1` auto-negotiate) | ORCA `src/main/azure-devops` | `srx-agent`, `srx-sandbox` | `v0.2.0` | Supersede. Downgrade only on unsupported-version status codes and cache version per org origin. |
| `FF-086` | Gitea `ForgeProvider` with origin-pinned token guard | ORCA `src/main/gitea` | `srx-agent`, `srx-sandbox` | `v0.2.0` | Supersede. Reject token send when redirect scheme, host, or port differs from pinned origin. |
| `FF-087` | Bidirectional Linear GraphQL and Jira Cloud/DC (`ADF <-> Markdown`) | ORCA `src/main/linear`, `src/main/jira` | `srx-agent`, `srx-sandbox` | `v0.2.0` | Supersede. Convert ADF deterministically without raw HTML. Require user approval for issue mutations. |

---

## 7. Mobile Companion (`srx-mobile`) and Self-Hosted Relay (`srx-relay`)

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-088` | Shared Rust mobile core (`libsrx_mobile.{a,so}`) for iOS and Android | ORCA `mobile/`; OpenCode `packages/desktop` | `srx-mobile` | `v0.1.0` | Supersede. Expose pure `extern "C"` C-ABI (`srx_mobile.h`, 8 symbols) only. Zero `MPL-2.0` `UniFFI`/`cbindgen`. Zero unsigned dynamic web shells. |
| `FF-089` | Self-hosted `srx-relay serve` and lazy `bridge` transport | ORCA `cloud/`, `src/main/provider-relay`; OpenCode `packages/server` | `srx-relay` | `v0.1.0` | Supersede (`iroh`, `rustls`). Replace private `onorca.dev` and Cloudflare Worker lock-in with self-hosted binary. |
| `FF-090` | `<=2,600 B` authenticated E2E push boxes (`X25519 + HKDF + ChaCha20-Poly1305`) | OpenCode `packages/server`, `packages/protocol` | `srx-proto`, `srx-relay`, `srx-mobile` | `v0.1.0` | Supersede. Seal `PushEventKind` inside ciphertext. Bind `AAD` and Ed25519 signature over sender, device, and expiry. |
| `FF-091` | Ed25519 challenge auth, reversible inline replies, and signed `Clear` | OpenCode `packages/server`; ORCA `mobile/` | `srx-relay`, `srx-mobile`, `srxd` | `v0.1.0` | Supersede. Forbid inline push approval for `Non-Reversible` or `ActionRisk >= LocalStateWrite` (open app for biometric proof). |
| `FF-092` | Mobile terminal predictive echo and modifier latches (`Ctrl`/`Alt`/`Meta`) | ORCA `mobile/` | `srx-mobile`, `srx-pty` | `v0.1.0` | Supersede. Mark speculative echo visually and revert immediately on daemon mismatch. |
| `FF-093` | Client-local offline outbound draft queue (reuses `IdempotencyKey`) | ORCA `mobile/` | `srx-mobile` | `v0.1.0` | Supersede. Encrypt drafts locally on device. Never auto-approve `Non-Reversible` actions on reconnect. |
| `FF-094` | Peer pairing via QR/short code with zero CT-log secret leaks | OpenCode `packages/identity`; Sharbh `specs/collab.md` | `srx-relay`, `srx-mobile`, `srx-kernel` | `v0.1.0` | Supersede. Never put bearer tokens or private keys in TLS hostnames or query logs. |
| `FF-117` | `srx-relay` push payload and stream hardening replay suite | OpenCode `packages/http-recorder`, `packages/simulation` | `srx-drive`, `srx-relay` | `v0.1.0` | Supersede. Deterministic tests cover `2,600 B` cap, forged signatures, replay nonces, and slow-client disconnects. |
| `FF-125` | `N-4` unknown-enum forward-compatible `ext_bytes` TLV decode | OpenCode `packages/protocol` | `srx-proto`, `srx-mobile` | `v0.1.0` | Supersede. Gate new variants on `N-4` messages behind non-critical `ext_bytes` TLV so older mobile apps stay safe. |

---

## 8. Browser, Design Mode, and Self-Hosted Bots (`v0.2.0`)

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-095` | Out-of-process browser engine, Simple Browser, visual PDF, and Webview Panels | ORCA `src/main/browser`, `src/cli/browser`; RSCode `docs/webviews.md` | `srx-webview` | `v0.1.0` | Supersede. Binary ships at `0F` (`FF-154`); optional third-party plugin `ui://` frames activate in `v0.2.0` (`ADR-0015`). Partition cookies, cache, and storage per profile. Route loopback through `PreviewProxy` (`INV-GUI-07`). |
| `FF-096` | Fail-closed browser password vault (trusted UI chrome only) | ORCA `src/main/browser-passwords` | `srx-webview`, `srx-ui` | `v0.1.0` | Supersede. Autofill only on verified top-frame origin + human gesture + `Zeroizing<String>`. Zero agent-reachable vault API. |
| `FF-097` | `agent-browser` `@eN` accessibility-ref CLI protocol | ORCA `src/cli/browser`, `src/main/browser` | `srx-webview`, `srx` | `v0.1.0` | Supersede. Bind `@eN` handles to `frame_epoch`. Require user approval for cross-origin submit or file upload. |
| `FF-098` | Design Mode overlays (`A`/`G`/`D`) and source-map inspect | ORCA `src/main/browser` | `srx-design`, `srx-webview`, `srx-editor` | `v0.2.0` | Supersede. Check source-map paths inside workspace root. Strip raw DOM secrets before prompt return. |
| `FF-099` | `srx-bots` runtime (`24` templates, signed `@mention` group rooms) | ORCA `src/main/bots`, `src/cli/bots` | `srx-bots`, `srx-relay` | `v0.2.0` | Supersede. Assign explicit taint ranks to bot inputs. Verify sender IDs across hosts. |
| `FF-100` | `SOUL.md` and `MEMORY.md` (`Look Around` RO, zero-tool `Memory Upkeep`) | ORCA `src/main/bots`, `src/main/memory` | `srx-bots`, `srx-store` | `v0.2.0` | Supersede. Run `Look Around` read-only and nightly `Memory Upkeep` with zero tools and strict token caps. |
| `FF-101` | OpenClaw, Hermes, and OpenBot secret-scrub importer | ORCA `src/main/hermes`, `src/main/bots` | `srx-bots`, `srx-policy` | `v0.2.0` | Supersede. Refuse DB and private-key files. Scrub detected secrets with `SecretMatcher` before write. Align with `FF-171` (`ADR-0015`). |
| `FF-102` | Local-direct connectors (Telegram, Feishu/Lark, Google; opt-in iMessage `Interop`) | ORCA `src/main/telegram`, `lark`, `imessage`, `google`, `composio` | `srx-bots`, `srx-sandbox` | `v0.2.0` | Supersede. Hold tokens in `srx-proxy --broker`. Limit iMessage to opt-in AppleScript/Shortcuts (never `chat.db` or Full Disk Access). |
| `FF-103` | Self-hosted Slack, Discord, GitHub, and Linear bot bridges | ORCA `src/main/connector-cloud`, `src/cli/slack` | `srx-bots`, `srx-relay` | `v0.2.0` | Supersede. Replace private `stablyai/orca-cloud` with self-hosted `srx-relay bridge` endpoints. |
| `FF-104` | HMAC-signed webhooks and offline `bot-eval` harness | ORCA `src/main/webhooks`, `src/cli/webhooks`, `src/cli/bot-*-eval` | `srx-bots`, `srx` | `v0.2.0` | Supersede. Check HMAC signatures in constant time (`subtle`) with replay windows. Run `bot-eval` offline. |
| `FF-119` | External conversation import adapter (read-only transcript views) | ORCA `src/main/external-conversations` | `srx-index`, `srx-agent` | `v0.2.0` | Supersede. Import user-selected files only with `SecretMatcher` scrub and `TrustRank::UntrustedExternal` (`0`). |

---

## 9. Team Collab, Web, TV (`v0.3.0`), and Voice, Computer Use, Remote, Cluster, WASM (`v0.4.0`)

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-080` | `TV` 10-foot directional focus profile (`srx-kit::tv`, `--kiosk-tv`) | Sharbh `specs/surfaces.md` | `srx-kit` | `v0.3.0` | Supersede. Reuse `srx-kit::tv` breakpoint module with no separate TV crate. Read-only kiosk role. |
| `FF-105` | Clean-room `Apache-2.0` CRDT (`LocalCrdtStore`), `SSHSIG` COBs, `BEP 52/27` sync, AV signaling (`AudioCallRoom`) | Sharbh `specs/collab.md`; Zed Collab | `srx-collab` | `v0.1.0` | Foundation (`iroh` via `blob-iroh`). Exclude `loro` and `str0m` for license compliance. Check Ed25519/SSHSIG on every peer delta before merge. |
| `FF-106` | Web/PWA `wasm32` client with DOM+Canvas2D PTY (`<8 MB` gzip) | OpenCode `packages/desktop/apps`; Sharbh `specs/surfaces.md`; T3 Code `apps/web` | `srx-web` | `v0.1.0` | Supersede. Enforce strict CSP and connect to authenticated `srxd`/`srx-relay` endpoints only. |
| `FF-107` | Native local voice dictation and TTS | ORCA `src/main/speech`, `src/cli/speech`; Sharbh `features/voice.md` | `srx-voice`, `srx-onnx` | `v0.1.0` | Supersede. Allow only `MIT`, `Apache-2.0`, or `CC-BY-4.0` (attributed) weights via `srx-onnx`. |
| `FF-108` | Three-OS Computer Use with window allowlist and chord guard | ORCA `src/main/computer`, `native/computer-use-*`, `src/cli/computer` | `srx-computer`, `srx-policy` | `v0.4.0` | Supersede. Default OFF. Block Sharbh windows/TCC dialogs, pause on `Cedar` modals, and reject destructive chords via `InputEvent`. |
| `FF-109` | iOS Simulator (`simctl`) and Android emulator (`scrcpy`) control | ORCA `src/main/emulator`, `src/cli/emulator` | `srx-computer`, `srx-sys` | `v0.4.0` | Interop. Check `scrcpy` binaries against Ed25519-signed release manifests (`Sha256Digest` + allowlisted HTTPS origins). |
| `FF-110` | WSL 2 hosts and guest relay integration | ORCA `src/main/wsl`, `src/cli/hosts`; Zed Remote | `srx-remote`, `srx-sys` | `v0.1.0` | Supersede. Check guest relay SHA-256 and bind strictly over `vsock` with mutual Ed25519/HMAC challenge. |
| `FF-111` | Managed remote `srxd` server (transactional SSH activation and rollback) | ORCA `src/main/orcad`, `managed-server`, `ssh`, `src/cli/server`; Zed Remote | `srx-remote`, `srxd` | `v0.1.0` | Supersede. Check SHA-256, Ed25519 signature, `min_protocol_ver`, and `release_epoch_ns`. Roll back on health probe fault. |
| `FF-112` | Ephemeral cloud VMs (`.srx/config.toml` `environment_recipes`) | ORCA `src/main/ephemeral-vm`, `src/main/environment-providers` | `srx-remote`, `srx-kernel` | `v0.4.0` | Supersede + Interop. Require `UserGlobal` opt-in and cost/TTL approval. Track leases in `cloud_leases`. |
| `FF-113` | Remote layout snapshot and cross-host session restore | ORCA `src/main/remote-layout-snapshot`, `host-repo-catalog-snapshot`; Zed Remote | `srx-remote`, `srx-ui` | `v0.1.0` | Supersede. Restore declarative pane layouts only; strip commands and secrets. |
| `FF-114` | Multi-node cluster scheduler and worker pool (`K8sJobTarget`) | Sharbh `specs/compute.md` | `srx-cluster` | `v0.4.0` | Supersede + Interop (Kubernetes). Pin SPIFFE exact IDs and isolate tenant caches. |
| `FF-115` | OTLP local telemetry and SARIF diagnostics | Sharbh `specs/compute.md` | `srx-telemetry` | `v0.4.0` | Foundation (OTLP, SARIF). Local-first pure-Rust rollups. Zero phone-home telemetry by default. |
| `FF-116` | Sandboxed WASM plugin host and WIT contracts (`WASI 0.3`) | OpenCode `packages/plugin`, `packages/plugins`; ORCA `src/main/plugins` | `srx-wasm`, `srx-wit` | `v0.1.0` | Pure-Rust `0G` contract (`sharbh:core@1.0.0`, `module.rs`); `wasmtime` AOT moves to `v0.4.0` (`FF-172`, `ADR-0007`, `ADR-0015`). Enforce capability imports, fuel caps, and signed manifests. |
| `FF-118` | Cross-host `host-oauth` PKCE broker | ORCA `src/main/host-oauth` | `srx-sandbox`, `srx-remote` | `v0.4.0` | Supersede. Run PKCE `S256` inside `srx-proxy --broker` loopback listener (zero HTTP in `srx-store`). |
| `FF-120` | `cache_ledger` (`user_version = 4`) | Sharbh `specs/kernel.md` | `srx-store`, `srx-remote` | `v0.4.0` | Supersede. Track cache digests in `srx-kernel.db` (`user_version = 4`). |
| `FF-122` | Federated `--on <server>` dispatch execution (`task_leases.target_host_id`) | ORCA `src/cli/dispatch` | `srx-store`, `srx-remote` | `v0.4.0` | Supersede. Reserve nullable `target_host_id` column in `user_version = 1`; activate execution in `v0.4.0`. |

---

## 10. Git-Native Project Management (`v0.1.0`–`v0.3.0`)

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-126` | Git-native `plan/` layout (`<!-- srx:plan:meta -->` fenced `toml` block, UUIDv7 `id`, lowercase `key`, `[ext]`) | Sharbh [features/plan.md](./plan.md) | `srx-proto`, `srx-kernel`, `srx-sys` | `v0.1.0` | Supersede. Zero YAML crate. Read `<= 8 KiB` slices via confined `OsFs`; preserve raw body and `[ext]`; reject reserved device keys and security keys. |
| `FF-127` | `srx plan` CLI (`new`, `list`, `show`, `move`, `dep`, `dag`, `sync`, `resolve`, `check`, `inspect`, `dispatch`) + `Refinery` `plan/README.md` sync | Sharbh [features/plan.md](./plan.md) | `srx`, `srx-kernel`, `srx-vcs`, `srx-ui` | `v0.1.0` | Supersede. Offline CLI fallback (`INV-SURF-16`). Disjoint `<!-- srx:plan:start:* -->` markers; `<= 40`-node Mermaid export; merge-boundary write only. |
| `FF-128` | `plan_exec_links` overlay bridge + `Cedar` Invariants 3c/3e/4/8/9 `plan/**` + `DispatchPlanTask` receipt | Sharbh [features/plan.md](./plan.md) | `srx-store`, `srx-policy`, `srxd` | `v0.1.0` | Supersede. Zero agent heartbeats in Git. Pin human dispatch to CAS `content_blake3`; keep `AgentMode::Plan` proposal-only (`PlanOp`). |
| `FF-129` | Interactive Desktop/TUI Kanban + off-thread Sugiyama + Manhattan DAG canvas + `srx-index.db` plan cache | Sharbh [features/plan.md](./plan.md) | `srx-kit`, `srx-ui`, `srx-tui`, `srx-index` | `v0.2.0` | Supersede. `< 4 ms` frustum-culled `PartView`, `80x24` tree/tabbed TUI, `F6`/`SPC p` keyboard parity; mobile view/approve-only. |
| `FF-130` | One-way GitHub, Linear, and Jira import plus clickable `external_ref` links into `plan/` | Sharbh [features/plan.md](./plan.md) | `srx-agent`, `srx-bots`, `srx-sandbox` | `v0.2.0` | Supersede. Fetch via `srx-proxy --broker`, scrub with `SecretMatcher`, require human confirm, and clamp to `TrustRank::UntrustedExternal` (`0`). |
| `FF-131` | Sharded `loro` CRDT over `plan/` that subsumes `refs/sharbh/{issues,boards}/*` COBs | Sharbh [features/plan.md](./plan.md) | `srx-collab` | `v0.3.0` | Foundation (`loro`). `1` `plan-index:<genesis_oid_hex>` doc + `<= 8` hot `LoroText` prose docs, `iroh-blobs` sync, full-SCC cycle quarantine, `export --materialize`. |
| `FF-132` | Development Plane `/hyperplan`, `/brainstorm`, and `/map` doors (`12` doors / `72` files) | Sharbh [design/swarm.md](../design/swarm.md) | `srx-flow`, `srx-docgen` | `v0.0.1` | Supersede. Implemented (`FLW-SWM-01`). Lean `ux_hygiene` read-only doors (`<= 3,500 B`), `disable-model-invocation: true`, `.srx/runs/` gitignored, synced `agent_doors_summary`. |
| `FF-133` | `PlanProposalBatch` (`0x0133`, `body_cas`) and `Cedar` `inv-9b` read-only planning | Sharbh [design/swarm.md](../design/swarm.md) | `srx-proto`, `srx-policy`, `srx-kernel`, `srx-store` | `v0.1.0` | Supersede. Implemented (`V-SWM-01`, `V-SWM-03`, `V-SWM-05`, `V-SWM-06`; live `0x0133`/`0x0137` UDS IPC). Reuse `CapFlags::PLAN_V1`, `Long` `actionRisk` (`0..=5`), Lane-C `PinnedAllowRule`, `DeclassificationReceipt`, and re-validation on `select` or `edit`. |
| `FF-134` | `6+2` functional role profiles and `SkillStub.manual_only` `Zone 0` cap | Sharbh [design/swarm.md](../design/swarm.md); `oh-my-opencode-slim` | `srx-agent`, `srx-proto`, `srx-kit` | `v0.1.0` | Supersede. Implemented (`V-SWM-02`, `V-SWM-04`; offline `/map` `0x0800`). Six built-in roles plus disabled `Observer` and `Council` (`0` `Zone 0` tokens when off); `!manual_only` filter keeps `<= 8` inline stubs. |
| `FF-135` | Multi-task `/work` DAG fan-out and unified persistent `/loop` (`FF-023` merge) | Sharbh [design/swarm.md](../design/swarm.md) | `srx-agent`, `srx-kernel`, `srx-store` | `v0.2.0` | Supersede. Core runtime, live `srx-agent` `work-wave`/`loop-tick` execution, `Bucket D` receipts, and `0x0138`/`0x0139`/`0x013A`/`0x013B` push relay implemented; `file_edit_intents` (`user_version = 2`) stays staged for `v0.2.0`. |
| `FF-136` | Opt-in `--council` firewall, `Observer`, and `UserGlobal` `[presets]` and `[aliases]` | Sharbh [design/swarm.md](../design/swarm.md) | `srx-agent`, `srx-kernel`, `srx-kit`, `srx-ui` | `v0.2.0` | Supersede. Implemented (`CapFlags::SWARM_V1` bit `16`, deterministic zero-LLM Debate-to-Artifact Firewall, `30%` Cold Audit reserve, `ObserverInspectionGuard`, `UserGlobal` presets/aliases, live `--council` UDS IPC, `ConfigWeakenDenied` on repo overrides). |
| `FF-137` | `srx acp` JSON-RPC 2.0 ACP v2 server (`initialize`, `session/*`) | Google Antigravity `agy acp` | `srx` | `v0.1.0` | Supersede. NDJSON `stdin`/`stdout` server with `1 MiB` frame cap, plan mode, fork, and sandbox flags. |
| `FF-138` | Sharbh Tab (inline insert, Supercomplete diff, Tab-to-Jump, idempotent Tab-to-Import) | Google Antigravity IDE Tab | `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Wraps `GhostPredictionState` and `arbitrate_tab`; checks `BufferRev` before every apply. |
| `FF-139` | `Cmd+I` / `Ctrl+I` inline command with diff preview and undo checkpoint | Google Antigravity IDE Inline Command | `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Fails closed on stale `BufferRev`; records `FileTurnCheckpoint` pre-image on accept. |
| `FF-140` | Inline code lenses, per-hunk visual diff overlays, and diagnostic auto-fix | Google Antigravity IDE Integrations | `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Caps code lenses at `256`; bounds diagnostic context to `24` lines. |
| `FF-141` | ADE Chat Canvas, collapsible Aux Pane, and searchable Settings | Google Antigravity App (`2.0`) | `srx-kit`, `srx-ui`, `srx-tui` | `v0.1.0` | Supersede. Enforces tighten-only project overrides for untrusted repositories. |
| `FF-142` | Hierarchical `.agents/` plugins, marketplace search, hooks, sidecars, and `/learn` | Google Antigravity Customizations | `srx-mcp`, `srx-agent`, `srxd` | `v0.1.0` | Supersede. Converges onto `plugin.toml` (`FF-167`, `ADR-0015`); denies untrusted repo hooks; blocks shell wrappers and forbidden sidecar env keys. |
| `FF-143` | Two-model plan-execute orchestrator, dynamic subagents, and session fork | Google Antigravity App & CLI | `srx-agent`, `srxd`, `srx` | `v0.1.0` | Supersede. Enforces read-only tools in `Planning`, caps active subagents at `16`, and scrubs secrets on fork. |
| `FF-144` | Browser Add-to-Chat selection, console/network rings, and vault domain auto-block | Google Antigravity Browser | `srx-webview`, `srxd`, `srx-ui` | `v0.1.0` | Supersede. Blocks default vault domains on navigate; scrubs Add-to-Chat snippets and keeps zero `libwebkit` in `srx-ui`. |

### 10.1 RSCode Complete Pure-Rust IDE Parity (`v0.1.0` Checkpoint `0G`)

| ID | Capability | Source Lineage (ORCA / RSCode / OpenCode) | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-145` | Undo/redo transaction stack, local history snapshots, auto-save, save-conflict guard, and read-only lock | RSCode `docs/editor.md`, `app/src/undo_redo.rs`, `app/src/local_history.rs` | `srx-editor`, `srx-store`, `srx-ui` | `v0.1.0` | Supersede. Bound undo depth and bytes; verify BLAKE3 digests before save overwrite. |
| `FF-146` | In-buffer Find/Replace, Code Folding, Bracket Matching/Colorization, Word Wrap, Minimap, Sticky Scroll, Snippets, and Unicode highlight | RSCode `docs/editor.md`, `app/src/brackets.rs`, `app/src/snippets.rs`, `app/src/workbench/minimap_view.rs` | `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Keep all scans byte-bounded and grapheme-safe; flag BiDi and control chars. |
| `FF-147` | Native pure-Rust JSON-RPC 2.0 LSP client over `DefaultLspPool` and `srx-sandbox` | RSCode `docs/extension-host.md`, `app/src/language_features.rs` | `srx-index`, `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Cover diagnostics, hover, completion, signature help, go-to/peek/hierarchy, symbols, actions, rename, inlay hints, lens, semantic tokens, and formatting. |
| `FF-148` | Workbench `EditorGrid`, tabs, Secondary Side Bar, Bottom Panel, Breadcrumbs, Zen Mode, Centered/Named Layouts, and Menus | RSCode `docs/workbench.md`, `app/src/editor_grid.rs` | `srx-kit`, `srx-ui` | `v0.1.0` | Supersede. Isolate redraws with `PartViewHost` and `RovingTabIndex`. |
| `FF-149` | Unified Command Palette and Quick Open (`>`, `@`, `#`, `:`, `term`, `view`, `debug`, `ext` prefixes) | RSCode `app/src/quick_input.rs`, `app/src/anything_quick_access.rs` | `srx-kit`, `srx-ui` | `v0.1.0` | Supersede. Keep quick-open under `150 ms` on `100k`-file trees with bounded fuzzy scores. |
| `FF-150` | GUI Settings Editor, GUI Keybindings Editor, Multi-Root Workspaces, Profile Templates, and Workspace Trust Editor | RSCode `docs/settings-and-storage.md`, `app/src/settings_editor.rs`, `app/src/keybindings_editor.rs` | `srx-kit`, `srx-kernel`, `srx-ui` | `v0.1.0` | Supersede. Enforce tighten-only `ConfigLayer`; untrusted repos stay restricted. |
| `FF-151` | Interactive 3-Way Merge Editor, Multi-Diff Editor, inline/side-by-side diff toggle, Quick Diff gutter, SCM Graph, and Timeline view | RSCode `docs/scm.md`, `app/src/merge_editor.rs`, `app/src/multi_diff_editor.rs` | `srx-editor`, `srx-vcs`, `srx-ui` | `v0.1.0` | Supersede. Emit diff3 conflict markers for unresolved hunks; never run untrusted Git hooks. |
| `FF-152` | Tasks Runner (`.srx/tasks.toml` and one-way `.vscode/tasks.json` import), Output Channels, and Process Explorer | RSCode `app/src/tasks.rs`, `app/src/output.rs`, `app/src/workbench/process_explorer.rs` | `srx-kernel`, `srx-pty`, `srx-ui` | `v0.1.0` | Supersede. Execute tasks through `srx-sandbox` and `srx-pty`; never auto-run repo tasks. |
| `FF-153` | Interactive `srx-ui` views for DAP Debug, Test Explorer, and Jupyter Notebooks | RSCode `docs/debug.md`, `docs/test-explorer.md`, `docs/notebooks.md` | `srx-debug`, `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Gate notebook kernels behind trust grants and sandbox debug adapters. |
| `FF-154` | Interactive `srx-ui` Webview Panels/Views, Simple Browser, Markdown scroll sync, Media Carousel, and `WASI 0.3` Plugins view | RSCode `docs/webviews.md`, `docs/extensions.md` | `srx-webview`, `srx-wasm`, `srx-ui` | `v0.1.0` | Supersede. `0F` `srx-webview` + `0G` pure-Rust `srx-wasm` (`ADR-0015`); optional third-party plugin `ui://` activates `v0.2.0`. Keep WebViews out of process and verify signed manifests. |

### 10.2 Zed Editor Complete Parity (`v0.1.0` Checkpoint `0H`, `FF-155`–`FF-166`)

All rows below use clean-room `Apache-2.0` pure Rust with zero `GPL-3.0`/`AGPL-3.0` code from `./zed`.

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-155` | Editable multibuffer with multi-file excerpts | Zed `multi_buffer` | `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Route excerpt edits back to `RopeBuffer` owners and keep offset maps consistent. |
| `FF-156` | Full Vim and Helix modal execution engine, branching `UndoTree`, and passive modelines | Zed `vim`, `helix`, `modelines` | `srx-editor` | `v0.1.0` | Supersede. Bound undo history (`4_096` nodes). Parse modelines as passive display settings only. |
| `FF-157` | `16`-language registry and passive toolchain selector | Zed `language`, `toolchain_selector` | `srx-index`, `srx-ui` | `v0.1.0` | Supersede. Detect toolchains passively from repo manifests with zero script exec. |
| `FF-158` | Interactive `gpui` split-pane code editor canvas, tabs, MRU switcher, docks, and Command Palette | Zed `editor`, `workspace`, `command_palette` | `srx-kit`, `srx-ui` | `v0.1.0` | Supersede. Bound split depth (`<= 8`) and pane count (`<= 32`). Filter actions by `ContextKeyExpr`. |
| `FF-159` | Project-wide multibuffer find and replace (preserve-case, whole-word) | Zed `search` | `srx-editor`, `srx-ui` | `v0.1.0` | Supersede. Enforce `.gitignore` and sensitive path exclusions across all replacements. |
| `FF-160` | Zed-parity Agent Panel (`write`/`ask`/`minimal` profiles, `@`-mentions, ACP, edit prediction, inline assistant) | Zed `agent_ui`, `acp_thread`, `edit_prediction` | `srx-agent`, `srx-llm`, `srx-mcp`, `srx-ui` | `v0.1.0` | Supersede. Enforce `Cedar` policy gates and `BufferRev` checks instead of regex shell allowlists. |
| `FF-161` | Git panel parity (inline gutter diff hunks, amend, stash, blame, hosting permalinks) | Zed `git_ui` | `srx-vcs`, `srx-ui` | `v0.1.0` | Supersede. Never run untrusted Git hooks or `core.fsmonitor`. |
| `FF-162` | Interactive REPL and Dev Containers (`devcontainer.json`) | Zed `repl`, `dev_container` | `srx-editor`, `srx-remote`, `srx-sandbox`, `srx-ui` | `v0.1.0` | Supersede. Require trust grant before container or kernel spawn. |
| `FF-163` | P2P collaborative editing, follow mode, channels, and calls (clean-room CRDT + `iroh` + AV signaling) | Zed `collab`, `channel`, `call` | `srx-collab`, `srx-ui` | `v0.1.0` | Supersede. Self-hosted P2P sync with zero Zed Cloud dependency. |
| `FF-164` | Sandboxed WASM extension ecosystem with symlink-safe tar unpack | Zed `extension`, `extension_host` | `srx-wasm`, `srx-wit`, `srx-ui` | `v0.1.0` | Supersede. Pure-Rust `0G` contract (`ADR-0015`); block tar symlink escapes (`CVE-2026-27976`), enforce fuel caps, defer `wasmtime` AOT to `v0.4.0` (`FF-172`). |
| `FF-165` | Zed CLI parity (`srx [path[:line[:col]]]`, `--wait`, `--diff`, `--add`, `--new`, `-`) | Zed `cli` | `srx` | `v0.1.0` | Supersede. Validate remote arguments with typed `argv`. |
| `FF-166` | Managed remote SSH and WSL 2 projects | Zed `remote` | `srx-remote`, `srxd`, `srx-ui` | `v0.1.0` | Supersede. Validate remote SSH env keys (`CVE-2026-44461`) and enforce mutual auth. |
| `FF-204` | Passive Zed JSONC config importers (`settings.json`, `keymap.json`, `debug.json`, `snippets/*.json`, `themes/*.json`) | Zed `settings`, `keymap`, `debug`, `snippets`, `themes` | `srx-kit`, `srx-ui` | `v0.1.0` | Supersede. Strip unsafe keys, env vars, and cloud URLs. Apply tighten-only merge rules. |
| `FF-205` | Zed editor styles, Settings UI, workflows, and CLI DX (relative line numbers, Git gutter marks, base keymaps, theme modes, `:line`/`@sym`/`>` palette, `srx zed import`) | Zed `editor`, `workspace`, `command_palette`, `task` | `srx-editor`, `srx-kit`, `srx-ui`, `srx` | `v0.1.0` | Supersede. Gate tasks and debug targets behind workspace trust. Block mutations on TV kiosks. |
| `FF-206` | Clean-room `DeltaLog` causal sub-commit provenance, `ACP v2` event bridge, and line-level `Agent Blame` | Zed Delta `DeltaDB`, `delta-claude` (`AGPL-3.0` excluded) | `srx-vcs`, `srx-ui` | `v0.1.0` | Supersede. Key provenance on `ChangeId` and `patch_hash`. Store keyed prompt digests only and scrub secrets. |
| `FF-207` | Virtual worktrees, immutable rewind, anchored review comments, `srx delta`, `srx-web /delta`, and `srx-site /zed/` | Zed Delta threads, virtual worktrees, `delta.dev` | `srx-vcs`, `srx-ui`, `srx`, `srx-web`, `srx-site` | `v0.1.0` | Supersede. Keep immutable ops on rewind. Refuse `delta.dev`, `zed.dev`, and `zed.industries`. Keep web and site at `0 B JS`. |

### 10.3 Unified Plugin Ecosystem (`ADR-0015`, `FF-167`–`FF-172`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-167` | Unified `plugin.toml` (`schema_version = 1`), RFC 8785 `JCS`, regular-file `BLAKE3` Merkle lockfile, `customizations.rs` convergence | [ADR-0015](../adr/0015-plugin.md) | `srx-mcp`, `srx-policy` | `v0.1.0` | Supersede. Bridge legacy `plugin.json`; reject symlinks/LFS/case/NFC-NFD collisions, TOML floats/datetimes, and tar escapes (`FF-164`). |
| `FF-168` | Non-rewindable trust tables (`KERNEL_SCHEMA_VERSION = 5`, `62` tables), `HolisticCheckpoint` reconciliation + GC protection, 11-state FSM, `AuditCategory::PluginEvent` | [ADR-0015](../adr/0015-plugin.md) | `srx-store`, `srx-kernel`, `srxd` | `v0.1.0`/`v0.2.0` | Supersede. Keep `plugin_revocations`/`plugin_taps` non-rewindable; `run_orphan_gc` protects `plugins_installed`; `<= 1 s` CRL kill via `CancellationToken` + `SIGKILL`. |
| `FF-169` | Unified `srx-kit::UiSlotTree` IR (`CapFlags::PLUGIN_V1 = 1 << 18`, `0x0F00..=0x0FFF`), six-surface approval UX, `INV-SURF-02` theme wall, `srx --safe-mode`/`--no-plugins` | [ADR-0015](../adr/0015-plugin.md) | `srx-proto`, `srx-kit`, `srx-ui`, `srx-tui`, `srx` | `v0.1.0`/`v0.2.0` | Supersede. Reconcile 3 `McpAppManifest` copies; keep `PushEventKind::Plugin = 4` strictly `<= 2,600 B` mobile push box. |
| `FF-170` | Repo-scoped `.srx/plugins.toml` (`TrustedRepoHead`), `DSSE`/`TUF` static Git `Tap` (`Sharbh Hub` via `srx-policy::hub`), witness `72 h` age-gate, 3-state `crlState`, `[plugins.mirrors]` | [ADR-0015](../adr/0015-plugin.md), [ADR-0014](../adr/0014-platforms.md) | `srx-mcp`, `srx-policy`, `srx-sandbox` | `v0.2.0` | Supersede. Highest-assurance witness precedence; exempt local `UserGlobal` installs; forbid repo `Tap` overrides. |
| `FF-171` | Clean-room declarative foreign importers (`srx plugin import --from <claude\|cursor\|antigravity\|codex>`) | [ADR-0015](../adr/0015-plugin.md) | `srx-mcp`, `srx-policy`, `srx-sandbox` | `v0.2.0` | Supersede. `Transpile != Endorse` (`UntrustedExternal`); block `npx`/`uvx`/`${ENV}` until pinned; foreign shell hooks `Quarantined` (zero auto-lift). |
| `FF-172` | `wasmtime >= 48.0.12` AOT host, `HubArtifactClass::WasiPlugin`, `sharbh:core@2.0.0` modular WIT worlds, OCI (`rustls`+`ring`), offline Sigstore, `iroh` CRL gossip | [ADR-0015](../adr/0015-plugin.md), [ADR-0007](../adr/0007-sandbox.md) | `srx-wasm`, `srx-wit`, `srx-policy`, `srx-sandbox` | `v0.4.0` | Foundation + Supersede. Portable `.wasm` in lockfiles only; opaque `cas-handle` and 4-state `policy-gate`. |

### 10.4 Sharbh Marketplace (`design/marketplace.md`, `FF-173`–`FF-174`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-173` | Federated Hub display shards, `0 B JS` `hub.sharbh.dev/marketplace/` (`SharbhDev/hub`), `srx hub search`, copyable `srx plugin add`, browse-only `Theme` facet | [marketplace.md](../design/marketplace.md), [ADR-0014](../adr/0014-platforms.md), [ADR-0015](../adr/0015-plugin.md) | `srx-proto`, `srx`, `srx-tui`, `srx-ui` | `v0.2.0` | Supersede. Enforce `<= 100` rows/shard, `<= 120 KiB` gzip, inline `<details>`, `0 B JS`, `0 B WASM`, and display shards decoupled from `< 2 MiB` snapshot. |
| `FF-174` | Live read-only catalog browse in `srx-web` / `app.sharbh.dev` over `srx-proto` | [marketplace.md](../design/marketplace.md), [ADR-0015](../adr/0015-plugin.md) | `srx-web`, `srx-proto` | `v0.3.0` | Supersede. Read-only browse over paired `srxd`; `ADR-0015` retains `FF-106` iframe `ui://`. |

### 10.4a Sublime Text Full-Surface Parity (`v0.1.0`, `FF-175`–`FF-178`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-175` | Converged `EditorSession`, read-only `>= 100 MiB` `PagedBuffer` (`8 MiB` desktop / `2 MiB` TUI LRU), bounded `regex`, macros, bookmarks, `MultiBuffer` replace | [sublime.md](../design/sublime.md), [ADR-0004](../adr/0004-buffer.md) | `srx-editor` | `v0.1.0` | Supersede. Pure Rust with zero `memmap2`, zero C `onig`, and `default-features = false` for `wasm32` and `srx-tui`. |
| `FF-176` | Split tabs, `KeymapPreset::Sublime`, `FirstFrameBootState`, `detect_host_probes_fast()`, shared secret-free hot-exit, passive `.sublime-*` JSON/JSONC import | [sublime.md](../design/sublime.md), [ADR-0001](../adr/0001-ui.md) | `srx-kit`, `srx-sys`, `srx-ui`, `srx-tui` | `v0.1.0` | Supersede. Block `SafetyCapsuleLock` chords, `.sublime-build`, and secret-bearing hot-exit buffers. |
| `FF-177` | Passed OS wait pipe (`0x00B0`–`0x00B2`), `WaitHandleBroker`, `srx edit -w`, `srx import sublime`, `Invariant 3c` Git allowlist, `srx-web` CSP split, thin `srx-mobile` frames | [sublime.md](../design/sublime.md), [ADR-0019](../adr/0019-licensing.md) | `srx`, `srx-policy`, `srx-kernel`, `srx-proto`, `srxd`, `srx-web`, `srx-mobile` | `v0.1.0` | Supersede. Zero `srx-editor` linkage in `srxd` and `srx-mobile`; zero browser storage in `srx-web`; frozen 8-symbol `srx_mobile.h`. |
| `FF-178` | Static `0 B JS` `/editor/`, `/migrate/sublime/`, `/download -> /downloads/ 301`, `/benchmarks/` budgets, `/features/editor/`, and `/learn/play/editor/` drill | [sublime.md](../design/sublime.md), [portal.md](../design/portal.md) | `srx-site`, `srx-drive` | `v0.1.0` | Supersede. Keep `srx_arcade.wasm` and `gh-pages` free of new JS/WASM; verify `VER-SURF-69`–`78`. |

### 10.5 OpenCode, Desktop, and Mobile Parity (`v0.1.0` Checkpoint `0I`, `FF-179`–`FF-186`)

Rows `FF-175` through `FF-178` are defined in §10.4a ([design/sublime.md](../design/sublime.md)).

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-179` | Durable chat, inbox, revert, pin-sync, diff-comment, push, voice, auth-ref, and machine RPCs (`0x0080..=0x0096`) | OpenCode `packages/core`, `packages/server` | `srx-proto`, `srx-store`, `srxd` | `v0.1.0` | Supersede. Enforce strict Ed25519 signature checks and zero `rustls`, `iroh`, `wasmtime`, or `libwebkit*` inside `srxd`. |
| `FF-180` | `42`-provider (`43`-entry) offline model catalog with `OpenAiResponses`, `GoogleGemini`, and `AwsBedrockConverse` streams | OpenCode `packages/ai-rs`, `packages/ai` | `srx-llm` | `v0.1.0` | Supersede. Use zero-copy SSE parsers and keep the default router below `25 MiB` RSS. |
| `FF-181` | OpenCode built-in tools (`glob`, `grep`, `read`, `write`, `edit`, `apply_patch`, `webfetch`, `websearch`, `todowrite`, `skill`, `question`, `task`) and StreamableHTTP MCP | OpenCode `packages/core` | `srx-agent`, `srx-mcp` | `v0.1.0` | Supersede. Route tool calls through `Cedar` policy gates and confine file paths to the workspace root. |
| `FF-182` | OpenCode CLI parity (`chat`/`ask`, `sessions`, `stats`, `models`, `auth`, `machine`, `skill`, `pair-qr`, `uninstall`, `upgrade`, `-c`, `-s`, `-m`, `--agent`) | OpenCode `packages/cli` | `srx` | `v0.1.0` | Supersede. Refuse `--yolo` and `--dangerously-skip-permissions`. Store zero plaintext secrets in SQLite. |
| `FF-183` | Interactive TUI composer, `36` WCAG JSON themes, `@`/`/` pickers, `/btw` read-only drawer, and live daemon chat | OpenCode `packages/tui`, `packages/theme` | `srx-tui` | `v0.1.0` | Supersede. Keep `/btw` strictly read-only without mutation to the main transcript. |
| `FF-184` | OpenCode Desktop OS shell (`DesktopNotifier`, `KeepAwakeGuard`, `OsClipboard`, `ExternalLauncher`) and `OpenCodeDeskState` on `SharbhDesktopView` | OpenCode `packages/desktop` | `srx-sys`, `srx-ui` | `v0.1.0` | Supersede. Keep zero `unsafe` in `srx-sys::desktop` and zero Electron, Bun, or Chromium runtime code. |
| `FF-185` | Strict-CSP zero-storage `srx-web` shell (`crates/srx-web/index.html`) and `srx-voice` desktop runtime binary | OpenCode `packages/desktop/apps` | `srx-web`, `srx-voice` | `v0.1.0` | Supersede. Forbid `localStorage`, `IndexedDB`, and `ServiceWorker` in `srx-web`. |
| `FF-186` | OpenCode Mobile parity (E2EE push decrypt, P-256 device-pinned signed approvals, `Last-Event-ID` SSE, predictive echo, offline drafts, Apple and Android wiring) | OpenCode Mobile; ORCA `mobile/` | `srx-mobile`, `srx-relay` | `v0.1.0` | Supersede. Preserve the frozen 8-symbol `srx_mobile.h` C-ABI and use `X25519+HKDF+ChaCha20-Poly1305` plus loopback-only Android cleartext rules. |

### 10.6 T3 Code Control-Plane and Multi-Surface Parity (`v0.1.0` Checkpoint `0J`, `FF-187`–`FF-194`)

All rows below use clean-room `Apache-2.0` pure Rust with zero Electron, Node.js, or hosted relay lock-in from `pingdotgg/t3code`.

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-187` | Single-host Web, Desktop, Mobile, TUI, and CLI live control plane | T3 Code `apps/server`, `apps/web`, `packages/contracts` | `srx-web`, `srx-relay`, `srxd` | `v0.1.0` | Supersede. Bind loopback by default; keep zero persistent browser storage tokens (`INV-SURF-06`). |
| `FF-188` | Lifecycle CLI (`srx up`, `srx serve`, `srx status --json`, `srx connect`) and env overrides (`SRX_HOST`, `SRX_PORT`, `SRX_PORT_OFFSET`, `SRX_INSTANCE`) | T3 Code `t3` CLI | `srx`, `srx-web`, `srx-relay` | `v0.1.0` | Supersede. Default port `3773` on `srx up`/`serve`; block non-loopback bind without `--lan` or `--allow-remote`. |
| `FF-189` | Multi-agent Thread Hub (`0x00A0..=0x00A9`) with mid-thread provider/model swap and cross-agent handoff | T3 Code threads & providers | `srx-proto`, `srxd`, `srx-agent`, `srx-ui`, `srx-web`, `srx-tui` | `v0.1.0` | Supersede. Persist in `STRICT` SQLite; scrub handoff summaries with `LinearSecretMatcher`. |
| `FF-190` | Live prompt steering and message queueing per active thread (`steer` / `queue`) | T3 Code prompt queue | `srx-proto`, `srxd`, `srx-ui`, `srx-web`, `srx-tui` | `v0.1.0` | Supersede. Cap queued items (`64` per thread) and prompt bytes (`16 KiB`). |
| `FF-191` | Turn-by-turn Git checkpoints, diff summary, and guarded conversation + file revert | T3 Code checkpoint reactor | `srx-proto`, `srxd`, `srx-vcs`, `srx-ui`, `srx-web`, `srx-tui` | `v0.1.0` | Supersede. Enforce `expected_tree_oid` conflict guard before file restore; run hardened Git with hooks off. |
| `FF-192` | Worktree Git commit, policy-gated branch push, and offline PR draft hub (`0x0027..=0x0029`) | T3 Code worktree actions | `srx-proto`, `srxd`, `srx-vcs`, `srx-agent`, `srx`, `srx-web`, `srx-ui` | `v0.1.0` | Supersede. Require explicit `approval_actor` for push; block push in `AirgapLocal` mode; forbid `--force`. |
| `FF-193` | Fail-closed one-way `t3.json` importer and trust-gated worktree lifecycle hooks (`runOnWorktreeCreate`, `runOnSettle`, `stopOnSettle`, `previewUrl`) | T3 Code `t3.json` | `srx-kernel`, `srx-policy`, `srx`, `srx-ui` | `v0.1.0` | Supersede. Neutralize auto-hooks until `WorkspaceTrustDecision::Trusted`; restrict `previewUrl` to loopback HTTP. |
| `FF-194` | Default-on new-device approval gate (`CMD_PAIR_APPROVE`, `0x0055`) and BYO-subscription quota/cost telemetry | T3 Code device approval & BYOS telemetry | `srx-proto`, `srxd`, `srx-relay`, `srx-web`, `srx-ui`, `srx-mobile` | `v0.1.0` | Supersede. New remote pair tickets start unapproved (`approved = false`); require explicit approval action. |

### 10.7 Zero-RF Air-Gap Operation and Offline Transfer Bundles (`ADR-0017`, `FF-195`–`FF-199`)

All rows below land clean-room `Apache-2.0` pure Rust inside the frozen `44`-crate workspace. Rows `FF-175`–`FF-178` are defined in §10.4a ([design/sublime.md](../design/sublime.md)), and `FF-179`–`FF-194` cover Checkpoints `0I` and `0J`.

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-195` | Decoupled `IpEgress`, `CapFlags::AIRGAP_BUNDLE_V1` (`1 << 21`), `EXT_TAG_OFFLINE_DEPOT_ID` (`0x0003`), `rpc_kind` `0x0A02..=0x0A08`, `SpanBucket::OfflineTransferIo`, and `Cedar` `inv-13a`–`inv-13d` | [ADR-0017](../adr/0017-airgap.md), [design/airgap.md](../design/airgap.md) | `srx-proto`, `srx-policy`, `srx-telemetry` | `v0.2.0` | Supersede. Keep `EgressTier` discriminants (`0`, `1`, `2`) unchanged; forbid wireless proximity in `AirgapLocal`. |
| `FF-196` | Single `.srx-depot/` offline bundle format (`<= 3.5 GiB` slices, `<= 256 KiB` manifest), feature-gated `srx-sys/depot`, and fail-closed `G17.5` `id-MLDSA65-Ed25519-SHA512` seam (`srx-sandbox-sys/pqc-compsig`) | [ADR-0017](../adr/0017-airgap.md), [design/airgap.md](../design/airgap.md) | `srx-sys`, `srx-sandbox-sys`, `srx` | `v0.2.0` | Supersede. Keep `srxd` free of `depot` and `pqc-compsig`; fail closed when `libsrx_pqc_sys.a` is absent. |
| `FF-197` | Pre-pack `StreamingSecretScrubber`, `ExportScanClass`, single-use `AirgapExportReceipt`, and `KERNEL_V6_USER_VERSION = 6` (`consumed_receipts`, `quarantine_imports`) | [ADR-0017](../adr/0017-airgap.md), [design/airgap.md](../design/airgap.md) | `srx-sandbox`, `srx-store`, `srx-kernel`, `srx` | `v0.2.0` | Supersede. Store zero secret prefix hashes; seal locally before committing receipts; keep `srx-audit.db` frozen at `user_version = 1`. |
| `FF-198` | Fail-closed `srx doctor --airgap` (`--sarif`, `--json`, `--advisory`), fixed-path `bwrap`/`container` probes, Linux `"up"`/`"unknown"` and IPv4/IPv6 default route checks, and `HostRadioProbe` | [ADR-0017](../adr/0017-airgap.md), [design/airgap.md](../design/airgap.md) | `srx-sandbox-sys`, `srx-sandbox`, `srx` | `v0.2.0` | Supersede. Exit precedence `13 > 10 > 12 > 11 > 0`; zero `CoreBluetooth` linkage; never print proxy env values. |
| `FF-199` | Manifest-first single-pass `0700` quarantine (`srx bundle {export,inspect,import,promote,discard}`, `srx depot sync`), Lane A local pre-import `Cargo.lock` pins, Lane B ANSI/BiDi stripping, and `HardenedGitRunner` | [ADR-0017](../adr/0017-airgap.md), [design/airgap.md](../design/airgap.md) | `srx-sys`, `srx-onnx`, `srx-vcs`, `srx` | `v0.2.0` | Supersede. Omit two-pass `srx bundle verify`; reuse `is_allowed_hub_spdx`; block multi-file ONNX external data from Lane A. |

### 10.8 Orthogonal BLE 5 Proximity Mesh (`ADR-0018`, `FF-200`–`FF-202`)

All rows below land clean-room `Apache-2.0` pure Rust inside the frozen `44`-crate workspace behind default-off `--features proximity-ble`.

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-200` | Desktop GATT-only `srx-proximity` worker (`--features proximity-ble`), `srxd` `ProximitySupervisor`, `deny.toml` bans (`btleplug`, `bluer`, `libdbus-sys`), and `srx-sandbox-sys --features proximity-os` seam | [ADR-0018](../adr/0018-proximity.md), [design/proximity.md](../design/proximity.md) | `srx-collab`, `srxd`, `srx-sandbox-sys` | `v0.3.0` | Supersede. Disabled systems incur `0 MiB` idle RSS; keep `srxd`, `srx-ui`, and `Prangri` free of BLE and D-Bus libs. |
| `FF-201` | `ForegroundManual` session-TTL pairing (`4 h` default, `24 h` max), `Cedar` `inv-13d` + `inv-14a`, `ProximityConfig`, and `srx proximity {enable,disable,status,pair,enqueue}` CLI | [ADR-0018](../adr/0018-proximity.md), [design/proximity.md](../design/proximity.md) | `srx-proto`, `srx-policy`, `srx-kernel`, `srx` | `v0.3.0` | Supersede. `AirgapLocal` forbids proximity; enforce `0x2A00` and controller-power disclosures; reject `CarrierRelay` in v1. |
| `FF-202` | `WanFrame`/`MailboxEntry`/`X25519`+`ChaCha20-Poly1305`/`SSHSIG` sealing, `bao-tree` `1–4 KiB` SACK resume (`64/256 KiB` caps), and aggregated `AuditCategory::ProximityDtn` rollups | [ADR-0018](../adr/0018-proximity.md), [design/proximity.md](../design/proximity.md) | `srx-collab`, `srx-store`, `srx-telemetry` | `v0.3.0` | Supersede. Zero per-packet reject rows in `srx-audit.db`; print `srx bundle export --change <id>` above `256 KiB`; keep `SRX_MOBILE_ABI_VERSION = 1` frozen. |

### 10.9 Offline Containment Proof (`FF-203`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-203` | Standalone `srx verify drill` (`sharbh.attack-proof/v1`), hidden `srx __drill-probe`, `cargo xtask bench proof`, `srx-oracle` promotion (`V01_CLI_BINS = 9`), release auto-merge, and signed `/benchmarks/` multi-OS proof table (`0 B` JS/WASM) | [design/proof.md](../design/proof.md), [specs/verify.md](../specs/verify.md) | `srx`, `srx-sandbox`, `srx-kernel`, `srx-oracle`, `srx-xtask`, `srx-site` | `v0.1.0` | Supersede. Loopback sockets and synthetic canary only; preserve `K-INV-15` and `OS-Peer` isolation; disclose host OS `egress_enforcement` honestly. |

### 10.10 Compute and Inference Mesh (`ADR-0022`, `FF-208`–`FF-212`)

Rows `FF-204`–`FF-207` cover Zed and Zed Delta parity. All rows below land clean-room `Apache-2.0` pure Rust inside the frozen `44`-crate workspace behind default-off `--features compute-mesh`.

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-208` | Mesh DTOs, `CapFlags::COMPUTE_MESH_V1` (`1 << 24`), `EXT_TAG_MESH_JOB_CTX` (`0x0005`), `rpc_kind` `0x0B00..=0x0B0F`, `TargetKind::MeshPeer = 6`, `SpanBucket::MeshOffload = 8`, `HoldReason` (`HOLD_EXIT_CODE = 75`), `DaemonRuntime::handshake` cap intersection, and `Cedar` `inv-15a`–`inv-15e` | [ADR-0022](../adr/0022-mesh.md), [design/mesh.md](../design/mesh.md), [specs/proto.md](../specs/proto.md) | `srx-proto`, `srx-policy`, `srx-telemetry`, `srxd` | `v0.4.0` | Supersede. Intersect handshake flags strictly; fail closed over `base-permit-safe-defaults`; keep `PairCreateReq` unchanged. |
| `FF-209` | `KERNEL_V7_USER_VERSION = 7` (`65` tables: `resource_grants.lease_origin`, `mesh_peer_trust`), `ResourceLeaseBroker::request_slot_or_preempt`, decoupled `srxd` `MeshSupervisor` (`SIGKILL` + `<= 500 ms` reap + `60 s` cooldown), `AuditCategory::MeshEvent`, and tighten-only `[mesh]` `MeshConfig` | [ADR-0022](../adr/0022-mesh.md), [design/mesh.md](../design/mesh.md), [specs/kernel.md](../specs/kernel.md) | `srx-kernel`, `srx-store`, `srxd` | `v0.4.0` | Supersede. Send zero OS signals from `srx-store`; keep `srx-audit.db` frozen at `user_version = 1`; reject lower-layer widening. |
| `FF-210` | Persistent `srx-mesh` worker (`--features compute-mesh`, `0 MiB` idle RSS when disabled), `IrohBlobNode::start_with_mesh` multiplexing `iroh_blobs::ALPN` and `sharbh/mesh/1` (`12`-byte `SRXM` header), `5 s` heartbeat / `15 s` TTL, `SelfHostedIrohRelay` `16 MiB` / `256 MiB` UTC-day caps, and atomic rename-before-BLAKE3 blob verification | [ADR-0022](../adr/0022-mesh.md), [design/mesh.md](../design/mesh.md), [specs/collab.md](../specs/collab.md), [ADR-0016](../adr/0016-blobs.md) | `srx-collab`, `srxd` | `v0.4.0` | Supersede. Disable TOFU; keep `iroh` and `rustls` out of `srxd`, `srx-ui`, and default `srx-collab`. |
| `FF-211` | `FederatedDispatchRouter` mesh scoring, `DeterministicTarArchive`, `cache_ledger` (`srx-compute-v1`, `16 GiB`, `90%` LRU), `TeamPeer` clean-`HEAD` plus `LinearSecretMatcher` guard, and `srx-llm` `PersonalMeshSupervised` with strict JSON schema, grammar table, and `traceparent` | [ADR-0022](../adr/0022-mesh.md), [design/mesh.md](../design/mesh.md), [specs/compute.md](../specs/compute.md), [ADR-0011](../adr/0011-inference.md) | `srx-remote`, `srx-llm` | `v0.4.0` | Supersede. Reject dirty worktrees (`exit 75`), traversal tars, and silent model downgrades; require opt-in `private_scope = "personal-fleet"` for `LocalPrivate` offload. |
| `FF-212` | `srx mesh` (`setup`, `enable`, `disable`, `status`, `pause`, `evict`, `explain`, `diag`) CLI, `srx pair --trust/--capabilities` (`CMD_MESH_UPDATE_PEER_TRUST`), and headless `srx-kit` mesh UI state types | [ADR-0022](../adr/0022-mesh.md), [design/mesh.md](../design/mesh.md) | `srx`, `srx-kit` | `v0.4.0` | Supersede. Keep `srx-kit` and `srx-ui` free of `iroh`, `rustls`, and `candle`; use `MeshPeerTrustUpdateReq` on `0x0B0E`. |

### 10.11 Adaptive Fidelity and Morphing UI (`FF-213`–`FF-216`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-213` | Pure-data `srx-kit::morph` (`F0`–`F4`, `TierRange`, `MorphPolicyEngine`, `MorphSliderState`, `BackdropMode`, `EffectIntent`) and `srx-proto::FidelityProfile` | [design/morph.md](../design/morph.md) | `srx-proto`, `srx-kit` | `v0.1.0` | Supersede. Integer-only, `wasm32`-clean, zero ADE-domain imports; ready for Stage-2 `Prangri` reuse. |
| `FF-214` | Uncapped display-native VRR pacing (`PacingTier::InteractiveNative { refresh_mhz }`), `CADisplayLink` `CAFrameRateRange`, and display-relative `srx-drive`/`srx-verify` budgets | [design/morph.md](../design/morph.md) | `srx-kit`, `srx-ui`, `gpui_platform_apple`, `srx-drive`, `srx-verify` | `v0.1.0` | Supersede. Zero `60 Hz` or `120 Hz` hard ceiling; pause at `Dormant0Hz` when idle. |
| `FF-215` | Dual UI leases (`UiCore` `Interactive=3`, `UiEffects` `Batch=1`, no `30 s` promote, `single_gpu_cap=0`), `MORPH_FIDELITY_V1 = 1 << 23`, `CMD_UI_PRESSURE_SUBSCRIBE/PUSH`, and `INV-SURF-02` `[surface]`/`[ui]` repo lockdown | [design/morph.md](../design/morph.md) | `srx-proto`, `srx-kernel`, `srx-store`, `srxd`, `srx-sys` | `v0.1.0` | Supersede. Fail closed to `<= Balanced` when probes report `Unsupported`; reject repo `[surface]`/`[ui]` keys. |
| `FF-216` | Linear-light Zone-1 `zone1_scrim_alpha_min`, Zone-0 pixel-invariance gate, desktop/TUI Morph Sliders, `srx` `--fidelity-profile`/`--backdrop-mode`/`doctor`, and `srx-site` Layer A FX popover (`0 B` JS) | [design/morph.md](../design/morph.md) | `srx-docgen`, `srx-icons`, `srx`, `srx-tui`, `srx-ui`, `srx-site` | `v0.1.0` | Supersede. Keep Zone 0 opaque (`a == 255`); keep standard web routes at `0 B` JS/WASM. |

### 10.12 Sharbh Identity Core and Two-Vault Sync (`ADR-0025`, `FF-217`–`FF-222`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-217` | Local `SrxId` genesis (`BLAKE3`), `NodeID` `BindIntent` cross-signing, and reversible `srx id unlink` | [ADR-0025](../adr/0025-identity.md), [design/identity.md](../design/identity.md) | `srx-proto`, `srx-collab`, `srxd`, `srx` | `v0.2.0` | Supersede. Keep `AirgapLocal` zero-account default and `0 MiB` added idle RSS when unlinked. |
| `FF-218` | Three-role key custody, causal DAG `IdLog` (`entry_hash PRIMARY KEY`), non-rewindable `srx-identity.db`, and revocation-dominates merge | [ADR-0025](../adr/0025-identity.md), [specs/kernel.md](../specs/kernel.md) | `srx-store`, `srx-collab`, `srx-kernel` | `v0.2.0` | Supersede. Enforce `0600`, `O_NOFOLLOW`, `ABORT` triggers, and `KeyEquivocationDetected`. |
| `FF-219` | `32 B` `SRX-RK1-` Recovery Kit (Base32+CRC32C), `SECRET_PREFIXES` redaction, deterministic `X25519`/`X-Wing` expansion, and `65_536 KiB` KDF cap | [ADR-0025](../adr/0025-identity.md), [specs/kernel.md](../specs/kernel.md) | `srx-policy`, `srx-collab`, `srx-sandbox` | `v0.2.0` | Supersede. Never log raw `SRX-RK1-` seeds; keep peak KDF memory `<= 128 MiB`. |
| `FF-220` | Vault `0` (`AppearanceWallboard`) `O(N)` `ChaCha20-Poly1305` envelope, detached non-`TvKiosk` `Ed25519` writer sig, and `inv-6`/`inv-16b` | [ADR-0025](../adr/0025-identity.md), [specs/collab.md](../specs/collab.md) | `srx-policy`, `srx-collab`, `srx-relay` | `v0.2.0` | Supersede. Keep `ring` behind `identity-sync`; reject TV writes (`TvWriteRejected`). |
| `FF-221` | Vault `1` (`Workspace`) sync, `4 KiB`/`64 KiB` padded `BlindMailboxEnvelope`, and opaque `IdentitySync` `EncryptedPushBox` | [ADR-0025](../adr/0025-identity.md), [specs/collab.md](../specs/collab.md) | `srx-collab`, `srx-relay`, `srx-policy` | `v0.2.0` | Supersede. Deny TV access (`inv-16a`) and `AirgapLocal` sync (`inv-16c`). |
| `FF-222` | `srx id` CLI, `srx doctor --identity`, `0x0D70..=0x0D78` RPCs, `DaemonStatus::identity_active`, and `srx_kit::TvEnrollmentView` | [ADR-0025](../adr/0025-identity.md), [specs/surfaces.md](../specs/surfaces.md) | `srxd`, `srx`, `srx-kit` | `v0.2.0` | Supersede. Keep `K-INV-15` walls, `ConfigLayer`, and `SRX_MOBILE_ABI_VERSION = 1` intact. |

### 10.13 Sensitive Identity Vaults and Recovery Rotation (`ADR-0027`, `FF-223`–`FF-225`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-223` | Vault `2` (`SecurityPolicy`) mandatory `Ed25519` `ApprovalReceipt` (`srx.bio.v1`) apply gate, `inv-16e`, and `CMD_ID_POLICY_APPLY` (`0x0D7B`) | [ADR-0027](../adr/0027-vaults.md), [design/identity.md](../design/identity.md) | `srx-proto`, `srx-policy`, `srx-collab`, `srxd` | `v0.3.0` | Supersede. Deny silent policy applies (`ApprovalReceiptRequired`); keep `TvKiosk` and `AirgapLocal` blocked. |
| `FF-224` | Vault `3` (`Secrets`) static BYOK-only entries, JIT `<= 300 s` unwrap with two-tier attestation (`inv-16f`), `RecoveryKeySet` rotation checklist, and `CMD_ID_RECOVERY_ROTATE` (`0x0D79`) | [ADR-0027](../adr/0027-vaults.md), [design/identity.md](../design/identity.md) | `srx-proto`, `srx-policy`, `srx-store`, `srx-collab`, `srxd` | `v0.3.0` | Supersede. Reject OAuth cookies, `disk_persist`, and `min_envelope_ver` downgrade. |
| `FF-225` | Vault `4` (`HistoryMemory`) Merkle chunks, `vault-history-scrub` `StreamingSecretScrubber` gate, quarantined `memory_facts`, signed `VaultPurgeChunk` tombstones, and `CMD_ID_VAULT_PURGE_CHUNK` (`0x0D7A`) | [ADR-0027](../adr/0027-vaults.md), [design/identity.md](../design/identity.md) | `srx-proto`, `srx-store`, `srx-collab`, `srxd` | `v0.3.0` | Supersede. Keep `srx-collab` `default = []`; enforce `ABORT` triggers on `vault_purge_tombstones`. |

### 10.14 Post-Quantum `X-Wing`, Stateless Federation, and Multi-Profile Isolation (`ADR-0031`, `FF-226`–`FF-228`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-226` | `X-Wing` hybrid DEK wrap (`envelope_ver = 2`) behind opt-in `identity-pqc` (`srx-sandbox-sys::pqc`), deterministic `SRX-RK1-` upgrade, and `enforce_min_envelope_ver` | [ADR-0031](../adr/0031-federation.md), [ADR-0010](../adr/0010-pqc.md) | `srx-proto`, `srx-collab`, `srx-sandbox-sys` | `v0.4.0` | Supersede. Fail closed without archive (`srx_pqc_sys_linked`); reject downgrades (`EnvelopeDowngradeRejected`). |
| `FF-227` | Stateless `OIDC/JWKS` (`EdDSA`/`Ed25519`), `did:web`, `RFC 8628` device-flow contracts, `Cedar` `inv-16g`, `federated_bindings` (`v3` revoke-only), and `0x0D7C..=0x0D7E` RPCs | [ADR-0031](../adr/0031-federation.md), [design/identity.md](../design/identity.md) | `srx-proto`, `srx-policy`, `srx-store`, `srx-collab`, `srxd` | `v0.4.0` | Interop. Reject `alg:none`, IP/loopback `did:web`, untrusted rank, `AirgapLocal`, and `TvKiosk`. |
| `FF-228` | Multi-profile filesystem isolation (`<state_dir>/profiles/<slug>`), strict slug validator, `CMD_ID_PROFILE_LIST` (`0x0D7F`), and `srx id profile` CLI | [ADR-0031](../adr/0031-federation.md), [design/identity.md](../design/identity.md) | `srx-proto`, `srx-store`, `srxd`, `srx-relay`, `srx` | `v0.4.0` | Supersede. Enforce isolated `srx-identity.db` and `.identity-admin.seed` per profile; reject symlinks and traversal. |

### 10.15 Logseq Outliner Core and Multi-Surface Parity (`FF-229`–`FF-232`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-229` | Dual-grammar lossless `BlockTree`, dormant `srx-index` SQLite `STRICT` `graph_*` tables, flat `{{query ...}}` (`<= 2` joins), `OutlinerPatchFile` (`0x0817`), and `srx journal`/`srx notes` CLI | [design/outliner.md](../design/outliner.md) | `srx-proto`, `srx-editor`, `srx-index`, `srxd`, `srx-policy`, `srx` | `v0.1.0` | Supersede. Explicit vault markers only; `expected_blake3` CAS; `LinearSecretMatcher` auto-save pause; zero `tree-sitter` in `srx-index`. |
| `FF-230` | Peer `MainStage` `DocsOutline` view, Hybrid Live-Preview, `ToolId::BlockStack` in `ToolDrawer`, static click-to-focus embed cards, 1–2 hop neighbor explorer, `srx-tui` `/journal` and `/outliner`, and read-only TV kiosk KPI tile | [design/outliner.md](../design/outliner.md) | `srx-kit`, `srx-ui`, `srx-tui` | `v0.1.0` | Supersede. Keep `ThreadFirst` default and `PART_REGION_COUNT = 6`; zero `rusqlite`/WebKit in `srx-ui`; `ApprovalModal` keeps priority in TUI. |
| `FF-231` | Zero-storage `srx-web` `0 B JS` SSR routes, sandboxed asset validation, `srx-mobile` thin tail-appended `postcard` frames, and passive pure-Rust `srx import logseq` EDN importer | [design/outliner.md](../design/outliner.md) | `srx-kit`, `srx-kernel`, `srx-web`, `srx-mobile`, `srx` | `v0.1.0` | Supersede. `0 B` browser storage (`FF-185`); frozen 8-symbol `srx_mobile.h`; strip `:custom.js`/`:macros`/`:view`; guard `SafetyCapsuleLock`. |
| `FF-232` | Static `0 B JS` `srx-site` routes (`/outliner/`, `/migrate/logseq/`, `/learn/play/outliner/`, `/features/outliner/`), clean-room `dossiers/logseq/README.md`, and `srx-drive` gates `VER-SURF-85`–`92` | [design/outliner.md](../design/outliner.md), [dossiers/logseq/README.md](../dossiers/logseq/README.md) | `srx-site`, `srx-drive` | `v0.1.0` | Supersede. `AGPL-3.0` Logseq excluded strictly; zero code, prompt, or schema reuse. |

### 10.16 OpenCode Minimal Shell, SSE v2 Push Broker, and Dual-Lane Mobile Reducer (`FF-233`–`FF-236`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-233` | Desktop `self.oc` unification, `session-headers.v1.json` (`0o600`), 4-entry session LRU, real `Dormant0Hz` observers, and `ExternalLauncher` sensitive-path guards | [design/opencode.md](../design/opencode.md), [design/workbench.md](../design/workbench.md) | `srx-ui`, `srx-sys` | `v0.1.0` | Supersede. Reject repo-local launcher overrides (`INV-SURF-02`); block `.env`, `.ssh`, and `*.pem`. |
| `FF-234` | Confined workspace file, diff, and browser RPCs (`0x00C2..=0x00C8`), `AirgapLocal` zero-DNS enforcement, `WebviewSupervisor` 60 s reap plus 3-crash breaker, and `srx-webview` raster/metadata-only PDF worker | [design/opencode.md](../design/opencode.md), [specs/surfaces.md](../specs/surfaces.md) | `srxd`, `srx-webview`, `srx-store` | `v0.1.0` | Supersede. Enforce `O_NOFOLLOW`, `O_NONBLOCK`, `<= 10 MiB` file cap, and `<= 16 MiB` RGBA cap. |
| `FF-235` | `srx-relay` `0x00CE` (`OPENCODE_SYNC_V1`) `DaemonEventBroker`, `/api/v1/events/sse?protocol=v2`, `Authorization: Bearer`, `Last-Event-ID`, `GET /api/v1/media/blob`, and `0 B JS` web/TUI/site parity | [design/opencode.md](../design/opencode.md), [specs/surfaces.md](../specs/surfaces.md) | `srx-relay`, `srx-web`, `srx-tui`, `srx-site` | `v0.1.0` | Supersede. Enforce `<= 10 MiB` blob cap, `nosniff`, `sandbox` CSP, and zero browser storage. |
| `FF-236` | `0x00CF` P-256 device-signed approval check with atomic nonce replay denial, dual-lane `libsrx_mobile` (`64`-cap coalesced deltas plus non-droppable `ApprovalReady`, `OSC 52` strip), and native iOS/Android `0600` temp media cleanup | [design/opencode.md](../design/opencode.md), [specs/surfaces.md](../specs/surfaces.md) | `srxd`, `srx-mobile`, `srx-drive` | `v0.1.0` | Supersede. Keep frozen 8-symbol `srx_mobile.h`; wipe temp files on `SuspendNow` and `DeviceRevoked`. |

### 10.17 Logseq Advanced Parity Extension (`FF-237`–`FF-240`)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture & Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-237` | Stratified `#+BEGIN_QUERY` Datalog (`0x0818`) and lossless `OrgOutliner` grammar for `.org` files inside marked vaults | [design/outliner.md](../design/outliner.md) | `srx-proto`, `srx-editor`, `srx-index`, `srxd`, `srx` | `v0.4.0` | Supersede. Cap strata at `3`, joins at `6`, depth at `8`; reject `:view` with `VIEW_LAMBDA_FORBIDDEN`; zero Babel exec. |
| `FF-238` | Integer `SM-2` SRS (`#card`) scheduler, `vault_id`-partitioned `graph_srs_cards` table (`INDEX_SCHEMA_VERSION = 3`), and six-surface review | [design/outliner.md](../design/outliner.md) | `srx-proto`, `srx-index`, `srxd`, `srx-kit`, `srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx` | `v0.4.0` | Supersede. Clamp `ease_bp` to `1300..=3500` and `interval_days` to `0..=36500`; keep frozen 8-symbol `srx_mobile.h`. |
| `FF-239` | Deterministic force Graph View (`0x081B`), bounded YAML Whiteboards (`0x081C..=0x081D`), passive `.edn` import, and PDF ink sidecars (`0x081E..=0x081F`) | [design/outliner.md](../design/outliner.md) | `srx-proto`, `srx-index`, `srxd`, `srx-kit`, `srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx` | `v0.4.0` | Supersede. Zero YAML anchors or SVG scripts; `expected_blake3` CAS and `LinearSecretMatcher`; keep source PDF bytes untouched; keep `srxd` free of `srx-kit`. |
| `FF-240` | Opt-in Cedar-gated live embeds (cap `2`), `WASI 0.3` `outliner-extension` WIT world, and `srx-drive` gates `VER-SURF-94`–`97` | [design/outliner.md](../design/outliner.md) | `srx-wit`, `srx-wasm`, `srx-policy`, `srx-ui`, `srx-drive`, `srx-site` | `v0.4.0` | Supersede. Static default; Web, Mobile, Tablet, and `TvKiosk` stay static; zero `wasi:filesystem/*` imports; `0 B` browser storage. |

---

## 11. Canonical 44-Crate Multi-Binary Mapping

| Parent Crate | Sub-Binaries / Feature Gates | Milestone |
| :--- | :--- | :--- |
| `srx-sandbox` | `srx-proxy` (`--features proxy`, holds OS-keyring broker + HTTPS egress), `srx-jail` (`--features jail`) | `v0.1.0` (`0B`) |
| `srx-llm` | Default lean HTTP/UDS router (`<25 MiB` RSS); optional `srx-llm-local` `[[bin]]` behind `--features local-infer` (preserves 44-crate cap) | `v0.1.0` (`0C`) / `v0.2.0+` |
| `srx-sys` | Core OS primitives (zero GUI/HTTP); optional `--features desktop` (`tray`, `notifications`, `power`, `clipboard`) | `v0.1.0` (`0A` / `0D`) |
| `srx-collab` | Optional `--features collab-livekit` (isolated `livekit-webrtc`); optional `srx-mesh` (`--features compute-mesh`); optional `srx-proximity` (`--features proximity-ble`) | `v0.1.0` (`0H`) / `v0.3.0` / `v0.4.0` |

Full `44`-crate partition (`38 + 3 + 0 + 3 = 44`) lives in [design/roadmap.md](../design/roadmap.md).

---

## 12. Explicitly Cut and Refused Anti-Features

Sharbh refuses every item below for security, license, reliability, or architecture reasons.

| Refused Item | Source Repo and Path | Reason for Exclusion |
| :--- | :--- | :--- |
| `star-nag` prompts and PostHog analytics | ORCA `src/main/star-nag`, `src/main/telemetry` | Sharbh ships zero telemetry phone-home and zero growth nags. |
| Private `onorca.dev` and `orca-cloud` dependency | ORCA `src/main/connector-cloud`, `cloud/` | Self-hosted `srx-relay` replaces private cloud brokers. |
| `foreign-sqlite-readers` cookie/DB and `chat.db` harvest | ORCA `src/main/foreign-sqlite-readers`, `src/main/imessage` | Cookie, DB, and Full Disk Access reads break user trust boundaries. |
| Unsigned dynamic mobile web shell | ORCA `mobile/` | Mobile apps ship compiled signed code (`libsrx_mobile.{a,so}`) only. |
| Default `Full access` execution mode | ORCA `src/main/agent-launch` | Sharbh defaults to sandbox tier with explicit consent for escalation. |
| Non-permissive STT weights (`NVIDIA Open Model`, `FunASR`, `OpenMDW-1.1`) | ORCA `src/main/speech` | The Sharbh license allowlist (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `CC-BY-4.0` with attribution) excludes these weights. |
| AppKit/KVO Objective-C runtime swizzles | ORCA `native/macos-*`; RSCode `accessibility.rs`, `touch_bar.rs` | Swizzles break across OS updates and violate safe native Rust design. |
| Unverified JAR and `scrcpy` binary downloads | ORCA `src/main/emulator` | Supply-chain risk. Sharbh requires Ed25519-signed manifest pins. |
| Electron, Node.js runtime, and `32` npm patches | ORCA root runtime | Violates pure-Rust low-RSS design (`ADR-0001`). |
| Six-language native helper sprawl | ORCA `native/*` | Typed Rust `-sys` crates consolidate OS adapters. |
| VS Code `exthost` (Bun runtime) | RSCode `docs/extension-host.md` | Capability-sandboxed `WASI 0.3` plugins (`srx-wasm`, `srx-wit`) replace it. |
| `textmate` and C `onig` regex engine | RSCode `docs/tree-sitter.md` | Native compiled `tree-sitter` grammars replace C Oniguruma. |
| `treesitter` `wasmtime` fallback in editor loop | RSCode `docs/tree-sitter.md` | JIT adds latency in the edit loop. Native grammars only. |
| Legacy `state.vscdb` and `.vscode` precedence | RSCode `docs/settings-and-storage.md` | `STRICT` SQLite (`srx-store`) and closed `ConfigLayer` replace it. |
| Vendored `OFL-1.1` fonts in UI crate | RSCode `gpui-fast` | The Cargo allowlist excludes `OFL-1.1`. Load system fonts or external assets. |
| In-process OS WebViews | RSCode `docs/webviews.md` | Weak isolation and Wayland faults. Use out-of-process `srx-webview` (`v0.1.0` `0F`). |
| Unpinned `sign.rs` and uncapped `zip.rs` | RSCode `port/tools` | Signature bypass and zip-bomb DoS risk. Enforce Ed25519 pins and caps. |
| `ghostty_vt` as default VT backend | RSCode `docs/terminal.md`; ORCA `src/main/ghostty` | Keep `alacritty_terminal` default; `ghostty-vt` stays opt-in in `v0.2.0`. |
| Plaintext SQLite secrets (`AccountTable`, `CredentialTable`, `EnvSecretTable`) | OpenCode `packages/core`, `packages/effect-drizzle-sqlite` | Security defect. Hold secrets in OS keychain/DPAPI via `srx-proxy --broker`. |
| OpenTunnel plaintext `token`/`private-key.pem` and CT-log leak | OpenCode `packages/server`, `packages/identity` | Leaks keys into Certificate Transparency logs and plaintext files. |
| External Cloudflare Workers push-relay lock-in | OpenCode `packages/server` | Self-hosted `srx-relay` (`v0.1.0` `0E`) replaces it. |
| Zero-tests desktop policy (`arch-check.sh` Rule 7) | OpenCode `packages/desktop` | Sharbh enforces unit, integration, and `srx-drive` visual/perf gates. |
| `--yolo` and `--dangerously-skip-permissions` flags | OpenCode `packages/cli` | Violates fail-closed posture. No global bypass flag exists in `srx`. |
| Bundled TypeScript/Bun backend (`opencode-ai`) | OpenCode `packages/opencode` legacy / `packages/core` | Pure-Rust `srxd` and `srx-agent` replace it. |
| `psychoscript` embedded scripting VM | OpenCode `packages/core` | Unneeded attack surface. Declarative templates and `srx-wasm` (`v0.4.0`) replace it. |
| Unsandboxed stdio MCP servers | OpenCode `packages/core` | Every stdio MCP process runs inside `srx-sandbox` with tool grants. |
| `MPL-2.0` `UniFFI` and `cbindgen` | Legacy drafts | The Sharbh license allowlist excludes `MPL-2.0`. Use pure `extern "C"` `srx_mobile.h`. |
| Bare `+++` TOML frontmatter for `plan/` tasks | Brainstorm fork ([plan.md](./plan.md)) | GitHub `cmark-gfm` collapses `+++` lines and turns `# comments` into `<h1>`. Use fenced `toml` block (`<!-- srx:plan:meta -->`). |
| Bidirectional Jira/Linear Markdown mirror sync (`v0.2.0`) | Brainstorm fork ([plan.md](./plan.md)) | Creates sync loops and excessive commits. Ship one-way import and `external_ref` links in `v0.2.0`. |
| Out-of-process `srx-webview` Gantt chart (`v0.2.0`) | Brainstorm fork ([plan.md](./plan.md)) | Agent schedules follow dependency waves, not calendar dates. Use DAG waves and optional native `gpui` timeline. |
| Dual-master `refs/sharbh/{issues,boards}/*` COBs + `plan/` | Brainstorm fork ([plan.md](./plan.md)) | Creates split-brain merge loops. Subsume those COBs into `plan/` sharded `loro` CRDT in `v0.3.0`. |
| Copyleft Zed crates (`crates/rope`, `sum_tree`, `crates/editor`, `crates/collab`) | `zed-industries/zed` (`GPL-3.0`/`AGPL-3.0`) | Clean-room `Apache-2.0` boundary (`AGENTS.md` §1) forbids copyleft core code. |
| Zed Cloud billing, telemetry, and hosted-only collab server | `zed-industries/zed` `crates/cloud_*`, `crates/telemetry` | Zero-telemetry, local-first, and self-hosted policy excludes SaaS lock-in. |
| Regex shell-string tool allowlists and unguarded tar symlink unpack | `zed-industries/zed` (`CVE-2026-27976`, `CVE-2026-44465`, `CVE-2026-44461`) | Replaced by `srx-sandbox`, `Cedar`, typed `argv`, and symlink-safe extraction. |
| Electron and Node.js `t3` runtime shell | `pingdotgg/t3code` `apps/desktop`, `apps/server` | Violates pure-Rust low-RSS design (`ADR-0001`); replaced by `srxd`, `srx-web`, `srx-ui`, and `srx-mobile`. |
| Unsandboxed `t3.json` auto-exec hooks on untrusted repos | `pingdotgg/t3code` `t3.json` (`runOnWorktreeCreate`, `runOnSettle`) | Arbitrary code execution risk; neutralized until explicit `WorkspaceTrustDecision::Trusted`. |
| Hosted `T3 Connect` SaaS relay default | `pingdotgg/t3code` `t3 connect` | Zero-SaaS posture keeps `AirgapLocal` default and opt-in self-hosted `srx-relay` (`iroh` P2P). |
| Fragile screen-scrape wrappers over vendor CLIs | `pingdotgg/t3code` provider wrappers | Replaced by typed `srx-llm`, `ACP v2`, and sandboxed `ByoExecutionTier`. |
| Embedded Python `3.8` plugin host | Sublime Text plugin runtime | Excluded for security and RSS; replaced by capability-sandboxed `WASI 0.3` plugins (`srx-wasm`, `srx-wit`). |
| C `onig` regex engine in editor loop | Sublime Text / TextMate grammars | Replaced by bounded linear-time `regex` and compiled `tree-sitter` grammars. |
| Unsafe `memmap2` file paging | Desktop large-file viewers | SIGBUS risk on truncation; replaced by safe `PagedBuffer` (`FileFingerprint` check) in `srx-editor`. |
| `.sublime-build` shell execution on import | Sublime Text project files | Untrusted code execution risk; rejected during passive `srx import sublime`. |
| Browser persistent storage in `srx-web` | Web IDE clients (`localStorage`, `IndexedDB`, `ServiceWorker`) | Excluded by `FF-185` and `validate_bundle_hygiene`; state stays ephemeral in memory. |
