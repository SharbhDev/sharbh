# Sharbh Zed Editor, Zed Delta Provenance, Security Hardening, and Multiplayer Threads

* **Author:** Sarvex ☠ Jatasra (`@sarvex`)
* **Version:** `0.0.1`
* **Status:** Implemented (Waves 1–10, Security Hardening, and Multiplayer Threads)
* **Date:** 2026-12-26
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Workbench RFC](./workbench.md) | [Shell Pointer](./shell.md) | [Surfaces Spec](../specs/surfaces.md) | [Kernel Spec](../specs/kernel.md) | [Protocol Spec](../specs/proto.md) | [Collab Spec](../specs/collab.md) | [Specification Index](../specs/README.md) | [Feature Freeze](../features/freeze.md) | [Workspace Rules](../AGENTS.md)

This document specifies clean-room `Apache-2.0` parity for **Zed Editor** and **Zed Delta** (`FF-155`–`FF-166`, `FF-204`–`FF-207`) across Sharbh surfaces.
It also specifies six security hardening changes, safe PDF action scans, and **Multiplayer Threads** over `srx-collab`.
It excludes all `GPL-3.0` and `AGPL-3.0` code (`zed`, `delta-claude`), proprietary `DeltaDB`, Zed Cloud billing, and telemetry.

```mermaid
flowchart LR
    Cfg["Passive .zed JSONC (srx-kit)"] --> Ui["Desktop GPUI (srx-ui)"]
    Cfg --> Tui["Terminal TUI (srx-tui)"]
    Cfg --> Web["Zero-JS Web /delta (srx-web)"]
    Daemon["srxd (0x00B8..0x00BF, 0x00D0..0x00D4)"] --> Ui
    Daemon --> Tui
    Daemon --> Web
    Daemon --> Mobile["Mobile Companion (srx-mobile)"]
    Daemon -->|"on-demand UDS"| Collab["srx-collab-worker (iroh, CRDT, AV)"]
    Vcs["srx-vcs DeltaLog"] --> Cli["CLI srx zed and srx delta"]
```

---

## Single-Authority Shell Reconciliation

[workbench.md](./workbench.md) Wave 3 is the single authority for the Sharbh `v0.1.0` default shell.
It supersedes shell rules from earlier drafts of `design/zed.md` and [shell.md](./shell.md).
This document defers the items below to [workbench.md](./workbench.md) Wave 3:

* Six `PartRegion` entities (`TopBar`, `WorkspaceRail`, `MainStage`, `ToolDrawer`, `TerminalDock`, and `StatusBar`, where TV kiosks keep `StatusBar` visible per `INV-SURF-10`).
* Unified tool routing across `Open File`, `Review`, `Terminal`, `Browser`, `Media`, `Plugins`, and `Background Tasks`.
* Single layout file `workbench-layout.v2.json` (`0o600`, `O_NOFOLLOW`, atomic rename, and `.bak` rotation).
* Disjoint shell opcodes `0x00C2..=0x00CD` and `CapFlags::SHELL_DRAWER_V1 = 1 << 29` (after `QUOTA_POOL_V1 = 1 << 28`).
* `v0.1.0` `srx-webview` boundary under [ADR-0001](../adr/0001-ui.md): zero embedded WebViews and zero DNS resolution inside `srxd`.
* Frame-0 cold start (`< 100 ms`), `Dormant0Hz` idle pacing, uncapped variable refresh rate (`FF-214`), and `60 s` idle worker reap TTL in `ConfigLayer` (`~/.config/srx/config.toml`).
* Compile-time dependency walls via `cargo xtask gui wall` and `cargo xtask gui linked-libs` (`crates/srx-xtask/src/gui.rs`).
* Frozen 8-symbol `srx_mobile.h` C-ABI and `postcard` tail append order.

> [!NOTE]
> `design/zed.md` does not redefine `PartRegion`, `ToolId`, `workbench-layout.v2.json`, or cross-process RGBA pixel transport.
> This document covers Zed parity, six security fixes, PDF stream scans, and **Multiplayer Threads**.

---

## 1. Surface Coverage (Implemented Waves 1–10)

| Surface | Crate | Capabilities | Security Boundary |
| :--- | :--- | :--- | :--- |
| Core Configs | `srx-kit` | Passive JSONC importers for `settings.json`, `keymap.json`, `debug.json`, `snippets/*.json`, and `themes/*.json`. | Tighten-only merge (limits can only become stricter). Strips unsafe keys, environment overrides, and cloud URLs. |
| Provenance Engine | `srx-vcs` | Causal `DeltaLog` keyed on `ChangeId` and `patch_hash`, `ACP v2` event bridge, `Agent Blame`, virtual worktrees, and immutable rewind. | Keyed BLAKE3 prompt digests only. Refuses `delta.dev`, `zed.dev`, and `zed.industries`. |
| Daemon RPC | `srx-proto`, `srxd` | Live `CMD_DELTA_*` (`0x00B8`–`0x00BF`) and `CMD_COLLAB_*` (`0x00D0`–`0x00D4`, `COLLAB_LIVE_V1 = 1 << 31`) RPCs, atomic `delta_state.json`, and confined `srx-collab-worker` supervision with `60 s` idle reap. | `srxd` denies `SocketPlane::Worker` on client mutations. Zero `gix` or `iroh` linkage in `srxd`. Zero raw prompts on disk. |
| Desktop GPUI | `srx-ui` | Relative line numbers, Git gutter marks, Edit Prediction, Inline Assistant, EOL `Agent Blame`, `players` colors, Multiplayer Thread titlebar pill, `PendingThreadJoin` `SafetyCapsule`, and bounded `LineDecorationCache`. | `K-INV-15` clean. Fail-closed workspace trust. `500 ms` dwell and keyboard trap on thread join. `srx-ui` enforces `TvKioskReadOnly`. |
| Terminal TUI | `srx-tui` | `/zed` config import, style toggles, trust-gated task/debug, `/delta` RPCs, `/collab` (`join`, `leave`, `follow`, `voice`, `cursors`), and `DaemonBridge::collab_*`. | Read-only kiosk guard. Shared `srx-policy` relay SSRF, BiDi, and `[REDACTED:SRX]` secret checks on all inputs. |
| Web Surface | `srx-web` | Zero-JS strict-CSP `GET /delta` and `GET /delta/thread` with `Multiplayer Thread Peer Cursors`. Authenticated `/api/v1/daemon/delta*` and read-only `GET /api/v1/daemon/collab/cursors`. | `POST /delta` returns `405`. Unauthenticated API returns `401`. Blame and `room_id` checks block traversal. |
| Mobile Companion | `srx-mobile`, `srx-relay`, `app/apple`, `app/android` | `MobileDeltaHubState`, SwiftUI and Compose `Multiplayer Thread` views, `srx-relay` read-only `/api/v1/daemon/collab/cursors`, and `srx://thread/` validation. | Frozen 8-symbol `srx_mobile.h` unchanged. Zero-DNS SSRF checks refuse loopback, private IPs, credentials, and cloud hosts. |
| CLI DX | `srx` | `srx zed {import,audit}`, `srx delta {record,worktrees,comments,share,audit,status,log,blame,fork,switch,rewind,comment}`, `srx collab {join,leave,follow,voice,cursors}`, `--diff`, `--wait`, `--add`, and `--new`. | Typed `argv` checks. No shell interpolation. Shared `srx-policy` relay and SSRF checks on `delta share` and `collab join`. |
| Website | `srx-site` | Zero-JS, zero-WASM `/zed/`, `/migrate/zed/`, `/docs/guides/zed/`, `/schema/zed-settings.json`, and `/schema/delta-rpc.json` (`0x00B8`–`0x00BF`, `0x00D0`–`0x00D4`, `COLLAB_LIVE_V1`, `500 ms` dwell). | Strict CSP. `Full`-mode dossier link guards validate every link target. |

## 2. Live Delta RPC Contract (`0x00B8`–`0x00BF`)

`SocketPlane` in `crates/srx-proto/src/version.rs` separates three planes: `Client` (`Read` and `Control`), `Worker` (isolated child workers, denied on client mutations), and `Admin`.

| Opcode | Name | Plane | Purpose |
| :--- | :--- | :--- | :--- |
| `0x00B8` | `CMD_DELTA_SNAPSHOT` | `Client` (`Read`) | Return active virtual worktree, causal ops, worktrees, and anchored comments. |
| `0x00B9` | `CMD_DELTA_RECORD_OP` | `Client` (`Control`) | Append a scrubbed causal op and remap line-anchored comments. |
| `0x00BA` | `CMD_DELTA_WORKTREE_FORK` | `Client` (`Control`) | Fork a lightweight virtual worktree at an existing op ID. |
| `0x00BB` | `CMD_DELTA_WORKTREE_SWITCH` | `Client` (`Control`) | Change the active virtual worktree pointer. |
| `0x00BC` | `CMD_DELTA_REWIND` | `Client` (`Control`) | Rewind the worktree head pointer without deletion of immutable ops. |
| `0x00BD` | `CMD_DELTA_BLAME` | `Client` (`Read`) | Resolve the latest causal op for `file_path:line_1based`. |
| `0x00BE` | `CMD_DELTA_COMMENT` | `Client` (`Control`) | Add or resolve a line-anchored review comment. |
| `0x00BF` | `CMD_DELTA_SHARE` | `Client` (`Control`) | Emit `srx://thread/<id>?relay=<url>` for self-hosted relays only. |

### User-Facing Vocabulary and "Delta" Boundary

* **Thread:** One human and agent work session.
* **Channel:** One human-to-human message and voice room.
* **Multiplayer Thread:** One shared **Thread** with peer cursors, follow mode, and optional voice.
* **Delta identifier rule:** Keep `CMD_DELTA_*`, `DeltaLog`, `DeltaDaemonState`, `srx delta`, and `/delta` as stable wire, CLI, and web-route names. Rename user-facing GUI, TUI, and mobile labels (`Classic/Delta toggle`, `Delta status badge`, and mobile `Delta` headings) to **Thread** and **Multiplayer Thread**.

### Glossary of Core Terms

* **`ACP v2`:** Agent Client Protocol version 2, used for typed agent lifecycle events.
* **`AirgapLocal`:** `EgressTier` mode that forbids all outbound network connections.
* **`BiDi`:** Unicode bidirectional text control characters (`Cf` category) used to spoof visual text order (Trojan Source).
* **`Cedar`:** Policy engine that evaluates authorization rules inside `srxd`.
* **`ChangeId`:** Stable identifier for one provenance change inside `DeltaLog`.
* **`CobOp`:** Signed Git-backed Collaborative Object operation in `crates/srx-collab/src/lib.rs` (`#[serde(deny_unknown_fields)]`).
* **`FirstFrameBootState`:** Struct in `crates/srx-ui/src/shell.rs` that tracks deferred post-Frame-0 initialization.
* **`GPUI`:** Pure-Rust GPU-accelerated UI framework (`ADR-0001`).
* **`K-INV-15`:** Invariant that forbids database (`rusqlite`), P2P, and WebView crates inside surface UI crates.
* **`LWW`:** Last-Write-Wins conflict rule, unsuitable for concurrent text body edits.
* **`PSS` and `VmRSS`:** Proportional Set Size and resident set memory metrics for OS processes.
* **`SafetyCapsule`:** `Esc`-blocked approval modal (`Alt+A` titlebar beacon) for high-risk actions.
* **`SrxCapRing`:** Bounded metadata-only capture ring in `crates/srx-kit/src/mcp_host.rs`.
* **`TrustedChromeVault`:** Credential vault inside the browser host with zero agent-reachable RPCs (`FF-096`).
* **`TvKioskReadOnly`:** `SurfaceError` returned when a read-only TV wallboard attempts a mutation.

---

## Overview

This draft section specifies two focused upgrades on top of Waves 1–10 and [workbench.md](./workbench.md) Wave 3:

1. **Six security fixes** across `srx-policy`, `srx-kit`, `srx-ui`, `srxd`, and `srx-webview/src/pdf.rs` that reuse current primitives.
2. **Multiplayer Threads** (`FF-105`, `FF-163`): zero extra UI controls until a user joins a room, one compact header pill when active, and an on-demand `srx-collab-worker` binary isolated from `srx-ui` and `srxd`.

## The Problem

Waves 1–10 deliver Zed config import, provenance RPCs, and multi-surface views, yet audit inspection identified four concrete gaps:

1. **Trust flag disagreement and untrusted overrides:** Three workspace trust booleans disagree (`AntigravityDeskState.settings_workspace_trusted` defaults to `true`, separate from `ZedDeltaWorkbench.workspace_trusted` and `WorkspaceTrustUiState.trusted`). `WorkspaceSettingsModel::effective_for_project` lets untrusted repositories replace `browser_allowlist` and overwrite thread defaults.
2. **Bypassable URL, deep-link, secret-scrub, and BiDi checks:** `zed_delta::toggle_embedded_preview` accepts raw `http://127.0.0.1` instead of `PreviewUrlGuard` (`INV-GUI-07`). `zed_delta::build_share_link` and `zed_collab::set_relay_url` miss subdomain, `@` userinfo, and SSRF IP checks. `DeepLinkGuard` lacks a `srx://thread/` confirmation flow and `EgressTier` check. Both `zed_delta::scrub_text` and `srxd/src/delta.rs` (`matches_secret_prefix`) bypass `LinearSecretMatcher`. `zed_delta::add_comment` and `zed_delta::record_edit_op` do not reject Unicode BiDi `Cf` characters.
3. **Uninspected compressed PDF streams:** `crates/srx-webview/src/pdf.rs` checks only uncompressed bytes for `/JavaScript`, `/JS`, `/Launch`, and `/OpenAction`, so `/FlateDecode` streams, chained filters, `/ObjStm` streams, and `#XX` hex-escaped names evade detection.
4. **Collaboration isolation and absent engines:** `crates/srx-collab/Cargo.toml` lacks `loro` and `str0m` and unconditionally links `rusqlite`, so `srx-ui` cannot depend on `srx-collab`. `LocalCrdtStore` (`crates/srx-collab/src/crdt.rs`) is a Lamport key-value store for pins and COBs, not a text-body CRDT. `zed_collab::CollabWorkbenchModel::set_peer_follow` lacks cycle and `MAX_FOLLOW_PEERS` enforcement.

## Goals

### Milestone `v0.1.0`

* **Resolve all six security gaps:** Unify workspace trust to fail-closed `false`. Clamp untrusted `.zed/` and project overrides from Git `HEAD`. Enforce `PreviewUrlGuard` and one shared `srx-policy` relay validator. Route `srx://thread/` through `DeepLinkGuard`. Apply `srxd`-owned browser taint. Unify secret scrubs and BiDi rejection.
* **Harden PDF action scans without SHM risks:** Decode bounded `/FlateDecode`, `/ASCII85Decode`, `/ASCIIHexDecode`, chained `/Filter`, and `/ObjStm` streams inside `srx-webview/src/pdf.rs`. Keep `#![forbid(unsafe_code)]` and zero pixel SHM in `srx-ui`.
* **Deliver Multiplayer Threads (`0H`, `FF-105`, `FF-163`):** Ship the zero-control idle state, single header pill when joined, Zed `players` peer cursors, and local follow-cycle checks in `srx-ui/src/zed_collab.rs`.
* **Isolate `srx-collab-worker`:** Follow `crates/srx-collab/Cargo.toml`'s `required-features` `[[bin]]` pattern behind `collab-live = ["blob-iroh"]` using clean-room `Apache-2.0` CRDT (`LocalCrdtStore`) and AV signaling (`AudioCallRoom`). Supervise it via `srxd::sup` over opcodes `0x00D0..=0x00D4` (`CapFlags::COLLAB_LIVE_V1 = 1 << 31`). Gate the UI via `ToolCapability::Unavailable` if the worker binary is absent.
* **Keep linkage walls intact:** Extend `crates/srx-xtask/src/gui.rs` (`cargo xtask gui wall`) to check `srx-ui` and `srxd` with real crate names (`webkit2gtk-sys`, `webview2-com`, `rusqlite`, `iroh`, `loro`, `str0m`, `ort`, `wasmtime`, `gix`).

## Non-Goals

* Redefining `PartRegion`, `ToolId`, `workbench-layout.v2.json`, or keybindings owned by [workbench.md](./workbench.md) Wave 3.
* Building an HTML, CSS, or JavaScript renderer or cross-process RGBA SHM/GPU pixel transport (`IOSurface`, `DXGI`, `DMABUF`) in `v0.1.0`.
* Linking `rusqlite`, `iroh`, `loro`, `str0m`, `webkit2gtk-sys`, or `webview2-com` into `srx-ui` or `srxd`.
* Rewriting bounded `delta_state.json` (`<= 4 MiB`, `16,384` ops) into SQLite.
* Adding a `HumanGestureToken` wire type (vault endpoints stay absent from agent RPCs per `FF-096`).
* Dialing proprietary cloud hosts (`delta.dev`, `zed.dev`, `zed.industries`).

## Open Questions

None. Shell ownership, opcode allocation, `CapFlags`, and `srx-collab` feature isolation align with `origin/main`.

## Critical User Journeys (CUJs)

### CUJ 1: Fail-Closed Untrusted Repository and Browser Taint

* **Given:** A user opens an untrusted repository whose `.srx/` or `.zed/` config attempts to widen `browser_allowlist` and disable `auto_checkpoint_per_turn`.
* **When:** The user imports web content through `CMD_BROWSER_ADD_TO_CHAT` and an agent requests a file write.
* **Then:** All three trust flags resolve to `false`. Untrusted overrides intersect (never widen) `browser_allowlist` and cannot change thread defaults. `srxd` marks the prompt `TrustRank::UntrustedExternal`, shows the **Blocking Approval** card and `SafetyCapsule`, and refuses agent calls to `TrustedChromeVault` (no API exists).

### CUJ 2: Safe PDF Action Scan Without `INV-GUI-12` Violations

* **Given:** A user previews a PDF that hides `/J#61vaScript` inside a `/FlateDecode` `/ObjStm` stream.
* **When:** `srx-webview/src/pdf.rs` inspects the file.
* **Then:** The parser decompresses streams within byte and ratio limits, normalizes hex escapes, detects `/JavaScript`, and refuses unsafe actions. `srx-ui` maps zero untrusted SHM (`INV-GUI-12` and `#![forbid(unsafe_code)]` hold). Visual PDF display stays on OS handoff per [workbench.md](./workbench.md) Wave 3.

### CUJ 3: Zero-State Multiplayer Thread and Worker Reap

* **Given:** A user opens `srx://thread/room-42?relay=https://relay.example.org` under connected egress (not `AirgapLocal`).
* **When:** The user confirms the `SafetyCapsule` modal (`>= 500 ms` dwell) that displays `relay.example.org`.
* **Then:** `srxd::sup` starts `srx-collab-worker` (`iroh`, clean-room CRDT, AV signaling). One header pill shows peer count, follow toggle, mute/deafen, and leave controls. Peer cursors render in Zed `players` colors. `srx-collab-worker` verifies `Ed25519`/`SSHSIG` per delta and denies `RemotePeer` local execution (`INV-GUI-09`). After the user leaves and the `60 s` `ConfigLayer` idle TTL expires, `srxd::sup` stops the worker and releases its memory to `0 MiB`.

## Technical Plan (Architecture)

### 1. Process Boundaries and Existing Linkage Walls

Use the existing `cargo xtask gui wall` and `cargo xtask gui linked-libs` checks in `crates/srx-xtask/src/gui.rs`.
Do not add a duplicate `shell-wall` subcommand.

* **`srx-ui` forbids:** `iroh`, `loro`, `str0m`, `rusqlite`, `ort`, `wasmtime`, `gix`, `webkit2gtk-sys`, and `webview2-com`.
* **`srxd` forbids:** `gpui`, `alacritty_terminal`, `iroh`, `str0m`, `webkit2gtk-sys`, `webview2-com`, and `srx-llm`.

`srx-ui` never depends on `srx-collab` because `crates/srx-collab/Cargo.toml` unconditionally links `rusqlite`, which `FORBIDDEN_SURFACE_CRATES` forbids (`K-INV-15`).
`srxd` keeps `srx-collab = { workspace = true, default-features = false }`.

### 2. Six Live Security Hardening Fixes

Resolve all six live security gaps before **Multiplayer Threads** activate:

1. **Unify workspace trust flags:** Delete `AntigravityDeskState.settings_workspace_trusted` (`true`). Route `AntigravityDeskState`, `ZedDeltaWorkbench.workspace_trusted`, and `WorkspaceTrustUiState.trusted` to one fail-closed `workspace_trusted: bool` (default `false`) synced with `srxd`.
2. **Clamp untrusted repository settings:** Update `WorkspaceSettingsModel::effective_for_project` in `crates/srx-kit/src/types.rs` so `!trusted_repo_head` intersects `browser_allowlist`. Preserve `auto_checkpoint_per_turn`, `default_thread_provider`, `default_thread_env_mode`, `default_prompt_delivery`, and `default_pr_base_branch`. Update unit test `antigravity_kit_tests::untrusted_project_override_only_tightens`. Load repository `.zed/` files strictly from committed Git `HEAD` and enforce `INV-SURF-02` key bans.
3. **Consolidate URL and SSRF validation:** Reuse `PreviewUrlGuard::validate` (`crates/srx-ui/src/security.rs`, `INV-GUI-07` `PreviewProxy`) inside `zed_delta::toggle_embedded_preview` instead of raw `http://127.0.0.1`. Add one shared relay-authority validator in `srx-policy`. Call it from `zed_delta::build_share_link`, `zed_collab::set_relay_url`, `srx_collab::live::reject_zed_cloud_endpoint`, and `srxd/src/delta.rs`. Refuse `delta.dev`, `zed.dev`, `zed.industries` (and subdomains), `@` userinfo, non-HTTPS schemes, and non-WSS schemes. Refuse `0.0.0.0`, loopback, RFC1918, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`), and IPv4-mapped IPv6 (`::ffff:*`). Pin resolved DNS IPs at dial time and refuse HTTP redirects in `srxd`.
4. **Harden `srx://thread/` deep links:** Route `srx://thread/<id>?relay=<url>` through `DeepLinkGuard` (`crates/srx-ui/src/security.rs`) with `sharbh://v1/` parity (`INV-GUI-01`). Enforce a `<= 2048 B` URI cap and `<id>` charset `[A-Za-z0-9_-]{1,64}`. Percent-decode before the authority parse, allow exactly one `relay=` parameter, and reject BiDi characters. Check `EgressTier` (`AirgapLocal` hard-block) and show a `>= 500 ms` dwell `SafetyCapsule` modal (`Esc` blocked). Match `Osc8LinkGuard` to the same scheme check.
5. **Move browser taint to `srxd`:** Stamp `TrustRank::UntrustedExternal` inside `srxd` on `CMD_BROWSER_ADD_TO_CHAT` and `CMD_BROWSER_SNAPSHOT` rather than only in client `ChatComposerState`. Keep `vault_ipc_exposed: false` (`FF-096`) with zero agent-reachable `TrustedChromeVault` RPCs.
6. **Unify secret scrubs and BiDi rejection:** Replace both `zed_delta::scrub_text` and `srxd/src/delta.rs::scrub_text` (`matches_secret_prefix`) with `srx_policy::LinearSecretMatcher`. Reject `char::is_control()`, Unicode BiDi `Cf` characters (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), and path traversal (`..` or root `/`) on `file_path`. Apply this check in both `zed_delta::add_comment` and `zed_delta::record_edit_op`.

### 3. Safe `srx-webview` PDF Action Inspection

Preserve `#![forbid(unsafe_code)]` (`Cargo.toml`) and `INV-GUI-12` (`srx-ui` never maps untrusted worker SHM).
Do not modify `crates/srx-ui/src/shm.rs` (it decodes terminal `PackedViewportFrameV1` frames only).
Keep visual PDF preview on OS viewer handoff per [workbench.md](./workbench.md) Wave 3.

Harden `crates/srx-webview/src/pdf.rs` with `miniz_oxide` (`MIT OR Apache-2.0`, compliant with `AGENTS.md` §1 `Zlib` rules):

* Decode `/FlateDecode`, `/ASCII85Decode`, `/ASCIIHexDecode`, chained `/Filter` pipelines, and `/ObjStm` object streams.
* Cap output at `<= 2 MiB` per stream, `<= 8 MiB` per PDF, and max `20:1` decompression ratio.
* Normalize PDF `#XX` hex-escaped names before token checks.
* Reject `/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/SubmitForm`, `/URI`, and `/RichMedia`.

### 4. On-Demand `srx-collab-worker` and Multiplayer Threads (`FF-105`, `FF-163`)

Follow the feature-gated `[[bin]]` pattern in `crates/srx-collab/Cargo.toml` (the same pattern as `srx-blob`, `srx-mesh`, and `srx-proximity`):

* Add feature `collab-live = ["blob-iroh"]` and `[[bin]] name = "srx-collab-worker"` with `required-features = ["collab-live"]`.
* Use Sharbh's clean-room `Apache-2.0` `LocalCrdtStore` (snapshot cap `<= 8 MiB`) and `AudioCallRoom`. Upstream `loro` pulls `imbl` (`MPL-2.0+`) and `xxhash-rust` (`BSL-1.0`), and `str0m` pulls `dimpl` (`aws-lc-rs`).
* Keep `CobOp` (`crates/srx-collab/src/lib.rs`) unmodified so signed `#[serde(deny_unknown_fields)]` objects stay compatible.
* Reuse `ProtoVersion` and `CapFlags` (`ClientHello`/`ServerHello` in `crates/srx-proto/src/version.rs`), `SocketPlane`, and `srx_policy::ActorPrincipal` (extended with `RemotePeer { peer_id }` only if needed). Do not add `ToolKind`, `ToolSession`, `ToolEvent`, or a second `ActorPrincipal`.
* Supervise `srx-collab-worker` through `srxd::sup`. Reuse the watchdog and `60 s` idle reap TTL in `ConfigLayer` (`~/.config/srx/config.toml`).
* Verify `Ed25519`/`SSHSIG` on every peer delta (`FF-105`). Mark `RemotePeer` edits and comments as untrusted (`INV-GUI-09`).
* Suppress ICE local-IP candidates under `AirgapLocal`. Gate OS audio behind an abstract audio sink trait so headless builds link zero audio libraries.
* Fix `CollabWorkbenchModel::set_peer_follow` in `crates/srx-ui/src/zed_collab.rs` directly (reject cycles and enforce `MAX_FOLLOW_PEERS`). Do not import `srx-collab`.
* Show zero collaboration controls until the user joins a room. When joined, display one compact header pill (peer count, follow toggle, mute/deafen, leave).
* Render peer cursors in `crates/srx-ui/src/gpui/code.rs` with Zed theme `players` colors. Key line-decoration caches on `(rel_path, BufferRev, annotations_rev)` with a bounded LRU cap.

#### Disjoint `CMD_COLLAB_*` Opcodes (`CapFlags::COLLAB_LIVE_V1 = 1 << 31`)

`0x00C2..=0x00CD` belongs to [workbench.md](./workbench.md) Wave 3 (`SHELL_DRAWER_V1 = 1 << 29`).
Allocate five disjoint opcodes in `0x00D0..=0x00D4`:

| Opcode | Name | Plane | Authorization Rule |
| :--- | :--- | :--- | :--- |
| `0x00D0` | `CMD_COLLAB_JOIN` | `Client` (`Control`) | Reject under `AirgapLocal`, `TvKioskReadOnly`, or `SocketPlane::Worker`. |
| `0x00D1` | `CMD_COLLAB_LEAVE` | `Client` (`Control`) | Close room; start `ConfigLayer` idle reap countdown. |
| `0x00D2` | `CMD_COLLAB_FOLLOW` | `Client` (`Control`) | Reject cycles and enforce `MAX_FOLLOW_PEERS`. |
| `0x00D3` | `CMD_COLLAB_VOICE_STATE` | `Client` (`Control`) | Toggle mute/deafen; fail closed under `AirgapLocal`. |
| `0x00D4` | `CMD_COLLAB_PEER_CURSORS` | `Worker` / `Client` (`Read`) | Signed delta check (`SSHSIG`); bounded cursor payload. |

## Alternatives Considered

### Alternative A: Keep a Standalone 6-Tool Shell Spec Inside `design/zed.md`

* **Pros:** Groups Zed parity and desktop layout rules in one file.
* **Cons:** Creates dual-authority conflicts against [workbench.md](./workbench.md) Wave 3 on `PartRegion` count (`5` vs `6`), TV kiosk `StatusBar`, shortcuts, layout filenames, and opcodes (`0x00C2..=0x00CD`).
* **Trade-off decision:** Keep [workbench.md](./workbench.md) Wave 3 as sole shell authority and narrow this document to Zed parity, security fixes, PDF scans, and **Multiplayer Threads**.

### Alternative B: Cross-Process RGBA SHM or GPU Handle Transport in `v0.1.0`

* **Pros:** Aims for in-drawer visual web and PDF frames.
* **Cons:** No HTML/CSS/JS or PDF rasterizer exists yet. Untrusted POSIX SHM violates `INV-GUI-12` and `#![forbid(unsafe_code)]`. A `<= 4 MiB` ring cannot double-buffer `1024x1024` RGBA8 (`4,194,304 B` per frame).
* **Trade-off decision:** Use `@eN` snapshots plus OS viewer handoff in `v0.1.0` ([workbench.md](./workbench.md) Wave 3) and avoid speculative pixel transport.

### Alternative C: Link `srx-collab` into `srx-ui` or Add Non-Optional `loro` and `str0m`

* **Pros:** Allows direct reuse of `srx_collab::live::FollowModeState` without a worker binary.
* **Cons:** `srx-collab` unconditionally links `rusqlite` (`FORBIDDEN_SURFACE_CRATES`, violates `K-INV-15`). Non-optional `loro`/`str0m` inflates `srxd` RSS and breaks linkage walls.
* **Trade-off decision:** Exclude `loro` (`MPL-2.0+` and `BSL-1.0` transitive crates) and `str0m` (`aws-lc-rs`). Build clean-room `Apache-2.0` CRDT (`LocalCrdtStore`) and AV signaling (`AudioCallRoom`) in `srx-collab-worker` behind `collab-live = ["blob-iroh"]`. Keep `set_peer_follow` local in `crates/srx-ui/src/zed_collab.rs`.

### Alternative D: Rewrite `delta_state.json` Into SQLite

* **Pros:** Avoids full-file JSON rewrite on each `CMD_DELTA_RECORD_OP`.
* **Cons:** `crates/srxd/src/delta.rs` already caps `delta_state.json` at `<= 4 MiB` and `16,384` ops. A SQLite schema change alters frozen `srx-kernel.db` table counts (`FF-016`, `FF-168`, `FF-197`, `FF-209`).
* **Trade-off decision:** Retain the bounded atomic `delta_state.json` store until benchmarks prove a bottleneck.

### Alternative E: Add a `HumanGestureToken` Protocol Type

* **Pros:** Models human authorization explicitly on vault RPCs.
* **Cons:** `srx-webview` sets `vault_ipc_exposed: false` (`FF-096`), so no agent-reachable vault API exists.
* **Trade-off decision:** Omit `HumanGestureToken` and preserve zero agent-reachable vault endpoints.

### Alternative F: Dedicated `Collab` Sidebar or Permanent `Channels` Panel

* **Pros:** Keeps room controls always visible.
* **Cons:** Adds constant idle UI panels and splits conversations across two chat surfaces.
* **Trade-off decision:** Unify Channels into **Multiplayer Threads** with zero extra controls until joined.

## Risks and Mitigations

| Risk | Mitigation |
| :--- | :--- |
| Pre-sync Frame-0 action race before `.zed/` and `srxd` sync finish | Keep `workspace_trusted = false` and gate mutating controls fail-closed until `FirstFrameBootState` sync completes. |
| `srx-collab-worker` stall or crash loop | Supervise through `srxd::sup` with the [workbench.md](./workbench.md) Wave 3 watchdog (`2 s` heartbeat, `5 s` warn, `15 s` hard stall, `3`-crash/`60 s` breaker, `60 s` idle reap TTL). |
| PDF zip-bomb or `#XX` hex-obfuscated action bypass | Enforce `<= 2 MiB` per stream, `<= 8 MiB` per PDF, `20:1` ratio cap, chained filter decode, and `#XX` normalization in `crates/srx-webview/src/pdf.rs`. |
| Hostile `RemotePeer` CRDT edit or local IP leak | Verify `Ed25519`/`SSHSIG` per delta (`FF-105`), taint peer input (`INV-GUI-09`), and suppress ICE local candidates under `AirgapLocal`. |
| Missing `srx-collab-worker` binary at runtime | Report `ToolCapability::Unavailable` cleanly with zero crash or stub editor corruption. |

## Non-Functional Requirements

* **Security and Privacy:** Fail-closed `workspace_trusted` (`false`), committed-`HEAD` `.zed/` clamp (`INV-SURF-02`), `PreviewUrlGuard` (`INV-GUI-07`), shared `srx-policy` relay validator, `DeepLinkGuard` `>= 500 ms` dwell modal (`INV-GUI-01`), `srxd`-owned taint, `LinearSecretMatcher`, BiDi `Cf` rejection, `SSHSIG` verification, bounded PDF filter scan, and `TvKioskReadOnly`.
* **Performance and Footprint:** Inherit [workbench.md](./workbench.md) Wave 3 and [surfaces.md](../specs/surfaces.md): `< 100 ms` cold start, `Dormant0Hz` when idle, uncapped VRR (`FF-214`), `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS`, `+60 MiB` at `4K`, `<= 320 MiB` active) for `srx-ui`, `< 50 MiB` RSS for `srxd`, and `0 MiB` for closed workers.
* **Compatibility:** Negotiate `ProtoVersion` and `CapFlags::COLLAB_LIVE_V1 = 1 << 31` through `ClientHello`/`ServerHello`. Leave `CobOp`, `ui-state.v1.json`, `workbench-layout.v1.json`, and `srx_mobile.h` unchanged.

---

## Additional Resources

* [Workbench RFC (Single-Authority Wave 3 Shell)](./workbench.md)
* [Shell Superseded Pointer](./shell.md)
* [Surface Specifications](../specs/surfaces.md)
* [Collab Specification](../specs/collab.md)
* [Specification Index](../specs/README.md)
* [Feature Freeze Ledger](../features/freeze.md)
* [Sharbh Workspace Rules](../AGENTS.md)

## Future Improvements

* **Live embedded browser and visual PDF view (`v0.2.0`):** Deliver sandboxed compositor frames under [workbench.md](./workbench.md) Wave 3 and [ADR-0001](../adr/0001-ui.md) without untrusted SHM in `srx-ui`.
* **Hardware-accelerated video playback (`v0.3.0+`):** Present decoded video surfaces inside `Media` with zero CPU pixel copies.
* **Sandboxed WASI 0.3 plugin UI slots (`v0.4.0`):** Render verified plugin controls inside `Cmd+,` Settings under capability tokens.

---

## Detailed Implementation Plan

### Target Files to Create or Modify

#### Phase 1 (`v0.1.0`) — Security Hardening and PDF Filter Scan

1. **`crates/srx-policy/src/lib.rs`** (Modify)
   * **Scope:** Shared relay-authority validator.
   * **Changes:** Add one RFC-3986 authority validator. Refuse `delta.dev`, `zed.dev`, `zed.industries`, subdomains, `@` userinfo, and non-HTTPS or non-WSS schemes. Refuse `0.0.0.0`, loopback, RFC1918, CGNAT, link-local, IPv6 ULA, IPv6 link-local, and `::ffff:*`.

2. **`crates/srx-kit/src/types.rs`** (Modify)
   * **Scope:** Untrusted project settings clamp (`wasm32`-clean).
   * **Changes:** Fix `WorkspaceSettingsModel::effective_for_project` so `!trusted_repo_head` intersects `browser_allowlist`. Preserve `auto_checkpoint_per_turn`, `default_thread_provider`, `default_thread_env_mode`, `default_prompt_delivery`, and `default_pr_base_branch`. Update `antigravity_kit_tests::untrusted_project_override_only_tightens`.

3. **`crates/srx-ui/src/antigravity.rs`, `crates/srx-ui/src/subsystems.rs`, and `crates/srx-ui/src/shell.rs`** (Modify)
   * **Scope:** Single fail-closed workspace trust state.
   * **Changes:** Delete `AntigravityDeskState.settings_workspace_trusted`. Sync `ZedDeltaWorkbench.workspace_trusted` and `WorkspaceTrustUiState.trusted` to one fail-closed `workspace_trusted` (`false`) field of `DesktopShell`.

4. **`crates/srx-ui/src/zed_delta.rs` and `crates/srxd/src/delta.rs`** (Modify)
   * **Scope:** URL checks, secret scrubs, and BiDi rejection.
   * **Changes:** Route `zed_delta::toggle_embedded_preview` through `PreviewUrlGuard::validate`. Call the shared `srx-policy` relay validator in `zed_delta::build_share_link` and `srxd/src/delta.rs`. Replace `zed_delta::scrub_text` and `srxd/src/delta.rs::scrub_text` (`matches_secret_prefix`) with `srx_policy::LinearSecretMatcher`. Reject `char::is_control()`, BiDi `Cf` characters, `..`, and root `/` in `zed_delta::add_comment` and `zed_delta::record_edit_op`. Pin DNS IPs at dial time and refuse redirects in `srxd`.

5. **`crates/srx-ui/src/zed_collab.rs`** (Modify)
   * **Scope:** Client collaboration model (`K-INV-15` clean).
   * **Changes:** Call the shared `srx-policy` relay validator in `set_relay_url`. Enforce cycle rejection and `MAX_FOLLOW_PEERS` inside `set_peer_follow` without any `srx-collab` dependency.

6. **`crates/srx-ui/src/security.rs`** (Modify)
   * **Scope:** Deep-link and `OSC 8` guard.
   * **Changes:** Route `srx://thread/<id>?relay=<url>` through `DeepLinkGuard` with `EgressTier` input. Enforce `<= 2048 B`, `<id>` charset `[A-Za-z0-9_-]{1,64}`, percent-decode before authority parse, single `relay=`, BiDi check, `AirgapLocal` block, and `>= 500 ms` dwell `SafetyCapsule` modal. Match `Osc8LinkGuard` to the same scheme check.

7. **`crates/srxd/src/lib.rs`** (Modify)
   * **Scope:** Daemon taint enforcement and supervisor hooks.
   * **Changes:** Stamp `TrustRank::UntrustedExternal` in `srxd` on `CMD_BROWSER_ADD_TO_CHAT` and `CMD_BROWSER_SNAPSHOT`. Keep `vault_ipc_exposed: false` (`FF-096`). Load repository `.zed/` files from committed Git `HEAD` only (`INV-SURF-02`).

8. **`Cargo.toml`, `deny.toml`, `crates/srx-webview/Cargo.toml`, and `crates/srx-webview/src/pdf.rs`** (Modify) and **`crates/srx-webview/tests/pdf_security.rs`** (Create)
   * **Scope:** Bounded PDF stream inspection.
   * **Changes:** Add `miniz_oxide` (`MIT OR Apache-2.0`) to `srx-webview/Cargo.toml`. Decode `/FlateDecode`, `/ASCII85Decode`, `/ASCIIHexDecode`, chained `/Filter`, and `/ObjStm` streams (`<= 2 MiB` stream, `<= 8 MiB` PDF, `20:1` ratio). Normalize `#XX` hex escapes and reject `/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/SubmitForm`, `/URI`, and `/RichMedia`. Add zip-bomb, `/ObjStm`, and hex-escaped `/JS` tests in `pdf_security.rs`.

#### Phase 2 (`v0.1.0` `0H`) — Multiplayer Threads and `srx-collab-worker`

9. **`crates/srx-proto/src/version.rs` and `crates/srx-proto/src/daemon_rpc.rs`** (Modify)
   * **Scope:** Disjoint collaboration capability flag and opcodes.
   * **Changes:** Add `CapFlags::COLLAB_LIVE_V1 = 1 << 31`. Add `CMD_COLLAB_JOIN` (`0x00D0`), `CMD_COLLAB_LEAVE` (`0x00D1`), `CMD_COLLAB_FOLLOW` (`0x00D2`), `CMD_COLLAB_VOICE_STATE` (`0x00D3`), and `CMD_COLLAB_PEER_CURSORS` (`0x00D4`). Reuse `ProtoVersion`, `SocketPlane`, and `srx_policy::ActorPrincipal`.

10. **`crates/srx-collab/Cargo.toml` and `crates/srx-collab/src/bin/srx-collab-worker.rs`** (Modify / Create) and **`crates/srx-collab/tests/lazy_collab_worker.rs`** (Create)
    * **Scope:** Feature-gated collaboration worker (`blob-iroh`, clean-room CRDT, AV signaling).
    * **Changes:** Add `collab-live = ["blob-iroh"]` and `[[bin]] name = "srx-collab-worker"` with `required-features = ["collab-live"]`. Verify `Ed25519`/`SSHSIG` per delta and cap snapshots at `<= 8 MiB`. Suppress ICE local-IP candidates under `AirgapLocal`. Keep `CobOp` unchanged. Test concurrent merges, follow-cycle rejection, `AirgapLocal` block, cloud-host refusal, `RemotePeer` denial, and worker stop after idle TTL.

11. **`crates/srx-ui/src/gpui/thread.rs`, `crates/srx-ui/src/gpui/chrome.rs`, `crates/srx-ui/src/gpui/code.rs`, and `crates/srx-ui/src/gpui/tests.rs`** (Modify)
    * **Scope:** Multiplayer Threads UI labels and cached peer cursors.
    * **Changes:** Rename user-facing `Classic/Delta` and `Delta` badge labels to **Thread** and **Multiplayer Thread**. Hide collaboration controls until a peer joins. Show one compact header pill when active. Render peer cursors with Zed `players` colors. Key line-decoration caches in `gpui/code.rs` on `(rel_path, BufferRev, annotations_rev)` with a bounded LRU cap. Update affected tests by function name (`desktop_view_cycles_themes_tabs_and_blocks_kiosk_mutations`, `desktop_view_live_terminal_drawer_shortcuts_and_kiosk_guard`, `palette_routes_settings_sections_capsule_and_workspace_modes`, and `desktop_view_report_redacts_paths_blocks_secrets_and_kiosk`).

12. **`crates/srx-xtask/src/gui.rs`** (Modify)
    * **Scope:** Existing linkage-wall enforcement.
    * **Changes:** Extend `FORBIDDEN_GPUI_NATIVE_CRATES` and `FORBIDDEN_SURFACE_CRATES` checks to include `rusqlite`, `iroh`, `loro`, `str0m`, `webkit2gtk-sys`, and `webview2-com`. Add an `srxd` check against `gpui`, `alacritty_terminal`, `iroh`, `str0m`, `webkit2gtk-sys`, `webview2-com`, and `srx-llm`.

#### Phase 3 — Documentation and Backlog Sync

13. **`design/README.md`, `plan/tasks/t-zed-security-collab.md`, and `plan/README.md`** (Modify / Create)
    * **Scope:** Index and backlog alignment.
    * **Changes:** Keep `design/README.md` aligned with this scope. Link `plan/tasks/t-zed-security-collab.md` to epic `plan/epics/e-cp0h-zed-parity.md`. Run `cargo xtask backlog sync` to update `plan/README.md`.

### Verification Plan

* **Compilation and lint:** Run `cargo clippy --workspace --all-targets -- -D warnings`. Run `cargo clippy -p srx-ui --features gpui-native --all-targets -- -D warnings`. Run `rustfmt --edition 2024 --check` on modified files.
* **License and linkage walls:** Run `cargo deny check --features srx-ui/gpui-native`. Run `cargo xtask gui wall` and `cargo xtask gui linked-libs`.
* **Unit and integration tests:** Run `cargo test -p srx-policy -p srx-proto -p srx-kit -p srxd`. Run `cargo test -p srx-ui --features gpui-native`. Run `cargo test -p srx-webview --test pdf_security`. Run `cargo test -p srx-collab --features collab-live --test lazy_collab_worker`.
* **Edge-case matrix:** Test SSRF and subdomain bypasses, `::ffff:127.0.0.1`, `169.254.169.254`, Unicode BiDi `Cf` rejection, `code.rs` cache invalidation on static `BufferRev`, PDF zip-bomb and `/ObjStm` hex escapes, `srx://thread/` `500 ms` dwell modal, `AirgapLocal` hard-block, `TvKioskReadOnly`, and worker stop after `5 s` test TTL (`0 MiB`).
* **Benchmarks and end-to-end gates:** Run `cargo test -p srx-drive --release --test drive` to verify `< 100 ms` cold open, `<= 180 MiB` PSS, `Dormant0Hz`, and frame times.
* **Documents and rules:** Run `cargo xtask docs check`, `cargo xtask design check --strict`, `cargo xtask flow agents check`, `cargo xtask backlog check`, and `cargo xtask version check` (`VERSION == 0.0.1`).

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| [VSGuard](https://arxiv.org/abs/2612.22547v1) | `threat` | [security](../research/security.md) | Causal provenance for untrusted IDE extensions informs committed-`HEAD` `.zed/` trust gates and passive JSONC import. |
| [SmartLens](https://arxiv.org/abs/2611.34377v1) | `adopt` | [editor](../research/editor.md) | Agent change review signals inform `Agent Blame` and anchored review comments. |
| [Next Edit Prediction](https://arxiv.org/abs/2508.10074v2) | `adopt` | [editor](../research/editor.md) | Inline prediction research informs single-word accept workflows with low interruption. |
| [Trojan Source](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Invisible Unicode and BiDi attack research mandates `Cf` and control-character rejection on all inputs. |
| [Chronofold](https://doi.org/10.1145/3380787.3393680) | `adopt` | [crdt](../research/crdt.md) | Causal operation order informs `DeltaLog` and concurrent CRDT document design. |
| [Fine-Grained Differencing](https://doi.org/10.1145/2642937.2642982) | `adopt` | [editor](../research/editor.md) | Fine-grained diff algorithms inform line-anchored comment offset updates. |
