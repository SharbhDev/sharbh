# Sharbh v0.1.0 Logseq Outliner Core and Multi-Surface Parity

* **Author:** Sarvex ☠ Jatasra
* **Version:** `0.0.1`
* **Status:** Implemented (v0.1.0); Draft (v0.4.0 Extension)
* **Date:** 2026-12-26
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Workbench RFC](./workbench.md) | [Sublime Parity](./sublime.md) | [T3 Code Parity](./t3code.md) | [OpenCode Surfaces](./opencode.md) | [Release Roadmap](./roadmap.md) | [Feature Freeze](../features/freeze.md) | [Editor Spec](../features/editor.md) | [Plan Spec](../features/plan.md) | [Kernel Spec](../specs/kernel.md) | [Protocol Spec](../specs/proto.md) | [Surfaces Spec](../specs/surfaces.md) | [Buffer ADR](../adr/0004-buffer.md) | [WASM ADR](../adr/0007-sandbox.md) | [Plugin ADR](../adr/0015-plugin.md) | [License ADR](../adr/0019-licensing.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

This document specifies clean-room `Apache-2.0` Rust parity with Logseq core workflows for Sharbh `v0.1.0` (`FF-229`–`FF-232`, verification gates `VER-SURF-85`–`92`). Logseq uses `AGPL-3.0`, so Sharbh excludes all Logseq source code, prompts, and schemas. Parity covers seven dimensions: `Views`, `Workflows`, `UI`, `UX`, `DX`, `Settings`, and `Website`.

Sharbh delivers this feature across six native surfaces (`Desktop`, `TUI`, `Web`, `Mobile`, `CLI`, and read-only `--kiosk-tv`) plus the static site crate `srx-site`. All runtime changes stay inside the `38` `v0.1.0` runtime crates (`44` total through `v0.4.0`). Repository `VERSION` remains `0.0.1` until release readiness passes.

This revision keeps `WorkspaceMode::ThreadFirst` as the cold-start default for code repositories. It mounts the Outliner as a peer `MainStage` view activated by explicit vault markers, CLI commands, keybindings, or `UserGlobal` configuration. This choice keeps `ui-state.v1.json`, `workbench-layout.v2.json`, and `design/workbench.md` Wave 3 stable.

---

## The Problem

Five repository gaps block plain-text knowledge workflows in Sharbh `v0.1.0`:

1. **No outliner view in `MainStage`:** Users cannot edit daily journals or nested notes inside Sharbh without an external app. Naive vault detection on bare `pages/` directories misclassifies Next.js, Nuxt, and Astro repositories as note vaults.
2. **Flat Markdown parser:** `crates/srx-editor/src/markdown.rs` parses lines flatly up to `600 KiB` without nested block trees, `[[page]]` links, or lossless edits. Bullet rewrites on normal repository files (`README.md`, `design/*.md`, `plan/tasks/*.md`) break Git diffs and `srx-docgen`.
3. **No graph or backlink index:** Sharbh lacks bidirectional links, lazy unlinked mentions, typed `key:: value` properties, and task agenda queries inside the lazy `srx-index` budget (`< 30 MiB` idle RSS).
4. **No unified patch write path:** Local Desktop edits and remote Web or Mobile edits lack one hash-guarded patch contract. Uncoordinated `500 ms` atomic writes risk silent overwrites of concurrent updates.
5. **No migration path or public docs:** Sharbh has no passive `logseq/config.edn` importer, no `dossiers/logseq/README.md`, and no static `0 B JS` `/outliner/` or `/migrate/logseq/` site routes.

---

## Terms and Invariants

* **File Graph:** A directory of plain-text `.md` notes (`pages/`, `journals/`, `assets/`) marked by `.srx/vault.toml` or `logseq/config.edn`.
* **TrustRank:** Policy trust level from `UntrustedExternal` (`0`) through `RepoUnverified` to `UserGlobal` and `OrgMdm`. Lower ranks only narrow access.
* **Cedar Invariant 3c:** Policy rule that blocks unapproved agent edits inside `plan/**`.
* **SafetyCapsuleLock:** Guard that blocks override of reserved safety chords (`Esc`, `Alt+A`, `Shift+Esc`).
* **INV-SURF-02:** Rule that forbids untrusted HTML, CSS, or script execution in UI surfaces.
* **INV-SURF-10:** Rule that locks `--kiosk-tv` to read-only status tiles with zero mutations.
* **K-INV-12:** Rule that runs `LinearSecretMatcher` before persistence, index writes, or prompt inclusion.
* **AirgapLocal:** Egress tier that blocks all outbound network fetches.
* **UserGlobal:** User-level configuration layer in `ConfigResolver`. Imported settings have lower precedence than `UserGlobal`.
* **DaemonWorker:** Client-side background IPC thread that keeps main-thread daemon calls at zero.
* **CAS / SHM_REF:** Content-addressed store digest or shared-memory handle for payloads above the `48 KiB` inline frame limit.
* **ThreadFirst:** Default `WorkspaceMode` that opens agent threads in `MainStage` with closed tool drawers.
* **OsFs / TTFP / hotexit:** Confined OS filesystem wrapper (`OsFs`), Time To First Paint (`TTFP`), and crash-recovery delta journals (`hotexit`).

---

## Goals

* **`FF-229` — Outliner Core and Graph Index:** Provide one lossless dual-grammar parser shared by `srx-editor` and `srx-index`. Support daily journals, `[[page]]` and `((block-uuid))` references, linked backlinks, lazy unlinked mentions, typed properties on `TabularWindow`, flat `{{query ...}}` filters, and CLI commands.
* **`FF-230` — Desktop, TUI, and TV Views:** Mount the Outliner as a peer `MainStage` view with `O(1)` switch to `ThreadFirst` and `IdeFull`. Render Hybrid Live-Preview blocks, `ToolId::BlockStack` in `ToolDrawer`, static click-to-focus embed cards, and a 1–2 hop neighbor explorer across Desktop and TUI. Show agenda KPI counts on `--kiosk-tv`.
* **`FF-231` — Web, Mobile, and Passive Importer:** Deliver `0 B` browser-storage Web routes (`FF-185`), thin 8-symbol Mobile C-ABI frames (`FF-186`), unified hash-guarded patch writes, and passive `srx import logseq` CLI import.
* **`FF-232` — Website, Dossier, and Gates:** Publish static `0 B JS` site routes, add `dossiers/logseq/README.md` with six analytical frameworks, and verify `VER-SURF-85`–`92` in `srx-drive`.

### Feature Partition Table

| ID | Scope | Owner Crates | Milestone |
| :--- | :--- | :--- | :--- |
| `FF-229` | Dual-grammar AST, graph index, flat queries, patch writes, CLI | `srx-proto`, `srx-editor`, `srx-index`, `srxd`, `srx-policy`, `srx` | `v0.1.0` |
| `FF-230` | Peer `MainStage` view, Live-Preview, `BlockStack`, neighbor tree, TUI, TV | `srx-kit`, `srx-ui`, `srx-tui` | `v0.1.0` |
| `FF-231` | Zero-storage Web, Mobile C-ABI frames, passive `config.edn` importer | `srx-kit`, `srx-kernel`, `srx-web`, `srx-mobile`, `srx` | `v0.1.0` |
| `FF-232` | Static website routes, clean-room dossier, drive verification gates | `srx-site`, `srx-drive` | `v0.1.0` |

### Per-Surface Memory and Latency Targets

| Surface | Target Budget | Outliner Behavior |
| :--- | :--- | :--- |
| Desktop (`srx-ui`) | `<= 250 MiB VmRSS`, `<= 180 MiB PSS`, `< 100 ms` TTFP, `<= 16 ms` keystroke | Live-Preview, `BlockStack`, 1–2 hop neighbor explorer, static embed cards |
| TUI (`srx-tui`) | `< 30 MiB RSS`, `80x24` terminal minimum | Active-block raw Markdown, styled unfocused spans, 1–2 hop neighbor tree |
| Index (`srx-index`) | `< 30 MiB` idle RSS, lazy spawn, eviction rank `1` (evict first) | Single-writer `srx-index.db`, flat SQL queries, `<= 100` unlinked hits |
| Web (`srx-web`) | `<= 1.5 MiB` target, `<= 2.0 MiB` gzip limit (`FF-185`) | `0 B JS` SSR notes plus `wasm32` Live-Preview island and `0 B` storage |
| Mobile (`srx-mobile`) | Frozen 8-symbol `srx_mobile.h` C-ABI (`FF-186`) | Thin `srx-proto` client, `OfflineDraftQueue` capture (`FF-093`) |
| TV (`--kiosk-tv`) | Read-only 2×2 `TvWallboardModel` (`INV-SURF-10`) | Agenda KPI and due task count in tile slot `Runs & Plan` |

---

## Non-Goals

* **Deferred to `v0.2.0`:** Exclude infinite Whiteboards, PDF ink annotation, Org-mode parsing, stratified `#+BEGIN_QUERY` Datalog compilation, SM-2/FSRS flashcards (`.srx/srs-log.jsonl`; treat `#card` as a plain `#tag`), force-directed physics Graph Views, and live nested PTY or agent embeds.
* **Deferred to `v0.4.0`:** Exclude outliner plugin hooks alongside `wasmtime` AOT execution ([FF-172](../features/freeze.md), [ADR-0007](../adr/0007-sandbox.md), [ADR-0015](../adr/0015-plugin.md)).
* **Permanently excluded:** Exclude `@logseq/libs` JS plugins, Clojure `:view` lambdas, `:custom.js`, `:custom.css`, `onig`, `memmap2`, `libwebkit*` inside `srx-ui`, `OFL-1.1` fonts, and Logseq Sync SaaS lock-in.
* **Frozen boundaries:** Do not add a 39th `v0.1.0` runtime crate, a 7th `PartRegion`, browser storage in `srx-web`, C-ABI symbols in `srx-mobile`, `srx-editor` in `srxd` or `srx-mobile`, or `rusqlite` in `srx-ui`.
* **Schema protection:** Do not modify `srx-kernel.db` or `srx-audit.db` schemas. Do not change `ui-state.v1.json` or `workbench-layout.v2.json`.
* **Clean repository rule:** Do not rewrite non-bullet Markdown files into bullets. Do not create untracked `journals/*.md` files on cold launch.

---

## Open Questions

1. **Wave 3 Mobile Tail Order:** `crates/srx-mobile/src/types.rs` ends at `ListThemes`, `ThemeCatalog`, and `SuspendedCleanly`. Pending Wave 3 items from [workbench.md](./workbench.md) must merge before `OutlinerFrame` appends so positional `postcard` discriminants stay aligned.
2. **Legacy `refs/sharbh/docs/*` Reference:** Confirm removal of the obsolete `refs/sharbh/docs/*` outliner sentence in [editor.md](../features/editor.md) §2 in favor of working-tree File Graphs.

---

## Critical User Journeys (CUJs)

### CUJ 1: Cold Launch in a Code Repository vs. a File Graph

* **Given:** A clean Git repository holds a Next.js `pages/` directory and zero `.srx/vault.toml` or `logseq/config.edn` marker.
* **When:** The user launches Sharbh on Desktop, then runs `Cmd+Shift+J` (or `srx journal`) to open the personal journal.
* **Then:** Cold launch stays in `ThreadFirst` with zero `srx-index` spawn and zero untracked files. `Cmd+Shift+J` opens a virtual zero-write journal in the OS data directory until the first keystroke.

### CUJ 2: Lossless Dual-Grammar Editing

* **Given:** A vault holds `journals/2026_12_26.md` (`BulletOutliner`), while a code repository holds `README.md` and `plan/tasks/t-01.md` (`ProseSections`).
* **When:** The user collapses and indents blocks in the journal, then edits one line in `README.md` and saves explicitly.
* **Then:** The journal saves through `AutoSavePolicy::AfterDelay { delay_ms: 500 }` with `expected_blake3` conflict check. `README.md` receives one byte-exact `TextEdit` patch with zero bullet rewrites. `plan/tasks/t-01.md` keeps explicit save and `Cedar` Invariant 3c protection.

### CUJ 3: Links, Backlinks, Flat Queries, and `BlockStack`

* **Given:** A vault holds notes with `key:: value` properties, `[[page]]` links, and `((block-uuid))` transclusions.
* **When:** The user expands backlinks, opens unlinked mentions, runs `{{query (and (task TODO) (priority A))}}`, and sends a block to the right drawer.
* **Then:** `srxd` spawns `srx-index serve` on first demand. The query runs on a read-only SQLite connection in `<= 50 ms` (`<= 1,000` rows), displays in `TabularWindow`, and mounts the block in `ToolId::BlockStack` inside `ToolDrawer`. Any `#+BEGIN_QUERY` or Clojure `:view` block emits an explicit diagnostic.

### CUJ 4: Static Click-to-Focus Embed Cards

* **Given:** A journal holds `{{embed-code path:line}}`, `{{embed-thread id}}`, and `{{embed-terminal label}}` cards.
* **When:** The user scrolls past the cards, then clicks one card inside a trusted repository.
* **Then:** All cards paint as static previews with zero nested PTY or RCE risk. Clicking focuses the existing `MainStage` Editor, `Thread`, or `TerminalDock` under existing `Cedar` gates.

### CUJ 5: Concurrent Desktop and Mobile Patch Writes

* **Given:** Desktop holds an open journal at digest `H1`, and Mobile submits an offline capture via `OfflineDraftQueue` and `srx-relay`.
* **When:** Mobile reconnects and appends a block, then Desktop flushes a `500 ms` auto-save with `expected_blake3 = H1`.
* **Then:** `srxd` applies the Mobile append via `expected_blake3` patch write. Desktop detects `SaveConflictStatus::ModifiedOnDisk` via `detect_save_conflict`, skips overwrite, and displays a non-blocking merge banner.

### CUJ 6: Passive Logseq Import and Zero-Storage Web

* **Given:** A user owns a Logseq folder with `logseq/config.edn` that contains `:custom.js`, `:preferred-format :org`, and a shortcut bound to `Alt+A`.
* **When:** The user runs `srx import logseq <dir> --apply` and opens `/outliner` in `srx-web`.
* **Then:** The CLI writes validated keys to `<config_dir>/logseq.toml` below `UserGlobal`, strips `:custom.js` and `:custom.css`, blocks `Alt+A` via `SafetyCapsuleLock`, and warns on `:org`. `srx-web` keeps `0 B` browser storage under strict CSP and sends `<= 64 KiB` `TextEdit` patches.

---

## Technical Plan (Architecture)

### 1. System Topology and Lazy Data Plane

Sharbh keeps `srxd` free of eager optional workers ([kernel.md](../specs/kernel.md) §1.1–§1.2). Note that `srxd` already links `rusqlite` for `srx-kernel.db` and `srx-audit.db` (`crates/srxd/Cargo.toml:33`). The true invariants are: zero `srx-editor` in `srxd`, zero direct `srx-index.db` access in `srxd`, zero `rusqlite` in `srx-ui`, and zero `srx-editor` in `srx-mobile`.

```mermaid
flowchart LR
    Disk["File Graph (.md, .srx/vault.toml, assets)"] -->|"OsFs read / NativeFs CAS write"| Editor["srx-editor (BlockTree, default-features=false)"]
    Editor --> UI["srx-ui (GPUI, peer Outliner)"]
    Editor --> TUI["srx-tui (Ratatui, under 30 MiB)"]
    Editor --> Web["srx-web (0 B storage, wasm32 island)"]
    Editor -->|"Single canonical parser"| Index["srx-index serve (lazy worker, under 30 MiB)"]
    UI -->|"DaemonWorker IPC (0x0810..=0x0817)"| Srxd["srxd (Lane::Index + file-patch)"]
    TUI --> Srxd
    Web -->|"HTTP /api/v1/outliner (max 64 KiB)"| Srxd
    Mob["srx-mobile (8-sym C-ABI)"] --> Relay["srx-relay"]
    Relay --> Srxd
    CLI["srx CLI (journal, notes, import logseq)"] --> Srxd
    Srxd -->|"Lazy spawn on demand"| Index
    Srxd -->|"expected_blake3 patch"| Disk
    Srxd -.-> TV["--kiosk-tv (read-only tile)"]
    Site["srx-site (0 B JS static site)"] -.-> Disk
    Disk -->|"Incremental scan"| Index
```

* **Vault detection:** A directory counts as a File Graph only when `.srx/vault.toml` or `logseq/config.edn` exists at its root. Bare `pages/` never triggers vault mode.
* **Cross-OS personal vault path:** `srx-sys` resolves `$XDG_DATA_HOME/srx/vault` on Linux, `~/Library/Application Support/srx/vault` on macOS, and `%LOCALAPPDATA%\srx\vault` on Windows. `ConfigLayer::UserGlobal` key `vault_root_override` overrides this path.
* **Date and first-keystroke rules:** Journals use local calendar date `YYYY_MM_DD.md`. On midnight rollover, Sharbh updates the active agenda pointer without closing open buffers. First keystroke creates the vault directory (`0o700`, `O_NOFOLLOW`) and writes the file atomically via `srx_sys::NativeFs`.
* **Truly lazy `srx-index` worker:** `srx-index` gains a `serve` subcommand running `SocketPlane::Worker` framing under `srxd::sup` (`WORKER_ID_INDEX`) and `Lane::Index` in `crates/srxd/src/rpc_lanes.rs`. `srxd` spawns `srx-index serve` only on first backlink, query, neighbor, or unlinked-mention RPC. An idle TTL stops the worker after inactivity. Every vault save sends one lightweight `CMD_GRAPH_REINDEX_PATH` notification (`expected_blake3`) for single-file incremental refresh.

### 2. Single Canonical Dual-Grammar Parser (`srx-editor`)

`srx-editor` exposes `outliner` behind `default-features = false` so `srx-index` imports the exact same `&str` parser with zero C `tree-sitter` dependency:

* **Grammar precedence:** `ProseSections` wins whenever a file contains `<!-- srx:sync:start:* -->`, `<!-- srx:plan:meta -->`, or sits outside a marked File Graph (including `README.md`, `design/*.md`, `CHANGELOG.md`, and `plan/**`). `BulletOutliner` applies inside marked File Graphs under `pages/` and `journals/` when non-empty body lines outside fences start with `- ` or `* `.
* **Typed edits (`ADR-0004`):** Mutations emit `srx_editor::TextEdit { range: Range<ByteOffset>, replacement: String }` from `crates/srx-editor/src/buffer.rs:22-25`. Raw `usize` offsets never cross module or wire boundaries. Files above `600 KiB` open in raw text mode.
* **Primitive reuse:** Bullet collapse reuses `FoldIndex` (`crates/srx-editor/src/folding.rs`). Property and query tables reuse `TabularWindow` (`crates/srx-editor/src/tabular.rs`). Auto-save reuses `AutoSavePolicy::AfterDelay { delay_ms: 500 }` and `detect_save_conflict` (`crates/srx-editor/src/history.rs`). Confined atomic writes reuse `ConfinedDir` and `NativeFs` (`crates/srx-sys/src/fs.rs`).
* **Height indexing:** `crates/srx-editor/src/height.rs::FenwickHeightIndex` gains `resize(&mut self, line_count: usize)` plus an `O(N)` rebuild path over the visible `FoldIndex` projection. Indexing visible rows only fixes binary lifting over zero-height collapsed lines. At the `600 KiB` cap, rebuild time stays well below frame budgets.
* **Embed syntax:** Supported static embed cards use `{{embed-code path:line}}`, `{{embed-thread id}}`, `{{embed-terminal label}}`, and `((block-uuid))` transclusions. Transitive `((block-uuid))` chains stop at cycle depth `4` and inherit `min(TrustRank)`.

### 3. Rebuildable `srx-index.db` v2 Schema and Flat Query Engine

`srx-index` increments `INDEX_SCHEMA_VERSION` from `1` to `2`. Opening a `v1` database drops and recreates `srx-index.db`, then triggers `rebuild_from_canonical` for `scip_edges`, `transcript_imports`, and `cas_blobs`. `crates/srx-index/Cargo.toml` adds `blake3`.

```sql
CREATE TABLE IF NOT EXISTS graph_pages (
    vault_id    BLOB NOT NULL CHECK (length(vault_id) = 32),
    page_id     INTEGER PRIMARY KEY,
    slug        TEXT NOT NULL,
    title       TEXT NOT NULL,
    namespace   TEXT,
    grammar     INTEGER NOT NULL CHECK (grammar IN (0, 1)),
    rel_path    TEXT NOT NULL,
    mtime_ns    INTEGER NOT NULL,
    blake3      BLOB NOT NULL CHECK (length(blake3) = 32),
    trust_rank  INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    UNIQUE (vault_id, slug)
) STRICT;

CREATE TABLE IF NOT EXISTS graph_blocks (
    vault_id      BLOB NOT NULL CHECK (length(vault_id) = 32),
    block_id      INTEGER PRIMARY KEY,
    page_id       INTEGER NOT NULL REFERENCES graph_pages(page_id) ON DELETE CASCADE,
    parent_id     INTEGER,
    ord           INTEGER NOT NULL,
    explicit_uuid TEXT,
    body_redacted TEXT NOT NULL,
    task_state    TEXT,
    priority      INTEGER,
    due_ns        INTEGER,
    trust_rank    INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4)
) STRICT;

CREATE TABLE IF NOT EXISTS graph_links (
    vault_id     BLOB NOT NULL CHECK (length(vault_id) = 32),
    src_block_id INTEGER NOT NULL REFERENCES graph_blocks(block_id) ON DELETE CASCADE,
    dst_kind     TEXT NOT NULL CHECK (dst_kind IN ('page','tag','alias','block','plan')),
    dst_key      TEXT NOT NULL,
    PRIMARY KEY (src_block_id, dst_kind, dst_key)
) STRICT;

CREATE TABLE IF NOT EXISTS graph_props (
    vault_id  BLOB NOT NULL CHECK (length(vault_id) = 32),
    block_id  INTEGER NOT NULL REFERENCES graph_blocks(block_id) ON DELETE CASCADE,
    prop_key  TEXT NOT NULL,
    prop_type TEXT NOT NULL CHECK (prop_type IN ('text','number','date','bool','url','ref')),
    text_val  TEXT,
    num_val   REAL,
    PRIMARY KEY (block_id, prop_key)
) STRICT;
```

* **FTS5 reuse:** Reuse existing `doc_fts` with a `vault_id` source prefix rather than adding a second `graph_fts` virtual table. Run `LinearSecretMatcher` (`K-INV-12`) before inserting `body_redacted` or FTS tokens.
* **Cross-OS slug hygiene:** Normalize page slugs to NFC Unicode, reject `..`, path separators, control characters, and Windows reserved names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and emit collision diagnostics on case-insensitive conflicts. On duplicate `id:: <uuid>`, keep the lexicographically smallest `rel_path` and report a diagnostic. Allow only `https://` and `http://` in `url` properties (blocking `javascript:`, `file:`, and `data:`), and warn on Punycode hosts (`INV-SURF-24`).
* **Flat query engine:** `{{query ...}}` supports `and`, `or`, `not`, `page`, `tag`, `property`, `has-property`, `task`, `priority`, and `between` (ISO dates and numbers) with at most `2` joins. Queries run on a dedicated `SQLITE_OPEN_READ_ONLY` connection with `PRAGMA query_only = ON`, `PRAGMA temp_store = FILE`, `sqlite3_set_authorizer` restricted to `SELECT` on `graph_*` and `doc_fts`, SQL `LIMIT 1001`, `sqlite3_progress_handler` step budget, and input AST caps (`<= 2 KiB`, `<= 16` clauses). Reject `#+BEGIN_QUERY` and Clojure `:view` lambdas with explicit diagnostics.

### 4. Wire Protocol Reservation (`0x0810..=0x0817`) and Unified Write Path

`CapFlags::OUTLINER_GRAPH_V1 = 1 << 32` gates all outliner RPCs. `crates/srx-proto/src/version.rs::rpc_kind` mirrors `0x0810..=0x0817` inside `INDEX_RANGE_START` (`0x0800..=0x08FF`).

| Opcode | Constant | Purpose |
| :--- | :--- | :--- |
| `0x0810` | `CMD_GRAPH_STATUS` | Return `vault_id`, `graph_rev: u64`, grammar counts, freshness |
| `0x0811` | `CMD_GRAPH_REINDEX_PATH` | Incremental single-file re-index after save (`rel_path`, `blake3`) |
| `0x0812` | `CMD_GRAPH_PAGE_LIST` | Cursor-paginated page/journal catalog (`<= 48 KiB` inline) |
| `0x0813` | `CMD_GRAPH_BACKLINKS` | Linked backlinks + optional lazy FTS5 unlinked hits (`<= 100`) |
| `0x0814` | `CMD_GRAPH_RESOLVE_REF` | Resolve `[[page]]`, `((uuid))`, or read-only `[[plan/...]]` |
| `0x0815` | `CMD_GRAPH_QUERY` | Flat `{{query ...}}` (`<= 2` joins, `<= 1,000` rows, `graph_rev`) |
| `0x0816` | `CMD_GRAPH_NEIGHBORS` | 1–2 hop neighbor tree nodes and edges (`graph_rev` cursor) |
| `0x0817` | `CMD_OUTLINER_PATCH_FILE` | `expected_blake3`-guarded `TextEdit` patch write (routed by `srxd`) |
| `0x0818..=0x081F` | `v0.4.0` Extension | Stratified Datalog, SRS cards, Graph View, Whiteboards, and PDF ink (see below) |
| `0x0820..=0x082F` | Reserved | Future outliner and knowledge-graph protocol extensions |

* **DTO rules:** Every request and response struct uses `#[serde(deny_unknown_fields)]` and fixed-width integers (`u32`, `u64`, `i64`). Paginated replies carry `graph_rev: u64`, `cursor: Option<String>`, `next_cursor: Option<String>`, `has_more: bool`, and `cas_overflow_digest: Option<[u8; 32]>` for Web or Mobile clients without `SHM_REF`.
* **Unified patch write path:** Local Desktop and TUI apply minimal `TextEdit` patches via `srx_sys::NativeFs` with advisory file lock (`flock` / `LockFileEx`) and `expected_blake3` CAS. Remote Web (`<= 64 KiB` body) and Mobile send `CMD_OUTLINER_PATCH_FILE` (`0x0817`) to `srxd`, which checks `srx-policy`, validates `expected_blake3`, applies raw UTF-8 byte ranges (zero `srx-editor` linkage in `srxd`), suppresses watcher self-write loops, notifies open UI buffers, and triggers `CMD_GRAPH_REINDEX_PATH`.
* **Secret auto-save guard:** Before auto-saving a dirty vault journal, run `LinearSecretMatcher`. If a secret matches, pause auto-save and show an inline warning banner requiring explicit user confirmation.

### 5. Shell Integration, `BlockStack`, `Tab`, and Surface Rules

* **Shell preservation:** Keep `WorkspaceMode::{ThreadFirst, IdeFull}`, `ui-state.v1.json`, and `workbench-layout.v2.json` unchanged. Open Outliner as a peer `MainStage` view reusing existing `PaneKind::DocsOutline` (`crates/srx-kit/src/types.rs:75`) via `srx journal`, `Cmd+Shift+J`, explicit vault marker, or `UserGlobal` `startup_view = "journal"`.
* **`ToolId::BlockStack` capability matrix (`crates/srx-kit/src/shell.rs`):** Mount `BlockStack` inside `PartRegion::TOOL_DRAWER` (`PART_REGION_COUNT = 6`, closed at cold start):
  * `Desktop`: `ToolCapability::Native`
  * `Mobile` / `Tablet` / `Tui`: `ToolCapability::Native`
  * `Web`: `ToolCapability::SsrFragment`
  * `TvKiosk`: `ToolCapability::Unavailable`
* **`Tab` and `Shift+Tab` routing:** Reuse `TabOwner::EditorIndent` inside focused `BulletOutliner` buffers (`crates/srx-kit/src/overlay.rs`). Guard global `composer.cycle_safe_mode` (`VER-SURF-37`) with `ContextKeyExpr::Flag("composer.focused")` so `Shift+Tab` outdents bullets without cycling agent `AutonomyMode`. Respect `TabArbitrationPolicy::ExplicitOnly`. Coordinate with `srx-editor::modal::arbitrate_tab`.
* **Web (`srx-web`, `FF-185`):** SSR routes `/notes`, `/journal`, `/agenda`, and `/neighbors` use `DOCUMENT_CSP` (`script-src 'none'`). `/outliner` reuses `EDITOR_DOCUMENT_CSP` (`script-src 'self' 'wasm-unsafe-eval'`). Host HTTP API endpoints (`GET /api/v1/outliner/page`, `POST /api/v1/outliner/patch`, `GET /api/v1/outliner/query`, `GET /api/v1/outliner/backlinks`) require `Authorization: Bearer`, enforce `MAX_BODY_BYTES = 65_536`, and write zero cookies or browser storage. Serve `assets/*` through a sandboxed same-origin route (`Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`, reject `.svg` in `v0.1.0`). Additive `wasm_abi.rs` exports stay at `WEB_EDITOR_ABI_VERSION = 1`: `srx_web_outliner_parse`, `srx_web_outliner_apply_edit`, and `srx_web_outliner_render_spans` (delta `<= +150 KiB` gzip).
* **Mobile (`srx-mobile`, `FF-186`):** Keep the exact eight exported C symbols in `srx_mobile.h` and zero `srx-editor` linkage. After Wave 3 tail reconciliation (Open Question 1), append one nested `MobileRequest::OutlinerFrame(OutlinerFrameRequest)`, `MobileResponse::OutlinerFrameReply(OutlinerFrameResponse)`, and `MobileEvent::OutlinerUpdated`. Add optional `target_vault: Option<String>`, `target_rel_path: Option<String>`, and `capture_utc_date: Option<String>` to `QueueOfflineDraft` (`FF-093`) so reconnect routes offline notes to the capture date's journal.
* **TV (`--kiosk-tv`):** Populate the existing `Runs & Plan` tile in `TvWallboardModel` (`crates/srx-ui/src/gpui/kiosk.rs`) and mirror read-only KPI counts in `TvWallboardView` (`crates/srx-web/src/ui.rs`). When `srx-index` is dormant, show `Dormant` with zero worker spawn.
* **Image and media limits:** Reconcile `MAX_IMAGE_BYTES = 10 MiB` and `MAX_IMAGE_DIM = 4096` in `crates/srx-ui/src/security.rs`, share the `<= 32 MiB` decoded RGBA LRU budget, block remote `https://` images in `AirgapLocal`, and reject `.svg` files in `v0.1.0`.
* **Passive importer (`srx-kit/src/logseq.rs`):** Gate behind `#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]`. Reuse `ImportReport` (`1 MiB` byte cap, depth `16`, max `2_048` entries). Allowlist `:preferred-format`, `:journal/page-title-format`, `:pages-directory`, `:journals-directory`, `:default-home`, `:shortcuts`, and `:start-of-week`. Strip `:custom.js`, `:custom.css`, recursive `:macros`, and reader tags. Warn and skip `.org` files when `:preferred-format` is `:org`. Write output to `<config_dir>/logseq.toml`, loaded by `srx-kernel` `ConfigResolver` below `UserGlobal`.
* **Query cache:** Maintain a `<= 1 MiB` stale-while-revalidate LRU cache in `srx-ui` keyed by `(query_blake3, graph_rev)`.

### 6. CLI Subcommand Contracts (`crates/srx/src/notes.rs`)

| Command | Flags | Exit Codes |
| :--- | :--- | :--- |
| `srx journal [open\|append <text>]` | `--date YYYY-MM-DD`, `--vault <path>`, `--output-format json` | `0` ok, `1` conflict/io, `2` usage |
| `srx notes list\|read\|backlinks` | `--page <slug>`, `--unlinked`, `--limit <n>`, `--output-format json` | `0` ok, `1` not found, `2` usage |
| `srx notes query <expr>` | `--limit <= 1000`, `--output-format json` | `0` ok, `1` diagnostic, `2` usage |
| `srx notes neighbors <slug>` | `--depth 1\|2`, `--output-format json` | `0` ok, `1` not found, `2` usage |
| `srx import logseq <dir>` | `--dry-run` (default), `--apply`, `--output-format json` | `0` ok, `1` validation error, `2` usage |

---

## Alternatives Considered

### Alternative A: Unconditional `OutlinerFirst` Cold-Start Default

* **Pros:** Every launch displays a journal without a keybinding or vault marker.
* **Cons:** Conflicts with `design/workbench.md` Wave 3 (`ThreadFirst`), breaks `ui-state.v1.json` rollback via `#[serde(deny_unknown_fields)]`, forces a virtual personal vault fallback on code repositories, and risks bare `pages/` false positives on web projects.
* **Reason for Rejection:** Technical mismatch with single-authority shell contracts and rollback safety. Peer `MainStage` launch via explicit markers, `Cmd+Shift+J`, `srx journal`, or `UserGlobal` config keeps code workflows intact.

### Alternative B: SQLite-Canonical DB-Graph

* **Pros:** Simplifies relational constraints without filesystem scans.
* **Cons:** Removes plain-text Git diffs, breaks external editors, and locks notes inside binary SQLite files.
* **Reason for Rejection:** Plain-text `.md` File Graphs preserve Git history and CLI compatibility; rebuildable `srx-index.db` handles queries.

### Alternative C: Bundle Datalog, SRS, Force-Directed Graphs, and Live PTY Embeds in `v0.1.0`

* **Pros:** Covers more secondary Logseq features in one release.
* **Cons:** Adds a SQL-pool/temp-spill defense layer, a fifth durable log format (`.srx/srs-log.jsonl`) with unresolved algorithm and relink rules, duplicate graph physics engines, and click-to-RCE risks on nested PTYs before `0.1.0-alpha.1` exists.
* **Reason for Rejection:** Disproportionate complexity and security surface for pre-alpha `VERSION 0.0.1`. Outliner Core ships first; those four items move cleanly to `v0.2.0`.

### Alternative D: Separate Parser Inside `srx-index`

* **Pros:** Avoids a `srx-index -> srx-editor` Cargo edge.
* **Cons:** Duplicates grammar detection, link extraction, and property parsing, guaranteeing drift between Live-Preview and backlinks.
* **Reason for Rejection:** `srx-index` can depend on `srx-editor` with `default-features = false` (zero C `tree-sitter`) while preserving `srxd` and `srx-mobile` isolation.

### Alternative E: Depend on `pulldown-cmark` in `srx-editor`

* **Pros:** Reuses an existing `MIT` CommonMark crate already present in `srx-site`.
* **Cons:** Lacks byte-exact lossless round-trip edits, `key:: value` properties, `((uuid))` references, and task markers; increases `srx-web` `wasm32` size.
* **Reason for Rejection:** One focused clean-room parser over `RopeBuffer` emits exact `TextEdit` patches directly within the `wasm32` gzip budget.

### Alternative F: Mint `workbench-layout.v3.json` Pre-GA

* **Pros:** Leaves `v2` untouched if `WorkspaceMode` changes.
* **Cons:** Creates three layout schema files (`v1`, `v2`, `v3`) before `0.1.0-alpha.1` ships.
* **Reason for Rejection:** Keeping `WorkspaceMode::{ThreadFirst, IdeFull}` removes the need for `v3` entirely.

### Alternative G: Add Outliner `plugin.toml` / WIT Hooks in `v0.1.0`

* **Pros:** Reserves hook names early.
* **Cons:** `wasmtime` AOT execution stays in `v0.4.0` ([ADR-0007](../adr/0007-sandbox.md), [ADR-0015](../adr/0015-plugin.md)), leaving empty declarative stubs with no runtime host.
* **Reason for Rejection:** Deferred to `v0.4.0` to avoid unbacked API surface.

---

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| False-positive vault detection on web repositories | Untracked `journals/*.md` files break `FF-211` clean-`HEAD` checks | Require `.srx/vault.toml` or `logseq/config.edn`; ignore bare `pages/` |
| Concurrent edit overwrite (`Desktop` vs. `Mobile`/`CLI`) | Silent data loss on `500 ms` auto-save | Advisory lock plus `expected_blake3` CAS (`detect_save_conflict`) and conflict banner |
| Watcher feedback loop after local save | Repeated re-index CPU spikes | Suppress self-write events and send single-file `CMD_GRAPH_REINDEX_PATH` |
| Unconfirmed secret auto-saved to disk | Credential leak into Git vault | Pause auto-save when `LinearSecretMatcher` hits; prompt user confirmation |
| Query temp-memory DoS or lock contention | `srx-index` exceeds `30 MiB` RSS or blocks writes | Dedicated `SQLITE_OPEN_READ_ONLY` connection, `temp_store = FILE`, `<= 2` joins, authorizer, `LIMIT 1001` |
| Multi-vault slug collision or cross-trust leakage | Wrong links or untrusted text leaks into agent prompts | Partition all `graph_*` tables by `vault_id`; carry `trust_rank`; scrub with `LinearSecretMatcher` |
| Untrusted `url` property or `.svg` asset exploit | XSS, scheme abuse, or parser bomb | Allow `https://`/`http://` only; Punycode warning; reject `.svg` in `v0.1.0`; sandboxed media route |
| `srx-web` `wasm32` bundle exceeds `2.0 MiB` gzip | Fails `FF-185` CI budget | Keep indexing, query, and import host-side; gate `wasm32` delta `<= +150 KiB` gzip |
| `srx-index` eviction during active query | Query fails mid-request | Respawn lazily on retry; serve stale cached table in `srx-ui` keyed by `graph_rev` |
| `FenwickHeightIndex` drift on collapse/splice | Scrollbar jumps or hidden block selected | Index visible `FoldIndex` rows only; add `resize()` + `O(N)` rebuild |
| `srx-mobile` positional `postcard` discriminant skew | Wire decode failures across client versions | Reconcile Wave 3 tails before appending `OutlinerFrame`; lock `abi_parity.rs` |
| `FF-226` / `VER-SURF-79`–`84` ledger gaps | Doc/gate ID collisions across concurrent specs | Reconcile `features/freeze.md` and `specs/surfaces.md` in Wave 4 |

---

## Detailed Implementation Plan

Delivery runs across four waves inside the `38` `v0.1.0` runtime crates (`44` total) plus `srx-site`. Each numbered item specifies exact files and actions.

### Target Files to Create / Modify

#### Wave 1 — Canonical Parser, Wire Protocol, Lazy `srx-index serve`, Patch Writes, and CLI

1. `crates/srx-proto/src/version.rs` (**Modify**): Add `CapFlags::OUTLINER_GRAPH_V1 = 1 << 32`. Mirror `0x0810..=0x0817` inside `pub mod rpc_kind`.
2. `crates/srx-proto/src/daemon_rpc.rs` (**Modify**): Define `0x0810..=0x0817` constants and `#[serde(deny_unknown_fields)]` DTOs with `graph_rev: u64` pagination and `cas_overflow_digest`. Reserve `0x0818..=0x082F`.
3. `crates/srx-proto/src/lib.rs` (**Modify**): Re-export `CapFlags::OUTLINER_GRAPH_V1`, opcodes, and DTOs.
4. `crates/srx-editor/src/outliner.rs` (**Create**): Implement `default-features = false` `&str` dual-grammar parser (`BulletOutliner`, `ProseSections`). Emit `srx_editor::TextEdit` (`Range<ByteOffset>`). Fall back to raw text above `600 KiB`.
5. `crates/srx-editor/src/height.rs` (**Modify**): Add `resize(&mut self, line_count: usize)` and visible-projection rebuild helpers to `FenwickHeightIndex`.
6. `crates/srx-editor/src/markdown.rs` (**Modify**): Delegate structured preview spans to `outliner.rs`. Preserve HTML sanitization and `MAX_MARKDOWN_WYSIWYG_BYTES` checks.
7. `crates/srx-editor/src/session.rs` (**Modify**): Track `BlockTree`, active focus span, raw toggle, `FoldIndex` collapse sync, and `FenwickHeightIndex` updates on `apply_edits`.
8. `crates/srx-editor/src/lib.rs` (**Modify**): Export `outliner` module under `default-features = false`.
9. `crates/srx-index/Cargo.toml` (**Modify**): Add `blake3.workspace = true` and `srx-editor = { path = "../srx-editor", default-features = false }`.
10. `crates/srx-index/src/types.rs` (**Modify**): Increment `INDEX_SCHEMA_VERSION` to `2`. Declare graph, backlink, query, and neighbor DTOs.
11. `crates/srx-index/src/graph.rs` (**Create**): Reuse `srx_sys::ConfinedDir` and `srx_editor::outliner`. Partition by `vault_id`. Enforce slug hygiene, duplicate UUID tie-break, `url` allowlist, cycle depth `4`, `trust_rank`, and `LinearSecretMatcher`.
12. `crates/srx-index/src/query.rs` (**Create**): Compile flat `{{query ...}}` (`<= 2` joins) to parameterized SQLite on a read-only connection (`temp_store = FILE`, authorizer, `LIMIT 1001`, step cap). Reject `#+BEGIN_QUERY` and `:view`.
13. `crates/srx-index/src/store.rs` (**Modify**): Add `vault_id`-partitioned `STRICT` tables `graph_pages`, `graph_blocks`, `graph_links`, and `graph_props`. Reuse `doc_fts`. Trigger `rebuild_from_canonical` on `v1 -> v2`.
14. `crates/srx-index/src/main.rs` (**Modify**): Add `serve` subcommand implementing `SocketPlane::Worker` loop for `0x0810..=0x0816` with idle exit.
15. `crates/srx-index/src/lib.rs` (**Modify**): Export `graph` and `query` modules.
16. `crates/srxd/src/rpc_lanes.rs` (**Modify**): Add `Lane::Index` semaphore classification for `0x0810..=0x0816`.
17. `crates/srxd/src/sup.rs` (**Modify**): Add `WORKER_ID_INDEX` lazy supervision and idle TTL eviction.
18. `crates/srxd/src/lib.rs` & `crates/srxd/src/server.rs` (**Modify**): Negotiate `CapFlags::OUTLINER_GRAPH_V1`, dispatch `0x0810..=0x0816` to `srx-index serve`, and handle `0x0817` `expected_blake3` raw patch writes without `srx-editor`.
19. `crates/srx-policy/src/paths.rs` & `crates/srx-policy/src/engine.rs` (**Modify**): Confine vault paths, block remote fetches under `AirgapLocal`, enforce `Cedar` Invariant 3c on `plan/**`, and validate transitive `min(TrustRank)`.
20. `crates/srx-kernel/src/lib.rs` (**Modify**): Load optional `<config_dir>/logseq.toml` in `ConfigResolver` below `UserGlobal`. Resolve `vault_root_override`.
21. `crates/srx/src/notes.rs` (**Create**): Implement `srx journal`, `srx notes`, and `srx import logseq` CLI subcommands with JSON output and documented exit codes.
22. `crates/srx/src/main.rs` (**Modify**): Register new CLI subcommands alongside existing `Import` variants.

#### Wave 2 — Peer `MainStage` View, `BlockStack`, Passive Importer, GPUI, TUI, and TV

23. `crates/srx-kit/src/shell.rs` (**Modify**): Add `ToolId::BlockStack` in `RightToolDrawer`. Update `slug`, `mount_region`, `from_legacy_slug`, and exhaustive `surface_tool_capability` across all six surfaces. Keep `WorkbenchLayoutV2` unchanged.
24. `crates/srx-kit/src/overlay.rs` (**Modify**): Guard `composer.cycle_safe_mode` with `ContextKeyExpr::Flag("composer.focused")`. Route `Tab`/`Shift+Tab` inside `BulletOutliner` to `TabOwner::EditorIndent`.
25. `crates/srx-kit/src/outliner.rs` (**Create**): Define unconditional (`default-features = false`, zero `srx-editor`) DTOs (`OutlinerFrameRequest`, `OutlinerFrameResponse`, `BlockStackRef`, `NeighborTreeModel`).
26. `crates/srx-kit/src/logseq.rs` (**Create**): Gate behind `#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]`. Reuse `ImportReport` (`1 MiB`, depth `16`, `2_048` entries). Validate shortcuts via `SafetyCapsuleLock`, warn on `:org`, strip `:custom.js`/`:custom.css`.
27. `crates/srx-kit/src/lib.rs` (**Modify**): Export `outliner` unconditionally and `logseq` under `#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]`.
28. `crates/srx-ui/src/daemon.rs` (**Modify**): Add `DaemonWorker` IPC wrappers for `0x0810..=0x0817` and save-triggered `CMD_GRAPH_REINDEX_PATH`.
29. `crates/srx-ui/src/state.rs` (**Modify**): Persist `BlockStack` references in memory or existing drawer state without altering `ui-state.v1.json` or `workbench-layout.v2.json`.
30. `crates/srx-ui/src/security.rs` (**Modify**): Reconcile `MAX_IMAGE_BYTES = 10 MiB` and `MAX_IMAGE_DIM = 4096`. Reject `.svg` in `v0.1.0`. Share `<= 32 MiB` RGBA LRU budget.
31. `crates/srx-ui/src/gpui/outliner.rs` (**Create**): Render `FenwickHeightIndex`-virtualized Live-Preview blocks, `FoldIndex` collapse, `TabularWindow` properties, static click-to-focus embed cards, query LRU cache, and `LinearSecretMatcher` auto-save pause banner.
32. `crates/srx-ui/src/gpui/neighbors.rs` (**Create**): Render 1–2 hop backlink and neighbor tree explorer.
33. `crates/srx-ui/src/gpui/inspector.rs` (**Modify**): Mount `ToolId::BlockStack` inside `PartRegion::TOOL_DRAWER`.
34. `crates/srx-ui/src/gpui/kiosk.rs` (**Modify**): Populate `Runs & Plan` tile in `TvWallboardModel` with read-only agenda KPI counts (`Dormant` when `srx-index` is stopped).
35. `crates/srx-ui/src/gpui/mod.rs` (**Modify**): Expose `outliner` and `neighbors` under `#[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]`.
36. `crates/srx-ui/src/gpui_app.rs` (**Modify**): Mount `PaneKind::DocsOutline` peer view on `MainStage`, bind `Cmd+Shift+J`, and wire `AutoSavePolicy` plus conflict banner.
37. `crates/srx-tui/src/daemon.rs` (**Modify**): Add `DaemonBridge` wrappers for `0x0810..=0x0817`.
38. `crates/srx-tui/src/outliner.rs` (**Create**): Render active-block raw Markdown, styled unfocused spans, 1–2 hop neighbor tree, and `BlockStack` pane (`>= 100` cols) or modal (`80x24`).
39. `crates/srx-tui/src/render.rs`, `crates/srx-tui/src/runtime.rs`, `crates/srx-tui/src/app.rs`, `crates/srx-tui/src/lib.rs` (**Modify**): Wire peer view routing, key dispatch, and module export under `< 30 MiB` RSS.

#### Wave 3 — Zero-Storage Web (`FF-185`) and Frozen C-ABI Mobile (`FF-186`)

40. `crates/srx-web/src/daemon.rs` (**Modify**): Add host RPC wrappers for `0x0810..=0x0817`.
41. `crates/srx-web/src/outliner.rs` (**Create**): Render `0 B JS` SSR `/notes`, `/journal`, `/agenda`, `/neighbors` under `DOCUMENT_CSP` and JSON handlers under `/api/v1/outliner/*` (`Bearer` auth, `<= 64 KiB` body, sandboxed `assets/*` route).
42. `crates/srx-web/src/wasm_abi.rs` & `crates/srx-web/src/wasm_client.rs` (**Modify**): Add additive `srx_web_outliner_parse`, `srx_web_outliner_apply_edit`, and `srx_web_outliner_render_spans` exports (`WEB_EDITOR_ABI_VERSION = 1`, delta `<= +150 KiB` gzip).
43. `crates/srx-web/src/server.rs`, `crates/srx-web/src/ui.rs`, `crates/srx-web/src/lib.rs` (**Modify**): Mount routes (`EDITOR_DOCUMENT_CSP` for `/outliner`), mirror read-only KPI in `TvWallboardView`, and export `outliner`.
44. `crates/srx-mobile/src/types.rs` (**Modify**): Reconcile pending Wave 3 `postcard` tail variants first, then append `OutlinerFrame`, `OutlinerFrameReply`, and `OutlinerUpdated`. Add optional target vault, path, and capture UTC date to `QueueOfflineDraft`.
45. `crates/srx-mobile/src/frames.rs` & `crates/srx-mobile/src/ffi.rs` (**Modify**): Dispatch `OutlinerFrame` over `srx-proto` with zero `srx-editor` linkage. Keep exactly eight exported C symbols in `srx_mobile.h`.
46. `crates/srx-mobile/tests/abi_parity.rs` (**Modify**): Add golden `postcard` byte-vector tests locking reconciled Wave 3 and `OutlinerFrame` order.

#### Wave 4 — Website, Dossier, Spec Reconciliation, and Verification Gates

47. `crates/srx-site/src/routes.rs`, `crates/srx-site/src/pages.rs`, `crates/srx-site/src/learn.rs` (**Modify**): Add `0 B JS` `/outliner/`, `/migrate/logseq/`, and `/learn/play/outliner/` on `--target website`, plus `/features/outliner/` on `--target gh-pages`.
48. `dossiers/logseq/README.md` (**Create**): Author clean-room `AGPL-3.0` (`Disqualified` / `Supersede`) dossier with all six analytical frameworks required by [AGENTS.md](../AGENTS.md) §3.
49. `design/outliner.md` (**Modify**): Update status to `Implemented` after Waves 1–4 pass.
50. `design/README.md`, `design/roadmap.md`, `features/freeze.md`, `features/editor.md`, `specs/proto.md`, `specs/surfaces.md` (**Modify**): Register `FF-229`–`FF-232`, `VER-SURF-85`–`92`, `0x0810..=0x0817`, `CapFlags::OUTLINER_GRAPH_V1`. Reconcile `FF-226`, `VER-SURF-79`–`84`, `pulldown-cmark` note in `design/roadmap.md` §3.1, and legacy `refs/sharbh/docs/*` sentence in `features/editor.md` §2.
51. `crates/srx-drive/Cargo.toml`, `crates/srx-drive/src/lib.rs`, `crates/srx-drive/src/main.rs`, `crates/srx-drive/src/gates.rs`, `crates/srx-drive/src/workloads.rs` (**Modify**): Add `srx-index` dependency and implement `ver-surf-85` through `ver-surf-92` inside `srx-drive workloads --workload`:
    * `ver-surf-85`: Next.js `pages/` repo stays in `ThreadFirst` with zero `srx-index` spawn and clean `git status`.
    * `ver-surf-86`: Lossless round-trip on `README.md`, `plan/tasks/*.md`, and `<!-- srx:sync:start:* -->`, plus `> 600 KiB` raw fallback.
    * `ver-surf-87`: Flat query (`<= 2` joins, `<= 1,000` rows), SQL injection safety, `#+BEGIN_QUERY`/`:view` diagnostics, and lazy `<= 100` unlinked hits.
    * `ver-surf-88`: Concurrent `expected_blake3` conflict detection, `LinearSecretMatcher` auto-save pause, and single-file reindex.
    * `ver-surf-89`: Static embed cards with zero RCE, `Shift+Tab` focus guard, and `<= 16 ms` scroll latency.
    * `ver-surf-90`: Memory caps (`<= 250 MiB VmRSS`, `<= 180 MiB PSS`, `srx-index` `< 30 MiB`, `srx-tui` `< 30 MiB`), `PART_REGION_COUNT == 6`, and `--kiosk-tv` read-only check.
    * `ver-surf-91`: `srx-web` `0 B` storage CSP audit, sandboxed media route, `.svg` reject, and `<= 2.0 MiB` gzip check.
    * `ver-surf-92`: `srx-mobile` 8-symbol C-ABI check, golden `postcard` tail parity, `OfflineDraftQueue` scrub, and passive `config.edn` import safety (`:custom.js`, `Alt+A`, traversal, `:org`).

### Verification Plan

* **Build and Feature Isolation:**
  * `cargo check --workspace`
  * `cargo check -p srx-ui --features gpui-native`
  * `cargo check -p srx-ui --features gpui-headless`
  * `cargo check -p srx-kit --no-default-features --features std`
  * `cargo build -p srx-web --target wasm32-unknown-unknown --release --no-default-features`
  * `cargo tree -p srxd --no-default-features` (zero `srx-editor`, `rustls`, `wasmtime`)
  * `cargo tree -p srx-ui --features gpui-native` (zero `rusqlite`, zero `libwebkit*`)
  * `cargo tree -p srx-mobile --no-default-features` (zero `srx-editor`)
* **Unit, Property, and ABI Tests:**
  * `cargo test -p srx-proto -p srx-editor -p srx-index -p srx-kit -p srx-policy -p srx-kernel -p srx-tui -p srx-web -p srx-mobile -p srx`
  * `cargo test -p srx-editor -- outliner::tests` (include `proptest` UTF-8, emoji, `plan/`, sync-marker round-trips, and cycle depth `> 4`)
  * `cargo test -p srx-index -- query::tests graph::tests` (include SQL injection, read-only authorizer, symlink reject, slug collisions, duplicate UUIDs)
  * `cargo test -p srx-mobile --test abi_parity`
* **License, Docs, Site, and Coverage Checks:**
  * `cargo deny check licenses bans sources`
  * `cargo deny check --features srx-ui/gpui-native`
  * `cargo xtask docs sync && cargo xtask docs check`
  * `cargo xtask design check --strict`
  * `cargo xtask site check --verify-target gh-pages --verify-target website`
  * `cargo llvm-cov --branch -p srx-editor -p srx-index -p srx-kit` (pass target: `>= 75%` branch coverage on new modules)
* **End-to-End Drive Gates:**
  * `cargo run -p srx-drive -- workloads --workload ver-surf-85 --json` through `ver-surf-92`

---

## v0.4.0 Advanced Parity Extension (`FF-237`–`FF-240`)

This section records the implemented `v0.4.0` advanced Logseq parity features built on the `v0.1.0` core. Every `v0.4.0` feature preserves the `44`-crate ceiling, `Apache-2.0` clean-room posture, `#![forbid(unsafe_code)]`, and all existing surface isolation walls.

### 1. Scope and Feature Partition Table (`FF-237`–`FF-240`)

| ID | Scope | Owner Crates | Milestone |
| :--- | :--- | :--- | :--- |
| `FF-237` | Stratified `#+BEGIN_QUERY` Datalog (`0x0818`) and lossless `OrgOutliner` parser for `.org` files | `srx-proto`, `srx-editor`, `srx-index`, `srxd`, `srx` | `v0.4.0` |
| `FF-238` | Deterministic integer `SM-2` SRS (`#card`) scheduler, `graph_srs_cards` table, and six-surface review | `srx-proto`, `srx-index`, `srxd`, `srx-kit`, `srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx` | `v0.4.0` |
| `FF-239` | Deterministic force Graph View (`0x081B`), YAML Whiteboards (`0x081C..=0x081D`), and PDF ink sidecars (`0x081E..=0x081F`) | `srx-proto`, `srx-index`, `srxd`, `srx-kit`, `srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx` | `v0.4.0` |
| `FF-240` | Opt-in Cedar-gated live PTY/Agent embeds, `WASI 0.3` `outliner-extension` WIT world, and `VER-SURF-94`–`97` | `srx-wit`, `srx-wasm`, `srx-policy`, `srx-ui`, `srx-drive`, `srx-site` | `v0.4.0` |

* **`FF-237` — Stratified Datalog and Org-Mode Grammar:**
  * Compile `#+BEGIN_QUERY` expressions into stratified recursive SQLite CTEs with at most `6` joins, `3` strata, recursive depth `8`, `4 KiB` input, and `1,000` rows.
  * Execute every query on a read-only SQLite connection with `PRAGMA query_only = ON`, `sqlite3_set_authorizer`, and `sqlite3_progress_handler` step caps.
  * Reject executable Clojure `:view` lambdas permanently with `VIEW_LAMBDA_FORBIDDEN`. Offer a closed declarative `:result-preset` enum (`Table`, `List`, `Compact`, `Count`).
  * Add `DocumentGrammar::OrgOutliner = 2` in `srx-editor::outliner` for `.org` files inside marked vaults only. Enforce the `600 KiB` `raw_fallback` cap and keep non-vault `.org` files unmodified.
  * Parse `*` headings, `TODO`/`DONE`, `:PROPERTIES:` drawers, `[[file:]]` links, and `#+BEGIN_SRC` fences passively without execution.
* **`FF-238` — Spaced Repetition (`#card`) Engine:**
  * Implement a deterministic integer `SM-2` scheduler with `ease_bp` in `1300..=3500`, `interval_days` in `0..=36500`, and four ratings (`Again`, `Hard`, `Good`, `Easy`).
  * Persist card state in `vault_id`-partitioned `STRICT` table `graph_srs_cards` (`INDEX_SCHEMA_VERSION = 3`). Never mutate Markdown note bodies with scheduler counters.
  * Expose `srx notes srs`, Desktop card review, TUI `/srs`, `0 B JS` SSR Web `/srs`, tail-only Mobile `postcard` frames, and read-only TV due-count KPI tiles.
* **`FF-239` — Physics Graph View, YAML Whiteboards, and PDF Ink Sidecars:**
  * Compute deterministic Fruchterman-Reingold coordinates in `srx-index` with at most `500` nodes, `2,000` edges, and `120` iterations. Output integer `x_bp` and `y_bp` in `0..=10_000`.
  * Render Graph View as native vector lines on Desktop, neighbor summaries on TUI, and `0 B JS` static SVG on Web.
  * Store Whiteboards as pure-Rust YAML files under `whiteboards/<slug>.srx-board.yaml` with `2 MiB` size cap, `2,000` shape cap, and `expected_blake3` CAS writes. Import Logseq `.edn` boards passively and strip executable script nodes.
  * Store PDF highlights and ink strokes in sidecar files under `assets/<stem>.pdf.annot.yaml` with `1 MiB` size cap, `1,000` annotation cap, and `expected_blake3` CAS plus `LinearSecretMatcher`. Keep source PDF bytes strictly immutable.
* **`FF-240` — Live Embeds and `WASI 0.3` Outliner Plugin Hooks:**
  * Keep static click-to-focus embed cards as the default on every surface. Upgrade `{{embed-terminal}}` and `{{embed-thread}}` only under explicit `UserGlobal` opt-in and `Cedar` approval.
  * Cap active live embeds at `2` per workspace on Desktop and TUI. Keep Web, Mobile, and `TvKiosk` permanently static.
  * Define `interface outliner-host` and `world outliner-extension` inside `crates/srx-wit/wit/sharbh-core-v2.wit`. Give plugins zero direct filesystem access; route every write proposal through `policy-gate`, `LinearSecretMatcher`, and `expected_blake3` CAS.

### 2. Architecture Diagram (`v0.4.0` Data Flow)

```mermaid
flowchart LR
    Vault["Marked Vault (.md, .org, .yaml, .pdf)"] --> Srxd["srxd Router (0x0818 to 0x081F, CAS, Secrets)"]
    Srxd --> Index["srx-index serve (Datalog, SM-2, Graph Layout)"]
    Srxd --> Wasm["srx-wasm (WASI 0.3 outliner-extension)"]
    Wasm --> Policy["policy-gate (Cedar and LinearSecretMatcher)"]
    Policy --> Srxd
    Index --> Clients["Desktop, TUI, Web (0 B JS), Mobile, CLI, TV"]
    Srxd --> Clients
```

### 3. Wire Protocol Reservation (`CapFlags::OUTLINER_V4_EXT = 1 << 36`)

`CapFlags::OUTLINER_V4_EXT = 1 << 36` gates all `v0.4.0` RPCs inside `INDEX_RANGE_START` (`0x0800..=0x08FF`). Opcodes `0x0820..=0x082F` remain reserved. Every DTO sets `#[serde(deny_unknown_fields)]` and uses fixed-width integers.

| Opcode | Constant | Purpose |
| :--- | :--- | :--- |
| `0x0818` | `CMD_GRAPH_DATALOG_QUERY` | Run stratified `#+BEGIN_QUERY` (`<= 6` joins, `<= 3` strata, depth `<= 8`, `<= 1,000` rows) |
| `0x0819` | `CMD_SRS_DUE_LIST` | Return paginated due `#card` items and counts for a `vault_id` |
| `0x081A` | `CMD_SRS_RECORD_REVIEW` | Apply one `Again\|Hard\|Good\|Easy` `SM-2` transition inside `graph_srs_cards` |
| `0x081B` | `CMD_GRAPH_FORCE_LAYOUT` | Return deterministic integer `x_bp`/`y_bp` graph layout (`<= 500` nodes, `<= 2,000` edges) |
| `0x081C` | `CMD_WHITEBOARD_LOAD` | Load validated `whiteboards/<slug>.srx-board.yaml` with current BLAKE3 digest |
| `0x081D` | `CMD_WHITEBOARD_PATCH` | Write whiteboard YAML via `expected_blake3` CAS and `LinearSecretMatcher` |
| `0x081E` | `CMD_PDF_ANNOTATION_LIST` | Read sidecar `assets/<stem>.pdf.annot.yaml` annotations for one PDF stem |
| `0x081F` | `CMD_PDF_ANNOTATION_UPSERT` | Patch sidecar PDF annotations via `expected_blake3` CAS (PDF binary untouched) |

* **Mobile C-ABI preservation:** Keep the exact eight exported symbols in `srx_mobile.h` (`SRX_MOBILE_ABI_VERSION = 1`). Append `postcard` variants strictly at the tail of `MobileRequest`, `MobileResponse`, and `MobileEvent` with zero `skip_serializing_if` attributes.

### 4. SQLite Schema Extension (`INDEX_SCHEMA_VERSION = 3`)

Bump `INDEX_SCHEMA_VERSION` in `crates/srx-index/src/types.rs` from `2` to `3` and add one `vault_id`-partitioned `STRICT` table:

```sql
CREATE TABLE IF NOT EXISTS graph_srs_cards (
    vault_id       BLOB NOT NULL CHECK (length(vault_id) = 32),
    block_id       INTEGER NOT NULL REFERENCES graph_blocks(block_id) ON DELETE CASCADE,
    ease_bp        INTEGER NOT NULL CHECK (ease_bp BETWEEN 1300 AND 3500),
    interval_days  INTEGER NOT NULL CHECK (interval_days BETWEEN 0 AND 36500),
    repetitions    INTEGER NOT NULL CHECK (repetitions >= 0),
    lapses         INTEGER NOT NULL CHECK (lapses >= 0),
    due_epoch_s    INTEGER NOT NULL,
    last_rating    TEXT CHECK (last_rating IN ('again','hard','good','easy')),
    PRIMARY KEY (vault_id, block_id)
) STRICT;
```

### 5. Security Invariants (STRIDE and FMEA Summary)

| Threat or Failure Mode | Risk | Guardrail |
| :--- | :--- | :--- |
| Recursive Datalog DoS or SQL injection | High | Cap strata (`3`), joins (`6`), depth (`8`), input (`4 KiB`), rows (`1,000`); parameterized SQL, read-only authorizer, progress guard |
| Executable `:view` lambda or Babel `#+BEGIN_SRC` | High | Reject `:view` with `VIEW_LAMBDA_FORBIDDEN`; treat `#+BEGIN_SRC` strictly as passive text with zero exec |
| Whiteboard or PDF path traversal and bomb | High | Enforce `is_safe_vault_rel_path`, regular non-symlink files, `2 MiB` board cap, `1 MiB` PDF sidecar cap, reject SVG payloads |
| Source PDF corruption or secret leak | High | Keep PDF binary read-only; run `expected_blake3` CAS and `LinearSecretMatcher` before every sidecar or board write |
| Unbounded live PTY or Agent embed spawn | High | Default to static cards; require `UserGlobal` opt-in plus `Cedar` permit; cap at `2` embeds; keep Web, Mobile, and `TvKiosk` static |
| WASI plugin disk escape or untrusted write | High | Remove direct filesystem imports from `outliner-extension`; route `propose-patch` through `policy-gate`, secret scan, and CAS |

### 6. Completed Wave 5A–5D Rollout and Verification Gates (`VER-SURF-94`–`97`)

* **Wave 5A (`srx-proto`, `srx-editor`, `srx-index`, `srxd`, `srx`):** Shipped `CapFlags::OUTLINER_V4_EXT`, `0x0818`, stratified `#+BEGIN_QUERY` compiler and executor, declarative `:result-preset`, and `DocumentGrammar::OrgOutliner`.
* **Wave 5B (`srx-index`, `srxd`, `srx-kit`, `srx`):** Shipped `INDEX_SCHEMA_VERSION = 3`, `graph_srs_cards`, integer `SM-2` scheduler (`0x0819..=0x081A`), and deterministic Fruchterman-Reingold layout (`0x081B`).
* **Wave 5C (`srx-kit`, `srxd`, `srx-wit`, `srx-wasm`, `srx-policy`):** Shipped YAML whiteboard and PDF sidecar codecs (`0x081C..=0x081F`), passive `.edn` board import, opt-in live embed policy gate, and `outliner-extension` WIT world.
* **Wave 5D (`srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx-site`, `srx-drive`, docs):** Wired six-surface UIs, `0 B JS` `/srs` and Graph SVG web routes, `srx-drive` gates `VER-SURF-94`–`97`, and reconciled `features/freeze.md`, `specs/proto.md`, and `specs/surfaces.md`.

| Gate | Target Crates | Pass Criterion |
| :--- | :--- | :--- |
| `VER-SURF-94` | `srx-index`, `srx-editor`, `srx-drive` | Stratified Datalog terminates within caps; `:view` returns `VIEW_LAMBDA_FORBIDDEN`; `OrgOutliner` round-trips cleanly with zero Babel exec |
| `VER-SURF-95` | `srx-index`, `srx-kit`, `srx-web`, `srx-drive` | `SM-2` integer transitions stay in bounds; `graph_srs_cards` partitions by `vault_id`; force layout output stays deterministic in `0..=10_000` |
| `VER-SURF-96` | `srx-kit`, `srxd`, `srx-policy`, `srx-drive` | Board and PDF sidecars enforce caps, path checks, `expected_blake3` CAS, and `LinearSecretMatcher`; source PDF SHA-256 stays unchanged |
| `VER-SURF-97` | `srx-wit`, `srx-wasm`, `srx-ui`, `srx-mobile`, `srx-drive` | Live embeds stay off by default and capped at `2`; `outliner-extension` cannot bypass `policy-gate`; `srx-web` keeps `0 B` storage; `srx_mobile.h` keeps `8` symbols |

* **Hard boundaries preserved:** `44` crates (`38` runtime), zero `tree-sitter` in `srx-index`, zero `srx-editor` in `srxd` or `srx-mobile`, zero `rusqlite` or WebKit in `srx-ui`, zero browser storage in `srx-web`, and `#![forbid(unsafe_code)]`.

---

## Non-Functional Requirements

* **Latency budgets:** Frame-0 warm-shader TTFP stays under `100 ms`. Keystroke latency stays at or below `16 ms`. Flat queries finish within `50 ms` and `1,000` rows.
* **Memory and bundle budgets:** Desktop stays at or below `250 MiB VmRSS` (`180 MiB PSS`). `srx-index` and `srx-tui` stay under `30 MiB RSS`. `srx-web` `wasm32` stays at or below `1.5 MiB` target (`2.0 MiB` gzip limit).
* **Security and license rules:** Core code uses `Apache-2.0` ([ADR-0019](../adr/0019-licensing.md)) with `#![forbid(unsafe_code)]`. Exclude `AGPL-3.0`, `GPL`, `MPL`, `OFL-1.1`, `onig`, `memmap2`, and runtime script execution. Keep zero `rusqlite` in `srx-ui` and zero `srx-editor` in `srxd` or `srx-mobile`.
* **Rollback:** `ui-state.v1.json` and `workbench-layout.v2.json` remain unchanged, so older binaries roll back without schema migration. `srx-index.db` rebuilds from canonical files on demand. `CapFlags::OUTLINER_GRAPH_V1` fails closed against older peers.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| [`10.1002/spe.4380251203`](https://doi.org/10.1002/spe.4380251203) | `adopt` | [editor](../research/editor.md) | Ropes ground immutable, logarithmic-edit text buffers backing `srx-editor::outliner`. |
| [`10.1145/3359061.3361085`](https://doi.org/10.1145/3359061.3361085) | `adopt` | [editor](../research/editor.md) | Incremental parsing keeps dual-grammar block edits responsive under the `16 ms` budget. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Microkernel minimality justifies keeping `srxd` free of `srx-editor` with lazy `srx-index serve`. |
| [`2409.14252v1`](https://arxiv.org/abs/2409.14252v1) | `adopt` | [crdt](../research/crdt.md) | Eg-walker aligns plain-text File Graph notes with future collaborative sync. |

---

*Drafted with EGM (provenance: EGM brainstorm, draft, and 5-stage Goldfish review revision, 2026-12-26).*
