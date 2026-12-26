# Sharbh v0.1.0 Sublime Text Full Multi-Surface Parity

* **Author:** Sarvex ☠ Jatasra
* **Version:** `0.0.1`
* **Status:** Implemented (Waves 1–5 Complete; `VER-SURF-69`–`78` Verified)
* **Date:** 2026-12-23
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Feature Freeze](../features/freeze.md) | [Editor Spec](../features/editor.md) | [Settings Design](./settings.md) | [Surfaces Spec](../specs/surfaces.md) | [Kernel Spec](../specs/kernel.md) | [Protocol Spec](../specs/proto.md) | [Sandbox Spec](../specs/sandbox.md) | [Buffer ADR](../adr/0004-buffer.md) | [License ADR](../adr/0019-licensing.md) | [Release Roadmap](./roadmap.md) | [Portal Design](./portal.md) | [Editor Research](../research/editor.md) | [Sublime Text Dossier](../dossiers/sublime-text/README.md)

---

## Overview

This document specifies Sublime Text parity for Sharbh `v0.1.0`. The repository version stays at `0.0.1` until release readiness passes.

Sharbh ships six native surfaces: Desktop GUI (`srx-ui`), SSH TUI (`srx-tui`), Web (`srx-web`), Mobile (`srx-mobile`), CLI (`srx`), and TV (`srx-kit::tv`, `--kiosk-tv`). It also ships the standalone static Website (`srx-site`). All runtime changes stay inside the `38` `v0.1.0` crates across Checkpoints `0A`–`0J` (`44` runtime crates total through `v0.4.0`: `38 + 3 + 0 + 3`). `srx-site` is an excluded standalone tool crate outside the `44`-crate runtime count.

Rank 1 (hard security and license) boundaries stay active. Core code uses `Apache-2.0` only (`ADR-0019`). Sharbh excludes embedded Python `3.8`, `onig` regex, `unsafe` memory maps, and `.sublime-build` execution. `srx-web` forbids browser storage (`FF-185`). `srx-mobile` keeps the frozen 8-symbol C-ABI in `srx_mobile.h` (`FF-186`).

---

## The Problem

1. **Split editor state:** Desktop splits edits across two incompatible models. The workbench stores `EditorDocument` (`UndoTree`, Vim/Helix `DefaultModalEngine`, and `tree-sitter` `TokenStore`). `IdeBufferSession` stores a linear undo stack without modal keys or syntax tokens.
2. **Duplicate copies and low file limits:** Current buffers impose low file-size limits and duplicate text for search, conflict checks, secret scans, and modal commands. Decorations recompute across the whole file on each keystroke.
3. **Workflow and view gaps:** Sharbh lacks multi-select split tabs, `Distraction-Free Mode`, `Minimap`, and live `Goto Anything` preview. It also lacks declarative macros, bookmarks, read-only large-file inspection, and passive JSON/JSONC Sublime importers.
4. **CLI, chord, and path-policy gaps:** The current open CLI lacks exact-path probes, wait-mode pipes, and cross-OS surface selection. Protected-path rules lack a closed allowlist of transient Git leaf files, linked-worktree back-pointer checks, and unified surface delegation.
5. **Website gaps:** The static site lacks a Sublime parity page and migration guide. Current `/downloads/`, `/benchmarks/`, and `/features/editor/` routes need editor parity content.

---

## Goals

* **`FF-175` — Core editor, regex, and safe large-file view (`srx-editor`):**
  * Converge `EditorDocument` and `IdeBufferSession` into one `wasm32`-clean `EditorSession`.
  * Keep mutable `TextBuffer` on `ropey` (`ADR-0004`). Remove duplicate full-file copies.
  * Add a read-only positional pager for `>= 100 MiB` files with staleness checks.
  * Add linear-time regex search and replace with Unicode case fold and capture transforms.
  * Add bounded `UndoTree`, soft undo, bookmarks, declarative macros, and multi-cursor operations.
  * Expose `CompoundGotoQuery` and navigable `Find in Files` with preview-and-confirm Replace in Files.
* **`FF-176` — Views, settings, hot-exit, cold start, and JSON/JSONC importers (`srx-kit`, `srx-ui`, `srx-tui`):**
  * Reuse `MultiBuffer`, `SettingsSearchModel`, and layout trees for split tabs, settings, and keybindings.
  * Add `Distraction-Free Mode`, `Minimap`, live `Goto Anything` preview, and `KeymapPreset::Sublime`.
  * Add single-writer, profile-scoped delta hot-exit with secret scans across all dirty buffers.
  * Target `< 100 ms` warm-shader cold start on native GPU (except first-boot shader compile and `lavapipe`). Paint first with `system-native` fonts.
  * Add one-way passive importers for JSON/JSONC `.sublime-keymap`, `.sublime-project`, and `.sublime-macro` files.
* **`FF-177` — CLI, policy, daemon broker, Web, and Mobile (`srx`, `srx-policy`, `srx-kernel`, `srx-proto`, `srxd`, `srx-web`, `srx-mobile`):**
  * Unify `srx edit` and top-level open targets with the write end of an OS wait pipe through `srxd`.
  * Keep `srxd` as a stateless wait-handle broker (`specs/kernel.md`).
  * Route protected human-save audit events from Desktop and TUI through `srxd` into `srx-audit.db`.
  * Centralize protected-path policy and closed Git leaf allowlists in `srx-policy`.
  * Separate `srx-web` static `0 B JS` chrome from the `wasm32` interactive editor island under Document-vs-Worker CSP.
  * Keep `srx-mobile` as a thin `srx-proto` frame client behind the frozen 8-symbol C-ABI.
* **`FF-178` — Public website content (`srx-site`, offline receipts from `srx-drive`):**
  * Publish static `0 B JS` `/editor/` and `/migrate/sublime/` routes on `--target website`.
  * Extend `/downloads/` (`SHA256SUMS` and `SSHSIG`), `/benchmarks/` (`Unmeasured` default), and `/features/editor/` (`--target gh-pages`).
  * Ship `/learn/play/editor/` as a `0 B JS` HTML/CSS drill on `--target website`.

---

## Non-Goals

* **No Python or Package Control:** Exclude embedded Python `3.8`, plugin hosts, and Package Control registries.
* **No `onig` or lookaround regex:** Reject engines that backtrack, lookarounds, and backreferences with explicit errors.
* **No `unsafe` memory maps:** Never map user files with `memmap2` or `unsafe` pointers.
* **No mutable `>= 100 MiB` piece table in `v0.1.0`:** Defer mutable streamed edits above the editable cap to a `v0.2.0` amendment to `ADR-0004`.
* **No unsafe XML/DTD or CSS execution:** Wave 5 adds passive, DTD-free `.sublime-snippet` XML and hex-only `.sublime-color-scheme` JSONC importers. External entities and CSS color functions fail closed.
* **No `.sublime-build` execution:** Never translate or execute external build commands automatically.
* **No browser storage in `srx-web`:** Forbid `localStorage`, `sessionStorage`, `IndexedDB`, `ServiceWorker`, and cookies (`FF-185`).
* **No C-ABI expansion in `srx-mobile`:** Keep exactly eight exported C symbols (`FF-186`).
* **No `srx-site` editor WASM bundle:** Link the live browser editor from `/editor/` to `app.sharbh.dev` (`srx-web`).
* **No mobile macro capture:** Support macro playback only on `srx-mobile` in `v0.1.0`.
* **No `srx-kernel.db` or `ui-state.v1.json` schema changes:** Store hot-exit journals outside both files.
* **No license key or telemetry prompt (`features/freeze.md` §12):** Ship core parity free under `Apache-2.0`.

---

## Critical User Journeys

* **CUJ 1 — Multi-cursor refactor (Desktop and TUI):**
  1. The user opens a file under default `Cua` keybindings.
  2. The user presses `Primary+D` repeatedly, skips one match with `Primary+K Primary+D`, and undoes the last selection with `Primary+U`.
  3. The user edits all selections, splits selections into lines, and reindents.
  4. When cursor count exceeds the limit, the editor rejects the expansion with an explicit error.
* **CUJ 2 — Compound `Goto Anything` and `Find in Files` (Desktop and TUI):**
  1. The user opens `Goto Anything` and enters `file@symbol`, `file:line:col`, `@symbol`, `:line`, `file#word`, or `##word`.
  2. The viewport shows a temporary preview without a dirty mark. `Esc` restores the prior view.
  3. The user runs `Find in Files` with per-file folds and moves across matches with `F4`.
  4. The view marks stale lines after disk edits and previews changes before Replace in Files.
* **CUJ 3 — Safe `>= 100 MiB` inspection (Desktop and TUI):**
  1. The user opens a `120 MiB` log file.
  2. Sharbh enters read-only `LargeFileMode` under a bounded page cache without a full-file copy.
  3. The user runs a linear-time regex search across the file with incremental results.
  4. If an external process truncates the file, the next page fault shows a conflict banner and halts stale reads.
* **CUJ 4 — `GIT_EDITOR` wait workflow (CLI and Desktop):**
  1. Git runs `srx edit -w` on a linked-worktree `COMMIT_EDITMSG`.
  2. The CLI validates the regular leaf file and worktree back-pointer, then passes an OS wait pipe through `srxd`.
  3. Auto-save, format-on-save, and hot-exit stay off on transient Git buffers.
  4. Explicit user save writes the file and sends an audit event through `srxd`. A normal close returns exit code `0`; a crash returns non-zero.
* **CUJ 5 — Sublime switcher setup (Desktop and TUI):**
  1. The user enables `KeymapPreset::Sublime` in `UserGlobal` settings (`TrustedRepoHead` cannot override it).
  2. The user triggers the passive importer on `.sublime-keymap`, `.sublime-project`, and `.sublime-macro`.
  3. Unsupported commands and unsafe overrides stay isolated in an import report.
  4. The user presses `Primary+I` for Incremental Find (`FF-139` moves to `Primary+Shift+I`).
  5. After a crash, restart recovers dirty drafts that pass the secret scan from single-writer hot-exit journals.
* **CUJ 6 — Web, Mobile, TV, and Website surfaces:**
  1. On `srx-web`, static chrome serves `0 B JS`. The `/editor` route mounts the `wasm32` editor island connected to the native `WebServer`.
  2. The user reconnects after tab reload and recovers host-side hot-exit drafts without browser storage.
  3. On `srx-mobile`, the thin client sends typed editor requests over the frozen 8-symbol C-ABI. Drafts above `64 KiB` fail closed.
  4. TV (`--kiosk-tv`) stays read-only.
  5. `srx-site` serves `0 B JS` `/editor/`, `/migrate/sublime/`, `/downloads/`, `/benchmarks/`, `/learn/play/editor/` (`--target website`), and `/features/editor/` (`--target gh-pages`).

---

## Technical Plan (Architecture)

### Frozen `FF-175`–`FF-178` Partition

`FF-175`–`FF-178` stay inside the `38` `v0.1.0` runtime crates (`44` runtime crates total through `v0.4.0`), plus excluded standalone `srx-site`.

| Freeze ID | Scope | Primary Crates | Extends Existing Freeze IDs |
| :--- | :--- | :--- | :--- |
| `FF-175` | Converged `EditorSession`, `ropey` cleanup, read-only `>= 100 MiB` pager, regex, macros, bookmarks, `MultiBuffer` search and replace | `srx-editor` | `FF-042`, `FF-075`, `FF-145`, `FF-155`, `FF-156`, `FF-159` |
| `FF-176` | Views, split tabs, settings and keybinding editors, `KeymapPreset::Sublime`, shared hot-exit, cold start, JSON/JSONC importers | `srx-kit`, `srx-ui`, `srx-tui` | `FF-075`, `FF-139`, `FF-146`, `FF-148`–`FF-150` |
| `FF-177` | Passed OS wait pipe, `srxd` wait broker, `srx edit`, protected-save audit RPC, `srx-policy` consolidation, `srx-web` island split, thin `srx-mobile` frames | `srx`, `srx-policy`, `srx-kernel`, `srx-proto`, `srxd`, `srx-web`, `srx-mobile` | `FF-106`, `FF-165`, `FF-185`, `FF-186`, `FF-187` |
| `FF-178` | Static `/editor/`, `/migrate/sublime/`, `/downloads/`, `/benchmarks/`, `/features/editor/`, and `0 B JS` `/learn/play/editor/` drill | `srx-site` (excluded standalone), `srx-drive` (offline CI receipts) | `FF-067` |

### System Topology

```mermaid
flowchart LR
    Cli["srx CLI"] <-->|"OS wait pipe"| Daemon["srxd (Wait Broker & Audit Writer)"]
    Daemon <-->|"srx-proto IPC"| Ui["srx-ui (Desktop)"]
    Daemon <-->|"srx-proto IPC"| Tui["srx-tui (SSH TUI)"]
    Daemon <-->|"srx-proto IPC"| WebSrv["srx-web WebServer"]
    Daemon <-->|"srx-relay (iroh E2EE / blind-TLS)"| Mob["srx-mobile (Thin C-ABI, FF-186)"]
    Ui --> Kit["srx-kit (Views, Hot-Exit, Importers)"]
    Tui --> Kit
    WebSrv --> Kit
    Tv["srx-kit::tv (--kiosk-tv)"] --> Kit
    Kit --> Ed["srx-editor (wasm32-clean Core)"]
    WebSrv <-->|"WebTransport / WebSocket"| Web["srx-web Browser Island (wasm32, FF-185)"]
    Web --> Ed
    Ui -.->|"Worker IPC"| Idx["srx-index (100,000-file Search)"]
    Tui -.->|"Worker IPC"| Idx
    WebSrv -.->|"Worker IPC"| Idx
    Cli --> Policy["srx-policy (Paths, Allowlist, Secrets)"]
    Daemon --> Policy
    Ui --> Policy
    Tui --> Policy
    WebSrv --> Policy
    Site["srx-site (Standalone 0 B JS SSG)"] -.->|"Consumes signed CI receipts"| Bench["srx-drive (VER-SURF)"]
    Site -.->|"Links live editor"| Web
```

### `FF-175`: Headless Core and Large-File Read-Only Pager

* `srx-editor` defines one `wasm32`-clean `EditorSession` used by Desktop, TUI, and Web.
* Mutable `TextBuffer` stays on `ropey` (`ADR-0004`) up to each surface's editable limit. Sharbh removes duplicate full-file snapshots.
* Files above the editable limit (such as `>= 100 MiB` logs) open in read-only `LargeFileMode` behind an injected positional page reader. Every page fault checks file identity, size, and modification time, and halts on external change.
* Above `4 MiB` or `50,000` lines, four features fall back to viewport-only mode: `TokenStore`, `DefaultModalEngine` full-text clones, global Quick Diff, and full fold outlines.
* A single linear-time `regex` profile with Unicode case fold runs search, replace, and capture transforms across Desktop, TUI, and Web without transitive `aho-corasick`. Backreferences and lookarounds return explicit errors.
* `UndoTree` enforces a per-surface byte budget with oldest-branch eviction. Sharbh adds no custom text arena or CAS spill.
* `MultiBuffer` supports navigable `Find in Files` (per-file folds, context lines, stale-line badges) and preview-and-confirm Replace in Files.
* Declarative macros use a closed enum with bounded step and time limits. Bookmarks track edit-shifted anchors.

### `FF-176`: Views, Keymaps, Single-Writer Hot-Exit, Cold Start, and Importers

* Desktop and TUI reuse `MultiBuffer`, `SettingsSearchModel` (split Default/User panes), `KeybindingEditorModel`, and recursive split-layout state.
* `EditorGrid` supports multi-select split tabs (up to `4` on Desktop, `2` on TUI at `>= 100` columns). `srx-tui` uses quick-switch at `80x24` (`srx mini`). TV mode (`--kiosk-tv`) stays read-only on `srx-kit::tv`.
* **Default `Cua` vs `KeymapPreset::Sublime`:** `Primary+D`, `Primary+K Primary+D`, and `Primary+U` ship in default `Cua` alongside the `Primary+K` HUD. Under `KeymapPreset::Sublime` (`UserGlobal` or `Cli` only), `Primary+I` runs Incremental Find while `FF-139` moves to `Primary+Shift+I`. The `#` prefix stays inside `Goto Anything` (never as a global editor keybinding). An `Unbind` tombstone removes the colliding default `which-key` leader binding on Linux/Windows. `KeymapPreset::Sublime` and Vim/Helix modal keys are mutually exclusive.
* `PendingChord` and `ChordCaptureState` stay at 2 strokes. Vim/Helix `SPC` leader sequences stay inside `DefaultModalEngine`.
* `srx-tui` probes Kitty keyboard protocol (`KKP`) at attach and terminal reattach. When `KKP` is absent, a static configurable `esc_timeout_ms` (`50 ms` default) separates `Alt+` chords (`0 ms` when no `Alt+` binding applies). Tab stays isolated from `FF-139`.
* **Single-writer hot-exit:** A shared non-`wasm32` module in `srx-kit` writes profile-scoped delta journals under an OS file lock for each host (`srx-ui`, `srx-tui`, `srx-web` `WebServer`). Caps are `16 MiB` per buffer on Desktop (`4 MiB` per buffer on TUI/Web) and `128 MiB` total journal. `LinearSecretMatcher` (`K-INV-12` secret detector) scans all dirty buffers (file-backed and scratch) before every periodic and on-close write. On a secret hit, the host omits the buffer from the journal, shows a warning badge, and prompts save or discard on quit. If a delta exceeds a cap, quit prompts save or discard and does not discard edits silently. On restore, disk-hash mismatch raises a non-blocking conflict banner.
* **Cold start:** Desktop targets `< 100 ms` warm-shader cold start on native GPU (except first-boot shader compile and `lavapipe`). Desktop paints first with `system-native` fonts until SHA-256 verification of sidecar fonts finishes. Measure OS driver shader caches before any vendor GPU patch.
* **Passive JSON/JSONC importers:** `v0.1.0` imports `.sublime-keymap`, `.sublime-project`, and `.sublime-macro` only on explicit user action (never automatically on folder open). Importers enforce checks for regular, symlink-free files and size/depth/entry caps. Security settings follow tighten-only precedence; editor preferences apply as imported defaults below `UserGlobal`. The importer rejects sensitive paths and requests user confirmation for folders outside the project root. `SafetyCapsuleLock` blocks overrides of `ApprovalCard` `Esc`, `Alt+A`, and `Shift+Esc`.

### `FF-177`: CLI Broker, Policy Consolidation, Web Island, and Thin Mobile Client

* **Stateless `srxd` broker:** `srxd` keeps zero `srx-editor`, `srx-kit`, `ropey`, `regex`, or hot-exit linkage (`specs/kernel.md` `< 50 MiB` idle RSS). CLI wait mode passes the write end of an OS wait pipe over `OwnedIpcHandle`, holding zero RPC socket slots. `srxd` also accepts protected-save audit events so Desktop and TUI never open `srx-audit.db` directly.
* **Unified CLI:** `srx edit` delegates to the open CLI through one shared helper. Clean unchanged close returns exit code `0`. Crash, signal cancel, or forced discard returns distinct non-zero codes. Multi-file wait exits after all target buffers close. Zero-window warm attach opens a new window.
* **Centralized `Invariant 3c` policy:** `srx-policy` owns one closed allowlist of transient Git paths anchored to `<git_dir>`: root `COMMIT_EDITMSG`, `MERGE_MSG`, `SQUASH_MSG`, `TAG_EDITMSG`, `addp-hunk-edit.diff`, and `rebase-merge/git-rebase-todo`. Linked-worktree `.git` gitfiles require symlink-free traversal, owner verification (current UID on Unix, owner SID on Windows), a valid back-pointer, and a regular leaf target. CLI open logic verifies that each target is a regular, non-blocking file (Unix `O_NOFOLLOW | O_NONBLOCK`; Windows `FILE_FLAG_OPEN_REPARSE_POINT` and `FILE_TYPE_DISK`). Desktop re-validates path and file identity on both open and explicit save to close TOCTOU gaps. Transient Git and wait-mode buffers disable auto-save, format-on-save, and hot-exit. Protected human saves require an explicit UI gesture and write an audit event through `srxd`. All surfaces delegate sensitive-path checks to `srx-policy`.
* **`srx-web` boundary (`FF-185`, `FF-187`):** Static chrome routes (`?mode=tv`, read-only fallback) serve `0 B JS`. The interactive `/editor` route mounts a `wasm32` island under a Document-vs-Worker CSP split (`specs/surfaces.md` §6.8, `VER-SURF-67`): the document locks `connect-src 'self'`, `worker-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `COOP: same-origin`, and `COEP: require-corp`, while only the Dedicated Worker header grants scoped relay `connect-src`. It ships as an installable manifest-only PWA shell with no `ServiceWorker`, no browser storage, and a live connection requirement. `srx-web`'s native `WebServer` hosts remote workspace search and single-writer hot-exit.
* **`srx-mobile` boundary (`FF-186`):** `srx-mobile` stays a thin `srx-proto` frame client with zero `srx-editor` linkage (including transitively via `srx-kit` `default-features = false, features = ["std"]`, keeping `srx-editor` behind `srx-kit`'s default `editor` feature) and keeps the iOS notification extension (`NSE`) within `12 MiB`. Typed request, response, and event frames travel over the frozen 8-symbol C-ABI. Offline drafts above `64 KiB` fail closed with `MobileError::DraftTooLarge`.
* **Desktop cold-start probe deferral:** `DesktopShell::new` calls `srx_sys::detect_host_probes_fast()` on frame 0 so synchronous macOS `sysctl`/`vm_stat`/`pmset` subprocesses never block `< 100 ms` startup. Post-frame-0 probing runs via `DesktopShell::refresh_host_probes()`.

### `FF-178`: Standalone Public Website Content

* Per `design/portal.md` §3, `--target website` (`sharbh.dev`) publishes `0 B JS` `/editor/`, `/migrate/sublime/`, `/downloads/` (`SHA256SUMS` and `SSHSIG`, plus new `301` redirect from `/download`), `/benchmarks/` (`Unmeasured` default until signed `ADEMark` receipts arrive), and `/learn/play/editor/` (`0 B JS` HTML/CSS drill).
* `--target gh-pages` (`sharbhdev.github.io/sharbh`) publishes `/features/editor/` with `0 B JS` and `0 B WASM`.
* `/rss.xml` keeps changelog entries. `/editor/` links the live browser editor to `app.sharbh.dev` (`srx-web`, updating `design/portal.md` §6 for `v0.1.0`).

### Per-Surface Memory Budget

| Surface | Idle / Base Budget | Active Budget | Per-Buffer / Pool Caps | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Desktop (`srx-ui`) | `<= 180 MiB` PSS (`<= 250 MiB` VmRSS GPU) | `<= 320 MiB` PSS | `16 MiB` editable/buf; `16 MiB` undo pool; `8 MiB` pager LRU; `16 MiB`/buf / `128 MiB` total hot-exit | Evicts clean tabs above `320 MiB` PSS; prompts if dirty tabs exceed cap |
| SSH TUI (`srx-tui`) | `< 30 MiB` RSS | `< 30 MiB` RSS | `4 MiB` editable/buf; `2 MiB` undo pool; `2 MiB` pager LRU; `4 MiB`/buf / `128 MiB` total hot-exit | Evicts clean tabs and rejects opens that exceed `< 30 MiB` RSS |
| Web (`srx-web`, `FF-106`) | `<= 2.0 MiB` core `wasm32` gzip | `< 8.0 MiB` total gzip | `4 MiB` editable/buf; `4 MiB` undo pool; `4 MiB`/buf / `128 MiB` total hot-exit | `2.0–8.0 MiB` delta covers static assets/manifest; zero browser storage |
| Mobile (`srx-mobile`, `FF-186`) | `<= 12 MiB` iOS NSE | `< 80–140 MiB` main app | `64 KiB` offline draft cap | Zero `srx-kit`/`srx-editor` linkage |
| TV (`srx-kit::tv`, `--kiosk-tv`) | Read-only shell | Read-only shell | `0` mutable buffers | Non-interactive kiosk |

---

## Alternatives Considered

| Alternative | Decision | Reason |
| :--- | :--- | :--- |
| **A. Defer full parity beyond `v0.1.0`** | Rejected | A split of `EditorSession`, hot-exit, and Sublime keymaps across releases forces post-GA migrations, keeps two editor models alive, and leaves Sublime switchers without parity at launch. |
| **B. Mutable `>= 100 MiB` piece-table spill in `v0.1.0`** | Rejected | Adds a second mutable storage engine, temporary-file rollback, and approximate offsets without an amendment to `ADR-0004`. Read-only `LargeFileMode` pager covers `>= 100 MiB` inspection safely in `v0.1.0`. |
| **C. Route editor sync, regex, and hot-exit through `srxd`** | Rejected | Breaches `specs/kernel.md` dependency boundaries and `< 50 MiB` idle RSS. Stateless wait-pipe broker keeps `srxd` minimal. |
| **D. Store hot-exit journals in `srx-kernel.db` or `ui-state.v1.json`** | Rejected | Forces schema migrations on durable databases, mixes transient dirty text with durable metadata, and slows cold start. |
| **E. Embed `srx-kit`/`srx-editor` inside `srx-mobile`** | Rejected | Breaks the thin-client boundary and threatens the `<= 12 MiB` iOS notification extension cap. |
| **F. Embed Python `3.8`, `onig`, or `memmap2`** | Rejected | Violates Rank 1 license, ReDoS, and `SIGBUS` memory-safety boundaries. |
| **G. Build a second `wasm32` editor bundle inside `srx-site`** | Rejected | Duplicates `srx-web`, breaks the `500 KiB` arcade cap, and lacks an owner workspace crate. |
| **H. Use `aho-corasick` directly for case-folded regex** | Rejected | Lacks capture transforms and general Unicode case-fold regex semantics. Single `regex` profile avoids transitive `aho-corasick`. |

---

## Risks and Mitigations

| Risk | Mitigation |
| :--- | :--- |
| **Same-UID forged wait-mode RPC write or TOCTOU** | `srxd` passes only a pipe handle. UI re-validates path and file ID on open and explicit save, then audits through `srxd`. |
| **External truncation during `>= 100 MiB` paged reads** | Verify file identity, size, and modification time on every page fault (Unix `(dev, ino)` or Windows `FILE_ID_INFO`) and fail closed. |
| **Secret leakage in hot-exit journals** | Run `LinearSecretMatcher` on all dirty buffers before every periodic and on-close write. Omit flagged buffers and prompt on quit. |
| **Hot-exit delta exceeds cap (`16 MiB`/`4 MiB` per buffer, `128 MiB` total)** | Prompt explicit save or discard on quit. Never drop dirty text silently. |
| **`EditorSession` cutover undo/state regressions** | Stage cutover in Wave 2 before removal of `IdeBufferSession`'s linear undo path; verify with property tests. |
| **Lookaround/backref regex migration errors** | Reject with an explicit unsupported-syntax error and show rewrite hints in `/migrate/sublime/`. |
| **Untrusted `.sublime-*` JSON/JSONC abuse** | Enforce symlink-free checks, size/depth/entry caps, `srx-policy` folder rejection, external-root confirmation, and `SafetyCapsuleLock`. |
| **`srx-web` `wasm32` bundle or Document-vs-Worker CSP drift** | Decouple `srx-policy` from `wasm32` `srx-kit` first, measure gzip size, and verify Document-vs-Worker CSP headers in CI. |
| **`srx-site` route or `0 B WASM` drift** | Keep `/features/editor/` on `gh-pages` (`0 B JS / 0 B WASM`) and verify both targets in CI. |
| **Non-`KKP` SSH `Esc (0x1B)` / `Alt+` ambiguity** | Static configurable `esc_timeout_ms` (`50 ms` default, `0 ms` bypass without `Alt+` bindings) and `<leader>` fallbacks. |
| **Cold-start miss on software renderers** | Target `< 100 ms` on warm-shader native GPU tiers only (not `lavapipe`). Paint `system-native` fonts first. |
| **Wait-pipe FD exhaustion** | Cap wait FDs (`64`) separately from RPC connections (`64`) and close the RPC socket immediately after pipe handoff. |

### Rollout and Rollback

* Gate `KeymapPreset::Sublime` as opt-in (`Cua` stays default).
* Stage `EditorSession` cutover across Wave 2 before removal of `IdeBufferSession`'s linear undo path.
* Keep `srx-web` static `0 B JS` fallback route active if the `wasm32` island is disabled.
* Keep `/learn/play/editor/` `0 B JS` on `--target website`.
* Keep new `srx-proto` opcodes additive with `N-1` client compatibility.

---

## Non-Functional Requirements

* **Security:** Forbid `unsafe` code in new editor, pager, policy, hot-exit, and importer modules. Enforce `Invariant 3c` closed Git leaf paths, `gitdir:` back-pointer checks, regular non-blocking opens, owner-only permissions/DACLs, zero browser storage (`FF-185`), and frozen 8-symbol `srx_mobile.h` (`FF-186`).
* **Performance and Latency:** Meet `FF-067` gates (`< 8 ms` scroll, `< 16 ms` `50,000`-line echo, `< 150 ms` `100,000`-file Quick Open, `0` extra `PartView` redraws). Target `< 100 ms` warm-shader cold start on native GPU (except first-boot shader compile and `lavapipe`). Target `< 30 ms` warm open and `< 16 ms` viewport input latency on `>= 100 MiB` read-only paged files.
* **Memory:** Meet every row in the Per-Surface Memory Budget table ([Surfaces Spec](../specs/surfaces.md) §1.1 and §4 `INV-SURF-14`).
* **Compatibility:** Preserve `ui-state.v1.json`, `srx-kernel.db` schema, `srx-proto` `N-1`, and `srx_mobile.h` ABI version.
* **Accessibility and Localization:** Maintain keyboard-only navigation, screen-reader labels, high-contrast themes, and ASD-STE100 Issue 9 copy.

---

## Glossary and ID Reference

* **Rank 1:** Highest-precedence hard security and license boundary ([Principles](../principles/README.md)).
* **`Invariant 3c`:** Protected-path write rule guarding `.git`, credentials, and agent writes ([Sandbox Spec](../specs/sandbox.md)).
* **`K-INV-12`:** Linear-time secret detection invariant (`LinearSecretMatcher`, `srx-policy`).
* **`SafetyCapsuleLock`:** Guard blocking keymap overrides of `ApprovalCard` `Esc`, `Alt+A`, and `Shift+Esc`.
* **`UserGlobal` / `TrustedRepoHead`:** Configuration precedence layers where user settings outrank trusted repo files ([Settings Design](./settings.md)).
* **`ApprovalCard`:** Protected overlay prompt for sensitive actions (`Esc`, `Alt+A`, and `Shift+Esc` locked).
* **`PartView`:** Isolated workbench render region (`FF-058`).
* **`lavapipe`:** Software Vulkan renderer excluded from the `< 100 ms` native-GPU cold-start gate.
* **`ADEMark` / `VER-SURF`:** Signed benchmark receipts and surface verification suite (`srx-drive`). `VER-SURF-27` verifies `OverlayDispatcher` LIFO `Esc` and `WebViewOcclusion`.
* **`srx mini` / `--kiosk-tv`:** Compact `80x24` TUI layout and read-only TV kiosk surface ([Surfaces Spec](../specs/surfaces.md)).
* **`FF-042` / `FF-106` / `FF-185` / `FF-186` / `FF-187`:** Frozen IDs for native `TokenStore`, web bundle cap, zero-storage web, 8-symbol mobile ABI, and web remote editor ([Feature Freeze](../features/freeze.md)). Section 12 of [Feature Freeze](../features/freeze.md) lists refused anti-features (no license key or telemetry prompt).

---

## Future Improvements (`v0.2.0+`)

* **Mutable `>= 100 MiB` piece-table engine:** Requires an ADR that amends `ADR-0004`.
* **XML `.sublime-snippet` and CSS `.sublime-color-scheme` importers:** Deferred to `v0.2.0` (`FF-171`).
* **Step-budgeted lookaround regex:** Evaluate only if opt-in user reports show frequent `UnsupportedSyntax` migration failures.
* **Mobile macro capture:** Keep playback-only in `v0.1.0`.

---

## Additional Resources

* [Design Index](./README.md), [Settings Design](./settings.md), [Release Roadmap](./roadmap.md), and [Portal Design](./portal.md)
* [Feature Freeze](../features/freeze.md) and [Editor Spec](../features/editor.md)
* [Surfaces Spec](../specs/surfaces.md), [Kernel Spec](../specs/kernel.md), [Protocol Spec](../specs/proto.md), and [Sandbox Spec](../specs/sandbox.md)
* [Buffer ADR](../adr/0004-buffer.md) and [License ADR](../adr/0019-licensing.md)
* [Editor Research](../research/editor.md) and [Sublime Text Dossier](../dossiers/sublime-text/README.md)

---

## Detailed Implementation Plan

Implement this plan in four sequential waves. Cover `38` `v0.1.0` runtime crates, `6` later runtime crates, and standalone `srx-site`.

* **Wave 1:** Headless core (`srx-editor`, `srx-kit`), path policy (`srx-policy`), audit (`srx-kernel`), stateless broker (`srx-proto`, `srxd`), and CLI (`srx`).
* **Wave 2:** Desktop (`srx-ui`) and SSH TUI (`srx-tui`).
* **Wave 3:** Web (`srx-web`) and Mobile (`srx-mobile`).
* **Wave 4:** Website (`srx-site`), verification (`srx-drive`), and documentation.

### Concrete Contracts and Schemas

```rust
// crates/srx-editor/src/paged.rs (read-only LargeFileMode)
pub trait PagedReader: Send + Sync {
    fn fingerprint(&self) -> Result<FileFingerprint, PagedError>;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, PagedError>;
}
pub struct FileFingerprint { pub dev: u64, pub ino: u64, pub size: u64, pub mtime_ns: i128 }
pub const PAGER_PAGE_BYTES: usize = 65_536;
pub const PAGER_LRU_DESKTOP_BYTES: usize = 8 * 1024 * 1024;
pub const PAGER_LRU_TUI_BYTES: usize = 2 * 1024 * 1024;

// crates/srx-editor/src/buffer.rs (authoritative constant; do NOT duplicate in macros.rs)
// Keep existing pub const DEFAULT_MULTI_CURSOR_LIMIT: usize = 1_024;
pub const MAX_MULTI_CURSOR_LIMIT: usize = 10_000;

// crates/srx-editor/src/macros.rs
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum EditorMacroOp {
    InsertText { text: String },
    DeleteRange { direction: DeleteDir, unit: MotionUnit },
    MoveCursor { unit: MotionUnit, extend: bool },
    AddNextMatch,
    SkipNextMatch,
    SelectAllMatches,
    ToggleBookmark,
    FindNext,
    FindPrev,
    Reindent,
}
pub const MAX_MACRO_STEPS: usize = 4_096;
pub const MAX_MACRO_FUEL_MS: u64 = 50; // injected MonotonicClock trait for wasm32
pub const MAX_SOFT_UNDO_ENTRIES: usize = 256;

// crates/srx-editor/src/modal.rs (CompoundGotoQuery)
pub struct CompoundGotoQuery {
    pub file_query: String,
    pub symbol: Option<String>,
    pub line: Option<u32>,
    pub col: Option<u32>,
    pub word: Option<String>,
    pub workspace_word: bool,
}
// Precedence: "##word" > "file#word" > "file@sym:line[:col]" > "@sym" > ":line[:col]" > "file"
// Caller injects path_exists: impl Fn(&str) -> bool so srx-editor stays wasm32-clean.

// crates/srx-editor/src/editing.rs (regex replace & error rules)
// Escape grammar: "$$" -> '$', "$0"/"${0}"/"$1"/"${1}" -> capture, "\U" "\L" "\u" "\l" "\E" case transforms.
// Expansion cap for regex replace: MAX_REPLACE_EXPANDED_BYTES = 16 * 1024 * 1024 (Desktop), 4 * 1024 * 1024 (TUI/Web).
// Detect unescaped "(?=", "(?!", "(?<=", "(?<!", and "\1".."\9" outside "[...]" as FindError::UnsupportedSyntax.
// 64 KiB overlap windows deduplicate matches by start byte offset. Lines above 64 KiB use a bounded line scan.

// crates/srx-policy/src/paths.rs (Invariant 3c closed allowlist, relative to <git_dir>)
pub const TRANSIENT_GIT_RELPATH_ALLOWLIST: &[&str] = &[
    "COMMIT_EDITMSG", "MERGE_MSG", "SQUASH_MSG", "TAG_EDITMSG",
    "addp-hunk-edit.diff", "rebase-merge/git-rebase-todo",
];
pub enum ActorPrincipal { HumanExplicitCli, HumanInteractiveUi, AgentOrScan }
pub trait PathCheckFs {
    fn open_nofollow_nonblock_regular(&self, path: &std::path::Path) -> Result<FileMeta, PathPolicyError>;
    fn read_small_regular(&self, path: &std::path::Path, max_bytes: usize) -> Result<Vec<u8>, PathPolicyError>;
    fn current_uid(&self) -> u32;
}

// crates/srx-proto/src/daemon_rpc.rs (stateless broker + audit event; 0x00B3..0x00CF stay free)
pub const CMD_EDITOR_OPEN: u16 = 0x00B0;
pub const CMD_EDITOR_WAIT_EVENT: u16 = 0x00B1; // optional remote-caller fallback only
pub const CMD_EDITOR_AUDIT_SAVE: u16 = 0x00B2; // routes protected saves to srxd srx-audit.db
pub const MAX_ACTIVE_WAIT_FDS: usize = 64;     // disjoint from MAX_CONCURRENT_CONNS = 64
pub const WAIT_ATTACH_TIMEOUT_MS: u64 = 5_000;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorOpenRequest {
    pub paths: Vec<String>,        // cap 64 entries, 4096 B each
    pub line: Option<u32>,
    pub col: Option<u32>,
    pub diff: bool,
    pub add_folder: bool,
    pub new_window: bool,
    pub wait: bool,
    pub actor_principal: u8,       // 0 = HumanExplicitCli, 1 = AgentOrScan (reject 2 and unknown)
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorOpenResponse {
    pub wait_handle_id: Option<WaitHandleId>,
    pub error_code: u32,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedSaveAuditRequest {
    pub path: String,
    pub blake3_hex: String,
    pub actor_principal: u8,       // 2 = HumanInteractiveUi
    pub saved_unix_ms: u64,
}

// crates/srx-kit/src/hotexit.rs (shared non-wasm32 single-writer journal for srx-ui, srx-tui, srx-web WebServer)
// Unix: $XDG_STATE_HOME/srx/hot-exit/<profile_hash_8hex>/ (mode 0600, O_NOFOLLOW, flock)
// Windows: %LOCALAPPDATA%\srx\state\hot-exit\<profile_hash_8hex>\ (owner DACL, FILE_FLAG_OPEN_REPARSE_POINT, LockFileEx)
// profile_hash_8hex = first 8 lowercase hex chars of SHA-256(canonical_profile_path) per FF-013.
pub const HOT_EXIT_SCHEMA_VERSION: u32 = 1;
pub const HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES: usize = 16 * 1024 * 1024;
pub const HOT_EXIT_MAX_BUFFER_COMPACT_BYTES: usize = 4 * 1024 * 1024; // TUI and Web
pub const HOT_EXIT_MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;
pub const HOT_EXIT_MAX_QUARANTINE_FILES: usize = 16;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HotExitManifest {
    pub schema_version: u32,
    pub profile_hash: String,
    pub entries: Vec<HotExitDeltaEntry>,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HotExitDeltaEntry {
    pub doc_id: String,
    pub path: Option<String>,
    pub base_blake3_hex: String,
    pub delta_bytes: Vec<u8>,      // postcard-encoded EditTransaction batch
    pub updated_unix_ms: u64,
}

// crates/srx-kit/src/sublime.rs (JSON/JSONC-only v0.1.0 passive importers)
pub const MAX_SUBLIME_IMPORT_BYTES: usize = 1024 * 1024;
pub const MAX_SUBLIME_JSON_DEPTH: usize = 16;
pub const MAX_SUBLIME_ENTRIES: usize = 2_048;
pub struct ImportReport {
    pub imported_count: u32,
    pub skipped_commands: Vec<String>,
    pub rejected_paths: Vec<String>,
    pub blocked_safety_chords: Vec<String>,
}
// Writes imported layer to <config_dir>/sublime.toml (loaded below UserGlobal).

// crates/srx-mobile/src/frames.rs (additive editor frame DTOs over frozen 8-symbol C-ABI)
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EditorFrameRequest {
    Open { path: String },
    ApplyOp { doc_id: String, base_rev: u64, op_bytes: Vec<u8> },
    Save { doc_id: String, expected_blake3: [u8; 32] },
    GotoQuery { query: String },
    PlayMacro { macro_name: String },
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EditorFrameResponse {
    Ack { doc_id: String, rev: u64 },
    Error { code: u32, message: String },
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorViewportDiff {
    pub doc_id: String,
    pub rev: u64,
    pub first_line: u32,
    pub lines: Vec<String>,
}
// MobileError::DraftTooLarge { bytes: usize, max_bytes: usize } on > MAX_DRAFT_BODY_BYTES (65_536).
```

### Target Files to Create or Modify

#### Wave 1 — Headless Core, Policy, Audit, Protocol, Daemon Broker, and CLI

1. **`Cargo.toml` and `Cargo.lock` (Modify):**
   * Add `regex = { version = "1", default-features = false, features = ["std", "perf-cache", "perf-dfa", "perf-onepass", "perf-inline", "unicode-perl", "unicode-case"] }`.
   * Keep `perf-literal` disabled to avoid transitive `aho-corasick`.
2. **`crates/srx-editor/Cargo.toml` (Modify):**
   * Add `regex.workspace = true`.
   * Keep `default = ["native-ts"]`; `default-features = false` disables C `tree-sitter` for `wasm32` and `srx-tui`.
3. **`crates/srx-editor/src/paged.rs` (Create):**
   * Implement `#![forbid(unsafe_code)]` read-only `LargeFileMode` pager behind `PagedReader`.
   * Check `FileFingerprint` on each page fault.
   * Handle UTF-8 code points that split across page boundaries.
4. **`crates/srx-editor/src/session.rs` (Create):**
   * Define `wasm32`-clean `EditorSession` over `ropey` `TextBuffer`, `MultiCursorState`, `UndoTree`, `BookmarkSet`, `DeclarativeMacro`, `DefaultModalEngine`, and optional `#[cfg(feature = "native-ts")] TokenStore`.
   * Gate `TokenStore`, `DefaultModalEngine` full-text clones, Quick Diff, and full fold outlines to viewport-only above `4 MiB` or `50,000` lines.
   * Maintain `FenwickHeightIndex` updates and viewport-only bracket and BiDi scans.
5. **`crates/srx-editor/src/buffer.rs` (Modify):**
   * Keep existing `DEFAULT_MULTI_CURSOR_LIMIT = 1_024` and add `MAX_MULTI_CURSOR_LIMIT = 10_000`.
   * Add `CursorLimitExceeded { limit: usize }`. Keep `BufferError: Copy`.
   * Implement `pop_last_cursor`, `add_next_match`, `skip_next_match`, `select_all_matches`, `split_selection_into_lines`, column box select, `wrap_paragraph`, `permute_lines`, and `reindent`.
   * When `M != N`, insert the full clipboard text at each cursor during paste.
6. **`crates/srx-editor/src/undo_tree.rs` (Modify):**
   * Move `MAX_UNDO_BYTES` into `undo_tree.rs` (re-export from `history.rs` and `lib.rs`).
   * Bound `UndoTree` and `EditTransaction` to `MAX_UNDO_BYTES`. Evict the oldest branch when full.
7. **`crates/srx-editor/src/editing.rs` (Modify):**
   * Integrate linear-time `regex` with capture transforms and `64 KiB` overlap deduplication.
   * Report `FindError::UnsupportedSyntax` and `FindError::InvalidRegex` distinctly.
   * Enforce `MAX_REPLACE_EXPANDED_BYTES` on Replace-All.
8. **`crates/srx-editor/src/macros.rs` (Create):**
   * Implement `EditorMacroOp`, `MAX_MACRO_STEPS`, injected `MonotonicClock` `MAX_MACRO_FUEL_MS`, `SoftUndoStack`, and edit-shifted `BookmarkSet`.
9. **`crates/srx-editor/src/modal.rs` (Modify):**
   * Add `CompoundGotoQuery` parser with injected `path_exists` predicate.
10. **`crates/srx-editor/src/search.rs` and `crates/srx-editor/src/multibuffer.rs` (Modify):**
    * Add `QuickOpenPathArena` fed by host `srx-index` or `FsWorkspaceSource`.
    * Extend `MultiBuffer` with per-file folds, stale-line badges, and preview-and-confirm Replace in Files.
11. **`crates/srx-editor/src/lib.rs` (Modify):**
    * Declare and export `paged`, `session`, `macros`, and `FindError`.
12. **`crates/srx-kit/Cargo.toml` and `crates/srx-kit/src/lib.rs` (Modify):**
    * Move `srx-policy` under `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`.
    * Add `blake3.workspace = true` unconditionally.
    * Declare `#[cfg(not(target_arch = "wasm32"))] pub mod sublime;` and `pub mod hotexit;`.
    * Export `KeymapPreset`, `Unbind`, `SafetyCapsuleLock`, and `PendingChord`.
13. **`crates/srx-kit/src/overlay.rs`, `workbench.rs`, `vscode_import.rs`, `workspace_layout.rs` (Modify):**
    * Gate `srx_policy::{LinearSecretMatcher, SecretMatcher}` in `overlay.rs` behind `#[cfg(not(target_arch = "wasm32"))]` with an ASCII `wasm32` stub in `ThrottledA11yAdapter`.
    * Add `KeymapPreset::Sublime` layered over `Cua`, `Unbind` tombstones, `SafetyCapsuleLock`, and 2-stroke `PendingChord`.
    * Keep `ChordCaptureState` at 2 strokes in `vscode_import.rs`.
    * Extend `SettingsSearchModel` for split Default/User panes.
    * Merge `EditorGrid` with `SplitNode` and `DockState` in `workspace_layout.rs`.
    * Keep existing `QuickAccessPrefix` variants (`>`, `@`, `#`, `:`, `term `, `view `, `debug `, `ext `).
14. **`crates/srx-kit/src/sublime.rs` (Create) and `crates/srx-kit/src/hotexit.rs` (Create):**
    * Implement JSON/JSONC-only passive importers (`.sublime-keymap`, `.sublime-project`, `.sublime-macro`) with `JsoncDocument`, `ImportReport`, `O_NOFOLLOW`, `MAX_SUBLIME_*` caps, and `SafetyCapsuleLock`.
    * Implement shared single-writer hot-exit (`HotExitManifest`, `HotExitDeltaEntry`, OS file lock, atomic `fsync` + `rename`, `corrupt/` FIFO cap).
15. **`crates/srx-policy/src/paths.rs` and `crates/srx-policy/src/lib.rs` (Modify):**
    * Retain `is_protected_path`.
    * Export `is_sensitive_search_path`, `is_protected_write_path`, `ActorPrincipal`, `PathCheckFs`, and `TRANSIENT_GIT_RELPATH_ALLOWLIST`.
    * Enforce linked-worktree `gitdir:` back-pointer and owner verification.
16. **`crates/srx-kernel/src/audit.rs` (Modify):**
    * Add `AuditCategory::ProtectedHumanSave`.
17. **`crates/srx-proto/src/daemon_rpc.rs`, `version.rs`, `ids.rs` (Modify):**
    * Add `CMD_EDITOR_OPEN` (`0x00B0`), `CMD_EDITOR_WAIT_EVENT` (`0x00B1`), `CMD_EDITOR_AUDIT_SAVE` (`0x00B2`), `EditorOpenRequest`, `EditorOpenResponse`, `ProtectedSaveAuditRequest`, and `WaitHandleId([u8; 16])`.
    * Update opcode partition comments in `version.rs`.
18. **`crates/srxd/src/server.rs` and `crates/srxd/src/lib.rs` (Modify):**
    * Add stateless wait-pipe pass-through with `OwnedIpcHandle` (`MAX_ACTIVE_WAIT_FDS = 64`, `WAIT_ATTACH_TIMEOUT_MS = 5_000`).
    * Handle `CMD_EDITOR_AUDIT_SAVE` by writing `AuditCategory::ProtectedHumanSave` (RFC 8785 JCS payload) to `srx-audit.db`.
    * Add Windows Named Pipe server with `FILE_FLAG_FIRST_PIPE_INSTANCE`, owner-only SDDL DACL, `REJECT_REMOTE_CLIENTS`, and `WindowsPipeTransport`.
    * Keep zero `srx-editor`, `regex`, or hot-exit linkage in `srxd`.
19. **`crates/srx/src/open_cli.rs` and `crates/srx/src/main.rs` (Modify):**
    * Extract `execute_open_plan` in `open_cli.rs`. Delegate `srx edit` to it (`--wait`, `--diff`, `--add`, `--new`, `-`, `ssh://`).
    * Open targets with `O_NOFOLLOW | O_NONBLOCK` and `fstat` regular-file checks.
    * Exit `0` on clean close and distinct non-zero codes on crash, `SIGINT`/`SIGTERM`, or forced discard.
    * Add `srx import sublime <path>` CLI trigger.

* **Wave 1 Checkpoint:** Run `cargo check --workspace --all-targets`. Run `cargo test -p srx-editor -p srx-kit -p srx-policy -p srx-kernel -p srx-proto -p srxd -p srx`.

#### Wave 2 — Desktop GUI (`srx-ui`) and SSH TUI (`srx-tui`)

20. **`crates/srx-ui/Cargo.toml` (Modify), `crates/srx-ui/src/{workspace,ide,shell,gpui_app,daemon,main,lib}.rs` (Modify), `crates/srx-editor/src/history.rs` (Modify), and `crates/srx-editor/src/lib.rs` (Modify):**
    * Add `blake3.workspace = true` to `crates/srx-ui/Cargo.toml`.
    * Refactor `EditorDocument` and `IdeBufferSession` to `srx_editor::EditorSession`.
    * Remove `UndoRedoStack` from `crates/srx-editor/src/history.rs` and its re-export in `crates/srx-editor/src/lib.rs`.
    * Connect `EditorGrid`, `Distraction-Free Mode`, `Minimap`, live `Goto Anything` preview, `MultiBuffer` Find/Replace in Files, `SettingsSearchModel`, `KeybindingEditorModel`, bookmarks, macro badge, `LargeFileMode` pill, and Sublime import dialog.
    * Connect `srx_kit::hotexit` with `LinearSecretMatcher` scan across all dirty buffers.
    * Re-export `is_sensitive_search_path` and `is_protected_write_path` from `srx_policy`.
    * Re-validate protected path and file identity on open and save; send `CMD_EDITOR_AUDIT_SAVE` to `srxd`.
    * Render the first frame with `system-native` fonts before SHA-256 verification of sidecar fonts.
    * Defer workspace scans and asynchronous `srxd` attach until after the first viewport frame.
    * Connect `CMD_EDITOR_OPEN` wait-pipe handoff and quit prompt when `--wait` is active.
21. **`crates/srx-tui/src/editor.rs` (Create) and `crates/srx-tui/src/{app,render,runtime,workspace,lib}.rs` (Modify):**
    * Add `TuiPane::Editor` over `srx_editor::EditorSession`. Keep `default-features = false` on `srx-editor`.
    * Update `render.rs` mini-layout threshold from `< 96` to `< 100` columns for 2 split panes.
    * Keep `LayoutMode { Full, Mini }`; delegate TV read-only mode to `srx-kit::tv`.
    * Use `crossterm` `PushKeyboardEnhancementFlags` for `KKP` at attach and reattach.
    * Set static `esc_timeout_ms` (`50 ms` default, `0 ms` bypass).
    * Isolate Tab (`0x09`) from `FF-139`.
    * Delegate sensitive-path checks to `srx-policy` and connect `srx_kit::hotexit` plus Sublime import command.

* **Wave 2 Checkpoint:** Run `cargo check --workspace --all-targets`. Run `cargo test -p srx-ui -p srx-tui -p srx-editor`.

#### Wave 3 — Web (`srx-web`) and Mobile (`srx-mobile`)

22. **`crates/srx-web/Cargo.toml`, `index.html`, `src/csp.rs` (Create), and `src/{lib,security,server,ui,wasm_client,workspace}.rs` (Modify):**
    * Add `[lib] crate-type = ["rlib", "cdylib"]` to `crates/srx-web/Cargo.toml`.
    * Set `srx-editor`, `srx-kit`, and `srx-proto` to `default-features = false`.
    * Move `srx-policy` and native server dependencies under `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`.
    * Extract `DOCUMENT_CSP` and `FORBIDDEN_WASM_RUNTIME_TOKENS` into `wasm32`-clean `crates/srx-web/src/csp.rs`.
    * Gate `daemon`, `server`, `security`, and `workspace` behind `#[cfg(not(target_arch = "wasm32"))]` in `crates/srx-web/src/lib.rs`.
    * Align `index.html` with `DOCUMENT_CSP` (Document-vs-Worker split, `worker-src 'self'`, `COOP`, `COEP`).
    * Serve `0 B JS` static chrome on non-editor and `?mode=tv` routes.
    * Mount the `wasm32` editor island on `/editor` with zero browser storage (`FF-185`).
    * Connect `srx_kit::hotexit` inside `srx-web`'s native `WebServer` and delegate sensitive-path checks to `srx-policy`.
23. **`crates/srx-mobile/src/frames.rs` (Create) and `crates/srx-mobile/src/{types,ffi,companion,lib}.rs` (Modify):**
    * Gate `srx-editor` behind `srx-kit`'s default `editor` feature and depend on `srx-kit` with `default-features = false, features = ["std"]` so `srx-mobile` has zero transitive `srx-editor` linkage.
    * Add `EditorFrameRequest`, `EditorFrameResponse`, and `EditorViewportDiff` variants in `types.rs` and exhaustive match arms in `ffi.rs`.
    * Add `MobileError::DraftTooLarge` for drafts above `MAX_DRAFT_BODY_BYTES` (`65_536`).
    * Leave `crates/srx-mobile/include/srx_mobile.h` frozen at 8 symbols.

* **Wave 3 Checkpoint:** Run `cargo check -p srx-editor -p srx-kit -p srx-web --target wasm32-unknown-unknown --no-default-features`. Run `cargo test -p srx-web -p srx-mobile`.

#### Wave 4 — Website (`srx-site`), Verification (`srx-drive`), and Documentation

24. **`crates/srx-site/src/pages.rs` (Create), `crates/srx-site/scenarios/editor.json` (Create), and `crates/srx-site/src/{routes,ingest,learn,theme,verify,lib}.rs` (Modify):**
    * Add `0 B JS` routes `/editor/` and `/migrate/sublime/` on `--target website` (`sharbh.dev`). Link `/editor/` to `app.sharbh.dev`.
    * Add `/download /downloads/ 301` to `WEBSITE_REDIRECTS` in `routes.rs`.
    * Extend `/downloads/` (`SHA256SUMS`, `SSHSIG`), `/benchmarks/` (`Unmeasured` until `--bench-receipt`), and `/features/editor/` (`--target gh-pages`).
    * Add `scenarios/editor.json` (`schema_version: 1`, `kind: "single_choice"`, `game: "editor"`) and add `"editor"` to `load_scenarios` in `ingest.rs`.
    * Leave `srx_arcade.wasm` (`512_000` B cap) and `gh-pages` (`0 B JS / 0 B WASM`) unchanged.
25. **`crates/srx-drive/Cargo.toml` and `crates/srx-drive/src/{gates,workloads,lib}.rs` (Modify):**
    * Add `gpui-native = ["srx-ui/gpui-native"]` to `crates/srx-drive/Cargo.toml`.
    * Export `VerSurf69Report` through `VerSurf78Report` in `lib.rs` and implement the `VER-SURF-69`–`78` matrix.
26. **Documentation and Specifications (Modify):**
    * `features/freeze.md` (define `FF-175`–`FF-178`, extend §12), `features/README.md`, `features/editor.md`.
    * `specs/surfaces.md` (§1.1 memory table, §1.3 TV kiosk, §2.1 pager, §6.8 CSP), `specs/kernel.md` (§1.1 stateless broker), `specs/proto.md` (`0x00B0`–`0x00B2` table), `specs/sandbox.md` (`Invariant 3c` closed Git allowlist and `gitdir:` back-pointer).
    * `design/roadmap.md`, `design/portal.md` (§3 route map and §6 `v0.1.0` `app.sharbh.dev`), `design/README.md`, `design/sublime.md`, and `dossiers/sublime-text/README.md`.

* **Wave 4 Checkpoint:** Run `cargo test --manifest-path crates/srx-site/Cargo.toml`. Run `cargo xtask site check --verify-target gh-pages --verify-target website`. Run `cargo check --workspace --all-targets`.

### `VER-SURF-69`–`78` Verification Matrix

| Gate ID | Crate | Fixture | Assertion & Threshold |
| :--- | :--- | :--- | :--- |
| `VER-SURF-69` | `srx-drive` | `100,000`-file workspace | Compound `Goto Anything` returns top-`100` in `< 150 ms` |
| `VER-SURF-70` | `srx-drive` | `120 MiB` log file | Read-only pager stays `<= 8 MiB` LRU; external truncation triggers conflict banner |
| `VER-SURF-71` | `srx-drive` | Native GPU warm-shader host | Desktop cold start `< 100 ms`; warm open `< 30 ms`; `system-native` first paint |
| `VER-SURF-72` | `srx-drive` | Killed dirty `srx-ui` session | Hot-exit recovers dirty text; `LinearSecretMatcher` omits flagged file-backed buffer |
| `VER-SURF-73` | `srx-drive` | Untrusted `.sublime-*` inputs | Rejects symlink, oversized, deep, and external-root inputs, plus `SafetyCapsuleLock` overrides |
| `VER-SURF-74` | `srx-drive` | `srx edit -w` + killed GUI | OS wait pipe wakes CLI within `WAIT_ATTACH_TIMEOUT_MS` with non-zero exit; `0` RPC slots held |
| `VER-SURF-75` | `srx-drive` | Linked-worktree `.git` gitfile | Accepts valid `COMMIT_EDITMSG`; rejects spoofed `gitdir:`, `.git/hooks/COMMIT_EDITMSG`, and FIFO targets |
| `VER-SURF-76` | `srx-drive` | `srx-tui` (`80x24` and `120x40`) | `< 30 MiB` RSS; `<= 2 MiB` pager LRU; `KKP` active; Tab isolated; `50 ms` `esc_timeout_ms` |
| `VER-SURF-77` | `srx-drive` | `srx-web` `wasm32` (`release` and `dist`) | Zero browser storage API calls; Document-vs-Worker CSP; `srx_web_editor_*` C-ABI (`crates/srx-web/src/wasm_abi.rs`, zero `unsafe` blocks); `release` `1,075,383` B raw / `346,654` B gzip and `dist` `862,513` B raw / `305,763` B gzip (`<= 2.0 MiB` core / `< 8.0 MiB` total) |
| `VER-SURF-78` | `srx-drive` | `srx-mobile` header + library | Exactly 8 C-ABI symbols in `srx_mobile.h` and `libsrx_mobile.{a,so}`; `> 64 KiB` draft fails closed |

### Verification Plan

* **Workspace Compilation:** Run `cargo check --workspace --all-targets`.
* **`wasm32` Compilation and Size Gate:** Run `cargo check -p srx-editor -p srx-kit -p srx-web --target wasm32-unknown-unknown --no-default-features`. Run `cargo build -p srx-web --target wasm32-unknown-unknown --release --no-default-features`. Verify core gzip `<= 2,097,152` B with `gzip -c target/wasm32-unknown-unknown/release/srx_web.wasm | wc -c`. Verify total gzip bundle `< 8,388,608` B with `tar -czf - target/wasm32-unknown-unknown/release/srx_web.wasm crates/srx-web/index.html | wc -c`.
* **Unit and Property Tests:** Run `cargo test -p srx-editor -p srx-kit -p srx-policy -p srx-kernel -p srx-proto -p srxd -p srx-ui -p srx-tui -p srx-web -p srx-mobile -p srx`. Run `cargo test --manifest-path crates/srx-site/Cargo.toml`.
* **Static Analysis and License Gates:** Run `cargo clippy --workspace --all-targets -- -D warnings`. Run `cargo deny check`. Run `cargo fmt --check`.
* **End-to-End, Performance, and Site Gates:** Run `cargo test --release -p srx-drive --features gpui-native -- ver_surf_69`. Run `cargo test --release -p srx-drive --features gpui-native -- ver_surf_7`. Run `cargo xtask site check --verify-target gh-pages --verify-target website`.
* **Documentation, Research, Dossier, and Freeze Gates:** Run `cargo xtask docs sync` after doc edits. Run `cargo xtask docs check`, `cargo xtask research check`, `cargo xtask design check --strict`, and `cargo xtask track check`.

---

## Post-Wave 4 Wiring Errata and Minimal Shell Integration

The resting shell layout, progressive 1-line Editor buffer strip, `Cmd+Shift+P` launcher, `Cmd+Alt+M` mode morph, `Primary+K` two-stroke chords, and `workbench-layout.v2.json` live under the single authority in [workbench.md](./workbench.md) Wave 3. This document remains strictly scoped to Sublime Text editor parity (`FF-175`–`FF-178`).

All three residual post-Wave 4 gaps across Desktop, SSH TUI, and CLI are now wired and verified:

* **Desktop (`crates/srx-ui/src/gpui_app.rs`, `workspace.rs`, `gpui/code.rs`, `gpui/chrome.rs`):** Wired `Distraction-Free Mode`, bookmark gutter marks (`◆`), declarative macros, soft undo and redo, `run_compound_goto`, and `import_sublime_keymap_text`.
* **SSH TUI (`crates/srx-tui/src/{editor,render,runtime}.rs`):** Wired `distraction_free`, `keymap_preset`, `goto_compound`, `add_next_occurrence`, and the `/distraction-free`, `/goto`, `/find`, `/replace`, `/bookmark`, `/macro`, and `/keymap` commands.
* **CLI (`crates/srx/src/main.rs:791`):** Wired multi-flag `srx import sublime` (`--keymap`, `--project`, `--macro`, `--snippet`, `--color-scheme`, and optional positional `<path>`) with unit test coverage.

### Wave 5 — Passive Snippet XML and Color-Scheme JSONC Importers

* **`srx-kit` (`crates/srx-kit/src/sublime.rs`):** Added `import_sublime_snippet_xml` (`64 KiB` body cap, `CDATA`, basic XML entities, zero DTD/XXE), `import_sublime_color_scheme_jsonc` (single-pass `var(...)` lookup, strict hex colors, WCAG AA contrast check), `SublimeSnippet::to_zed_snippet_entry`, and `render_imported_sublime_bundle_toml`.
* **`srx` CLI (`crates/srx/src/main.rs`):** Extended `srx import sublime` with `--snippet` and `--color-scheme` flags and full `sublime.toml` bundle output.
* **Desktop (`srx-ui`):** Added passive snippet and color-scheme import methods, live `srx_editor::expand_snippet` tabstop expansion, TV kiosk guards, and three palette actions (`Editor: Show Sublime Snippets`, `Editor: Show Sublime Color Scheme`, `Editor: Clear Sublime Color Scheme`).
* **SSH TUI (`srx-tui`):** Added passive snippet and color-scheme import methods, `LargeFileMode` guards, and the `/snippet` and `/color-scheme` slash commands.
* **Web (`srx-web`):** Added `WebEditorIsland::expand_snippet_template` (`64 KiB` cap) and additive `srx_web_editor_expand_snippet` C-ABI export. Kept `WEB_EDITOR_ABI_VERSION = 1` and zero browser storage.
* **Website (`srx-site`):** Added `.sublime-snippet` and `.sublime-color-scheme` flags and passive safety rows to the `0 B JS` `/migrate/sublime/` page.
* **`srx-drive` (`VER-SURF-73`):** Added `snippet_xxe_rejected` and `color_scheme_guards_ok` checks to `VerSurf73Report`.
* **Bundle reload and live canvas (`srx-kit`, `srx-ui`, `srx-tui`):** Added `parse_imported_sublime_bundle_toml` to re-verify `SafetyCapsuleLock` chords and WCAG AA contrast. Applied verified foreground and background colors in Desktop `render_code_pane` and TrueColor SSH TUI `render_editor`.
* **Kept excluded:** Embedded Python `3.8`, `onig` regex, `memmap2`, and `.sublime-build` execution stay excluded.

Allocate new post-Wave 4 verification gates from `VER-SURF-79` upward to avoid overlap with `specs/surfaces.md` §6.12 (`VER-SURF-69`–`78`).

---

## Research Evidence Base

| Paper | Authors / Year / Title | Relation | Domain | Application in This Document |
| :--- | :--- | :--- | :--- | :--- |
| [`10.1002/spe.4380251203`](https://doi.org/10.1002/spe.4380251203) | Boehm, Atkinson, Plass (1995), *Ropes: An alternative to strings* | `adopt` | [editor](../research/editor.md) | Rope structures back mutable `srx-editor` text buffers under `ADR-0004`. |
| [`10.1145/3359061.3361085`](https://doi.org/10.1145/3359061.3361085) | Sijm (2019), *Incremental scannerless generalized LR parsing* | `adopt` | [editor](../research/editor.md) | Incremental parse algorithms guide viewport-only token updates on large files. |
| [`10.1017/s0956796820000088`](https://doi.org/10.1017/s0956796820000088) | Mokhov, Mitchell, Peyton Jones (2020), *Build systems à la carte: Theory and practice* | `adopt` | [editor](../research/editor.md) | Dependency invalidation guides incremental updates inside `EditorSession`. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | Miller (1968), *Response time in man-computer conversational transactions* | `adopt` | [editor](../research/editor.md) | Miller's `100 ms` threshold grounds `< 100 ms` cold start; Quick Open targets `< 150 ms` as a Sharbh cap. |

---

*Drafted with EGM (Elephant & Goldfish Model)*
