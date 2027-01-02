# Normative Specification: Multi-Surface Clients, Editor, Design Mode, and Iconography

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9
* **Toolchain:** Rust Edition `2024`, Cargo resolver `3`, stable `1.100.x`, rolling MSRV `1.92.0+`
* **License:** `Apache-2.0` (allowlisted Cargo dependencies only)
* **Owned Crates:** `srx`, `srx-tui`, `srx-ui`, `srx-kit`, `srx-drive`, `srx-editor`, `srx-web`, `srx-mobile`, `srx-webview`, `srx-design`, `srx-computer`, `srx-icons` (Tablet and TV shells reuse `srx-kit::breakpoints`, `srx-kit::tv`, unified `srx-mobile`, `srx-ui --kiosk-tv`, and `srx-web?mode=tv`)
* **Frozen ADRs:** [ADR-0001: GPU UI Framework](../adr/0001-ui.md), [ADR-0002: CRDT Engine](../adr/0002-crdt.md), [ADR-0004: Text Buffer Line](../adr/0004-buffer.md), [ADR-0005: VT Parser Backend](../adr/0005-vt.md), [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md), [ADR-0029: Pure-Rust PTC (Code Mode)](../adr/0029-ptc.md), [ADR Index](../adr/README.md)
* **Cross-References:** [Surfaces Feature Spec](../features/surfaces.md) | [Plan Spec](../features/plan.md) | [Editor Feature Spec](../features/editor.md) | [Sensible Defaults](../features/defaults.md) | [Frontier Capabilities](../features/frontier.md) | [Security Spec](../features/security.md) | [Feature Matrix](../features/matrix.md) | [Iconography Spec](../brand/ICONOGRAPHY.md) | [Editor Research Brief](../research/editor.md) | [AccessKit Dossier](../dossiers/accesskit/README.md) | [RSCode Dossier](../dossiers/rscode/README.md) | [Zed Dossier](../dossiers/zed/README.md) | [Sublime Text Dossier](../dossiers/sublime-text/README.md) | [Neovim Dossier](../dossiers/neovim/README.md) | [LazyVim Dossier](../dossiers/lazyvim/README.md) | [Doom Emacs Dossier](../dossiers/doom-emacs/README.md) | [OpenCode Mobile Dossier](../dossiers/opencode-mobile/README.md) | [Canario Dossier](../dossiers/canario/README.md) | [OpenChamber Dossier](../dossiers/openchamber/README.md) | [OpenDesign Dossier](../dossiers/opendesign/README.md) | [DESIGN.md Dossier](../dossiers/design-md/README.md) | [ADEMark Dossier](../dossiers/ademark/README.md) | [MCP Dossier](../dossiers/mcp/README.md) | [Storybook MCP Dossier](../dossiers/storybook-mcp/README.md) | [Cedar Policy Dossier](../dossiers/cedar-policy/README.md) | [iroh Dossier](../dossiers/iroh/README.md) | [Packaging Scripts](../scripts/README.md) | [Workspace Rules](../AGENTS.md)
* **Planned, not in `Cargo.lock`:** `ast-grep-core`.
* **Excluded, not in `Cargo.lock`:** `loro`.

This specification defines normative contracts for six Sharbh user interfaces, `srx-kit`, `srx-drive`, `srx-editor`, `srx-webview`, `srx-design`, `srx-computer`, and `srx-icons`. All twelve owned crates compile as pure Rust under the clean-room `Apache-2.0` boundary in [AGENTS.md](../AGENTS.md). They copy zero code, prompts, or schemas from incompatible, source-available, copyleft, or proprietary repositories (including omo).

---

## 1. Architecture and Boundaries

### 1.1 Twelve Owned Crates and Resource Budgets

Every surface client attaches to one immutable `srxd` daemon through the framed `srx-proto` RPC schema. No surface crate links `srxd` internals, LLM credentials, or sandboxed worker runtimes.

| Crate | Kind | Primary Dependency (`License`) | Target Platforms | Base RSS / Size Budget | Core Responsibility |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `srx` | Binary | `clap` (`MIT OR Apache-2.0`), `srx-tui` | macOS, Linux, Windows | `<30 MB` RSS | Unified terminal binary: interactive `Ratatui` TUI on TTY; scriptable CLI, JSON, and `SARIF` on subcommands or pipes. |
| `srx-tui` | Library | `ratatui 0.30.x` (`MIT`), `srx-editor` (`default-features = false`, zero C `tree-sitter`) | macOS, Linux, Windows (SSH / ConPTY) | `<30 MB` RSS | Interactive TUI library linked by `srx`: PTY attach, `>= 100`-col editor split, `50 ms` ESC, KKP, Tab isolation, DAG view, and structured-text `MCP Apps` fallback. |
| `srx-ui` | Binary + lib | `gpui` (`Apache-2.0`, patched `gpui_platform_apple`, built-in `AccessKit`) | macOS (Metal), Windows (DirectX / `WARP`), Linux (Vulkan / `lavapipe`) | `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS` @ `1440p`; `+60 MiB` `4K`; `<= 320 MiB` active PSS); `< 100 ms` cold start via `detect_host_probes_fast()` | `v0.1.0` 3-OS Desktop GA (`44` workspace crates incl. RSCode `0G`, Zed `0H`, and Sublime `FF-175`–`178`): interactive code canvas, split-pane tabs, Command Palette, morphing `ThreadFirst <-> IdeFull`, native `tui_fallback` `MCP Apps`, previews, direct SHM GPU PTY. |
| `srx-kit` | Library | `srx-proto`, `srx-icons`, optional `srx-editor` (`editor` feature, `#![forbid(unsafe_code)]`, zero `gpui`) | Native, `wasm32` | `<2 MB` overhead | Headless view-models, split-pane tree, Command Palette, `RenderGuard`/`KeybindingResolver`/`ContextKeyExpr`, `LayoutTree`, `breakpoints`, `tv`, `.srxcap`, `hotexit`, and passive `sublime` importers. |
| `srx-drive` | Binary (dev/CI) | `srx-proto`, `srx-kit`, ported `rscode/pixeldiff` (`#![forbid(unsafe_code)]`) | CI / dev hosts | Not shipped | Ephemeral `0600` UDS / Named Pipe harness (`0x0E00..0x0EFF`), never TCP/WebSocket. |
| `srx-editor` | Library | `ropey 1.6.x` (`MIT`), ported `rscode/diff`, native `tree-sitter` `TokenStore`, optional `syntect` (`MIT`) | Desktop, Tablet, Web, TUI | `<5 MB` core overhead | `TextBuffer`, `MultiBuffer`, undo/redo, branching `UndoTree`, folding, snippets, modelines, typed offsets, UAX #29 graphemes, full CUA/Vim/Helix engine, `Goto Anything` (zero `wasmtime`, zero `onig`). |
| `srx-web` | Binary (`wasm32`) | DOM + `Canvas2D` + direct `web-sys` WebGPU `GlyphGrid` (zero `wgpu`/`naga`) | Modern browsers (`wasm32-unknown-unknown`) | `<= 2.0 MiB` gzip single bundle | Thin browser client over TLS `WebTransport` or `WebSocket` (`?mode=tv`); zero stored secrets. |
| `srx-mobile` | Staticlib + cdylib + lib | `srx-proto`, `srx-policy`, `srx-kit` (`default-features = false, features = ["std"]`, zero `srx-editor`), pure `extern "C"` C-ABI shim (see Section 3.6) | iOS, iPadOS, Android phones/tablets, Android TV, gated tvOS | `<80–140 MB` RSS target; `64 KiB` offline draft cap (`DraftTooLarge`) | Unified `libsrx_mobile.{a,so}` core for Phone, Tablet (`srx-kit::breakpoints`), and TV (`srx-kit::tv`), QR pairing, `Cedar` approvals, biometric gate, and thin `EditorFrameRequest` frames. |
| `srx-webview` | Binary (`v0.2.0`) | OS WebView helper (separate process, zero `libwebkit` in `srx-ui`) | macOS, Linux, Windows | Lazy (`0 MiB` idle) | `v0.2.0` out-of-process browser (`@eN` snapshots), visual PDF rendering (`FF-095`/`FF-154`), `srx-design` host, and optional third-party plugin `ui://` frames (`ADR-0015`). `v0.1.0` uses native previews and OS viewer handoff. |
| `srx-design` | Library (`v0.2.0`) | `srx-icons`, `srx-kit` (drives `srx-webview` over IPC) | Desktop (`srx-ui` only; excluded from `srx-web`) | Lazy (`0 MB` idle) | Design Mode click-to-select DOM picker, CSS token editor, device emulation. |
| `srx-computer` | Binary (`v0.4.0`) | Pure-Rust AX (`macOS`), UIAutomation (`Windows`), AT-SPI (`Linux`) | macOS, Linux, Windows | Lazy (`0 MB` idle) | 3-OS Computer Use accessibility automation and iOS/Android emulator pane (replaces Swift/Python/PowerShell). |
| `srx-icons` | Library | Zero-dep packed `0.25 px` vector IR (`Apache-2.0`), shared via `#[path]` with `srx-font` and `srx-site` | All six surfaces | `14.8 KiB` IR (`0 B` fonts) | `313` semantic icons (`55` Trinity, `158` UI, `100` File) + `421` Nerd v3, `OpticalSize`, `IconStyle`, `FileIconResolver`, `AccessKit` names. |

### 1.2 Shared Client Topology

Every surface consumes one `srx-proto` contract, one `ICONOGRAPHY` token registry, and one `TransferManifest` handoff payload (`SessionManifest` stays reserved exclusively for `srx-pty` reconnect).

```mermaid
flowchart TD
    Daemon["srxd Daemon (srx-proto RPC, CRDT, Cedar Policy)"]
    Icons["srx-icons (Apache-2.0 Vector IR, 734 Icons, BMP, ASCII)"]
    Editor["srx-editor (TextBuffer over ropey 1.6.x, Typed Offsets)"]
    Kit["srx-kit (Headless Models, LayoutTree, OverlayDispatcher, wasm32)"]
    Drive["srx-drive (Dev/CI UDS Harness, Excluded From Release)"]
    Design["srx-design (Live Preview, DOM Picker, CSS Tokens)"]
    MobileCore["srx-mobile Core (libsrx_mobile.a FFI, iroh E2EE)"]

    Daemon -->|"UDS / Named Pipe RPC"| Cli["srx CLI (JSON, SARIF, Doctor)"]
    Daemon -->|"UDS / Named Pipe + PTY / ConPTY"| Tui["srx-tui (Ratatui 0.30.x, under 30 MB)"]
    Daemon -->|"UDS / Named Pipe + SHM Viewport"| Gui["srx-ui (gpui, 180 MiB PSS base, built-in AccessKit)"]
    Daemon -->|"TLS WebTransport / WebSocket"| Web["srx-web (wasm32, WebGPU / Canvas2D)"]
    Daemon -->|"iroh QUIC E2EE / Blind-TLS 443"| MobileCore

    MobileCore --> Phone["Phone UI (under 600 px, One-Hand Gate)"]
    MobileCore --> Tablet["Tablet Mode (srx-kit::breakpoints, 768 px+)"]
    MobileCore --> Tv["TV Mode (srx-kit::tv, 1080p/4K, Read-Only Kiosk)"]

    Icons --> Kit
    Editor --> Kit
    Kit --> Gui
    Kit --> Web
    Kit --> Drive
    Tui -.->|"Optional models"| Kit

    Editor --> Gui
    Editor --> Tui
    Editor --> Tablet
    Editor --> Web

    Design --> Gui

    Icons --> Cli
    Icons --> Tui
    Icons --> Gui
    Icons --> Web
    Icons --> Phone
    Icons --> Tablet
    Icons --> Tv
```

### 1.3 Surface Auto-Select and Responsive Breakpoints

`srx` selects the startup surface automatically with zero config files per [Sensible Defaults](../features/defaults.md). Explicit CLI flags override automatic selection only when the host supports the target display.

| Breakpoint Class | Viewport Width | Default Surface | Navigation Layout | Mandatory Interaction Rules |
| :--- | :--- | :--- | :--- | :--- |
| `Compact` | `<600 px` | `srx-mobile` | Single-column bar + bottom approval sheet | One-hand `Cedar` approvals, push-to-talk voice button, swipe diff cards. |
| `NarrowDesktop` | `600–767 px` | Narrow `srx-ui` | Slide-over rail drawer + single active pane | Auto-collapse Left Rail (`Cmd+B`); fold Subagent Tree into breadcrumb picker. |
| `Medium` | `768–1023 px` | `srx-mobile` (`breakpoints`) or split `srx-ui` | Two-pane split (list + active editor or PTY) | Adaptive drawer collapse, hardware keyboard parity, touch target `>= 44 pt`. |
| `Expanded` | `>= 1024 px` | `srx-ui`, `srx-web`, or landscape `srx-mobile` | Morphing multi-pane workspace | Full CUA/Vim/Helix bindings, `Goto Anything`, `Ctrl+K` / `SPC` leader HUD. |
| `TenFoot` | `>= 1920 px` (`3 m` view) | `srx-kit::tv` (`srx-ui --kiosk-tv`, `srx-web?mode=tv`) | Overscan-safe tile grid (`5%` margin) | High-contrast D-pad focus rings, `>= 24 sp` body text, `>= 40 sp` headers, read-only kiosk (zero mutable editor input). |

Auto-select precedence evaluates in this order:

1. Explicit CLI flag (`--tui`, `--ui`, `--web`, `--kiosk-tv`).
2. Active `SSH_CONNECTION`, `SSH_TTY`, or headless host with no display server selects `srx-tui`.
3. TV OS target (`tvOS`, `Android TV`, Leanback) or `--kiosk-tv` selects TV mode (`srx-kit::tv`).
4. Interactive desktop session with Metal, DirectX, Vulkan, or `lavapipe` selects `srx-ui`.
5. Non-TTY stdin or stdout selects headless `srx` CLI mode with structured JSON or `SARIF` output.

### 1.4 Crate Boundaries and Forbidden Coupling

* **Daemon isolation:** `srx-ui`, `srx-tui`, `srx-web`, and unified `srx-mobile` (Phone, Tablet, TV) communicate with `srxd` strictly through `srx-proto`. Direct imports of `srx-agent`, `srx-llm`, `srx-sandbox`, or `srx-oracle` internals fail workspace lint checks.
* **Headless editor purity:** `srx-editor` depends on zero GPU, windowing, or network crates. It compiles for native desktop, `wasm32`, iOS, and Android.
* **Icon registry purity:** `srx-icons` contains zero network fetches, zero runtime font downloads, and zero non-allowlisted SVG assets.
* **Backend swap paths and bans:** Per [ADR-0001](../adr/0001-ui.md), headless UI models live in `srx-kit` (`#![forbid(unsafe_code)]`, `wasm32`-clean, zero `gpui`). Sharbh may fork `Apache-2.0` `gpui` or build conditional Phase B2 `srx-gui` ([renderer.md](../design/renderer.md)) without edits to `srxd`. `srx-ui` bans `wry`, `tao`, `gtk`, `gdkx11`, `webkit2gtk`, `rfd` `gtk3`, `muda` on Linux, `bzip2-sys`, `chrono`, `onig`, `OFL-1.1` fonts, `wasmtime`, and `openssl-sys`. In `v0.1.0`, `srx-ui` renders `MCP Apps` natively via `tui_fallback`, Markdown/Image/Code previews, and PDF metadata + system-viewer handoff; lazy out-of-process `srx-webview` + `srx-design` arrive in `v0.2.0`. Per [ADR-0004](../adr/0004-buffer.md), Sharbh may migrate `TextBuffer` inside `srx-editor` alone.
* **Design-mode isolation:** `srx-design` lives inside the native desktop client (`srx-ui`) only. It does not link into the `<= 2.0 MiB` `wasm32` `srx-web` thin client. Idle desktop sessions allocate `0 MB` for browser preview engines.

### 1.5 `srx-editor` Architecture and Coordinate Flow

`srx-editor` isolates `ropey 1.6.x` `char` indexing from byte-indexed consumers (`Tree-sitter`, `ast-grep-core`) and UTF-16 consumers (`LSP`).

```mermaid
flowchart LR
    Rope["ropey 1.6.x Rope (char index, MIT)"] --> Buf["TextBuffer Trait (BufferRev CAS)"]
    Buf --> Byte["ByteOffset Newtype"]
    Buf --> Char["CharOffset Newtype"]
    Buf --> Utf16["Utf16UnitOffset Newtype"]

    Byte --> Ts["Tree-sitter AST and ast-grep-core"]
    Byte --> Syn["Optional syntect DFA Fallback (MIT)"]
    Utf16 --> Lsp["LSP Client Ranges (srx-index)"]
    Char --> Cursors["Multi-Cursor and Modal Engine (CUA, Vim, Helix)"]
    Buf --> Heights["Auxiliary HeightIndex (Folds, Wraps, Diff Hunks)"]
```

### 1.6 `MCP Apps` Widget Host and `srx-design` Flow

`srx-ui` and `srx-web` run `MCP Apps` (`io.modelcontextprotocol/ui`) widgets inside isolated sandboxes. `srx-tui` renders the same manifest as structured text without a web engine.

```mermaid
flowchart TD
    McpSrv["MCP Server (Tool Result with ui:// URI)"] --> Gate["Cedar Policy Gate (Origin, Capability, Rate Cap)"]
    Gate --> Route{"Surface Kind"}
    Route -->|"srx-ui / srx-web"| Sandbox["Isolated Sandbox Frame (Strict CSP, Opaque Origin)"]
    Route -->|"srx-mobile (Phone / Tablet)"| MobileWeb["Restricted WebView (No Host Storage, No Bridges)"]
    Route -->|"srx-kit::tv (TV Kiosk)"| TvCard["Read-Only Summary Card (No Script Execution)"]
    Route -->|"srx-tui"| Fallback["Structured-Text Fallback (Forms, Tables, Status)"]
    Sandbox -->|"Bounded postMessage JSON-RPC"| Gate
    DesignHost["srx-design Preview"] --> Picker["DOM Element Picker + CSS Token Diff"]
    Picker -->|"Sanitized Context Payload"| DaemonCtx["srxd Session Context"]
```

### 1.7 TV Kiosk (`srx-kit::tv`) Read-Only and Companion Step-Up Flow

Shared office televisions display live status under a read-only `Cedar` role. Destructive approvals never execute from a TV remote click.

```mermaid
flowchart LR
    Wall["TV Wallboard (srx-kit::tv, Read-Only Cedar Role)"] --> Event["Non-Reversible Action Pending"]
    Event --> Block["TV Remote Action Denied (Fail-Closed)"]
    Event --> Hand["Emit Pairing Challenge QR + TransferManifest"]
    Hand --> Phone["Companion Phone / Tablet (iroh QUIC E2EE)"]
    Phone --> Bio["OS Biometric Check (Face ID / Touch ID / BiometricPrompt)"]
    Bio -->|"Signed BiometricAssertion"| Daemon["srxd Cedar Verification"]
    Daemon --> Apply["Execute Approved Action + Broadcast Wallboard Update"]
```

### 1.8 `srx-icons` Token and Accessibility Pipeline

`srx-icons` enforces the canonical visual grammar in [ICONOGRAPHY.md](../brand/ICONOGRAPHY.md) and [Icon Spec](../design/icons.md). Every icon compiles from one zero-dependency quarter-pixel (`0.25 px`) packed vector IR (`Apache-2.0`) on a `24×24 px` grid with `round` caps and `OpticalSize` stroke compensation. The registry ships `313` semantic icons (`55` Trinity, `158` UI, `100` File/Folder) plus `421` Nerd v3 compatibility glyphs. Every semantic icon carries `IconStyle` modes, dark/light color tokens, a BMP Unicode fallback, an ASCII fallback, and an ASD-STE100 `AccessKit` name. `FileIconResolver` enforces zero-allocation BiDi demotion (`INV-SURF-24`) and non-alarm `SyntaxTokens` tinting (`INV-SURF-13`). Status never relies on color alone.

---

## 2. Normative Rust Traits and Data Types

All snippets below define normative API contracts for Rust Edition `2024` (MSRV `1.92.0+`). Pure-Rust modules use `#![forbid(unsafe_code)]`; only the isolated `srx-mobile` C-ABI shim (`#[unsafe(no_mangle)]` `extern "C"`), the `srx-web` `wasm32` C-ABI module (`crates/srx-web/src/wasm_abi.rs`, `#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]` and `#![cfg_attr(target_arch = "wasm32", deny(unsafe_code))]`, zero `unsafe` blocks), and `srx-ui` OS bridge leaves use `deny(unsafe_code)`.

### 2.1 `srx-editor` Typed Coordinates, `TextBuffer`, and Modal Engine

Per [ADR-0004](../adr/0004-buffer.md), zero raw `usize` indices cross module boundaries between `ropey`, `Tree-sitter`, `ast-grep-core`, and `LSP`. Cursor stepping obeys UAX #29 grapheme clusters, and `preferred_col` tracks visual x-advance. Active IME `preedit` text renders in an ephemeral overlay without changing `BufferRev`. Vim and Helix `Normal` mode auto-suspends IME input.

`srx-editor` converges desktop, TUI, and web clients on `EditorSession` (removing duplicate `UndoRedoStack`). Files above editable ceilings open read-only in `PagedBuffer` (`8 MiB` desktop / `2 MiB` TUI LRU, zero `memmap2`). `FileFingerprint` checks detect external truncation on every page fault. Navigation and editing reuse `QuickOpenPathArena`, `CompoundGotoQuery`, `DeclarativeMacro`, and `BookmarkSet`.

```rust
use srx_proto::{BufferRev, ByteOffset, ByteSpan, CharOffset, Utf16UnitOffset};
use std::ops::Range;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEdit {
    pub range: Range<ByteOffset>,
    pub replacement: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorSelection {
    pub anchor: CharOffset,
    pub head: CharOffset,
    pub preferred_col: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiCursorState {
    pub primary: usize,
    pub selections: Vec<CursorSelection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BufferError {
    #[error("buffer revision mismatch: expected {expected:?}, actual {actual:?}")]
    RevisionMismatch { expected: BufferRev, actual: BufferRev },
    #[error("invalid UTF-8 boundary at byte offset {0:?}")]
    InvalidBoundary(ByteOffset),
    #[error("offset {requested} exceeds buffer length {len}")]
    OutOfBounds { requested: u64, len: u64 },
    #[error("batch contains overlapping text edits")]
    OverlappingEdits,
    #[error("buffer is read-only")]
    ReadOnlyBuffer,
}

/// Wrapper trait over ropey 1.6.x (ADR-0004).
pub trait TextBuffer: Send + Sync {
    fn rev(&self) -> BufferRev;
    fn len_bytes(&self) -> ByteOffset;
    fn len_chars(&self) -> CharOffset;
    fn len_utf16(&self) -> Utf16UnitOffset;
    fn len_lines(&self) -> u64;

    fn byte_to_char(&self, byte: ByteOffset) -> Result<CharOffset, BufferError>;
    fn char_to_byte(&self, ch: CharOffset) -> Result<ByteOffset, BufferError>;
    fn char_to_utf16(&self, ch: CharOffset) -> Result<Utf16UnitOffset, BufferError>;
    fn utf16_to_char(&self, u16_off: Utf16UnitOffset) -> Result<CharOffset, BufferError>;

    fn validate_span(&self, span: ByteSpan) -> Result<(), BufferError>;
    fn slice_utf8(&self, range: Range<ByteOffset>) -> Result<String, BufferError>;
    fn apply_batch(
        &mut self,
        expected: BufferRev,
        edits: &[TextEdit],
    ) -> Result<BufferRev, BufferError>;
}

/// Auxiliary prefix-sum height adapter for folds, wraps, diff hunks, and PTY blocks.
pub trait HeightIndex: Send + Sync {
    fn total_height_px(&self) -> u64;
    fn line_to_y(&self, line: u64) -> u64;
    fn y_to_line(&self, y_px: u64) -> u64;
    fn set_block_height(&mut self, line: u64, height_px: u32);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeymapMode {
    #[default]
    Cua,
    Vim,
    Helix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VimSubMode {
    Normal,
    Insert,
    Visual,
    VisualLine,
    VisualBlock,
    Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelixSubMode {
    Normal,
    Insert,
    Select,
    Space,
    Goto,
    Match,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GotoQuery {
    File(String),
    Symbol(String),   // Prefixed with '@'
    Line(u64),        // Prefixed with ':'
    Command(String),  // Prefixed with '>'
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderHudEntry {
    pub chord: String,
    pub label: String,
    pub command_id: String,
    pub is_group: bool,
}

pub trait ModalEngine: Send + Sync {
    fn mode(&self) -> KeymapMode;
    fn set_mode(&mut self, mode: KeymapMode);
    fn leader_hud(&self, prefix: &str) -> Vec<LeaderHudEntry>;
    fn jump_labels(&self, count: usize) -> Vec<String>;
}

/// Arbitrates `Tab` when LSP completions and `Zeta2` predictions appear together (U-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TabArbitrationPolicy {
    #[default]
    LspMenuFirst,
    PredictionFirst,
    DedicatedKey,
}

/// Optional MIT syntect fallback for files without Tree-sitter grammars.
pub trait SyntaxFallback: Send + Sync {
    fn supports_extension(&self, ext: &str) -> bool;
    fn highlight_line(&self, line_idx: u64, text: &str, max_line_bytes: usize) -> Vec<(Range<ByteOffset>, String)>;
}
```

### 2.2 `srx-ui` Pane Graph, Render Assertions, and `AccessKit` Adapter

Per [ADR-0001](../adr/0001-ui.md), `srx-ui` caches unchanged regions and enforces automated render-count assertions on every major pane.

```rust
use srx_icons::ColorToken;
use srx_proto::ContentDigest;
use std::time::Duration;
use thiserror::Error;

/// Typed error shared across UI, widget host, design preview, and mobile bridge traits.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SurfaceError {
    #[error("render budget exceeded for pane {pane_id}: {reason}")]
    RenderBudgetExceeded { pane_id: u64, reason: String },
    #[error("widget URI scheme rejected: {uri}")]
    InvalidWidgetUri { uri: String },
    #[error("widget message exceeds cap: {bytes} > {cap}")]
    WidgetFrameTooLarge { bytes: usize, cap: usize },
    #[error("widget rate limit exceeded for mount {mount_id}")]
    WidgetRateLimited { mount_id: u64 },
    #[error("preview host blocked by policy: {url}")]
    PreviewHostBlocked { url: String },
    #[error("pairing ticket invalid or expired")]
    PairingTicketInvalid,
    #[error("biometric assertion denied by policy")]
    BiometricDenied,
    #[error("TV kiosk role denies mutation")]
    TvKioskReadOnly,
    #[error("mobile approval card lacks blast-radius context")]
    BlastRadiusMissing,
    #[error("transport or platform error: {0}")]
    Platform(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PaneId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkspaceMode {
    #[default]
    ThreadFirst,
    IdeFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneKind {
    Editor,
    Terminal,
    TaskDag,
    DiffReview,
    ThreadTimeline,
    LiveInbox,
    SubagentTree,
    DocsOutline,
    KanbanBoard,
    VoiceConsole,
    DesignPreview,
    McpWidget,
    CollabRoom,
}

// Canonical ApprovalCard and TransferManifest live in srx-proto (no duplicate inline definitions).
pub use srx_proto::{ApprovalCard, TransferManifest};

/// Machine-local UI geometry saved by `srx-ui` at `$XDG_STATE_HOME/srx/ui-state.v1.json` (0600, <= 1 MiB).
#[derive(Debug, Clone, PartialEq)]
pub struct UiStateStore {
    pub schema_ver: u16,
    pub repo_root_hash: [u8; 32],
    pub mode: WorkspaceMode,
    pub left_rail_open: bool,
    pub split_ratios: Vec<f32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuBackend {
    Metal,
    DirectX,
    Vulkan,
    VulkanLavapipe,
    /// Phase B1 Windows software fallback; defer `Cpu` (`vello_cpu`) until Phase B2 triggers.
    Warp,
}

/// Bounded seqlock retry cap for `PackedViewportFrameV1` SHM reads (drop stale frame on exhaustion).
pub const MAX_SEQLOCK_RETRIES: u32 = 4;

/// Zero-dependency metadata sink in `srx-kit` (default `v0.1.0` impl writes `.srxcap`;
/// pins startup record outside the rotating ring, rate-limits bursts at `1/s`, runs pre-write `K-INV-12` scrub,
/// and exports via `srx doctor`). `v0.4.0` `srx-telemetry` attaches downstream.
pub trait UiTelemetrySink: Send + Sync {
    fn record(&mut self, event: UiTelemetryEvent);
}

/// Metadata-only UI telemetry event stored in `.srxcap`.
/// Theme and font metadata payloads in `detail` emit only built-in enum slugs or `"custom"`
/// (`theme_id`, `theme_source`, `cvd_safe`, `tokens_schema_sha256`, `font_profile`,
/// `font_fallback_reason`, `safety_capsule_lock_enforced`, `rejected_repo_style_keys`),
/// scrubbed by `K-INV-12` and never recording raw OS font names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiTelemetryEvent {
    pub timestamp_sec: u64,
    pub category: String,
    pub detail: String,
    pub pinned_startup: bool,
}

/// Zero-`taffy` logical TV grid; spanning-tile tie-break selects lowest `row`, then lowest `col`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedTileGrid {
    pub cols: u8,
    pub rows: u8,
    pub tiles: Vec<TileSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderBudget {
    pub max_renders_per_keystroke: u32,
    pub max_base_rss_bytes: u64, // Default: 250 * 1024 * 1024
    pub target_frame_time: Duration,
}

pub trait RenderGuard: Send + Sync {
    fn record_paint(&self, pane: PaneId, kind: PaneKind, damaged_area_px: u64);
    fn reset_counters(&self);
    fn assert_budget(&self, pane: PaneId, budget: &RenderBudget) -> Result<(), SurfaceError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A11ySemanticBlock {
    pub id: u64,
    pub role: String,
    pub label: String,        // ASD-STE100 name from srx-icons or widget
    pub osc133_zone: Option<char>,
    pub osc7501_state: Option<String>,
    pub collapsed: bool,
}

/// AccessKit 0.25.x adapter throttled to 10-15 Hz (66-100 ms interval).
pub trait A11yAdapter: Send + Sync {
    fn min_commit_interval(&self) -> Duration; // Range: 66 ms to 100 ms
    fn enqueue_semantic_block(&mut self, block: A11ySemanticBlock);
    fn flush_if_due(&mut self) -> bool;
    fn flush_focus_change(&mut self, node_id: u64);
}

/// Default undo toast lifetime after batch `Reject All` (U-01).
pub const DEFAULT_UNDO_TOAST_TTL_MS: u64 = 10_000;

/// Diff scope filter for review panes (U-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffScopeMode {
    #[default]
    LastTurnOnly,
    CumulativeUnreviewed,
}

/// Non-destructive undo toast emitted after batch `Reject All` (U-01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoToast {
    pub toast_id: [u8; 16],
    pub ttl_ms: u64, // Default: DEFAULT_UNDO_TOAST_TTL_MS (10_000)
    pub checkpoint_ref: ContentDigest,
}

/// Review pane controller managing turn scope and undo recovery (U-01).
pub trait DiffReviewController: Send + Sync {
    fn set_scope(&mut self, mode: DiffScopeMode);
    fn reject_all(&mut self) -> Result<UndoToast, SurfaceError>;
    fn restore_toast(&mut self, toast_id: [u8; 16]) -> Result<(), SurfaceError>;
}

/// Segment classes audited by `/context` (U-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextSegmentKind {
    SystemPrompt,
    SkillStub,
    Memory,
    Rules,
    DeferredMcpBlock,
}

/// Exact byte and token total for one `/context` segment (U-07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextSegment {
    pub kind: ContextSegmentKind,
    pub label: String,
    pub bytes: u64,
    pub tokens: u64,
}

/// Live `/context` audit snapshot and throughput meter (U-07).
/// Omits `Eq` because `tokens_per_sec` uses `f32`.
#[derive(Debug, Clone, PartialEq)]
pub struct ContextAuditSnapshot {
    pub segments: Vec<ContextSegment>,
    pub total_bytes: u64,
    pub total_tokens: u64,
    pub tokens_per_sec: f32,
}

/// High-contrast theme tokens for streaming inline Mermaid blocks (U-09).
/// Stage 2 (`0B`/`0D`) migrates these four fields from `ColorToken` to resolved `ThemeSpec` colors;
/// `GlyphSpec::color: ColorToken` stays intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MermaidThemeTokens {
    pub background: ColorToken,
    pub foreground: ColorToken,
    pub edge: ColorToken,
    pub accent: ColorToken,
    pub min_contrast_ratio_pct: u16, // Minimum 450 (4.5:1)
}

/// Bounded incremental layout cap for streaming Markdown and Mermaid (U-09).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLayoutBudget {
    pub max_nodes_per_frame: u32,
    pub max_frame_us: u32,
    pub theme: MermaidThemeTokens,
}
```

### 2.3 `MCP Apps` (`io.modelcontextprotocol/ui`) Host and TUI Fallback

`MCP Apps` widgets run under capability-gated isolation. Every host parses one canonical `McpAppManifest` so `srx-ui`, `srx-web`, unified `srx-mobile` (Phone, Tablet, TV), and `srx-tui` share the same security checks.

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAppUri(pub String); // Must use scheme "ui://"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpAppCapability {
    CallApprovedTool,
    ReadScopedResource,
    OpenExternalLinkPrompt,
    CopyTextWithPrompt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAppManifest {
    pub uri: McpAppUri,
    pub title: String,
    pub mime_type: String,           // e.g. "text/html;profile=mcp-app"
    pub max_payload_bytes: usize,    // Default: 2 * 1024 * 1024
    pub requested_caps: Vec<McpAppCapability>,
    pub tui_fallback: Vec<TuiFallbackNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiFallbackNode {
    Heading(String),
    Text(String),
    StatusRow { icon_id: String, label: String, value: String },
    Table { headers: Vec<String>, rows: Vec<Vec<String>> },
    ActionButton { action_id: String, label: String, destructive: bool },
}

pub trait McpAppHost: Send + Sync {
    fn mount(&mut self, manifest: McpAppManifest) -> Result<u64, SurfaceError>;
    fn handle_widget_message(&mut self, mount_id: u64, json_bytes: &[u8]) -> Result<Vec<u8>, SurfaceError>;
    fn unmount(&mut self, mount_id: u64);
}
```

### 2.4 `srx-design` Browser Preview, DOM Picker, and Token Controls

`srx-design` links a live preview viewport with click-to-select DOM inspection and bounded CSS token edits.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePreset {
    pub name: &'static str,
    pub width_px: u32,
    pub height_px: u32,
    pub scale_factor_pct: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomNodeRef {
    pub selector: String,
    pub tag: String,
    pub source_file: Option<String>,
    pub source_line: Option<u32>,
    pub computed_rect_px: [i32; 4],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssTokenUpdate {
    pub selector: String,
    pub property: String,
    pub old_value: String,
    pub new_value: String,
}

/// Source-mapped console error returned by `DevToolsCapture` (W-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleErrorRecord {
    pub message: String,
    pub source_file: Option<String>,
    pub source_line: Option<u32>,
    pub source_col: Option<u32>,
    pub timestamp_ns: i64, // UTC Unix nanoseconds
}

/// Failed HTTP header metadata without raw response bodies (W-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedHeaderRecord {
    pub url: String,
    pub status_code: u16,
    pub method: String,
    pub headers: Vec<(String, String)>,
}

/// Targeted performance trace span captured on demand (W-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfTraceSpan {
    pub name: String,
    pub duration_us: u64,
    pub start_ns: i64, // UTC Unix nanoseconds
}

/// On-demand filtered DevTools capture payload for `srx-design` and `srx-debug` (W-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevToolsCapture {
    pub console_errors: Vec<ConsoleErrorRecord>,
    pub failed_headers: Vec<FailedHeaderRecord>,
    pub perf_spans: Vec<PerfTraceSpan>,
    pub truncated: bool,
}

/// Request filter limiting `DevToolsCapture` size and categories (W-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevToolsCaptureRequest {
    pub include_console: bool,
    pub include_failed_headers: bool,
    pub include_perf_trace: bool,
    pub max_items: u16,
}

pub trait DesignPreview: Send + Sync {
    fn navigate(&mut self, url: &str) -> Result<(), SurfaceError>;
    fn set_device(&mut self, preset: DevicePreset);
    fn pick_element_at(&self, x_px: u32, y_px: u32) -> Result<Option<DomNodeRef>, SurfaceError>;
    fn preview_token(&mut self, update: &CssTokenUpdate) -> Result<(), SurfaceError>;
    fn capture_devtools(&self, req: DevToolsCaptureRequest) -> Result<DevToolsCapture, SurfaceError>;
    fn close(&mut self);
}
```

### 2.5 `srx-tui` Terminal Renderer and `srx` CLI Output

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconMode {
    BmpUnicode,
    AsciiOnly,
    NerdFontOptIn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliOutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceChoice {
    Cli,
    Tui,
    Gui,
    Web,
    TvKiosk,
}

pub struct SurfaceSelector;

impl SurfaceSelector {
    pub fn resolve(
        explicit: Option<SurfaceChoice>,
        is_tty: bool,
        has_ssh: bool,
        has_display: bool,
        is_tv_os: bool,
    ) -> SurfaceChoice {
        if let Some(choice) = explicit {
            return choice;
        }
        if !is_tty {
            return SurfaceChoice::Cli;
        }
        if has_ssh || !has_display {
            return SurfaceChoice::Tui;
        }
        if is_tv_os {
            return SurfaceChoice::TvKiosk;
        }
        SurfaceChoice::Gui
    }
}

/// Host metric series rendered by compact terminal and GUI sparklines (U-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceMetricKind {
    CpuPct,
    RamBytes,
    GpuLoadPct,
    VramBytes,
    PowerMilliwatts, // Power draw in mW
    DiskFreeBytes,
}

/// Bounded sparkline history pulled from `srx diag top` (U-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSparkline {
    pub kind: ResourceMetricKind,
    pub samples: Vec<u64>,
    pub max_samples: usize,
    pub source: &'static str, // Always "srx diag top"
}

/// Provider feeding `ResourceSparkline` widgets in `srx-ui` and `srx-tui` (U-10).
pub trait SparklineProvider: Send + Sync {
    fn snapshot(&self, kind: ResourceMetricKind, max_samples: usize) -> Result<ResourceSparkline, SurfaceError>;
}

/// Normative UX types referenced by Section 5 verification cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadCardKind { Prompt, ToolCall, CommandBlock, DiffSummary, Approval, Handoff }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MentionKind { File, Symbol, Worktree, Rule, UrlUntrusted }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposerCycleMode { Manual, PairXp, PlanOnly }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecisionOption { AllowOnce, AllowScopedSession, Deny, AskQuestion }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowScopedSession { pub rule_id: String, pub scope_prefix: String, pub expires_ns: i64 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostPredictionState { pub target_line: u64, pub suggestion: String, pub buffer_rev: BufferRev }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandBlockCard { pub block_id: u64, pub cmd: String, pub exit_code: i32, pub collapsed: bool }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewFindingCard { pub finding_id: [u8; 16], pub path: String, pub line: u32, pub summary: String, pub deterministic: bool }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewWalkthroughModel { pub stops: Vec<ReviewFindingCard>, pub active_stop: usize, pub narration_only: bool }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewPinAnnotation { pub pin_id: u32, pub selector: String, pub x_px: i32, pub y_px: i32, pub comment: String }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssTokenControl { pub token_name: String, pub css_var: String, pub value: String }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavHistory { pub entries: Vec<String>, pub cursor: usize }
```

### 2.6 `srx-web` (`v0.1.0` `0I`) and Unified `srx-mobile` (`v0.1.0` `0E`) Contracts

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebRenderBackend {
    WebGpu,
    Canvas2dFallback,
}

/// Holds session token strictly in volatile WASM linear memory.
pub struct WebSessionAuth {
    ephemeral_bearer: Vec<u8>,
    expires_ns: i64, // UTC Unix nanoseconds
}

#[derive(Debug, Clone, PartialEq)]
pub struct StylusPoint {
    pub x_px: f32,
    pub y_px: f32,
    pub pressure: f32,
    pub tilt_x_deg: f32,
    pub tilt_y_deg: f32,
    pub timestamp_ns: i64, // UTC Unix nanoseconds
}

#[derive(Debug, Clone, PartialEq)]
pub struct StylusStroke {
    pub stroke_id: u64,
    pub doc_ref: String,
    pub points: Vec<StylusPoint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingTicket {
    pub device_label: String,
    pub iroh_node_id: [u8; 32],
    pub expires_ns: i64, // UTC Unix nanoseconds
    pub nonce: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiometricAssertion {
    pub device_id: [u8; 32],
    pub action_digest: [u8; 32],
    pub expires_ns: i64, // UTC Unix nanoseconds
    pub ed25519_sig: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TvResolution {
    P1080, // 1920x1080
    Uhd4k, // 3840x2160
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TvSafeArea {
    pub resolution: TvResolution,
    pub overscan_margin_pct: u8, // Fixed minimum: 5
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpadDirection {
    Up,
    Down,
    Left,
    Right,
    Select,
    Back,
}

/// Interactive prompt and blast-radius card required before mobile approval (U-11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileApprovalCard {
    pub request_id: [u8; 16],
    pub scope_summary: String,
    pub impacted_files: u32,
    pub impacted_symbols: u32,
    pub prompt_options: Vec<String>,
    pub risk_badge: String,
}

/// Shared Rust FFI facade exported as libsrx_mobile.a via pure extern "C" shims.
pub trait MobileBridge: Send + Sync {
    fn pair_with_qr(&self, ticket: PairingTicket) -> Result<String, SurfaceError>;
    fn present_approval_card(&self, card: &MobileApprovalCard) -> Result<(), SurfaceError>;
    fn submit_approval(&self, assertion: BiometricAssertion) -> Result<(), SurfaceError>;
    fn revoke_self(&self) -> Result<(), SurfaceError>;
    fn push_stylus_stroke(&self, stroke: StylusStroke) -> Result<(), SurfaceError>;
    fn step_tv_focus(&self, dir: DpadDirection) -> Result<u64, SurfaceError>;
}
```

### 2.7 `srx-icons` Semantic Glyph Registry

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorToken {
    ObsidianSlate,
    DeepVoid,
    ForgedRust,
    MoltenAmber,
    LuminousGold,
    CrimsonFury,
    StormCobalt,
    EmeraldSeal,
    SilverCrescent,
    MutedAsh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlyphSpec {
    pub id: &'static str,
    pub vector: &'static [u8],
    pub tui_unicode: &'static str,
    pub tui_ascii: &'static str,
    pub tui_nerd_font: &'static str,
    pub color: ColorToken,
    pub a11y_label: &'static str, // ASD-STE100 phrase
    pub license_tag: &'static str, // "Apache-2.0"
}

pub trait IconRegistry: Send + Sync {
    fn lookup(&self, id: &str) -> Option<&'static GlyphSpec>;
    fn text_symbol(&self, id: &str, mode: IconMode) -> &'static str;
    fn all_specs(&self) -> &'static [GlyphSpec];
}
```

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 `srx-proto` Surface RPC and Transport Bindings

| Surface | Transport | Framing and Encryption | Offline Behavior |
| :--- | :--- | :--- | :--- |
| `srx`, `srx-tui`, `srx-ui` | Unix Domain Socket (macOS/Linux) or Named Pipe (Windows) | Length-prefixed `srx-proto` frames; peer-UID / ACL check | Fails closed if `srxd` stops; offers explicit local restart. |
| `srx-web` | HTTPS + `WebTransport` (`HTTP/3`) or `WebSocket` fallback | `rustls` TLS 1.3; ephemeral memory-only session token | Read-only cached doc view in memory; no offline secret store. |
| `srx-mobile` (Phone, Tablet, TV) | `iroh` QUIC P2P; blind-TLS TCP/443 SNI fallback (`srx-relay bridge`) | End-to-end encrypted Noise / TLS 1.3; OS-keyring device key | Caches pending approvals and transcripts in `Degraded-Queued` mailbox (`v0.1.0` `0E`). |

Blind-TLS port-443 fallback forwards opaque ciphertext only through a self-hosted relay. `srxd` terminates TLS locally and never writes plaintext private keys to disk.

### 3.2 `MCP Apps` (`io.modelcontextprotocol/ui`) Frame and Origin Contract

* **URI scheme:** Only `ui://` resources registered by an active `MCP` server may mount. `http://`, `https://`, `file://`, and `data:` top-level widget URIs fail closed.
* **Web and WebView CSP:** Every mounted widget uses a strict nonce-based CSP for its opaque `null` sandbox origin: `default-src 'none'; script-src 'nonce-<session>'; style-src 'nonce-<session>'; img-src data: blob:; connect-src 'none'; form-action 'none'; frame-ancestors 'none'`. This policy permits zero ambient network egress.
* **Sandbox flags:** Iframes set `sandbox="allow-scripts"` and omit `allow-same-origin`, `allow-top-navigation`, `allow-popups`, and `allow-forms`.
* **Message limits:** Each `postMessage` frame caps at `64 KiB` serialized JSON and `30 messages/s` per mount ID.
* **Tool callbacks:** Widget requests to call tools route through `srxd`'s `Cedar` policy engine with explicit user approval for `Non-Reversible` actions.
* **TUI parity:** `srx-tui` renders `McpAppManifest::tui_fallback` nodes directly. When `tui_fallback` is empty, `srx-tui` prints the widget title, URI, and safe status metadata only.

### 3.3 `.srx/config.toml` Surface, Editor, and Icon Keys

Project `.srx/config.toml` may tighten resource limits. It must not style ADE chrome, relax `reduced_motion`, enable `nerd-font`, weaken sandboxes, widen egress, inject custom URLs, or disable policy breakers per [Sensible Defaults](../features/defaults.md). Theme, font, and `[surface]` keys (including `density`) live in `UserGlobal`, `OrgMdm`, or `Cli` layers only. Repo-local `.srx/config.toml` rejects `[surface]` and `[ui]` keys per `INV-SURF-02`. Legacy `UserGlobal` `[icons].theme` works during `v0.1.0` with a deprecation warning in `srx doctor`.

```toml
[editor]
keymap = "cua"                  # "cua" | "vim" | "helix"
leader_key = "Ctrl+K"           # CUA default; Vim/Helix use Space
leader_hud_delay_ms = 250
multi_cursor_limit = 1024
syntect_fallback = false        # Opt-in MIT syntect DFA grammar fallback
syntect_max_line_bytes = 4096
tab_arbitration = "lsp-menu-first" # "lsp-menu-first" | "prediction-first" | "dedicated-key"

[icons]
mode = "auto"                   # values: auto, unicode, ascii (nerd-font requires UserGlobal/OrgMdm/Cli)
reduced_motion = "system"       # "system" | "always" (relaxation to "never" requires UserGlobal/OrgMdm/Cli)

# UserGlobal / OrgMdm / Cli only (rejected in repo-local .srx/config.toml per INV-SURF-02):
[surface]
default = "auto"                # values: auto, ui, tui, web, kiosk-tv
default_shell_mode = "thread-first" # "thread-first" | "ide"
density = "normal"              # "compact" | "normal" | "comfortable"
render_budget_rss_mb = 250      # May only lower below 250 for srx-ui raw VmRSS at 1440p
tui_budget_rss_mb = 30          # May only lower below 30 for srx-tui
a11y_throttle_hz = 12           # Valid range: 10..=15 for streaming panes (0 ms interactive)

[theme]
theme = "system"                # 11 families x dark/light + hc-dark/hc-light, aliases (dark, light, parchment, twilight, oled, eink, sr, shulini, sn, pratyangira, pn), system, cvd-safe
cvd_safe = false                # Composable CVD-safe modifier across all 7 polarities
auto_hc = true                  # Honor OS High Contrast (overrides oled to hc-dark)

[fonts]
font_profile = "system-native"  # "system-native" | "sharbh-go" (0D desktop sidecar)
ui_family = ""                  # Optional UserGlobal local OS font override
mono_family = ""                # Optional UserGlobal local OS monospace override

[design]
enabled = false                 # Lazy-loaded on user command
preview_proxy_only = true       # Uses <branch>.srx.localhost + X-Srx-Preview-Token; never wildcard 127.0.0.1
default_preset = "desktop-1440" # "mobile-390" | "tablet-768" | "desktop-1440"

[tv]
overscan_margin_pct = 5         # Minimum 5
kiosk_read_only = true          # Immutable true for shared TVs
```

### 3.4 Environment Variables and CLI Flags

| Flag or Env Var | Effect | Precedence Rule |
| :--- | :--- | :--- |
| `--ui` / `--tui` / `--web` / `--kiosk-tv` | Overrides automatic surface selection. | Highest (`cli` layer). |
| `--ascii-icons` | Forces strict ASCII fallback in `srx-tui` and `srx`. | Overrides `icons.mode`. |
| `--json` / `--sarif` | Selects structured machine output for `srx`. | Highest for CLI stdout. |
| `NO_COLOR` | Disables ANSI color and selects ASCII icon fallback if `TERM` lacks Unicode. | Honored automatically. |
| `TERM=dumb` | Disables ANSI control codes, alternate screen, and Unicode box glyphs. | Forces `--ascii-icons`. |
| `SSH_CONNECTION` / `SSH_TTY` | Auto-selects `srx-tui` instead of `srx-ui`. | Overridden only by explicit flag. |
| `XDG_CONFIG_HOME` / `XDG_DATA_HOME` | Selects user config and cache paths on Unix hosts. | Standard OS path lookup. |
| `srx config show --defaults` | Prints every resolved key with source layer (`default`, `user`, `project`, `cli`). | Read-only inspection. |
| `srx report <prepare\|validate\|file>` | Drafts, redacts, screens, and files bug or feature reports (`--bug`, `--feature`, `--dry-run`, `--json`, `--offline-out`). | Requires `body_sha256` confirmation before filing; offline export in `AirgapLocal`. |

### 3.5 `srx-web` Zero-Persistence Storage Contract

* **Allowed:** Volatile WASM linear memory for `WebSessionAuth`, UI pane geometry in non-sensitive preferences, and read-only public static icon assets.
* **Forbidden:** Do not store bearer tokens, API keys, refresh tokens, private keys, or pairing tickets in browser storage. Block `localStorage`, `sessionStorage`, `IndexedDB`, `CacheStorage`, persistent cookies, URL queries, and URL fragments.
* **Tab close:** When the user closes the tab or calls `logout`, `srx-web` zeroes `ephemeral_bearer` bytes before deallocation.

### 3.6 Unified `srx-mobile` (Phone, Tablet, TV) FFI and Packaging Contract (`v0.1.0` `0E`)

Packaging follows [scripts/README.md](../scripts/README.md):

| Command | Artifact Outputs | Linked Rust Staticlib / Crates |
| :--- | :--- | :--- |
| `cargo xtask package --target cli` | `sharbh-cli-v<VERSION>-<triple>.tar.gz` / `.zip`, `sharbh.rb`, `sharbh.json` | `9` `v0.1.0` binaries across 3 isolated passes (`srxd`, `srx-proxy`, `srx-jail`, `srx-pty`, `srx-llm`, `srx-agent`, `srx-lint`, `srx`, `srx-tui`) |
| `cargo xtask package --target macos` | `Sharbh.app`, `.dmg`, `.pkg` (Universal Metal) | `15` `v0.1.0` binaries at `0G` (`16` at `0I`; `17` in `v0.2.0`) across 3 isolated passes (includes `srx-wasm`, excludes `srx-drive`); inside-out signing |
| `cargo xtask package --target linux` | `.deb`, `.rpm`, `.AppImage`, `.tar.zst` (Vulkan / `lavapipe`) | `15` `v0.1.0` binaries at `0G` (`16` at `0I`; `17` in `v0.2.0`) across 3 isolated passes (includes `srx-wasm`, excludes `srx-drive`); `ldd` and `GLIBC <= 2.35` checks |
| `cargo xtask package --target windows` | `.msi` (`sharbh.wxs`), `.msix`, `.zip`, `winget` v1.6.0 manifest (DirectX) | `15` `v0.1.0` binaries at `0G` (`16` at `0I`; `17` in `v0.2.0`) across 3 isolated passes (includes `srx-wasm`, excludes `srx-drive`) |
| `cargo xtask package --target web` | `sharbh-web-v<VERSION>.tar.gz`, OCI `Containerfile` | `srx-web` (`wasm32-unknown-unknown`, `<= 2.0 MiB` gzip payload cap) |
| `cargo xtask package --target mobile` | `SrxMobile.xcframework` zip (`libsrx_mobile.a` + sim + headers), Android `cdylib` `16 KB` ELF tar | Unified `srx-mobile` for Universal iOS/iPadOS and Adaptive Android Phone/Tablet |
| `cargo xtask package --target relay` | `sharbh-relay-v<VERSION>.tar.gz`, `Containerfile.relay` | `srx-relay` (blind-TLS; the `iroh-mesh` feature is empty; optional blind mailboxes in `v0.4.0`) |
| `cargo xtask package --target tv` | Kiosk `.tar.gz` (`srx-ui --kiosk-tv` + `wasm32` `srx-web`), Android TV Leanback, gated tvOS (`rustc >= 1.95.0`) | `srx-mobile`, `srx-ui`, `srx-web` |

**Release Packaging Rule:** Desktop scripts bundle `15` `v0.1.0` desktop runtime binaries at `0G` (`16` at `0I` with `srx-voice`; `17` in `v0.2.0`) via three isolated Cargo build passes (keeping `srx-sandbox --bins --features proxy,jail` separate from `srxd`). Release installers and CLI archives (`V01_CLI_BINS = 10`) include `srx-wasm` for `srx-ptc` `Code Mode` ([ADR-0029](../adr/0029-ptc.md)) and exclude `srx-drive`. In `v0.2.0`, `srx-kit::ptc_trace::PtcTraceViewModel` drives Desktop, TUI, read-only Web shares, Mobile `MobileApprovalCard`, and read-only TV `StatusBar` pills (`INV-SURF-10`, [ADR-0032](../adr/0032-codemode.md)).

**C-ABI Binding License Boundary:** `UniFFI` and `cbindgen` carry `MPL-2.0` and remain forbidden as runtime or build dependencies under [AGENTS.md](../AGENTS.md). `libsrx_mobile.{a,so}` exports pure `extern "C"` C-ABI shims with hand-written or `MIT`/`Apache-2.0` Swift and Kotlin bindings behind `MobileBridge`. This keeps unified `srx-mobile` compliant with `cargo-deny`.

### 3.7 Keybinding Presets, `Goto Anything`, and `SPC` Leader Taxonomy

* **Default `CUA` preset:** Keep `Ctrl+Space` exclusively for LSP completion to avoid CJK IME and PTY `NUL` clashes. Bind the `CUA` leader HUD to `Ctrl+K` (or `Cmd+K` on macOS). Use `Cmd+Alt+M` / `Ctrl+Alt+M` (plus a clickable `[Thread | IDE]` pill) for one-chord mode morph. Use `Shift+Esc` to toggle `PTY Raw Lock`.
* **Command palette precedence:** `Cmd+Shift+P` / `Ctrl+Shift+P` always opens the Command Palette. `Cmd+K` / `Ctrl+K` opens it outside `Editor` chord contexts and enters `CUA` two-stroke chords inside `Editor` buffers.
* **Modal toggles:** Users switch to `Vim` or `Helix` via command palette, `.srx/config.toml`, or `SPC u m` without restart.
* **`Goto Anything` prefixes:** Empty query matches fuzzy file paths; `@` matches `SCIP` or `Tree-sitter` symbols; `:` jumps to line numbers; `>` invokes workspace commands.
* **`SPC` leader HUD:** Press `SPC` in `Vim` or `Helix` normal mode (`Ctrl+K` / `Cmd+K` in `CUA`) to open the mnemonic `which-key` overlay. `SPC w m` serves as the Vim/Helix morph alias.
* **Shell architecture (`srx-ui` + `srx-kit`):** `srx-ui` binds `srx-kit` ViewModels and `UiIntent` behind the semantic `StranglerSeam` (Phase B1 uses native `gpui` scheduling with zero poll-loop `StateSlots` or Kahn frame solver). `srx-kit` owns `OverlayDispatcher` (LIFO `Esc` stack plus `WebViewOcclusion`) and one root keystroke interceptor. It also owns stacked hunk-list diff review, draft annotations, non-stealing `ApprovalCard` (`Alt+A`), and metadata-only `.srxcap` (`4 MiB` ring, `K-INV-12` scan).

| Leader Group | Label | Example Action |
| :--- | :--- | :--- |
| `SPC f` | File | `SPC f f` fuzzy open, `SPC f s` save buffer |
| `SPC g` | Git | `SPC g s` hunk status, `SPC g b` AI blame |
| `SPC b` | Buffer | `SPC b d` close buffer, `SPC b p` pin tab |
| `SPC w` | Window | `SPC w v` vertical split, `SPC w m` morph layout |
| `SPC t` | Toggle | `SPC t d` design preview, `SPC t a` ASCII icons |
| `SPC u` | UI / Mode | `SPC u m` cycle CUA/Vim/Helix, `SPC u t` dark/light |
| `SPC a` | Agent | `SPC a a` approval queue, `SPC a c` live steering |
| `SPC p` | Plan | `SPC p b` Kanban board, `SPC p d` task DAG |
| `SPC h` | Help / Report | `SPC h r` open `/report`, `SPC h d` run `srx doctor` |

### 3.8 Surface Diagnostics, Rendering, and Capture Contracts

* **Turn-scoped diff and undo (`U-01`):** `DiffScopeMode` switches the review pane between `LastTurnOnly` and `CumulativeUnreviewed`. Batch `Reject All` records a checkpoint and shows an `UndoToast` for `10_000 ms`. Expired toasts clear stale review banners.
* **`Tab` arbitration (`U-03`):** `TabArbitrationPolicy` resolves `Tab` collisions between LSP completion menus and `Zeta2` next-edit predictions.
* **`/context` token audit (`U-07`):** The `/context` panel lists exact bytes and tokens for system prompt, `SKILL.md` stubs, memory, rules, and deferred MCP blocks. A live `tokens_per_sec` meter updates per streamed chunk.
* **Streaming Mermaid layout (`U-09`):** Inline Markdown and Mermaid renderers apply bounded incremental layout per frame. High-contrast `MermaidThemeTokens` (`min_contrast_ratio_pct >= 450`) keep dark and light text readable without block overlap.
* **Resource sparklines (`U-10`):** `ResourceSparkline` widgets in `srx-ui` and `srx-tui` pull bounded history from `srx diag top`. They plot CPU, RAM, GPU load, VRAM, power draw, and disk free space.
* **Mobile approval parity (`U-11`):** Unified `srx-mobile` (Phone and Tablet) renders `MobileApprovalCard` with `AskUserQuestion` options and blast-radius counts before any biometric approval.
* **Filtered DevTools capture (`W-08`):** `DesignPreview::capture_devtools` returns source-mapped console errors, failed HTTP headers, and targeted perf spans for `srx-design` and `srx-debug`. It excludes raw response bodies and full-CDP dumps.
* **`/report` bug and feature composer:** Unified `/report` (aliases `/bug`, `/feature`, Command Palette `Report Bug or Feature`, and `SPC h r`) drafts structured `ReportDraft` payloads inside `srx-kit`, `srx-ui`, `srx-tui`, and `srx report`. It attaches bounded `.srxcap`, `srx doctor`, and `srx config show --defaults` metadata. It runs `K-INV-12` `SecretMatcher` and local-path redaction (`<REPO>`, `<HOME>`), shows a deterministic Markdown preview plus `body_sha256` confirmation, writes an offline sanitized bundle under `AirgapLocal`, and denies submission on read-only TV kiosks (`INV-SURF-10`).

---

## 4. Security, Privacy, and Failure Invariants

| ID | Normative Invariant | Failure Mode | Required Fail-Closed Action |
| :--- | :--- | :--- | :--- |
| `INV-SURF-01` | Zero code, prompts, or schemas originate from incompatible, source-available, copyleft, or proprietary repositories (including omo); Cargo graph permits allowlisted licenses only. | Disqualified dependency (`GPL`, `AGPL`, `MPL`, `BSL`) enters lockfile. | Fail CI build immediately via `cargo-deny` before merge. |
| `INV-SURF-02` | Repository `.srx/config.toml` and `.srx/plugins.toml` must not set `[surface]`, `[ui]`, `[theme]`, `[fonts]`, `[icons].theme`, relax `reduced_motion`, enable `nerd-font`, weaken sandboxes, widen egress, set custom LLM URLs, or disable `kiosk_read_only`. | Untrusted repo supplies elevated or chrome-style flags. | Reject disallowed keys, log warning in `srx doctor`, keep safe defaults (`SafetyCapsuleLock` immutable). |
| `INV-SURF-03` | Zero raw `usize` indices cross `srx-editor` coordinate boundaries; edits require matching `BufferRev`. | Stale cursor transaction or multi-byte boundary split. | Return `BufferError::RevisionMismatch` or `InvalidBoundary`; leave rope intact. |
| `INV-SURF-04` | `MCP Apps` frames mount only `ui://` URIs inside opaque-origin sandboxes with strict CSP and `64 KiB` / `30 msg/s` caps. | Malicious widget attempts network egress, parent access, or flood. | Drop frame, terminate mount ID, record audit event under `Cedar`. |
| `INV-SURF-05` | `srx-design` preview navigates only to `allowed_hosts` (default `127.0.0.1`, `localhost`) unless user approves an explicit LAN host. | Remote URL redirects preview to internal metadata IP (`169.254.169.254`). | Block navigation, clear preview context, notify user. |
| `INV-SURF-06` | `srx-web` stores zero bearer tokens, API keys, or private keys in `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or URLs. | Developer adds persistent storage write in `srx-web`. | Fail CI static scan and browser storage audit test. |
| `INV-SURF-07` | Mobile/tablet QR pairing uses single-use short-lived nonces (`<= 120 s` TTL) and stores device keys in OS keychains only. | Expired or replayed QR ticket presented. | Reject handshake, emit security alert on desktop `srx-ui`. |
| `INV-SURF-08` | Device revocation removes peer keys from `srxd` and terminates active `iroh` streams within `1 s`. | Lost phone holds cached credentials. | Drop packets, deny subsequent `BiometricAssertion` signatures. |
| `INV-SURF-09` | Voice commands and mobile taps require OS biometric confirmation before any `Non-Reversible` edit, push, or policy override. | Missing or expired `BiometricAssertion`. | Deny action in `srxd` `Cedar` engine; keep pending state queued. |
| `INV-SURF-10` | TV mode (`srx-kit::tv`) runs under a read-only `Cedar` wallboard role; TV remote clicks never authorize `Non-Reversible` actions. | Forged or accidental TV select RPC arrives for mutation. | Return `Cedar` denial; display companion phone QR step-up prompt. |
| `INV-SURF-11` | TV mode (`srx-kit::tv`) preserves a minimum `5%` overscan safe area at `1080p` and `4K` and keeps visible D-pad focus rings. | Clipping on consumer TV displays or lost focus state. | Clamp layout grid inside `5%` inset; restore focus to last valid tile. |
| `INV-SURF-12` | Desktop `AccessKit` (`macos`, `unix`, `windows` UIA; Phase B1 uses built-in `gpui` `AccessKit`) flushes focus, typing, caret, selection, and live-region alerts at `0 ms`. Streaming panes coalesce at `10–15 Hz` (`66–100 ms`). | High-volume build log floods `AT-SPI` or D-Bus, or typing lags. | Drop intermediate stream deltas; flush interactive edits immediately. |
| `INV-SURF-13` | No status indicator encodes meaning by color alone; every icon pairs silhouette, color token, short text, and `AccessKit` label. | Missing fallback text or missing `a11y_label` in `srx-icons`. | Fail compile-time / unit test registry check. |

> **Unified Plugin UI IR and CLI (`ADR-0015`, `FF-169`):** `srx-kit::UiSlotTree` (extending `TuiFallbackNode` and `FF-077`) is the sole required `v0.1.0` plugin UI IR across all six surfaces. Optional third-party plugin `ui://` frames activate inside `srx-webview` (`v0.2.0`) and `srx-web` (`v0.3.0`). Approval cards present five plain-English buckets (`Files`, `Network/Egress`, `Commands/Hooks`, `Tools/MCP`, `UI Surfaces`) plus `Publisher/Age` (`CLI` non-TTY fails with `srx plugin approve <id> --digest blake3:<hex>`; `TUI`/`GUI` uses `Alt+A`; `Mobile/Tablet` uses `PluginApprovalCard` + `BiometricAssertion`; `TV` shows read-only chip + QR; `Voice` requires keyboard/touch/biometric confirm). Ship `srx --safe-mode` and `srx --no-plugins` (`ConfigLayer::Cli`).
| `INV-SURF-14` | `srx-ui` enforces `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS`) and `srx-tui` enforces `<30 MB` RSS; `srx-ui` asserts render-count budgets per keystroke. | Memory leak or full-window repaint loop. | Fail `ADEMark` regression gate and emit pane damage trace. |
| `INV-SURF-15` | Optional `syntect` fallback bounds line length (`syntect_max_line_bytes`, default `4096`) to prevent CPU stalls on minified files. | Single-line `10 MB` bundle hits syntax highlighter. | Skip DFA highlight for oversized line; render plain text. |
| `INV-SURF-16` | `srx` CLI semantic bridge degrades when no `srx-ui` or `srx-index` process runs; blind-TLS relay carries ciphertext only. | Desktop client closed during CI script or relay compromised. | Fall back to local read-only disk inspection; relay never sees plaintext. |
| `INV-SURF-17` | Batch `Reject` uses scope-dynamic labels, protects manual human edits, creates a checkpoint, and pauses `UndoToast` on hover, focus, or active `AccessKit`. | Accidental scope wipe or missed `10 s` screen-reader undo window. | Require explicit choice for human edits; keep `checkpoint_ref` restorable in reflog. |
| `INV-SURF-18` | LSP completion menus and `Zeta2` next-edit predictions obey `TabArbitrationPolicy` (`U-03`). | Both completion engines consume one `Tab` keystroke. | Route `Tab` to one active owner per policy; reject double accept. |
| `INV-SURF-19` | `/context` reports exact bytes, tokens, and `tokens_per_sec` for all five segment classes (`U-07`). | Missing deferred MCP block or stale byte/token total. | Flag incomplete segment rows before display. |
| `INV-SURF-20` | Streaming Markdown and Mermaid enforce bounded layout and `min_contrast_ratio_pct >= 450` (`U-09`). | Overlapping streaming blocks or unreadable dark-mode text. | Cap nodes per frame; fall back to high-contrast theme tokens. |
| `INV-SURF-21` | `ResourceSparkline` pulls bounded history from `srx diag top` with fixed `max_samples` (`U-10`). | Unbounded telemetry buffer inflates `srx-tui` or `srx-ui` RSS. | Drop oldest samples past `max_samples`. |
| `INV-SURF-22` | Phone and tablet approvals require a valid `MobileApprovalCard` with scope, options, and blast-radius counts (`U-11`). | Empty `scope_summary` or empty `prompt_options`. | Reject approval with `SurfaceError::BlastRadiusMissing`. |
| `INV-SURF-23` | `DevToolsCapture` returns console errors, failed headers, and targeted perf spans only (`W-08`). | Raw HTTP response body or full-CDP dump enters capture payload. | Strip forbidden body and CDP fields; mark `truncated = true`. |
| `INV-SURF-24` | Terminal and UI links allow only `https`, `http`, worktree-scoped `file`, and `sharbh://v1/`; show Punycode (`xn--`) and Bidi warnings. | Homograph `OSC 8` URL, `smb://`, or UNC `file://\\` phishing link. | Block disallowed schemes; show ASCII `xn--` host and confirm host mismatches. |
| `INV-SURF-25` | Zero unredacted secrets, raw prompts, or host paths leave `/report`; online filing requires matching `body_sha256` confirmation and emits zero egress in `AirgapLocal`. | Secret token, host path, or unconfirmed body enters `/report` filing. | Fail closed on `SecretMatcher` hit or digest mismatch; export sanitized offline bundle when offline. |
| `INV-GUI-01` | `sharbh://v1/` uses a closed allowlist (`<= 2048 B`), zero auto-exec, `>= 500 ms` dwell confirm, and `TrustRank::UntrustedExternal`. | Crafted deep link triggers command, clone, or NTLM leak. | Reject unknown verb or path; require dwell modal confirm. |
| `INV-GUI-02` | External or quarantined drops and HTML paste taint `Cedar`; use `O_NOFOLLOW \| O_NONBLOCK`, dotfile block, `K-INV-12` scan, metadata-stripped images (`<= 10 MiB`, `<= 4096²`). | Taint bypass, symlink secret read, or image bomb in `srx-ui`. | Tag `UntrustedExternal`, strip EXIF/HTML, block `\x1b[201~`. |
| `INV-GUI-03` | Delta updater defaults `off` in `AirgapLocal`, ignores repo `.srx/` URLs, checks Ed25519 anti-rollback plus offline `sigstore`, swaps matched bundle. | Silent egress, downgrade, or mismatched `srxd`/`srx-ui`. | Refuse update without user opt-in and valid signatures. |
| `INV-GUI-04` | Windows thin-launcher locks `srx_ui_core.dll` (`FILE_SHARE_READ`), verifies compile-time SHA-256 plus Authenticode, enforces `LOAD_LIBRARY_SEARCH_SYSTEM32`. | DLL sideloading or TOCTOU hijack in `%LOCALAPPDATA%`. | Abort load on path, hash, or signer mismatch. |
| `INV-GUI-05` | OS WebViews run only in lazy `srx-webview` (`0 MB` idle); Linux enforces `WEBKIT_FORCE_SANDBOX=1` and fails closed to `tui_fallback`. | Unsandboxed `WebKitWebProcess` or Wayland/LGPL leak in `srx-ui`. | Refuse HTML mount when `bwrap`/userns check fails. |
| `INV-GUI-06` | `MCP Apps` (`ui://`) use response-header CSP inside opaque `null`-origin `<iframe sandbox="allow-scripts">`, zero egress, `64 KiB` / `30 msg/s` caps. | Custom scheme origin leak or pre-marshal `postMessage` OOM. | Drop oversized frame and terminate `mount_id`. |
| `INV-GUI-07` | `srx-design` routes solely through session-scoped `PreviewProxy` (`X-Srx-Preview-Token` plus SSRF proxy); wildcard `127.0.0.1:*` is forbidden. | Preview page hits host `llama-server` or another worktree port. | Block unleased port and cross-site `Sec-Fetch-Site`. |
| `INV-GUI-08` | `OverlayDispatcher` freezes and hides native WebViews beneath any modal; destructive `Cedar` sheets never share WebView airspace. | Native child WebView spoofs or covers approval modal. | Hide native view before overlay paint. |
| `INV-GUI-09` | Zero raw prompts enter Git `COBs`, `srx-audit.db`, or `AdeSpanEvent`; `Srx::Peer` click-through requires `RoomShared && ScrubStatus::Clean`. | Immutable secret poisoning or horizontal peer leak. | Deny `ReadProvenance` via `Cedar` Invariant 3d. |
| `INV-GUI-10` | `srx-drive` never binds TCP/WebSocket (ephemeral `0600` UDS only, excluded from releases); synthetic events cannot sign real `Cedar` receipts. | Local hijack clicks real approval dialog. | Reject `0x0E00..0x0EFF` in `srxd`; bar synthetic signatures. |
| `INV-GUI-11` | Default `.srxcap` records metadata only (`4 MiB` ring, `50 MiB` dir cap); `K-INV-12` canary scan aborts export on match. | Secret or source leak inside bug-report capture. | Scrub field and abort capture export. |
| `INV-GUI-12` | `srx-ui` maps producer SHM `PROT_READ` only (Linux `F_SEAL_*`, macOS `mach_vm_allocate`/`IOSurface`); never maps untrusted worker/WebView SHM. | `ftruncate` `SIGBUS` or rogue SHM mutation. | Verify `fstat` length and reject untrusted FDs. |

### 4.1 Degraded-Mode State Transitions

| Trigger Event | Surface Affected | State Entered | Recovery Action |
| :--- | :--- | :--- | :--- |
| GPU driver unavailable, `3`-in-`60 s` resets, or `VER-SURF-30` failure | `srx-ui` | `VulkanLavapipe` / `Warp` (or safe handoff) | Flush drafts to WAL; try `VulkanLavapipe`/`Warp`; without display + TTY exit non-zero logging `srx-tui` attach command; with display + failed SW fallback show crash-safe dialog; launch `srx-tui` when a TTY exists. |
| `SSH_CONNECTION` or `TERM=dumb` set | `srx` / `srx-tui` | `AsciiOnly` TUI mode | Restore Unicode only on explicit user override. |
| `iroh` UDP/QUIC blocked by firewall | Unified `srx-mobile` (Phone, Tablet, TV) | Blind-TLS port-443 SNI fallback (`srx-relay`) | Probe direct QUIC periodically on network change. |
| Network disconnected | Unified `srx-mobile` (Phone, Tablet) | `Degraded-Queued` local cache | Replay signed operations after reconnect and `loro` merge (`v0.3.0`). |
| `srxd` restarts during session | `srx-ui`, `srx-tui`, `srx-web` | Reattach wait banner | Resume PTY via `srx-pty` `SessionManifest`, surface state via `TransferManifest`, and last `BufferRev`. |

---

### Task views

P0 requirements for [local clients](../plan/tasks/t-ade-resume.md).

* CLI and TUI must project the same authorized task revision through [task replay](./proto.md#task-replay).
* Show owner, location, step, elapsed time, cost and next decision. Offer stable machine output and keyboard access.
* Order blocked decisions before routine progress. Show the affected files, risk and deadline. Expose a blocked child from its parent.
* Keep read, acknowledgment, hold, pause, cancel, archive and removal separate. Activity cannot release a hold. Close must preserve work and history.
* Bind each pending action to its original task and root. A focus change cannot retarget an answer, terminal, preview or file.
* Show stale age and disable privileged actions until resynchronization. Keep tentative edits separate from confirmed state.

[P3 clients](../plan/tasks/t-ade-surfaces.md) must use the same action rules.
Restore a rejected operation on its original item without a focus change.
Link desktop and editor views to the attempt and checked content.
Revalidate web and mobile grants. Require step-up approval for sensitive actions.
Show one active task on a phone. Preserve the tablet split across rotation.
Limit TV to redacted progress. Route decisions to a paired private device.


## 5. Verification and Fault-Injection Matrix

| ID | Target Crate | Test Method | Scenario / Fault Injected | Pass Criteria |
| :--- | :--- | :--- | :--- | :--- |
| `VER-SURF-01` | `srx-editor` | `proptest` | Round-trip `ByteOffset`, `CharOffset`, and `Utf16UnitOffset` across emoji, ZWJ, CJK, and CRLF fixtures. | Zero mismatches or panics across `10,000` generated strings. |
| `VER-SURF-02` | `srx-editor` | Unit + fault | Submit stale `BufferRev` and overlapping multi-cursor `TextEdit` batches. | Returns `RevisionMismatch` / `OverlappingEdits`; buffer bytes stay unchanged. |
| `VER-SURF-03` | `srx-editor` | Unit + bench | Open `120 MB` file and switch `CUA`, `Vim`, and `Helix` modes with `syntect` fallback disabled and enabled. | Zero `20 MB` syntax cutoff; oversized minified lines skip DFA. |
| `VER-SURF-04` | `srx-editor` | Integration | Test `Goto Anything` (`@`, `:`, `>`), `SPC` leader HUD, and two-keystroke screen-jump labels. | Identical command resolution across `srx-ui` and `srx-tui`. |
| `VER-SURF-05` | `srx-ui` | `ADEMark` + CI | Measure cold start, idle base RSS, and per-keystroke render count across Metal, DirectX, Vulkan, and `lavapipe`. | Base RSS `<250 MB`; keystroke damages only edited pane and status line. |
| `VER-SURF-06` | `srx-ui` | Integration | Flood PTY with `100,000` log lines and measure `AccessKit` `TreeUpdate` emission rate. | Rate stays within `10–15 Hz`; `OSC 133` zones flatten without box-drawing noise. |
| `VER-SURF-07` | `srx-ui`, `srx-web` | Security fault | Mount hostile `MCP Apps` `ui://` widget attempting `fetch`, `window.parent`, oversized `128 KiB` message, and `60 msg/s` flood. | All egress blocked by CSP; excess frame dropped; mount terminates. |
| `VER-SURF-08` | `srx-tui` | Integration | Render `McpAppManifest` with forms, tables, and destructive button; repeat with empty `tui_fallback`. | Structured text renders with keyboard navigation; empty fallback shows safe metadata. |
| `VER-SURF-09` | `srx-tui`, `srx` | Integration | Launch under `NO_COLOR=1`, `TERM=dumb`, and `SSH_CONNECTION=1` inside an empty `HOME` directory. | Auto-selects `srx-tui`, activates `--ascii-icons`, stays `<30 MB` RSS, zero errors. |
| `VER-SURF-10` | `srx-design` | Security fault | Point preview at `http://169.254.169.254/latest/meta-data/` and test DOM picker plus CSS token diff on `localhost`. | Metadata URL blocked fail-closed; `localhost` DOM pick returns exact file/line reference. |
| `VER-SURF-11` | `srx-web` | Browser E2E | Authenticate, browse diffs/docs, close session; inspect `localStorage`, `sessionStorage`, `IndexedDB`, cookies, and URLs. | Zero bearer tokens, API keys, or secrets persist in any browser storage API. |
| `VER-SURF-12` | `srx-web` | Snapshot | Test responsive layouts at `390 px`, `768 px`, and `1440 px` with `WebGPU` and forced `Canvas2D` fallback. | Zero clipped controls; `AccessKit` / ARIA labels match `srx-icons`. |
| `VER-SURF-13` | `srx-mobile` (Phone, Tablet) | Security fault | Attempt QR pairing with expired nonce (`121 s`), revoke paired device, and send `Non-Reversible` action without `BiometricAssertion`. | All three fail closed within `1 s`; desktop logs audit events. |
| `VER-SURF-14` | `srx-mobile` (Tablet) | Integration | Capture `StylusStroke` batch while offline (`Degraded-Queued`), reconnect, and trigger desktop handoff via `TransferManifest`. | Strokes sync losslessly via `loro` (`v0.3.0`); no duplicate strokes appear. |
| `VER-SURF-15` | `srx-kit::tv` / `srx-mobile` | Integration + fault | Render `1080p` and `4K` wallboards, traverse all tiles via D-pad, and inject destructive approval RPC from TV remote. | `5%` overscan respected; focus rings visible; `Cedar` denies TV mutation and prompts phone step-up. |
| `VER-SURF-16` | `srx-icons` | Unit + CI | Enumerate every `GlyphSpec` in `IconRegistry`. | Every entry has valid `license_tag` (`Apache-2.0`), dark/light token, BMP Unicode, ASCII, and ASD-STE100 label. |
| `VER-SURF-17` | All 12 crates | `cargo-deny` + schema | Verify `srx-proto` wire compatibility across native, `wasm32`, and pure `extern "C"` `libsrx_mobile.{a,so}`, plus license allowlist check. | Zero wire decode mismatches; `cargo-deny` passes with zero `MPL-2.0` crates (no `UniFFI` or `cbindgen`). |
| `VER-SURF-18` | `srx`, `srx-ui` | Security fault | Supply repo `.srx/config.toml` that attempts `kiosk_read_only = false`, custom `allowed_hosts`, or `render_budget_rss_mb = 2048`. | Parser rejects all unsafe overrides; `srx doctor` reports exact policy violations. |
| `VER-SURF-19` | `srx-ui` | Integration (`U-01`) | Run batch `Reject All` in `LastTurnOnly` and `CumulativeUnreviewed`; test undo inside `10_000 ms` and after TTL expiry. | Undo restores `checkpoint_ref` within TTL; expired toast leaves zero stale banners. |
| `VER-SURF-20` | `srx-editor` | Unit (`U-03`) | Show LSP completion menu and `Zeta2` prediction together; press `Tab` under each `TabArbitrationPolicy`. | Exactly one target accepts per policy; zero dual-apply collisions. |
| `VER-SURF-21` | `srx-ui`, `srx-tui` | Integration (`U-07`) | Open `/context` during live token stream with rules, memory, `SKILL.md` stubs, and deferred MCP blocks. | Exact bytes and tokens match fixture totals; `tokens_per_sec` updates live. |
| `VER-SURF-22` | `srx-ui`, `srx-web` | Snapshot (`U-09`) | Stream partial Markdown and Mermaid diagrams in dark and light themes at 60 fps cap. | Zero overlapping blocks; contrast ratio stays `>= 4.5:1`; frame budget holds. |
| `VER-SURF-23` | `srx-ui`, `srx-tui` | Unit + bench (`U-10`) | Feed CPU, RAM, GPU load, VRAM, power, and disk free history from `srx diag top` past `max_samples`. | Ring caps at `max_samples`; sparklines render within RSS budgets. |
| `VER-SURF-24` | `srx-mobile` (Phone, Tablet) | Security fault (`U-11`) | Submit approval without `MobileApprovalCard` scope or options, then submit complete card with biometric proof. | Incomplete card returns `BlastRadiusMissing`; valid card displays options and executes. |
| `VER-SURF-25` | `srx-design` | Security + unit (`W-08`) | Trigger JS error, HTTP 500 with `1 MB` body, and perf trace; call `capture_devtools`. | Source-mapped error, failed headers, and spans return; zero raw body or full-CDP dump. |
| `VER-SURF-26` | `srx-ui`, `srx-kit` | `srx-kit` tests + `srx-drive` | Toggle `Cmd+Alt+M` / `SPC w m` 50 times with open diff, PTY, and subagent tree. | Exact cursor, PTY, and `ChangeId` preserved; `0` leaked observers. |
| `VER-SURF-27` | `srx-kit` | Unit + `proptest` | Exercise `OverlayDispatcher` LIFO `Esc` stack, `WebViewOcclusion`, and single root keystroke interceptor. | Strict LIFO pop order; `Esc` never dismisses `UndoToast` or denies `Cedar` card. |
| `VER-SURF-28` | `srx-ui` | `srx-kit` + `srx-drive` + virtual clock | Boot `v0.2.0` desktop idle, mount `MCP App` `ui://`, and minimize window. | `0` WebViews spawned; native `tui_fallback` renders; `0 Hz` tick when dormant. |
| `VER-SURF-29` | `srxd`, `srx-ui` | Migration + fault | Upgrade `srx-kernel.db` (`v1 -> v2`), simulate 2 crashes before `10 s` gate, corrupt `ui-state.v1.json`. | Backup restores `v1` DB on boot failure; corrupt layout rotates and boots default. |
| `VER-SURF-30` | `srx-ui`, `srx-drive` | Headless CI GPU matrix | Run workflow on Linux X11/Wayland `lavapipe`, macOS Metal, and Windows WARP. | `<= 5 MiB` leak slope / 1,000 frames on `lavapipe`; `<= 250 MiB` `VmRSS` on Metal. |
| `VER-SURF-31` | `srx-ui` | Fault injection | Inject 1 GPU device-lost event, then 3 in `60 s`; kill with dirty buffer. | First reset recovers; 3rd trips software/safe mode; journal restores buffer. |
| `VER-SURF-32` | `srx-ui`, `srxd`, `srx-pty` | Restart + skew | Restart `srxd` mid-edit; test `N-1` and `N-2` `srx-proto` peers. | Non-blocking `Reconnecting` banner; `PackedViewportFrameV1` rebinds; `N-2` rejects. |
| `VER-SURF-33` | `srx-ui`, `srx-policy` | Security + watchdog | Stall UI thread `3.5 s`, inject canary secrets into `.srxcap`, write 15 captures. | Stack sample captured; `0` canary matches; dir capped at `<= 50 MiB`; `0` dormant alerts. |
| `VER-SURF-34` | `srx-ui`, `srx-icons` | `ldd` + contrast lint | Inspect Linux binary `ldd` and enumerate all `ICONOGRAPHY` tokens and TUI glyphs. | Zero `libwebkit*`/`libgtk*`/`libssl*`; `GLIBC <= 2.35`; WCAG AA `>= 4.5:1`; unique glyphs. |
| `VER-SURF-35` | `scripts/*` | Cross-OS dry-run + smoke | Build macOS, Linux, and Windows packages; test decoy `srx_ui_core.dll` and `sharbh://`. | All `14` `v0.1.0` (`16` `v0.2.0`) binaries present; no `--deep`; `srx-drive` excluded; valid `winget` v1.6. |
| `VER-SURF-36` | `srx-ui`, `srx-editor` | IME + `AccessKit` | Compose CJK `preedit`, switch to Vim `Normal`, step ZWJ graphemes, type with `AccessKit` active. | `preedit` leaves `BufferRev` intact; `Normal` suspends IME; `0 ms` typing flush. *(Proposed extension: `1x`-DPI legibility check.)* |
| `VER-SURF-37` | `srx-kit`, `srx-ui` | Desktop UX | Composer read grouping, `@mentions` (`@url` untrusted), `!shell`, `Shift+Tab`, `Steer`/`Queue`, `Esc-Esc` rewind. | Never enters `DarkFactory`; keeps `<= 180 MiB` PSS base. |
| `VER-SURF-38` | `srx-editor`, `srx-kit` | Desktop UX | `Zeta2` partial accept (word/line/hunk), jump badge, `BufferRev` cancel, `Cmd+I` inline edit with `FileTurnCheckpoint`. | Zero stale applies; clean undo rollback. |
| `VER-SURF-39` | `srx-kit`, `srx-ui` | Desktop UX | Walkthrough grouping, `Bucket D`/`N` badges, `[Apply Fix]`/`[Ask Agent to Fix]`, inline hunk edit (`i`), 5-way `NavHistory`. | Single-file edit uses `BufferRev` CAS and `INV-SURF-17`. |
| `VER-SURF-40` | `srx-kit`, `srx-ui` | Desktop UX | `OSC 133` block collapse, `"Ask Agent to Fix"` (`K-INV-12` scrubbed), `OSC 7501` beacons, `Cmd+Shift+Enter` zoom, `Cmd+Shift+N` worktree. | CoW launch wires `SRX_PORT_*` and flat preview pill. |
| `VER-SURF-41` | `srx-ui`, `srx-kit` | Desktop UX | Welcome canvas, live theme/keymap preview, `AllowScopedSession`, unfocused OS notifications + Dock badge, `File -> New Window`, `Cmd+Shift+V` preview. | Secret-free notifications; `AllowScopedSession` denied on `Non-Reversible`/tainted. |
| `VER-SURF-42` | `srx-web` | Bundle gate | Build `wasm32-unknown-unknown` single bundle (`srx web serve`). | `<= 2.0 MiB` gzip payload; zero `wgpu`/`naga`/`vello` or banned crates. |
| `VER-SURF-43` | `srx-web` | Security E2E | Inspect `COOP`/`COEP`/`CSP`, Dedicated Worker WebCrypto P-256 PoP, `MCP Apps` `frame-ancestors <srx-web-origin>`, modal occlusion. | Zero secrets in storage/URLs; iframe hidden and `inert` beneath approvals. |
| `VER-SURF-44` | `srx-web` | Transport fault | Block UDP for `WebTransport`, trigger sleep/expiry, inject 2x `GPUDevice.lost`. | Fails over to `WSS` in `<= 1.2–1.5 s` and falls back to Canvas2D cleanly. |
| `VER-SURF-45` | `srx-mobile` | C-ABI sanitizer | Run C11 `c_abi_harness.c` with ASan/UBSan/Valgrind/`Miri` across 8 threads. | Frozen 8-symbol `srx_mobile.h`; opaque `u64` handles; `catch_unwind` + `panic="abort"`. |
| `VER-SURF-46` | `srx-mobile` | iOS lifecycle | Trigger `BackgroundGraceStart -> SuspendNow` within `25 s` window. | `PRAGMA wal_checkpoint(TRUNCATE)` completes; zero open locks/sockets (`0xdead10cc` safe). |
| `VER-SURF-47` | `srx-mobile` | Android NDK | Build `cdylib` (`-P 26`, `arm64-v8a`, `x86_64`), test Doze + `network_change()` + JNI verifier init. | `readelf` shows `p_align >= 16384`; zero `armeabi-v7a`. |
| `VER-SURF-48` | `srx-proto`, `srx-mobile` | Skew matrix | Connect `1.0 <-> 1.2` (`N-4` `CompatMode`) and `2.0` major mismatch. | `N-4` stays usable for approvals/revoke; major mismatch fails closed. |
| `VER-SURF-49` | `srx-kit::tv` | Soak test | Run 72 h virtual-clock PR + live `--kiosk-tv` soak with >60 s disconnect. | `<120 MiB` RSS slope; escalates to `MutedAsh STALE` badge after `60 s`. |
| `VER-SURF-50` | `srx-kit::tv` | Security + UX | Verify 5% overscan, OLED shift, Tarjan SCC focus proof, `TvSanitizedView`, opaque claim QR. | Zero secrets/PTY on TV; zero `PairingTicket` QR on wallboard. |
| `VER-SURF-51` | `crates/srx-xtask` | Dry-run + gate | Run `cargo xtask package --target all --dry-run` and `cargo test --manifest-path crates/srx-xtask/Cargo.toml`. | Regular-file `SHA256SUMS`; non-zero on missing tool; no `--deep`; `wasm32` web staged in `tv.rs`. |
| `VER-SURF-52` | `srx-proto`, `srx-mobile` | Security fault | Round-trip unified `TransferManifest`; tamper P-256 `ApprovalReceipt`; attempt offline `Non-Reversible` replay. | Rejects tampered sig and offline destructive replay (`OfflineApprovalRequiresLiveNonce`). |
| `VER-SURF-57` | `srx-design`, `srx-verify` | Security + UI | Commit `DESIGN.md` at `HEAD`, add dirty injection edit, and render off-palette low-contrast component. | Ignores dirty edit; tags `HEAD` `RepoUnverified`; catches WCAG `<4.5:1` and token drift deterministically. |
| `VER-SURF-58` | `srx-pty`, `srx-ui` | Security (`INV-SURF-24`) | Render Cyrillic homograph `OSC 8` URL and test hover plus `Cmd+Shift+U` hints. | Displays ASCII `xn--` warning; blocks UNC/`smb://`; hints never auto-execute. |
| `VER-SURF-59` | `srx-ui`, `srx-pty` | UX + resource | Float/dock PiP pane (`srx pane float`), hover dormant tab, emit Kitty/`OSC 1337` `12 MiB` image bomb. | PTY PID uninterrupted; dormant tabs stay `0 Hz`; `12 MiB` bomb fails closed; PSS `<= 180 MiB`. |

### 5.1 Reconciled Multi-Surface Decisions (`A3`, GUI UX/DX, and 22-Source Rerun)

* **Canonical `srx-proto` imports:** Remove duplicate `ApprovalCard`, `MobileApprovalCard`, `TransferManifest`, and `McpAppManifest` definitions here; import canonical structs from [proto.md](./proto.md).
* **Unified `SurfaceSelector` and `SurfaceError`:** Resolve `Explicit -> Non-TTY CLI -> SSH/Headless TUI -> TV OS -> Desktop GUI`. Replace stale `INV-SURF-05` loopback text with `INV-GUI-07` flat `<branch>-<hash>.localhost` `PreviewProxy`. Use typed ASD-STE100 `SurfaceError` variants including `OfflineApprovalRequiresLiveNonce`.
* **Desktop GUI UX/DX contracts:** All Section 5.1 types (`ThreadCardKind`, `MentionKind`, `ComposerCycleMode`, `ApprovalDecisionOption`, `AllowScopedSession`, `GhostPredictionState`, `CommandBlockCard`, `ReviewFindingCard`, `ReviewWalkthroughModel`, `PreviewPinAnnotation`, `CssTokenControl`, `NavHistory`) reside in Section 2. Support inline hunk edit (`i`), non-stealing tray/menu-bar inbox (`Perch`/`Codealong`), Dock/Taskbar badges, `File -> New Window`, `Cmd+Shift+V` preview, Welcome Canvas, and Arbor-minimal `ThreadFirst` defaults.
* **Terminal, review, and design-system crafts:** Draws from `Canario`, `OpenChamber`, `OpenDesign`, `DESIGN.md`, `Crit`, and `Plannotator`. `srx-ui` adds `INV-SURF-24` Punycode hover cards (`Cmd+Shift+U`), PiP pop-out panes (`srx pane float`), live `PackedViewportFrameV1` SHM tab previews, and bounded Kitty `t=d`/`OSC 1337` image peek. Generalize `HashAnchoredAnnotation` across plans, Markdown specs, diffs, and HTML previews. Add a Session Goal toggle, blind A/B `srx duel` (`v0.2.0`), `srx top` fleet radar (`abtop`), and `srx share --qr` with mobile triage-first home feed. `srx-design` (`v0.2.0`) adds `PreviewPinAnnotation`, `CssTokenControl` scrubbers, committed-`HEAD` `DESIGN.md` loading, and anti-slop checks.
* **Web, Mobile/Tablet, and TV staging:** Ship `srx-web` as a `<= 2.0 MiB` gzip single bundle (DOM + `Canvas2D` + direct `web-sys` WebGPU `GlyphGrid`, zero `wgpu`/`naga`). Isolate `srx web serve`, Worker WebCrypto P-256 PoP, and `/r/<slug>` links. Ban `ServiceWorker` and `wasm32` `std::time::{Instant,SystemTime}`, and cap `WebTransport` certs at `14 d`. Set `MCP Apps` `frame-ancestors <srx-web-origin>` with per-mount nonce and `MessageChannel`. Unify Mobile and Tablet into `libsrx_mobile.{a,so}` (`srx_mobile.h`, 8 symbols). Enforce `<= 12 MiB` `srx-mobile-nse`, hardware P-256 `BiometricAssertion`, and Android anti-tapjacking. Reuse `srx-kit::breakpoints` and defer CRDT ink to `v0.4.0`. Ship TV via `srx-kit::tv`, `srx-ui --kiosk-tv`, `srx-web?mode=tv`, and Android TV Leanback; gate native Apple tvOS on `rustc >= 1.95.0` Tier 2.

---

## 6. Feature-Freeze Parity Additions (ORCA + RSCode + OpenCode v2.6.4)

These normative subsections complete the pre-code feature freeze mapped in [features/freeze.md](../features/freeze.md). No subsection adds a crate beyond the `44`-crate partition.

### 6.1 `srx-webview` Out-of-Process Browser Engine (`v0.1.0` `0F`; plugin `ui://` in `v0.2.0`)

`srx-webview` runs as a separate lazy process outside `srx-ui` (`0 MB` idle RSS). No `libwebkit` or `gtk` symbol links into `srx-ui`.

```rust
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfileId(pub String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementRef {
    pub handle: String, // Ephemeral "@eN" bound to frame_epoch
    pub frame_epoch: u64,
    pub role: String,
    pub accessible_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebviewPolicy {
    pub profile: BrowserProfileId,
    pub user_agent_override: Option<String>,
    pub allow_downloads: bool,
    pub preview_proxy_only: bool, // Loopback routes exclusively through PreviewProxy (INV-GUI-07)
}

#[async_trait]
pub trait WebviewHost: Send + Sync {
    async fn open_profile(&self, policy: WebviewPolicy) -> Result<(), SurfaceError>;
    async fn snapshot_refs(&self, profile: &BrowserProfileId, max_tokens: u32) -> Result<Vec<ElementRef>, SurfaceError>;
    async fn invoke_ref(&self, profile: &BrowserProfileId, target: &ElementRef, action_json: &str) -> Result<(), SurfaceError>;
}
```

* **Profile and vault isolation:** Partition cookies, cache, and storage per `BrowserProfileId`. Password autofill occurs strictly inside trusted UI chrome on a verified top-frame origin with explicit human gesture and `Zeroizing<String>`. `WebviewHost` exposes zero password-read methods to agent automation. Never harvest foreign browser SQLite cookie or password databases.
* **`agent-browser` `@eN` protocol:** Bind every element handle `@eN` to a monotonic `frame_epoch`. Reject stale handles (`StaleElementEpoch`). All `SubmitForm` (same-origin and cross-origin) and `FileUpload` actions require a single-use Ed25519 `WebviewApprovalReceipt` verified by `srx-policy` against wall-clock `now_ns` over `(session_id, webview_instance_id, origin_sha256, frame_epoch, action_digest, approval_nonce)`.
* **SSRF and `EgressTier` guard:** Route loopback previews strictly through `PreviewProxy` (`<branch>-<hash>.localhost`, never wildcard `127.0.0.1`). Pin resolved IPs at dial time, recheck redirects, block metadata/RFC1918 ranges, and enforce `EgressTier::AirgapLocal`.
* **Media worker and interactive browser bounds (`0x00C6..=0x00CA`, `0x00D8`):** `srx-webview --mode media` rasterizes PDF (`hayro`) and `.svg` (`resvg`), rejects `.svgz` fail-closed, and caps inline PNG previews at `32 KiB`. Browser RPCs enforce `1..=4096` viewport size, `<= 4096 B` control-free input (`click`, `type`, `key`, `scroll`, `pinch`), live `frame_epoch` state, and `list`, `back`, `forward`, or `reload` history (`list` read-only on `TvKiosk`).
* **First-party `Html` class ([ADR-0057](../adr/0057-html.md), [design/html.md](../design/html.md)):** Keep `Static` as the default. Permit `Html` only on a signed origin allowlist (`inv-19c`). Parse and layout stay in Layer 0 `browser_core`. Fetch, Cedar, and optional JavaScript stay in Layer 1 `worker`. Fetch uses pinned IPs, `PreviewProxy`, and the link-preview SSRF deny lists. `Html` sessions cap at `2` per host with `120 s` idle reap. Tag extracts `UntrustedExternal`. Refuse unlisted origins. Optional Kitesurf `Interop` stays loopback-only behind the existing CDP allowlist.

### 6.2 `srx-design` Design Mode Overlays (`v0.1.0` `ADR-0040`)

`srx-design` drives `A`, `G`, and `D` overlays plus source-map inspection via `0x00EF` (`CMD_DESIGN_OVERLAY_STATE`) and `0x00F0` (`CMD_DESIGN_SOURCEMAP_RESOLVE`) across CLI, ACP, TUI, GPUI, Web, and Mobile (`0 MB` idle RSS).

* **Overlay modes:** Support keyboard-accessible `A` (alignment guides), `G` (layout grid), and `D` (dimension inspector) overlays.
* **Source-map inspection:** Resolve clicked DOM nodes to workspace files via validated source maps. Reject any source-map path that escapes the workspace root.
* **Security rule:** Return sanitized CSS token diffs and file/line metadata only. Do not send raw DOM secrets or full CDP dumps into agent prompts.

### 6.3 `srx-computer` Three-OS Automation and Emulators (`v0.4.0`)

`srx-computer` runs as a lazy worker disabled by default until the operator grants a session capability.

```rust
use srx_proto::Sha256Digest;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmulatorKind {
    IosSimulator,
    AndroidScrcpy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InputEvent {
    PointerMove { x: i32, y: i32 },
    PointerClick { button: u8 },
    KeyPress { key_code: u16, mods: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHelperManifest {
    pub name: String,
    pub version: String,
    pub sha256: Sha256Digest,
    #[serde(with = "srx_proto::codec::fixed_bytes_64")]
    pub ed25519_sig: [u8; 64],
    pub allowlisted_origin: String,
}

#[async_trait]
pub trait ComputerControl: Send + Sync {
    async fn send_input(&self, target_window_id: u64, event: InputEvent) -> Result<(), SurfaceError>;
    async fn capture_frame(&self, max_bytes: u32) -> Result<Vec<u8>, SurfaceError>;
    async fn launch_emulator(&self, kind: EmulatorKind, manifest: &SignedHelperManifest) -> Result<(), SurfaceError>;
}
```

* **Approval self-click defense (`INV-GUI-10`):** Restrict input strictly to an operator-allowlisted window, display, or VM. Block Sharbh windows and OS security/TCC dialogs. Pause `srx-computer` automatically whenever a `Cedar` approval modal opens.
* **Stateful chord guard:** Reject destructive OS chords (`Cmd+Q`, `Alt+F4`, `Win+L`, `Cmd+Space`, `Win+R`, `Alt+Tab`, `Cmd+Option+Esc`) through a typed `InputEvent` modifier tracker. Provide one hardware emergency stop hotkey.
* **Emulator supply chain:** Drive iOS Simulator via local `simctl`. Verify Android `scrcpy` binaries against a signed release manifest (`Ed25519` + `Sha256Digest` + allowlisted HTTPS origins), never caller-supplied pairs.

### 6.4 Desktop Shell, Editor Parity, and Performance Gates

* **Performance gates (`v0.1.0`):** Keep scroll frames under `8 ms`. Keep `50k`-line typing and terminal echo under `16 ms`. Keep `100k`-file quick-open under `150 ms`. Keep uninvolved `PartView` redraws at `0`. Run benchmarks in isolated CI tiers.
* **RSCode clean-room editor ports (`v0.1.0`):** Port `diff` into `srx-editor` and `pixeldiff` into dev/CI `srx-drive`. Port `TokenStore` for native `tree-sitter` (`min_quality`, `MirrorText`, `1 ms` slice, zero `wasmtime`). Port two-pass `WorkspaceSearch`, `EventCoalescer` (`75 ms` batch), and `glob`. Add UTF-8 BOM/CRLF preservation and `HostSync` edit-before-query flush (`FF-124`).
* **Accessibility and test harness (`v0.1.0`):** Emit `38` `AccessKit` signals with `F6` landmark nav and roving tabindex. Use counter-keyed live regions and high-contrast unset borders without `NSApplication` swizzles. Inject fake clock, filesystem, clipboard, and notification backends in tests.
* **Previews and formatters (`v0.1.0`):** Ship rich Markdown (`600 KB` auto-raw guard), Mermaid, WYSIWYG, LaTeX math, CSV/TSV tables, `srx-media://` streaming, side-by-side image diff, `33+` theme schema (`dark`, `light`, `hc-dark`, `hc-light`, `parchment`, `twilight`, `oled`, plus `system` with `cvd_safe = true`, `< 20 KiB` static tables), and `5` sandboxed formatters (`26` in `v0.2.0`). Defer swipe/onion-skin image diff and repo-icon detect to `v0.2.0`.
* **Notebooks and Test Explorer (`v0.1.0` `0G`):** Open untrusted Jupyter notebooks read-only with sanitized outputs. Require explicit trust before kernel spawn. Build Test Explorer coverage trees from `lcov` or LLVM JSON.
* **OS shell and RSCode IDE parity (`v0.1.0` `0G`):** Ships `<768 px` narrow drawer layout, i18n lookup and packs, tray/menu bar, dock badges, dynamic menus, DND alerts, and power assertions. Adds hang watchdog, GPU circuit breaker, disk notices, guided uninstall (`UnverifiedTerminalDaemonError`), external editor launch, one-way VS Code and `4` terminal config importers, and declarative `rune-parts` cards. Also ships full pure-Rust RSCode IDE parity (`FF-145`–`FF-154`): undo/redo, find/replace, folding, brackets, wrap, minimap, sticky scroll, snippets, 3-way merge, SCM graph, native JSON-RPC 2.0 LSP, `EditorGrid`, Command Palette, GUI Settings/Keybindings, Tasks, `srx-debug`, native Markdown/Image/Code previews with OS viewer handoff (`srx-webview` panels land in `v0.2.0` per §1.4 and `ADR-0001`), and `WASI 0.3` `srx-wasm`/`srx-wit` plugins. Defer Windows thin-exe/DLL split to `v0.2.0`.
* **Delta updater (`v0.4.0`, opt-in):** Verify Ed25519 signatures over base and target hashes for `ocpatch-v1` Zstd delta updates. Stay disabled until explicit operator opt-in.

### 6.5 Mobile Companion Parity (`srx-mobile`, `v0.1.0` `0E`)

* **Predictive echo and latches:** Render speculative terminal echo in muted style and revert on daemon mismatch. Provide sticky `Ctrl`, `Alt`, and `Meta` modifier latches.
* **Offline outbound draft queue:** Persist encrypted outbound drafts locally with idempotency keys and replay in order after reconnect. Never auto-approve `Non-Reversible` actions from offline queues.
* **E2E push boxes:** Decrypt `<=2,600 B` `srx-relay` push boxes inside `srx-mobile-nse` (`<=12 MiB` budget). Clear dismissed alerts across paired devices on signed `PushEventKind::Clear`.

### 6.6 Feature-Freeze Verification Additions

| Verification ID | Crate | Fault / Test Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `VER-SURF-53` | `srx-webview` | Replay stale `@eN`; dial `169.254.169.254` or `127.0.0.1`; submit/upload without valid receipt | Fails closed on epoch mismatch, requires `PreviewProxy`, and rejects absent, forged, or replayed `WebviewApprovalReceipt`. |
| `VER-SURF-54` | `srx-computer` | Click `Cedar` approval modal, send `Cmd+Q`, or pass forged manifest | Blocks input, pauses on modal, and rejects invalid manifest signature. |
| `VER-SURF-55` | `srx-editor`, `srx-ui` | Run RSCode perf suite on `50k`-line file and `100k`-file tree | `<8 ms` scroll, `<16 ms` type/echo, `<150 ms` quick-open, `0` extra redraws. |
| `VER-SURF-56` | `srx-mobile` | Deliver `2,600 B` push box, mismatch echo, and queue offline draft | Decrypts cleanly, reverts speculative echo, and replays draft once without auto-approval. |

### 6.7 Git-Native Project Management Views ([features/plan.md](../features/plan.md))

* **`v0.1.0` lean wedge:** Reuse the `FF-051` preview in `srx-ui` to render `plan/README.md` (`<= 40` nodes, `<= 32 KiB` DAG, non-color status tags). On render, ignore `click`, `href`, `%%{init}%%`, external `classDef` URLs, and raw HTML tags. Enforce a `250`-node and `32 KiB` hard cap. Keep `srx-mobile` view and biometric-approval only. Disable `[Dispatch Agent]` while offline (`OfflineApprovalRequiresLiveNonce`).
* **`v0.2.0` interactive canvas (`srx-kit`):** Implement `PlanBoardModel` and an off-thread Sugiyama + Manhattan router in `srx-kit`. Use Tarjan SCC cycle-break, longest-path layers, `<= 4` barycenter sweeps, and Brandes-Köpf coordinates. Cache layout output by `(topology_digest, direction, collapsed_epics_hash)`. Cull off-screen nodes in `srx-ui` (`< 4 ms` paint in isolated `PartView`). Auto-collapse epics above `250` nodes.
* **Small-screen and keyboard parity:** Default `srx-tui` (`80x24`) and `srx-mobile` (`< 600 px`) to a status-tabbed list and topological tree. Register `KanbanBoard` and `TaskDag` as `F6` landmarks with roving tabindex. Bind `H`/`L` moves, `[`/`]` edge traversal, and the `SPC p` leader group.

| Verification ID | Crate | Fault / Test Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `VER-SURF-60` | `srx-kit`, `srx-ui` | Layout `250`-node DAG with a cycle; render Mermaid with `click`/`href`/`%%{init}%%` | Off-thread layout finishes without errors; paint stays `< 4 ms` with `0` extra redraws; renderer ignores dangerous directives. |
| `VER-SURF-61` | `srx-mobile`, `srx-tui` | Open `plan/` offline on `80x24` SSH and `< 600 px` mobile | Tree and tabbed list render without text overflow; mobile disables offline dispatch. |
| `VER-SURF-62` | `srx`, `srx-kit`, `srx-ui`, `srx-tui` | Submit `/report` with canary secret, host path, stale `body_sha256`, `AirgapLocal`, and TV kiosk role | Secret fails closed; host path redacts to `<REPO>`/`<HOME>`; stale digest rejects; offline writes sanitized bundle; TV kiosk denies submission. |
| `VER-SURF-63` | `srx-docgen`, `brand/` | Validate strict `schema_version = 2` `brand/tokens.toml` + `brand/themes/*.toml`, OKLCH gamut clamp, WCAG 2.1 matrix (4 elevation surfaces), Machado CVD `ΔE_OK >= 0.12`, anti-camouflage `>= 0.08`, canvas separation `>= 0.020`, `ansi256` collision, `ink_max_l`, and Markdown/SVG/`tokens.rs` drift | All 11 families + 2 HC baselines (24 themes / 48 `cvd_safe` states) and 4 hoisted capsules pass zero errors; `tokens.rs` compiles standalone under `rustc --edition 2024 -D warnings`. |
| `VER-SURF-64` | `srx-docgen`, `srx-ui` | Checkpoint `0D` Gate 2 CI check of `brand/fonts/go/MANIFEST.toml`, SHA-256, `BSD-3-Clause` SPDX, SFNT `name` IDs `0, 8, 10, 13, 14`, `NOTICE`, and CycloneDX `1.6` SBOM | Fails closed on `OFL` / `Open Font License`; asserts `0 B` font binaries in `srx-icons` and `srx-web`. |
| `VER-SURF-65` | `srx-icons`, `srx-kit`, `srx` | Supply repo-local `[theme]`, `[fonts]`, `reduced_motion = "never"`, `nerd-font`, unknown built-in slug, and legacy `[icons].theme` | Rejects repo keys (`INV-SURF-02`), keeps `SafetyCapsuleStyle` sealed, falls back to `system`/`dark` with `theme_fallback_reason`, emits scrubbed `UiTelemetryEvent`. |
| `VER-SURF-66` | `srx`, `srx-tui`, `srx-ui` | Run terminal fallback (`NO_COLOR`/`TERM=dumb` > `ANSI-16` > `ANSI-256` > `TrueColor`), static size assertions, and 3-tier `pixeldiff` pyramid | Static tables `< 20 KiB`, `srx-icons < 1 MB`, `srx-web <= 2.0 MiB`; PR checks math, TUI snapshots, baseline `pixeldiff`, and 1 swatch sheet per curated theme. |

### Swarm Dispatch and `PlanProposalBatch` Surface Contract (`design/swarm.md`)

* **IPC-only slash dispatch:** `srx`, `srx-tui`, `srx-kit`, and `srx-ui` never depend on `srx-agent`. Parse slash commands in `srx-proto` and `srx-kit` and send IPC requests to `srxd`.
* **`PlanProposalBatch` review UX (`v0.1.0`):** Present `apply all`, `select` or `edit`, and `discard` with `tainted_sources`, expanded alias text, and `DeclassificationReceipt` confirmation. Interactive `select` or `edit` re-runs `PlanEngine::validate_graph`, `SecretMatcher`, and computes a fresh `bundle_blake3`.
* **Live DAG and council panes (`v0.2.0`):** Subscribe strictly to push `ProviderRelay` (`OSC 7501`, `AdeSpanEvent`, `K-INV-16`) with zero SQLite polling.

### 6.8 Origin-Isolated `srx-web` (`app.sharbh.dev`, `v0.1.0` `0I`)

`srx-web` runs on its own origin (`https://app.sharbh.dev/` or loopback `http://127.0.0.1` via `srx web serve`). Static surfaces (`sharbh.dev` and `tantrh.github.io/sharbh/`) share zero cookies, Web Storage, `ServiceWorker`, or `rpId` with `app.sharbh.dev`, and reject `/r/` routes.

* **Document vs. Worker CSP split (`crates/srx-web/src/csp.rs`):** `srx-web` builds as both `rlib` and `cdylib` (`wasm32`-clean editor island `WebEditorIsland` on `/editor`). Non-editor and `?mode=tv` routes serve `0 B JS`. Top-level `index.html` sends:
  * `Cross-Origin-Opener-Policy: same-origin`
  * `Cross-Origin-Embedder-Policy: require-corp`
  * `X-Frame-Options: DENY`
  * Default `0 B` JS SSR HTML routes send `DOCUMENT_CSP`: `default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`.
  * The `/editor` `wasm32` island route sends `EDITOR_DOCUMENT_CSP`: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`.
  * Authenticated same-origin `GET /api/v1/media/blob` serves bounded media with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff` (zero `blob:` or `data:` in `img-src`).
  * Only the Dedicated Worker HTTP response header grants `connect-src` scoped to user-confirmed relay URLs (or operator-pinned `relay_urls` in self-hosted `srx web serve`). Native `WebServer` connects `srx_kit::hotexit` (`4 MiB` compact cap) with zero browser storage (`validate_bundle_hygiene`).
* **QR camera teardown (`camera=(self)`):** Request camera access only after explicit user click. Call `MediaStreamTrack.stop()` immediately after QR decode, pairing error, or modal close.
* **Pairing, inner E2EE, and logout cleanup (`INV-SURF-06`, `INV-SURF-07`):** `PairingTicket` enforces `<= 120 s` single-use TTL, per-IP and per-session rate limits, `SAS` visual confirmation, and `Noise IK/XX` inner E2EE inside the blind relay tunnel. `MLS` remains reserved for multi-peer `v0.4.0` rooms. Clean logout zeroizes Worker keys (`ZeroizeOnDrop`) and terminates the Worker; crash recovery relies on short TTL and OS memory reclaim.

| Error Code | Variant | Trigger | Required Fail-Closed Action |
| :--- | :--- | :--- | :--- |
| `SRX-WEB-E01` | `OriginIsolationMissing` | Browser lacks `crossOriginIsolated` (`COOP`/`COEP`) or `WebCrypto`. | Abort session init and display loopback `srx-tui` / `srx-ui` fallback. |
| `SRX-WEB-E02` | `PairingTicketRejected` | Ticket or `/r/<slug>` is expired (`> 120 s`), replayed, rate-limited, or malformed. | Reject claim with zero session creation and log security event. |
| `SRX-WEB-E03` | `RelayConnectBlocked` | Relay URL violates Worker `connect-src` allowlist or `AirgapLocal` closure. | Refuse socket dial and keep local state unchanged. |
| `SRX-WEB-E04` | `InnerE2eeHandshakeFailed` | `Noise IK/XX` handshake or `SAS` confirmation fails. | Close stream, drop ephemeral keys, and prompt new pairing ticket. |
| `SRX-WEB-E05` | `CameraAccessAborted` | Camera permission is denied or stream initialization fails. | Stop all `MediaStreamTrack` handles and show manual paste input. |

### 6.9 Offline Air-Gap Transfer CLI and `Prangri` Seam (`ADR-0017`, `FF-195`–`FF-199`)

* **`srx doctor --airgap`:** Composes with `--sarif`, `--json`, and `--advisory`. Reports `HostRadioAdvisory` and enforces exit precedence `13 > 10 > 12 > 11 > 0` (never prints ambient proxy values).
* **`srx bundle` and `srx depot sync`:** Exposes `export`, `inspect`, `import`, `promote`, and `discard` plus `srx depot sync` (feature-gated `srx-sys/depot` and `srx-sandbox-sys/pqc-compsig` inside `srx` only). Two-pass `srx bundle verify` is omitted to prevent BadUSB TOCTOU.
* **Lane B terminal sanitization:** `strip_terminal_hazards` strips ANSI CSI/OSC escapes, BiDi override characters, invisible format characters, and unsafe ASCII control bytes before Lane B display or promotion.
* **`Prangri` offline parity:** Air-gap status views cross `StranglerSeam` (`srx-kit` `ViewModel`/`UiIntent`, `G16` additive decoders). Both `gpui` and `srx-sbc` render offline with zero network calls, zero web fonts, and zero `depot` or `CoreBluetooth` linkage.

### 6.10 Orthogonal Proximity Mesh CLI and `Prangri` Wall (`ADR-0018`, `FF-200`–`FF-202`)

* **`srx proximity` CLI:** Exposes `enable`, `disable`, `status`, `pair`, and `enqueue` without linking `proximity-ble`, `bao-tree`, `zbus`, `CoreBluetooth`, or `libdbus-sys` into `srx` or `srxd`.
* **Disclosures and fallback:** Emits plain-English `0x2A00` hostname and OS controller-power notices. Rejects payloads above `256 KiB` with `srx bundle export --change <id>`. Enforces `--confirm-large` for `64–256 KiB`.
* **`Prangri` zero-BLE wall:** `srx-sbc` and `srx-gui` never link BLE or D-Bus libraries. Radio badge (`BLE:ACTIVE`) and TTL state cross `StranglerSeam` (`srx-kit` `ViewModel`/`UiIntent`) with zero macOS TCC prompts.

### 6.11 Offline Containment Proof CLI (`FF-203`, [proof.md](../design/proof.md))

* **`srx verify drill`:** Runs the offline 4-layer containment proof (`A1a`–`A4`) with zero daemon, loopback-only sockets, and synthetic canary fixtures. Accepts `--bin-dir`, `--out`, `--keep-evidence`, and `--json`, and emits `sharbh.attack-proof/v1` JSON.
* **Hidden `srx __drill-probe`:** Provides `a1-exfil` (loopback-only TCP connect), `a3-clean`, and `a3-mutate` (requires `// sharbh-drill-fixture-v1\n` file header and refuses symlinks).
* **Shipped CLI archive (`V01_CLI_BINS = 10`, `PASS3_CLI_CRATES = 7`):** Promotes `srx-oracle` and `srx-wasm` into `V01_CLI_BINS` and `PASS3_CLI_CRATES` so downloaded CLI archives run `srx verify drill` and pure-Rust `srx-ptc` `Code Mode` ([ADR-0029](../adr/0029-ptc.md)) out-of-process with zero Rust toolchain. `srx doctor --json` reports `ptc_wasm_available`, `ptc_self_test_ok`, and `ptc_jail_plan_ok`, and `srx-agent check --json` reports live `ptc` availability.

### 6.12 Adaptive Fidelity (`F0`–`F5`, `FF-213`–`FF-216`, [morph.md](../design/morph.md), [ADR-0051](../adr/0051-chrome.md))

* **Core policy (`srx-kit::morph`):** Pure-data integer policy engine clamps `FidelityProfile` (`F0` `Plain` through `F5` `Optical`) inside host `TierRange` with `MorphSliderState`, `BackdropMode::{Auto, Vibrancy, Opaque}`, and `EffectIntent`. `Layered` (`F4`) exposes creation-latched native vibrancy; `Optical` (`F5`) stays gated behind Phase B (`v0.2.0+`).
* **Display-native pacing:** `PacingTier::InteractiveNative { refresh_mhz }` and macOS `CAFrameRateRange` pace active frames without a `120 Hz` cap and stop at `Dormant0Hz` when idle.
* **Three-Zone Optical Graph and controls:** Zone 0 chrome tokens stay opaque (`a == 255`). Zone 1 content stays opaque; Zone 2 chrome strips use linear-light `zone1_scrim_alpha_min` (`>= 0.92` snaps to `1.0`). Desktop `status-morph-chip` and posture anchor glyph (`MorphPopover`), TUI `/morph` and `Settings` slider, and `srx-site` Layer A FX popover (`0 B` JS) expose manual overrides. Repository `surface.chrome_posture` keys are rejected (`INV-SURF-02`), and `OrgMdm` locks `chrome_posture` tighten-only (`canvas < quiet < pinned`).

| Verification ID | Crate | Fault / Test Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `VER-SURF-67` | `srx-web`, `srx-relay` | Probe Document vs. Worker CSP headers, abort QR modal mid-scan, inject `SRX-WEB-E01..E05`, and check cross-origin storage isolation. | Top-level `index.html` locks `connect-src 'self'`; Worker scopes `connect-src` to pinned relays; `MediaStreamTrack.stop()` fires immediately; zero shared cookies or storage with `sharbh.dev`. |
| `VER-SURF-68` | `srx-editor`, `srx-index`, `srx-kit`, `srx-ui`, `srx-debug`, `srx-wasm` | Run Checkpoint `0G` RSCode pure-Rust IDE parity checks across `FF-145`–`FF-154`. | Undo/redo, find/replace, folding, brackets, wrap, snippets, 3-way merge, JSON-RPC 2.0 LSP, `EditorGrid`, Quick Open, DAP, Test Explorer, Notebooks, native previews with OS viewer handoff (`srx-webview` at `v0.1.0` `0F`; optional plugin `ui://` in `v0.2.0`), and `WASI 0.3` plugins pass with zero Bun/Node `exthost` or `libwebkit` in `srx-ui`. |
| `VER-SURF-69` | `srx`, `srx-sys`, `srx-sandbox-sys`, `srxd` | Run `airgap_cli.rs` (`--help` omits `verify`, proxy redaction, `--advisory`, encoded secrets, opaque block, unlinked PQC refusal, `inspect` caps) and check `cargo tree -p srxd -e features`. | All CLI checks pass; `srxd` links zero `depot`, `pqc-compsig`, or `CoreBluetooth` dependencies. |
| `VER-SURF-70` | `srx`, `srxd`, `srx-ui` | Run `proximity_cli.rs` (`AirgapLocal` deny, TTL wake-up stop, `64/256 KiB` caps, privacy-safe JSON, `0x2A00` disclosure) and check `srxd`/`srx`/`srx-ui` feature trees. | All CLI checks pass; `srxd`, `srx`, and `srx-ui` link zero `proximity-ble`, `bao-tree`, `zbus`, `CoreBluetooth`, or `libdbus-sys`. |
| `VER-SURF-71` | `srx`, `srx-sandbox`, `srx-oracle`, `srx-site` | Run `srx verify drill --keep-evidence ./proof`, verify `audit.dsse.json` with `--verifying-key-hex`, and check `/benchmarks/` renders `sharbh.attack-proof/v1` with `0 B` JS/WASM. | All 5 checks pass; `canary_leaked_bytes == 0`; `V01_CLI_BINS` ships `10` binaries (including `srx-oracle` and `srx-wasm`); `srx __drill-probe` rejects non-loopback targets and unguarded fixtures. |
| `VER-SURF-72` | `srx-kit` | Run `srx-kit::morph` unit and `proptest` suites across `F0`–`F4`, `TierRange`, `MorphSliderState`, and YAML vector export. | Deterministic integer transitions; zero ADE imports; `#![forbid(unsafe_code)]`. |
| `VER-SURF-73` | `srx-kit`, `srx-ui`, `gpui_platform_apple`, `srx-drive`, `srx-verify` | Check `PacingTier::InteractiveNative`, `CAFrameRateRange`, and display-relative budgets across `{60, 120, 240, 360} Hz`. | `0 mHz` falls back to `60_000 mHz`; `Dormant0Hz` halts idle ticks; `gpui-native` compiles cleanly. |
| `VER-SURF-74` | `srx-kernel`, `srx-store`, `srxd`, `srx-ui` | Run `ui_effects_lease`, `live_ui_pressure_subscribe`, and `desktop_shell_polls_live_ui_pressure_push_over_uds`. | `UiEffects` stays `Batch (1)` past `30 s` with `single_gpu_cap = 0`; `CMD_UI_PRESSURE_PUSH` updates shell and deduplicates replays. |
| `VER-SURF-75` | `srx-docgen`, `srx-icons`, `srx-drive` | Check linear-light scrim floors (`0.91` at `7.0:1`, snap at `>= 0.92`) and Zone-0 opacity across all themes. | `HcDark`, `HcLight`, and `ShunyaDark` snap to `1.0`; Zone-0 tokens stay opaque over `#FFFFFF` and `#FF00FF`. |
| `VER-SURF-76` | `srx-kernel`, `srx-sys`, `srx`, `srx-tui`, `srx-ui` | Check `INV-SURF-02` `[surface]`/`[ui]` repo rejection, `TERM=dumb` routing, `srx doctor --json`, and TUI TOML writer. | Repo `[surface]`/`[ui]` keys fail with `ConfigWeakenDenied`; `srx-tui` preserves comments and rejects symlinks. |
| `VER-SURF-77` | `srx-site` | Build and verify `Website` and `GhPages` targets with the Layer A FX popover Morph Slider. | `0 B` JS/WASM on standard routes; `name="srx-morph"` and `id="morph-popover"` render within the `150 KiB` gzip cap. |
| `VER-SURF-78` | `srx-ui`, `srx-tui`, `srx-web`, `srx-xtask` | Execute `gpui-headless` `VisualTestContext` click isolation, 13-target IME routing, and `ShapedLine` metrics ([ADR-0026](../adr/0026-tdd.md), [ADR-0028](../adr/0028-testing.md)); run `srx-tui` `TestBackend` plus Unix PTY `AlacrittyVtBackend` grid oracle, `srx-web` CSP header tests, and live `cdp.rs` Web CDP E2E (`V-INV-17`–`V-INV-21`). | Modal and tab close clicks stop propagation; all 13 active `InputTarget` variants receive IME commits with zero double insertion; `srx-tui` asserts cell grids; `csp_headers.rs` verifies `DOCUMENT_CSP` vs. `STATIC_NO_JS_CSP` (`script-src 'none'`); `web_cdp_live_e2e` passes in headless Chromium. |
| `VER-SURF-79` | `srx-kit`, `srx-proto`, `srx-ui`, `srx-mobile`, `srx-web`, `srx-drive` | Check six `PartRegion` slots, `SHELL_DRAWER_V1`, `0x00C2..=0x00CD`, repo-keyed `workbench-layout.v2.json`, frozen 8-symbol `srx_mobile.h`, and split `srx-web` CSP. | Drawers start closed on cold boot; stale focus frames fall back to `MainStage`; `postcard` tail round-trips pass; forbidden storage tokens fail closed. |
| `VER-SURF-80` | `srx-ui`, `srx-drive` | Measure desktop cold start latency in `evaluate_opencode_parity_gate` (`FF-233`). | Cold start completes in `< 100 ms`. |
| `VER-SURF-81` | `srx-ui`, `srx-drive` | Measure desktop session switch latency across cached 4-entry LRU (`FF-233`). | Session switch completes in `< 16 ms`. |
| `VER-SURF-82` | `srx-ui`, `srx-drive` | Measure keystroke-to-glass latency in `evaluate_opencode_parity_gate` (`FF-233`). | Keystroke-to-glass stays `< 8 ms`. |
| `VER-SURF-83` | `srx-ui`, `srx-drive` | Measure hidden/unfocused desktop wakeups under `Dormant0Hz` observers (`FF-233`). | Wakeups equal `0` per minute. |
| `VER-SURF-84` | `srx-ui`, `srx-drive` | Measure base desktop PSS memory budget (`FF-233`). | Base PSS stays `<= 180 MiB`. |
| `VER-SURF-85` | `srx-index`, `srx-kit`, `srx-drive` | Check bare `pages/` returns `is_marked_vault == false`; verify `.srx/vault.toml` and `logseq/config.edn` activate vault mode; confirm `WorkspaceMode::default()`. | Bare `pages/` ignored; marked vaults detected; `ThreadFirst` stays default. |
| `VER-SURF-86` | `srx-editor`, `srx-drive` | Parse `README.md`, `plan/tasks/t1.md`, `srx:sync` markers, and a `> 600 KiB` file via `parse_outliner`. | Repo prose stays `ProseSections` with markers intact; oversized input sets `raw_fallback == true`. |
| `VER-SURF-87` | `srx-index`, `srx-drive` | Run flat `{{query (task TODO)}}`, SQL injection probe, `#+BEGIN_QUERY`, `:view` lambda, and lazy `graph_backlinks` on in-memory `SqliteSearchIndex`. | Flat query returns rows; SQLi returns `0` rows; Datalog returns `DATALOG_DEFERRED`; `:view` returns `VIEW_LAMBDA_FORBIDDEN`; backlinks `<= 100`. |
| `VER-SURF-88` | `srx-index`, `srx-policy`, `srx-drive` | Verify `expected_blake3` mismatch detection, `LinearSecretMatcher` auto-save pause, and single-file `index_vault_file` reindex. | Hash mismatch detected; secret pauses save; `graph_rev` advances on reindex. |
| `VER-SURF-89` | `srx-editor`, `srx-kit`, `srx-drive` | Parse static `{{embed-*}}` cards, check `Shift+Tab` `composer.focused` guard, and call `resolve_outliner_tab`. | Zero command execution; unfocused `Shift+Tab` blocked; outliner `Tab` maps to `EditorIndent`. |
| `VER-SURF-90` | `srx-kit`, `srx-tui`, `srx-drive` | Check `PART_REGION_COUNT`, `TvKiosk` `BlockStack` capability, and `TestBackend` render of `render_outliner_pane`. | `6` regions; `TvKiosk` returns `Unavailable`; `80x24` and `120x30` render cleanly. |
| `VER-SURF-91` | `srx-web`, `srx-drive` | Inspect SSR HTML from `/notes`, `/journal`, `/agenda`, `/neighbors`, test `validate_web_outliner_asset`, and call `srx_web_outliner_parse`. | Zero `<script>`, `localStorage`, `indexedDB`, or `ServiceWorker`; `.svg` and `../` rejected; PNG accepted; `WEB_EDITOR_ABI_VERSION == 1`. |
| `VER-SURF-92` | `srx-mobile`, `srx-kit`, `srx-drive` | Verify `srx-mobile` lifecycle, golden `postcard` tail discriminants (`27/28/22/8`), `enqueue_outliner` guards, and `import_logseq_config_edn`. | Discriminants match; traversal and secret drafts rejected; `:custom.js`/`:macros`/`:view` stripped; `Alt+A` blocked; `:org` warned. |
| `VER-SURF-93` | `srxd`, `srx-relay`, `srx-mobile`, `srx-drive` | Verify `0x00CE` SSE v2 broker, `0x00CF` P-256 atomic nonce check, `OSC 52` strip, and `10,000`-chunk Approval lane retention (`FF-235`–`FF-236`). | `ApprovalReady` survives burst; delta lane stays `<= 64`; `OSC 52` drops; replayed nonce fails closed. |
| `VER-SURF-94` | `srx-index`, `srx-editor`, `srx-drive` | Verify stratified Datalog caps, `:view` rejection, and `OrgOutliner` parse (`FF-237`). | Strata `<= 3`, joins `<= 6`, depth `<= 8`; `:view` returns `VIEW_LAMBDA_FORBIDDEN`; `.org` parses with zero Babel exec. |
| `VER-SURF-95` | `srx-index`, `srx-kit`, `srx-web`, `srx-drive` | Verify integer `SM-2` bounds, `vault_id` isolation, deterministic force layout, and `0 B JS` `/srs` and `/graph` SSR (`FF-238`–`FF-239`). | `ease_bp` stays in `1300..=3500`; cross-vault review fails; layout stays deterministic in `0..=10_000`; zero `<script>` emitted. |
| `VER-SURF-96` | `srx-kit`, `srxd`, `srx-policy`, `srx-drive` | Verify YAML whiteboard/PDF sidecar codecs, passive `.edn` script strip, path checks, and immutable source PDFs (`FF-239`). | Round-trips pass; anchors/SVG/traversal rejected; `.edn` strips `:script`; source PDF hash stays unchanged. |
| `VER-SURF-97` | `srx-wit`, `srx-wasm`, `srx-ui`, `srx-mobile`, `srx-drive` | Verify live embed policy, `outliner-extension` WIT world, patch mediation, and mobile SRS `postcard` tail (`FF-240`). | Static default; Web/Mobile/`TvKiosk` stay static; cap `2`; `wasi:filesystem` rejected; 8-symbol `srx_mobile.h` preserved. |
| `VER-SURF-98` | `srx-store`, `srx-kit`, `srx-policy`, `srx-drive` | Verify `Places`/`Things` inheritance and tighten-only untrusted repo rules (`FF-241`). | `KERNEL_V12` migrates `11 -> 12` (`77` tables); untrusted repos cannot enable `roam_a2a_enabled` or weaken `roam_widgets_sandbox_only`. |
| `VER-SURF-99` | `srx-policy`, `srx-store`, `srxd`, `srx-drive` | Verify `4`-rung `RoamRole`/`ThingTick`, Invite TTL/`max_uses`/instant revoke, and `Admin` elevation gate (`FF-242`). | Agent self-elevation fails closed; revoked or expired invites reject immediately; `TvKiosk` writes return `403`. |
| `VER-SURF-100` | `srx-proto`, `srx-policy`, `srxd`, `srx-drive` | Verify multiplayer `Chat Mode`, `Stop -> ReturnsDoc` reclaim, and secret-scrubbed `Handoff` (`FF-243`). | Aborted runs return queued prompts; `Handoff` scrubs secrets and caps at `100,000` bytes while preserving prior messages. |
| `VER-SURF-101` | `srx-kit`, `srx-store`, `srxd`, `srx-drive` | Verify `Steps`, `6`-tab `Session Info`, `Canvas` ops/undo/follow, declarative `Widgets`, `Inbox`, and message search (`FF-244`–`FF-245`). | Widgets stay `0 B JS`; search finds scrubbed committed text without waking workers. |
| `VER-SURF-102` | `srx-ui`, `srx-kit`, `srx-drive` | Verify Desktop `6`-`PartRegion` shell compliance, `Cmd+K` Roam actions, `12`-step Onboarding, and zero WebKit/WebView linkage (`FF-246`–`FF-248`). | All `12` Roam settings index in `search_settings()`; `srx-ui` keeps zero WebKit/WebView dependencies. |
| `VER-SURF-103` | `srx-web`, `srx-relay`, `srx-drive` | Verify `0 B JS` strict CSP across all Roam routes, DNS-rebinding `Host` allowlist, and `TvKiosk` `403` (`FF-242`, `FF-248`). | Zero `<script>`, cookies, or browser storage; unallowlisted `Host` headers return `403`. |
| `VER-SURF-104` | `srx-mobile`, `srx-drive` | Verify frozen `8`-symbol `srx_mobile.h` byte-identity, golden `postcard` tail vectors, non-droppable `RoamInboxRequestReady`, and zero `srx-editor` (`FF-248`). | Headers match byte-for-byte; `RoamInboxRequestReady` survives delta bursts. |
| `VER-SURF-105` | `srx-site`, `srx-drive` | Verify `/roam/`, `/migrate/roam/`, `/guides/roam/`, `/docs/guides/roam/`, `/schema/roam.json`, `0 B JS`, and zero broken links (`FF-248`). | All routes return `0 B JS` with valid schema JSON and zero broken internal links. |
| `VER-SURF-106` | `srx-kernel`, `srx-ui`, `srx`, `srx-xtask` | Verify live `OrgMdm` surface fail-closed resolution (`JSON`/`TOML`/tamper/symlink), `load_confined_user_shader` (`0600`/`0700`, symlink, `..`, repo root, `/tmp`, `16_385 B`, `BLAKE3`), and `K-INV-15` wall (`FF-281`). | Tampered `OrgMdm` locks `flat`/`100%` (`org_mdm_load_error`); invalid shader paths fail closed; `gui wall` passes with zero `wgpu`/`naga` edges. |

* **Sublime Text Parity Harness (`srx-drive` `VER-SURF-69`–`78`, [sublime.md](../design/sublime.md)):** The `srx-drive` crate implements `VerSurf69Report` through `VerSurf78Report` (`--release --features gpui-native`). It validates `100,000`-file `Goto Anything` (`< 150 ms`), `120 MiB` `PagedBuffer` (`<= 8 MiB` LRU), `< 100 ms` cold start, secret-free hot-exit, untrusted `.sublime-*` guards, wait pipe EOF, Git worktree allowlist, TUI split/KKP/Tab/`50 ms` ESC, Web CSP split, and frozen 8-symbol `srx-mobile` C-ABI.
* **Logseq Outliner Parity Harness (`srx-drive` `VER-SURF-85`–`92`, [outliner.md](../design/outliner.md)):** The `srx-drive` crate implements `VerSurf85Report` through `VerSurf92Report`. It validates explicit vault markers, dual-grammar lossless parsing, bounded read-only flat queries, `expected_blake3` CAS and secret-safe saves, static embed cards, `Shift+Tab` and `Tab` guards, `6`-region TV kiosk exclusion, `0 B JS` zero-storage Web SSR, `wasm32` ABI v1, frozen 8-symbol `srx-mobile` C-ABI tail parity, and passive Logseq EDN import.
* **Logseq `v0.4.0` Extension Harness (`srx-drive` `VER-SURF-94`–`97`, [outliner.md](../design/outliner.md)):** The `srx-drive` crate implements `VerSurf94Report` through `VerSurf97Report`. It validates stratified Datalog bounds, `OrgOutliner` parsing, integer `SM-2` SRS isolation, deterministic force Graph View, `0 B JS` `/srs` and `/graph` SSR, YAML whiteboards, immutable-PDF sidecar ink, opt-in live embed caps, `WASI 0.3` `outliner-extension`, and tail-appended mobile SRS `postcard` frames.

### 6.13 Sharbh Identity CLI and TV Enrollment View ([ADR-0025](../adr/0025-identity.md), [ADR-0027](../adr/0027-vaults.md), [ADR-0031](../adr/0031-federation.md), `FF-217`–`FF-228`)

* **CLI (`srx id`):** Provides `init`, `status`, `unlink`, `device {list,add,revoke}`, `link-tv`, `recovery {export,import,rotate}`, `vault purge`, `policy apply`, `federation {bind,list,revoke}`, `profile {list,init,status}`, and `sync [--relay]`. All errors follow three-part ASD-STE100 format.
* **Diagnostics (`srx doctor --identity`):** Emits secret-free `DoctorIdentitySummary` metadata (`active`, `id_log_entries`, `vault_0_epoch`–`vault_4_epoch`, `max_envelope_ver`, `pqc_xwing_active`, `federation_active`, `federation_revoked`, `profile_count`, `revoked_devices`, `db_mode_0600`) with symlink-safe fail-closed checks.
* **Headless view model (`srx_kit`):** `TvEnrollmentView` checks `XXXX-XXXX` codes, scrubs secrets, and keeps Vault `0` copy separate from `StepUpChallenge` (`INV-SURF-10`). `IdentityStatusView` tracks `pqc_xwing_active`, `max_envelope_ver`, `federation_count`, `profile_count`, and `active_profile`, renders `ID:<N>D+PQ` or `ID:LOCAL-ONLY`, exposes `detail_summary`, and provides `for_kiosk()` to hide federation and profile metadata.
* **Desktop, TUI, and Web (`srx-ui`, `srx-tui`, `srx-web`):** All three surfaces poll `CMD_ID_STATUS`, `CMD_ID_FEDERATION_LIST`, and `CMD_ID_PROFILE_LIST` with best-effort fallback. Desktop `IdentityPopover` adds Operator revoke actions with `TvKioskReadOnly` and `AirgapLocal` guards in `DesktopShell`; `DesktopShell::set_identity_view` applies `for_kiosk()` when `kiosk_tv` is true. TUI adds `/id` subcommands (`add`, `revoke`, `link-tv`, `fed revoke`, and Airgap-blocked `fed bind`) while bare `/id` opens `TuiOverlay::Identity`. `srx-web` exposes read routes `/api/v1/daemon/identity{,/devices,/federation,/profiles}`, five Operator-only JSON `POST` routes (`/api/v1/daemon/identity/{device/add,device/revoke,link-tv,federation/bind,federation/revoke}`), and four Operator-only zero-JS form routes (`/workspace/daemon/identity/{device/add,device/revoke,link-tv,federation/revoke}`). `srx-web` applies `IdentityStatusView::for_kiosk()` on `GET /api/v1/daemon/identity`, workspace header badges for `KioskViewer` and `Kiosk` sessions, and `/tv`, and applies `DaemonSnapshot::for_kiosk()` on `GET /api/v1/daemon/snapshot`. `render_identity_operator_controls_html` stays separate from read-only `render_identity_detail_card_html` and never renders on `/tv`. `srx-web` denies `KioskViewer` and `Kiosk` sessions with `403` on device, federation, profile, and mutation routes, blocks `federation/bind` under `AirgapLocal` with `403`, and emits zero `<script>` or inline `style=` tags.
* **Federation and Confinement (`srx-collab`, `srxd`, `srx-store`, `srx`):** `srxd` enables `srx-collab/identity-sync` (`ring`) so stateless `OIDC/JWKS` verification supports `EdDSA` (`Ed25519`), `ES256` (`P-256`), `ES384` (`P-384`), `RS256` (`RSA` `2048`–`8192` bits), and `PS256` (`RSA-PSS` `2048`–`8192` bits) while `srx-collab` keeps `default = []`. `CMD_ID_VAULT_SYNC` filters responses to requested vaults and Vault `0` only on `TvKiosk`. `srxd` and `srx` reject all-zero `node_id` values on device add, revoke, and link-tv operations. `IdentityStore::rotate_vault_epoch` enforces monotonic `envelope_ver >= min_envelope_ver` (`ID_ENVELOPE_DOWNGRADE_REJECTED`), and device revocation rotates all initialized vaults (`0`–`4`) without downgrading `envelope_ver`. `srx-store`, `srxd`, and `srx` use `srx-sys` confined filesystem primitives (`ADR-0028`).
* **Gateway (`srx-relay`):** Enforces a fail-closed `ReadOnlyKiosk` allowlist across `/api/v1/identity/*`: only `GET /api/v1/identity/status` (filtered to Vault `0`) succeeds, and all other identity routes return `403`.
* **Mobile (`app/apple`, `app/android`):** `SrxMobileKit` and `GatewayClient.kt` mirror `v0.3.0` and `v0.4.0` DTOs and gateway routes with `!tvKiosk` guards. Frozen 8-symbol `srx_mobile.h` stays at `SRX_MOBILE_ABI_VERSION = 1`.

### 6.14 Minimal 3-Tool Canvas, Streaming Media, and Quota Surfaces ([ADR-0030](../adr/0030-quota.md))

* **Desktop (`srx-ui`):** Expose the `v0.1.0` 3-tool switcher (`Terminal`, `Review`, `Files`), ambient quota pill, and `0 px`-when-nominal alert slot. Persist per-repository layout in `workbench-layout.v2.json` (`O_NOFOLLOW`) and global surface toggles in `~/.config/srx/config.toml`. Sort unified diffs by 4-tier risk manifest before render.
* **Relay (`srx-relay`):** Serve `/api/v1/quota/summary`, `/api/v1/auth/pool`, `/api/v1/auth/pool/action` (`<= 16 KiB`), confined `/api/v1/files(/<rel>)`, `O_NOFOLLOW` `pread` `Range` `/api/v1/media(/<rel>)` (`<= 4 MiB` chunks; validate full SVG `<= 1 MiB` before slicing), and `POST /api/v1/worktrees/apply-patch`. Preserve upstream `/api/v1/files/list`, `/api/v1/files/read`, and `/api/v1/media/stat`. Enforce `ReadOnlyKiosk` `403` (including `X-Srx-Surface: tv|tv_kiosk` fail-closed downgrade) and gate SSE snapshots on `quota_revision`.
* **Web (`srx-web`):** Serve `GET /api/v1/daemon/quota`, `GET /api/v1/daemon/pool`, operator-only `POST /workspace/daemon/pool/action`, and zero-JS/zero-inline-style quota pill and pool card markup.
* **Mobile (`srx-mobile`, `app/apple`, `app/android`):** Append tail-only `postcard` frames (`SyncQuotaPool`, `GetQuotaPool`, `PollSyncBatch`, `QuotaRevisionChanged`) strictly after existing variants inside frozen 8-symbol `srx_mobile.h` (`SRX_MOBILE_ABI_VERSION = 1`). Keep `SyncBatch` strictly under `256 KiB` via cursor pagination, preserve the 4-tab shell (`Files` and `Quota` inside `Workspace`), wrap quota/pool fetches in non-fatal `N-4` fallback, and enforce `!tvKiosk` mutation guards.

---

### 6.15 Offline Host Auto-Discovery Surfaces ([autodetect.md](../design/autodetect.md))

* **Two-section view:** `srx`, `srx-tui`, and `srx-ui` display **Shadow Defaults (`HostDetected`)** and **Detected Accounts (Live Inventory)** separately. Each view scrubs control and invisible characters.
* **CLI activation:** `srx auth activate <fp> --ring <local|org_zdr|personal>` seals shell-local API keys via `srx-proxy --keychain-set` into `keychain://srx/<provider>-<fp>`. It registers references via `0x0094` and `0x032E`.
* **Recovery card:** When zero active accounts pass policy, surfaces show a turn-one recovery hint for `srx auth activate`, `srx wrap`, or API key env vars.
* **Capability and kiosk guards:** `srx`, `srx-tui`, and `srx-ui` negotiate `EXT_CAP_HOST_DISCOVERY_V1` and return `Ok(None)` on older daemons. `srxd` and `DesktopShell` reject `0x0381` and `0x0382` on `tv` and `tv_kiosk` surfaces.
* **Relay (`srx-relay`):** Exposes `GET /api/v1/host-discovery/status`, `POST /api/v1/host-discovery/rescan`, and `POST /api/v1/config/explain` (`<= 16 KiB`, `EXT_CAP_HOST_DISCOVERY_V1`). Denies `ReadOnlyKiosk` with `403` and drops `host_discovery.updated` SSE v2 frames.
* **Web (`srx-web`):** Exposes `GET /api/v1/daemon/host-discovery`, `POST /api/v1/daemon/host-discovery/rescan` (Operator-only), and `POST /api/v1/daemon/config/explain` (`<= 16 KiB`, kiosk `403`). Strips `host_discovery` in `DaemonSnapshot::for_kiosk()` and renders a zero-JS, zero-`style=` SSR card on `/workspace` with Operator-only `/workspace/daemon/host-discovery/rescan`.
* **Mobile (`srx-mobile`):** Appends tail-only `postcard` frames (`SyncHostDiscovery` tag `39`, `GetHostDiscovery` tag `40`, `HostDiscoveryUpdated`, `HostDiscoveryState`, `HostDiscoveryEpochChanged` tag `14`). Enforces monotonic `discovery_epoch`, secret scrubbing, `64`-account cap, and `TvKiosk` denial. Frozen 8-symbol `srx_mobile.h` stays at `SRX_MOBILE_ABI_VERSION = 1`.
* **Native companions (`SrxMobileKit`, `GatewayClient.kt`):** Bind `/api/v1/host-discovery/status`, `/api/v1/host-discovery/rescan`, `/api/v1/config/explain`, and tail `postcard` tags `39`, `40`, `29`, `30`, and `14`. Both shells enforce `!tvKiosk` guards and clear discovery state in kiosk mode.
* **Offline usage rollups (`v1.1` opt-in, `0x0383`):** `srx auth list`, `srx-tui` (`/auth`), and `srx-ui` (`Providers`) show **Offline Usage Rollups (Estimated)** when `[host_discovery].allow_session_usage_scan` is `true`, or one opt-in note when `false`.
  `srx-ui` blocks `0x0383` on `tv` and `tv_kiosk` surfaces.
  `srx-relay` exposes `GET /api/v1/host-discovery/usage` and `POST /api/v1/host-discovery/usage/rescan` (`EXT_CAP_HOST_USAGE_ROLLUP_V1`) and denies `ReadOnlyKiosk` with `403`.
  `srx-web` exposes `GET /api/v1/daemon/host-discovery/usage`, Operator-only `POST /api/v1/daemon/host-discovery/usage/rescan`, and a zero-JS SSR section with Operator-only `/workspace/daemon/host-discovery/usage/rescan`; `DaemonSnapshot::for_kiosk()` strips `host_usage_rollup`.
  Apple (`SrxMobileKit`, `SrxMobileUI`) and Android (`GatewayClient.kt`, `SharbhApp.kt`) bind the relay routes with `!tvKiosk` guards inside `QuotaScreen` and leave `srx_mobile.h` unchanged.
* **Usage rollup extensions (`v1.2` opt-in):** `srx auth usage [--rescan] [--models] [--json]` prints provider and optional model totals with invisible-character scrubbing.
  `srx doctor --json` appends `"host_usage_rollup"` diagnostics while `DoctorReport` stays frozen.
  `srx-tui` and `srx-ui` subscribe to `host_usage_rollup.updated`; `srx-relay` drops it on `ReadOnlyKiosk` SSE v2 streams.

### 6.16 Track A and Track B `VER-SURF` Suite Ownership

Track A (`sharbh`, `crates/srx-drive`) owns all desktop ADE `VER-SURF` verification suites. The `ver-surf-gates` job in `.github/workflows/ci.yml` runs `srx-drive ver-surf-gate`. That command executes `VER-SURF-13`, `VER-SURF-24`, `VER-SURF-26` through `VER-SURF-36`, and `VER-SURF-69` through `VER-SURF-78` (`23` checks total). It writes `target/ver-surf-gate-report.json` (`sharbh.ver-surf-gate/v1`), uploads the artifact on every run, and fails CI if any check fails.

Track B (`prangri/.srx/gates.yaml`) retains only toolkit and renderer micro-gates. It does not own desktop ADE integration suites.

| Track | Repository and Manifest | Owned Verification IDs | Scope |
| :--- | :--- | :--- | :--- |
| Track A | `sharbh` (`crates/srx-drive`, `.github/workflows/ci.yml`) | `VER-SURF-13`, `VER-SURF-24`, `VER-SURF-26`..=`36`, `VER-SURF-69`..=`78` | Desktop ADE integration suites, such as `ui-state.v1.json` atomic persistence (`VER-SURF-29`) and IME/Vim/ZWJ flows (`VER-SURF-36`). |
| Track B | `prangri` (`prangri/.srx/gates.yaml`) | `VER-SURF-06-widgets-a11y-palette-tv`, `VER-SURF-29-ui-state`, `VER-SURF-36-text-offsets`, `VER-SURF-50-tv-scc`, `VER-SURF-66-pixeldiff-pyramid`, `VER-SURF-66-swatch-sheets`, `VER-SURF-67-web-csp-isolation`, `VER-SURF-68-component-catalog-showcase` | Pure toolkit and renderer micro-gates (`pn-shell` codecs, UTF-8/UTF-16 offsets, spanning grids, pixeldiff, swatches, CSP, and widget catalog). |

---

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`10.1002/spe.4380251203`](https://doi.org/10.1002/spe.4380251203) | `adopt` | [editor](../research/editor.md) | Ropes ground immutable, low-allocation text buffers across desktop and web editors. |
| [`10.1145/3359061.3361085`](https://doi.org/10.1145/3359061.3361085) | `adopt` | [editor](../research/editor.md) | Incremental GLR parsing grounds responsive syntax trees across editor surfaces. |
| [`2508.10074v2`](https://arxiv.org/abs/2508.10074v2) | `adopt` | [editor](../research/editor.md) | Next Edit Prediction shapes inline edit suggestions across editor panes. |
| [`10.1145/1073204.1073303`](https://doi.org/10.1145/1073204.1073303) | `baseline` | [editor](../research/editor.md) | Resolution-independent GPU curve rendering informs crisp vector UI text and icons. |
| [`2611.17955v1`](https://arxiv.org/abs/2611.17955v1) | `validate` | [agents](../research/agents.md) | WebArena-Pro grounds reproducible multimodal web-surface evaluation checks. |
| [`10.1145/2642937.2642982`](https://doi.org/10.1145/2642937.2642982) | `adopt` | [editor](../research/editor.md) | GumTree grounds optional `tree-sitter` structural AST diffs for move-aware code review. |
| [`10.1017/s0956796820000088`](https://doi.org/10.1017/s0956796820000088) | `adopt` | [editor](../research/editor.md) | Build-system taxonomy guides explicit invalidation rules for derived diagnostics and query caches. |
| [`2607.25130v3`](https://arxiv.org/abs/2607.25130v3) | `validate` | [editor](../research/editor.md) | DECODE motivates fast-reject inline previews and spans that protect manual edits. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Flags invisible bidi controls inside `srx-editor`, diff views, and `srx-verify` checks. |
| [`2611.33314v1`](https://arxiv.org/abs/2611.33314v1) | `validate` | [editor](../research/editor.md) | Guides cache-friendly next-edit prediction prompts with strict latency budgets. |
| [`2611.24216v1`](https://arxiv.org/abs/2611.24216v1) | `counterpoint` | [editor](../research/editor.md) | Comprehension drops on generated code; keep diff previews and walkthroughs prominent in `srx-ui`. |
| [`10.1145/3586030`](https://doi.org/10.1145/3586030) | `validate` | [editor](../research/editor.md) | Grounded Copilot validates separate inline acceleration and side-panel exploration flows in `srx-editor`. |
| [`10.1007/bf01840446`](https://doi.org/10.1007/bf01840446) | `baseline` | [editor](../research/editor.md) | Myers `O(ND)` diff sets the deterministic line-diff baseline beside GumTree AST diffs in `srx-vcs`. |
| [`10.1145/586088.586092`](https://doi.org/10.1145/586088.586092) | `adopt` | [editor](../research/editor.md) | Bounded LR syntax-error repair keeps incremental `srx-editor` recovery below the 16 ms frame budget. |
| [`2611.34377v1`](https://arxiv.org/abs/2611.34377v1) | `adopt` | [editor](../research/editor.md) | SmartLens grounds pending agent-versus-human attribution, review priority, and hotspot signals in `srx-editor`. |
| [`2601.20223v1`](https://arxiv.org/abs/2601.20223v1) | `adopt` | [editor](../research/editor.md) | Auxiliary control models gate inline `srx-editor` completion calls to cut waste and raise quality. |
| [`2601.17548v1`](https://arxiv.org/abs/2601.17548v1) | `threat` | [editor](../research/editor.md) | Adaptive prompt injection beats text filters; isolate IDE rules, skills, and `srx-mcp` capabilities. |
| [`2509.20353v2`](https://arxiv.org/abs/2509.20353v2) | `counterpoint` | [editor](../research/editor.md) | Perceived Copilot gains diverged from commit metrics; track cycle time alongside acceptance in `srx-editor`. |
| [`2610.17831v1`](https://arxiv.org/abs/2610.17831v1) | `validate` | [editor](../research/editor.md) | Diff Diffusion validates sparse edit-path prediction to cut P50 inline edit latency in `srx-editor`. |
| [`2610.25834v1`](https://arxiv.org/abs/2610.25834v1) | `baseline` | [editor](../research/editor.md) | FrontierRefactor sets a multi-scale baseline pairing `srx-editor` refactor diffs with execution-timing receipts. |
| [`2612.33110v1`](https://arxiv.org/abs/2612.33110v1) | `threat` | [editor](../research/editor.md) | Static scanners miss real MCP vulnerabilities; enforce runtime schema pinning and sandboxing for IDE `srx-mcp`. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Users miss opaque control boundaries; show permission scope, stop outcomes, and recovery state in `srx-editor`. |
| [`2612.37066v1`](https://arxiv.org/abs/2612.37066v1) | `validate` | [editor](../research/editor.md) | Practitioners favor real-time draft comment checks; bound inline `srx-editor` review context to reply threads. |
| [`10.1145/3808101`](https://doi.org/10.1145/3808101) | `baseline` | [editor](../research/editor.md) | Cascaded large-sketch and small-apply tiers set an efficient edit baseline for `srx-editor`. |
| [`10.14722/ndss.2024.24073`](https://doi.org/10.14722/ndss.2024.24073) | `threat` | [editor](../research/editor.md) | UntrustIDE finds 21 exploitable VS Code extensions across 6M installs; isolate extensions inside `srx-wasm`. |
| [`10.1109/tse.2026.3679627`](https://doi.org/10.1109/tse.2026.3679627) | `counterpoint` | [editor](../research/editor.md) | AI assistants cut comprehension accuracy by 12.5%; pair patches with concise walkthroughs inside `srx-ui`. |
| [`10.1145/3732771.3742716`](https://doi.org/10.1145/3732771.3742716) | `validate` | [editor](../research/editor.md) | AnyText validates incremental left-recursive parse, format, and LSP services from one grammar in `srx-editor`. |
| [`10.1145/3643757`](https://doi.org/10.1145/3643757) | `baseline` | [editor](../research/editor.md) | CodePlan sets a dependency-graph edit-plan baseline across 2 to 97 files inside `srx-editor` workflows. |
| [`10.1145/3837062.3838881`](https://doi.org/10.1145/3837062.3838881) | `adopt` | [editor](../research/editor.md) | Langium derives ASTs, scopes, and LSP services from one grammar; adopt pure-Rust grammar-to-LSP flows in `srx-editor`. |
| [`10.1145/3830454.3846699`](https://doi.org/10.1145/3830454.3846699) | `threat` | [editor](../research/editor.md) | Next Edit Suggestions leak viewed-file flaws and lower scrutiny; taint-tag viewed buffers and clear undo context in `srx-edit`. |
| [`10.1145/3793302.3793349`](https://doi.org/10.1145/3793302.3793349) | `counterpoint` | [editor](../research/editor.md) | Cursor boosts early speed but raises warnings and complexity; gate AI patches behind automated lint checks in `srx-edit`. |
| [`10.1109/ase63991.2025.00183`](https://doi.org/10.1109/ase63991.2025.00183) | `validate` | [editor](../research/editor.md) | LspFuzz finds 51 bugs and 2 CVEs across four LSP servers; fuzz incremental edits with LSP requests in `srx-editor`. |
| [`10.1109/ase63991.2025.00024`](https://doi.org/10.1109/ase63991.2025.00024) | `baseline` | [editor](../research/editor.md) | IDE review taxonomy flags context, accuracy, security, and memory complaints; track these UX baselines in `srx-editor`. |
| [`10.1109/noms69089.2026.11668187`](https://doi.org/10.1109/noms69089.2026.11668187) | `threat` | [editor](../research/editor.md) | SlopsGuard blocks AI-hallucinated slopsquat package installs; gate suggested dependencies behind registry checks in `srx-editor`. |
| [`10.1145/3803437.3805581`](https://doi.org/10.1145/3803437.3805581) | `counterpoint` | [editor](../research/editor.md) | Speed-only GenAI metrics hide oversight fatigue and burnout; favor concise diffs and low-noise alerts in `srx-editor`. |
| [`10.18653/v1/2026.acl-long.786`](https://doi.org/10.18653/v1/2026.acl-long.786) | `adopt` | [editor](../research/editor.md) | SpecAgent moves context retrieval to index time (+9–11 points); prepare forecast blocks inside `srx-index`. |
| [`10.1109/aimlsystems67835.2025.11330627`](https://doi.org/10.1109/aimlsystems67835.2025.11330627) | `adopt` | [voice](../research/voice.md) | Lower TTS RVQ depth halves voice-to-voice latency; expose quality-latency profiles in `srx-voice`. |
| [`10.1145/3786583.3786870`](https://doi.org/10.1145/3786583.3786870) | `validate` | [editor](../research/editor.md) | Moderate AI use lowers workload while stacked modes add load; separate completion and chat in `srx-editor`. |
| [`10.21437/interspeech.2026-1273`](https://doi.org/10.21437/interspeech.2026-1273) | `validate` | [voice](../research/voice.md) | CodecMOS-Accent rates 19,600 samples across 10 accents; score naturalness beside speaker match in `srx-voice`. |
| [`10.1109/ase63991.2025.00304`](https://doi.org/10.1109/ase63991.2025.00304) | `baseline` | [editor](../research/editor.md) | RepoMasterEval adds mutation-checked repository tests; baseline inline completion accuracy in `srx-editor`. |
| [`10.18653/v1/2025.acl-long.682`](https://doi.org/10.18653/v1/2025.acl-long.682) | `baseline` | [voice](../research/voice.md) | ACL 2025 SpeechLM survey maps cascaded latency trade-offs; benchmark local `srx-voice` pipelines. |
| [`10.18653/v1/2026.acl-long.521`](https://doi.org/10.18653/v1/2026.acl-long.521) | `threat` | [editor](../research/editor.md) | XOXO poisons cross-origin context (75.72% avg ASR); taint external files and verify generated diffs in `srx-editor`. |
| [`10.1145/3708821.3733881`](https://doi.org/10.1145/3708821.3733881) | `threat` | [voice](../research/voice.md) | ClearMask highlights voice deepfake threats to speaker match; require token confirmation beyond voice biometrics in `srx-voice`. |
| [`10.1145/3832783.3834386`](https://doi.org/10.1145/3832783.3834386) | `counterpoint` | [editor](../research/editor.md) | 187 fragmented markers split perceived vs objective gains; track verified merge time in `srx-editor`. |
| [`10.3390/app162211262`](https://doi.org/10.3390/app162211262) | `counterpoint` | [voice](../research/voice.md) | Noisy distant audio swings ASR error rates widely; show editable transcript previews in `srx-voice`. |
| [`10.1145/3798249`](https://doi.org/10.1145/3798249) | `adopt` | [editor](../research/editor.md) | EditFlow scores suggestions on reconstructed edit flows; replay cursor traces in `srx-editor` evaluations. |
| [`10.1145/3767308.3835771`](https://doi.org/10.1145/3767308.3835771) | `adopt` | [voice](../research/voice.md) | Audio-only semantic turn detectors distinguish pauses from turn ends; avoid premature dispatch in `srx-voice`. |
| [`10.1145/3832783.3834377`](https://doi.org/10.1145/3832783.3834377) | `validate` | [editor](../research/editor.md) | 11,579 real IDE sessions rely on pinned context and plans; support both natively in `srx-editor`. |
| [`10.18653/2026.findings-emnlp.2182`](https://doi.org/10.18653/2026.findings-emnlp.2182) | `validate` | [voice](../research/voice.md) | EVA-Bench separates peak from reliable noisy runs; test `srx-voice` across repeated accent perturbations. |
| [`10.1145/3797088`](https://doi.org/10.1145/3797088) | `baseline` | [editor](../research/editor.md) | MCCom cuts latency 47.9% and cloud use 46.3% (+8.9% exact match); baseline opt-in `srx-editor` cascades. |
| [`10.21437/interspeech.2026-2424`](https://doi.org/10.21437/interspeech.2026-2424) | `baseline` | [voice](../research/voice.md) | DualTurn reaches 0.633 F1 vs 0.389 VAP (0.930 AUC); baseline `srx-voice` VAD against dual-channel turn models. |
| [`10.1145/3832783.3837555`](https://doi.org/10.1145/3832783.3837555) | `threat` | [editor](../research/editor.md) | Adversarial prompts lift package hallucination up to 45 pp; verify suggested crates against lockfiles in `srx-editor`. |
| [`10.18653/2026.findings-emnlp.739`](https://doi.org/10.18653/2026.findings-emnlp.739) | `threat` | [voice](../research/voice.md) | SARA shows linguistic attacks fool verdicts with fluent traces; distrust audio rationales in `srx-voice` gates. |
| [`10.18653/2026.emnlp-main.350`](https://doi.org/10.18653/2026.emnlp-main.350) | `counterpoint` | [editor](../research/editor.md) | Equal-quality outcomes hide up to 70x interaction-cost gaps; track repair turns inside `srx-editor`. |
| [`10.18653/2026.findings-emnlp.2456`](https://doi.org/10.18653/2026.findings-emnlp.2456) | `counterpoint` | [voice](../research/voice.md) | Competitive barge-in causes 30/30 content drops; track undelivered clauses inside `srx-voice`. |
| [`10.1145/3837062.3838878`](https://doi.org/10.1145/3837062.3838878) | `adopt` | [editor](../research/editor.md) | Fastbelt cuts AST parse and LSP memory over VM stacks; use parallel native Rust pipelines in `srx-editor`. |
| [`10.18653/2026.emnlp-main.2331`](https://doi.org/10.18653/2026.emnlp-main.2331) | `adopt` | [voice](../research/voice.md) | Four-axis RL improves full-duplex timing; track pause, turn-take, backchannel, and barge-in in `srx-voice`. |
| [`10.1145/3742413.3789148`](https://doi.org/10.1145/3742413.3789148) | `validate` | [editor](../research/editor.md) | Boundary prompts reach 52% engagement vs 62% mid-task dismissals; trigger `srx-editor` hints at boundaries. |
| [`10.18653/v1/2026.acl-long.1654`](https://doi.org/10.18653/v1/2026.acl-long.1654) | `validate` | [voice](../research/voice.md) | Natural multi-turn speech breaks coherence and voice edits; test `srx-voice` on mid-utterance repairs. |
| [`10.1145/3797147`](https://doi.org/10.1145/3797147) | `baseline` | [editor](../research/editor.md) | VirtualME personas lift repo Q&A by over 30%; keep local-only depth prefs opt-in in `srx-editor`. |
| [`10.18653/2026.emnlp-main.1126`](https://doi.org/10.18653/2026.emnlp-main.1126) | `baseline` | [voice](../research/voice.md) | Duplex survey defines L0-L3 tiers and five states; model `srx-voice` turn control explicitly. |
| [`10.3390/app162311625`](https://doi.org/10.3390/app162311625) | `threat` | [editor](../research/editor.md) | Joint host-agent paths escape siloed scans; show patch and tool controls together in `srx-editor`. |
| [`10.60097/acig/220237`](https://doi.org/10.60097/acig/220237) | `threat` | [voice](../research/voice.md) | Cross-modal alignment flaws hit audio AI; pass decoded `srx-voice` commands through text policy gates. |
| [`10.1145/3820165`](https://doi.org/10.1145/3820165) | `counterpoint` | [editor](../research/editor.md) | LLM speed deepens code and provenance debt; pair `srx-editor` edits with provenance and debt checks. |
| [`10.18653/v1/2026.acl-long.1797`](https://doi.org/10.18653/v1/2026.acl-long.1797) | `counterpoint` | [voice](../research/voice.md) | HalluAudio exposes audio-LLM hallucinations; confirm decoded `srx-voice` actions before execution. |
| [`10.1109/ase63991.2025.00117`](https://doi.org/10.1109/ase63991.2025.00117) | `adopt` | [editor](../research/editor.md) | TRACE pairs neural induction with IDE tools; route cascading `srx-editor` edits through `srx-lsp`. |
| [`10.18653/2026.emnlp-main.2618`](https://doi.org/10.18653/2026.emnlp-main.2618) | `adopt` | [voice](../research/voice.md) | DuplexGen calibrates adaptive turn-taking slots; expose task-mode turn profiles in `srx-voice`. |
