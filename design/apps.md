# Modular Headless Application Engine Architecture

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active (Waves 0–2B & Wave 3 Item 17 Complete; [ADR-0056](../adr/0056-apps.md) Accepted; Item 18 Deferred Post-M2/M3/OQ-S3)
* **Standard:** ASD-STE100 Issue 9
* **Accepted ADR:** [ADR-0056](../adr/0056-apps.md) (amends [ADR-0001](../adr/0001-ui.md), [ADR-0003](../adr/0003-search.md), [ADR-0004](../adr/0004-buffer.md), [ADR-0005](../adr/0005-vt.md), [ADR-0009](../adr/0009-shulini.md), [ADR-0019](../adr/0019-licensing.md), and [ADR-0020](../adr/0020-commercial.md))
* **References:** [Design Index](./README.md) | [Review Verdict](./verdict.md) | [Master Architecture](./architecture.md) | [Release Roadmap](./roadmap.md) | [Desktop Workbench](./workbench.md) | [Outliner Draft](./outliner.md) | [Rewrite Design](./rewrite.md) | [Core Principles](../principles/README.md) | [Surfaces Spec](../specs/surfaces.md) | [PTY Spec](../specs/pty.md) | [ADR-0001](../adr/0001-ui.md) | [ADR-0003](../adr/0003-search.md) | [ADR-0004](../adr/0004-buffer.md) | [ADR-0005](../adr/0005-vt.md) | [ADR-0007](../adr/0007-sandbox.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0019](../adr/0019-licensing.md) | [ADR-0020](../adr/0020-commercial.md) | [ADR-0029](../adr/0029-ptc.md) | [ADR-0034](../adr/0034-rings.md) | [ADR-0037](../adr/0037-browser.md) | [ADR-0040](../adr/0040-convergence.md) | [Ghostty Dossier](../dossiers/ghostty/README.md) | [Rex Dossier](../dossiers/rex/README.md) | [Shulni](https://github.com/Tantrh/shulni) | [Prangri](https://github.com/Tantrh/prangri) | [Mandrh](https://github.com/Tantrh/mandrh)

---

## Glossary for Cold Readers

| Term | Definition |
| :--- | :--- |
| `ADE` | Agentic Development Environment: unified desktop, terminal, web, mobile, CLI, and TV workspace for code agents. |
| `Tantrh` | Canonical GitHub organization (`https://github.com/Tantrh`) that replaces legacy `SharbhDev` across repositories. |
| `44` / `38` Freeze | Root `Cargo.toml` holds `44` workspace members (`38` `v0.1.0` GA `USABLE_ADE_CORE_CRATES` plus `6` support and tooling crates). |
| `Engine` | Layer 0 headless domain state machine with zero renderer, zero `srxd`, and zero `srx-proto` dependencies. |
| `Surface` | User-facing host shell or renderer (`CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`/`Tablet`, or `TV`). |
| `Pane` / `Tool` | Mount slot inside the Sharbh ADE workbench (`PaneKind`, `ToolId`). |
| `Worker` / `OS Peer` | Isolated OS process managed over IPC (`srx-pty`, `srx-webview`, `srx-index`, `srx-agent`). |
| `Standalone Mode` | Single-engine launch profile invoked through existing multicall binaries (`srx`, `srx-ui`, `srx-tui`). |
| `Core 4` | The four primary extractable engines: `Terminal`, `Editor`, `Chat`, and `Browser`. |
| `Core Engine` | Graduated or core primitive engine. Avoids collision with the `srx-flagship` arcade crate. |
| `Archetype A` | Pure in-memory state machine or parser (`wasm32`-clean, zero OS I/O). |
| `Archetype B` | Protocol core paired with an isolated out-of-process OS worker or host driver. |
| `Archetype C` | Read-only codec or query helper paired with a native storage or OS driver crate. |
| `Host` | ADE-specific orchestration, media, or network domain that stays internal to Sharbh. |
| `M0`–`M4` | Delivery gates: `M0` foundation, `M1` dogfood spine, `M2` `v0.1.0` GA, `M3` `>= 3` paid contracts before hire #2, `M4` post-GA Track B evaluation. |
| `Checkpoint 0D` | First usable `0.1.0-alpha.1` desktop ADE readiness gate in [roadmap.md](./roadmap.md). Checkpoints `0E`–`0J` complete `v0.1.0` GA (`0H` collab, `0I` voice). |
| `G14` | Track B `Prangri` parity gate under [ADR-0009](../adr/0009-shulini.md) required before Track A links `./prangri`. |
| `Track A` / `Track B` | `Track A` is the pure-Rust `gpui` baseline. `Track B` holds excluded submodules `Shulni` (`srx-sn`) and `Prangri` (`pn-sbc`). |
| `K-INV-12` | Linear-time secret-scrubbing invariant owned by `srx-policy::LinearSecretMatcher`. |
| `K-INV-15` | Pure-Rust dependency and GUI surface isolation wall enforced by `tools/srx-xtask/src/gui.rs`. |
| `AirgapLocal` | Default `EgressTier` (`SsrfPolicy::AirgapLocal` in `crates/srx-sandbox/src/ssrf.rs`) that denies all outbound and loopback IPs unless an explicit port-pinned and origin-pinned grant permits access. |
| `TrustedChromeVault` | Daemon-held credential vault in `srxd`, strictly isolated from untrusted `srx-webview::worker` processes. |
| `HolisticCheckpoint` | Two-phase SQLite plus shadow-Git rewind record owned by `srxd` and `srx-store`. |
| `ReconnectSecret` | Token that authenticates client reattachment to a live `srx-pty` session after disconnect. |
| `DropPasteGuard` | Guard that inspects pasted text for newlines and control sequences before terminal send. |
| `StreamLayoutBudget` | Render cap that spills tool outputs above `4,096 B` to content-addressed storage (`CAS`-spill). |
| `PackedViewportFrameV1` | Packed flat terminal viewport frame defined in [specs/pty.md](../specs/pty.md). |
| `StranglerSeam` | `SurfaceBackend` software smoke raster boundary in `crates/srx-ui/src/backend.rs`. Live desktop paint runs in `gpui_app.rs`. |
| `@eN` | Monotonic `frame_epoch`-bound accessibility element handle emitted by browser snapshots. |
| `srxd` | Resident zero-LLM, zero-TLS daemon that owns SQLite state, `Cedar` policy, and worker supervision. |
| `TrustRank` / `ApprovalReceipt` | Per-source taint rank (for example `UntrustedExternal`) and signed user approval proof. |
| `SwarmTraceExt` | Trace context extension that carries `trace_id` and `parent_span_id` across IPC and FFI. |
| `.srxcap` | Bounded structured telemetry capture ring buffer for offline diagnostics. |
| `OQ-S3` | Juniper Networks Class 9 and 42 trademark hold on `srx` prefixes per [ADR-0019](../adr/0019-licensing.md). |
| `OQ-L2` | Submodule alignment item for `mandrh` and `catalog` in `tools/srx-xtask/src/validate.rs`. |
| `V01_DESKTOP_BINS` | Frozen desktop installer binary list shared with `scripts/sharbh.wxs`. |
| `VER-SURF-55` | Terminal flood-echo latency gate (`< 16 ms` under flood). |
| `ZERO_ENTITLEMENT_SUBMODULES` | Allowlist in `validate.rs` that checks open-core submodules contain zero commercial entitlements. |
| `libghostty-vt` / `Rex` | External terminal library and multiplexer benchmarks analyzed in [Ghostty Dossier](../dossiers/ghostty/README.md) and [Rex Dossier](../dossiers/rex/README.md). |
| `srx-wit` | WIT interface crate under [ADR-0007](../adr/0007-sandbox.md) for `WASI 0.3` hosts. |
| `srx-design` | Internal design-token preview harness crate (`publish = false`). |
| `srx-drive` | Internal verification and UI test driver crate. |
| `self.oc` | OpenCode session state slot inside `srx-ui`. |
| `ui://` | Opaque-origin custom scheme for isolated plugin frames. |
| `Outliner` Dual Grammars | `Markdown` and `Org-mode` syntaxes specified in [outliner.md](./outliner.md). |
| `postcard` | Non-self-describing positional binary `serde` wire format used inside `srx-proto` and `srx-mobile`. |
| `CDP` | Chrome DevTools Protocol: out-of-process browser automation over WebSocket JSON-RPC. |

---

## Overview

Sharbh embeds `14` application domains inside a `44`-member ADE workspace (`38` `v0.1.0` GA core crates plus `6` support and tooling crates). External embedders and Sharbh's six surfaces need headless, zero-renderer, fail-closed engine seams similar to [libghostty-vt](../dossiers/ghostty/README.md). Those seams preserve the `44`-member `v0.1.0` freeze, Rank 1 [P-02](../principles/confinement.md) confinement, and solo-maintainer survival gates (`M0`–`M3`).

This design defines a three-layer architecture. Layer 0 holds the pure `Core 4` engines (`Terminal`, `Editor`, `Chat`, and `Browser`) under `--no-default-features` (`#![forbid(unsafe_code)]`, `wasm32`-clean, zero `srx-*` dependencies). Layer 1 holds isolated OS peers and drivers (`srxd`, `srx-pty`, `srx-webview`, `srx-vcs`, `srx-debug`, `srx-index`). Layer 2 holds thin surfaces, multicall standalone focus modes (`srx`, `srx-ui`, `srx-tui`), and deferred post-`M3` `*-ffi` leaves.

During `v0.1.0`, all `14` applications receive dedicated public `Apache-2.0` repositories under `https://github.com/Tantrh/<name>` and mount as Git submodules at `apps/<name>/`. Sharbh consumes each extracted Layer 0 crate via live relative `path` links into `apps/<name>/...` (single source of truth; `20`-submodule HTTPS allowlist across `6` Vyuha plus `14` app repos). Public `crates.io` publication and dual-lane `*-ffi` leaves wait until `M2`, `M3`, `OQ-S3`, and external-demand verification.

---

## The Problem

Five verified codebase failures block modular application reuse today:

1. **Internal protocol and policy coupling (`srx-proto` and `srx-policy`):** Every candidate crate except `srx-editor` links `srx-policy`. Feature-unification differences across host and target crates cause Cargo to compile `cedar-policy = "4"` twice. Most callers need only `LinearSecretMatcher` (`K-INV-12`) and path or SSRF checks. `crates/srx-kit/src/secret_compat.rs` already forked a `wasm32` copy that omits `SRX-RK1-`, `Bearer `, BiDi-stripped rescan, and Aho-Corasick. Every candidate crate also links `srx-proto`: `srx-editor` pulls five offset types plus `Oid` and `TrustRank` in `diff.rs`.
2. **Duplicated terminal VT and fragmented chat or browser seams:** `alacritty_terminal 0.26` appears twice (`crates/srx-pty/src/vt.rs` and `crates/srx-ui/src/terminal.rs`), and `vt.rs:124` returns empty `dirty_rows` plus `Vec<String>`. Chat state splits across five crates (`srx-store`, `srx-proto`, `crates/srx-agent/src/goal.rs`, `srx-kit`, `srx-ui`). `crates/srx-webview` imports `srx-kit`, `srx-proto`, `srx-policy`, and `srx-sandbox` across `plugin_frame.rs`, `pdf.rs`, `vault.rs`, `profile.rs`, and `preview.rs`.
3. **FFI, `unsafe`, and observability limits:** `crates/srx-mobile/src/ffi.rs` (`2,305` lines, frozen `8` symbols) holds one global `Mutex` and uses positional `postcard` with no Swift or C codec. Pointer-based `**out_ptr` exports clash with `crates/srx-web/src/wasm_abi.rs` zero-`unsafe` scalar buffers. `srx-mobile` collapses errors to `-4`, drops `SwarmTraceExt`, and leaves `control_events` unbounded. `deny.toml` bans `MPL-2.0` `cbindgen` and `uniffi`.
4. **Security boundary and renderer isolation risks:** Naive standalone extraction creates fail-open ambient-UID binaries (violating `P-02`). In-process OS WebViews risk `LGPL` linkage (`deny.toml` bans `webkit2gtk-sys`, `gtk4-sys`, and `mupdf`) and break `TrustedChromeVault` isolation. Unchecked reuse of Track B `Prangri` breaches [ADR-0009](../adr/0009-shulini.md) and `K-INV-15`.
5. **Workspace freeze, org drift, and solo-maintainer bandwidth:** Root `Cargo.toml` holds `44/44` members (`38` GA core crates). `srx-docgen` checks `ROADMAP_PARTITION_DRIFT` and `VERSION = 0.0.1`. Creating `9` standalone binaries (`Core 4` plus `5` secondary extractable domains) starves Checkpoints `0E`–`0J`, `M2`, and `M3`. Legacy `SharbhDev` strings in `Cargo.toml`, `.gitmodules`, `ci.yml`, `.agents/`, `validate.rs`, `adr/`, and [rewrite.md](./rewrite.md) conflict with `Tantrh`.

---

## Goals

* **Dedicated `apps/<name>/` submodule layout:** Place all `14` applications in public `Apache-2.0` `Tantrh/<name>` GitHub repositories submoduled at `apps/<name>/` under the `20`-submodule HTTPS allowlist in `tools/srx-xtask/src/validate.rs`. Keep `deny.toml` `allow-git = []` intact.
* **Live path-linked consumption:** Consume extracted Layer 0 crates directly via relative `path = "../../apps/<name>/..."` dependencies inside Sharbh manifests (`mandrh/`, `prangri/`, and `shulni/` stay strictly forbidden in `arch.rs`). Dev and CI run `git submodule update --init apps/*`.
* **Pure Layer 0 `Core 4` seams:** Compile `srx-editor`, `srx-pty`, `srx-webview`, and `srx-kit` (`--no-default-features --lib`) on `wasm32-unknown-unknown`. Enforce `#![forbid(unsafe_code)]`, zero `srx-*` dependencies, and injected `EngineClock` and `EngineTelemetrySink`.
* **Fail-closed capability injection:** Keep input hygiene (`OSC 8` and `52`, BiDi strip, SSRF CIDR rules, `K-INV-12` redaction) unconditional inside Layer 0. Single-source `K-INV-12` rules via `srx-xtask` parity checks.
* **Single unified VT and single canonical chat reducer:** Retire `srx-ui::terminal`'s duplicate `alacritty_terminal` wrapper. Converge `srx-kit::chat_dag` onto [workbench.md](./workbench.md)'s `pulldown-cmark` sealed-and-tail IR with per-node `TrustRank`, `seq: u64`, `SnapshotReplace`, and a `64 KiB` tail cap.
* **Full Wave 1–2 scope:** Complete `OQ-APP-1` local offsets in `srx-editor` in Wave 1. Deliver all four multicall standalone modes (`terminal`, `editor`, `chat`, `browser`) through `srx`, `srx-ui`, and `srx-tui` in Wave 2.
* **Unified purity wall and rollback safety:** Unify `cargo xtask wall check` with `tools/srx-xtask/src/gui.rs::run_wall` with full parity against `.github/workflows/ci.yml:146-326`. Keep `srx-proto` opcodes, SQLite DDL, and `V01_DESKTOP_BINS` unchanged during in-workspace extraction.
* **Deferred post-`M3` dual-lane FFI and `Tantrh` graduation:** Gate `*-ffi` leaves and the `8`-point `Tantrh` `crates.io` graduation on `M2`, `M3`, `OQ-S3`, and external consumer demand.

---

## Non-Goals

* Zero non-`Tantrh` GitHub URLs and zero `allow-git` relaxation in `deny.toml`.
* Zero Track A dependency on Track B (`mandrh/`, `prangri/`, `shulni/`) before `M4` and `G14` pass.
* Zero in-process OS WebViews (`WKWebView`, `WebView2`, `WebKitGTK`), `mupdf`, or CDP backends inside `srx-ui` or Layer 0 `browser_core`.
* Zero competing SQLite storage inside `chat_dag`; `srxd` and `srx-store` remain the sole writer of `srx-kernel.db` and `HolisticCheckpoint`.
* Zero fail-open confinement and zero raw unversioned `postcard` structs as a public C ABI.
* Zero Track A dependency on Track B `Prangri` before `M4` and `G14` pass.
* Zero standalone `Outliner/Notes` crate and zero `9` separate signed desktop installer binaries pre-`v0.1.0`.

---

## Open Questions

* **`OQ-APP-1` (Closed — Coordinate-type ownership):** `srx-editor` owns local `#[repr(transparent)]` coordinate newtypes and local `diff.rs` `Oid`/`TrustRank` adapters under `--no-default-features`. Its default `ade` feature bridges to `srx-proto` via `From` and `TryFrom`. Wave 1 updates `crates/srx-ui/src/{zed_ai.rs,workspace.rs}` so `srx-proto` stays a pure leaf.
* **`OQ-APP-2` (Closed — Post-`M3` multi-engine Swift and iOS packaging):** Pre-graduation multi-engine iOS and Swift builds ship one umbrella `srx-ffi` `.xcframework` to prevent duplicate Rust `std` `staticlib` collisions. Post-graduation `Tantrh` repositories ship disjoint `cdylib` `.xcframework` artifacts.
* **`OQ-APP-3` (Open — External ABI prefix under `OQ-S3`):** Hold `libsrx_*` prefixes pending Juniper Networks Class 9 and 42 review ([ADR-0019](../adr/0019-licensing.md)). Alternatively, adopt per-engine `Tantrh` prefixes (`libshankh_*`, `libgranth_*`, `libsutrh_*`, `libnetrh_*`) from the Naming Catalog after trademark clearance.

---

## Critical User Journeys (CUJs)

### CUJ 1: Headless Layer 0 Compilation and `wasm32` Embedding

* **Given:** A Rust or `wasm32` host needs `srx-editor`, `srx-pty::vt_core`, `srx-webview::browser_core`, or `srx-kit::chat_dag` with zero `srxd`.
* **When:** The host compiles with `--no-default-features --lib` and injects `EngineClock`, `SecretRedactor`, `PolicyGate`, `EgressGuard` (where needed), and `EngineTelemetrySink`.
* **Then:** `cargo check --target wasm32-unknown-unknown --no-default-features --lib` passes with `#![forbid(unsafe_code)]`, zero `srx-*` edges, and unconditional hygiene.

### CUJ 2: Standalone Focus Mode via Multicall Shell (`srx`, `srx-ui`, `srx-tui`)

* **Given:** A developer launches `srx --app <terminal|editor|chat|browser>` outside an ADE session.
* **When:** `srx` spawns `srx-ui --app <mode>` on graphical hosts, or falls back to `srx-tui --app <mode>` on headless terminals.
* **Then:** Only the selected engine mounts (`0 MiB` unmounted overhead), `AirgapLocal` applies unless `--allow-loopback-origin` is set, and chrome shows `Standalone: LocalHost`.

### CUJ 3: Confined ADE Mount Without Split-Brain State

* **Given:** A full Sharbh ADE session runs under `srxd`.
* **When:** The user runs chat turns, edits files, opens a terminal, and previews a web URL.
* **Then:** `srx-kit::chat_dag` projects `srx-kernel.db` with `HolisticCheckpoint` and per-node `TrustRank`. `srx-pty` streams double-buffered SHM with `ReconnectSecret`. `srx-webview::worker` runs out-of-process while `TrustedChromeVault` stays strictly inside `srxd`.

### CUJ 4: Post-`M3` Non-Rust Swift, C, and Wasm Embedding via Dual-Lane FFI

* **Given:** A post-`M3`, post-`OQ-S3` external Swift, C, or Wasm host embeds a graduated Core Engine.
* **When:** The host sends a versioned size-prefixed command generated from the single schema in `srx-xtask`.
* **Then:** Native hosts read double-buffered flat `#[repr(C)]` POD viewports with per-handle locks and bounded `ERR_BACKPRESSURE` queues. Wasm hosts use zero-`unsafe` scalar buffers or `WASI 0.3` WIT interfaces with `trace_id` and `*_stats()`.

### CUJ 5: Mechanical `Tantrh` Repository Graduation and Clean Rollback

* **Given:** A Core Engine passes all `8` graduation gates after `M2` and `M3`.
* **When:** Sharbh extracts the Layer 0 crate to `https://github.com/Tantrh/<repo>`, publishes to `crates.io`, and swaps `path` to SemVer in one PR.
* **Then:** `cargo deny check` passes with `allow-git = []` and zero new `.gitmodules` entries. Zero opcodes or SQLite DDL change, and rollback uses `git revert`.

---

## Technical Plan (Architecture)

### 1. Three-Layer Stratification and Cargo Feature Walls (`+0` Crates in `v0.1.0`)

Sharbh isolates application engines inside the existing `44`-member workspace. Default Cargo features preserve ADE behavior. `--no-default-features --lib` compiles each Layer 0 engine with zero `srx-*` dependencies and `#![forbid(unsafe_code)]`.

Arrows in the diagram point downward from dependent crate to compile-time dependency:

```mermaid
flowchart TD
    subgraph L2["Layer 2: Surfaces and Post-M3 FFI Leaves"]
        SHELL["srx / srx-ui / srx-tui (kit-shell, kit-ade, gpui_app.rs)"]
        OTH["srx-web / srx-mobile (Frozen 8-Symbol ABI) / srx-drive"]
        FFI["Post-M3 *-ffi Leaves (Dual-Lane ABI, Tantrh crates.io)"]
    end

    subgraph L1["Layer 1: Isolated OS Peers and Drivers (Default Features)"]
        DAEMON["srxd / srx-store (SQLite, Cedar, TrustedChromeVault, HolisticCheckpoint)"]
        MUX["srx-pty::mux (OS PTY, ReconnectSecret, srx-pty-sys Safe SHM)"]
        WEB["srx-webview::worker (Out-of-Proc CDP/WebView, Zero Vault Custody)"]
        SEC["Secondary Internal Seams (srx-vcs, srx-debug, srx-index)"]
    end

    Hooks["Local Fail-Closed Hook Traits (EngineClock, SecretRedactor, PolicyGate, EgressGuard, EngineTelemetrySink)"]

    subgraph L0["Layer 0: Pure Engines (no-default-features, wasm32-clean, forbid unsafe)"]
        ED["srx-editor (Rope, Local Offsets, Diff, Search, Outliner Parser)"]
        VT["srx-pty::vt_core (vte 0.15 wasm32 / alacritty_terminal native)"]
        BR["srx-webview::browser_core (Epoch Refs, SSRF, CSP, Vault Blocklist)"]
        CH["srx-kit::chat_dag (ConversationDag, pulldown-cmark IR)"]
    end

    L2 --> L1
    L2 --> L0
    L1 --> L0
    L1 --> Hooks
    ED --> Hooks
    VT --> Hooks
    BR --> Hooks
    CH --> Hooks
```

| Existing Crate | Layer 0 (`--no-default-features --lib`) | Layer 1 / ADE Default Features | Coupling Severed |
| :--- | :--- | :--- | :--- |
| `crates/srx-editor` | `RopeBuffer`, `TextBuffer`, `diff`, `search`, `modal`, `paged`, `markdown`, `multibuffer`, local offsets (`ByteOffset`..`ByteSpan`), local `Oid`/`TrustRank` adapters | `native-ts`, `ade` (`tree-sitter`, `srx-proto` `From`/`TryFrom` bridges) | Moves offsets and `diff.rs` `Oid`/`TrustRank` local (`OQ-APP-1`); updates `Cargo.toml:98` and callers |
| `crates/srx-pty` | `vt_core`: `VtBackend` (styled cells, scrollback, `alt_screen`, selection, real `dirty_rows`), `vte 0.15` grid on `wasm32`, `alacritty_terminal 0.26` under `cfg(not(target_arch = "wasm32"))`, `DropPasteGuard`, `PackedViewportFrameV1`, `EscapeGuard`, `validate_osc8_link`, `SanState` | `mux` (`[[bin]] required-features = ["mux"]`, `BoundedOscParser`, `srx-pty-sys` safe SHM copy-out, `UnixPtyServer`, `ReconnectSecret`, `srx-proto`, `srx-policy`) | Retires duplicate `alacritty_terminal` wrapper in `srx-ui::terminal.rs`; adds `srx-pty` to root `[workspace.dependencies]` |
| `crates/srx-webview` | `browser_core`: `IsolatedWebviewEngine`, `@eN` `frame_epoch`, `DEFAULT_VAULT_BLOCKED_DOMAINS`, `is_vault_domain_blocked`, full `ssrf.rs` parity, `LinkPreviewCard`, `PluginUiFrameSpec` local byte cap, PDF metadata + injected `SecretRedactor`, `WebviewError`, CDP codec | `worker` (`[[bin]] required-features = ["worker"]`, UDS IPC, `srx-sandbox`, `srx-policy`, out-of-process `CdpBackend` and OS WebView shells; zero `TrustedChromeVault`) | Severs `srx-kit`, `srx-proto`, `srx-policy`, `srx-sandbox`, and `std::fs` from Layer 0; keeps `TrustedChromeVault` inside `srxd` |
| `crates/srx-kit` | Pure `chat_dag` and `no_std` primitives only (zero `srx-proto`, `srx-icons`, `srx-policy`, `std::fs`, or unconditional `serde/std`) | `kit-shell` (`breakpoints`, `density`, `fonts`, `i18n`, `morph`, `types`) and default `kit-ade` (`airgap`, `eval`, `hotexit`, `identity`, `mcp_host`, `mesh`, `plan`, `workbench`, `srx-proto`, `srx-policy`) | Fixes `--no-default-features` vs. additive feature conflict; updates root `Cargo.toml:104`, callers, and `ci.yml:68-70` |
| `crates/srx-vcs` *(Secondary Internal Seam)* | Pure diff, hunk, and graph helpers | `srx-sys` CoW clones, `srx-policy`, `gix`, `git` CLI (`zlib-rs` `NOTICE` retained) | Keeps Layer 0 pure; defers `crates.io` publish post-`M3` |
| `crates/srx-debug` *(Secondary Internal Seam)* | Pure DAP frame codec and disassembly formatter | `srx-store`/`rusqlite`, `srx-kernel`, `srx-sandbox`, `srx-policy`, `libc` | Isolates `rusqlite` and `libc` from pure codec |
| `crates/srx-index` *(Secondary Internal Seam)* | Fuzzy and grep stay in `srx-editor::search` | Default `store` feature (`srx-index-sys`, `srx-onnx`, `rusqlite`, `tokio`, `srx-policy`) | Keeps `rusqlite`, `ort`, and `tokio` out of `srx-ui` |

**Publish-readiness model:** During `v0.1.0`, `default = [Layer1]` stays in place inside the workspace. Cargo rejects `cargo publish` when any optional dependency uses an unpublished relative `path`. Post-`M3` graduation therefore extracts each Layer 0 library into its standalone `Tantrh/<repo>` `Cargo.toml` with zero workspace `path` edges before `cargo publish`.

`Diff/Review` stays inside `srx-editor::diff`. The `Outliner/Notes` dual-grammar parser (`Markdown` and `Org-mode`) stays inside `srx-editor`, with its graph index inside `srx-index`.

### 2. Fail-Closed Capability Injection, Live Symbol Safety, and SSRF Parity

Each Layer 0 crate defines only the local hook traits it calls (`<= 40` lines per crate). Non-colliding names prevent conflicts with `srx_kit::EffectIntent`, `srx_editor::macros::MonotonicClock`, and `srx_kit::mcp_host::UiTelemetrySink`.

```rust
pub trait PolicyGate: Send + Sync {
    fn authorize(&self, intent: &EngineEffectIntent) -> PolicyDecision;
}

pub trait SecretRedactor: Send + Sync {
    fn redact_str(&self, input: &str) -> RedactOutcome;
}

pub trait EgressGuard: Send + Sync {
    fn check_host(&self, host: &str, ip: Option<core::net::IpAddr>) -> EgressDecision;
}

pub trait EngineClock: Send + Sync {
    fn now_ns(&self) -> u64;
}

pub trait EngineTelemetrySink: Send + Sync {
    fn record_metric(&self, name: &'static str, value: u64);
    fn record_event(&self, event: EngineDiagEvent);
}
```

* **Minimal per-crate hook sets:** `srx-editor` and `srx-pty::vt_core` omit `EgressGuard`. Only `srx-webview::browser_core` (and outbound `chat_dag` link checks) require `EgressGuard`.
* **Clock bridge:** `EngineClock::now_ns` uses `core::u64` nanoseconds and adapts cleanly over `srx_editor::macros::MonotonicClock::elapsed_ms`.
* **`core::net::IpAddr`:** This type keeps trait signatures `no_std`-compatible.
* **`DenyAllGate`:** Default `PolicyGate` returns `PolicyDecision::Deny` for every side-effect intent.
* **Single-sourced `K-INV-12` redactor:** Layer 0 crates carry a linear-time fallback redactor synchronized by `cargo xtask wall check` against `srx-policy::LinearSecretMatcher` (covering `SRX-RK1-`, `Bearer `, BiDi-stripped rescan, and Aho-Corasick equivalence). ADE mode injects `srx-policy::LinearSecretMatcher` directly. This closes drift in `crates/srx-kit/src/secret_compat.rs`.
* **`AirgapDenyGuard` (`ssrf.rs` parity):** Default `SsrfPolicy::AirgapLocal` denies all IPs and unresolved `ip: None` hosts (fail-closed against DNS rebinding). Explicit allowlisted modes still block `0.0.0.0/8`, `127.0.0.0/8`, `::1/128`, RFC 1918 ranges, `100.64.0.0/10`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`, NAT64/6to4/Teredo, `*.localhost`, and `metadata.google.internal`. Local development uses port-pinned and origin-pinned `--allow-loopback-origin <http://127.0.0.1:PORT>`, never a blanket loopback bypass.

Unconditional Layer 0 input hygiene runs regardless of host configuration:

* **Shared BiDi and invisible-character scrubber:** Unifies `is_invisible_format` helpers from `crates/srx-pty/src/lib.rs` and `crates/srx-webview/src/lib.rs`.
* **`srx-pty::vt_core`:** Drops `OSC 52` clipboard reads, checks `OSC 8` Punycode and BiDi marks, caps `OSC` metadata at `4,096 B`, caps inline images at `64 MiB` LRU, and executes `DropPasteGuard` newline checks.
* **`srx-webview::browser_core`:** Enforces monotonic `frame_epoch` `@eN` handles, opaque-origin `ui://` CSP, `DEFAULT_VAULT_BLOCKED_DOMAINS`, full SSRF checks, and zero foreign-browser cookie or password access.
* **`srx-kit::chat_dag`:** Enforces `StreamLayoutBudget`, invokes the `4,096 B` `CAS`-spill callback, caps mutable Markdown tails at `64 KiB`, and sanitizes links and BiDi controls.

### 3. Canonical `chat_dag` Reducer and Converged `pulldown-cmark` Streaming IR

`srx-store` (`srx-kernel.db`) remains the sole SQLite writer for conversation history and two-phase `HolisticCheckpoint` rewind. `srx-kit::chat_dag` lifts [workbench.md](./workbench.md)'s `pulldown-cmark` sealed-and-tail streaming Markdown IR (`crates/srx-ui/src/gpui/markdown.rs`) into one shared pure reducer:

```rust
pub struct ConversationDag<M> { /* append-only UUIDv7 nodes, parent/fork edges, rewind cursor */ }

pub struct ChatEnvelope<M> {
    pub seq: u64,
    pub event: ChatInputEvent<M>,
}

pub enum ChatInputEvent<M> {
    TurnStart { turn_id: u128, parent_id: Option<u128>, trust: TrustLevel, meta: M },
    TextDelta { turn_id: u128, chunk: String },
    ReasoningDelta { turn_id: u128, chunk: String },
    ToolCall { turn_id: u128, call_id: u128, name: String, trust: TrustLevel, summary: String },
    ToolOutputSpillRef { turn_id: u128, call_id: u128, trust: TrustLevel, digest: [u8; 32], preview: String },
    SnapshotReplace { last_seq: u64, nodes: Vec<ChatNodeSnapshot<M>> },
    TurnEnd { turn_id: u128 },
    Cancel { turn_id: u128 },
    RewindTo { node_id: u128 },
}
```

* **Per-node `TrustRank` preservation:** Every `TurnStart`, `ToolCall`, and `ToolOutputSpillRef` carries explicit `trust: TrustLevel` outside `M`. Passing `M = ()` across FFI never erases `UntrustedExternal` taint.
* **Replay ring parity:** Monotonic `seq: u64` and `SnapshotReplace` match `srxd`'s `256`-event replay ring cleanly.
* **Bounded streaming tail:** `feed_chunk(&str) -> Vec<MdBlockDelta>` yields immutable sealed `pulldown-cmark` blocks plus one mutable tail capped at `64 KiB` (force-seal on overflow to eliminate `O(N^2)` DoS). Pluggable syntax callback `Fn(&str, &str) -> Vec<SyntaxSpan>` keeps `tree-sitter` out of `srx-mobile` and `srx-web`.
* **Single projection path:** `srx-ui` (`self.oc`), `srx-tui`, `srx-web`, and `srx-mobile` render projections from `chat_dag` with zero separate DAG state.

### 4. Multicall Standalone Shell (All Four Modes) and Safe `DirectSurfaceSlot`

Sharbh ships standalone focus modes through existing multicall binaries instead of `9` separate signed desktop installers. `srx --app <mode>` invokes `srx-ui --app <mode>` on graphical hosts and falls back to `srx-tui --app <mode>` on headless or SSH terminals:

| Mode | Runtime Path Without `srxd` | Fail-Closed Limits | Live Daemon Opt-In |
| :--- | :--- | :--- | :--- |
| `--app terminal` | `srx-pty::vt_core` plus local PTY child (`srx-pty::mux`) | `OSC 52` drop, `DropPasteGuard`, zero ambient secret env | `--attach-daemon` attaches `srxd` session |
| `--app editor` | `srx-editor` local buffer, diff, search, and Outliner parser | `DenyAllGate`, `AirgapLocal`, zero network egress | `--attach-daemon` enables `Cedar` and index |
| `--app chat` | Offline `srx-kit::chat_dag` viewer and composer over local `.jsonl`/`.md` files | Zero network egress, zero LLM keys, zero SQLite write | `--attach-daemon` routes live turns through `srxd` |
| `--app browser` | Ephemeral out-of-process `srx-webview::worker` (`browser_core` plus CDP/WebView) | Zero `TrustedChromeVault`, zero foreign cookies, `AirgapLocal` | `--allow-loopback-origin <http://127.0.0.1:PORT>` permits one local target |

* **Safe `DirectSurfaceSlot` SHM semantics:** Raw `PROT_READ` shared memory reads during concurrent writer updates cause Rust UB and macOS `SIGBUS` truncation hazards. `srx-pty-sys` isolates SHM mapping behind a double-buffered atomic seqlock generation counter, explicit length verification, and bounded volatile copy-out (`copy_frame_into(&mut FrameBuf)`).
* **Live GPUI `0.3.0` wiring:** `SurfaceBackend` (`crates/srx-ui/src/backend.rs`) remains the software smoke raster seam. Live desktop windows in `crates/srx-ui/src/gpui_app.rs` paint `DirectSurfaceSlot` buffers inside a custom GPUI `Element` pass. Track A holds zero Cargo edge to `./prangri` until `M4` and `G14` pass ([ADR-0009](../adr/0009-shulini.md), `K-INV-15`).
* **Posture disclosure:** Chrome renders `Standalone: LocalHost` (or `Standalone: PinnedLoopback` when `--allow-loopback-origin` applies) vs. `ADE: Cedar + Sandbox` when attached to `srxd`.

### 5. Deferred Post-`M3` Dual-Lane FFI Contract (`*-ffi` Leaves and `wasm32` ABI)

Public FFI leaves stay gated behind `M2` (`v0.1.0` GA), `M3` (`>= 3` paid contracts), and `OQ-S3` trademark resolution.

* **Engine and FFI-leaf split:** Every Layer 0 engine stays `rlib`-only with `#![forbid(unsafe_code)]`. Native C-ABI lives solely in narrow `*-ffi` leaves (`#![deny(unsafe_code)]`, `unsafe` restricted to `src/ffi.rs`, listed in `UNSAFE_DENY_ALLOWLIST` with an automated boundary check matching `check_srx_web_unsafe_boundary`).
* **Namespaced 8-symbol control plane:** Each leaf exports `<prefix>_abi_version`, `<prefix>_create`, `<prefix>_destroy`, `<prefix>_send_frame`, `<prefix>_poll_event`, `<prefix>_stats`, `<prefix>_last_error`, and `<prefix>_free_buf`.
  * Global handle tables hold a lock only for `O(log N)` lookup; frame calls lock per-handle `Arc<Mutex<EngineSession>>`.
  * `control_events` caps size and returns `ERR_BACKPRESSURE` when full. `delta_events` evicts oldest entries and increments `dropped_deltas` read via `*_stats()`.
  * Wire DTOs permit fixed-width integers (`u32`, `u64`) only. `usize` and `isize` are forbidden.
  * Every command frame uses a single-schema header plus `#[repr(C)]` size-prefixed or versioned JSON/TLV payload emitted by `tools/srx-xtask/src/ffi_header.rs` (zero hand-written Swift or C `postcard` decoder). Extensions set `EXT_TLV_MUST_UNDERSTAND = 0x8000` with append-only `#[repr(u16)]` discriminants.
  * Errors return `(error_category, error_subcode)` pairs plus redacted panic locations instead of collapsing to `-4`.
* **Hot data plane:** High-rate viewport reads (`60–360 Hz` terminal grids, `< 8 ms` editor viewports) expose double-buffered flat `#[repr(C)]` POD snapshots (`PackedViewportFrameV1`-style) with zero per-frame serialization.
* **Separate `wasm32` ABI:** `wasm32` targets expose zero-`unsafe` scalar linear-memory scratch buffers (matching `crates/srx-web/src/wasm_abi.rs`) or `WASI 0.3` WIT interfaces (`srx-wit`).
* **Headers and multi-engine packaging (`OQ-APP-2` closed):** Pure-Rust `tools/srx-xtask` emits and golden-checks `include/*.h` and Swift/C codec bindings (zero `MPL-2.0` `cbindgen` or `uniffi`). CI compiles C11 (`-std=c11 -Wall -Wextra -Werror`) and MSVC (`cl /W4 /WX`) harnesses. Pre-graduation multi-engine iOS and Swift builds ship one umbrella `srx-ffi` `.xcframework`; post-graduation `Tantrh` repositories ship disjoint `cdylib` `.xcframework` artifacts.

### 6. Unified Purity Wall (`cargo xtask wall check` and `gui.rs::run_wall`)

`cargo xtask wall check` integrates with `cargo xtask arch check` ([ADR-0034](../adr/0034-rings.md)) and extends `tools/srx-xtask/src/gui.rs::run_wall` (zero duplicate runner). Before CI removes the bash wall loop at `.github/workflows/ci.yml:146-326`, parity tests confirm all roughly `35` per-crate `K-INV-15` walls, `.from_env(` bans, and ambient credential scans remain active.

| Tier | Scope / Crates | Hard Enforcement Rule |
| :--- | :--- | :--- |
| **`Layer0Pure`** | `srx-editor`, `srx-pty`, `srx-webview`, `srx-kit` (`--no-default-features --lib`) | Forbids `srxd`, `srx-proto`, `srx-policy`, `srx-store`, `srx-kernel`, `srx-sandbox`, `srx-ui`, `gpui`, `ratatui`, `rusqlite`, `tokio`, `rustls`, `openssl-sys`, `webkit2gtk-sys`, `gtk4-sys`, `webview2-com`, `mupdf`, `wry`, `tao`, `uniffi`, `cbindgen`, `srx-sn`, and `pn-sbc`. Verifies `K-INV-12` redactor parity against `srx-policy::LinearSecretMatcher`. |
| **`Layer1Driver`** | `srx-webview` (`worker`), `srx-pty` (`mux`), `srx-vcs`, `srx-debug`, `srx-index` | Enforces zero `TrustedChromeVault` custody or opcodes in `srx-webview`, zero UI crates in `srx-pty`, and `deny.toml` `all-features = true` compliance. |
| **`Layer2Surface`** | `srx-kit` (`kit-shell`, `kit-ade`), `srx-ui`, `srx-web`, `srx-tui`, `srx-drive` | Enforces `FORBIDDEN_SURFACE_CRATES`, `FORBIDDEN_GPUI_NATIVE_CRATES`, `check_kit_clock_hygiene`, and `.from_env(` / ambient credential bans. |
| **`PostM3Ffi`** | Active `*-ffi` crates only | Confines `unsafe` to `src/ffi.rs`, forbids `usize` in DTOs, verifies `include/*.h` golden parity, and compiles C11 plus MSVC harnesses. |

### 7. Wave 0 `Tantrh` Normalization and Eight-Point Graduation Gate

Complete one prerequisite normalization PR before any graduation work starts:

* Rename legacy `SharbhDev` references to `Tantrh` (`https://github.com/Tantrh`) across `Cargo.toml`, `.gitmodules` (including SSH-to-HTTPS fix for `mandrh` and `catalog`), `AGENTS.md`, `.agents/rules/sharbh.md`, `.github/workflows/ci.yml:923`, `tools/srx-xtask/src/validate.rs` (including test fixtures), `adr/`, and [rewrite.md](./rewrite.md).
* Align excluded crate counts (`Cargo.toml` `16`), `adr/README.md` statuses and counts (`ADR-0029`), `dossiers/ghostty/README.md` (`Apache-2.0`, [ADR-0005](../adr/0005-vt.md)), and `srx-kit/Cargo.toml` (gate `serde/std`).

Every Core Engine must pass all eight gates before graduation to `https://github.com/Tantrh/<repo>` (post-`M2`, post-`M3`, post-`OQ-S3`):

1. `cargo xtask wall check` passes with zero `srx-*` dependencies under `--no-default-features --lib`.
2. Extracted standalone `Tantrh/<repo>` `Cargo.toml` (zero optional workspace `path` deps) passes `cargo publish --dry-run` and `cargo deny check` with zero `[patch.crates-io]` overrides.
3. `cargo-semver-checks` baseline passes; if FFI exists, golden `v1` C11, MSVC, Swift, and Wasm ABI tests pass.
4. Sovereignty kit is complete: `Apache-2.0` `LICENSE`, `NOTICE` (including `zlib-rs` and `Unicode-3.0`), `DCO`, `REUSE.toml`, `.github/CODEOWNERS` (`**/build.rs`), and `ZERO_ENTITLEMENT_SUBMODULES` check.
5. Dual-consumer proof passes inside `sharbh` (`cargo xtask journeys verify`, `live_daemon_e2e`) and inside one standalone host with zero `srxd`.
6. Single atomic PR swaps `path = "crates/<engine>"` to a SemVer `crates.io` pin with zero opcode or DDL changes, `allow-git = []` intact, zero new `.gitmodules` entries, and clean `git revert`.
7. `Tantrh/.github` reusable provenance workflow, 3-OS CI matrix, `cargo-deny`, ABI harnesses, and `10M`-run fuzz targets are active in the target repository.
8. **External-Demand ROI Gate:** At least `2` non-Sharbh external consumers or one committed external maintainer exist before the repository split starts.

---

## Candidate Application Triage Matrix

All `14` application domains in Sharbh carry one explicit disposition using Archetypes `A` (pure state/parser), `B` (protocol plus OS worker), `C` (codec/query plus native driver), and `Host` (ADE-specific):

| Application | Archetype | Current Crate(s) | Coupling Severed / Blocker | Disposition |
| :--- | :--- | :--- | :--- | :--- |
| **Terminal** (`VT` + Mux) | A (`VT`) + B (`Mux`) | `srx-pty`, `srx-ui::terminal` | Dual `alacritty_terminal`; `wasm32` OS deps; empty `dirty_rows` | Unify VT in `srx-pty::vt_core` (`vte 0.15` `wasm32`, `alacritty_terminal` native); keep `srx-pty::mux` as open [Rex](../dossiers/rex/README.md)-alternative daemon. |
| **Editor** | A (Pure State) | `srx-editor` | `srx-proto` offsets plus `diff.rs` `Oid`/`TrustRank` | Move offsets and `diff.rs` types local behind `ade` (`OQ-APP-1`) in Wave 1; publish first post-`M3` via `crates.io`. |
| **Chat / Agent Thread** | A (`DAG` + `MD`) + Host | `srx-store`, `srx-agent`, `srx-kit`, `srx-ui` | Duplicate MD plan; erased `TrustRank`; missing `seq` | Converge `pulldown-cmark` sealed-and-tail IR (`64 KiB` tail cap) and `ConversationDag<M>` in `srx-kit::chat_dag`; `srxd` stays sole SQLite writer. |
| **Browser / WebView** | B (Protocol + Out-of-Proc) | `srx-webview`, `srx-design` | Hidden `srx-*` edges; `LGPL` bans; vault custody | Split `srx-webview::browser_core` (with `DEFAULT_VAULT_BLOCKED_DOMAINS`) from `worker`; keep `TrustedChromeVault` in `srxd`. |
| **Diff / Review** | A (Pure State) | `srx-editor::diff`, `srx-kit`, `srx-vcs` | Bound to [ADR-0004](../adr/0004-buffer.md) offsets and `ropey` | Keep inside `srx-editor::diff` (optional leaf post-`M3`). |
| **Outliner / Notes** | A (Pure Parser) | [outliner.md](./outliner.md) (no crate) | `44`-member workspace freeze (`38` GA core crates) | Keep dual-grammar parser (`Markdown`, `Org-mode`) inside `srx-editor` and graph index inside `srx-index`. |
| **VCS / Worktree** | C (Read Core + OS Driver) | `srx-vcs` | `srx-sys`, `srx-policy`, `gix`/`zlib-rs`, `git` CLI | Keep internal; optional post-`M3` `crates.io` library with `zlib-rs` `NOTICE`. |
| **Debugger / Profiler** | C (Codec + OS Driver) | `srx-debug` | `srx-store`/`rusqlite`, `srx-kernel`, `srx-sandbox`, `libc` | Keep internal; DAP is already an open wire protocol. Isolate pure DAP codec internally. |
| **Search / CodeGraph** | C (Query + Store) | `srx-index`, `srx-editor::search` | `rusqlite`, `srx-onnx` (`ort`), `tokio` banned in `srx-ui` | Keep fuzzy and grep in `srx-editor`; gate SQLite, ONNX, and SCIP behind `srx-index` default `store` feature. |
| **Doc / Diagram Preview** | A (Pure Layout) | `srx-editor::markdown`, `srx-ui`, `srx-webview` | Batch MD cap; PDF metadata-only | Keep inside `srx-editor` and `srx-webview`. |
| **Task Board / DAG / Kanban** | Host ADE | `srx-kernel`, `srx-kit` | ADE-specific orchestration schema | Keep in `srx-kernel` and `srx-kit` (`kit-ade`). |
| **DB / Tabular Explorer** | Host / Interop | `srx-mcp`, `srx-verify` | External DB targets and `DbIntrospect` | Keep inside `srx-mcp` and `srx-kit`. |
| **Voice / Dictation** | Host Media | `srx-voice`, `srx-onnx` | Audio hardware, `Silero VAD`, `Parakeet`, `Kokoro` | Keep as lazy worker (`v0.1.0` `0I`). |
| **Collab Room** | Host Network | `srx-collab`, `srx-relay` | `iroh`, `loro`, `webrtc-rs`, MLS state | Keep as lazy worker (`v0.1.0` `0H`). |

---

## Proposed Standalone Application Naming Catalog

* **Status:** Locked — All `14` applications use dedicated public `Apache-2.0` `Tantrh/<name>` repositories submoduled at `apps/<name>/` (`ADR-0056`, pending Class 9 / 42 trademark clearance under `OQ-S3` and `OQ-S3(b)`).
* **Naming Strategy:** Pair each domain with one single-word secular Sanskrit craft root matching the `Sharbh` / `Shulni` / `Prangri` / `Tantrh` family. Secular tool nouns avoid deity-name trademark conflicts. Distinct `lib<name>_*` ABI prefixes avoid the Juniper `libsrx_*` hold.

| Domain | Tier | Proposed Name | Secular Root and Meaning | Submodule Path / `Tantrh` Repo / C-ABI Prefix | Plain English Alternate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Terminal** (`VT` + Mux) | Core 4 | **Shankh** | Conch shell (channel, acoustic signal) | `apps/shankh` / `Tantrh/shankh` / `libshankh_` | `term` / `libvt` |
| **Editor** | Core 4 | **Granth** | Bound manuscript, structured text | `apps/granth` / `Tantrh/granth` / `libgranth_` | `text` / `librope` |
| **Chat / Agent Thread** | Core 4 | **Sutrh** | Thread, stitched sequence | `apps/sutrh` / `Tantrh/sutrh` / `libsutrh_` | `thread` / `libdag` |
| **Browser / WebView** | Core 4 | **Netrh** | Lens, eye (viewport inspection) | `apps/netrh` / `Tantrh/netrh` / `libnetrh_` | `browse` / `libview` |
| **Diff / Review** | Secondary | **Bhedh** | Delta, distinction | `apps/bhedh` / `Tantrh/bhedh` / `libbhedh_` | `diff` / `libpatch` |
| **Outliner / Notes** | Secondary | **Kramh** | Ordered hierarchy, outline | `apps/kramh` / `Tantrh/kramh` / `libkramh_` | `outline` / `libnotes` |
| **VCS / Worktree** | Secondary | **Shakh** | Branch, worktree limb | `apps/shakh` / `Tantrh/shakh` / `libshakh_` | `branch` / `libvcs` |
| **Debugger / Profiler** | Secondary | **Shodh** | Inspection, inquiry, trace | `apps/shodh` / `Tantrh/shodh` / `libshodh_` | `trace` / `libdap` |
| **Search / CodeGraph** | Secondary | **Suchi** | Index, needle, pointer list | `apps/suchi` / `Tantrh/suchi` / `libsuchi_` | `index` / `libgraph` |
| **Doc / Diagram Preview** | Host | **Chitr** | Diagram, rendered plate | `apps/chitr` / `Tantrh/chitr` / `libchitr_` | `preview` |
| **Task Board / DAG** | Host | **Vyuhh** | Ordered array, formation | `apps/vyuhh` / `Tantrh/vyuhh` / `libvyuhh_` | `board` |
| **DB / Tabular Explorer** | Host | **Sarni** | Table, ledger grid | `apps/sarni` / `Tantrh/sarni` / `libsarni_` | `grid` |
| **Voice / Dictation** | Host | **Swarh** | Voice tone, acoustic wave | `apps/swarh` / `Tantrh/swarh` / `libswarh_` | `voice` |
| **Collab Room** | Host | **Sabha** | Assembly, shared room | `apps/sabha` / `Tantrh/sabha` / `libsabha_` | `room` |

---

## Alternatives Considered

### Alternative A: Full SemVer C ABI on Every Extracted App Library (Literal `libghostty` Model)

* **Pros:** Gives direct typed C handles to Swift, C, C++, Go, and Python embedders without custom codecs.
* **Cons:** Expands `#![deny(unsafe_code)]` FFI leaves across `4` to `9` crates without `MPL-2.0` `cbindgen` or `uniffi`. Triggers multi-`staticlib` Rust runtime symbol collisions and multiplies 3-OS CI and `10M`-run fuzz costs.
* **Reason for Rejection:** This model exceeds pre-`M3` solo-maintainer bandwidth and safety walls. Deferred post-`M3` dual-lane `*-ffi` leaves replace it.

### Alternative B: Pure-Rust Internal Crates Only With Zero External ABI Path

* **Pros:** Requires zero `unsafe` FFI code, zero C header files, and the smallest CI matrix.
* **Cons:** Blocks Swift, C, and non-Rust embedders permanently even after `v1.0.0` stabilization.
* **Reason for Rejection:** Sharbh preserves an explicit post-`M3` external embedding path via `*-ffi` leaves and `WASI 0.3` WIT.

### Alternative C: Dedicated `Tantrh/<app>` Submodules at `apps/<name>/` (Adopted Amendment)

* **Pros:** Gives each of the `14` applications a dedicated public `Apache-2.0` repository, clear ownership, and single-source live path-linked Layer 0 crates inside `sharbh`.
* **Cons:** Requires initializing `apps/*` submodules in dev and CI and expanding the `ADR-0019` allowlist from `6` to `20` HTTPS `Tantrh` repositories.
* **Reason for Decision:** Adopted under the `ADR-0056` amendment. `ALLOWED_APP_SUBMODULES`, `ZERO_ENTITLEMENT_SUBMODULES`, `SKIP_DIRS`, and `wall.rs` keep supply-chain and zero-entitlement boundaries enforced while `deny.toml` keeps `allow-git = []`.

### Alternative D: Monorepo-Only Forever With Zero Graduation Path

* **Pros:** Keeps one CI pipeline and one `VERSION` file permanently.
* **Cons:** Blocks independent release cadence if a stabilized Core Engine gains external maintainers post-`v1.0.0`.
* **Reason for Rejection:** The `8`-point `Tantrh` `crates.io` Graduation Gate preserves future spin-out without pre-`v0.1.0` churn.

### Alternative E: Self-Contained Servo or Blitz Browser Engine and Bundled-LLM Chat Runtime

* **Pros:** Removes OS WebView process boundaries and lets standalone chat call LLMs without `srxd`.
* **Cons:** Turns `browser_core` into a multi-year layout and JS engine project. Pulls `LGPL` or heavy dependencies, duplicates `srx-llm`, `srx-proxy`, and `Cedar` custody, and breaks the `0 MiB` idle browser RSS budget.
* **Reason for Rejection:** `browser_core` stays a pure protocol, policy, and epoch engine over out-of-process drivers. `chat_dag` stays a pure DAG and streaming Markdown reducer while `srxd` keeps LLM, proxy, and policy custody.

### Alternative F: Pre-`v0.1.0` Extraction of `9` Standalone GUI Binaries With Opt-In `Cedar` / `AirgapLocal`

* **Pros:** Produces a separate executable per application from day 1.
* **Cons:** Violates Rank 1 [P-02](../principles/confinement.md) fail-closed isolation. Breaks the `44`-member freeze. Duplicates `publish = false` vendored GPUI packaging across `9` binaries.
* **Reason for Rejection:** Multicall focus modes (`srx --app <mode>`) deliver standalone UX with `+0` crates and `+0` installers.

### Alternative G: Core 4 Only With Zero Secondary Seam Planning

* **Pros:** Shrinks initial design scope.
* **Cons:** Leaves `Diff/Review`, `Outliner/Notes`, `VCS/Worktree`, `Debugger`, and `Search/CodeGraph` ambiguous. Invites duplicate code across five crates.
* **Reason for Rejection:** Explicit secondary-seam dispositions keep `Diff` and the `Outliner` parser inside `srx-editor`.

### Alternative H: Make `srx-proto` Depend on `srx-editor`

* **Pros:** Deletes `From` and `TryFrom` adapter impls for `ByteOffset` through `ByteSpan`.
* **Cons:** Breaks `srx-proto`'s leaf-contract wall ([specs/README.md](../specs/README.md)) by pulling `ropey` and `regex` into every workspace crate and daemon binary.
* **Reason for Rejection:** `OQ-APP-1` keeps `srx-proto` a pure leaf. `srx-editor` owns local coordinate newtypes under `--no-default-features` and bridges behind `ade`.

---

## Non-Functional Requirements

### Security and Privacy

* **Fail-closed defaults:** Standalone and ADE modes enforce Rank 1 `P-02` defaults (`DenyAllGate`, `AirgapDenyGuard` with `ssrf.rs` parity, fail-closed `ip: None`, and `K-INV-12` secret redactors).
* **Unconditional Layer 0 hygiene:** Engines enforce `OSC 52` drops, `OSC 8` Punycode and BiDi checks, `4,096 B` OSC caps, `64 MiB` image LRU caps, `64 KiB` Markdown tail caps, opaque-origin `ui://` CSP, and zero foreign-browser cookie or password access.
* **Isolation walls:** `TrustedChromeVault` stays inside `srxd` with zero custody or IPC inside `srx-webview::worker`. `srx-ui` and Layer 0 crates hold zero `libwebkit*`, `libgtk*`, `WebView2`, `mupdf`, or `openssl-sys` linkage. Track A carries zero dependency on Track B `Prangri` before `M4` and `G14`.
* **`unsafe` discipline:** Layer 0 crates enforce `#![forbid(unsafe_code)]`. Safe SHM copy-out stays inside `srx-pty-sys`. Post-`M3` `*-ffi` leaves confine `unsafe` solely to `src/ffi.rs` under `UNSAFE_DENY_ALLOWLIST`.

### Performance, Footprint, and Portability

* **Memory budgets:** `srxd` stays `< 50 MiB` idle RSS. `srx-pty` stays `< 15 MiB` base RSS. `srx-ui` stays `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS` at `1440p`). Unmounted engines and idle `srx-webview` hold `0 MiB`.
* **Surface budgets:** `srx-web` stays `<= 2.0 MiB` gzip. `srx-mobile` keeps its zero-`srx-editor` wall and frozen `8`-symbol `SRX_MOBILE_ABI_VERSION = 1` contract.
* **Viewport latency:** `srx-editor` scrolls stay `< 8 ms`. `srx-pty` targets `60–360 Hz` (`< 16 ms` echo under floods, `VER-SURF-55`) over `srx-pty-sys` double-buffered SHM (`DirectSurfaceSlot`) and post-`M3` flat `#[repr(C)]` POD snapshots.
* **`wasm32` portability:** All `Core 4` Layer 0 crates pass `cargo check --target wasm32-unknown-unknown --no-default-features --lib`.

### Observability and SRE Debuggability

* **Injected time:** Layer 0 crates accept `EngineClock` and remove direct `SystemTime::now()` calls.
* **Structured diagnostics:** `EngineTelemetrySink` writes to `.srxcap` ring buffers in standalone mode and to `srx-telemetry` in ADE mode. Unstructured `eprintln!` calls leave `srx-webview`.
* **Post-`M3` FFI telemetry:** Control envelopes carry `(trace_id, parent_span_id, op_code)` and return `(error_category, error_subcode)`. Both `control_events` (`ERR_BACKPRESSURE`) and `delta_events` stay bounded, and `*_stats()` reports drop and truncation counts with zero allocation.

### Rollout, Compatibility, and Rollback

* **Conserved `v0.1.0` contract:** Zero net-new workspace crates (`44/44`), zero `srx-proto` opcode changes, zero SQLite DDL changes, and zero `V01_DESKTOP_BINS` or `scripts/sharbh.wxs` mutations occur during in-workspace extraction.
* **Reversible waves:** Every wave and post-`M3` graduation PR reverts via `git revert` with zero data loss.
* **ABI forward skew:** Post-`M3` `*-ffi` control frames keep `N-1` minor forward compatibility via `EXT_TLV_MUST_UNDERSTAND = 0x8000` and append-only `#[repr(u16)]` discriminants.

---

## Detailed Implementation Plan

All changes keep root `Cargo.toml` at `44` workspace members (`38` GA core crates) through `v0.1.0` GA (`M2`).

### Target Files to Create/Modify

#### Wave 0 — Prerequisite Normalization PR (`Complete`: `859d836ae`, [ADR-0056](../adr/0056-apps.md))

> **Status:** Complete on `origin/main`. Legacy `SharbhDev` references in `Cargo.toml`, `.gitmodules` (all `6` HTTPS submodules), `AGENTS.md`, `.agents/rules/sharbh.md`, `ci.yml`, `validate.rs`, `adr/README.md`, and `specs/surfaces.md` were already normalized. Commit `859d836ae` gated `srx-kit` `std` features and aligned `dossiers/ghostty/README.md` (`Apache-2.0`, [ADR-0005](../adr/0005-vt.md)). The follow-up docs commit accepted [ADR-0056](../adr/0056-apps.md), amended the `7` target ADRs, and updated `adr/0019-licensing.md` to `17` excluded `tools/srx-*` crates.

1. `Cargo.toml`, `.gitmodules`, `AGENTS.md`, `.agents/rules/sharbh.md`, `.github/workflows/ci.yml:923`, `design/rewrite.md` `(Modify)` — Replace legacy `SharbhDev` URLs and org text with `Tantrh` (`https://github.com/Tantrh`). Fix `.gitmodules` SSH-to-HTTPS URL for `mandrh` and align `catalog` (`OQ-L2`).
2. `tools/srx-xtask/src/validate.rs` `(Modify)` — Update `ALLOWED_SUBMODULES`, `ZERO_ENTITLEMENT_SUBMODULES`, and test fixtures from `SharbhDev` to `Tantrh`. Reconcile `mandrh` (`OQ-L2`).
3. `adr/README.md`, `adr/0019-licensing.md`, `dossiers/ghostty/README.md`, `specs/surfaces.md` `(Modify)` — Sync excluded crate count (`16`), `adr/README.md` status and `ADR-0029`, `ghostty` license (`Apache-2.0`) and [ADR-0005](../adr/0005-vt.md), and stale `quota-panel.v1.json` refs.
4. `crates/srx-kit/Cargo.toml` `(Modify)` — Gate `serde/std` behind the `std` feature so `--no-default-features --lib` builds cleanly.
5. `adr/0056-apps.md` `(Create — Post-Review)` — Create as next free ADR slot after [ADR-0055](../adr/0055-graphics.md). Amend [ADR-0001](../adr/0001-ui.md), [ADR-0003](../adr/0003-search.md), [ADR-0004](../adr/0004-buffer.md), [ADR-0005](../adr/0005-vt.md), [ADR-0009](../adr/0009-shulini.md), [ADR-0019](../adr/0019-licensing.md), and [ADR-0020](../adr/0020-commercial.md), then run `cargo xtask docs sync`.

#### Wave 1 — Unified Purity Wall and `Core 4` Layer 0 Seams (Post-Checkpoint `0D`, `+0` Crates)

> **Wave 1A Complete (`d6a64cc01` + `wall.rs`):** `crates/srx-editor` compiles cleanly on `wasm32-unknown-unknown --no-default-features --lib` with zero `srx-*` dependencies, local `offsets.rs` and `hooks.rs` (`DenyAllGate`, `LinearFallbackRedactor`, `StaticClock`, `MonotonicClockAdapter`, `NoopTelemetrySink`), and `ade` bridges to `srx-proto`. `cargo xtask wall check` (`tools/srx-xtask/src/wall.rs`) enforces `Layer0Pure`, `K-INV-12` marker parity, and `gui::run_wall`.
>
> **Wave 1B Complete (`f0788d46f` + `9258dc271`):** `crates/srx-pty` compiles cleanly on `wasm32-unknown-unknown --no-default-features --lib` with zero `srx-*` dependencies. Layer 0 owns `hooks.rs`, `viewport.rs` (`PackedViewportFrameV1`), `paste.rs` (`DropPasteGuard`), and `vt_core.rs` (pure `vte 0.15` grid on `wasm32`, `alacritty_terminal` with real `dirty_rows` on native). `crates/srx-pty-sys/src/shm.rs` adds double-buffered atomic seqlock copy-out. `crates/srx-ui` retires direct `alacritty_terminal` and consumes `srx-pty`. `wall.rs` now guards both `srx-editor` and `srx-pty`.
>
> **Wave 1C Complete (`f7cc7b7c7` + `srx-webview` Layer 0):** `TrustedChromeVault` credential custody moves strictly into `crates/srxd/src/vault.rs`. `crates/srx-webview` compiles cleanly on `wasm32-unknown-unknown --no-default-features --lib` with zero `srx-*` dependencies, zero `srx-kit`, zero `zeroize`, and zero `eprintln!` calls. Layer 0 owns `hooks.rs` (`AirgapDenyGuard`, `SsrfPolicy`, `LinearFallbackRedactor`, `EngineClock`, `EngineTelemetrySink`), `browser_core.rs`, `vault.rs` (`DEFAULT_VAULT_BLOCKED_DOMAINS`), `plugin_frame.rs`, `mcp_ui.rs`, `pdf.rs` metadata inspection, and `preview.rs` SSRF checks. `wall.rs` now guards `srx-editor`, `srx-pty`, `srx-webview`, and the `Layer1Driver` vault custody wall.
>
> **Wave 1D Complete (`srx-kit` Layer 0, `Core 4` Done):** `crates/srx-kit` compiles on `wasm32-unknown-unknown --no-default-features --lib` with zero `srx-*` dependencies. Layer 0 owns `hooks.rs`, `markdown.rs` (`64 KiB` tail cap and pluggable syntax callback), and `chat_dag.rs` (`ConversationDag<M>`, explicit `TrustLevel`, `seq: u64`, `SnapshotReplace`, and `4,096 B` CAS spill). `crates/srx-kit/Cargo.toml` splits `kit-shell` and `kit-ade`. `crates/srx-ui` drops direct `pulldown-cmark` and delegates Markdown parsing to `srx-kit::markdown`. `wall.rs` now guards all `Core 4` crates (`srx-editor`, `srx-pty`, `srx-webview`, `srx-kit`) plus `secret_compat.rs` `K-INV-12` parity.
>
> **Wave 1E Complete (CI Cutover — Wave 1 Complete):** `.github/workflows/ci.yml` runs `cargo xtask wall check` for unified `Layer0Pure`, `Layer1Driver`, `K-INV-12`, and `K-INV-15` GUI walls. CI also checks all `Core 4` crates under `--no-default-features` for native builds, `wasm32-unknown-unknown --lib`, and pure tests. The existing `cargo xtask validate --k-inv-15` step stays separate across all CI runners pending cleanup of five pre-existing workspace findings (`srx-editor`, `srx-webview`, and `srx-llm`). Wave 1 is complete.
>
> **Submodule Path-Link Migration Complete:** All four Core 4 Layer 0 engines live in `apps/granth` (`srx-editor`), `apps/shankh` (`srx-pty`), `apps/netrh` (`srx-webview`), and `apps/sutrh` (`srx-kit`). Three pure Secondary engines also live in `apps/shakh` (`srx-vcs`), `apps/shodh` (`srx-debug`), and `apps/suchi` (`srx-index`). Sharbh consumes all seven standalone `Tantrh` repositories via relative `path` dependencies. `wall.rs` checks `apps/{granth,shankh,netrh,sutrh}/src/hooks.rs`, `apps/sutrh/src/secret_compat.rs`, and requires all seven submodules to be initialized. `gui.rs` checks clock hygiene in both `crates/srx-kit/src` and `apps/sutrh/src`. CI workflows initialize all seven submodules after checkout.

6. `tools/srx-xtask/src/gui.rs`, `tools/srx-xtask/src/wall.rs` `(Create/Modify)`, `tools/srx-xtask/src/{lib.rs,main.rs}` `(Modify)` — Extend `gui.rs::run_wall` into unified `cargo xtask wall check` covering `Layer0Pure`, `Layer1Driver`, `Layer2Surface`, and `PostM3Ffi`. Add parity checks for all ~35 per-crate `K-INV-15` walls, `.from_env(` bans, ambient credential scans, and `K-INV-12` redactor parity against `srx-policy::LinearSecretMatcher`.
7. `.github/workflows/ci.yml` `(Modify)` — Replace the bash wall loop (`lines 146-326`) with `cargo xtask wall check` after parity passes. Update `lines 68-70` for explicit `srx-editor` and `srx-kit` features. Add `wasm32-unknown-unknown --no-default-features --lib` checks for all `Core 4` crates.
8. `Cargo.toml` (`lines 98, 104`), `crates/{srx-ui,srx-tui,srx-web,srx-mobile,srx,srx-drive,srx-design}/Cargo.toml` `(Modify)` — Update workspace callers that inherit `default-features = false` on `srx-editor` and `srx-kit` so ADE features stay explicit. Add `srx-pty` to root `[workspace.dependencies]`.
9. `crates/srx-editor/Cargo.toml`, `crates/srx-editor/src/{lib.rs,offsets.rs,diff.rs,hooks.rs}` `(Create/Modify)`, `crates/srx-ui/src/{zed_ai.rs,workspace.rs}` `(Modify)`, `crates/srx-editor/tests/layer0_pure.rs` `(Create)` — Define local `#[repr(transparent)]` coordinate newtypes, local `diff.rs` `Oid`/`TrustRank` adapters, and fail-closed hooks (`PolicyGate`, `SecretRedactor`, `EngineClock`, `EngineTelemetrySink`; no `EgressGuard`). Gate `srx-proto` `From`/`TryFrom` bridges behind default `ade` (`OQ-APP-1`). Update `zed_ai.rs` and `workspace.rs` callers.
10. `crates/srx-pty/Cargo.toml`, `crates/srx-pty/src/{lib.rs,vt.rs,osc.rs,hooks.rs,main.rs}`, `crates/srx-pty-sys/src/shm.rs` `(Create/Modify)`, `crates/srx-pty/tests/vt_core_pure.rs` `(Create)` — Add `required-features = ["mux"]` on `[[bin]]`. Gate `alacritty_terminal = "0.26"` under `cfg(not(target_arch = "wasm32"))` and add a pure `vte 0.15` cell grid for `wasm32`. Complete styled-cell, scrollback, `alt_screen`, selection, and real `dirty_rows` APIs plus `PackedViewportFrameV1` ownership. Lift `DropPasteGuard` from `srx-ui/src/security.rs`. Implement double-buffered atomic seqlock copy-out in `srx-pty-sys/src/shm.rs`.
11. `crates/srx-ui/Cargo.toml`, `crates/srx-ui/src/{terminal.rs,security.rs}` `(Modify)` — Remove direct `alacritty_terminal = "0.26"` from `srx-ui`. Retire duplicate `TerminalScreen` parser logic and consume `srx-pty` (`default-features = false`, `vt_core`).
12. `crates/srx-webview/Cargo.toml`, `crates/srx-webview/src/{lib.rs,types.rs,plugin_frame.rs,pdf.rs,vault.rs,profile.rs,preview.rs,ipc.rs,main.rs,hooks.rs}`, `crates/srxd/src/vault.rs` `(Create/Modify)`, `crates/srx-webview/tests/browser_core_pure.rs` `(Create)` — Add `required-features = ["worker"]` on `[[bin]]`. Sever every hidden `srx-*` edge (`plugin_frame.rs` local byte cap and `TrustRank`, `pdf.rs` injected `SecretRedactor`, `profile.rs`/`preview.rs` local egress types with `ssrf.rs` parity, `WebviewError` replacing `SurfaceError`). Keep `DEFAULT_VAULT_BLOCKED_DOMAINS` and `is_vault_domain_blocked` in Layer 0 `browser_core`. Move `TrustedChromeVault` strictly into `srxd`. Replace `SystemTime::now()` and `eprintln!` with `EngineClock` and `EngineTelemetrySink`.
13. `crates/srx-kit/Cargo.toml`, `crates/srx-kit/src/{lib.rs,chat_dag.rs,markdown.rs,secret_compat.rs,hooks.rs}`, `crates/srx-ui/src/gpui/markdown.rs`, `crates/{srx-ui,srx-tui,srx-web,srx-mobile}/src/*` `(Create/Modify)`, `crates/srx-kit/tests/chat_dag_pure.rs` `(Create)` — Make `--no-default-features --lib` compile pure `chat_dag` and `no_std` primitives only. Put `breakpoints`, `density`, `morph`, `i18n`, `fonts`, and `types` under `kit-shell`, and ADE modules plus native `srx-policy` under default `kit-ade`. Lift `pulldown-cmark` sealed-and-tail IR from `gpui/markdown.rs` with `64 KiB` tail cap, `seq: u64`, `SnapshotReplace`, and per-node `TrustLevel`. Sync `secret_compat.rs` against `LinearSecretMatcher`. Route all four surface projections through `chat_dag`.

#### Wave 2 — Multicall Standalone Shell (All Four Modes) and Secondary Internal Seams (`+0` Crates)

> **Wave 2A Complete (Multicall `--app` Modes and Safe `DirectSurfaceSlot`):** `crates/srx-ui` adds `app_mode.rs` (`StandaloneAppMode`, `RuntimePosture`, strict `validate_pinned_loopback_origin`, single-engine `StandaloneAppSession`, and safe seqlock `DirectSurfaceBridge`) plus the custom GPUI `0.3.0` `DirectSurfaceSlotElement` in `gpui/direct_surface.rs`. `crates/srx-ui` and `crates/srx` support `--app <terminal|editor|chat|browser>`, `--attach-daemon`, `--allow-loopback-origin`, and `--chat-file` with explicit `Standalone: LocalHost`, `Standalone: PinnedLoopback`, or `ADE: Cedar + Sandbox` badges and zero `TrustedChromeVault` access. `srx` falls back to `srx-tui` on headless or SSH hosts and spawns `srx-webview` out-of-process with stripped ambient secret env vars. `V01_DESKTOP_BINS` and `scripts/sharbh.wxs` stay byte-identical.
>
> **Wave 2B Complete (Secondary Internal Seams and `EngineClock`):** Wave 2 is now complete with `+0` crates. `crates/srx-vcs` adds a default `runtime` feature that isolates pure `hunk`, `swimlane`, and `types` helpers under `--no-default-features`. Those pure helpers carry zero `gix`, `srx-sys`, or `srx-policy` dependencies. `crates/srx-debug` adds a default `worker` feature that isolates the pure DAP frame codec, `DisassemblyView`, and `AnsiDebugConsole` under `--no-default-features`. Those pure modules carry zero `srx-*`, `rusqlite`, or `libc` dependencies. `crates/srx-index` gates `rusqlite`, `tokio`, `srx-policy`, `srx-store`, and `srx-index-sys` behind a default `store` feature. Its `embed`, `language`, and pure `types` modules compile cleanly without `store`. Injected `EngineClock` replaces production `SystemTime::now()` calls in `srx-vcs/src/git_writer.rs`, `srx-debug/src/{dap,store,worker}.rs`, `srx-agent/src/goal.rs`, and `srx-ui/src/zed_ai.rs`. Wave 3 (items 17–18) remains deferred until after `M2`, `M3`, and `OQ-S3`.

14. `crates/srx-ui/{Cargo.toml,src/backend.rs,src/gpui_app.rs,src/shell.rs,src/main.rs}` `(Modify)` — Keep `SurfaceBackend` in `backend.rs` as the software smoke raster seam. Wire safe `DirectSurfaceSlot` into GPUI `0.3.0` inside `gpui_app.rs`. Add `--app <terminal|editor|chat|browser>` mounting only the selected engine (`0 MiB` unmounted) with explicit `Standalone: LocalHost`, `Standalone: PinnedLoopback`, or `ADE: Cedar + Sandbox` badge.
15. `crates/srx/src/main.rs` `(Modify)` — Add `--app <terminal|editor|chat|browser>` routing to `srx-ui` (or `srx-tui` fallback on headless hosts), offline `.jsonl`/`.md` mode for `chat`, out-of-process worker spawn for `browser`, `--attach-daemon` opt-in, and port-pinned `--allow-loopback-origin <http://127.0.0.1:PORT>`. Keep `V01_DESKTOP_BINS` and `scripts/sharbh.wxs` byte-identical.
16. `crates/srx-vcs/{Cargo.toml,src/lib.rs,src/types.rs}`, `crates/srx-debug/{Cargo.toml,src/lib.rs,src/store.rs,src/disasm.rs}`, `crates/srx-index/Cargo.toml`, `crates/srx-agent/src/goal.rs`, `crates/srx-ui/src/zed_ai.rs` `(Modify)` — Isolate pure DAP, disassembly, and VCS diff helpers internally. Gate `rusqlite`, `srx-onnx`, `tokio`, and `srx-policy` in `crates/srx-index/Cargo.toml` behind a default `store` feature. Replace remaining `SystemTime::now()` calls with injected `EngineClock`.

#### Wave 3 — Post-`M2`/`M3`/`OQ-S3` Dual-Lane `*-ffi` Leaves and `Tantrh` Graduation

> **Wave 3 Item 17 Tooling Prep Complete:** `tools/srx-xtask/src/validate.rs` checks `*-ffi` crates (`#![deny(unsafe_code)]`, `unsafe` limited to `src/ffi.rs`, zero `usize`/`isize` in `#[repr(C)]` structs). `tools/srx-xtask/src/release.rs` reads optional `.srx/graduated.toml` to allow valid independent SemVer and SemVer `USABLE_ADE_CORE_CRATES` entries. `tools/srx-xtask/src/ffi_header.rs` emits and golden-checks ISO C11 headers (`_Static_assert` sizes, fixed-width 8-symbol control plane), `module.modulemap`, and Swift codecs with `EXT_TLV_MUST_UNDERSTAND = 0x8000`. `tools/srx-docgen` accepts exact post-graduation partitions derived from `.srx/graduated.toml` in `ROADMAP_PARTITION_DRIFT`. Item 18 remains deferred until after `M2`, `M3`, and `OQ-S3`.

17. `tools/srx-xtask/src/{validate.rs,release.rs,ffi_header.rs}`, `tools/srx-docgen/src/check.rs` `(Create/Modify)` — Extend `UNSAFE_DENY_ALLOWLIST` with mechanical `*-ffi` `src/ffi.rs` checks. Add independent SemVer allowlist support to `release.rs` (`check_version_consistency` and `USABLE_ADE_CORE_CRATES`). Update `srx-docgen` `ROADMAP_PARTITION_DRIFT` rules for post-`M3` graduation. Add single-schema pure-Rust emitter in `ffi_header.rs` generating C11 `include/*.h` and Swift/C codec bindings.
18. Post-`M3` `*-ffi` leaf crates and `Tantrh/<repo>` graduation PRs `(Create/Modify — Deferred)` — First candidate: `srx-editor-ffi` (gated on `M2`, `M3`, `OQ-S3`, and Gate 8). Export the `8`-symbol control plane with versioned `#[repr(C)]` or JSON/TLV frames, per-handle locks, bounded `ERR_BACKPRESSURE`, double-buffered flat `#[repr(C)]` hot snapshots, C11 and MSVC harnesses, and separate Wasm scalar/WIT ABI. Extract standalone Layer 0 `Cargo.toml` before `cargo publish` and swap `path` to SemVer in one reversible PR.

### Verification Plan

> **Verification Sign-Off (`v0.1.0` Waves 0–2B):** `wasm32-unknown-unknown --no-default-features --lib` checks pass for `srx-editor`, `srx-pty`, `srx-webview`, and `srx-kit`, and `--lib` passes for `srx-web`. All `32` `--no-default-features` test binaries pass across `Core 4` and Wave 2B (`srx-vcs`, `srx-debug`, `srx-index`). `cargo xtask wall check` passes with `Layer0Pure` and `SecondarySeams=[srx-vcs, srx-debug, srx-index]`, alongside `docs check`, `validate --all`, `flow agents check`, `gui linked-libs` (`srx-ui`), and `journeys verify` (`102` receipts). Live daemon suite `srxd --test live_ipc` (`live_daemon_e2e` renamed) passes `24/24` tests once `srx-agent`, `srx-index`, and `srx-mcp` build. `cargo deny check licenses bans sources` passes (`bans ok, licenses ok, sources ok`) with `version = "0.0.1"` on the `Core 4` app submodule path links. `cargo xtask validate --all` passes, including `--k-inv-15`, with `srx-llm` free of `cedar-policy` and `srx-sandbox` and strict feature walls on `srx-editor` and `srx-webview`.

* **Setup and `wasm32` compilation:** `rustup target add wasm32-unknown-unknown`, `cargo check --target wasm32-unknown-unknown --no-default-features --lib -p srx-editor -p srx-pty -p srx-webview -p srx-kit`.
* **Unit, property, and hygiene tests:** `cargo test -p srx-editor -p srx-pty -p srx-webview -p srx-kit -p srx-ui -p srx`, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`.
* **License, docs, agent, and purity walls:** `cargo deny check licenses bans sources`, `cargo xtask validate`, `cargo xtask docs check`, `cargo xtask wall check`, `cargo xtask gui tier0`, `cargo xtask flow agents check`.
* **Rollback and E2E continuity:** `cargo xtask journeys verify`, `cargo test -p srxd --test live_ipc`. Verify zero opcode or DDL drift and clean `git revert` per wave.
* **Post-`M3` FFI and graduation gates:** `cargo-semver-checks`, `cargo publish --dry-run` (on extracted `Tantrh/<repo>` manifest), C11 (`-std=c11 -Wall -Wextra -Werror`), MSVC (`cl /W4 /WX`), `ASan`/`UBSan`/`Miri`, Wasm round-trip tests, and `10M`-run `cargo-fuzz` targets.

---

## Post-Review Resolution Summary

All `25` findings (`11` Blockers, `9` Majors, `5` Nits) in [verdict.md](./verdict.md) are resolved in this revision using locked author decisions `A1`–`A5`:

* **`A1` (`B-10`):** Canonical GitHub org set to `Tantrh` across Sharbh, including [rewrite.md](./rewrite.md) in Wave 0 normalization.
* **`A2` (`M-03`, `M-05`):** Full Wave 1–2 scope kept: `OQ-APP-1` local offsets and `diff.rs` types in Wave 1 plus concrete specs for all four `--app` modes in Wave 2.
* **`A3` (`B-01`):** `alacritty_terminal` gated to `cfg(not(target_arch = "wasm32"))` with a pure `vte 0.15` cell grid on `wasm32`.
* **`A4` (`B-07`):** `chat_dag` converged onto [workbench.md](./workbench.md)'s `pulldown-cmark` sealed-and-tail IR with per-node `TrustLevel`, `seq: u64`, `SnapshotReplace`, and `64 KiB` tail cap.
* **`A5` (`B-03`, `B-05`):** `default = [Layer1]` preserved in-workspace (post-`M3` extraction before `cargo publish`), root `default-features = false` callers updated, and `K-INV-12` redactors synchronized via `srx-xtask`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | *Cedar* enforces fail-closed authorization policies at Layer 1 ADE boundaries. |
| [`10.1002/spe.4380251203`](https://doi.org/10.1002/spe.4380251203) | `adopt` | [editor](../research/editor.md) | Ropes ground immutable, logarithmic-edit text storage inside headless `srx-editor`. |
| [`2412.06090v1`](https://arxiv.org/abs/2412.06090v1) | `threat` | [terminal](../research/terminal.md) | Terminal prompt-injection threats motivate unconditional escape sanitization in `srx-pty::vt_core`. |
| [`2609.00006v1`](https://arxiv.org/abs/2609.00006v1) | `adopt` | [agents](../research/agents.md) | *Harness Engineering* grounds minimal default chrome and deterministic routing in multicall modes. |
| [`2512.01295`](https://arxiv.org/abs/2512.01295) | `adopt` | [security](../research/security.md) | Systems security foundations place explicit process walls around browser and agent runtimes. |
