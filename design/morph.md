# Core Auto-Detected Adaptive Fidelity for Sharbh

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Proposed
* **Date:** 2026-12-23
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Target Release:** Phase 0 (Measure and Unblock) / Phase A `v0.1.0` (Lean Core `F0`–`F4`, uncapped VRR, native `gpui` `F4`, `MorphSliderState`, `sharbh.dev` WebGL2 showcase) / Phase B `v0.2.0+` (closed `ShaderPass` catalog, reclaimable `OffscreenTargets`, `shulni.dev` and `prangri.dev` parity, and Track B `Prangri` migration)
* **Cross-References:** [Workspace Rules](../AGENTS.md) | [Surfaces Spec](../specs/surfaces.md) | [Kernel Spec](../specs/kernel.md) | [Workbench Design](./workbench.md) | [Settings Design](./settings.md) | [Portal Design](./portal.md) | [Arcade Design](./arcade.md) | [Local Inference Design](./inference.md) | [Mesh Design](./mesh.md) | [ADR-0001](../adr/0001-ui.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0011](../adr/0011-inference.md) | [ADR-0013](../adr/0013-arcade.md) | [ADR-0020](../adr/0020-commercial.md) | [ADR Index](../adr/README.md) | [Principles Index](../principles/README.md) | [Feature Freeze](../features/freeze.md) | [P-07](../principles/frugality.md) | [P-12](../principles/toolkit.md) | [P-13](../principles/inference.md) | [P-14](../principles/ergonomics.md) | [Brand Design](../brand/DESIGN.md)

---

## Overview

Developers run Sharbh on very different hardware. One session runs over SSH inside an `80x24` terminal or on a `512 MiB` single-board computer (SBC). Another session runs on a `16 GiB` laptop that shares unified memory with a local large language model (LLM). A third session runs on a `480 Hz` OLED gaming workstation. One static visual profile cannot serve all three machines within latency, memory, battery, and readability limits.

This design adds an auto-detected, five-step `FidelityProfile` (`F0`–`F4`: `Terminal`, `Embedded`, `Flat`, `Balanced`, `Full`) to the pure-data `srx-kit` seam. It is orthogonal to `WorkspaceMode` (`ThreadFirst <-> IdeFull`), which keeps the name **"Workspace Morph"**. The architecture uses two layers:

1. **Boot-Time Surface and Target Selection (`SurfaceSelector` + `TransferManifest`):** Selects the host binary and render backend at launch (`F0` `srx`/`srx-tui`, `F1` Track B `prangri` `srx-sbc`, desktop `srx-ui`, `srx-web`, `srx-mobile`, and `2 Hz` `srx-kit::tv`). Cross-process failover uses `srxd` and existing `TransferManifest`.
2. **Live In-Process Desktop Fidelity Stepping (`FidelityProfile` inside `srx-ui`):** Steps between `F2-Flat`, `F3-Balanced`, and `F4-Full` with `0 px` layout, font-metric, and scroll-offset shift. Active rendering paces at the monitor native variable refresh rate (VRR: `60`, `120`, `144`, `240`, `360`, `480`, `540+ Hz`). Idle or unfocused windows stop at `0 Hz`.

Delivery splits into three stages:

* **Phase 0 (Measure and Unblock):** Measure stock-`gpui` `F3` versus `F4` memory and VRAM deltas and Windows 11 DWM latency thresholds. Fix colliding IDs, `DaemonRuntime::handshake` capability intersection, gamma-encoded sRGB contrast math, and existing renderer bottlenecks (`PartRegion` entities, batched `gpui/pty.rs`, persistent daemon socket, `ACTIVE_TICK_HZ = 60`, and `50 ms` polling). Run a `srx-research` sweep for candidate papers.
* **Phase A (`v0.1.0` Lean Core):** Deliver pure-data idiomatic `srx-kit::morph` (`F0`–`F4`, `TierRange`, `MorphSliderState`, fixed-point `effect_mix_bps: u16`, hoisted `DensityProfile`, `InteractiveNative { refresh_mhz }`). Add safe `srx-sys` probes and macOS `vendor/gpui_platform_apple` display probes (`CADisplayLink`, corrected `isLowPower` selection, creation-latched `BackdropMode`). Add `classify_pressure()` plus advisory `CMD_UI_PRESSURE_PUSH` and duration-normalized hysteresis (`UiEffects` exempt from `30 s` aging promotion, `single_gpu_cap = 0`). Enforce Zone 0 opaque foregrounds and linear-light Zone 1 scrim floors. Ship unified config paths, desktop and TUI Morph Sliders, `sharbh.dev` Layer A pure-CSS morphing, and Layer B `/showcase/*` reusing `ADR-0013` (`sha256_sri`, single-backend WebGL2). Mark `adr/0021-morph.md` as `Proposed` until Phase-0 measurements complete.
* **Phase B (`v0.2.0+` Deferred Roadmap):** Add a closed catalog of audited, loop-free `Apache-2.0` `ShaderPassId` effects, `1/4`-res Dual Kawase modal blur with dynamic APCA `Lc >= 75` clamping, a 1-strike shader circuit breaker, reclaimable `OffscreenTargets` with `CMD_UI_EFFECTS_YIELD` and `ACK`, predictive VRAM and power budgets, Windows and Linux tearing swap chains, live backdrop subview switching, WebGPU `/showcase/*` if WebGL2 profiling shows limits, `shulni.dev` and `prangri.dev` parity, final `P-07`/`P-12`/`P-13`/`P-14` amendments, and Stage-2 migration into `SharbhDev/prangri` after `G14` and `M4` gates pass.

---

## The Problem

Six verified codebase, hardware, and policy gaps block Sharbh from scaling across target hardware today:

1. **Hardcoded `60 Hz` / `120 Hz` ceilings and monolithic rendering limit `240–540+ Hz` displays:**
   * `PacingTier::Interactive120Hz` hardcodes `8_333 µs` ([overlay.rs](../crates/srx-kit/src/overlay.rs)); `RenderBudget::default().target_frame_time` defaults to `8 ms` (`overlay.rs:285`). `ACTIVE_TICK_HZ` hardcodes `60` ([backend.rs](../crates/srx-ui/src/backend.rs)). `stream_interval_ms()` hardcodes `50 ms` (`20 Hz` polling, [gpui_app.rs](../crates/srx-ui/src/gpui_app.rs)). `MAX_TYPING_P99_US` hardcodes `16_670 µs` ([gates.rs](../crates/srx-drive/src/gates.rs)).
   * `SharbhDesktopView::render()` rebuilds the workbench as one entity ([gpui_app.rs](../crates/srx-ui/src/gpui_app.rs)). `gpui/pty.rs` reallocates `StyledText` per row on each render. `daemon.rs` opens a new Unix domain socket (UDS) connection per RPC.
   * `vendor/gpui_platform_apple/src/metal_renderer.rs` sets `layer.setOpaque(!transparent)` and sorts GPUs with `min_by_key(|d| (d.isRemovable(), !d.isLowPower()))` (lines `226–237`). Because `!true` sorts before `!false`, it selects low-power integrated GPUs by default. `display_link.rs` intentionally uses `CADisplayLink` to avoid `CAMetalDisplayLink` queuing latency (lines `45–50`), yet never sets `preferredFrameRateRange`.
   * `A11Y_MAX_INTERACTIVE_FLUSH_US = 1_000 µs` caps rare focus and assertive `AccessKit` flushes. Continuous streaming already decouples at `10–15 Hz`, so `AccessKit` does not block `540 Hz` steady-state frames.

2. **Cross-process boundaries prevent one in-process `F0`–`F4` state machine:**
   * `srx-tui` (`F0`), excluded Track B `prangri/wave2/sbc` (`F1`, Shulni/C11 per [ADR-0009](../adr/0009-shulini.md)), and `srx-ui` (`F2`–`F4`, `gpui 0.3.0`) are separate binaries. `srx-kit` requires `std` and cannot compile for bare-metal `RP2350`.
   * `srx-ui` initializes its GPU backend once in `run_native_window_with_fonts` ([gpui_app.rs](../crates/srx-ui/src/gpui_app.rs), line `9403`; `cx.open_window` and `cx.quit()` at lines `9442–9474`) and exits on failure instead of trying software raster first or transferring a TTY session to `srx-tui`. Bare `srx` ([main.rs](../crates/srx/src/main.rs)) launches `srx-tui` without calling `SurfaceSelector`.

3. **`ResourceLeaseBroker` risks priority inversion and lacks a UI push channel:**
   * `broker.rs` ranks `BackgroundIo (0) < Batch (1) < Foreground (2) < Interactive (3)`. `KernelStore::update_pressure` ([kernel_db.rs](../crates/srx-store/src/kernel_db.rs)) never revokes `Interactive (3)`. Sharing `Interactive (3)` lets `F4` visual effects outrank `P-13` local LLMs (`Foreground (2)`).
   * `AGED_BATCH_PROMOTE_NS = 30_000_000_000` (`kernel_db.rs:38`) promotes `Batch (1)` grants to `Foreground (2)` after `30 s`, tying `P-13` LLMs. Also, `idx_resource_grants_single_heavy_gpu` ([ddl.rs](../crates/srx-store/src/ddl.rs), lines `373–376`) rejects any second GPU grant above `512 MiB` when `single_gpu_cap = 1`.
   * `srxd/src/sup.rs` pushes `CMD_PRESSURE_UPDATE` only to `llm_serve_tx`. `srx-ui`, `srx-tui`, and `srx-kit` receive zero live pressure or LLM-residency events.

4. **Rank-3 principles veto unmeasured `F4` memory and idle motion conflicts with `0 Hz`:**
   * Under `M-01` ([principles/README.md](../principles/README.md)), Rank 3 (`P-07`, `P-13`) vetoes Rank 4 (`P-14`). `P-07` sets `<= 180 MiB` PSS and `<= 250 MiB` `VmRSS` across all hosts. `P-14` mandates static status glyphs, and `VER-SURF-28` / `W1` fail any `> 0 Hz` idle redraw.

5. **Backdrop blur breaks gamma-flawed static contrast proofs and exposes `SafetyCapsule`:**
   * `srx_docgen::tokens::blend_srgb` ([brand_tokens.rs](../crates/srx-docgen/tests/brand_tokens.rs), lines `127–135`) composites in gamma-encoded sRGB instead of linear light. For `#0A0C10` at `alpha = 0.75` over `#FFFFFF`, gamma-sRGB reports `9.05:1`, while true linear-light compositing yields `3.47:1` (muted text falls to `1.37:1`).
   * `gpui/chrome.rs` renders approval beacons in the titlebar and status bar, inside the region blurred by `WindowBackgroundAppearance::Blurred`.

6. **OS probes are incomplete, repo lockdown has gaps, and strict structs reject unknown fields:**
   * `crates/srx-sys/src/memory.rs` returns `SysError::Unsupported` on macOS and Windows. Only `gpui_platform_apple` and `zed-font-kit` are vendored (`Cargo.toml:60-66`), and `specs/kernel.md:36` (`K-INV-15`) forbids `wgpu` in `srxd`, `srx-kernel`, and `srx-store`.
   * `srx-ui/src/backend.rs` guesses the GPU backend from OS name rather than checking adapters against software denylists (`llvmpipe`, `lavapipe`, `WARP`), hybrid Optimus/PRIME laptops, WSLg, RDP `GlassSessionId`, or virtual display drivers (VDD).
   * `crates/srx-kernel/src/config.rs` lacks `INV-SURF-02` blocks for `[surface]`/`[ui]` fidelity, refresh, blur, and shader keys. JSON schemas (`ui-state.v1.json`, `workbench-layout.v1.json`) and internal `#[serde(deny_unknown_fields)]` Rust structs (`PartialConfig`, `HardwareTierMetadata`) reject unknown keys, so mutating `ui-state.v1.json` breaks rollback.

---

## Goals

### Phase A (`v0.1.0` Lean Core — Track A)

* **Canonical `F0`–`F4` taxonomy (`FF-213`, `VER-SURF-72`):** Add pure-data, idiomatic Rust types in `srx-kit::morph` (`#![forbid(unsafe_code)]`, `wasm32`-clean, zero ADE-domain imports) re-exporting `srx-proto::surfaces::FidelityProfile`. Include `TierRange`, `BackdropMode`, `ProbeHealth`, `HostCapabilitySnapshot`, `MorphSliderState`, `EffectIntent` (`effect_mix_bps: u16`), and `MorphPolicyEngine`, orthogonal to `WorkspaceMode`. Register all Technical Names in `.srx/ste-glossary.toml`.
* **Uncapped display-native VRR pacing (`FF-214`, `VER-SURF-73`):** Replace `PacingTier::Interactive120Hz` with `PacingTier::InteractiveNative { refresh_mhz: u32 }` (with `refresh_mhz == 0` guard defaulting to `60_000 mHz`). Remove `ACTIVE_TICK_HZ = 60` and decouple display-link pacing from daemon/PTY polling (`stream_interval_ms`) and `AccessKit` streaming (`10–15 Hz`). Keep active transitions above OLED low framerate compensation (LFC) floors (`40–48 Hz`) and stop at `Dormant0Hz` once finite timelines (`<= 300 ms`) settle or windows unfocus.
* **Dual `ResourceLeaseBroker` leases and `client.sock` push (`FF-215`, `VER-SURF-74`):** Split UI leases into `UiCore` (`Interactive = 3`) and preemptible `UiEffects` (`Batch = 1`, exempt from `AGED_BATCH_PROMOTE_NS` `30 s` promotion and set to `single_gpu_cap = 0`). Allocate `CapFlags::MORPH_FIDELITY_V1 = 1 << 23` and fix `DaemonRuntime::handshake` to intersect `hello.client_caps & DAEMON_SUPPORTED_CAPS.bits()`. Allocate `CMD_UI_PRESSURE_SUBSCRIBE = 0x0329` and advisory `CMD_UI_PRESSURE_PUSH = 0x032A` (`llm_active: bool`). Reuse `CMD_ADOPT_HANDOVER = 0x000C` (or allocate under `HANDOFF_START = 0x0D20`) for cross-process handover. Use duration-normalized hysteresis (`30 s -> 120 s -> 600 s -> session-latched` backoff) with `classify_pressure()` and standalone local-probe fallback.
* **Three-Zone Optical Render Graph and `BackdropMode` (`FF-216`, `VER-SURF-75`):** Draw Zone 0 (`SafetyCapsule`, approval beacons, `UndoToast`) last with opaque (`alpha = 1.0`) foregrounds, zero blur, and zero shader readback. Compute linear-light worst-case `#000000`/`#FFFFFF` scrim floors (`alpha_min`, snapping `>= 0.92` to `1.0`) in `crates/srx-docgen/src/tokens.rs` and reuse the APCA `Lc` helper in `crates/srx-icons/src/palette.rs`. Gate Zone 2 vibrancy on `supports_verified_backdrop_blur` and creation-latched `BackdropMode::{Auto, Vibrancy, Opaque}` (default `Auto`: opaque for `> 144 Hz`, vibrancy for `<= 144 Hz` `F4`). Decouple `shunya-dark`, `hc-*`, and OS `reduced_motion` clamps from native refresh rate.
* **Safe cross-OS probes and `INV-SURF-02` lockdown (`VER-SURF-76`):** Extract `HardwareProfile` and `detect_hardware()` from `srx-llm/src/fit.rs` into `srx-proto` and `srx-sys` (pure `/proc`, `/sys`, environment variables, and safe CLI calls; zero `wgpu`, zero `unsafe`). Scope Phase-A vendored hardware GPU/display probes to macOS `vendor/gpui_platform_apple` (reusing `process_info.rs`); report `ProbeHealth::Unsupported` on unprobed Windows/Linux APIs and fail closed to `<= F3`. Enforce `INV-SURF-02` repo lockdown and persist user preferences in `$XDG_CONFIG_HOME/srx/config.toml` (default `~/.config/srx/config.toml`).
* **Provisional ADR and ID hygiene:** Claim `adr/0021-morph.md` (`Status: Proposed` until Phase-0 measurements land) and `FF-213..=FF-216` (following live `FF-203` in `design/proof.md`, `FF-204..=FF-207` Zed parity, and `FF-208..=FF-212` [mesh.md](./mesh.md)). Keep deferred `v0.4.0+` [mesh.md](./mesh.md) at `CapFlags::COMPUTE_MESH_V1 = 1 << 24` and `FF-208..=FF-212` (`adr/0022-mesh.md`). Defer `P-07`, `P-12`, `P-13`, and `P-14` edits until Phase-0 empirical measurements finish.
* **Observability and Morph Level Slider (`VER-SURF-72`, `VER-SURF-76`):** Show a quiet `StatusBar` chip (`UI: Balanced · LLM`; `UI: F3` on `NarrowDesktop` `600–767 px`) with an `OverlayKind::MorphPopover` slider. Add `MorphSliderState` in `srx-ui` (`Settings`, `Cmd+K`, `AccessKit` `Role::Slider`) and `srx-tui` (stepped keyboard slider). Pin startup probe verdict plus the last 10 `MorphTransitionRecord` entries inside `SrxCapRing` (bypassing `last_non_pinned_sec`), and expose full provenance in `srx doctor --json` and `srx config show --defaults`.
* **Two-Tier `sharbh.dev` Web Morph (`VER-SURF-77`):** Deliver Layer A `0 B JS` pure-CSS auto-morphing (`p3`, `HDR`, `animation-timeline`, `backdrop-filter`, `prefers-reduced-*`) plus a stepped radio Morph Slider (`Auto | F0 | F1 | F2 | F3 | F4`, `script-src 'none'`). On `/showcase/*`, reuse `ADR-0013` (`sha256_sri`, `WEBSITE_HEADERS_ARCADE` `! Content-Security-Policy` extension, zero tracked `.js`, single-backend WebGL2 `<= 163_840 B` gzip, continuous `<input type="range" min="0" max="100">`, normal-DOM fallback).

### Phase B (`v0.2.0+` and Track B `Prangri` Goals — `FF-216`)

* **Closed audited `ShaderPassId` catalog:** Add loop-free, `O(1)`-tap `Apache-2.0` effects (including scissor-clipped `1/4`-res Dual Kawase modal blur with lowest-mip APCA `Lc >= 75` clamp) behind a 1-strike shader breaker that demotes `F4 -> F3` before `GpuCircuitBreaker`.
* **Reclaimable `OffscreenTargets` and predictive budgets:** Allocate `CMD_UI_EFFECTS_YIELD = 0x032B` with `CMD_UI_EFFECTS_YIELD_ACK`, `deadline_ms` miss rules, bounded subscriber registry, and measured per-OS `delta_vram` / `delta_watts` budgets.
* **Cross-OS tearing VRR and web parity:** Add Windows DXGI `ALLOW_TEARING` and Wayland `wp_presentation` / `wp_tearing_control_v1` probes, optional WebGPU `/showcase/*` if WebGL2 profiling hits limits, `shulni.dev` and `prangri.dev` parity, and Stage-2 migration into `SharbhDev/prangri` after `G14` and `M4` proof gates pass.

---

## Non-Goals

* **No single binary** spanning `srx-tui`, Track B `srx-sbc`, and `srx-ui`.
* **No `RP2350` bare-metal target** inside `std`-dependent `srx-kit`.
* **No 45th workspace crate** and no relaxation of workspace `#![forbid(unsafe_code)]`.
* **No `wgpu` dependency** in `srx-sys`, `srxd`, `srx-kernel`, or `srx-store` (`K-INV-15`).
* **No arbitrary user-supplied or repository-supplied GPU shaders.**
* **No continuous idle animation loops** that break `Dormant0Hz` (`W1` / `VER-SURF-28`) or trigger OLED VRR flicker.
* **No unverified raw alpha transparency** without verified compositor blur and worst-case linear-light scrim clamping.
* **No mid-session `CAMetalLayer.setOpaque()` flips** that trigger WindowServer surface flashes.
* **No edits to `ui-state.v1.json` or `workbench-layout.v1.json`** (`#[serde(deny_unknown_fields)]`).
* **No renaming of `WorkspaceMode`** (`ThreadFirst <-> IdeFull` remains `"Workspace Morph"`).
* **No JavaScript on standard website routes** of `sharbh.dev`, `shulni.dev`, `prangri.dev`, or GitHub Pages mirrors (`script-src 'none'`).
* **No cross-repo Cargo dependencies** among `srx-site`, `sn-site`, and `pn-site` (`ADR-0009`).

---

## Glossary of Key Terms

| Term / Acronym | Meaning / Canonical Reference |
| :--- | :--- |
| `ADE` | Agentic Development Environment ([sharbh.md](./sharbh.md)). |
| `APCA` / `CVD` | Accessible Perceptual Contrast Algorithm (`Lc`, `srx-icons/src/palette.rs`) / Color Vision Deficiency (`Machado` simulation). |
| `BackdropMode` | Window-creation-latched setting (`Auto`, `Vibrancy`, `Opaque`); `Auto` selects opaque for `> 144 Hz`, vibrancy for `<= 144 Hz` `F4`. |
| `Cedar` / `SafetyCapsule` | Policy engine ([AGENTS.md](../AGENTS.md)) / non-dismissible approval card (`alpha = 1.0` foreground, `Esc`-blocked, `Alt+A` minimize). |
| `CSP` / `SRI` / `DTO` | Content Security Policy / Subresource Integrity (`sha256_sri` per [ADR-0013](../adr/0013-arcade.md)) / Data Transfer Object. |
| `DWM` / `EDR` / `VDD` | Desktop Window Manager (Windows) / Extended Dynamic Range / Virtual Display Driver (e.g., Parsec, `IddSampleDriver`). |
| `EWMA` / `bps` | Exponentially Weighted Moving Average / basis points (`10_000 bps = 100%`). |
| `FidelityProfile` | Five-step ladder (`F0` `Terminal`, `F1` `Embedded`, `F2` `Flat`, `F3` `Balanced`, `F4` `Full`), owned in `srx-proto::surfaces`. |
| `G14` / `M4` | Exit proof gates for `Prangri` migration ([ADR-0009](../adr/0009-shulini.md), [ADR-0020](../adr/0020-commercial.md)). |
| `hc-*` / `shunya-dark` / `cvd_safe` | High-contrast themes / pure-black OLED theme / color-vision-deficiency-safe theme variants ([brand/DESIGN.md](../brand/DESIGN.md)). |
| `HostCapabilitySnapshot` | Pure-data hardware, display, power, thermal, PSI, remote, accessibility, and `ProbeHealthMap` snapshot in `srx-kit::morph`. |
| `INV-SURF-02` / `INV-SURF-06` | Repo-config lockdown invariant / separate origin wall for `app.sharbh.dev` ([specs/surfaces.md](../specs/surfaces.md)). |
| `JND` / `LFC` / `VRR` | Just-Noticeable Difference / Low Framerate Compensation (`40–48 Hz` OLED floor) / Variable Refresh Rate. |
| `K-INV-15` | Kernel invariant forbidding `wgpu` in `srxd`, `srx-kernel`, and `srx-store` ([specs/kernel.md](../specs/kernel.md)). |
| `M-01` / `P-06` / `P-07` / `P-12`–`P-14` | Principle precedence rule and Rank 2–4 principles ([principles/README.md](../principles/README.md)). |
| `MorphPolicyEngine` | Pure deterministic state machine in `srx-kit::morph` converting snapshots, slider state, and pressure events into `EffectIntent`. |
| `MorphSliderState` | Slider model holding `auto`, `level_pct` (`0..=100`), `preferred_profile`, `active_profile`, `clamped_ceiling`, and `clamp_reason`. |
| `OrgMdm` / `PRISMA-S` | Organization mobile device management tighten-only config layer / literature search receipt protocol ([research/protocol.md](../research/protocol.md)). |
| `OverlayDispatcher` / `UndoToast` | Single-overlay focus router (`OverlayKind::MorphPopover`) / brief reversible action toast rendered in Zone 0. |
| `PSI` / `TDR` / `UDS` / `UMA` / `WAL` | Linux Pressure Stall Information / GPU Timeout Detection and Recovery / Unix Domain Socket / Unified Memory Architecture / Write-Ahead Log. |
| `ResourceLeaseBroker` / `KernelStore` | Priority-ranked lease trait (`broker.rs`) and its SQLite implementation (`kernel_db.rs`). |
| `StranglerSeam` | Trait boundary separating Sharbh ADE logic from swappable UI toolkits (`srx-kit`). |
| `Three-Zone Optical Render Graph` | Zone 0 (opaque foreground authority), Zone 1 (readable content with linear-light `alpha_min`), Zone 2 (verified peripheral blur). |
| `TierRange` / `TransferManifest` | Immutable `{ min, max }` `FidelityProfile` span per host / existing handover payload ([surfaces.rs](../crates/srx-proto/src/surfaces.rs)). |
| `Track A` / `Track B` / `Trika` | Pure-Rust Sharbh ADE / excluded `Shulni` (`.sn`) and `Prangri` (`pn`) repos (`Sharbh`, `Shulni`, `Prangri`). |
| `UiCore` / `UiEffects` / `EffectsYield` | Non-preemptible core lease (`Interactive = 3`) / preemptible effects lease (`Batch = 1`) / Phase-B yield signal (`0x032B`). |
| `W1` / `VER-SURF-28` / `Wave 2` | `0 Hz` dormant idle gate / `6` long-lived `PartRegion` entities in [workbench.md](./workbench.md). |
| `Workspace Morph` | Existing orthogonal `WorkspaceMode` (`ThreadFirst <-> IdeFull`) layout toggle. |

---

## Open Questions

Three Phase-0 empirical checks must close before Phase-B tuning or final principle amendments:

* **Question 1 — Per-OS `delta_vram` and RSS delta (Phase 0):** What measured VRAM and RSS delta separates `F3` and `F4` across macOS Metal, Windows DX11, and Linux Vulkan at `1440p` and `4K`?
* **Question 2 — Windows `DWM` `Mica` versus `ALLOW_TEARING` threshold (Phase 0):** At what refresh rate (`144 Hz` versus `240 Hz`) does Windows 11 `Mica` add measurable frame-pacing drag relative to opaque `DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING`?
* **Question 3 — Phase-B `ShaderPass` placement:** Should `1/4`-res Dual Kawase modal blur land first inside Track B `prangri` while Track A retains native OS backdrops, or also inside a small Track A `gpui` patch?

### Phase-0 Headless Reference Baseline (`macOS aarch64`)

Measured with `cargo xtask morph bench --frames 120 --json` after `TumblingHistogram` (`56fb7b39`):

| Profile | `elapsed_ms` | `p50_us` | `p95_us` | `p99_us` | `rss_mib` | `transitions` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `flat` | `1` | `12` | `13` | `16` | `3.9` | `1` |
| `balanced` | `1` | `13` | `13` | `17` | `3.9` | `1` |
| `full` | `1` | `12` | `13` | `15` | `3.9` | `1` |

The headless `full` run reports effective fidelity `balanced` because `gpu`, `thermal`, and `accessibility` probes report `unsupported` and fail closed. Cross-OS `1440p`/`4K` GPU VRAM deltas and Windows 11 `Mica` `144 Hz`/`240 Hz` measurements remain open before `ADR-0021` promotion.

---

## Critical User Journeys (CUJs)

### CUJ 1: SSH Session or `TERM=dumb` Selects `F0` Terminal

* **Given:** A developer runs bare `srx` over SSH with `SSH_CONNECTION` set or `TERM=dumb` and `NO_COLOR=1`.
* **When:** `srx` evaluates `SurfaceSelector::select` using `HostCapabilitySnapshot`.
* **Then:** `srx` selects `FidelityProfile::Terminal` (`F0`), launches `srx-tui` with `--ascii-icons`, stays below `30 MiB` RSS, avoids waking any GPU or display server, and prints provenance in `srx doctor --json`.

### CUJ 2: `512 MiB` SBC Targets Track B `F1` Embedded

* **Given:** Sharbh runs on a `512 MiB` Linux SBC or sets `SRX_GUI_BACKEND=srx-sbc` inside Track B `prangri`.
* **When:** The host declares `TierRange { min: F1, max: F1 }` to the C ABI bridge.
* **Then:** Track B `srx-sbc` renders `C8`/`RGB565` indexed palettes within `<= 32 MiB` `VmRSS` with zero effects and zero Track A Cargo dependency on `prangri`.

### CUJ 3: `480 Hz` OLED Workstation Runs `F4` with `0 Hz` Idle

* **Given:** A developer opens `srx-ui` on an AC-powered `32 GiB` workstation with a `480 Hz` OLED VRR monitor, OS `reduced_motion` off, and default `BackdropMode::Auto`.
* **When:** The developer types, scrolls, switches panes, and then pauses for `2 s`.
* **Then:** `srx-ui` selects `FidelityProfile::Full` (`F4`) with opaque Direct-to-Display scanout (latched at window creation to avoid compositor lag). Active typing and semantic transitions (`<= 300 ms`) pace at native `480 Hz` (`2.08 ms` budget, above OLED LFC floor). Within `2 s` of idle, frame submission drops to `Dormant0Hz`.

### CUJ 4: `16 GiB` Laptop Launches Local `3B–4B Q4` LLM (`P-13`)

* **Given:** A `16 GiB` laptop on AC power runs `srx-ui` in `F3` (user preferred `--fidelity-profile full`, capped because total RAM is below `24 GiB` or starting from `F4` on `24 GiB` UMA) with `srxd` active.
* **When:** The user starts a Tier-B local `3B–4B Q4` active-build default LLM (`7B Q4` idle, per [ADR-0011](../adr/0011-inference.md)) holding `Foreground (2)`.
* **Then:** `srxd` pushes advisory `CMD_UI_PRESSURE_PUSH` (`llm_active = true`) on `client.sock` without stalling model load on a cosmetic fade. `srx-ui` applies a `250 ms` cross-fade to `F3` (`0 px` layout shift), updates the `StatusBar` chip to `UI: Balanced · LLM`, and appends a `MorphTransitionRecord` to `SrxCapRing`. After the LLM releases its lease and cooldown plus active stability criteria pass, `srx-ui` steps back up automatically. (In Phase B, reclaimable `OffscreenTargets` also receive pre-allocation `CMD_UI_EFFECTS_YIELD`.)

### CUJ 5: Untrusted Repo Override, Pending Approval, and Phase-B Shader Fault

* **Given:** A cloned repo sets `[surface] profile = "full"` and `[surface] shader = "custom"` in `.srx/config.toml`. A `Cedar` approval card is open in Zone 0.
* **When:** `srx` parses config layers (and in Phase B `v0.2.0+`, a shader pass exceeds its timeout).
* **Then:** `parse_style_config_layers` rejects repo `[surface]`/`[ui]` overrides into `rejected_repo_style_keys`, and direct `apply_layer` mutation returns `Err(ConfigWeakenDenied)` (`INV-SURF-02`). Zone 0 `SafetyCapsule` card foreground stays opaque (`alpha = 1.0`), unblurred, `Esc`-blocked, and pixel-invariant over `#FFFFFF` and `#FF00FF`. In Phase B (`v0.2.0+`), the 1-strike shader breaker demotes `F4 -> F3` before tripping the `3`-in-`60 s` `GpuCircuitBreaker`.

### CUJ 6: Trika Web Portals and Morph Level Slider

* **Given:** A visitor opens `https://sharbh.dev/` (Phase A; `shulni.dev` and `prangri.dev` follow in Phase B) on a constrained browser (no JS, `prefers-reduced-motion: reduce`, narrow viewport) or a Display-P3/HDR WebGL2 browser (`144–540+ Hz`).
* **When:** The visitor browses standard pages, changes the Morph Slider (`Auto | F0 | F1 | F2 | F3 | F4`), and optionally opens `/showcase/`.
* **Then:**
  * On standard routes and GitHub Pages mirrors, `0 B` JS and `0 B` WASM execute (`script-src 'none'`). Pure CSS selects `F2-Flat` on reduced/slow devices and `F4-WebFull` (P3 `oklch()`, scroll-driven CSS animations, WCAG-scrim `backdrop-filter`) on capable displays. The `:checked ~` radio Morph Slider updates preview fidelity with keyboard arrow support.
  * On `/showcase/*`, Cloudflare `_headers` reuses `ADR-0013` (`WEBSITE_HEADERS_ARCADE` `! Content-Security-Policy` extension) with `sha256_sri`. Normal-DOM pure CSS renders first; capable browsers activate single-backend WebGL2 (`<= 163_840 B` gzip), expose `<input type="range" min="0" max="100">`, track `rAF` native cadence (`60–540+ Hz`) with duration-based P95 step-down, respect `prefers-reduced-motion`, and provide a `Classic Pure-CSS View` toggle.

---

## Technical Plan (Architecture)

### 1. Two-Layer Architecture and Six-Surface `TierRange` Mapping

Sharbh uses a two-layer model separate from `WorkspaceMode` (`ThreadFirst <-> IdeFull`):

```mermaid
flowchart LR
    subgraph L1["Layer 1: Boot and Handover Selection"]
        Probe["HostCapabilitySnapshot (Display, GPU, VRAM, RAM, Power, Thermal, PSI)"]
        Sel["SurfaceSelector + TierRange"]
        Probe --> Sel
        Sel --> CLI["srx CLI (F0..=F0, headless)"]
        Sel --> F0["srx-tui (F0..=F0, below 30 MiB)"]
        Sel --> F1["prangri srx-sbc (F1..=F1, Track B C ABI)"]
        Sel --> Web["srx-web (F2..=F3, WebGPU / Canvas2D)"]
        Sel --> Mob["srx-mobile (F2..=F3) / tv (F2-Flat @ 2 Hz)"]
        Sel --> DeskSW["srx-ui SW (F2..=F2, lavapipe / WARP latch)"]
        Sel --> DeskGPU["srx-ui GPU (F2..=F4, live stepping)"]
    end

    subgraph L2["Layer 2: Live In-Process Desktop Stepping (srx-ui)"]
        Policy["MorphPolicyEngine + MorphSliderState (soft ceiling)"]
        DeskGPU --> Policy
        Policy --> Z2["Zone 2: Chrome Background (verified blur or opaque)"]
        Policy --> Z1["Zone 1: Content Plane (opaque or linear-light scrim)"]
        Policy --> Z0["Zone 0: SafetyCapsule + UndoToast (last, alpha 1.0 fg)"]
    end
```

| Surface / Binary | Declared `TierRange` | Transition Boundary | Runtime Density |
| :--- | :--- | :--- | :--- |
| `srx` CLI | `F0..=F0` (`Terminal`) | Non-interactive headless commands (`--json`, `doctor`, `config`). | N/A |
| `srx-tui` | `F0..=F0` (`Terminal`) | Boot selection (`SurfaceSelector`); TTY handover target via `CMD_ADOPT_HANDOVER` (`0x000C`). | `Compact` |
| Track B `prangri` `srx-sbc` | `F1..=F1` (`Embedded`) | Boot selection via `SRX_GUI_BACKEND=srx-sbc` C ABI only (`<= 32 MiB` `VmRSS`). | `Compact` |
| `srx-ui` (Software Raster) | `F2..=F2` (`Flat`) | Boot or `GpuCircuitBreaker` session latch (`lavapipe` / `WARP` / no-TTY fallback). | `Spacious` / `Compact` |
| `srx-ui` (Hardware GPU) | `F2..=F4` (`Flat..=Full`) | Live in-process stepping (`0 px` geometry, font, or scroll shift). | `Spacious` / `Compact` |
| `srx-web` (`app.sharbh.dev`) | `F2..=F3` (`Flat..=Balanced`) | WebGPU vs `Canvas2D` failover (`WEB_GPU_REINIT_BUDGET_MS`). | `Spacious` / `Compact` |
| `srx-mobile` (Phone/Tablet) | `F2..=F3` (`Flat..=Balanced`) | Mobile OS thermal/power clamp (`SRX_MOBILE_ABI_VERSION = 1`). | `Spacious` |
| `srx-kit::tv` (`--kiosk-tv`) | `F2..=F2` (`Flat @ 2 Hz`) | Read-only wallboard (`5%` overscan, OLED shift, zero mutations). | `Spacious` |

Move `DensityProfile` (`Spacious` / `Compact`) from `crates/srx-ui/src/gpui/tokens.rs` into `srx-kit`. Align `HardwareTier` (`crates/srx-drive/src/gates.rs`) with `FidelityProfile` while leaving `HardwareTierMetadata` (`#[serde(deny_unknown_fields)]`) unchanged.

### 2. Pure-Data Headless Contract (`srx-proto` + `srx-kit::morph`)

`srx-proto::surfaces` is the single canonical owner of the wire `FidelityProfile` enum. `srx-kit::morph` re-exports it and stays idiomatic Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, zero-GPU, and free of ADE-domain imports:

```rust
// Canonical owner: crates/srx-proto/src/surfaces.rs (re-exported by srx-kit::morph)
pub enum FidelityProfile { Terminal = 0, Embedded = 1, Flat = 2, Balanced = 3, Full = 4 }

// Pure-data types in crates/srx-kit/src/morph.rs (idiomatic Rust; no #[repr(C)])
pub struct TierRange { pub min: FidelityProfile, pub max: FidelityProfile }
pub enum BackdropMode { Auto, Vibrancy, Opaque } // default: Auto; latched at window creation
pub enum ProbeHealth { Live, Degraded, Unsupported }
pub enum GpuAdapterKind { Discrete, Integrated, Unified, Virtual, Software, Unknown }
pub enum PowerSource { Ac, Battery, LowPower, Unknown }
pub enum ThermalLevel { Nominal, Fair, Serious, Critical, Unknown }
pub enum RemoteKind { Local, Ssh, Rdp, VirtualDisplay, Unknown }
pub enum ShaderPassId { None /* Phase B adds closed audited variants */ }

pub enum ClampReason {
    MemoryCritical, ThermalSerious, BatterySaver, LlmYield,
    FrameDeadlineMiss, SoftwareRasterizer, RemoteSession,
    ReducedMotion, ReducedTransparency, HighContrast, TrueBlackOled,
    UnverifiedCompositor, OrgMdmCap, UserPin,
}

pub struct ProbeHealthMap {
    pub display: ProbeHealth,
    pub gpu: ProbeHealth,
    pub memory: ProbeHealth,
    pub power: ProbeHealth,
    pub thermal: ProbeHealth,
    pub remote: ProbeHealth,
    pub accessibility: ProbeHealth,
}

pub struct ExternalPressureEvent {
    pub seq: u64,
    pub psi_some_avg10_bps: u16, // matches RawMemorySample in srx-sys/src/memory.rs:11
    pub available_bytes: u64,
    pub llm_active: bool,
}

pub struct YieldSignal {
    pub seq: u64,
    pub deadline_ms: u32,
    pub target_ceiling: FidelityProfile,
}

pub struct HostCapabilitySnapshot {
    pub display_refresh_mhz: u32, // millihertz: e.g., 60_000, 144_000, 480_000, 540_000
    pub vrr_capable: Option<bool>,
    pub oled_panel_hint: Option<bool>,
    pub gpu_kind: GpuAdapterKind,
    pub supports_verified_backdrop_blur: bool,
    pub total_ram_bytes: Option<u64>,
    pub available_ram_bytes: Option<u64>,
    pub vram_budget_bytes: Option<u64>,
    pub vram_usage_bytes: Option<u64>,
    pub power_source: PowerSource,
    pub thermal_state: ThermalLevel,
    pub psi_some_avg10_bps: u16,
    pub remote_session: RemoteKind,
    pub os_reduced_motion: bool,
    pub os_reduced_transparency: bool,
    pub health: ProbeHealthMap,
}

pub struct MorphSliderState {
    pub auto: bool,
    pub level_pct: u8, // 0..=100 (desktop detents: F2=0, F3=50, F4=100)
    pub preferred_profile: Option<FidelityProfile>, // stores TUI/CLI F0..=F4 choice
    pub active_profile: FidelityProfile,
    pub clamped_ceiling: Option<FidelityProfile>,
    pub clamp_reason: Option<ClampReason>,
}

pub struct EffectIntent {
    pub profile: FidelityProfile,
    pub effect_mix_bps: u16, // 0..=10_000 fixed-point scalar cross-fade (0x0000..=0x2710)
    pub blur_enabled: bool,
    pub shadow_enabled: bool,
    pub motion_horizon_ms: u16, // 0 when reduced_motion; <= 300 otherwise
    pub shader_pass: ShaderPassId, // ShaderPassId::None in Phase A
}

impl MorphPolicyEngine {
    pub fn evaluate(
        &mut self,
        snapshot: &HostCapabilitySnapshot,
        slider: &MorphSliderState,
        pressure: &[ExternalPressureEvent],
        now_ms: u64,
    ) -> EffectIntent;
}
```

**Uncapped Pacing Extension (`AdaptiveFramePacer`):**

* Replace `PacingTier::Interactive120Hz` (`8_333 µs`) with `PacingTier::InteractiveNative { refresh_mhz: u32 }`.
* Compute frame interval with integer floor division: `1_000_000_000 / refresh_mhz` µs (for `540_000 mHz`, `1_851 µs`). Guard `refresh_mhz == 0` by falling back to `60_000 mHz` (`16_666 µs`).
* Preserve `BackgroundStream15Hz` (`66_667 µs`), `TvWallboard2Hz` (`500_000 µs`), and `Dormant0Hz` (`None`).
* Remove `ACTIVE_TICK_HZ = 60` ([backend.rs](../crates/srx-ui/src/backend.rs)). Decouple OS display-link ticks from daemon/PTY polling (`stream_interval_ms`) and `AccessKit` streaming (`66..=100 ms`).

### 3. Cross-OS Hardware, Power, Thermal, and Display Probing

Only `gpui_platform_apple` and `zed-font-kit` are vendored (`Cargo.toml:60-66`), and `K-INV-15` ([specs/kernel.md](../specs/kernel.md)) forbids `wgpu` in `srxd`, `srx-kernel`, and `srx-store`. Phase A splits probes safely:

| Signal | macOS (`vendor/gpui_platform_apple` + safe CLI) | Windows (Phase A `srx-sys` safe CLI/env; Phase B DXGI) | Linux (`srx-sys` `/proc`, `/sys`, env/CLI; zero `wgpu`) |
| :--- | :--- | :--- | :--- |
| **Display Hz / VRR** | `NSScreen.maximumFramesPerSecond`, `CADisplayLink` + `CAFrameRateRange` | `ProbeHealth::Unsupported` in Phase A (`IDXGIOutput6` Phase B) | DRM `/sys/class/drm` modes when readable; Wayland tearing Phase B |
| **SW vs HW GPU** | `MTLDevice` (`isLowPower`, `isRemovable`) | Env/CLI hint or `ProbeHealth::Unsupported` (`DXGI_ADAPTER_FLAG3_SOFTWARE` Phase B) | Denylist strings (`llvmpipe`, `lavapipe`, `lvp`, `softpipe`, `swiftshader`) when adapter info present |
| **GPU Class / VRAM** | `MTLDevice.hasUnifiedMemory`, `recommendedMaxWorkingSetSize`, `currentAllocatedSize` | `ProbeHealth::Unsupported` in Phase A (`DXGI_ADAPTER_DESC3` Phase B) | `/sys/class/drm` vendor/mem hints when readable (`VK_EXT_memory_budget` Phase B) |
| **Power / Thermal** | Reuse `process_info.rs` (`ThermalState`, `PowerMode`) + safe CLI | Safe CLI / `ProbeHealth::Unsupported` | `/sys/class/power_supply/*`, `/sys/class/thermal/thermal_zone*/temp` |
| **Memory Pressure** | `ProbeHealth::Unsupported` or `sysctl` safe CLI | Safe CLI / `ProbeHealth::Unsupported` | `/proc/pressure/memory` (`some avg10` in `u16` bps) |
| **Remote / Headless** | `SSH_CONNECTION` (`kCGSSessionOnConsoleKey` Phase B) | `SSH_*`, `SESSIONNAME`, VDD string checks | `SSH_*`, non-local `$DISPLAY`, missing `/dev/dri/renderD*` |
| **OS A11y Flags** | `accessibilityDisplayShouldReduce{Motion,Transparency}` | `ProbeHealth::Unsupported` in Phase A | XDG Portal / env hints where safe |

**Detection Guards and Fail-Closed Rules:**

* **Hybrid Optimus/PRIME laptops:** Never export `NvOptimusEnablement = 1` or `AmdPowerXpressRequestHighPerformance = 1`. Prefer integrated GPUs on battery and `F0`–`F3`; wake discrete GPUs only on AC + `F4` + explicit opt-in.
* **WSLg and `virtio-gpu`:** Apply the static software-adapter denylist to boot into `F2-SoftwareRaster` when software raster is detected. Boot `VirtualGpu` at `F2` until active-frame timing passes budget.
* **RDP and Virtual Streaming Displays:** Detect remote sessions and VDD driver names (`Parsec Virtual Display`, `IddSampleDriver`). Cap remote sessions at `F2-Flat` with an opaque preset.
* **Unknown Sensors and ICD Crash Guard:** Mark unavailable signals `ProbeHealth::Unsupported` and fail closed to `<= F3`. In Phase 0, evaluate caching the last known-good adapter verdict (or running a short-lived disposable child probe) to avoid repeated hangs on broken GPU ICDs.

### 4. Multi-Rate Rendering, `240–540+ Hz` VRR, and Three-Zone Optical Graph

Full-screen 4K Dual Kawase blur (3–4 passes, estimated `1.0–15.0 ms` depending on GPU; measure in Phase 0) exceeds a `4.17 ms` (`240 Hz`) or `2.08 ms` (`480 Hz`) frame budget. Sharbh isolates hot interaction paths from background chrome (gated on Wave 2's 6 `PartRegion` entities and batched `gpui/pty.rs`):

* **Interaction Plane (Display-Native VRR):** Caret, selection, scroll, dirty PTY cells, and finite transitions submit without waiting on blur passes. `AccessKit` streaming (`10–15 Hz`) and background panes (`<= 15 Hz`) run off the fast path.
* **Chrome Background (Phase A native; Phase B cached blur):** In Phase A, `srx-ui` uses stock `gpui 0.3.0` native `WindowBackgroundAppearance::Blurred` where allowed. In Phase B (`v0.2.0+`), scissor-clipped floating modal backdrops evaluate `1/4`-res Dual Kawase (`~1.4 MiB` @ `1440p`, estimated; measure in Phase 0) refreshed only on intersecting damage (`<= 15–30 Hz`).
* **OLED LFC Anti-Flicker and Finite-Horizon `0 Hz` Scheduler:** Erratic `25–90 Hz` animations trigger OLED LFC (`40–48 Hz`) gamma pulsing. Every transition declares a settle horizon `<= 300 ms`, paces steadily above `60 Hz` (or native panel Hz) while active, and stops at `Dormant0Hz` once settled (`|v| < 0.25 px`) or unfocused. Non-critical visual transitions rate-limit to `>= 350 ms` (`<= 3 Hz`, WCAG 2.3.1).
* **Three-Zone Optical Render Graph:**
  * **Zone 0 (Post-Process-Exempt Authority):** `SafetyCapsule`, approval beacons, and `UndoToast` foregrounds draw last, opaque (`alpha = 1.0`), unblurred, zero shader readback, `Esc`-blocked (`Alt+A` minimize). Modal backdrop dimming scrims (`>= 0.55` in `capsule.rs`) stay separate from opaque card foregrounds.
  * **Zone 1 (Readable Content Plane):** Static build-time solver in `crates/srx-docgen/src/tokens.rs` computes `alpha_min` using **linear-light sRGB compositing** (regression test: `#0A0C10` at `alpha = 0.75` over `#FFFFFF` yields `3.47:1`, not gamma-sRGB `9.05:1`) against `#000000` and `#FFFFFF`. Snap Zone 1 `alpha_min >= 0.92` to `1.0`. Reuse the APCA `Lc` helper in `crates/srx-icons/src/palette.rs`.
  * **Zone 2 (Peripheral Chrome Background):** Titlebar and rail vibrancy require `supports_verified_backdrop_blur == true`. Never fall back to raw unblurred alpha transparency.
* **`BackdropMode` Window-Creation Latch:** Expose `BackdropMode::{Auto, Vibrancy, Opaque}` (default `Auto`). `Auto` selects opaque Direct-to-Display when `min(display_refresh_hz, max_refresh_hz) > 144 Hz` and verified OS vibrancy when `<= 144 Hz` on `F4` panels. Latch `CAMetalLayer.setOpaque` at window creation or reopen (and re-latch cleanly when dragging between `60 Hz` and `240 Hz` monitors only on explicit reopen, displaying a restart hint). Show the estimated compositor-latency note when `Vibrancy` is chosen on `> 144 Hz`.
* **Decoupled Accessibility and OLED Clamps:** `shunya-dark`, `hc-*`, OS `reduced_motion`, and OS `reduced_transparency` clamp blur, shadows, shaders, and animations (`0 ms`) without capping native `144–540+ Hz` typing or scroll refresh rates.

### 5. Dual `ResourceLeaseBroker` Leases, Wire Protocol, and Duration Hysteresis

```mermaid
flowchart TD
    Sup["srxd::sup (500 ms mem/PSI poll)"] --> Broker["ResourceLeaseBroker (trait) / KernelStore (impl)"]
    LLM["P-13 Local LLM Request (Foreground = 2)"] --> Broker
    Broker -->|"Phase A: CMD_UI_PRESSURE_PUSH (0x032A, llm_active)"| UI["srx-ui (client.sock, sub 0x0329)"]
    Broker -.->|"Phase B: CMD_UI_EFFECTS_YIELD (0x032B)"| UI
    UI -->|"UiCore (Interactive = 3, non-preemptible)"| Core["Text, PTY, Input, Zone 0"]
    UI -->|"UiEffects (Batch = 1, no 30s promote, single_gpu_cap = 0)"| Fx["F4 effects delta / Phase B OffscreenTargets"]
    Standalone["Local srx-sys probe fallback (no srxd)"] --> UI
```

* **Priority Split:** `UiCore` holds `Interactive (3)` (never revoked). `UiEffects` holds `Batch (1)` (below `P-13` `Foreground (2)` LLM). Exempt `UiEffects` from `AGED_BATCH_PROMOTE_NS` (`30_000_000_000` ns, `kernel_db.rs:38`) so it never promotes to `Foreground (2)`. Force `single_gpu_cap = 0` for `UiEffects` grants under `idx_resource_grants_single_heavy_gpu` (`ddl.rs:373-376`).
* **Wire Protocol Allocations (`crates/srx-proto/src/version.rs`):**
  * `CapFlags::MORPH_FIDELITY_V1 = 1 << 23`. Fix `DaemonRuntime::handshake` to intersect `hello.client_caps & DAEMON_SUPPORTED_CAPS.bits()`.
  * `CMD_UI_PRESSURE_SUBSCRIBE = 0x0329`: client subscribes to monotonic pressure pushes on `client.sock`.
  * `CMD_UI_PRESSURE_PUSH = 0x032A`: advisory push `{ seq: u64, pressure: PressureLevel, psi_some_avg10_bps: u16, available_bytes: u64, llm_active: bool }`. Does not block LLM allocation on cosmetic UI fades in Phase A.
  * Phase B only: `CMD_UI_EFFECTS_YIELD = 0x032B` (`{ seq: u64, deadline_ms: u32, target_ceiling: FidelityProfile }`) plus `CMD_UI_EFFECTS_YIELD_ACK`, `deadline_ms` miss behavior, and bounded subscriber registry when reclaimable `OffscreenTargets` exist.
  * Handover: reuse `CMD_ADOPT_HANDOVER = 0x000C` (or allocate under `HANDOFF_START = 0x0D20`) with existing `TransferManifest` (`crates/srx-proto/src/surfaces.rs:201`). Do not allocate handover opcodes in the LLM range (`0x0310..=0x0328`).
* **Duration-Normalized Asymmetric Hysteresis:**
  * Track active rendered frames only (ignore idle gaps) in a **`750 ms` sliding window**. Compute **P95** frame time in microseconds and smooth with integer EWMA (`weight = 2_500 bps`, `mu_0 = 0`, `mu_t = (2_500 * p95_us + 7_500 * mu_{t-1}) / 10_000`).
  * Set `target_budget_ms = min(16.67, max(4.17, 1_000_000 / refresh_mhz))` (`1_000_000` in mHz-to-ms gives `16.67 ms` at `60 Hz`, `6.94 ms` at `144 Hz`, `4.17 ms` floor for `>= 240 Hz`).
  * **Immediate `0 ms` step-down:** `Critical` memory from `classify_pressure()`, `Serious`/`Critical` thermal, OS `reduced_motion`, or `GpuCircuitBreaker`.
  * **Soft `250 ms` cross-fade step-down:** `Elevated` memory, `llm_active == true`, AC unplug / Battery Saver, or `mu_t > 9_000 * target_budget_us / 10_000` sustained for `250 ms` of active rendering (`0 px` layout shift).
  * **Automatic step-up:** Require all checks across `>= 5_000 ms` of active rendering and `>= 30 s` cooldown: `mu_t < 5_500 * target_budget_us / 10_000`, `Normal` memory, `Nominal` thermal, `Ac` power (for `F4`), and `llm_active == false`. Defer predictive `delta_vram`/`delta_watts` checks to Phase B after Phase-0 measurements.
  * **Exponential backoff and latch:** `2` frame-miss demotions within `120 s` escalate cooldown `30 s -> 120 s -> 600 s -> session-latched` (reset on display/power topology change or explicit slider input).

### 6. Interactive Morph Level Slider (`srx-ui` and `srx-tui`)

* **`srx-ui` Surfaces:**
  1. `Settings` (`Cmd+,` -> `Appearance`) — track with `Auto` toggle, `F2 Flat (0%)`, `F3 Balanced (50%)`, `F4 Full (100%)` detents, live readout (`active_profile`, `hz`, `VRAM delta`), and `BackdropMode` selector (`Auto | Vibrancy | Opaque`).
  2. `StatusBar` provenance chip popover — clicking `UI: Balanced · LLM` (compact `UI: F3` on `NarrowDesktop` `600–767 px`) opens `OverlayKind::MorphPopover` via `OverlayDispatcher` (`Esc` closes popover without touching `SafetyCapsule`).
  3. `Cmd+K` Command Palette — `Set Morph Level` action with detent shortcuts (`Auto`, `Flat`, `Balanced`, `Full`).
* **Accessibility and Soft-Ceiling Semantics:** Expose `AccessKit` `Role::Slider` with `Left`/`Right`/`Home`/`End` and live `clamp_reason` announcement. User slider settings act as a soft ceiling: hard clamps draw a visible cap tick mark while keeping `preferred_profile` intact for automatic recovery once the clamp clears.
* **`srx-tui` (`F0`):** Settings shows a keyboard-accessible stepped slider (`[Auto | F0 | F1 | F2 | F3 | F4]`) writing `UserGlobal` `[surface]` defaults using a comment-preserving TOML writer while showing `F0 Terminal (active)`.

### 7. Configuration Precedence, Phase-B `ShaderPass`, and Observability

* **Additive Persistence:** Leave `ui-state.v1.json` and `workbench-layout.v1.json` untouched (`#[serde(deny_unknown_fields)]`). Add `#[serde(default)]` `[surface]` keys in `$XDG_CONFIG_HOME/srx/config.toml` (default `~/.config/srx/config.toml`; align [settings.md](./settings.md)): `profile` (`"auto" | "terminal" | "embedded" | "flat" | "balanced" | "full"`), `level_pct` (`Option<u8>`), `backdrop_mode` (`"auto" | "vibrancy" | "opaque"`), and `max_refresh_hz` (`Option<u32>`). Precedence: `Cli > Env > OrgMdm (tighten-only max_fidelity) > UserGlobal > Defaults`. Support existing `--safe-mode` ([main.rs](../crates/srx/src/main.rs), line `95`), `--fidelity-profile`, `--backdrop-mode`, and `SRX_RENDER_PROFILE=flat`. Update `toml_to_jcs` in `crates/srx-kernel/src/config.rs`.
* **`INV-SURF-02` Repo Lockdown:** Reject repo-local `.srx/config.toml` `[surface]`/`[ui]` fidelity, motion, refresh, blur, and shader keys in `parse_style_config_layers` (recording scrubbed keys in `rejected_repo_style_keys`), and return `Err(ConfigWeakenDenied)` on direct `apply_layer` mutation.
* **Observability:** Keep `UiTelemetryEvent` schema unification (`mcp_host.rs` 4 fields, `brand/DESIGN.md` 6 fields, `specs/surfaces.md` 8 fields) in a separate prerequisite PR. Inside `SrxCapRing` (`crates/srx-kit/src/mcp_host.rs`), pin the startup probe verdict plus the last 10 `MorphTransitionRecord` entries (bypassing the `1/s` `last_non_pinned_sec` limiter at lines `498–503` so burst transitions record). Expose full per-signal `ProbeHealth` in `srx doctor --json` and effective provenance in `srx config show --defaults`.
* **Startup GPU Failover:** On startup GPU failure, retry software raster (`lavapipe`/`WARP`) first. Keep non-TTY launches in `F2-Flat` software mode. On an interactive TTY, flush the Write-Ahead Log (WAL) draft before launching `srx-tui` via `CMD_ADOPT_HANDOVER` (`0x000C`).

### 8. Trika Web Portal Morphing and Slider (`sharbh.dev`, `shulni.dev`, `prangri.dev`)

All three static portals keep zero cross-repo Cargo dependencies (`ADR-0009`), zero tracked `.js` files (`count_repo_js_files == 0`), and `0 B JS` / `script-src 'none'` on standard routes and GitHub Pages mirrors:

```mermaid
flowchart LR
    subgraph Standard["Layer A: Standard Routes and GitHub Pages (0 B JS, script-src none)"]
        Media["CSS @media + @supports (p3, HDR, animation-timeline, backdrop-filter, reduced-*)"]
        Radio["Zero-JS Radio Slider (Auto, F0, F1, F2, F3, F4)"]
        Media --> Styles["Linear-Light Scrim Tokens + Scroll Animations + oklch()"]
        Radio --> Styles
    end

    subgraph Isolated["Layer B: Opt-In /showcase/* (ADR-0013 CSP + sha256_sri)"]
        ProbeW["WebGL2 Probe + deviceMemory + rAF 60-540+ Hz"]
        Range["Range Slider (0..100) + Simulated Pressure Presets"]
        Fallback["Normal-DOM Pure-CSS Fallback (Classic Pure-CSS View)"]
        ProbeW --> Canvas["Live Telemetry HUD + P95 Hysteresis (Dual Kawase v0.2.0+)"]
        Range --> Canvas
        Fallback -.-> Canvas
    end
```

* **Layer A (`0 B JS` Pure-CSS + Stepped Radio Slider):**
  * CSS `@media`/`@supports` maps reduced/narrow/slow browsers to `F2-Flat`, `update: fast` to `F3-Balanced`, and capable P3/HDR desktop pointers (`animation-timeline`, `backdrop-filter`, `min-width: 1024px`) to `F4-WebFull`.
  * Emit sibling `<input type="radio" name="morph-level">` elements before `.morph-stage` and `.morph-thumb` so `:checked ~` rules update visuals and thumb position with native arrow-key navigation and zero JS. Reuse `srx-site`'s `verify.rs` duplicate-`@keyframes` check (`lines 138–145`).
* **Layer B (`/showcase/*` Reusing `ADR-0013`):**
  * Phase A ships on `sharbh.dev` (`crates/srx-site`); Phase B mirrors to `shulni.dev` (`shulni/crates/sn-site`) and `prangri.dev` (`prangri/crates/pn-site`).
  * Extend `WEBSITE_HEADERS_ARCADE` (`! Content-Security-Policy`) in `crates/srx-site` strictly for `/showcase/*` using `sha256_sri` (`verify.rs`, not `sha384`), generated build-time JS (zero tracked `.js`), single-backend WebGL2 (`<= 163_840 B` gzip, WebGPU deferred to Phase B), and no `'wasm-unsafe-eval'` until a tracked WASM artifact exists.
  * Enforce `PAGE_GZIP_HARD_CAP = 153_600` (`150 KiB`) on standard HTML pages. Render normal-DOM CSS first, probe WebGL2 excluding `SwiftShader`/`llvmpipe`/`Basic Render Driver`, track `rAF` native cadence (`60–540+ Hz`), run duration-based P95 hysteresis, respect `prefers-reduced-motion`, and offer `Classic Pure-CSS View`.

### 9. Sharbh-First Ownership and Stage-2 Migration to Prangri

In Stage 1, Sharbh Track A ships the entire feature with zero build or runtime dependency on `./prangri/` (`ADR-0009`, `K-INV-15`). In Stage 2 — after `SharbhDev/prangri` passes `ADR-0009` `G14` and `ADR-0020` `M4` gates — the reusable core migrates into `Prangri`:

```mermaid
flowchart LR
    subgraph Stage1["Stage 1: Sharbh Track A (Zero ./prangri/ dep)"]
        Morph["srx-kit::morph (domain-free, idiomatic Rust, u16 bps)"]
        Vec["Golden Conformance Vectors (YAML)"]
        Host["srx-ui + srx-sys + srxd + srx-site"]
        Morph --> Host
        Morph --> Vec
    end

    subgraph Stage2["Stage 2: Prangri Reuse (Post G14 / M4 gates)"]
        PN["SharbhDev/prangri (pn-core, pn-render, pn-widgets, pn-shell, .sn)"]
        ADE["Sharbh ADE Bindings (srxd, broker, INV-SURF-02, SafetyCapsule)"]
        Vec -->|"bit-exact integer parity"| PN
        PN -->|"StranglerSeam"| ADE
    end
```

Three seam invariants keep migration mechanical:

1. **Zero ADE-domain coupling:** `crates/srx-kit/src/morph.rs` accepts generic `HostCapabilitySnapshot` and `ExternalPressureEvent` / `YieldSignal` inputs with zero `srx-llm`, `srx-policy`, `Cedar`, or `srxd` imports.
2. **Deterministic fixed-point math:** All cross-fade scalars (`effect_mix_bps: u16`) and EWMA filters use integer math for reproducible parity across Rust, C11, and `wasm32`. Confine `#[repr(C)]` strictly to Track B's Stage-2 C-ABI shim.
3. **Golden conformance vectors (YAML):** `srx-kit::morph` exports deterministic `(snapshot, pressure, slider) -> (profile, effect_mix_bps, pacing_us, clamp_reason)` YAML vectors. `Prangri` must match every vector before cutover.

---

## Alternatives Considered

* **Single in-process `T0`–`T4` binary:** Rejected; `srx-tui` (`F0`), Track B `srx-sbc` (`F1`), and `srx-ui` (`F2`–`F4`) are separate binaries, and `srx-kit` requires `std`.
* **Bare `T0`–`T4` and `"Morphing UI"` naming:** Rejected; `T0` collides with `P-06`, and `"Morphing UI"` collides with `WorkspaceMode` (`"Workspace Morph"`).
* **Custom `ShaderPass` trait in `srx-kit` (`v0.1.0`):** Rejected; breaks zero-GPU `wasm32` contract and has zero callers in `gpui 0.3.0`.
* **Sharing `Interactive (3)` lease between `UiCore` and `UiEffects`:** Rejected; risks priority inversion against `P-13` local LLM `Foreground (2)`.
* **Separate `#![deny(unsafe_code)]` FFI probe crate:** Rejected; breaks workspace `#![forbid(unsafe_code)]` and the `44`-crate freeze.
* **Single fixed `BackdropMode`:** Rejected; `Auto` gives opaque Direct-to-Display above `144 Hz` and verified vibrancy at `<= 144 Hz`.
* **Frame-count hysteresis and `f32` `#[repr(C)]` in `srx-kit`:** Rejected; frame counts skew `9x` across `60–540 Hz`, and `f32` breaks deterministic cross-language vector parity.
* **Separate `sha384` WebGPU `/showcase/*` CSP policy:** Rejected; reuses `ADR-0013` (`sha256_sri`, single-backend WebGL2, `WEBSITE_HEADERS_ARCADE`).
* **Repo `.srx/config.toml` shader overrides or mutating `ui-state.v1.json`:** Rejected; violates `INV-SURF-02` and breaks `#[serde(deny_unknown_fields)]` rollback.
* **Leaving `adr/0021-mesh.md` ahead of Morph:** Rejected; Morph (`v0.1.0`) precedes Mesh (`v0.4.0+`), so Mesh stays at `adr/0022-mesh.md`, `1 << 24`, and `FF-208..=FF-212` while Morph uses `FF-213..=FF-216`.

---

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :---: | :--- |
| Wave 2 `PartRegion` isolation lags behind `F4` pacing | High | Complete Phase-0 renderer bottleneck fixes before certifying `> 120 Hz` `F4`. |
| Hybrid Optimus/PRIME laptops wake dGPU on battery | High | Prefer low-power integrated GPU on battery and `F0`–`F3`; never export forced-dGPU symbols. |
| `CAMetalLayer.setOpaque()` flashes or exceeds `3 Hz` | High | Latch `BackdropMode` at window creation or reopen only. |
| OLED VRR / LFC (`40–48 Hz`) dark-mode gamma pulsing | Medium | Pace active transitions above `60 Hz` (or native Hz); stop at `Dormant0Hz` within `<= 2 s`. |
| Broken GPU ICD hangs or crashes startup probing | Medium | Evaluate caching last known-good adapter verdict or disposable child probe in Phase 0. |
| Cross-repo drift across `srx-site`, `sn-site`, `pn-site` | Medium | Share CSS token names, radio-slider markup rules, and `ADR-0013` header tests without Cargo deps. |

---

## Strategic Frameworks (`AGENTS.md` §3)

### 1. SWOT Analysis

* **Strengths:** One pure-data `srx-kit::morph` contract covers `F0` (`< 30 MiB`), `F1` (`<= 32 MiB`), `16 GiB` laptops with local LLMs, and `540+ Hz` OLED displays. Linear-light scrim proofs, `0 Hz` idle, and `0 B JS` standard web routes set measurable limits.
* **Weaknesses:** Requires cross-OS probe maintenance and dual-lease broker state. Stock `gpui 0.3.0` defers custom multi-pass shaders to Phase B (`v0.2.0+`).
* **Opportunities:** The live Morph Slider on `sharbh.dev` (and later `shulni.dev`, `prangri.dev`) lets engineers test `F0`–`F4` directly in the browser.
* **Threats:** Driver bugs (`lavapipe`, Windows TDR), OS compositor changes, and contrast regressions if linear-light tests are skipped.

### 2. STRIDE Threat Model

| Threat | Example Attack | Sharbh Control |
| :--- | :--- | :--- |
| **Spoofing** | Repo `.srx/config.toml` sets shaders or disables `reduced_motion`. | `INV-SURF-02` rejects repo `[surface]`/`[ui]` keys; `OrgMdm` locks tighten-only `max_fidelity`. |
| **Tampering** | Translucent chrome lowers contrast or obscures `Cedar` approvals. | Zone 0 foregrounds render last at `alpha = 1.0`, unblurred; Zone 1 enforces linear-light `alpha_min`. |
| **Repudiation** | Unlogged downgrade hides visual changes during triage. | `SrxCapRing` pins startup verdict plus 10 `MorphTransitionRecord` entries (bypassing `1/s` limit). |
| **Information Disclosure** | Probes or `/showcase/*` send GPU/RAM fingerprints externally. | Zero external telemetry; `connect-src 'none'` standard, `connect-src 'self'` on `/showcase/*`. |
| **Denial of Service** | Oscillation or Phase-B shader timeout stalls desktop or LLM. | `UiEffects` `Batch (1)` exempt from `30 s` promotion; exponential backoff; Phase-B 1-strike breaker. |
| **Elevation of Privilege** | Compromised `/showcase/*` script touches `app.sharbh.dev` sessions. | `ADR-0013` scoped Cloudflare `_headers` (`sha256_sri`, `worker-src 'none'`); origin wall (`INV-SURF-06`). |

### 3. Competitive Positioning and TCO

All competitor cells reflect **public documentation (unbenchmarked)**.

| Tool | Low-End (`SSH` / `512 MiB`) | High-Hz (`240–540+ Hz`) | Local LLM Arbitration | `0 Hz` Idle | Web Slider |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VS Code / Cursor** | Electron baseline (`250–1,500+ MiB`) | Compositor-bound | None | Browser loops | JS landing site |
| **Zed (`gpui`)** | Desktop only | Metal high-Hz | None | Pauses display link | Separate web |
| **Ghostty / Kitty / WezTerm** | Terminal only | Strong (WezTerm `60` default) | None | Optional shaders stay active | None |
| **Neovide** | External Neovim | Cursor animation | None | Optional trails | None |
| **Sharbh (`F0`–`F4`)** | **`F0 < 30 MiB` / `F1 <= 32 MiB`** | **Uncapped VRR (LFC guard)** | **`UiEffects` below `P-13` LLM** | **Finite-horizon `0 Hz`** | **`0 B JS` + `/showcase/*`** |

* **TCO note:** One codebase serves constrained terminals and high-refresh workstations without separate product distributions.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **SSH / Embedded Engineer (`F0`/`F1`):** One keyboard workflow across `512 MiB` SBCs and SSH hosts (`TERM=dumb` / `NO_COLOR` auto-detect).
* **Laptop LLM Developer (`F3 <-> F4`):** Local `3B–4B Q4` inference without UI stalls (zero-config `Auto` defaults, advisory pressure push).
* **High-Hz Workstation Engineer (`F4`):** `240–540+ Hz` typing with crisp contrast (`BackdropMode::Auto` opaque scanout; Morph Slider adjusts ceiling).
* **Web Evaluator (`sharbh.dev`):** Zero-install `0 B JS` overview with opt-in `/showcase/*` WebGL2 testbed.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Detection | RPN | Mitigation |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `UiEffects` escalates and ties `P-13` LLM | 9 | 7 | 4 | 252 | Exempt from `AGED_BATCH_PROMOTE_NS`; `single_gpu_cap = 0`. |
| Gamma-sRGB proof passes `< 4.5:1` scrim | 9 | 8 | 2 | 144 | Linear-light compositing in `tokens.rs` + regression test + Zone 0 isolation. |
| `F4 <-> F3` oscillation on VRR display | 6 | 7 | 3 | 126 | `750 ms` sliding P95 window + `30 s -> 120 s -> 600 s -> latch`. |
| Silent `llvmpipe` / WSLg lag | 7 | 6 | 3 | 126 | Static SW denylist latches `F2-SoftwareRaster`. |
| Phase-B shader TDR blanks desktop | 9 | 3 | 4 | 108 | Closed catalog + 1-strike breaker before `GpuCircuitBreaker`. |
| `CAMetalLayer.setOpaque()` flash | 7 | 4 | 3 | 84 | Creation-latched `BackdropMode`. |
| `ui-state.v1.json` rollback failure | 8 | 3 | 2 | 48 | Additive `~/.config/srx/config.toml` `[surface]` keys only. |

### 6. Go-to-Market (GTM) Strategy

* **Interactive Proof Funnel:** Visitors test `F0` through `F4` on `sharbh.dev` using the `0 B JS` radio slider before opting into `/showcase/*`.
* **Measured Telemetry:** Report actual `reported_display_hz`, `active_pacing_hz`, `p99_frame_us`, and `frames_missed_deadline` in `srx doctor --json` and `/showcase/*`.
* **Enterprise Controls:** `OrgMdm` tighten-only `max_fidelity`, `INV-SURF-02` repo lockdown, and unblurred Zone 0 approvals give security teams deterministic behavior.

---

## Non-Functional Requirements

* **Security and Privacy:** Zero external probe telemetry. Repo `.srx/config.toml` `[surface]`/`[ui]` overrides fail closed (`INV-SURF-02`). Standard web routes enforce `script-src 'none'`; `/showcase/*` reuses `ADR-0013` (`sha256_sri`, `worker-src 'none'`, `frame-ancestors 'none'`).
* **Performance, Memory, and Battery:**
  * `F0` (`srx-tui`): `< 30 MiB` RSS; no unconditional `100 ms` idle redraw loop.
  * `F1` (`prangri` `srx-sbc`): `<= 32 MiB` `VmRSS`.
  * `F3` (`srx-ui`, `16 GiB` baseline): `<= 180 MiB` PSS / `<= 250 MiB` `VmRSS` @ `1440p` (`+60 MiB` `4K`, `<= 320 MiB` active PSS).
  * `F4` (`srx-ui`, `>= 24–32 GiB` RAM / `>= 8 GiB` VRAM): evictable `Batch`-leased delta (exact budget calibrated in Phase 0); target active Interaction Plane `< 0.3 ms` submit; `Dormant0Hz` (`< 0.5%` CPU) within `<= 2 s` of idle.
  * Websites: `PAGE_GZIP_HARD_CAP = 153_600` (`150 KiB`) standard HTML, `0 B JS` / `0 B WASM` outside `/showcase/*` and `ADR-0013` arcade routes; WebGL2 `/showcase/*` `<= 163_840 B` gzip.
* **Accessibility:** WCAG `>= 4.5:1` (`>= 7.0:1` `hc-*`), Machado CVD `ΔE_OK >= 0.12`, `<= 3 Hz` flash limit (`>= 350 ms` non-critical transition interval), `AccessKit` `Role::Slider`, decoupled OS `reduced_motion` and `reduced_transparency`.
* **Rollout and Rollback:** Feature-flagged behind `CapFlags::MORPH_FIDELITY_V1` (`1 << 23`). Kill-switches: `--safe-mode`, `--fidelity-profile flat`, and `SRX_RENDER_PROFILE=flat`. Zero breaking edits to `ui-state.v1.json` or `workbench-layout.v1.json`.

---

## Research Evidence Base

### Cataloged Papers (`research/catalog.yaml`)

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Response-time thresholds ground sub-10 ms interaction budgets and pacing tiers. |
| [`10.1145/1073204.1073303`](https://doi.org/10.1145/1073204.1073303) | `baseline` | [editor](../research/editor.md) | Loop-Blinn curve rendering supports crisp GPU glyphs and vector chrome. |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | [editor](../research/editor.md) | UI toolkit survey grounds domain-free `srx-kit::morph` and staged shaders. |
| [`10.1109/TVCG.2009.113`](https://doi.org/10.1109/TVCG.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD simulation validates `ΔE_OK >= 0.12` across scrim-locked themes. |
| [`10.1518/001872097778543886`](https://doi.org/10.1518/001872097778543886) | `threat` | [agents](../research/agents.md) | Automation complacency justifies static, opaque Zone 0 `SafetyCapsule` gates. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Microkernel minimality justifies keeping `srxd` small and `UiEffects` preemptible. |

### Pending `srx-research` Sweep

Twenty-two candidate peer-reviewed papers (high-refresh latency `120–500 Hz`, adaptive fidelity and hysteresis, translucency readability, OLED power, Dual Kawase blur, and automation complacency) are queued for a Phase-0 `srx-research` PRISMA-S sweep into `research/catalog.yaml` (see [research/protocol.md](../research/protocol.md)).

---

## Additional Resources

* [Workbench Design](./workbench.md) | [Portal Design](./portal.md) | [Arcade Design](./arcade.md) | [Local Inference Design](./inference.md)
* **Prangri Renderer Design (`SharbhDev/prangri`):** [renderer.md](https://github.com/SharbhDev/prangri/blob/main/design/renderer.md) | [morph.md](https://github.com/SharbhDev/prangri/blob/main/design/morph.md) | [specs/morph.md](https://github.com/SharbhDev/prangri/blob/main/specs/morph.md) | [ADR-0011](https://github.com/SharbhDev/prangri/blob/main/adr/0011-adaptive-fidelity-unification.md)
* [Prangri Portal Design](https://github.com/SharbhDev/prangri/blob/main/design/portal.md) | [Shulni Portal Design](https://github.com/SharbhDev/shulni/blob/main/design/portal.md)

## Future Improvements

* **Dynamic per-tile luminance scrim (`APCA Lc >= 75`):** Increase translucency inside Phase-B Dual Kawase modals without losing worst-case WCAG guarantees.
* **Cross-machine preference sync:** Replicate `MorphSliderState` defaults across `PersonalFleet` devices via CRDT settings (`v0.3.0+`).
* **Calibrated HDR tone mapping:** Extend `F4` Display-P3/HDR accents using OS EDR headroom APIs.

---

## Stage 0 Amendment: Six-Tier Pure-Visual Contract (`F0 Plain`–`F5 Optical`)

Stage 0 locks the six-tier pure-visual redistribution while `VERSION` stays `0.0.1` (see [ADR-0021](../adr/0021-morph.md)). `SurfaceKind` owns host binary selection; `FidelityProfile` owns visual fidelity only.

| Tier | Name | Slider (`%` / `bps`) | Visual Contract | Hardware / Policy Gate and Phase |
| :---: | :--- | :---: | :--- | :--- |
| `F0` | `Plain` | `0%` / `0` | `0 px` radius, ASCII or dashed wireframe, monochrome or `NO_COLOR`, `0 ms` motion. | Headless CLI, SSH (`TERM=dumb`, `NO_COLOR=1`), `< 30 MiB` RSS. |
| `F1` | `Solid` | `20%` / `2_000` | `0–2 px` corners, solid `1 px` borders, indexed `C8`/`RGB565` or opaque sRGB, zero alpha or motion. | `<= 32 MiB` `VmRSS` (`srx-sbc`), `2 Hz` TV kiosk, `Critical` RAM or thermal, `hc-*`. |
| `F2` | `Flat` | `40%` / `4_000` | `4 px` AA radii, TrueColor sRGB tonal planes, zero shadows, blur, or motion; native VRR typing. | SW raster (`lavapipe`/`WARP`), RDP/VDD, `BatterySaver`, `reduced_motion`, `shunya-dark`. |
| `F3` | `Balanced` | `60%` / `6_000` | `6 px` radii, single-pass soft shadows, `<= 150 ms` micro-motion, zero backdrop blur. | `>= 16 GiB` HW GPU or unsupported probe ceiling; `P-13` active LLM ceiling. |
| `F4` | `Layered` | `80%` / `8_000` | `8 px` radii, Display-P3 `oklch()`, layered shadows, OS vibrancy (`<= 144 Hz`) or linear-light scrims (`> 144 Hz`). | AC power, `>= 24 GiB` RAM, nominal thermal, no active LLM; Phase-A `gpui` max. |
| `F5` | `Optical` | `100%` / `10_000` | `10–12 px` radii, HDR/EDR specular accents, `1/4`-res Dual Kawase modal blur (`APCA Lc >= 75`), tearing VRR (`>= 120 Hz`). | AC power, broker-verified RAM/VRAM headroom, nominal thermal, no active LLM; Phase-B `srx-ui` / `Prangri`. |

* **Orthogonal axes and bounds:** Decouple `DisplayColorSpace` (`Srgb`, `DisplayP3`, `HdrEdr`) from RAM and VRAM tiers. Split `SurfaceFidelityBounds` into `renderable` and `auto_range`. Replace ordinal checks (`!= Full`) with `TierCapabilities` flags in `srx-kit::morph`.
* **Memory, refresh, and Zone-0 guards:** Latch HDR swapchain format at window creation. Pair baked zero-FBO specular LUTs with transient purgeable `F5` modal blur targets purged on `Dormant0Hz`. Keep root swapchains opaque above `144 Hz` with scissor-clipped modal blur. Gate VRAM headroom via `srxd` `ResourceLeaseBroker`. Forbid `D3cold`-waking probes. Enforce APCA `Lc >= 75` without CPU readback. Draw Zone 0 in a final `BlendState::Opaque` pass without backdrop texture bindings.
* **Two-row popover and cross-surface persistence:** Show the `Auto` toggle and live provenance caption on Row 1. Show the symmetrical six-cell `F0`–`F5` rail on Row 2 (`>= 44 px` touch targets). Every surface defaults to `Auto`. Public websites (`sharbh.dev`, `shulni.dev`, `prangri.dev`) persist `morph`, `theme`, `density`, and `cvd` in `localStorage` via a tiny SRI-pinned `assets/prefs.js` helper (`<= 1,024 B` gzip, `script-src 'self'`, zero network, cookies, or DOM injection). App surfaces persist via server-side session plus shared `~/.config/sharbh/config.toml` (`srx-web`, `srx-ui`, `srx-tui`, `srx`) or native `UserDefaults`/`SharedPreferences` plus `SrxMobileBridge` (`app/apple`, `app/android`).
* **Provenance fields:** Emit `effective_profile`, `clamp_reason`, `shader_pass`, `shader_breaker_tripped`, and `offscreen_targets_allocated` from `srx doctor --json` and `SrxCapRing`.

### Staged Cross-Repo Rollout (`F0`–`F5`)

* **Stage 0 (Complete):** Locked the pure-visual `F0`–`F5` contract in `adr/0021-morph.md` and `design/morph.md`.
* **Stage 1 (Complete — `SharbhDev/sharbh` core):** Updated `srx-proto` (`FidelityProfile` `0..=5`, `CapFlags`), `srx-kit::morph` (`TierCapabilities`, `DisplayColorSpace`, `default_level_pct`, `20` YAML + `30` curated vectors), `srx-kernel::config`, and `srxd`/`srx-store`.
* **Stage 2 (Complete — `SharbhDev/sharbh` surfaces and site):** Updated `srx-ui`, `srx`, `srx-tui`, `srx-web`, `srx-mobile`, `app/apple`, `app/android`, `crates/srx-site`, and `VER-SURF-72..=77` with `Auto` defaults and persistence.
* **Stage 3 (Complete — `SharbhDev/prangri` `aa9dd9d`):** Updated `pn-core::morph`, mirrored `20` YAML + `30` curated vectors, Wave 3 `.sn` `@no_trap` fidelity module, `pn-ffi` pods, `G17`/`G18`, and `pn-site` (`prangri.dev` + GH Pages).
* **Stage 4 (Complete — `SharbhDev/shulni` `1e25630`):** Verified `srx-sn check`, `emit-c11`, and strict ISO C11 (`-std=c11 -pedantic-errors -Werror`) against Stage 3 `wave3/pn_core/src/fidelity.sn`, and updated `sn-site` (`shulni.dev` + GH Pages).
* **Stage 5 (Complete — Pin and parity):** Kept `./prangri` at `abf1250` (contains `aa9dd9d`), bumped `./shulni` to `1e25630`, and added a non-Cargo golden-vector byte-parity check in `crates/srx-xtask/src/morph.rs`.

---

## Detailed Implementation Plan

All Phase 0 and Phase A changes stay inside the frozen `44`-crate Track A workspace (`Cargo.toml:3-48`), preserve workspace `#![forbid(unsafe_code)]` (`Cargo.toml:76-77`), obey `K-INV-15` (zero `wgpu` in `srxd`, `srx-kernel`, `srx-store`, or `srx-sys`), and keep zero dependency on `./prangri/` (`ADR-0009`).

### Phase 0 — Measure and Unblock (Prerequisite Before Phase A Feature Code)

1. **Measure `F3` versus `F4` deltas and DWM threshold.** Profile stock-`gpui` `F3` versus `F4` RSS/VRAM at `1440p` and `4K` across macOS Metal, Windows DX11, and Linux Vulkan. Measure Windows 11 `Mica` frame drag at `144 Hz` versus `240 Hz`. Evaluate caching last known-good adapter verdict or a disposable child probe for broken GPU ICDs.
2. **Fix core renderer bottlenecks first.** Finish Wave 2 `PartRegion` isolation (6 entities), batched `gpui/pty.rs` row elements, persistent daemon UDS connection in `daemon.rs`, and remove `ACTIVE_TICK_HZ = 60` plus `50 ms` polling.
3. **Fix colliding IDs and `handshake` intersection.** Confirm `design/mesh.md` stays at `CapFlags::COMPUTE_MESH_V1 = 1 << 24`, `FF-208..=FF-212`, and `adr/0022-mesh.md`. Note `design/sublime.md` proposes `VER-SURF-69..=78` as a draft; reconcile before editing `specs/surfaces.md`. Update `DaemonRuntime::handshake` to intersect `hello.client_caps & DAEMON_SUPPORTED_CAPS.bits()`.
4. **Fix linear-light contrast math.** Replace gamma-encoded compositing in `crates/srx-docgen/src/tokens.rs` with linear-light sRGB compositing and add a regression test for `#0A0C10` at `alpha = 0.75` over `#FFFFFF` (`3.47:1`).
5. **Split separate prerequisite PRs.** Reconcile `UiTelemetryEvent` schema (`mcp_host.rs` 4 fields, `brand/DESIGN.md` 6 fields, `specs/surfaces.md` 8 fields) in its own PR. Run stale `ADR-0001–0011` housekeeping in `principles/README.md` in its own PR. Run the `srx-research` PRISMA-S sweep for the 22 candidate papers.
6. **Draft provisional ADR and glossary updates.** Create `adr/0021-morph.md` (`Status: Proposed`), update `adr/0001-ui.md` and `adr/README.md`, and register new Technical Names in `.srx/ste-glossary.toml`. Defer editing `P-07`, `P-12`, `P-13`, and `P-14` until Phase-0 measurements finish.

### Phase A — `v0.1.0` Lean Core (Write Allowlist)

#### Specs, Features, and Design Docs

7. **`specs/surfaces.md` (Modify)** — Add `F0`–`F4` `TierRange` table, `BackdropMode`, `MorphSliderState`, Three-Zone Optical Graph, and `VER-SURF-72..=VER-SURF-77`.
8. **`specs/kernel.md` (Modify)** — Add `UiEffects` (`Batch = 1`, no `30 s` promote, `single_gpu_cap = 0`), `CMD_UI_PRESSURE_SUBSCRIBE/PUSH`, and `INV-SURF-02` lockdown.
9. **`design/workbench.md`, `design/settings.md`, `design/portal.md` (Modify)** — Update `AdaptiveFramePacer` phrasing, unify user config path to `$XDG_CONFIG_HOME/srx/config.toml` (`~/.config/srx/config.toml`), and link `ADR-0013` `/showcase/*` reuse.
10. **`features/freeze.md`, `features/defaults.md`, `features/surfaces.md`, `features/editor.md` (Modify)** — Register `FF-213..=FF-216`, default `[surface]` values, `"Workspace Morph"` disambiguation, and `MorphSliderState` UX flow.

#### Domain-Free Core and Extraction (`srx-proto`, `srx-sys`, `srx-kit`)

11. **`crates/srx-proto/src/version.rs`, `crates/srx-proto/src/llm.rs`, `crates/srx-proto/src/surfaces.rs`, `crates/srx-proto/src/lib.rs` (Modify)** — Allocate `CapFlags::MORPH_FIDELITY_V1 = 1 << 23`, `CMD_UI_PRESSURE_SUBSCRIBE = 0x0329`, and `CMD_UI_PRESSURE_PUSH = 0x032A` (leave `0x0310..=0x0328` LLM comment scoped strictly to LLM). Define canonical `FidelityProfile`, `UiPressurePush`, and move `HardwareProfile` from `srx-llm`. Reuse existing `TransferManifest` (`surfaces.rs:201`) and `CMD_ADOPT_HANDOVER = 0x000C` (or `HANDOFF_START = 0x0D20`). Re-export new types in `lib.rs`.
12. **`crates/srx-sys/Cargo.toml` (Modify), `crates/srx-sys/src/hardware.rs` (Create), `crates/srx-sys/src/memory.rs` (Modify), `crates/srx-sys/src/lib.rs` (Modify)** — Add `srx-proto` dependency. Extract `detect_hardware()` from `srx-llm/src/fit.rs`. Add pure `/proc`, `/sys`, env, and safe CLI checks (zero `wgpu`, zero `unsafe`). Keep `psi_some_avg10_bps: u16`. Return `ProbeHealth::Unsupported` on unprobed macOS/Windows APIs.
13. **`crates/srx-kit/src/morph.rs` (Create), `crates/srx-kit/src/lib.rs` (Modify)** — Implement idiomatic Rust, zero-ADE, `wasm32`-clean types (`TierRange`, `BackdropMode`, `ProbeHealthMap`, `HostCapabilitySnapshot`, `MorphSliderState`, `ExternalPressureEvent`, `YieldSignal`, `ShaderPassId::None`, `EffectIntent` with `effect_mix_bps: u16`, `MorphPolicyEngine::evaluate`). Use `750 ms` sliding window, integer EWMA (`weight = 2_500 bps`), `250 ms` miss, `5_000 ms` active stability + `30 s` cooldown, `2` demotions in `120 s` backoff, and YAML golden conformance vectors.
14. **`crates/srx-kit/src/overlay.rs` (Modify)** — Replace `PacingTier::Interactive120Hz` with `PacingTier::InteractiveNative { refresh_mhz: u32 }` (`refresh_mhz == 0` guard -> `60_000 mHz`). Keep `BackgroundStream15Hz`, `TvWallboard2Hz`, `Dormant0Hz`. Move `DensityProfile` here from `srx-ui`.
15. **`crates/srx-kit/src/types.rs`, `crates/srx-kit/src/mcp_host.rs` (Modify)** — Keep `UiStateStore` (`ui-state.v1.json`) untouched. Add `TERM=dumb` to `SurfaceSelector::select` (`is_tv_os` already exists at `types.rs:716-738`). Pin startup probe verdict plus last 10 `MorphTransitionRecord` entries inside `SrxCapRing` (`mcp_host.rs`), bypassing `last_non_pinned_sec` (`lines 498–503`) for transition records.

#### Broker, Pressure Push, and `INV-SURF-02` (`srx-kernel`, `srx-store`, `srxd`, `srx-llm`)

16. **`crates/srx-kernel/src/broker.rs`, `crates/srx-kernel/src/lib.rs` (Modify)** — Add lease class (`UiCore [Interactive = 3]` vs `UiEffects [Batch = 1]`) and `classify_pressure()` reuse helper. Re-export new types in `lib.rs`.
17. **`crates/srx-store/src/kernel_db.rs`, `crates/srx-store/src/ddl.rs` (Modify)** — Exempt `UiEffects` from `AGED_BATCH_PROMOTE_NS` (`30_000_000_000` ns, `kernel_db.rs:38`) and force `single_gpu_cap = 0` under `idx_resource_grants_single_heavy_gpu` (`ddl.rs:373-376`).
18. **`crates/srx-kernel/src/config.rs` (Modify)** — Add `#[serde(default)]` `[surface]` (`profile`, `level_pct`, `backdrop_mode`, `max_refresh_hz`) for `UserGlobal`, `Cli`, and tighten-only `OrgMdm`. Reject repo `.srx/config.toml` `[surface]`/`[ui]` keys in `parse_style_config_layers` (`rejected_repo_style_keys`) and return `Err(ConfigWeakenDenied)` in `apply_layer`. Update `toml_to_jcs`. Note `PartialConfig` is an internal `#[serde(deny_unknown_fields)]` Rust struct.
19. **`crates/srxd/src/sup.rs`, `crates/srxd/src/lib.rs` (Modify)** — Intersect `CapFlags::MORPH_FIDELITY_V1` in `DaemonRuntime::handshake`. Handle `CMD_UI_PRESSURE_SUBSCRIBE` (`0x0329`) on `client.sock` and push advisory `CMD_UI_PRESSURE_PUSH` (`0x032A`, `llm_active`). Reuse `CMD_ADOPT_HANDOVER` (`0x000C`) for bounded TTY handovers.
20. **`crates/srx-llm/Cargo.toml`, `crates/srx-llm/src/fit.rs` (Modify)** — Add `srx-sys` dependency and import `HardwareProfile`/`detect_hardware()` from `srx-proto` and `srx-sys`.

#### CLI, TUI, Brand Scrim Proofs, and Tokens (`srx`, `srx-tui`, `brand/`, `srx-docgen`, `srx-icons`)

21. **`crates/srx/src/main.rs` (Modify)** — Route bare `srx` launch through `SurfaceSelector::select`. Add `--fidelity-profile`, `--backdrop-mode`, and `SRX_RENDER_PROFILE` (`--safe-mode` already exists at line `95`). Extend `srx doctor --json` and `srx config show --defaults` with `ProbeHealth` and provenance.
22. **`crates/srx-tui/src/runtime.rs`, `crates/srx-tui/src/theme.rs` (Modify)** — Replace unconditional `100 ms` idle redraw with event-driven wakeups. Add keyboard stepped slider `[Auto | F0 | F1 | F2 | F3 | F4]` writing `UserGlobal` `[surface]` with a comment-preserving TOML writer.
23. **`brand/tokens.toml`, `brand/themes/*.toml`, `brand/DESIGN.md`, `brand/generated/tokens.rs` (Modify)** and **`crates/srx-docgen/src/tokens.rs`, `crates/srx-docgen/tests/brand_tokens.rs` (Modify)** — Compute linear-light worst-case `#000000`/`#FFFFFF` `alpha_min` per theme (snap `>= 0.92` to `1.0`, assert `1.0` for `hc-*` and `shunya-dark`), add `#0A0C10` regression test, add `os_reduced_motion` to `ResolveInput` (updating all callers), and run `cargo xtask docs sync` to regenerate `brand/generated/tokens.rs`.
24. **`crates/srx-icons/src/theme.rs`, `crates/srx-icons/src/palette.rs` (Modify)** — Expose `scrim_alpha_min` and `os_reduced_motion` reusing the existing APCA `Lc` helper in `palette.rs` while keeping `SafetyCapsuleSet` sealed.

#### Desktop Presenter and Probes (`srx-ui`, `vendor/gpui_platform_apple`)

25. **`vendor/gpui_platform_apple/src/display_link.rs` (Modify)** — Keep `CADisplayLink` (avoid `CAMetalDisplayLink`). Enable required `objc2_quartz_core` features and set `CAFrameRateRange { minimum, maximum, preferred }` from active display refresh (`0 Hz` pause when idle).
26. **`vendor/gpui_platform_apple/src/metal_renderer.rs` (Modify)** — Thread creation-latched `BackdropMode` through `gpui_platform_apple` (`Opaque` keeps Direct-to-Display; `Vibrancy` sets transparent only at creation). Expose adapter class without waking discrete GPUs on battery. Fix the comment explaining `min_by_key(|d| (d.isRemovable(), !d.isLowPower()))`.
27. **`crates/srx-ui/Cargo.toml`, `crates/srx-ui/src/main.rs`, `crates/srx-ui/src/lib.rs`, `crates/srx-ui/src/backend.rs` (Modify)** — Add `srx-sys` dependency. Remove `ACTIVE_TICK_HZ = 60`, inspect `VALID_GPU_BACKENDS` and adapter hints against SW/VDD denylists, and assemble `HostCapabilitySnapshot` reusing `gpui_platform_apple/src/process_info.rs`.
28. **`crates/srx-ui/src/daemon.rs`, `crates/srx-ui/src/shell.rs` (Modify)** — Subscribe to `CMD_UI_PRESSURE_SUBSCRIBE` on persistent UDS with standalone local-probe fallback. Embed `MorphPolicyEngine` and `MorphSliderState`; decouple display-link ticks from polling and `AccessKit` (`10–15 Hz`).
29. **`crates/srx-ui/src/gpui_app.rs`, `crates/srx-ui/src/gpui/mod.rs`, `crates/srx-ui/src/gpui/{tokens,chrome,capsule,palette}.rs` (Modify)** — Use hoisted `srx_kit::DensityProfile` and existing `cap.scrim_min_alpha()` (`capsule.rs:28`). Enforce Zone 0 opaque foregrounds (`alpha = 1.0`, unblurred). Add `StatusBar` chip (`UI: Balanced · LLM`; `UI: F3` on `NarrowDesktop` `600–767 px`), `OverlayKind::MorphPopover`, `Settings` Morph Slider + `BackdropMode` selector (inside `palette.rs`/workbench settings views), `Cmd+K` `Set Morph Level`, `AccessKit` `Role::Slider`, and startup GPU failover (SW raster first, stay in `F2-Flat` if no TTY, WAL flush + `CMD_ADOPT_HANDOVER` to `srx-tui` if TTY).

#### `sharbh.dev` Web Morph, Tests, and CI (`srx-site`, `srx-drive`, `srx-verify`, CI)

30. **`crates/srx-site/assets/{tokens,arcade,pitch}.css`, `crates/srx-site/src/theme.rs` (Modify)** — Add Layer A pure-CSS `@media`/`@supports` auto-morph (`F2-Flat` -> `F3-Balanced` -> `F4-WebFull`) and `:checked ~` radio Morph Slider (`Auto | F0 | F1 | F2 | F3 | F4`). Reuse duplicate-`@keyframes` check in `verify.rs:138-145`.
31. **`crates/srx-site/src/lib.rs`, `crates/srx-site/src/routes.rs`, `crates/srx-site/src/showcase.rs` (Create), `crates/srx-site/src/verify.rs` (Modify)** — Mount stepped radio slider on standard routes (`0 B JS`, `script-src 'none'`). Mount `/showcase/*` reusing `ADR-0013` (`build.rs`/`boot.rs` pattern, `WEBSITE_HEADERS_ARCADE` `! Content-Security-Policy` extension, `sha256_sri`, zero tracked `.js`, single-backend WebGL2 `<= 163_840 B` gzip, no `'wasm-unsafe-eval'`, normal-DOM fallback, `<input type="range" min="0" max="100">`, `Classic Pure-CSS View`). Enforce `PAGE_GZIP_HARD_CAP = 153_600` (`150 KiB`).
32. **`crates/srx-drive/src/gates.rs`, `crates/srx-verify/src/bench.rs` (Modify)** — Align `HardwareTier` with `FidelityProfile` (keep `HardwareTierMetadata` unchanged). Distinguish `MAX_TYPING_P99_US` (`srx-drive`) from `ADEMARK_MAX_TYPING_LAG_P95_MS` (`srx-verify`), use display-relative `target_budget_ms`, and add Zone 0 pixel-invariance assertions over `#FFFFFF` and `#FF00FF`.
33. **`.github/workflows/ci.yml`, `.github/workflows/website.yml` (Modify)** — Gate CI on `cargo deny check --features srx-ui/gpui-native`, `cargo xtask site check --verify-target gh-pages --verify-target website`, and golden conformance vector verification.

### Phase B — Deferred Roadmap Stubs (Outside `v0.1.0` Write Allowlist)

Do not edit these items during Phase 0 or Phase A:

34. **Audited `ShaderPassId` catalog and tearing VRR (`v0.2.0+`):** Pending `Open Question 3`, evaluate `1/4`-res Dual Kawase modal blur (`APCA Lc >= 75` clamp), 1-strike shader breaker, reclaimable `OffscreenTargets` with `CMD_UI_EFFECTS_YIELD` (`0x032B`) + `ACK`, measured `delta_vram`/`delta_watts`, DXGI `ALLOW_TEARING`, Wayland `wp_presentation` / `wp_tearing_control_v1`, and optional WebGPU `/showcase/*`.
35. **`shulni.dev` and `prangri.dev` parity (follow-up):** Mirror Layer A `0 B JS` radio slider and `ADR-0013` `/showcase/*` route in `shulni/design/portal.md`, `shulni/crates/sn-site`, `prangri/design/portal.md`, and `prangri/crates/pn-site`.
36. **Stage-2 `Prangri` migration (post `G14` / `M4`):** `SharbhDev/prangri` landed `ADR-0009` (`fe7f419`) and `ADR-0011` (`c0d0b46`) with `28`-vector parity and Wave 3 `.sn` modules. Track A delegation via `StranglerSeam` waits for `G14` and `M4`.

### Verification Plan (`VER-SURF-72`–`VER-SURF-77`)

| Gate ID | Scope / Runner | Check / Test | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **`VER-SURF-72`** | `srx-kit::morph` (headless) | Unit + `proptest` + YAML vector export + `MorphSliderState` | No limit oscillation across bursty synthetic load; `0 px` layout shift; deterministic integer vectors; `#![forbid(unsafe_code)]`, `wasm32`-clean, zero ADE imports. |
| **`VER-SURF-73`** | `srx-kit`, `srx-ui`, `srx-drive` (headless virtual clock) | Pacing across `{60, 120, 144, 240, 360, 480, 540} Hz` + OLED LFC + idle | Active interval equals `1_000_000_000 / refresh_mhz` µs (`0 mHz -> 60_000 mHz`); transitions `>= 60 Hz` (or native); `Dormant0Hz` (`< 0.5%` CPU) within `<= 2 s`; `AccessKit` `10–15 Hz`. |
| **`VER-SURF-74`** | `srx-kernel`, `srx-store`, `srxd`, `srx-ui` (headless) | Lease exemption + `client.sock` push + backoff | `UiEffects` stays `Batch (1)` past `30 s` and sets `single_gpu_cap = 0`; `CMD_UI_PRESSURE_PUSH` (`0x032A`) updates chip without blocking LLM; `30 s -> 120 s -> 600 s -> latch` verified. |
| **`VER-SURF-75`** | `srx-docgen`, `srx-ui`, `srx-drive` (headless + GPU) | Linear-light scrim proof + Zone 0 pixeldiff + `BackdropMode` latch | `#0A0C10 @ 0.75` over `#FFFFFF` returns `3.47:1`; all 22 themes / 44 `cvd_safe` states pass WCAG `>= 4.5:1` (`>= 7.0:1` `hc-*`); Zone 0 fg invariant over `#FFFFFF`/`#FF00FF`; zero mid-session `setOpaque()` flips. |
| **`VER-SURF-76`** | `srx-kernel`, `srx-sys`, `srx`, `srx-ui` (headless) | `INV-SURF-02` + SW/VDD mocks + `MorphSliderState` + `SrxCapRing` + rollback | Repo `[surface]`/`[ui]` keys recorded in `rejected_repo_style_keys` and fail `apply_layer` with `ConfigWeakenDenied`; unknown probes fail closed `<= F3`; `ui-state.v1.json` untouched; `SrxCapRing` keeps startup verdict + 10 burst transitions. |
| **`VER-SURF-77`** | `srx-site` (headless) | Static verify + `ADR-0013` `_headers` + `sha256_sri` + slider HTML | `0 B JS` / `0 B WASM` and `script-src 'none'` on standard routes and GitHub Pages; `count_repo_js_files == 0`; `/showcase/*` emits `ADR-0013` CSP + `sha256_sri` + WebGL2 `<= 163_840 B` gzip + normal-DOM fallback; standard HTML `<= 153_600 B` gzip. |

* **Standard Commands:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` on touched workspace crates, `cargo test --manifest-path crates/srx-docgen/Cargo.toml`, `cargo test --manifest-path crates/srx-site/Cargo.toml`, `cargo check --manifest-path vendor/gpui_platform_apple/Cargo.toml` (macOS), `cargo deny check --features srx-ui/gpui-native`, `cargo xtask site check --verify-target gh-pages --verify-target website`, `cargo xtask docs sync` (when regenerating synced blocks/tokens), `cargo xtask docs check`, `cargo xtask track check`, and `cargo xtask validate`.

### Completed Implementation Coverage (Batches 21–38)

* **Allocation-free policy engine (`srx-kit`, Batch 37):** `56fb7b39` replaces `VecDeque` buffers and per-frame sort calls in `MorphPolicyEngine` with a `64 B` `32`-bin `TumblingHistogram`. It uses fixed `[u64; 4]` backoff timestamps and an inline `10`-entry transition ring with clock-regression reset.
* **GPUI desktop and kiosk (`srx-ui`):** `chrome.rs`, `rail.rs`, `inspector.rs`, `code.rs`, `thread.rs`, `pty.rs`, `plugins.rs`, `outliner.rs`, `neighbors.rs`, `palette.rs`, and `kiosk.rs` apply morph radii and colors across `F0`–`F4`. Zone-0 `cedar_capsule` and `tv_capsule` surfaces stay opaque.
* **Headless GPUI E2E (`gpui_headless_e2e.rs`):** `morph_popover_renders_persists_surface_config_and_restores_focus_in_headless_gpui` sweeps `F0`–`F4` across `ThreadFirst`, `IdeFull`, and inspector tabs `Diff`, `Plan`, `Agents`, and `Plugins`. `live_critical_pressure_push_triggers_gpui_yield_reclaim_and_flat_render` verifies non-blocking yield reclaim and `Flat` render stability.
* **Terminal UI (`srx-tui`):** `render.rs` and `outliner.rs` apply `tui_border_type_for_morph` (`Plain` for `F0`–`F2`, `Rounded` for `F3`–`F4`). `NoColor` ASCII mode clamps all borders to `Plain`.
* **Apple SwiftUI (`app/apple`):** `SharbhRootView.swift` suppresses animations when `animationsEnabled` is false and shows a read-only `FX` badge on `TvWallboardView`. `Screens.swift` applies `SrxMorphSurfaceModifier` to `TerminalScreen`, `DiffScreen`, and the Settings preview card. `SrxMobileKitTests.swift` verifies all five profile token rows.
* **Android Compose (`app/android`, Batch 29):** `Morph.kt` defines `SrxMorphPolicy` across `F0`–`F4` with uncapped VRR above `120 Hz`. `MainActivity.kt` reads display refresh, battery saver, thermal status, and reduce-motion. `SharbhApp.kt` adds a Settings selector hidden on TV kiosks, leaves `ApprovalsScreen` opaque, and shows a read-only TV `FX` badge. `MorphPolicyTest.kt` covers all policy rules on Ubuntu CI.
* **Live `srxd` SSR web (`srx-web`, Batch 36):** `ui.rs` renders zero-JS live tier badges, tier captions, dashed `F0` wireframes, and specular `F4` glass across cards and the 7-tool CSS drawer (`.ws-kbd-pop`). Zone-0 badges stay solid and unblurred across all tiers.
* **Phase-B live UDS and diagnostics (Batches 30, 33–35):** `srx-proto` adds `CMD_UI_EFFECTS_YIELD` (`0x032B`), `UiEffectsYieldRequest`, and `UiEffectsYieldAck`. `srx-kit::morph` adds `DualKawaseModalBlurQuarterRes` (`APCA Lc >= 75`), `ShaderFaultBreaker`, `OffscreenTargetBudget`, and `VrrTearingMode`. `srxd` enforces `Client`/`Admin` plane checks and monotonic `seq` caching (`78227ec8`). `srx-ui` dispatches async UDS yield acks from GPUI (`feaebeb4`) and shows breaker/offscreen telemetry in `MorphPopover` (`cf65b94b`). `srx doctor --json` emits all seven `ProbeHealthMap` signals.
* **Stage-2 `Prangri` unification (Batch 31 and `Prangri ADR-0011`):** `SharbhDev/prangri` `ADR-0009` (`fe7f419`) ported `pn-core::morph` with `18`-vector parity, `InteractiveNative` pacing, `UiIntent::SetMorphLevel`, and `#[repr(C)]` pods. `SharbhDev/prangri` [`ADR-0011`](https://github.com/SharbhDev/prangri/blob/main/adr/0011-adaptive-fidelity-unification.md) (`PN-F-037`, `c0d0b465`) owns allocation-free `TumblingHistogram` (zero `VecDeque`), `28` vectors, `SealedSafety`, and the `22`-theme APCA scrim LUT. It also owns `FidelityControlWidget`, `G17`/`G18` (`22` live gates), Wave 3 `.sn` parity (`356/356` `@no_trap`, `575` obligations), and `pn-site` proofs (`11` specimens, `0 B` JS). `srx-kit::morph` mirrors `TumblingHistogram`, `FidelityPolicyKernel`, and `crates/srx-kit/tests/fixtures/morph_vectors_v1.txt`. Track A keeps zero Cargo dependency on `./prangri/`.
* **Verification runner (`srx-xtask`):** `morph.rs` enforces bounded probe timeouts and gates `VER-SURF-72` through `VER-SURF-77`, including live UDS `CMD_UI_EFFECTS_YIELD` tests and headless GPUI tests.
