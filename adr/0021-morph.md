# ADR-0021: Adaptive Fidelity and Morphing UI Architecture

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Proposed
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-24`
* **Amends:** [ADR-0001](./0001-ui.md)
* **Scope:** Canonical `F0`–`F4` adaptive fidelity profiles (`FF-213`–`FF-216`), uncapped display-native VRR pacing, dual `UiCore` and `UiEffects` resource leases, Three-Zone Optical Render Graph, `INV-SURF-02` `[surface]` lockdown, desktop/TUI/web Morph Sliders, and Stage-2 `Prangri` reuse.

## Context

Sharbh runs on constrained SSH terminals, embedded boards, integrated-GPU laptops, and high-refresh desktop monitors above `120 Hz`. A single fixed visual budget either slows down low-resource devices or wastes available headroom on high-refresh systems.

At the same time, visual effects must never lower security contrast, starve active LLM inference leases, or allow untrusted repository configs to change global presentation rules. This record proposes a deterministic, pure-data policy layer inside Track A (`srx-kit::morph`) that scales fidelity safely and prepares clean reuse by `SharbhDev/prangri` in Stage 2.

## Decision

1. **Pure-data `F0`–`F4` taxonomy (`FF-213`):** Keep canonical fidelity policy in `crates/srx-kit/src/morph.rs` with integer basis-point arithmetic (`u16`), zero `#[repr(C)]`, zero GPU crate dependencies, and zero ADE-domain imports. Re-export `srx_proto::FidelityProfile` (`Terminal`, `Embedded`, `Flat`, `Balanced`, `Full`) alongside `TierRange`, `BackdropMode`, `ProbeHealth`, `HostCapabilitySnapshot`, `MorphSliderState`, `EffectIntent`, and `MorphPolicyEngine`. `MorphPolicyEngine` (`56fb7b39`) uses an allocation-free `64 B` `32`-bin `TumblingHistogram`, fixed `[u64; 4]` backoff timestamps, and an inline `10`-entry transition ring.
2. **Uncapped display-native VRR pacing (`FF-214`):** Replace fixed `120 Hz` pacing ceilings with `PacingTier::InteractiveNative { refresh_mhz }`, defaulting `0 mHz` to `60_000 mHz`. Pace macOS frames through `CADisplayLink` `CAFrameRateRange` and pause at `Dormant0Hz` when idle. Keep `AccessKit` streaming throttled to `10–15 Hz` with immediate flush on focus and typing.
3. **Dual UI resource leases and push IPC (`FF-215`):** Split UI resource leases into `UiCore` (`Interactive = 3`) and preemptible `UiEffects` (`Batch = 1`, exempt from `30 s` batch promotion, with `single_gpu_cap = 0`). Negotiate `CapFlags::MORPH_FIDELITY_V1` (`1 << 23`) during daemon handshake. Stream advisory pressure updates over `CMD_UI_PRESSURE_SUBSCRIBE` (`0x0329`) and `CMD_UI_PRESSURE_PUSH` (`0x032A`) with local-probe fallback when offline.
4. **Three-Zone Optical Render Graph and `INV-SURF-02` (`FF-216`):** Draw Zone 0 safety overlays (`SafetyCapsule`, approval beacons, `UndoToast`) last with opaque foregrounds (`alpha == 255`), zero blur, and zero shader readback. Compute Zone-1 scrim floors in linear-light sRGB (`>= 0.92` snaps to `1.0`). Latch `BackdropMode::{Auto, Vibrancy, Opaque}` at window creation only. Reject repository `.srx/config.toml` `[surface]` and `[ui]` overrides with `ConfigWeakenDenied`.
5. **User controls and persistence across surfaces:** Expose stepped Morph Sliders (`Auto`, `F0`–`F5`) in desktop `srx-ui` (`OverlayKind::MorphPopover`, `Cmd+K`, and `Settings`), `srx-tui`, `srx` CLI flags (`--fidelity-profile`, `--backdrop-mode`), Apple `SrxMobileUI`, Android Compose, and the `sharbh.dev`, `shulni.dev`, and `prangri.dev` Layer A FX popovers. Every surface defaults to `Auto`. Public websites persist `morph`, `theme`, `density`, and `cvd` in `localStorage` via a tiny SRI-pinned `assets/prefs.js` helper (`<= 1,024 B` gzip, `script-src 'self'`, zero network or cookies). App surfaces persist via server-side session plus shared `~/.config/sharbh/config.toml` (`srx-web`, `srx-ui`, `srx-tui`, `srx`) or native `UserDefaults`/`SharedPreferences` plus `SrxMobileBridge` (`app/apple`, `app/android`).
   * **GPUI desktop and kiosk parity:** All `srx-ui` GPUI workbench panes, overlays (`palette`, `settings`, `morph` popover), and TV kiosk tiles scale corner radii across `F0`–`F4`. Zone-0 `cedar_capsule` and `tv_capsule` surfaces stay opaque.
   * **Terminal border parity:** `srx-tui` scales pane and outliner border glyphs between `Plain` (`F0`–`F2`) and `Rounded` (`F3`–`F4`). ASCII `NoColor` mode clamps borders to `Plain`.
   * **Apple SwiftUI parity:** `SrxMorphSurfaceModifier` applies corner radius, border stroke, and shadow on `TerminalScreen`, `DiffScreen`, and the Settings preview card. `TvWallboardView` shows a read-only `FX` badge.
   * **Live `srxd` web parity:** `srx-web` renders a zero-JS CSS active tier readout, tier captions, dashed `F0` wireframe, and specular `F4` glass across cards and the 7-tool CSS drawer (`.ws-kbd-pop`). Zone-0 badges stay solid and unblurred.
   * **Android Compose parity:** `app/android` defines `SrxMorphPolicy` in `Morph.kt`, reads refresh rate, battery saver, thermal status, and reduce-motion in `MainActivity.kt`, adds a Settings slider, and locks TV wallboards read-only.
6. **Phase-B foundations (`0x032B`):** `srx-proto` defines `CMD_UI_EFFECTS_YIELD` (`0x032B`), `UiEffectsYieldRequest`, and `UiEffectsYieldAck`. `srxd` validates `Client` or `Admin` planes and records monotonic `seq` acknowledgements. `srx-ui` wires `report_ui_effects_yield`, non-blocking GPUI critical pressure reclaim, and `MorphPopover` Phase-B diagnostics. `srx doctor --json` emits all seven `ProbeHealthMap` signals without GPU initialization.
7. **Stage-2 `Prangri` boundary:** Keep zero Cargo dependency on `./prangri/` per [ADR-0009](./0009-shulini.md). `Prangri` `ADR-0009` (`fe7f419`) ported `18`-vector parity, `PacingMode::InteractiveNative`, `UiIntent::SetMorphLevel`, and `#[repr(C)]` pods. `SharbhDev/prangri` [`ADR-0011`](https://github.com/SharbhDev/prangri/blob/main/adr/0011-adaptive-fidelity-unification.md) (`PN-F-037`, `c0d0b465`) owns allocation-free `TumblingHistogram`, `28` vectors, `SealedSafety`, and the `22`-theme APCA scrim LUT. It also owns `FidelityControlWidget`, `G17`/`G18`, Wave 3 `.sn` parity, and `pn-site` proofs. `srx-kit::morph` aligns with zero-`VecDeque` `TumblingHistogram` and the `28`-vector fixture.

## Amendment (`2026-12-26`): Six-Tier Pure-Visual Redistribution (`F0`–`F5`)

This amendment records the Stage 0 contract that expands `FidelityProfile` from five tiers (`F0`–`F4`) to six pure-visual tiers (`F0`–`F5`) while `VERSION` stays `0.0.1`:

1. **Pure-visual ladder:** Replace host-binary labels inside `FidelityProfile` with `Plain` (`0`), `Solid` (`1`), `Flat` (`2`), `Balanced` (`3`), `Layered` (`4`), and `Optical` (`5`). `SurfaceKind` owns binary selection. `Flat` (`2`) and `Balanced` (`3`) keep their current discriminants.
2. **Exact detents and bounds:** Space default slider values across `0`, `20`, `40`, `60`, `80`, and `100` (`2_000 bps` per step). Split `SurfaceFidelityBounds` into `renderable` and `auto_range`. Keep `UserGlobal` `preferred_profile` editable across `0..=5` on every surface.
3. **Phase-A and Phase-B split:** Bind verified native OS vibrancy to `F4` (`Layered`). Bind closed multi-pass shaders (`DualKawaseModalBlurQuarterRes`, `APCA Lc >= 75`, 1-strike breaker) and tearing VRR (`>= 120 Hz`) to `F5` (`Optical`).
4. **Orthogonal `DisplayColorSpace`:** Decouple `Srgb`, `DisplayP3`, and `HdrEdr` from RAM and VRAM tiers. This lets `16 GiB` Display-P3 laptops keep wide-gamut colors.
5. **Memory, refresh, and Zone-0 guards:** Latch HDR swapchain format at window creation. Use baked zero-FBO specular LUTs plus transient purgeable `F5` modal blur targets. Purge those targets on `Dormant0Hz` entry to free VRAM for local LLMs. Keep root swapchains opaque above `144 Hz` with scissor-clipped modal blur. Read VRAM headroom from `srxd` `ResourceLeaseBroker`. Forbid `D3cold`-waking GPU probes. Enforce APCA `Lc >= 75` without CPU readback. Render Zone 0 in a final `BlendState::Opaque` pass without backdrop texture bindings.
6. **Two-row popover (website):** Put the `Auto` toggle and live provenance caption on Row 1. Put the symmetrical six-cell `F0`–`F5` rail on Row 2 (`>= 44 px` touch targets). Use progressive disclosure on compact hosts. Hoist radio inputs to `<body>` and persist selection via SRI-pinned `assets/prefs.js` (`<= 1,024 B` gzip, `script-src 'self'`).
7. **Provenance and rollout:** Extend `srx doctor --json` and `SrxCapRing` with `effective_profile`, `clamp_reason`, `shader_pass`, `shader_breaker_tripped`, and `offscreen_targets_allocated`. Stages 0–5 are complete across `SharbhDev/sharbh`, `SharbhDev/prangri` (`aa9dd9d`, pinned at `abf1250`), and `SharbhDev/shulni` (`1e25630`). `srx-xtask` enforces non-Cargo byte parity across the `20` YAML and `30` curated vector fixtures.

## Consequences

* **Positive:** Low-resource systems stay responsive with zero effect overhead. High-refresh systems scale smoothly above `120 Hz` without hard ceilings. Safety chrome remains opaque and legible across all 22 themes.
* **Trade-off:** Unprobed OS APIs report `ProbeHealth::Unsupported` and fail closed to `<= Balanced`. `BackdropMode` changes take effect on the next window creation instead of flipping mid-session.
* **Deferred:** Runtime GPU execution of `DualKawaseModalBlurQuarterRes`, OS tearing swapchains (`DXGI` and Wayland), and physical multi-OS benchmarks wait for Phase-0 hardware measurements.

## Alternatives Rejected

* **Fixed `60 Hz` or `120 Hz` cap:** Rejected because gaming and workstation monitors run at `144 Hz` to `540 Hz`.
* **Runtime `wgpu` probing in `srx-sys` or `srxd`:** Rejected because it violates `K-INV-15` compile-time isolation and adds GPU driver failure risk.
* **Mid-session `setOpaque()` backdrop toggling:** Rejected because dynamic window-opacity switches break Direct-to-Display fast paths and cause frame glitches.
* **Third-party or inline website scripts:** Rejected because standard site routes enforce `script-src 'self'` with only the SRI-pinned `assets/prefs.js` helper (`<= 1,024 B` gzip).
* **Repository-level shader or fidelity overrides:** Rejected because untrusted repositories must not weaken `INV-SURF-02` safety contrast or power posture.

## Exit Trigger

Promote this record from `Proposed` to `Accepted` and update `P-07`, `P-12`, `P-13`, and `P-14` only after Phase-0 measurements finish on macOS Metal, Linux Vulkan, and Windows DX11:

* `VER-SURF-72` through `VER-SURF-77`, `wasm32-unknown-unknown` target checks, 3-OS `cargo xtask morph bench` with bounded timeouts and Linux/macOS/Windows RSS probes, and headless GPUI tests run in CI.
* `VER-SURF-76` runs `morph_tokens_scale_radii_and_preserve_opaque_safety_floors` under `srx-ui --features gpui-headless`.
* Stock-`gpui` `Balanced` versus `Full` RSS and VRAM deltas measured on macOS Metal, Linux Vulkan, and Windows DX11 hardware at `1440p` and `4K`.
* Windows 11 `Mica` frame latency measured at `144 Hz` versus `240 Hz`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Response-time thresholds ground sub-10 ms interaction budgets and pacing tiers. |
| [`10.1145/1073204.1073303`](https://doi.org/10.1145/1073204.1073303) | `baseline` | [editor](../research/editor.md) | Loop-Blinn curve rendering supports crisp GPU glyphs and vector chrome. |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | [editor](../research/editor.md) | UI toolkit survey grounds domain-free `srx-kit::morph` and staged shaders. |
| [`10.1109/TVCG.2009.113`](https://doi.org/10.1109/TVCG.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD simulation validates contrast margins across scrim-locked themes. |
| [`10.1518/001872097778543886`](https://doi.org/10.1518/001872097778543886) | `threat` | [agents](../research/agents.md) | Automation complacency justifies static, opaque Zone 0 `SafetyCapsule` gates. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Microkernel minimality justifies keeping `srxd` small and `UiEffects` preemptible. |

## Cross-References

* [ADR Index](./README.md)
* [ADR-0001: GPU UI Framework](./0001-ui.md)
* [ADR-0009: Two-Track Architecture](./0009-shulini.md)
* [ADR-0013: Procedural 3D Developer Arcade](./0013-arcade.md)
* [Adaptive Fidelity Design](../design/morph.md)
* [Prangri ADR-0011: Adaptive Fidelity Unification](https://github.com/SharbhDev/prangri/blob/main/adr/0011-adaptive-fidelity-unification.md)
* [Prangri Morph Specification](https://github.com/SharbhDev/prangri/blob/main/specs/morph.md)
* [Surfaces Specification](../specs/surfaces.md)
* [Kernel Specification](../specs/kernel.md)
* [Feature Freeze Ledger](../features/freeze.md)
