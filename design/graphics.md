# Sharbh Graphics Policy, Track A Opacity, and Trika Routing

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Implemented ([ADR-0055](../adr/0055-graphics.md), Waves 1–7)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Cargo.toml](../Cargo.toml) | [Morph Design](./morph.md) | [Canvas Design](./canvas.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0021](../adr/0021-morph.md) | [ADR-0055](../adr/0055-graphics.md) | [Surfaces Spec](../specs/surfaces.md) | [Prangri Graphics Brief](https://github.com/Tantrh/prangri/blob/main/design/graphics.md) | [Shulni Shader Compiler RFC](https://github.com/Tantrh/shulni/blob/main/design/rfc-shaders.md) | [Review Report](./graphics-review.md)

## Overview

This document defines Track A host policy for zero-fork stock `gpui = "=0.3.0"` transparency, `INV-SURF-02` config lockdown, `K-INV-15` wall checks, and honest `P-13` yield telemetry. It builds on [Canvas Design](./canvas.md) Stage 1 without duplicating Stage 1 deliverables.

Submodules hold Track B graphics and shader docs (`git submodule update --init shulni prangri`). GPU rendering, HDR/EDR, and shader runtime belong to [Prangri Graphics Brief](https://github.com/Tantrh/prangri/blob/main/design/graphics.md). Shader verification and offline `naga` emission belong to [Shulni Shader Compiler RFC](https://github.com/Tantrh/shulni/blob/main/design/rfc-shaders.md).

## Glossary and Single-Authority Delta

| Scope | Authoritative Document | Relation |
| :--- | :--- | :--- |
| Stage 1 Adaptive FX fixes, `>= 24 GiB` UMA vibrancy gate, single pinned `SrxCapRing` slot | [Canvas Design](./canvas.md) | Prerequisite delegated here |
| Track A `Gfx-M1` `[surface]` opacity policy, `INV-SURF-02`, `K-INV-15` `gui.rs` wall | This document | Authoritative |
| OS backdrop leaves, Two-Regime GPU rendering, future `Gfx-M2`/`Gfx-M3` runtime | [Prangri Graphics Brief](https://github.com/Tantrh/prangri/blob/main/design/graphics.md) | Delegated via HTTPS pointer |
| `Shulni-FX` static verifier and offline `naga` `--stdio` filter | [Shulni Shader Compiler RFC](https://github.com/Tantrh/shulni/blob/main/design/rfc-shaders.md) | Delegated via HTTPS pointer |

### Terms and Acronyms

* `0 px shift`: Visual update with zero layout reflow.
* `cx.open_window(...)`: GPUI API call that opens or replaces a native window.
* `IME`: Input Method Editor for multi-keystroke text input.
* `a11y`: Accessibility tree and screen-reader metadata.
* `K-INV-12`: Secret-scrubbing rule applied to telemetry and diagnostics.
* `K-INV-15`: Rule that forbids `wgpu`, `naga`, and Track B edges inside core Track A crates.
* `INV-SURF-02`: Rule that blocks untrusted repositories and plugins from overriding surface or shader policy.
* `INV-SURF-25`: Rule that redacts `<HOME>` paths from exported diagnostics.
* `P-13`: Local LLM memory preemption principle.
* `Dormant0Hz`: Static idle state with zero frame submits and zero active timers.
* `SrxCapRing`: Bounded diagnostic ring inside `crates/srx-kit/src/mcp_host.rs`.
* `ConfigLayer`: Layered precedence stack (`0..=4`) from defaults to enterprise locks.
* `OrgMdm`: Enterprise policy layer (`ConfigLayer::OrgMdm (4)`) that only tightens security limits.
* `Gfx-M1`, `Gfx-M2`, `Gfx-M3`: Cross-Trika graphics milestones.
* `SrxShaderPack`: Data-only shader artifact produced out of process for deferred `Gfx-M2`+ consumers.
* `Shulni-FX`: Bounded shader verifier and offline `naga` CLI inside `Tantrh/shulni`.

## Track A Isolation Rules

* Root [Cargo.toml](../Cargo.toml) excludes `prangri` and `shulni`. Track A keeps `44` workspace crates with zero build or runtime Cargo edge to Track B ([ADR-0009](../adr/0009-shulini.md)).
* `srxd`, `srx-kernel`, `srx-store`, `srx-sys`, and `srx-web` carry zero `wgpu` or `naga` runtime dependency (`K-INV-15`).
* Track A `cargo xtask gui wall` enforces `K-INV-15` (not `cargo xtask track check`, which validates `features/ledger.yaml`).

## The Problem

Four verified Track A gaps remain after [Canvas Design](./canvas.md) Stage 1:

1. **Stock GPUI ceiling:** Stock `gpui = "=0.3.0"` hardcodes `BGRA8Unorm` SDR, exposes no post-process shader hook, and allocates `0 B` of offscreen targets. Track A cannot run custom shaders, HDR swapchains, or real GPU fence drains.
2. **Parser and downgrade traps:** `PartialConfig` (`crates/srx-kernel/src/config.rs`) uses `#[serde(deny_unknown_fields)]`, rotating state to `.bak` on unknown keys. Two separate `[surface]` parsers risk drift.
3. **Incomplete `INV-SURF-02` repo filters:** In `crates/srx-kernel/src/config.rs`, `toml_to_jcs`, `repo_config_toml_to_jcs`, `apply_layer`, and `parse_surface_config_layers` check `"surface"` and `"ui"` only—missing `"graphics"` and `"shader"` in `.srx/config.toml` and `.srx/plugins.toml`.
4. **Incomplete `K-INV-15` wall checks:** `crates/srx-xtask/src/gui.rs` omits `"naga"` from `FORBIDDEN_SURFACE_CRATES`, omits `"wgpu"` and `"naga"` from `FORBIDDEN_SRXD_CRATES`, and skips `srx-kernel`, `srx-store`, and `srx-sys`.

## Goals (`Gfx-M1` Track A Scope Only)

* **Delegate Stage 1 fixes:** Rely on [Canvas Design](./canvas.md) Stage 1 for macOS vibrancy fixes, the `>= 24 GiB` UMA vibrancy gate, and the single pinned diagnostic slot in `SrxCapRing`.
* **Safe flat `[surface]` schema:** Add integer `chrome_opacity_pct` (`0..=100`, matching `level_pct: Option<u8>`; zero float parsing) for Zone 2 (`Chrome`). Keep Zone 1 (`MainStage`) opaque (`alpha = 1.0`). Consolidate native `[surface]` parsing in `crates/srx-kernel/src/config.rs` (`toml_edit`); keep `UserSurfaceConfig` in `crates/srx-kit/src/morph.rs` as a pure-data DTO populated by the host.
* **Keep `PartialConfig` unchanged:** Parse flat `[surface]` keys strictly in the `[surface]` scanner outside `PartialConfig` (`#[serde(deny_unknown_fields)]`) so older binaries ignore unknown keys safely on downgrade.
* **Monotonic tighten-only `ConfigLayer 0..=4`:** Apply layers in order: `Defaults(0)` -> `ConfigLayer::UserGlobal(1)` -> `RepoBlocked(2)` -> `ConfigLayer::Cli(3)` -> `ConfigLayer::OrgMdm(4)`. Add unambiguous `org_mdm_min_opacity_pct` and `org_mdm_disable_low_contrast_opt_in`. `OrgMdm` only tightens; it never loosens `ConfigLayer::Cli(3)` kill-switches such as `--safe-graphics`.
* **Close `INV-SURF-02` repo gaps:** Reject `[surface]`, `[graphics]`, and `[shader]` in repo `.srx/config.toml` and `.srx/plugins.toml` across all four functions in `config.rs`. Add a regression test confirming `PluginManifestToml` (`#[serde(deny_unknown_fields)]`) in `crates/srx-mcp/src/plugin.rs` already rejects those tables.
* **Honest `0x032B` yield telemetry:** Keep advisory `CMD_UI_PRESSURE_PUSH` (`0x032A`, no `ACK`) separate from `CMD_UI_EFFECTS_YIELD` (`0x032B`), which returns `srx_proto::UiEffectsYieldAck { seq, reclaimed_bytes, active_profile, effects_paused }` with `reclaimed_bytes = 0` in Track A `Gfx-M1`.
* **Scrubbed diagnostics and clean UX:** Reuse `canvas.md`'s single pinned slot in `SrxCapRing` with `K-INV-12` scrubbing and `<HOME>` redaction (`INV-SURF-25`) in `srx doctor --json`. Route pause chips (`FX: Paused · LLM` or `Battery`) to `MorphPopover` or out-of-flow `TransientStatusToast` when `StatusBar` is `0 px` in `ThreadFirst`. Implement session-preserving Reopen via in-process GPUI `cx.open_window(...)` replacement carrying live `srxd` session IDs.
* **Enforce `K-INV-15` in `gui.rs`:** Extend `FORBIDDEN_SURFACE_CRATES`, `FORBIDDEN_SRXD_CRATES`, and `run_wall()` across `srxd`, `srx-kernel`, `srx-store`, `srx-sys`, and `srx-web`.

## Non-Goals

* Zero new `gpui_platform_{macos,windows,linux}` vendor forks or embedded custom GPU viewports in Track A `v0.1.0`/`v0.2.0`.
* Zero Track A shader execution, HDR swapchains, `UserShaderConfig`, `Vault 0` shader stripping, `SRX_DISABLE_SHADERS`, `SRX_DISABLE_HDR`, GPU fence drain, or `graphics-boot-sentinel.v1` in `Gfx-M1`.
* Zero Track A Cargo dependency on `prangri` or `shulni` ([ADR-0009](../adr/0009-shulini.md)).
* Zero `wgpu` or `naga` inside `srxd`, `srx-kernel`, `srx-store`, `srx-sys`, or `srx-web` (`K-INV-15`).
* Zero edits to `ui-state.v1.json`, `workbench-layout.v1.json`, `workbench-layout.v2.json`, or `PartialConfig`.

## Resolved Design Decisions

* **Decision 1 (`Q1` — Windows/Linux stock GPUI):** Keep Windows and Linux fail-closed at `<= F3` opaque in Track A `Gfx-M1` until Prangri OS leaves land.
* **Decision 2 (`Q2` — User-facing opacity unit):** Use integer `chrome_opacity_pct` (`0..=100`), matching `level_pct: Option<u8>`. Drop all float parsing.
* **Decision 3 (`Q3` — `ADR-0021` promotion timing):** Leave `Proposed` [ADR-0021](../adr/0021-morph.md) untouched. Record this policy in a new ADR (`adr/NNNN-graphics.md`, `>= ADR-0032`).

## Deferred Track B Integration Roadmap (`Gfx-M2` / `Gfx-M3`)

These items activate only when Prangri GPU leaves and Shulni `sn-shader` land:

* **`content_opacity_pct` and Low-Contrast Opt-In:** Defer Zone 1 (`MainStage`) translucency to Prangri `Gfx-M1`/`Gfx-M2` (hard `>= 5_000 bps` floor).
* **Safe user shader loading (`BLAKE3`):** Unify on `shader_blake3` (matching Shulni and Prangri). Open paths component-wise with `openat(O_NOFOLLOW | O_DIRECTORY)` (or Windows `FILE_FLAG_OPEN_REPARSE_POINT` plus owner ACL check). Reject temp or world-writable `$XDG_CONFIG_HOME` directories. Stream opened bytes over `stdin` to the host-confined `sn-shader --stdio` subprocess.
* **HDR memory gate:** Gate `Auto` HDR/EDR on `>= 32 GiB` UMA or `>= 6–8 GiB` dGPU.
* **Shader/HDR kill-switches, `Vault 0` filter, and boot sentinel:** Add `SRX_DISABLE_SHADERS`, `SRX_DISABLE_HDR`, `OrgMdm` shader/HDR locks, `Vault 0` preset-only sync filtering, real GPU fence drains (`<= 250 ms`), and `graphics-boot-sentinel.v1` only when a live GPU backend exists in `Gfx-M2`.

## Critical User Journeys (CUJs)

### CUJ 1: Zone 2 `chrome_opacity_pct` With Inline Clamping and Session-Preserving Reopen

* **Given:** A user opens Settings or `MorphPopover` in `srx-ui` on macOS (`F4`, `>= 24 GiB` UMA) with no `OrgMdm` override.
* **When:** The user adjusts `chrome_opacity_pct` (`0..=100`) and crosses `100 <-> < 100`.
* **Then:** UI shows `Requested` versus `Effective` percentage and `ClampReason` inline. Crossing `100 <-> < 100` shows a Reopen-Required notice with one-click in-process `cx.open_window(...)` replacement preserving live `srxd` session IDs. Zone 1 (`MainStage`) stays opaque (`alpha = 1.0`).

### CUJ 2: Advisory `0x032A` vs. Honest `0x032B` `UiEffectsYieldAck`

* **Given:** `srxd` detects local `P-13` LLM memory pressure.
* **When:** `srxd` sends advisory `CMD_UI_PRESSURE_PUSH` (`0x032A`), then `CMD_UI_EFFECTS_YIELD` (`0x032B`).
* **Then:** `0x032A` expects no `ACK`. `srx-ui` pauses effects to `Dormant0Hz`, shows `FX: Paused · LLM` inside `MorphPopover` or `TransientStatusToast` (when `StatusBar` is `0 px`), and replies on `0x032B` with `srx_proto::UiEffectsYieldAck` (`reclaimed_bytes = 0`).

### CUJ 3: `INV-SURF-02` Repo and Plugin Rejection

* **Given:** A cloned repo sets `[surface]`, `[graphics]`, or `[shader]` in `.srx/config.toml` or `.srx/plugins.toml`, or a plugin sets them in `plugin.toml`.
* **When:** `srx-kernel` and `srx-mcp` load config and manifest layers.
* **Then:** `config.rs` rejects all repo overrides across `toml_to_jcs`, `repo_config_toml_to_jcs`, `apply_layer`, and `parse_surface_config_layers`. `PluginManifestToml` rejects unknown tables via `#[serde(deny_unknown_fields)]`. UI displays an Anomaly-Loud `"Restricted · N blocked"` notice.

### CUJ 4: `OrgMdm` Tighten-Only Precedence and Scrubbed `srx doctor --json`

* **Given:** `ConfigLayer::OrgMdm(4)` sets `org_mdm_min_opacity_pct = 90` while the user requests `chrome_opacity_pct = 60` and passes `--safe-graphics`.
* **When:** `srx-ui` starts and the user runs `srx doctor --json`.
* **Then:** `--safe-graphics` wins (`F2 Flat` opaque), and `OrgMdm` enforces its `>= 90` floor without loosening `Cli`. `srx doctor --json` emits the single pinned `SrxCapRing` diagnostic scrubbed per `K-INV-12` and `<HOME>` redacted per `INV-SURF-25`.

## Technical Plan (Architecture — Track A `Gfx-M1`)

### 1. Track A Host Boundary

```mermaid
flowchart LR
  Layers["ConfigLayer 0..=4"] --> Kernel["srx-kernel config.rs (toml_edit)"]
  Kernel --> Dto["srx-kit UserSurfaceConfig DTO"]
  Dto --> Ui["srx-ui Stock GPUI (0 px shift)"]
  Srxd["srxd (0x0329..0x032B)"] --> Ui
  Mcp["srx-mcp PluginManifestToml"] --> Guard["INV-SURF-02 Block"]
  Kernel --> Guard
```

### 2. Flat `[surface]` Fields and `ConfigLayer 0..=4` Precedence

| Field | Range / Type | Timing | Notes |
| :--- | :--- | :--- | :--- |
| `chrome_opacity_pct` | `Option<u8>` (`0..=100`) | Live (`0 px shift`); Reopen across `100 <-> < 100` | Zone 2 (`Chrome`) only |
| `org_mdm_min_opacity_pct` | `Option<u8>` (`0..=100`) | Startup | `OrgMdm` tighten-only floor |
| `org_mdm_disable_low_contrast_opt_in` | `Option<bool>` | Startup | Reserved tighten-only lock |

Precedence order: `Defaults(0)` -> `ConfigLayer::UserGlobal(1)` -> `RepoBlocked(2)` -> `ConfigLayer::Cli(3)` -> `ConfigLayer::OrgMdm(4)` (tighten-only). Keep `PartialConfig` untouched; parse flat `[surface]` keys strictly inside `srx-kernel/src/config.rs` (`toml_edit`).

### 3. `0x032B` Wire Contract

* `CMD_UI_PRESSURE_SUBSCRIBE` (`0x0329`): registers the `UiPressureSubscriber` thread.
* `CMD_UI_PRESSURE_PUSH` (`0x032A`): advisory push with zero `ACK`.
* `CMD_UI_EFFECTS_YIELD` (`0x032B`): returns `srx_proto::UiEffectsYieldAck { seq, reclaimed_bytes, active_profile, effects_paused }`. Track A reports `reclaimed_bytes = 0` because stock GPUI allocates `0 B` of offscreen targets.

## Alternatives Considered

### Alternative A: Fork `gpui_platform_{macos,windows,linux}` in Track A

* **Pros:** Adds native Metal/D3D11/Vulkan hooks inside `srx-ui`.
* **Cons:** Duplicates Prangri and adds three-OS vendor patch debt.
* **Decision:** Keep Track A zero-fork on stock GPUI (`v0.1.0`/`v0.2.0`).

### Alternative B: Ship Shader/HDR/Fence-Drain/Sentinel Plumbing in Track A `Gfx-M1`

* **Pros:** Prepares host config fields ahead of Prangri `Gfx-M2`.
* **Cons:** Creates dead placebo code because stock `gpui 0.3.0` lacks shaders, HDR, and offscreen targets.
* **Decision:** Defer shader, HDR, `Vault 0` filter, fence-drain, and boot-sentinel code to Track B `Gfx-M2`/`Gfx-M3`.

### Alternative C: Parse Float `0.0..=1.0` Opacity Values

* **Pros:** Mirrors shader float ranges.
* **Cons:** Mismatches existing `level_pct: Option<u8>` and needs a custom decimal parser.
* **Decision:** Use integer `chrome_opacity_pct` (`0..=100`).

### Alternative D: Keep Duplicate `GraphicsFaultRecord` and `VramAccounting` DTOs in `SrxCapRing`

* **Pros:** Tracks extra fields inside `srx-kit` now.
* **Cons:** Duplicates [Canvas Design](./canvas.md)'s single pinned diagnostic slot.
* **Decision:** Reuse the single pinned slot from `canvas.md`.

## Non-Functional Requirements

* **Security (`INV-SURF-02`, `K-INV-12`, `INV-SURF-25`):** Reject `[surface]`, `[graphics]`, and `[shader]` in repo `.srx/config.toml`, `.srx/plugins.toml`, and `plugin.toml`. Enforce monotonic tighten-only `ConfigLayer::OrgMdm(4)`. Scrub secrets (`K-INV-12`) and redact `<HOME>` (`INV-SURF-25`) in `SrxCapRing` and `srx doctor --json`.
* **Track Isolation (`K-INV-15`):** Keep `44` workspace crates with zero Track B Cargo edges. Confirm zero `wgpu` or `naga` in `srxd`, `srx-kernel`, `srx-store`, `srx-sys`, and `srx-web` via `cargo xtask gui wall`.
* **Backward Compatibility:** Keep `ui-state.v1.json`, `workbench-layout.v1.json`, `workbench-layout.v2.json`, and `PartialConfig` unchanged so unknown flat `[surface]` keys downgrade safely without `.bak` rotation.
* **Honest Telemetry:** Report `reclaimed_bytes = 0` in `srx_proto::UiEffectsYieldAck` on `0x032B` in Track A `Gfx-M1`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Response-time thresholds ground live `0 px shift` chrome updates. |
| [`10.1109/TVCG.2009.113`](https://doi.org/10.1109/TVCG.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD model grounds keeping Zone 1 opaque in Track A. |
| [`10.1518/001872097778543886`](https://doi.org/10.1518/001872097778543886) | `threat` | [agents](../research/agents.md) | Automation complacency grounds opaque Zone 0 and Anomaly-Loud notices. |
| [`2612.22547v1`](https://arxiv.org/abs/2612.22547v1) | `threat` | [editor](../research/editor.md) | Extension risk grounds banning `[graphics]`/`[shader]` in `plugin.toml` and `.srx/plugins.toml`. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Control-breakdown episodes justify inline `Requested`/`Effective` and pause provenance labels. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Microkernel minimality grounds keeping `srxd` free of GPU and shader crates. |

## Detailed Implementation Plan (Track A `Gfx-M1` Only)

### Target Files to Create/Modify

#### 1. `crates/srx-kit/src/morph.rs` (Modify) and `crates/srx-tui/src/runtime.rs` (Modify)

* **Type / Scope:** Pure-data `UserSurfaceConfig` DTO.
* **Proposed Changes:** Add `chrome_opacity_pct: Option<u8>` to `UserSurfaceConfig` (keeping it a pure-data DTO populated by `srx-kernel`). Update struct literals in `crates/srx-tui/src/runtime.rs`. Reuse `canvas.md`'s single pinned slot in `SrxCapRing`.

#### 2. `crates/srx-kernel/src/config.rs` (Modify)

* **Type / Scope:** Single native `[surface]` parser and `INV-SURF-02` lockdown.
* **Proposed Changes:** Consolidate flat `[surface]` `toml_edit` parsing (`chrome_opacity_pct`, `org_mdm_min_opacity_pct`, `org_mdm_disable_low_contrast_opt_in`) outside `PartialConfig`. Update `toml_to_jcs`, `repo_config_toml_to_jcs`, `apply_layer`, and `parse_surface_config_layers` to reject `[surface]`, `[graphics]`, and `[shader]` in repo `.srx/config.toml` and `.srx/plugins.toml`. Enforce monotonic tighten-only `ConfigLayer 0..=4`.

#### 3. Track A `srx-ui` Files (Modify)

* `crates/srx-ui/src/shell.rs`: Enforce Win/Linux `<= F3` fail-closed policy and Zone 1 `alpha = 1.0`.
* `crates/srx-ui/src/daemon.rs`: Keep `0x032A` advisory; reply on `0x032B` with `srx_proto::UiEffectsYieldAck` (`reclaimed_bytes = 0`).
* `crates/srx-ui/src/gpui_app.rs`: Wire one-click in-process `cx.open_window(...)` replacement carrying live `srxd` session IDs across `100 <-> < 100`.
* `crates/srx-ui/src/main.rs`: Apply `ConfigLayer::Cli(3)` `--safe-graphics` below tighten-only `ConfigLayer::OrgMdm(4)`.
* `crates/srx-ui/src/gpui/palette.rs`: Render inline `Requested`/`Effective` percentage, `ClampReason`, and `FX: Paused · LLM` / `Battery` inside `MorphPopover` or `TransientStatusToast`.

#### 4. `crates/srx/src/diag.rs` (Modify)

* **Type / Scope:** Scrubbed `srx doctor --json` export.
* **Proposed Changes:** Emit the single pinned `SrxCapRing` diagnostic and effective `chrome_opacity_pct` with `K-INV-12` scrubbing and `<HOME>` redaction (`INV-SURF-25`).

#### 5. `crates/srx-xtask/src/gui.rs` (Modify)

* **Type / Scope:** `K-INV-15` wall enforcement.
* **Proposed Changes:** Add `"naga"` to `FORBIDDEN_SURFACE_CRATES`, add `"wgpu"` and `"naga"` to `FORBIDDEN_SRXD_CRATES`, and extend `run_wall()` to scan `srxd`, `srx-kernel`, `srx-store`, `srx-sys`, and `srx-web`.

#### 6. Regression Tests (Modify)

* `crates/srx-kernel/tests/kernel.rs`: Assert repo `.srx/config.toml` and `.srx/plugins.toml` reject `[surface]`, `[graphics]`, and `[shader]`; assert `OrgMdm` tighten-only floor never loosens `--safe-graphics`; assert `PartialConfig` downgrade safety.
* `crates/srx-mcp/src/plugin.rs` (test only): Assert `PluginManifestToml` rejects top-level `[surface]`, `[graphics]`, and `[shader]`.
* `crates/srx-kit/tests/kit.rs`: Assert `chrome_opacity_pct` bounds `0..=100` and integer parsing.
* `crates/srx-ui/tests/ui.rs` and `crates/srx-ui/src/gpui/tests.rs`: Assert `0x032B` returns `reclaimed_bytes == 0`, Zone 1 stays opaque, and pause chips render inside `MorphPopover`/`TransientStatusToast` when `StatusBar` is `0 px`.

#### 7. `specs/surfaces.md`, `features/freeze.md`, `adr/NNNN-graphics.md` (Create at merge time), `adr/README.md`, and `.srx/ste-glossary.toml` (Modify)

* **Type / Scope:** Governance records and glossary sync.
* **Proposed Changes:** Reserve merge-time `ADR-NNNN` (`>= ADR-0032`, matching `adr/NNNN-graphics.md`), `FF-NNN` (`>= FF-231`), and `VER-SURF-NN` (avoiding `69..=78` and `85..=92`). Leave `Proposed` [ADR-0021](../adr/0021-morph.md) untouched. Register `SrxShaderPack`, `Shulni-FX`, `Gfx-M1`, `Gfx-M2`, and `Gfx-M3` in `.srx/ste-glossary.toml`.

### Verification Plan

* **Format and Lint:** `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`.
* **Tests:** `cargo test -p srx-kit -p srx-kernel -p srx-mcp -p srx-tui -p srx-web -p srx` and `cargo test -p srx-ui --features gpui-headless`.
* **Walls, Morph, Validation, License, Docs, Citations:** `cargo xtask gui wall`, `cargo xtask morph check`, `cargo xtask validate`, `cargo deny check`, `cargo tree -p srxd -p srx-kernel -p srx-store -p srx-sys -p srx-web`, `cargo xtask docs check`, and `cargo xtask research audit-citations`.

### Delivery Status

All Track A `Gfx-M1` deliverables, live `OrgMdm` surface enforcement, and confined `Gfx-M2` user shader path checks landed on `origin/main`:

* **Wave 1 (`babb9f80e`):** Added `chrome_opacity_pct` DTO, `INV-SURF-02` filters, `0x032B` `UiEffectsYieldAck` (`reclaimed_bytes = 0`), `srx doctor --json` redaction, and `K-INV-15` wall checks.
* **Wave 2 (`a8e63bdb6`):** Wired live `FsMdmPolicyLoader` surface limits, `load_confined_user_shader` (`MAX_USER_SHADER_BYTES = 16_384`, constant-time `BLAKE3`), [ADR-0055](../adr/0055-graphics.md), `FF-281`, and `.srx/ste-glossary.toml` terms.
* **Wave 3 (`558464466`):** Added confined `sn-shader --stdio` interop (`srx-kernel::shader_interop`), `graphics-boot-sentinel.v1`, `K-INV-12` stderr redaction, and `srx-drive` `VER-SURF-106`.
* **Wave 4 (`0b8e717b9`):** Split `shader_interop.rs` into four submodules and added live `SRX_SN_SHADER_BIN` integration tests.
* **Wave 5 (`6f5c2e343`):** Consolidated ancestor checks with owner UID validation and tightened uniform validation.
* **Wave 6 (`870297c49`):** Added SPIR-V 1.3 header checks and bounded post-exit pipe waits.
* **Wave 7:** Replaced Unix helper threads for pipes with `poll` plus `waitid(WNOWAIT)` in `srx-sys::confined_io` and rejected all-zero `expected_blake3`.

---

*Wave 7 status synced.*
