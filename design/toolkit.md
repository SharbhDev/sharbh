# Sharbh-to-Prangri Toolkit Parity and Post-G14 Trigger

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Implemented
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-28`
* **References:** [Design Index](./README.md) | [UI Reliability](./reliability.md) | [GUI Audit Pointer](./gui.md) | [P-12](../principles/toolkit.md) | [ADR-0001](../adr/0001-ui.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0020](../adr/0020-commercial.md) | [ADR-0021](../adr/0021-morph.md) | [ADR-0026](../adr/0026-tdd.md) | [ADR-0028](../adr/0028-testing.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

This design keeps Act-1 UI work inside `sharbh` with zero Track A Cargo edges into `./prangri/`. It executes the reliability fixes in [UI Reliability](./reliability.md) inside `srx-kit`, `srx-icons`, and `srx-ui`. It enforces pure-math parity with `./prangri/` through canonical YAML golden vectors and seeded differential tests in `prangri` CI.

Goldfish review rejected an immediate five-crate live Cargo migration into `./prangri/`. That plan fails `prangri/deny.toml` (`serde` derive pulls `Unicode-3.0`), breaks `srx-mobile` isolation, and breaks `srx-font` `#[path]` includes. It also collides with `srx-docgen`, pulls Track B `SrxDisplayList` painters into Track A, and breaches the `G14` stop-loss in [ADR-0009](../adr/0009-shulini.md) and [ADR-0020](../adr/0020-commercial.md).

Any future live Cargo edge waits for four explicit post-`G14` exit gates. If all four gates pass, extraction is limited to at most two pure-math crates (`pn-math` and optional `pn-vector-ir`). Both crates remain free of `serde`, brand data, ADE types, and `SrxDisplayList`.

---

## Definitions and Terms

| Term | Meaning |
| :--- | :--- |
| **ADE** | Agentic Development Environment built by Sharbh. |
| **Track A** | Stable pure-Rust `sharbh` runtime (`srx-*` crates). |
| **Track B** | Excluded `./shulni/` and `./prangri/` research track under [ADR-0009](../adr/0009-shulini.md). |
| **Trika** | Three-pillar suite: Sharbh (`srx`), Prangri (`pn`), and Shulni (`sn`). |
| **Shulni (`.sn`)** | Track B language and compiler inside `./shulni/`. |
| **SBC** | Single-board computer target (`512 MiB` Raspberry Pi Zero 2 W). |
| **`G4` / `G14`** | Track B SBC proof gates (`<= 32 MiB` idle `VmRSS`, `<= 5%` CPU); [ADR-0020](../adr/0020-commercial.md) ties paid Prangri SKUs to `G14`. |
| **`CiTier 1`** | Fast pull-request CI under `5 min` with zero `.ppm` image diffs. |
| **SafetyCapsule / Zone 0** | Opaque (`alpha == 255`) non-dismissible approval overlay. |
| **`StranglerSeam`** | Headless semantic `ViewModel` and `UiIntent` boundary defined in [P-12](../principles/toolkit.md). |
| **Refinery** | Parallel worktree merge pipeline for `sharbh`. |
| **`20/20` Gates** | Automated Prangri verification suite inside `pn-shell`. |
| **CVD** | Color Vision Deficiency palette safety mode. |
| **APCA `Lc`** | Accessible Perceptual Contrast Algorithm lightness contrast metric. |
| **iOS NSE** | Apple Notification Service Extension (`<= 12 MiB` RAM cap). |
| **`0.25 px` IR** | Compact quarter-pixel vector bytecode format for icons. |

---

## The Problem

Three facts define the cross-repository UI boundary today:

1. **Surface defects live in `sharbh`:** Visual defects [`#1282` through `#1292`](./reliability.md) occur in `srx-ui`, `srx-tui`, and `srx-web`. [UI Reliability](./reliability.md) solves them inside `sharbh` without any `./prangri/` Cargo edge.
2. **Pure UI math can drift across Trika:** Dock bounds, cell widths, UTF-16 offsets, overflow bars, morph policy, and contrast math appear in `sharbh`, `prangri` Rust oracles, and `.sn` modules. Without automated parity tests, these rules diverge silently.
3. **Live five-crate migration fails today:** Codebase inspection found six concrete blockers in an immediate `sharbh` to `./prangri/` Cargo cutover:
   * Optional `serde` derive pulls `unicode-ident` (`Unicode-3.0`), which fails `prangri/deny.toml` (`all-features = true`).
   * `crates/srx-mobile/Cargo.toml` depends on `srx-kit` and `srx-icons`, so `K-INV-15a` cannot forbid `pn-*` in `srx-mobile`.
   * `crates/srx-font/src/lib.rs` compiles `srx-icons` vector files through `#[path]`, so Stage 2C deletion breaks `srx-font`.
   * `brand/generated/tokens.rs` (from `srx-docgen`) redefines `Rgba8`, `ThemeSpec`, `SafetyCapsuleStyle`, and `OutputCapability`; `ColorToken` holds Sharbh hex values.
   * `pn-widgets` paints directly into `SrxDisplayList`, and `pn-seam` embeds `pn-sbc` framebuffer types under [`prangri/adr/0007`](https://github.com/Tantrh/prangri/blob/main/adr/0007-airgap-proximity.md).
   * Premature coupling breaks the `G14` stop-loss escape hatch in [ADR-0009](../adr/0009-shulini.md) and [ADR-0020](../adr/0020-commercial.md).

---

## Goals

* Complete Act-1 UI fixes and reusable widgets inside `sharbh` ([UI Reliability](./reliability.md)) with zero Track A Cargo edges into `./prangri/` or `./shulni/`.
* Verify bit-exact parity for shared pure math between `sharbh` and `prangri` through canonical YAML golden vectors (`layout_golden_vectors.yaml` and `morph_golden_vectors.yaml`).
* Add zero-dependency `SplitMix64` differential tests (`1,000+` boundary inputs) in `prangri` CI to test Rust versus `.sn` equality beyond static vectors.
* Keep zero external `crates.io` packages in `prangri/Cargo.lock`, keep `prangri/deny.toml` (`all-features = true`) intact, and pass all `20/20` Prangri gates.
* Preserve `srx-mobile` (`<= 12 MiB` iOS NSE), `srx-web` (`<= 2.0 MiB` gzip WASM, `0 B` JS on core routes), and zero-dependency `srx-font` builds.
* Consolidate `K-INV-15` enforcement into pure-Rust `tools/srx-xtask` ([ADR-0028](../adr/0028-testing.md) Decision #4) and lock four post-`G14` exit triggers.

---

## Non-Goals

* Do not add Track A Cargo path dependencies into `./prangri/` or `./shulni/` before `v0.1.0` GA and a `Measured` `G14` pass.
* Do not add `serde` or `Unicode-3.0` exceptions to `prangri/Cargo.toml` or `prangri/deny.toml`.
* Do not move `gpui`, `vendor/` patches, `ratatui`, `srx-web` HTML, `srx-mobile` C-ABI, or `srx-docgen` into `./prangri/`.
* Do not move Sharbh brand packs (`10` Trika families with `22` themes, `20` MIT community themes, and `55` `TrinityIcon` glyphs) into `./prangri/`.
* Do not expose Track B `SrxDisplayList` painters (`pn-widgets`) or `pn-seam` to Track A.
* Do not duplicate per-issue checklists from [UI Reliability](./reliability.md).

---

## Open Questions

None for Act-1 golden-vector parity. If all four post-`G14` exit triggers pass, open a new ADR to pick crate names (`pn-math` and optional `pn-vector-ir`) and offline tarball rules.

---

## Critical User Journeys (CUJs)

### CUJ 1: Update Pure Layout or Text Rules With Cross-Repo Parity

* **Given:** Canonical YAML golden vectors exist in both repositories, and `CiTier 1` plus `prangri` differential tests run in CI.
* **When:** A maintainer updates `clamp_dock_widths`, `display_cell_width`, or `pack_overflow_bar` in `srx-kit` and updates `layout_golden_vectors.yaml`.
* **Then:** All six Sharbh surfaces (CLI, TUI, Desktop GUI, Web, Mobile/Tablet, and TV Kiosk) pass `CiTier 1`, and `prangri` verifies vector and `SplitMix64` parity.

### CUJ 2: Build Track A Sharbh Without Submodule Initialization

* **Given:** A contributor clones `Tantrh/sharbh` with `./prangri`, `./shulni`, `./gateway`, `./hub`, and `./catalog` uninitialized.
* **When:** The contributor runs `cargo test --workspace`, `cargo deny check`, `cargo xtask validate`, and `cargo xtask gui wall`.
* **Then:** Every Track A workspace crate builds and passes tests with zero `./prangri/` or `./shulni/` edges and zero Refinery gitlink conflicts.

### CUJ 3: Verify Standalone Prangri Hygiene and Parity

* **Given:** A contributor clones `Tantrh/prangri` alone without `sharbh`, `gpui`, or `vendor/` patches.
* **When:** The contributor runs `cargo test --workspace`, `cargo deny check`, `cargo run -p pn-shell --bin srx-gui -- gates --json`, and `pn-xtask sbom --check`.
* **Then:** `prangri/Cargo.lock` lists zero external `crates.io` packages, `prangri/deny.toml` passes, and all `20/20` gates plus seeded differential tests pass.

---

## Technical Plan (Architecture)

### 1. Act-1 Isolated Architecture and Golden-Vector Contract

Solid arrows represent Cargo dependencies (consumer to dependency). Dashed arrows represent codegen flow, direct `#[path]` file inclusion, or YAML golden-vector checks. Zero solid Cargo edges cross from `sharbh` into `./prangri/`.

```mermaid
flowchart TD
    subgraph SharbhCore["sharbh: Daemon, Protocol, and Mobile"]
        Proto["srx-proto (wire enums)"]
        Daemon["srxd, srx-kernel, srx-sandbox, srx-policy, srx-pty"]
        Mobile["srx-mobile (8-symbol C-ABI)"]
    end

    subgraph SharbhBrand["sharbh: Brand Data and Font Tool"]
        Tokens["brand/tokens.toml and themes"]
        Docgen["srx-docgen"]
        Font["srx-font (zero dependencies)"]
    end

    subgraph SharbhUi["sharbh: Shared Models and Surface Shells"]
        Kit["srx-kit (pure solvers and ADE models)"]
        Icons["srx-icons (vector IR, themes, TrinityIcon)"]
        Ui["srx-ui (gpui + vendor patches)"]
        Tui["srx-tui (ratatui)"]
        Web["srx-web (0 B JS HTML + WASM island)"]
    end

    subgraph Prangri["prangri: Isolated Track B Workspace"]
        PnCore["pn-core, pn-layout, pn-sbc"]
        PnVerify["pn-shell (20 gates + SplitMix64 harness)"]
        Sn["wave2 + wave3 .sn modules"]
    end

    Daemon --> Proto
    Mobile --> Proto
    Mobile --> Kit
    Mobile --> Icons
    Kit --> Proto
    Kit --> Icons
    Ui --> Kit
    Ui --> Icons
    Tui --> Kit
    Tui --> Icons
    Web --> Kit
    Web --> Icons
    Tokens -. "input" .-> Docgen
    Docgen -. "emits tokens.rs" .-> Icons
    Font -. "#[path]" .-> Icons
    Kit -. "YAML golden vectors" .-> PnVerify
    PnVerify --> PnCore
    Sn -. "bit-exact parity" .-> PnVerify
```

Note on `srx-web`: Core server-rendered HTML/CSS routes ship `0 B` JavaScript. An optional WebAssembly editor island handles local text edits under a `<= 2.0 MiB` gzip cap.

### 2. Golden-Vector Schema and Seeded Differential Verification

`crates/srx-kit/tests/fixtures/layout_golden_vectors.yaml` uses one pipe-delimited schema with zero external YAML parser dependencies. `crates/srx-kit/tests/phase2a_layout.rs` validates all nineteen vectors, and `prangri/crates/pn-shell/tests/golden_parity.rs` checks the same file:

```yaml
dock_clamping:
  - name: min_desktop_shrinks_max_docks
    input: "880|1|420|1|520|4|320"
    expect: "312|240|0|0"

display_cell_width:
  - name: cjk_zwj_zero_width
    input: "a\u4E2D\u200D"
    expect: 3

overflow_bar:
  - name: middle_priority_drops_last
    input: "180|8|a:60:0,b:90:2,c:80:1"
    expect: "0,2|1|148"

utf16_offsets:
  - name: emoji_after_surrogate
    input: "a🔥b|5"
    expect: "3|5"

expand_tabs:
  - name: cjk_wide_tab_stop_4
    input: "\u4E2D\tb|4"
    expect: "\u4E2D  b"
```

Static vectors alone miss boundary regressions. Therefore, `prangri/crates/pn-shell/tests/golden_parity.rs` also executes a deterministic, zero-dependency `SplitMix64` sweep (`1,000+` inputs for each pure function). It compares Rust `pn-*` outputs bit-for-bit against `.sn` C11 outputs inside `prangri` CI.

### 3. Single-Source Pure-Rust `K-INV-15` Consolidation

Per [ADR-0028](../adr/0028-testing.md) Decision #4, `.github/workflows/ci.yml` already calls `cargo xtask validate --k-inv-15` and `cargo xtask gui wall`. Enforce both rules exclusively in pure Rust:

* **`K-INV-15a` (`tools/srx-xtask/src/validate.rs`):** Forbid Track A Cargo edges into `./shulni/`, `srx-sn`, `sn-base`, `sn-sys`, and all twelve `./prangri/` crates (`pn-core`, `pn-diff`, `pn-ffi`, `pn-layout`, `pn-platform`, `pn-render`, `pn-sbc`, `pn-seam`, `pn-shell`, `pn-web`, `pn-widgets`, `pn-xtask`). Allow only one excluded-tool exception: `tools/srx-site/Cargo.toml` may pin `pn-web` by exact 40-hex `rev` from `https://github.com/Tantrh/prangri`. Forbid every dependency on `srx-site` across all workspace crates and tools. `check_k_inv_15_manifest_walls` scans root `Cargo.toml`, `crates/*/Cargo.toml`, and `tools/*/Cargo.toml`.
* **`K-INV-15b` (`tools/srx-xtask/src/gui.rs`):** Verify `srx-ui --features gpui-native` excludes `test-support`, `postage`, and `futures-concurrency`.

### 4. Four-Gate Post-`G14` Extraction Trigger (Future Path 2)

Do not open a live Track A to `./prangri/` Cargo-dependency ADR until all four conditions hold:

1. **Act-1 closure:** Sharbh `v0.1.0` GA ships and [UI Reliability](./reliability.md) (`#1282`–`#1292`, `CiTier 1`, and `gpui_app.rs` `< 1,500` LOC) closes on `main`.
2. **Track B proof:** `prangri` records a `Measured` `G14` pass (`512 MiB` Pi Zero 2 W, `<= 32 MiB` idle `VmRSS`, `<= 5%` CPU) under [ADR-0009](../adr/0009-shulini.md) and [ADR-0020](../adr/0020-commercial.md).
3. **Measured justification:** A second external Rust consumer or measured golden-vector drift cost justifies submodule maintenance across CI and Refinery.
4. **Two-crate ceiling:** Any future extraction uses at most two zero-`serde`, zero-brand, zero-ADE, zero-`SrxDisplayList` crates:
   * `pn-math`: stateless layout, cell-width, UTF-16, overflow-bar, contrast, CVD, and morph step math (`Copy` POD structs only).
   * `pn-vector-ir` *(optional)*: `ir.rs` bytecode validator, SVG/AVD emitter, and tessellator only. Exclude the `679` icon tables, `ColorToken`, `ThemeSpec`, `srx-docgen`, `pn-widgets`, and `pn-seam`.

---

## Alternatives Considered

### Alternative A: Full Adapter Migration into `./prangri/` (`pn-gpui`, `pn-tui`, `pn-web-dom`, `pn-mobile-abi`)

* **Pros:** Places all UI adapters in one repository.
* **Cons:** Breaks `prangri/deny.toml` (`all-features = true`, zero `Unicode-3.0`, `Zlib`, or `cbindgen` exceptions). Duplicates `vendor/gpui_platform_apple` and `vendor/zed-font-kit`. Violates [`prangri/adr/0007`](https://github.com/Tantrh/prangri/blob/main/adr/0007-airgap-proximity.md) on `srx-mobile`, adds indirection to `0 B` JS `srx-web`, and delays `#1282`–`#1292`.
* **Reason for Rejection:** Full adapter migration destroys standalone `prangri` zero-dependency invariants for a single consumer.

### Alternative B: Immediate Five-Crate Rust Host SDK (`pn-core`, `pn-theme`, `pn-vector`, `pn-layout`, `pn-widgets`)

* **Pros:** Aims to remove pure-code duplication across `sharbh` and `prangri` immediately.
* **Cons:** Fails six codebase checks: `serde` derive breaks `prangri/deny.toml` (`Unicode-3.0`); `srx-mobile` already imports `srx-kit` and `srx-icons`; `srx-font` compiles `srx-icons` via `#[path]`; `srx-docgen` redefines `Rgba8` and `ThemeSpec` while `ColorToken` leaks Sharbh colors; `pn-widgets` and `pn-seam` carry `SrxDisplayList` and `pn-sbc` coupling; and eight ADR rewrites breach the `G14` stop-loss before Track B proves viability.
* **Reason for Rejection:** Complexity and breakage across both repositories exceed the duplication cost it attempts to remove.

### Alternative C: Immediate Narrowed Two-Crate Core Before `G14` Passes

* **Pros:** Avoids `serde`, `srx-docgen`, `ColorToken`, and `SrxDisplayList` conflicts.
* **Cons:** Still forces targeted `./prangri` checkout in all six root jobs of `.github/workflows/ci.yml` plus `.github/workflows/release.yml`, adds offline tarball rules, forces `srx-mobile`/`srx-font` graph updates, and weakens the `G14` stop-loss before `G14` records a `Measured` pass.
* **Reason for Rejection:** Premature prior to `v0.1.0` GA and `G14`; retained as the conditional post-`G14` trigger in Section 4.

---

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| **Golden-vector drift between `sharbh` and `prangri`** | Medium | Run `golden_parity.rs` and `SplitMix64` (`1,000+` inputs) in `prangri` CI on every pull request. |
| **Small pure-math duplication during Act-1** | Low | Limit overlap to pure functions (`text`, `dock`, `morph`) locked by shared YAML vectors. Keep ADE models only in `srx-kit`. |
| **`pn-xtask sbom --check` ignores `Cargo.lock`** | Medium | Add explicit `Cargo.lock` zero-external-crate validation in `prangri/crates/pn-xtask/src/abi.rs`. |
| **Accidental Track A to Track B Cargo edge** | High | Enforce single-source pure-Rust `K-INV-15a/b` in `tools/srx-xtask/src/validate.rs` and `tools/srx-xtask/src/gui.rs`. |
| **Scope creep if `G14` passes** | Medium | Lock the four exit triggers and two-crate zero-`serde`, zero-brand, zero-`SrxDisplayList` ceiling in Section 4. |

---

## Non-Functional Requirements

* **Security and Isolation:** Keep `#![forbid(unsafe_code)]`, `K-INV-15a/b`, and opaque non-dismissible Zone 0 `SafetyCapsule` overlays across all surfaces.
* **License and Zero-Dependency Hygiene:** Keep `0` external `crates.io` packages in `prangri/Cargo.lock`, keep `prangri/deny.toml` unchanged, and keep `sharbh/REUSE.toml` intact.
* **Performance and Size Budgets:** Keep `CiTier 1` suites under `2 s` each (`< 5 min` total CI), `srx-web` WASM `<= 2.0 MiB` gzip (`w5_bundle`), `srx-mobile` iOS NSE `<= 12 MiB`, and SBC idle `VmRSS <= 32 MiB`.
* **Rollout and Rollback:** Every Act-1 edit stays inside one repository at a time. Reverting any change uses a single atomic commit with zero submodule or data migration.

---

## Additional Resources

* **Sharbh designs:** [UI Reliability](./reliability.md), [GUI Audit Pointer](./gui.md), [Brand Design System](../brand/DESIGN.md).
* **Sharbh principles and ADRs:** [P-12](../principles/toolkit.md), [ADR-0001](../adr/0001-ui.md), [ADR-0009](../adr/0009-shulini.md), [ADR-0020](../adr/0020-commercial.md), [ADR-0021](../adr/0021-morph.md), [ADR-0026](../adr/0026-tdd.md), [ADR-0028](../adr/0028-testing.md).
* **Prangri ADRs:** [`0001-toolkit`](https://github.com/Tantrh/prangri/blob/main/adr/0001-toolkit.md), [`0002-sbc-architecture`](https://github.com/Tantrh/prangri/blob/main/adr/0002-sbc-architecture.md), [`0003-shulni-exclusive`](https://github.com/Tantrh/prangri/blob/main/adr/0003-shulni-exclusive.md), [`0004-shulni-evolution`](https://github.com/Tantrh/prangri/blob/main/adr/0004-shulni-evolution.md), [`0005-namespace-and-governance`](https://github.com/Tantrh/prangri/blob/main/adr/0005-namespace-and-governance.md), [`0006-os-leaf-ime-dpi-a11y`](https://github.com/Tantrh/prangri/blob/main/adr/0006-os-leaf-ime-dpi-a11y.md), [`0007-airgap-proximity`](https://github.com/Tantrh/prangri/blob/main/adr/0007-airgap-proximity.md).
* **Tracked Act-1 issues:** [`#1282` through `#1292`](./reliability.md) on [`Tantrh/sharbh`](https://github.com/Tantrh/sharbh/issues).

---

## Future Improvements

* **Post-`G14` two-crate extraction:** Open a dedicated ADR if all four triggers in Section 4 pass.
* **Desktop renderer graduation:** Evaluate `pn-render` behind `StranglerSeam` only after `P-12` Hard Fail triggers and [`prangri/adr/0006-os-leaf-ime-dpi-a11y`](https://github.com/Tantrh/prangri/blob/main/adr/0006-os-leaf-ime-dpi-a11y.md) gates pass.
* **Optional adapter sub-workspace:** Create `prangri/adapters/` only if a second external `gpui` or `ratatui` consumer appears.

---

## Detailed Implementation Plan

### Target Files to Create or Modify

`crates/srx-kit/src/text.rs`, `crates/srx-kit/src/widgets.rs`, `crates/srx-kit/src/workspace_layout.rs` (`clamp_dock_widths`), the 13-vector base of `crates/srx-kit/tests/fixtures/layout_golden_vectors.yaml`, `crates/srx-kit/tests/phase2a_layout.rs`, and the `.github/workflows/ci.yml` call to `cargo xtask validate --k-inv-15` already exist on `main`. The remaining Path 1 work touches these files:

* `crates/srx-kit/tests/fixtures/layout_golden_vectors.yaml` (`Modify`): Extend the 13-vector pipe-delimited fixture with `cjk_zwj_zero_width`, `utf16_offsets`, and `expand_tabs` (19 total vectors).
* `crates/srx-kit/tests/phase2a_layout.rs` (`Modify`): Parse `\t`, `\n`, `\r`, and `\\` escapes and verify `utf16_offsets` and `expand_tabs` in `golden_vectors_yaml_matches_srx_kit_helpers`.
* `tools/srx-xtask/src/validate.rs` (`Modify`): Ban all twelve `pn-*` crates plus `srx-sn`, `sn-base`, and `sn-sys` in `K_INV_15_TRACK_B_BANNED`, scan `Cargo.toml`, `crates/*/Cargo.toml`, and `tools/*/Cargo.toml`, and add `k_inv_15a_rejects_prangri_and_shulni_edges`.
* `prangri/crates/pn-shell/tests/golden_parity.rs` (`Create`): Verify synced YAML vectors (`layout_golden_vectors.yaml`, `morph_golden_vectors.yaml`) and run `SplitMix64` (`1,000+` inputs) Rust-versus-`.sn` differential tests.
* `prangri/crates/pn-xtask/src/abi.rs` (`Modify`): Extend `sbom --check` to verify `prangri/Cargo.lock` contains zero external `crates.io` packages.
* `design/README.md` (`Modify`): Already updated in this commit to match this Act-1 parity and post-`G14` trigger scope.

### Mandatory Test Cases

1. **`golden_vectors_yaml_matches_srx_kit_helpers` (`crates/srx-kit/tests/phase2a_layout.rs`):** Assert all nineteen pipe-delimited vectors for dock collapse, CJK width, ZWJ, combining marks, UTF-16 roundtrip, `\t` expansion, and overflow priority drop.
2. **`k_inv_15a_rejects_prangri_and_shulni_edges` (`tools/srx-xtask/src/validate.rs`):** Verify synthetic `Cargo.toml` fixtures for `pn-core`, `pn-sbc`, `pn-seam`, `pn-widgets`, `pn-xtask`, and `srx-sn` fail validation across `crates/` and `tools/`.
3. **`prangri_golden_and_seeded_differential_parity` (`prangri/crates/pn-shell/tests/golden_parity.rs`):** Assert exact YAML vector matches and bit-exact `SplitMix64` (`1,000+` boundary cases) equality between Rust `pn-*` and `.sn` outputs.
4. **`prangri_lockfile_has_zero_external_crates` (`prangri/crates/pn-xtask/src/abi.rs`):** Verify a synthetic `crates.io` package entry in `Cargo.lock` triggers `sbom --check` failure.

### Verification Plan

Run commands inside dedicated worktrees. Do not pass `--no-verify` or `--no-gpg-sign`.

* `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`
* `cargo deny check && cargo xtask validate && cargo xtask gui wall`
* `cargo check --no-default-features -p srx-kit -p srx-icons`
* `cargo test -p srx-kit -p srx-icons -p srx-web -p srx-tui -p srx-ui`
* `cargo test -p srx-web --test w5_bundle` (confirms `<= 2.0 MiB` gzip WASM cap)
* `cargo test -p srx-ui --features gpui-headless` (confirms `< 2 s` `gpui_headless_e2e` and zero `.ppm` artifacts)
* `cargo xtask docs sync && cargo xtask docs check && cargo xtask flow agents check`
* `cargo xtask tdd verify-range --base origin/main` ([ADR-0028](../adr/0028-testing.md) staging gate)
* `cd prangri && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo deny check && cargo run -p pn-shell --bin srx-gui -- gates --json && cargo run --manifest-path crates/pn-xtask/Cargo.toml -- sbom --check`

---

## Delivery Ledger

| Repository | Commit | Summary |
| :--- | :--- | :--- |
| `Tantrh/sharbh` | `e1859c622` | Updated rule files so drafts and RFCs stay inside `design/`. |
| `Tantrh/sharbh` | `955e20ec7` | Added Path 1 parity spec and post-`G14` trigger in `design/toolkit.md`. |
| `Tantrh/sharbh` | `ceb67277c` | Extended `layout_golden_vectors.yaml` to nineteen vectors for ZWJ, UTF-16, and tabs. |
| `Tantrh/sharbh` | `92cde9452` | Added twelve-crate Prangri and Shulni `K-INV-15a` tree and manifest walls. |
| `Tantrh/prangri` | `01adeab` | Added `Cargo.lock` zero-external-crate validation to `pn-xtask sbom --check`. |
| `Tantrh/prangri` | `8618a35` | Synced nineteen layout vectors and added `SplitMix64` differential tests in `pn-shell`. |
| `Tantrh/prangri` | `90e9a54` | Added exhaustive Unicode width and wrap dual-run parity tests in `pn-ffi`. |
| `Tantrh/sharbh` | `89f2f3388` | Added `tools/` manifest scan to `K-INV-15a` walls. |
| `Tantrh/sharbh` | `c90fe38b4` | Marked `design/toolkit.md` as `Implemented` and recorded parity commits. |
| `Tantrh/sharbh` | `96fbc74ef` | Wired clamped modals and sanitized `SrxTextInput` across `srx-ui` desktop views. |
| `Tantrh/sharbh` | `10c9b4b8f` | Wired focus-stable panels and subview shell into `srx-ui` desktop views. |
| `Tantrh/sharbh` | `afacbb1f4` | Wired priority overflow bar into the desktop status bar in `srx-ui`. |
| `Tantrh/sharbh` | `3842d691e` | Resolved pre-existing clippy lints in `srx-ui` `gpui` tests. |
| `Tantrh/sharbh` | `5fa6eb1c3` | Wired composite toggle and theme picker presenters into `srx-ui` settings. |
| `Tantrh/sharbh` | `ba54a1ba2` | Added `srx-kit` presenters and wired modal and progress bars in `srx-tui`. |
| `Tantrh/sharbh` | `0abc54d3d` | Added zero-JS HTML presenters and wired status and progress views in `srx-web`. |
| `Tantrh/sharbh` | `d69290da7` | Wired priority overflow bar into the bottom hint bar in `srx-tui`. |
| `Tantrh/sharbh` | `5cebcbda8` | Added serializable widget snapshots backed by `srx-kit` in `srx-mobile` without ABI changes. |
| `Tantrh/sharbh` | `349d9704d` | Extracted desktop view helpers to keep `gpui_app.rs` under `1,500` LOC. |
| `Tantrh/sharbh` | `f5fc96826` | Wired `ActionListModel` presenter into the leader HUD in `srx-tui`. |
| `Tantrh/sharbh` | `fa7aea6c3` | Wired `DataTableModel` presenter into the plugin catalog in `srx-web`. |
| `Tantrh/sharbh` | `702ddb67d` | Projected live companion states through `srx-kit` widget snapshots in `srx-mobile`. |
| `Tantrh/sharbh` | `8ec1ade83` | Restored rail and inspector debug selectors on the integrated top bar in `srx-ui`. |
| `Tantrh/sharbh` | `eaa186b5c` | Wired `ThemePickerModel` and `StatusToastBarModel` presenters into `srx-tui` views. |
| `Tantrh/sharbh` | `144f7bd45` | Wired `StatusToastBarModel` into proximity and optical frontier cards in `srx-web`. |
| `Tantrh/sharbh` | `0c8eb31d9` | Projected marketplace, thread hub, diff triage, and settings to `srx-kit` widgets in `srx-mobile`. |
| `Tantrh/sharbh` | `01fee70db` | Extracted composer, font, and overlay helpers so `gpui_app.rs` stays under 1,500 lines. |
| `Tantrh/sharbh` | `768584de2` | Wired `DataTableModel` and `CrumbTrailModel` presenters into sessions and editor panes in `srx-tui`. |
| `Tantrh/sharbh` | `13ef1aea7` | Wired `CrumbTrailModel` and `AccordionGroupModel` into diff and PTC trace SSR in `srx-web`. |
| `Tantrh/sharbh` | `b19fa68e7` | Wired remaining `TreeView`, `CrumbTrail`, `Select`, `TextField`, `DialogSheet`, and `OverflowBar` snapshots in `srx-mobile`. |
| `Tantrh/sharbh` | `ac72091b7` | Wired `TreeView`, `AccordionGroup`, `TextField`, `Toggle`, `Select`, and `DialogSheet` presenters for 13/13 `srx-tui` parity. |
| `Tantrh/sharbh` | `a495012d3` | Wired `OverflowBar`, `Toggle`, `Select`, `ActionList`, `ThemePicker`, `TreeView`, `TextField`, and `DialogSheet` for 13/13 `srx-web` parity. |
| `Tantrh/sharbh` | `0521ee545` | Added and wired M3b Batch 3 `NumericStepper`, `ChipGroup`, `ContextMenu`, `LogStreamViewer`, and `ShortcutHelpSheet` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `61919fc2b` | Added and wired zero-JS M3b Batch 3 HTML presenters across protocol, workbench, and OpenCode views in `srx-web`. |
| `Tantrh/sharbh` | `05dfecf0c` | Added and wired M3b Batch 3 serializable companion widget snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `7ebb3ba46` | Added and wired M3b Batch 4 `RangeSlider`, `RadioGroup`, `PaginationBar`, `PropertyInspector`, and `AlertBanner` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `52983bcd3` | Added and wired zero-JS M3b Batch 4 HTML presenters across eval gate, marketplace, and workbench views in `srx-web`. |
| `Tantrh/sharbh` | `71ad8da88` | Added and wired M3b Batch 4 serializable companion widget snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `602854c00` | Added and wired M3b Batch 5 `TextArea`, `Combobox`, `SegmentedControl`, `TooltipPopover`, and `KpiStatCard` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `c2c7a52e8` | Added and wired zero-JS M3b Batch 5 HTML presenters across Antigravity workbench and OpenCode hub views in `srx-web`. |
| `Tantrh/sharbh` | `4437ccf8b` | Added and wired M3b Batch 5 serializable companion widget snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `5225270f6` | Added and wired M3b Batch 6 `SplitDivider`, `SearchFilterBar`, `EmptyStateCard`, `TabPanelContainer`, and `StepperWizard` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `e7a132386` | Added and wired zero-JS M3b Batch 6 HTML presenters across marketplace and OpenCode hub views in `srx-web`. |
| `Tantrh/sharbh` | `798c37f07` | Added and wired M3b Batch 6 serializable companion widget snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `2a6903809` | Added and wired M3b Batch 7 `ColorSwatchPicker`, `CalendarGrid`, `DrawerSheet`, `KanbanBoard`, and `TerminalPane` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `a2b882623` | Added and wired zero-JS M3b Batch 7 HTML presenters across Antigravity workbench and OpenCode hub views in `srx-web`. |
| `Tantrh/sharbh` | `6912b0bd3` | Added and wired M3b Batch 7 serializable companion widget snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `e21133c6b` | Added and wired M3b Batch 8 `HotkeyRecorder`, `RatingControl`, `TimeInput`, `MetricBarChart`, and `NotificationCenter` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `6b46ffb5c` | Added and wired zero-JS M3b Batch 8 HTML presenters across eval gate, workbench, and OpenCode hub views in `srx-web`. |
| `Tantrh/sharbh` | `acdd3c098` | Added and wired M3b Batch 8 serializable companion widget snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `7c2aa8a34` | Added and wired M3b Batch 9 `AvatarBadge`, `PinCodeInput`, `SkeletonPlaceholder`, `FileDropZone`, and `MarkdownViewer` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `a7f5367e4` | Added and wired zero-JS M3b Batch 9 HTML presenters for `AvatarBadge`, `PinCodeInput`, `SkeletonPlaceholder`, `FileDropZone`, and `MarkdownViewer` in `srx-web`. |
| `Tantrh/sharbh` | `8e90f0994` | Added and wired M3b Batch 9 `AvatarBadge`, `PinCodeInput`, `SkeletonPlaceholder`, `FileDropZone`, and `MarkdownViewer` snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `3c13d45c8` | Added and wired M3b Batch 10 `CollapsibleSection`, `MeterGauge`, `TagInput`, `CommandBar`, and `TimelineFeed` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `c86ffb236` | Added and wired zero-JS M3b Batch 10 HTML presenters for `CollapsibleSection`, `MeterGauge`, `TagInput`, `CommandBar`, and `TimelineFeed` in `srx-web`. |
| `Tantrh/sharbh` | `6b6bc5714` | Added and wired M3b Batch 10 `CollapsibleSection`, `MeterGauge`, `TagInput`, `CommandBar`, and `TimelineFeed` snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `eefea65b3` | Wired Interactive Prangri Settings Wave 1 (7 widgets) in `srx-ui` and added `ActionListModel::activate_index`. |
| `Tantrh/sharbh` | `a48f71c15` | Wired Interactive Prangri Settings Wave 2 (8 widgets) and hardened `TextFieldModel` focus and masking invariants. |
| `Tantrh/sharbh` | `8b58e7619` | Wired Interactive Prangri Settings Wave 3 (8 widgets) in `srx-ui` with headless E2E coverage. |
| `Tantrh/sharbh` | `5b0712815` | Wired Interactive Prangri Settings Wave 4 (8 widgets) via `prangri_widgets_extra.rs` in `srx-ui`. |
| `Tantrh/sharbh` | `9fc7318fc` | Wired Interactive Prangri Settings Wave 5 (8 widgets) in `srx-ui` with headless E2E coverage. |
| `Tantrh/sharbh` | `374348eb5` | Wired Interactive Prangri Settings Wave 6 (10 widgets) to complete all 49 stateful Settings widgets. |
| `Tantrh/sharbh` | `10bb07df9` | Aligned `srx-proto` and `srx-kit` Unicode `Cf` invisible-format ranges with Prangri `PN-ASSURE-03`. |
| `Tantrh/sharbh` | `5f8234e49` | Added and wired M3b Batch 11 `CopyableCodeChip`, `DualRangeSlider`, `LinkButton`, `JsonTreeInspector`, and `TransferList` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `65aa8e25b` | Added and wired zero-JS M3b Batch 11 HTML presenters with secret masking and safe link checks in `srx-web`. |
| `Tantrh/sharbh` | `cf6b08c0c` | Added and wired M3b Batch 11 companion widget snapshots in `srx-mobile` with frozen C-ABI intact. |
| `Tantrh/sharbh` | `f3d7e93aa` | Added and wired M3b Batch 12 `RadialGaugeStrip`, `BentoGrid`, `ComparisonMatrix`, `IslandCtaCard`, and `PipelineFlowDiagram` presenters in `srx-tui`. |
| `Tantrh/sharbh` | `1c3a1ce10` | Added and wired zero-JS M3b Batch 12 HTML presenters with safe links and closed evidence hiding in `srx-web`. |
| `Tantrh/sharbh` | `1c72b1b50` | Added and wired M3b Batch 12 companion snapshots in `srx-mobile`, completing 78/78 full four-surface parity. |
| `Tantrh/sharbh` | `f0227aa2c` | Bounded `srx-kit` UI text scans, blocked control-split secret leaks, and added M30 hostile-input tests (`b047ba1e`/`b1476aaa`). |
| `Tantrh/sharbh` | `c5cd99e93` | Hardened `srx-mobile` Batch 12 snapshots against ANSI, BiDi, unsafe links, and unbounded items. |
| `Tantrh/sharbh` | `85e29d65e` | Added M31 hostile-input fuzz-smoke tests for eleven remaining composites in `srx-kit` (`18c7a8d1`). |
| `Tantrh/sharbh` | `91bfb8653` | Extracted `gpui/stage.rs` to keep `gpui_app.rs` under `1,500` LOC and backed stage overlays with `srx-kit` models in `srx-ui`. |
| `Tantrh/sharbh` | `8250e9064` | Added M32 hostile-input fuzz-smoke tests for 29 migrated controls and `SplitTabStripModel` in `srx-kit` (`f3521815`). |
| `Tantrh/sharbh` | `fb47be9ca` | Hardened Batch 11 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, unsafe links, and unbounded rows. |
| `Tantrh/sharbh` | `d412774a5` | Bounded TV raw scans and blocked control-split secret smuggling in a11y, TV, and telemetry in `srx-kit` (`a78183a4`/`c7e4bee6`). |
| `Tantrh/sharbh` | `495607cfb` | Hardened Batch 10 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `7296dd6fc` | Hardened Batch 9 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `99fbc6f56` | Closed case-insensitive PEM, mixed-case `Bearer`/`Bearer\t`, and `SRX-SECRET:` bypasses in `srx-policy` and `srx-kit` (`e7d3ffec`). |
| `Tantrh/sharbh` | `b95139572` | Hardened Batch 8 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `f6622c59f` | Hardened assurance banner with bounded K-INV-12 sanitization and added M34 `TextFieldModel` raw-scan parity tests (`9ae79412`/`3a2d2b80`). |
| `Tantrh/sharbh` | `b34291b95` | Hardened Batch 7 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `78815350f` | Used `u16` span bounds in `NormalizedTileGrid` and added zero-width BiDi/tag parity tests in `srx-kit` (`c88ef1a7`/`34f06ecf`). |
| `Tantrh/sharbh` | `e03028acf` | Hardened Batch 6 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `00acd64cc` | Hardened Batch 5 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `ece51728d` | Hardened Batch 4 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `2e5bb1fc7` | Hardened Batch 3 presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items, completing all ten numbered batches. |
| `Tantrh/sharbh` | `1dd999e65` | Hardened core `widgets.rs` presenters across `srx-tui`, `srx-web`, and `srx-mobile` against ANSI, BiDi, and unbounded items, completing presenter hardening across all surfaces. |
| `Tantrh/sharbh` | `8c8fd737c` | Consolidated 33 duplicate presenter sanitizers into `srx_kit::sanitize_presenter_text` across `srx-tui`, `srx-web`, and `srx-mobile`. |
| `Tantrh/sharbh` | `dc2aa2923` | Closed M38 bare-CSI, hyphen/colon/PEM CSI, and unterminated C1-OSC K-INV-12 redaction bypasses in `srx-policy` and `srx-kit` (`c9bb499b`/`d3a0b93c`). |
| `Tantrh/sharbh` | `060063028` | Hardened GPUI Desktop Batches 10-12 presenters in `srx-ui` against ANSI, BiDi, unsafe links, unclamped gauges, and unbounded items. |
| `Tantrh/sharbh` | `d266a2828` | Closed M40 bare-ESC, inline-CSI token, multi-secret `raw_soft` CSI, and preallocation cap gaps in `srx-policy` and `srx-kit` (`739990f9`/`44825344`). |
| `Tantrh/sharbh` | `2b886a6e0` | Hardened GPUI Desktop Batches 7-9 presenters in `srx-ui` against ANSI, BiDi, and unbounded items. |
| `Tantrh/sharbh` | `c0b2d7fbc` | Hardened GPUI Desktop Batches 3-6 presenters in `srx-ui` against ANSI, BiDi, unclamped ratios, and unbounded items. |
| `Tantrh/sharbh` | `a86f02e77` | Hardened core GPUI Desktop presenters in `srx-ui` against ANSI, BiDi, non-finite metrics, and unbounded items, completing GPUI widget presenter hardening. |
| `Tantrh/sharbh` | `4f6c18373` | Migrated GPUI Desktop eval and board overlays to `EmptyStateCardModel` and `AlertBannerModel` presenters and sanitized top-bar tabs in `srx-ui`. |
| `Tantrh/sharbh` | `ecd72bb9b` | Migrated GPUI Desktop roadmap, proposals, and report overlays to `EmptyStateCardModel` presenters with bounded sanitized outputs in `srx-ui`. |
| `Tantrh/sharbh` | `2473c15bb` | Hardened GPUI safety capsules and subview headers against ANSI, BiDi, and unbounded items, and adopted `EmptyStateCardModel` in the neighbors strip in `srx-ui`. |
| `Tantrh/sharbh` | `fe8747a2e` | Migrated GPUI preview empty and fallback states to `EmptyStateCardModel` and `AlertBannerModel`, and hardened preview, math, and composer presenters in `srx-ui`. |
| `Tantrh/sharbh` | `9b0c28e0e` | Ported Prangri `b1326e80` shadcn kit atom and form control models (11 widgets) and canonical 68-entry parity map into `srx-kit` with K-INV-12 sanitization. |
| `Tantrh/sharbh` | `a3d94f83f` | Bounded GPUI stage tab overlays with `EmptyStateCardModel`, backed transient status toasts with `ToastItem`, and hardened titlebar and status bar presenters in `srx-ui`. |
| `Tantrh/sharbh` | `b80603e85` | Ported Prangri `b1326e80` shadcn kit chrome, navigation, and chat composite models (19 widgets) into `srx-kit`, completing 108/108 catalog model parity. |
| `Tantrh/sharbh` | `8d15c4f29` | Added hardened Ratatui presenters for all 30 Prangri shadcn kit control and composite models in `srx-tui`, completing 108/108 TUI catalog parity. |
| `Tantrh/sharbh` | `9f2a81b2f` | Migrated GPUI terminal drawer empty and trust-prompt states to `EmptyStateCardModel` and `AlertBannerModel`, backed context menus with `ContextMenuModel`, and hardened markdown blocks in `srx-ui`. |
| `Tantrh/sharbh` | `63aa20bb0` | Migrated GPUI plugins empty and alert states to `EmptyStateCardModel` and `AlertBannerModel` and hardened plugin, slot, Roam, and extension outputs in `srx-ui`. |
| `Tantrh/sharbh` | `70e3fe275` | Migrated GPUI rail empty and SCM error states to `EmptyStateCardModel` and `AlertBannerModel`, bounded rail lists, and hardened rail labels in `srx-ui`. |

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | [editor](../research/editor.md) | Documents maintenance cost in custom UI toolkits and supports the Act-1 parity hold. |
| [`10.1145/1073204.1073303`](https://doi.org/10.1145/1073204.1073303) | `baseline` | [editor](../research/editor.md) | Grounds resolution-independent vector IR for `pn-vector-ir` under the post-`G14` trigger. |
| [`10.1145/361598.361623`](https://doi.org/10.1145/361598.361623) | `adopt` | [orchestration](../research/orchestration.md) | Grounds strict module hiding behind `StranglerSeam` and golden-vector contracts. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Grounds automated `K-INV-15a/b` boundary checks between Track A and Track B. |

---

*Drafted with EGM*
