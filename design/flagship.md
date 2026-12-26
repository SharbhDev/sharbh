# Sharbh Trinity Tier-2 Flagship Arcade (`srx-flagship`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-25
* **Version:** `0.0.1`
* **Status:** Implemented
* **Standard:** ASD-STE100 Issue 9
* **References:** [Arcade Design](./arcade.md) | [Web Platform Design](./portal.md) | [Master Architecture](./architecture.md) | [Brand System](./brand.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

The Tier-2 Flagship Arcade adds fifteen clean-room 3D browser games beside the 18 live Stage-8 corridor games across the Sharbh Trinity. It introduces a pure-Rust, zero-external-dependency WebGL2 PBR engine inside excluded crates (`crates/{srx,sn,pn}-flagship` and `crates/{srx,sn,pn}-flagship-sys`). The Stage-8 `*-arcade` crates, zero-JS hub pages, and `0 B` JS / `0 B` WASM `gh-pages` targets remain unchanged.

Each repository ships five genres with distinct mechanical rules:

* **`sharbh` (`sharbh.dev/learn/play/`):** `metro` (runner), `vault` (Match-3), `breaker` (Brick-Breaker), `bastion` (Tower Defense), and `pinball` (Cyber Pinball with Cedar Lock multiball).
* **Active Pointer — Shulni ([SharbhDev/shulni](https://github.com/SharbhDev/shulni), `shulni.dev/learn/`):** `forge` (runner), `crucible` (Match-3), `anvil` (Brick-Breaker), `citadel` (Tower Defense), and `piston` (Forge Piston with Molten Overdrive).
* **Active Pointer — Prangri ([SharbhDev/prangri](https://github.com/SharbhDev/prangri), `prangri.dev/play/`):** `skyrail` (runner), `prism` (9×9 Match-3), `shatter` (Brick-Breaker), `beacon` (Tower Defense), and `ricochet` (Prism Ricochet with Chromatic Split).

The simulation core runs browser-first at 60 FPS on desktop and mid-tier mobile. A pure-Rust `sim` / `scene` / `webgl2` trait boundary lets future Prangri native hosts drive the same simulation core.

### Key Terms

| Term | Definition |
| :--- | :--- |
| **Stage-8 Arcade** | Existing 18 corridor triage games in `crates/{srx,sn,pn}-arcade` (`<= 2,500` SLOC, `<= 4,096 B` gz `boot.js`). |
| **Tier-2 Flagship** | New excluded multi-genre WebGL2 PBR engine (`*-flagship` and `*-flagship-sys`) for Runner and Match-3 titles. |
| **Stylized Hyper-Tactile PBR** | Physically based lighting over beveled industrial geometry, armored courier rigs, and optical polyhedra (no bare-human faces). |
| **`WorldPack`** | Repo-owned `src/world.rs` trait supplying biome materials, mechanical mutators, captions, and subtle easter eggs. |
| **`src/core/`** | Byte-identical shared engine source synced across all three standalone repos via SHA-256 verification. |
| **RGBM Fallback** | `RGBA8` range-compressed cubemap and bloom format used when a GPU lacks `EXT_color_buffer_float`. |
| **Rolling-p90 Governor** | Runtime quality loop that lowers DPR (`1.75 -> 1.25 -> 1.0`) and shadows (`1024 -> 512`) under frame pressure. |
| **Content-Addressed Airlock** | Route-scoped `assets/flagship/<sha256-12>-*_flagship.{js,wasm}` bundle layout with dual SHA-256 SRI checks. |
| **Machado `ΔE_OK`** | Perceptual color-vision-deficiency separation score (`>= 0.12` required across all 6 gem silhouettes). |

---

## The Problem

Four concrete gaps block the Sharbh Trinity from delivering mainstream-grade replayable games:

1. **Single-genre corridor saturation:** All 18 Stage-8 games share one 3-lane triage loop parameterized by `TitleSpec`. Returning players encounter palette and rule tweaks instead of distinct core genres.
2. **Stage-8 budget wall:** Existing `*-arcade` crates sit above 95% of every limit (`2,490 / 2,500` SLOC, `4.75 / 5.0 KiB` GLSL, `4.02 / 4.096 KiB` gz `boot.js`). Adding FBO passes, instancing, cubemaps, and drag gestures would break four CI gates and bloat the 18 existing games.
3. **Legal and trade-dress exposure:** Direct clones of trademarked titles (Subway Surfers, Candy Crush) risk DMCA takedowns and brand damage across `sharbh.dev`, `shulni.dev`, and `prangri.dev`. Core mechanics remain open to clean-room originals with distinct IP.
4. **Mobile GPU, CSP, and drift traps:** Unbounded planar reflections and raymarched refraction stall mid-tier mobile GPUs (20–35 FPS). Inline `el.style.*` mutations violate `style-src 'self'`. Copying an 8,000-SLOC engine across three standalone repos without hash checks causes shader and bug drift.

The Tier-2 Flagship Arcade solves all four gaps with isolated excluded crates, GPU-baked procedural PBR textures, stylized tactile art direction, strict content-addressed CSP/SRI isolation, and a `sharbh`-first vertical slice before Trinity expansion.

---

## Goals

### Measurable Targets and Hard CI Gates

| Dimension | Stage-8 Corridor (Unchanged) | Tier-2 Target | Tier-2 Hard CI Gate |
| :--- | :--- | :--- | :--- |
| Core workspace partition | `0` crates added | `0` crates added | Crates stay in root `[workspace].exclude` |
| External Cargo crates | `0` | `0` | `0` (`cargo deny` clean, `Apache-2.0`) |
| Tracked `.js` and binary media | `0` files | `0` files | `git ls-files '*.js'` and media checks stay empty |
| Non-test Rust SLOC | `<= 2,500` (`sys <= 200`) | `~7,500` (`core` + `world`) | `<= 10,000` (`sys <= 200`) |
| WASM bundle (gzip) | `~33.7 KiB` (`<= 160 KiB`) | `140–260 KiB` | `<= 512,000 B` (`500 KiB`) |
| `boot.js` emitter (gzip) | `~4.02 KiB` (`<= 4 KiB`) | `7–9 KiB` | `<= 12,288 B` (`12 KiB`) |
| GLSL ES 3.00 source (raw) | `~4.75 KiB` (`<= 5 KiB`) | `14–18 KiB` | `<= 24,576 B` (`24 KiB`) |
| Route CSS (`flagship.css`, gzip) | in `arcade.css` | `4–8 KiB` | `<= 16,384 B` (`16 KiB`, `site.css <= 32 KiB`) |
| Draw calls per frame | `40–90` non-instanced | `<= 25` Runner / `<= 15` Match-3 | `<= 40` via `drawElementsInstanced` |
| Startup texture bake | N/A | `< 25 ms` once | `< 60 ms` (`512²` atlases + `128²×6` cubemap) |
| Mobile GPU frame time | Single pass | `9.5–10.5 ms` @ 60 FPS | `< 13.5 ms` p90 (Adreno 619 / A13) |
| Hub pages and `gh-pages` | `0 B` JS / `0 B` WASM | `0 B` JS / `0 B` WASM | `script-src 'none'` on hubs and `gh-pages` |
| Accessibility | `<= 3 Hz`, `ΔE_OK >= 0.12` | 6 distinct 3D silhouettes | `max_flash_hz <= 3`, `ΔE_OK >= 0.12`, reduced motion |
| Cross-repo core parity | Manual | Byte-identical `src/core/` | `cargo xtask flagship sync --check` exits `0` |

### Product and Retention Goals

* Deliver complete Minimum Viable Fun (MVF) mechanics for both genres: Runner (input buffer, coyote time, fast-fall roll, train roofs, ramps, hoverboard, magnet, stumble pursuer, daily seed, ghosts) and Match-3 (drag/tap swap, invalid rubber-band, Striped/Wrapped/Prism combos, full combo-on-combo matrix, deadlock reshuffle, 12 stages, daily board).
* Ship orthogonal mechanical mutators per Trinity repo rather than color swaps.
* Keep developer conversion fun-first via an optional `Under the Hood` telemetry drawer, engine GitHub link, and stateless plain-text daily share card.

---

## Non-Goals

* Uncanny realistic bare-human characters, facial rigs, or authored binary assets (`.glb`, `.png`, `.ktx2`, `.ogg`, `.mp3`, `.woff2`) committed to Git.
* External game engines, Rust GPU stacks, or JS toolchains (`Bevy`, `wgpu`, `wasm-bindgen`, `web-sys`, Three.js, npm, TypeScript).
* Modifying, retiring, or raising bundle budgets on the 18 existing Stage-8 `*-arcade` games.
* Accounts, cookies, Web Storage leaderboards, `AudioWorklet`, or `SharedArrayBuffer` (`COOP`/`COEP` headers).
* WebGPU-only rendering paths that fail on Safari or mid-tier Android WebGL2.
* Full-scene planar reflection geometry passes or multi-step screen-space raymarched refraction.
* Live in-browser `.sn` compilation or native Prangri desktop embedding during Phases 0–2.

---

## Open Questions

* **Question 1 (Crate Naming):** Keep `crates/srx-flagship` / `crates/srx-flagship-sys` as the single-word crate prefix across the Trinity, or use a shorter alternative such as `srx-stage` / `srx-stage-sys`?
* **Question 2 (Bundle Split Trigger):** Keep one shared `*_flagship.wasm` per repo (`~140–260 KiB` gz) for instant Runner-to-Match-3 cache hits, and split into two per-genre WASM bundles only if combined gzip exceeds `380 KiB`?
* **Question 3 (`Under the Hood` Telemetry Fields):** Lock the exact metric list displayed in the optional drawer (for example: frame p50/p90 ms, active DPR tier, shadow resolution, active draw calls, RGBM vs. `RGBA16F` path, WASM gzip size).

---

## Critical User Journeys (CUJs)

### CUJ 1: Mobile Touch Runner Cold Load and Play (`sharbh.dev/learn/play/metro/`)

* **Given:** A visitor opens `https://sharbh.dev/learn/play/metro/` on a mid-tier Android or iOS browser without cache, with or without `EXT_color_buffer_float`.
* **When:** The browser loads the immutable `assets/flagship/<sha256-12>-srx_flagship.{js,wasm}` bundle, runs the startup GPU bake, and the visitor swipes left/right/up/down and double-taps for the hoverboard.
* **Then:** Startup texture baking finishes in `< 60 ms` (using RGBM `RGBA8` when float FBOs are absent), the exo-courier executes responsive jumps/rolls/roof climbs with 120 ms input buffering and 80 ms coyote time, no `style-src 'self'` CSP error fires, and the rolling-p90 governor holds `< 13.5 ms` p90 GPU time.

### CUJ 2: Crystal Match-3 Cascade Session and Daily Share (`sharbh.dev/learn/play/vault/`)

* **Given:** A visitor navigates from `metro` to `https://sharbh.dev/learn/play/vault/` during the same browser session.
* **When:** The visitor swaps refractive gems by drag or tap-tap, forms 4/5/L/T matches, triggers a Prism+Striped combo, clears a containment seal, and clicks the share button after clearing or exhausting moves.
* **Then:** The browser reuses the cached `*_flagship.wasm` bundle with zero duplicate download, renders all six 3D silhouettes with Machado `ΔE_OK >= 0.12`, resolves cascading gravity and deadlock reshuffles deterministically, and copies a stateless plain-text daily score card without cookies or Web Storage.

### CUJ 3: Zero-JS Hub and `gh-pages` Airlock Enforcement

* **Given:** A maintainer or CI job builds `srx-site` (and later `sn-site` and `pn-site`) with `--target website --flagship-dir target/flagship` and with `--target gh-pages`.
* **When:** The verifier inspects every emitted HTML file, `_headers`, `assets/flagship/*`, and a tampered-byte negative test fixture.
* **Then:** Hub pages (`/learn/play/`, `/learn/`, `/play/`) emit `0 B` JS/WASM under `script-src 'none'`, `--target gh-pages` refuses `--flagship-dir` and emits `0 B` JS/WASM, `site.css` stays `<= 32 KiB` gz, and any single-byte WASM or `boot.js` mismatch fails SRI verification.

### CUJ 4: Cross-Repo Core Parity and Orthogonal Trinity Expansion

* **Given:** Phase 1 completes in `sharbh` and Phase 2 mirrors `src/core/` into `shulni` and `prangri` alongside each repo's `src/world.rs`.
* **When:** CI runs `cargo xtask flagship sync --check` across all three standalone repositories.
* **Then:** All three repositories compile independently with zero `../../` Cargo dependencies, `src/core/` SHA-256 digests match byte-for-byte, and each repo runs its own mechanical mutator (`forge`/`crucible` in `shulni`, `skyrail`/`prism` in `prangri`).

---

## Technical Plan (Architecture)

The Tier-2 Flagship Arcade uses a standalone pure-Rust crate pair per repository (`crates/{srx,sn,pn}-flagship` and `crates/{srx,sn,pn}-flagship-sys`), excluded from root workspaces and isolated behind a content-addressed site airlock. The architecture separates deterministic game logic from WebGL2 command emission so future Prangri native hosts can reuse the simulation and scene layers.

### Component Topology and Data Flow

```mermaid
flowchart LR
    Sim["core/sim (FlagshipGame trait)"] --> Scene["core/scene (SceneFrame)"]
    World["src/world.rs (WorldPack)"] --> Sim
    World --> Scene
    Scene --> GL["core/webgl2 (Command Buffer + GLSL)"]
    Scene -.-> Native["Future Prangri Native (pn-render / srx-sbc)"]
    GL --> Sys["*-flagship-sys (cdylib C-ABI up to 200 SLOC)"]
    Sys --> Wasm["assets/flagship/sha12-*_flagship.wasm"]
    Boot["core/webgl2/boot.rs (build-time emitter)"] --> BootJs["assets/flagship/sha12-*_flagship.js"]
    Wasm --> Site["srx-site / sn-site / pn-site (--flagship-dir)"]
    BootJs --> Site
    Css["assets/flagship.css (static classes)"] --> Site
```

### Crate Split and `src/core/` Parity Seam

* **`crates/{srx,sn,pn}-flagship` (`unsafe_code = "forbid"`):**
  * `src/core/sim/`: Pure-Rust `FlagshipGame` trait (`init`, `tick`, `build_scene`, `hud`) with `no_std`-compatible math, fixed-timestep accumulator (`16_667 us`), 120 ms input buffer, and 80 ms coyote time.
  * `src/core/scene/`: Engine-neutral `SceneFrame` carrying camera matrices, directional shadow light, sky/fog coefficients, `Vec<InstanceDraw>` (`80 B` per instance), `Vec<RefractiveGemDraw>`, `Vec<ParticleDraw>`, and post-FX parameters.
  * `src/core/runner/`: Endless Runner simulation covering 3-lane switching, jump, mid-air fast-fall roll, train-roof elevation, ramps, stumble pursuer drone, hoverboard shield, orb magnet, solvable procedural chunk grammar, speed ramp, UTC daily seed, and ghost distance markers.
  * `src/core/match3/`: Match-3 simulation covering 8×8 and 9×9 grids, drag-swap and tap-tap swap, invalid rubber-band rejection, 4-line Striped, 5-line Prism Bomb, L/T Wrapped Blast, full combo-on-combo matrix (including Prism+Striped and Prism+Prism), gravity cascades, deadlock detection, auto-reshuffle, 12 seeded stages, and UTC daily board.
  * `src/core/webgl2/`: Five-shader GLSL ES 3.00 bundle, multi-pass command-buffer encoder (`1 MiB` init buffer, `256 KiB` per-frame cap), and build-time `boot.rs` JS emitter using `core::mem::offset_of!`.
  * `src/world.rs`: Repo-owned `WorldPack` trait supplying biome material parameters, accent meshes, mechanical mutator hook, ASD-STE100 captions, and subtle repository easter eggs.
* **`crates/{srx,sn,pn}-flagship-sys` (`unsafe_code = "deny"`, `<= 200` SLOC):** Minimal C-ABI `cdylib` leaf crate exposing `flagship_init`, `flagship_resize`, `flagship_step`, `flagship_render`, `flagship_cmd_ptr`, and `flagship_cmd_len`. Registered inside `UNSAFE_DENY_ALLOWLIST` in `crates/srx-xtask/src/validate.rs`.
* **Standalone Cross-Repo Sync:** Each repository compiles with zero `../../` Cargo path dependencies. A pure-Rust `cargo xtask flagship sync --check` subcommand computes SHA-256 digests across `src/core/` and fails CI on drift (mirroring `check_trinity_nx_parity` in `crates/srx-xtask/src/validate.rs`).

### Fifteen Clean-Room Titles and Mechanical Mutators

Each title implements a distinct rule hook inside `WorldPack` rather than a palette swap:

| Repo | Route Slug | Genre | World Material Theme | Signature Mechanical Mutator |
| :--- | :--- | :--- | :--- | :--- |
| `sharbh` | `metro` | Endless Runner | Rain-soaked dark steel rail yard | Switch-track junctions + puddle specular streaks |
| `sharbh` | `vault` | Match-3 (8×8) | Obsidian and beveled glass | Locked containment seals + spreading taint blockers |
| `sharbh` | `breaker` | Brick-Breaker (3D) | Obsidian steel and laser rails | Sliding security gates + twin laser bolts |
| `sharbh` | `bastion` | Tower Defense (3D) | Obsidian plateau and EMP relays | Cedar Firewall EMP lockdown pulse + armor strip |
| `sharbh` | `pinball` | Pinball (3D) | Obsidian cabinet and neon rails | Cedar Lock Vault 3-ball multiball (2×) |
| `shulni` | `forge` | Endless Runner | Molten brass and slate foundry | Thermal updraft jump-chains + swinging crane ladles |
| `shulni` | `crucible` | Match-3 (8×8) | Cut metal, sapphire, and amber | Shifting brass conveyor row + alloy ingot drops |
| `shulni` | `anvil` | Brick-Breaker (3D) | Molten brass and slate anvil | Molten slag armored brick regeneration |
| `shulni` | `citadel` | Tower Defense (3D) | Molten foundry and slag moat | Heated slag moat burn DPS + kill bursts |
| `shulni` | `piston` | Pinball (3D) | Brass foundry and ember rails | Magma Boost 6 s overdrive (+45% bumper score) |
| `prangri` | `skyrail` | Endless Runner | Sunlit/dusk glass and concrete | Shattering glass sky-panels + dual-deck skyway |
| `prangri` | `prism` | Match-3 (9×9) | Frosted acrylic and optical glass | Chromatic mirror beam splitters across grid cells |
| `prangri` | `shatter` | Brick-Breaker (3D) | Frosted acrylic and crystal | Refractive crystal ball split on impact |
| `prangri` | `beacon` | Tower Defense (3D) | Frosted acrylic and prism spires | Refracted Prism Spire beam chaining across enemies |
| `prangri` | `ricochet` | Pinball (3D) | Frosted acrylic and crystal core | Chromatic Split twin optical balls (up to 3) |

### Mobile-Safe 4-Pass WebGL2 GPU Pipeline

```mermaid
flowchart TD
    Start["Startup Bake (under 25 ms once)"] --> Atlases["512x512 Albedo/Roughness/Normal + Corrugated Metal"]
    Start --> Probe{"EXT_color_buffer_float?"}
    Probe -- "Yes" --> HdrCube["128x128x6 RGBA16F Cubemap"]
    Probe -- "No" --> RgbmCube["128x128x6 RGBM RGBA8 Cubemap"]
    Atlases --> P1["Pass 1: 1024px Depth Shadow Map (PCF)"]
    HdrCube --> P2["Pass 2: Instanced Forward PBR + Analytical Puddles"]
    RgbmCube --> P2
    P1 --> P2
    P2 --> Genre{"Active Genre?"}
    Genre -- "Match-3" --> P3["Pass 3: 0.5x SceneCopy + 3-Tap Gem Refraction"]
    Genre -- "Runner" --> P4["Pass 4: 0.25x Kawase Bloom + ACES + IGN Dither"]
    P3 --> P4
    P4 --> Gov["Rolling-p90 Governor (DPR 1.75 to 1.25 to 1.0, Shadow 1024 to 512)"]
```

* **Zero binary textures in Git:** Startup shaders bake `512×512` mipmapped world surface, tangent normal, and corrugated rail maps plus a `128×128×6` environment cubemap directly into VRAM.
* **No second planar reflection pass:** Wet surfaces combine cubemap IBL reflections with analytical roughness-modulated specular streaks derived from world position and directional light angle.
* **Articulated procedural rig:** The runner character is a 12-bone armored exo-courier built from beveled capsules and plates, a glowing visor, and a 4-segment Verlet trailing scarf driven by stride IK, lane-bank tilt, and roll tuck.
* **Single-pass refractive gems:** Six polyhedral silhouettes keep `ΔE_OK >= 0.12` separation; Pass 3 reads a half-resolution opaque blit with three RGB offset UV taps, Beer-Lambert tint absorption, and Fresnel rim reflections.
* **Graceful mobile fallback:** On devices without `EXT_color_buffer_float` or `OES_texture_float_linear`, the pipeline switches transparently to RGBM-encoded `RGBA8` cubemap and bloom targets. `webglcontextlost` pauses simulation cleanly and restores GPU objects on `webglcontextrestored`.
* **Adaptive quality governor:** A 60-frame rolling-p90 timer steps down DPR (`1.75 -> 1.25 -> 1.0`) and shadow resolution (`1024 -> 512`) before frame time breaches `13.5 ms`.

### Site Airlock, CSP, SRI, and `flagship.css`

* **CLI Flag (`--flagship-dir <dir>`):** Added to `BuildOptions` and `CheckOptions` in `crates/srx-site/src/cli.rs` (and mirrored in `sn-site` and `pn-site` during Phase 2), matching `--island-dir`. Omitting `--flagship-dir` or selecting `--target gh-pages` rejects flagship assets and emits `0 B` JS/WASM.
* **Content-Addressed Staging:** Build emits `assets/flagship/<sha256-12>-{srx,sn,pn}_flagship.{js,wasm}` with `Cache-Control: public, max-age=31536000, immutable` and dual SHA-256 `integrity` attributes on the script tag and WASM fetch descriptor.
* **Scoped CSP Headers:** Detach `Content-Security-Policy` strictly on the two flagship routes per repository (`/learn/play/metro/*`, `/learn/play/vault/*`, `/learn/forge/*`, `/learn/crucible/*`, `/play/skyrail/*`, `/play/prism/*`) with `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'`. Zero `blob:`, `data:`, or `'unsafe-inline'`. Hub pages remain at `script-src 'none'`.
* **Strict `style-src 'self'` HUD:** `boot.js` never writes `el.style.*`. Fast-changing bars, combo arcs, and chain callouts render inside WebGL2. Accessible `aria-live` counters, controls, and the `Under the Hood` telemetry drawer use static CSS classes in a dedicated `assets/flagship.css` (`<= 16,384 B` gz), keeping `assets/site.css` within `32 KiB` gz.
* **Manifest Extension:** Add `flagship_wasm_gzip_bytes` and `flagship_boot_js_gzip_bytes` (plus file counts) to `BuildManifest` in `crates/srx-site/src/manifest.rs` without altering existing `arcade_*` or `non_arcade_*` schema keys.

### Procedural Audio, Input, and Accessibility

* **Zero-asset WebAudio:** Synthesizes runner footsteps, metallic rail slides, wind bed, coin/gem chime arpeggios, cascade pitch escalation, and impact thuds using oscillators, biquad filters, and procedural noise buffers. Includes a `Mute (M)` toggle and respects autoplay unlock on first user gesture.
* **Unified Input:** Supports keyboard (`Arrow`/`WASD`, `Space`, `Enter`, `R`, `M`), touch swipe + tap-tap, mouse drag, and optional Web Gamepad (`dual-rumble` haptics when available).
* **Accessibility:** Caps full-screen flash rate at `<= 3 Hz`, honors `prefers-reduced-motion` (damps camera shake, FOV warp, and chromatic aberration), separates all 6 Match-3 gems by distinct 3D silhouette plus Machado `ΔE_OK >= 0.12` palettes, and keeps DOM contrast `>= 4.5:1`.

---

## Alternatives Considered

### Alternative A: Expand Existing `srx-arcade`, `sn-arcade`, and `pn-arcade` Crates

* **Pros:** Reuses the existing `--arcade-dir` CLI flag, `assets/arcade/*` routes, and C-ABI glue with zero new crate manifests.
* **Cons:** All three Stage-8 crates sit above 95% of every hard limit (`2,490 / 2,500` SLOC, `4.75 / 5.0 KiB` GLSL, `4.02 / 4.096 KiB` gz `boot.js`). Adding multi-pass FBOs, instancing, cubemaps, and drag gestures grows `srx_arcade.wasm` from `33.7 KiB` to `250+ KiB`, regressing cold load for all 18 corridor games.
* **Reason for Rejection:** Rejected by author: keep Stage-8 budgets unchanged and isolate Tier-2 inside excluded `*-flagship` and `*-flagship-sys` crates.

### Alternative B: Share One Engine Crate via Cross-Repo `../../` Path Dependencies

* **Pros:** Eliminates duplicate `src/core/` files across `sharbh`, `shulni`, and `prangri` without a hash sync command.
* **Cons:** Breaks standalone repository builds in `SharbhDev/shulni` and `SharbhDev/prangri` (`shulni/design/arcade.md` and `prangri/design/portal.md` prohibit parent-directory Cargo path dependencies).
* **Reason for Rejection:** Rejected by author: use byte-identical `src/core/` checked by pure-Rust `cargo xtask flagship sync --check` so every repo builds standalone with zero drift.

### Alternative C: Use `wgpu` and `wasm-bindgen` for Web and Native Parity

* **Pros:** Single graphics API across desktop native builds, WebGPU browsers, and WebGL2 fallback targets.
* **Cons:** Emits `2–15 MiB` WASM binaries plus generated JavaScript glue, violating `pn-site` total-size caps (`12 MiB` / `32 MiB`), zero-external-crate rules, and zero-tracked-`.js` gates.
* **Reason for Rejection:** Rejected by author: use a zero-dependency WebGL2 PBR renderer behind an engine-neutral `SceneFrame` seam so future Prangri native hosts reuse `src/core/sim` and `src/core/scene` at `< 260 KiB` gz.

### Alternative D: Full-Scene Planar Reflections and Raymarched Refraction

* **Pros:** Produces exact mirror reflections on wet floors and multi-bounce crystal refraction inside Match-3 gems.
* **Cons:** Doubles scene geometry passes and adds expensive per-fragment raymarch loops, exceeding `22 ms/frame` on mid-tier mobile GPUs (Adreno 619, Mali-G57) and triggering thermal throttling.
* **Reason for Rejection:** Rejected by author: use startup-baked cubemap IBL, analytical puddle specular streaks, and half-resolution 3-tap chromatic refraction to hold `< 13.5 ms` p90 mobile frame time.

### Alternative E: Build All Six Flagship Titles in Parallel on Day 1

* **Pros:** Ships the full six-game Trinity lineup at the same launch date.
* **Cons:** Multiplies shader tuning, input polish, and Safari/Android debugging churn by `3x` while Sharbh core runtime crates remain pre-GA (`VERSION = 0.0.1`).
* **Reason for Rejection:** Rejected by author: ship a Phase 0 + Phase 1 vertical slice in `sharbh` (`metro` and `vault`) first, validate 60 FPS mobile performance and player retention, then expand to `shulni` and `prangri` in Phase 2.

### Alternative F: Split Endless Runner and Match-3 into Separate WASM Binaries

* **Pros:** Slightly smaller first-game download for a visitor who plays only one genre.
* **Cons:** Duplicates the PBR renderer, math, procedural meshes, texture baker, and audio synthesizer across two immutable bundles, losing instant cache reuse when switching from Runner to Match-3.
* **Reason for Rejection:** Rejected by author (with threshold trigger): ship one shared `*_flagship.wasm` per repo (`~140–260 KiB` gz), and split into two per-genre WASM bundles only if combined gzip size exceeds `380 KiB`.

---

## Non-Functional Requirements

* **Security and Privacy:** Zero external network calls (`connect-src 'self'`), zero cookies, zero Web Storage, zero accounts, zero `blob:`/`data:` URLs, zero `'unsafe-inline'` styles or scripts, and dual SHA-256 SRI validation on every flagship `.js` and `.wasm` bundle. `gh-pages` targets remain strictly `0 B` JS and `0 B` WASM.
* **Performance and Latency:** Startup procedural texture and cubemap baking stays `< 60 ms` (target `< 25 ms`). Draw calls stay `<= 40` via `drawElementsInstanced`. Rolling-p90 governor holds `< 13.5 ms` on Adreno 619 / A13 class devices without `webglcontextlost` failures.
* **Licensing and Clean-Room IP:** Pure-Rust `Apache-2.0` code with zero external crates and zero copied names, characters, candy shapes, or trade dress from Subway Surfers or Candy Crush.
* **Rollout and Rollback:** Opt-in `--flagship-dir` keeps flagship routes inert unless explicitly supplied. Rollback removes `--flagship-dir` from the build step or drops the two flagship route definitions without touching Stage-8 games or hub pages.

---

### Additional Resources

* [Stage-8 Arcade Design (`design/arcade.md`)](./arcade.md)
* [Web Platform Design (`design/portal.md`)](./portal.md)
* [Master Architecture (`design/architecture.md`)](./architecture.md)
* [Brand System (`design/brand.md`)](./brand.md)
* [Workspace Rules (`AGENTS.md`)](../AGENTS.md)

### Future Improvements

* **Native Prangri Host (Phase 3):** Bind `src/core/sim` and `src/core/scene` into `pn-render` and `srx-sbc` as a zero-JS native desktop showcase.
* **Third Flagship Genre:** Add a physics tower/brick-breaker or isometric horde title once Runner and Match-3 sustain retention across all three domains.
* **Ghost Replay Export:** Add optional deterministic seed-and-input replay codes encoded in URL fragments without backend storage.

---

## Detailed Implementation Plan

All changes run in phased order (Phase 0 -> Phase 1 in `sharbh` first, then Phase 2 across `shulni` and `prangri`). Zero external Cargo crates and zero tracked `.js` or binary media files enter any repository.

### Target Files to Create/Modify — Phase 0 and Phase 1 (`sharbh`)

#### 1. `Cargo.toml` (Modify)

* **Type / Scope:** Root workspace manifest.
* **Proposed Changes:** Append `"crates/srx-flagship"` and `"crates/srx-flagship-sys"` to `[workspace].exclude`, keeping the `38 + 3 + 0 + 3 = 44` core runtime crate partition unchanged.

#### 2. `crates/srx-flagship/Cargo.toml` (Create)

* **Type / Scope:** Standalone pure-Rust library and emitter binary manifest (`[workspace]`, `edition = "2024"`, `rust-version = "1.92.0"`, `license = "Apache-2.0"`).
* **Proposed Changes:** Declare `unsafe_code = "forbid"`, zero `[dependencies]`, library target `srx_flagship`, and binary target `srx-flagship-boot` to emit `boot.js` at build time.

#### 3. `crates/srx-flagship/src/lib.rs` (Create)

* **Type / Scope:** Crate root and public engine facade.
* **Proposed Changes:** Export `core` modules (`math`, `protocol`, `sim`, `scene`, `runner`, `match3`, `webgl2`), `world::SharbhWorld`, and unit tests covering determinism, input buffering, Match-3 combo resolution, deadlock reshuffle, and GLSL/`boot.js` byte budgets.

#### 4. `crates/srx-flagship/src/core/sim.rs` and `src/core/scene.rs` (Create)

* **Type / Scope:** Engine-neutral simulation trait and render frame schema.
* **Proposed Changes:**
  * `FlagshipGame` trait signatures: `init(seed: u64, opts: u32)`, `tick(dt_s: f32, input: InputState, audio: &mut AudioQueue)`, `build_scene(&mut SceneFrame)`, `hud(&self) -> HudSnapshot`.
  * `SceneFrame` schema: camera matrices, directional shadow light, sky/fog params, `Vec<InstanceDraw>` (`80 B` packed transform + material + color + emissive), `Vec<RefractiveGemDraw>`, `Vec<ParticleDraw>`, and post-FX params (`bloom_threshold`, `exposure`, `vignette`, `reduced_motion`).
  * `WorldPack` trait supplying biome materials, accent mesh IDs, mechanical mutator hooks, ASD-STE100 captions, and subtle repository easter eggs.

#### 5. `crates/srx-flagship/src/core/runner.rs` (Create)

* **Type / Scope:** Pure-Rust 3-lane Endless Runner simulation (`no_std`-compatible math).
* **Proposed Changes:** Implement 120 ms input buffer, 80 ms coyote time, jump, mid-air fast-fall roll, train-roof elevation and ramps, side-graze stumble and hover-drone pursuer, hoverboard shield, orb magnet, solvable procedural chunk grammar, speed ramp, UTC daily seed, ghost distance markers, and 12-bone articulated exo-courier pose + 4-segment Verlet scarf solver.

#### 6. `crates/srx-flagship/src/core/match3.rs` (Create)

* **Type / Scope:** Pure-Rust Match-3 board simulation (8×8 and 9×9 grid support).
* **Proposed Changes:** Implement drag-swap and tap-tap swap, invalid rubber-band rejection, 4-line Striped, 5-line Prism Bomb, L/T Wrapped Blast, full combo-on-combo interaction matrix (including Prism+Striped and Prism+Prism), gravity cascade multiplier, deadlock detection with auto-reshuffle, 12 seeded stages, and UTC daily board generation.

#### 7. `crates/srx-flagship/src/core/webgl2/{shaders,encoder,boot}.rs` (Create)

* **Type / Scope:** Five-shader GLSL ES 3.00 bundle, multi-pass command-buffer encoder, and build-time JS emitter.
* **Proposed Changes:**
  * `shaders.rs`: Five shader pairs (Startup Bake, Shadow Depth PCF, Instanced Forward PBR + Analytical Puddles, Half-Res 3-Tap Gem Refraction, Quarter-Res Kawase Bloom + ACES + IGN Dither), staying `<= 24,576 B` raw. Includes RGBM `RGBA8` encode/decode paths when `EXT_color_buffer_float` is absent.
  * `encoder.rs`: `1 MiB` init buffer and `256 KiB` per-frame command stream covering startup texture bake (`512²` atlases + `128²×6` cubemap), FBO pass markers, and `drawElementsInstanced` batches (`<= 40` draw calls/frame).
  * `boot.rs`: Pure-Rust emitter generating `boot.js` (`<= 12,288 B` gz) with `core::mem::offset_of!` header decoding, `EXT_color_buffer_float` / `OES_texture_float_linear` probing, 60-frame rolling-p90 DPR/shadow governor, `webglcontextlost`/`webglcontextrestored` handling, procedural WebAudio synthesis + `Mute (M)`, unified keyboard/touch/gamepad input, and zero `el.style.*` mutations.

#### 8. `crates/srx-flagship/src/world.rs` (Create)

* **Type / Scope:** Sharbh-specific `WorldPack` implementation (excluded from `src/core/` parity hash).
* **Proposed Changes:** Define `metro` (rain-soaked dark steel rail yard, switch-track junctions, container easter eggs) and `vault` (obsidian-and-glass 8×8 grid, locked containment seals, spreading taint blockers) with Machado `ΔE_OK >= 0.12` palettes and 6 distinct 3D gem silhouettes.

#### 9. `crates/srx-flagship/src/main.rs` (Create)

* **Type / Scope:** Build-time CLI binary emitting `boot.js`.
* **Proposed Changes:** Support `--out <path>` using atomic regular-file write checks (refuse symlinks, non-regular targets, and oversized payloads).

#### 10. `crates/srx-flagship-sys/Cargo.toml` and `crates/srx-flagship-sys/src/lib.rs` (Create)

* **Type / Scope:** Excluded C-ABI WASM leaf crate (`cdylib`, `rlib`, `unsafe_code = "deny"`, `<= 200` SLOC).
* **Proposed Changes:** Export `flagship_init`, `flagship_resize`, `flagship_step`, `flagship_render`, `flagship_cmd_ptr`, and `flagship_cmd_len` with fail-closed poison handling matching `crates/srx-arcade-sys/src/lib.rs`. Include `tests/hardening.rs` for invalid IDs, boundary dimensions, and non-finite inputs.

#### 11. `crates/srx-xtask/src/validate.rs` and `crates/srx-xtask/src/flagship.rs` (Modify / Create)

* **Type / Scope:** Pure-Rust workspace validator and cross-repo parity checker.
* **Proposed Changes:**
  * Add `"srx-flagship-sys"` to `UNSAFE_DENY_ALLOWLIST` in `validate.rs`.
  * Create `flagship.rs` implementing `cargo xtask flagship sync --check` (SHA-256 lockfile verification of `src/core/` across `sharbh`, `shulni`, and `prangri`) and hard budget checks (SLOC `<= 10,000`, `-sys <= 200`, GLSL `<= 24,576 B`, WASM gz `<= 512,000 B`, `boot.js` gz `<= 12,288 B`). Wire into `crates/srx-xtask/src/dispatch.rs`.

#### 12. `crates/srx-site/assets/flagship.css` (Create)

* **Type / Scope:** Route-scoped static stylesheet (`<= 16,384 B` gz).
* **Proposed Changes:** Style canvas host, mobile touch chrome, accessible `aria-live` counters, `Mute (M)` / `CVD-Safe` toggles, and the `Under the Hood` telemetry drawer using static CSS classes so `assets/site.css` stays `<= 32 KiB` gz and `style-src 'self'` stays clean.

#### 13. `crates/srx-site/src/{cli,manifest,theme,routes,learn,verify,lib}.rs` (Modify)

* **Type / Scope:** Content-addressed Tier-2 site airlock and security verifier.
* **Proposed Changes:**
  * `cli.rs`: Add optional `flagship_dir: Option<PathBuf>` (`--flagship-dir <dir>`) to `BuildOptions` and `CheckOptions`, rejecting it on `--target gh-pages`.
  * `theme.rs`: Add `stage_flagship_assets(dir, out_dir)` mirroring `stage_island_assets` to copy `assets/flagship/<sha256-12>-srx_flagship.{js,wasm}` with dual SHA-256 SRI digests.
  * `manifest.rs`: Add `flagship_js_file_count`, `flagship_wasm_file_count`, `flagship_wasm_gzip_bytes`, and `flagship_boot_js_gzip_bytes` to `BuildManifest`.
  * `routes.rs`: Add `/assets/flagship/*` (`Cache-Control: public, max-age=31536000, immutable`) and scoped `! Content-Security-Policy` headers strictly for `/learn/play/metro/*` and `/learn/play/vault/*`. Keep `/learn/play/*` hub at `script-src 'none'`.
  * `learn.rs`: Render `metro` and `vault` routes with canvas host, `<script src="..." integrity="sha256-...">`, `flagship.css`, `Under the Hood` drawer, and stateless plain-text daily share card. Add hub cards linking both titles without injecting JS on `/learn/play/`.
  * `verify.rs`: Verify exact file count (`1 .js`, `1 .wasm` under `assets/flagship/` when enabled), SRI hash match, byte caps, `_headers` detachment, `flagship.css <= 16,384 B` gz, and `0 B` flagship output on `gh-pages`.
  * `lib.rs`: Wire `--flagship-dir` staging into `build_site` and `check_site`.

#### 14. `design/README.md` (Modify)

* **Type / Scope:** Design documentation index.
* **Proposed Changes:** Register `./flagship.md` alongside `./arcade.md`.

### Target Files to Create/Modify — Phase 2 (`shulni` and `prangri`)

* **`shulni`:** Create `crates/sn-flagship/` (byte-identical `src/core/`, repo-owned `src/world.rs` for `forge` + `crucible`) and `crates/sn-flagship-sys/`; exclude both in `shulni/Cargo.toml`; add `crates/sn-site/assets/flagship.css` and wire `--flagship-dir` in `crates/sn-site/src/{cli,manifest,routes,verify,lib}.rs`.
* **`prangri`:** Create `crates/pn-flagship/` (byte-identical `src/core/`, repo-owned `src/world.rs` for `skyrail` + `prism`) and `crates/pn-flagship-sys/`; exclude both in `prangri/Cargo.toml`; add `crates/pn-site/assets/flagship.css` and wire `--flagship-dir` in `crates/pn-site/src/{lib.rs,core/cli.rs,core/manifest.rs,core/verify.rs,prangri/routes.rs}`.

### Verification Plan

* **Formatting and Compilation:**
  * `cargo fmt --manifest-path crates/srx-flagship/Cargo.toml --check`
  * `cargo fmt --manifest-path crates/srx-flagship-sys/Cargo.toml --check`
  * `cargo build --manifest-path crates/srx-flagship-sys/Cargo.toml --target wasm32-unknown-unknown --release`
  * `cargo run --manifest-path crates/srx-flagship/Cargo.toml --bin srx-flagship-boot -- --out target/flagship/boot.js`
* **Unit and Hardening Tests:**
  * `cargo test --manifest-path crates/srx-flagship/Cargo.toml` (runner physics, coyote time, solvable chunk grammar, Match-3 special/combo-on-combo matrix, deadlock reshuffle, RGBM shader presence, zero `el.style.` in `boot.js`, byte budgets).
  * `cargo test --manifest-path crates/srx-flagship-sys/Cargo.toml` (C-ABI boundary, poison recovery, non-finite input clamps).
* **Site Airlock and Parity Gates:**
  * `cargo test --manifest-path crates/srx-site/Cargo.toml --test integration flagship` (positive airlock + SRI tamper failure + `gh-pages` rejection + hub `script-src 'none'`).
  * `crates/srx-site/target/debug/srx-site check --repo . --verify-target website --verify-target gh-pages --arcade-dir target/arcade --flagship-dir target/flagship`
  * `cargo xtask validate` and `cargo xtask docs check`
  * Phase 2: `cargo xtask flagship sync --check` across `sharbh`, `shulni`, and `prangri`.
* **Runtime Device Verification (Gate for Phase 2):**
  * Verify 60 FPS (`< 13.5 ms` p90), `< 60 ms` startup bake, zero console/CSP errors, and RGBM fallback across desktop Chrome, Safari, Firefox, and at least one mid-tier Android and iOS device.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Miller response-time thresholds ground the 60 FPS (`< 13.5 ms` p90) frame budget, coyote time, and under-60 ms startup bake. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL capability isolation grounds the airlocked `assets/flagship/` boundary and keeps untrusted web scripts out of privileged surfaces. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Saltzer and Schroeder fail-safe defaults and least privilege ground `gh-pages` rejection, hub `script-src 'none'`, and SRI tamper checks. |

---

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
