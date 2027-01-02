# Sculta

* **Category:** Section 11. Design-to-Code, Frontend, Mobile & Game-Engine Surfaces (Domain C)
* **Source / Distribution:** [wrong-nebula/sculta](https://github.com/wrong-nebula/sculta) | npm `sculta-3d` | Homebrew `sculta`
* **Access & License:** Open-source, **MIT** from `v0.6.0` (`2026-12-28`, relicensed from `GPL-3.0-or-later` via `#362` rewrite; `v0.4.2`–`v0.5.1` remain `GPL-3.0-or-later`); external `.blend` and `.fbx` write paths require local Blender
* **Language / Stack:** Rust (`Edition 2021`, MSRV `1.82`, 10-crate workspace: `sculta-core`, `sculta-lang`, `sculta-cli`, `sculta-mcp`, plus opt-in `sculta-wasm`, `sculta-server`, `sculta-print`, `sculta-cad`, `sculta-sheet`, `sculta-fem`); Node.js `>=18` WASM wrapper (`sculta-3d`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Sculta** (Homebrew Core new formula audit, `2027-01-02`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `wrong-nebula/sculta` | release `v0.6.0` | SPDX `MIT` | stars `44,230` | forks `3,418` | open_issues `304` | pushed `2026-12-29` | verified `2027-01-02` (`github-api`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Native `sculta` binary and npm WASM `npx -y sculta-3d` run `eval`, `lint`, `render`, `draw`, `inspect`, `convert`, `spec`, and `mcp`. |
| **TUI** | None | Headless CLI, stdio JSON-RPC 2.0 MCP, and optional HTTP microservice only. |
| **Desktop GUI** | None | Deliberately headless; writes `.png` previews, `.svg` drawings, and `.glb`/`.step`/`.blend` files for external viewers. |
| **IDE** | Full | Stdio `sculta-mcp` connects to Claude Code, Cursor, Codex, and ACP/MCP hosts; ships `skills/sculta/SKILL.md` and `AGENTS.md`. |
| **Web** | Full | Zero-dependency `sculta-wasm` JS/TS package runs in browsers, Node.js, Cloudflare Workers, and edge runtimes (`lib/edge.mjs`, `lib/workerd.mjs`). |
| **Mobile** | None | No native iOS or Android app. |
| **Tablet** | None | No native iPadOS or Android tablet app. |
| **TV** | None | No TV surface. |

### Hidden Flags, Environment Variables, and Wrappers

* **MCP path confinement:** `--root <DIR>` (repeatable) or `SCULTA_MCP_ROOT=<DIR[:DIR]>` confines `eval.out`, `export.path`, `export.paths`, `load()`, and `import()` inside `sculta-mcp`, `sculta-cad --mcp`, and `sculta-print --mcp` (exits `2` on blank or missing folders).
* **CLI filesystem sandbox:** `sculta eval` accepts `--no-fs` and `--fs-root <DIR>` to block or confine file access on untrusted scripts.
* **Session journaling:** `--log <PATH>` or `SCULTA_MCP_LOG=<PATH>` records MCP calls relative to the launch directory.
* **Dialect and strictness controls:** `--dialect pipe|compact`, `--strict` / `--no-strict` (default strict; exit code `3` on invariant failure), `--critique`, `--profile general|mechanical|print`, `--pivot origin|center|base`, `--smooth <deg>`, `--unit m|cm|mm|um|in|ft`, and `--scene`.
* **Local-model grammar and packaging:** Ships `grammar/sculta_pipe.gbnf` for constrained decoding, a `FROM scratch` (`~15 MB` static musl) `Dockerfile` for `sculta-server`, `npx -y sculta-3d`, and Homebrew Core formula `sculta` (requires `node`).

---

## Core Concepts and Technical Mechanisms

Sculta compiles a compact, semantic 3D pipe language into checked `f64` polyhedral geometry through a single pure-Rust core shared across native CLI, stdio MCP, WASM, and HTTP runtimes.

* **10-crate split workspace:** Default members hold `sculta-core`, `sculta-lang`, `sculta-cli`, and `sculta-mcp`; opt-in members hold `sculta-wasm`, `sculta-server`, `sculta-print`, `sculta-cad`, `sculta-sheet`, and `sculta-fem`.
* **Double-precision polyhedral kernel (`sculta-core`):** Stores `f64` `PolyMesh` geometry, BVH4 SIMD-friendly tolerance-guided CSG booleans with coplanar tie-breaking, subdivision, bevel, shell, deform, curve, UV, and remesh modifiers.
* **Semantic selectors:** Replaces fragile numeric vertex/face IDs with readable labels (`top_rim`, `vertical`, `bottom_rim`, `sides`) suited to LLM patch edits.
* **Watertight invariant checks (`MeshInvariants`):** Validates manifoldness (`NM=0`), watertightness (`WT=ok`), finite coordinates, and non-degenerate volume on every strict run.
* **Dual modeling dialects (`sculta-lang`):** Implements `Sculta-Pipe` (`pipe`) and line-oriented `Sculta-DSL` (`compact`) plus compiled topic specs and `grammar/sculta_pipe.gbnf`.
* **Transactional scene state (`tx`):** Uses O(1) `Arc<PolyMesh>` snapshots for `checkpoint`, `rollback`, `undo`, and `reset`; automatically rolls back failed booleans or strict violations while preserving scalar variables and `Scene.unit`.
* **Zero-GPU software renderer (`sculta-core/src/render.rs`):** Implements Cook-Torrance GGX specular PBR, procedural softbox reflections, ground contact shadows, and ACES filmic tone mapping within a `192`-byte `TriShade` cache budget.
* **Technical drawings and lint (`draw`, `lint`):** Emits 3-view dimensioned orthographic SVG blueprints and runs deterministic Layer A craftsmanship checks plus pairwise assembly contact graphs.
* **4-tool stdio MCP server (`sculta-mcp`):** Speaks JSON-RPC 2.0 (`"2024-11-05"`, `16 MiB` frame cap) with `eval`, `inspect`, `tx`, and `export`, strict schema type checking, and symlink/dot-dot resolution under `--root`.
* **20-format I/O pipeline:** Supports `.glb`, `.gltf`, `.3mf`, `.stl`, `.obj`, `.step`, `.dxf`, `.svg`, `.usda`, `.usdz`, `.ply`, `.off`, `.amf`, `.dae`, `.vox`, `.x3d`, and `.wrl`; `.step` import requires source-built `sculta-cad`, while `.blend` I/O and `.fbx` export invoke external Blender.

```mermaid
flowchart LR
  Agent["srx-agent / MCP Host"] --> Gate["Cedar Policy + --root Confinement"]
  Gate --> MCP["sculta-mcp (eval / inspect / tx / export)"]
  CLI["sculta CLI / npx sculta-3d"] --> Lang["sculta-lang (Pipe / DSL / GBNF)"]
  MCP --> Lang
  Lang --> Core["sculta-core (f64 PolyMesh + BVH4 CSG)"]
  Core --> Check["MeshInvariants + Layer A lint"]
  Core --> Render["Zero-GPU PBR PNG / Orthographic SVG"]
  Core --> Export["GLB / STEP / 3MF / STL / OBJ / Blend"]
```

---

## Release Notes and Feature Evolution

* **`v0.6.0` (`2026-12-28`):** Relicensed Sculta to `MIT` from `GPL-3.0-or-later`; non-consenting contributions from issue `#362` were rewritten. Releases `v0.5.1` and earlier remain `GPL-3.0-or-later`.
* **`v0.5.1` (`2026-12-25`):** Added Cook-Torrance GGX studio PBR preview rendering, softbox environment reflections, ACES filmic tone mapping, and ground contact shadows inside `sculta-core/src/render.rs`.
* **`v0.5.0` (`2026-12-24`):** Landed 46 native optimization passes across `sculta-lang`, BVH4 booleans, STEP/GLB exporters, and SIMD rasterization without altering deterministic output parity.
* **`v0.4.8` (`2026-12-24`):** Added sandboxed `heightfield()`, `load_csv()`, `load_json()`, helical/internal/bevel/worm gear generators, `hull()`, `merge()`, `ellipsoid()`, `capsule()`, and `nurbs_surface()`.
* **`v0.4.7` (`2026-12-14`):** Completed rename from `forma-3d` to `sculta-3d` and published native CLI and MCP downloads for Linux, macOS, and Windows.
* **`v0.4.3` (`2026-12-03`):** Tagged under prior project name `Forma v0.4.3`.
* **`v0.4.2` (`2026-12-03`):** Switched license to `GPL-3.0-or-later` (later superseded at `v0.6.0`).

---

## Application Settings, Keybindings, and Configuration Schema

| Control / Flag / Env | Scope | Default / Behavior | Sharbh Mapping |
| :--- | :--- | :--- | :--- |
| `--root` / `SCULTA_MCP_ROOT` | MCP confinement | Unrestricted if omitted; exits `2` on invalid root | Mandatory worktree root |
| `--no-fs` / `--fs-root` | CLI sandbox | Disables or scopes script file I/O in `eval` | Fail-closed sandbox flag |
| `--log` / `SCULTA_MCP_LOG` | MCP journal | Disabled unless specified | Capture in `srx-verify` |
| `--strict` / `--no-strict` | Validation | Strict enabled; exit code `3` on defect | Keep strict enabled |
| `--profile` | Craft lint | `general`, `mechanical`, or `print` | Task profile preset |
| `--unit` / `-u` | Scene scale | `m` (`m`, `cm`, `mm`, `um`, `in`, `ft`) | Explicit CAD unit |
| `--dialect` / `-d` | Language | `pipe` (`Sculta-Pipe`) or `compact` (`Sculta-DSL`) | Keep `pipe` default |
| `sculta-server` timeouts | HTTP worker | `15 s` read/write timeout; `503` when busy; `500` on panic | Local-only loopback |

* **Fail-closed requirement:** Always launch `sculta-mcp`, `sculta-cad --mcp`, and `sculta-print --mcp` with explicit `--root <worktree>` because omitting it leaves file access unrestricted.

---

## Developer Workflow Analysis

1. **Pin license-clean version:** Verify binary or npm version is `>= 0.6.0` (`MIT`) and attach `sculta-mcp --root <worktree>` through `srx-policy`.
2. **Draft parametric part:** Write short `Sculta-Pipe` code in `eval` with `out: ["part.glb", "part.png"]` so geometry build, strict check, and inline preview finish in one turn.
3. **Inspect and lint:** Call `inspect(part=..., lint=true)` to measure wall thickness, bores, clearances, and pairwise assembly contacts.
4. **Checkpoint and iterate:** Use `tx(action="checkpoint")` and `rollback` around risky boolean cuts to recover without replaying full history.
5. **Export and version:** Emit `.glb`, `.step`, `.3mf`, or `.svg` blueprints and commit human-readable `.sculta` text scripts inside `srx-vcs`.

---

## Empirical Metrics and Benchmarks

* **Repository snapshot (`2027-01-02`):** `44,230` GitHub stars, `3,418` forks, `304` open issues, latest release `v0.6.0`, license `MIT`.
* **Homebrew Core adoption (`2027-01-02`):** `53` installs (`30d` / `90d` / `365d`), `0` build errors.
* **Paired LLM benchmark (`docs/BENCHMARKS.md`, 67 trials):** `95.5%` Pass@3 (`67.2%` Pass@1) vs `79.1%` (`55.2%` Pass@1) for Blender `bpy`, `3.49x` cost reduction, and `0.944` vs `0.768` mean IoU.
* **12-task suite (4 model families, 144 trials):** `97.9%` Pass@3, `115` vs `644` median `o200k` code tokens (`5.60x` shorter), `61.2 ms` total build + `.glb` for 12 canonical meshes vs `~15,600 ms` Blender, and `11,000` fuzz ops in `2.46 s` (`0` panics).
* **100-scene stress matrix:** `100/100` Native = WASM = `trimesh` parity, median MCP turns cut from `6.0` to `1.0`, `512x512` 4-view render at `2.81 ms`, `1024px` quad preview at `4.905 ms`, native programs under `9 MB`, WASM `~3 MB`, and musl container `~15 MB`.
* **Unmeasured metrics:** Linux-native RSS and Sharbh-hosted end-to-end stdio MCP latency remain `Unmeasured`.

---

## Security Posture, CVEs, and User Pain Points

* **Published advisories:** `0` GitHub Security Advisories published as of `2027-01-02`.
* **Spoofed site warning (`README.md`):** Upstream explicitly warns users against downloading from unofficial mirrors such as `sculta.cc`; download only from GitHub Releases or npm `sculta-3d`.
* **Default unconfined MCP access:** Omitting `--root` or `SCULTA_MCP_ROOT` leaves `eval.out`, `export`, and `load()`/`import()` unrestricted on the host filesystem.
* **Historical GPL boundary (`v0.4.2`–`v0.5.1`):** Older pinned versions remain `GPL-3.0-or-later`; Sharbh must enforce `>= 0.6.0` for `MIT` compliance.
* **Verified open issues (`2027-01-02`):** `#1017` (`eval --out` rejects `.pdf` and single-part `.svg` despite listing `.pdf`), `#1012` (`.3mf` drops `mat()` colors), `#1010` (MCP tool schema measures `1,297` tokens vs `<800` claimed in docs), `#1007` (MCP `eval` ~70x slower than `eval --critique` on nested parts), and `#1011` (external site still displays stale `v0.5.1` / `GPL-3.0-or-later` metadata).
* **Closed PR governance (`CONTRIBUTING.md`):** External pull requests are disabled; maintainers author all changes directly.

---

## Architectural Trade-offs and Limitations

* **Polyhedral vs analytic B-rep:** Double-precision polyhedral CSG runs fast and deterministically with zero GPU, yet complex NURBS/fillet CAD workflows still favor OpenCASCADE-grade kernels.
* **Optional heavy bridges:** Reading `.step` requires building `sculta-cad` from source; `.blend` I/O and `.fbx` export depend on local Blender.
* **Token-budget drift:** Issue `#1010` shows documentation can lag actual MCP schema token count (`1,297` vs `<800`).
* **Single-org PR lockout:** Closed pull requests speed maintainer iteration yet slow community security or format fixes.

---

## SWOT Analysis

| Quadrant | Evidence-Backed Assessment |
| :--- | :--- |
| **Strengths** | Compact pure-Rust core (`<9 MB` native, `~3 MB` WASM); `MIT` license from `v0.6.0`; zero-GPU PBR preview + orthographic SVG blueprints; transactional `tx` rollback; strong LLM benchmark lead over Blender `bpy`. |
| **Weaknesses** | Unrestricted MCP filesystem access unless `--root` is set; historical `GPL-3.0-or-later` releases (`<= v0.5.1`); open format/perf bugs (`#1007`, `#1012`, `#1017`); closed PRs; external Blender required for `.blend`/`.fbx`. |
| **Opportunities** | Wire `sculta-mcp >= 0.6.0` as an optional `Interop` server for hardware, robotics, and 3D-printing Sharbh workspaces with mandatory `--root <worktree>` and `Cedar` gates (`FF-GAM-002`). |
| **Threats** | Supply-chain spoofing (`sculta.cc`); older `GPL` pins leaking into enterprise builds; license drift or abrupt maintainer changes under closed PR governance. |

### Strategic Takeaways

* **SO:** Offer one-line optional stdio `MCP` attachment to `sculta-mcp >= 0.6.0` with `.sculta` text diffs tracked in `srx-vcs`.
* **WO:** Always pass `--root <worktree>` and `--no-fs` flags from Sharbh policy wrappers so defaults remain fail-closed.
* **ST:** Pin official GitHub Releases or npm provenance attestations and reject `sculta.cc` mirrors plus versions below `0.6.0`.
* **WT:** Keep `sculta` strictly out-of-process (`Interop`) inside Sharbh's `Apache-2.0` workspace to avoid coupling to external Blender or closed-PR release cadence.

---

## Competitive Positioning and TCO

| Dimension | `Sculta` (`v0.6.0`) | `Headless Blender (bpy)` | `OpenSCAD / OpenCASCADE` | Sharbh Target |
| :--- | :--- | :--- | :--- | :--- |
| **Pricing / License** | Free, `MIT` (`>= v0.6.0`) | Free, `GPL-2.0+` | `GPL-2.0` / `LGPL-2.1` | `Apache-2.0` core (`$0`) |
| **Footprint** | `<9 MB` native / `~3 MB` WASM | Hundreds of MB + Python | Medium–large C++ stack | `<50 MiB` idle `srxd` |
| **Offline / Air-Gap** | Full local / WASM | Full local | Full local | Local-first |
| **Agent Ergonomics** | 4-tool MCP + semantic selectors + PNG | Verbose Python `bpy` API | CLI script rendering | `Cedar`-gated MCP `Interop` |
| **Governance** | Closed PRs; single org | Blender Foundation | Community OSS | DCO + `Apache-2.0` |

---

## Jobs-to-be-Done, Personas, and Switching Costs

| Persona | Primary Job (JTBD) | Current Friction | Switching Cost / Lock-In | Sharbh Wedge |
| :--- | :--- | :--- | :--- | :--- |
| **Hardware / CAD Engineer** | Generate printable or STEP parts fast with blueprints. | Blender `bpy` scripts fail silently or weigh gigabytes. | Low; exports `.step`, `.3mf`, `.stl`, `.svg`. | Text `.sculta` diffs in `srx-vcs` + strict checks. |
| **Game / 3D Asset Developer** | Iterate low-poly/parametric meshes with previews. | Launching full DCC GUIs slows agent loops. | Low; standard `.glb`/`.gltf`/`.usdz`. | Inline PNG previews + `tx` rollback inside ADE. |
| **Agentic Platform Engineer** | Run sandboxed 3D modeling inside edge or CI workers. | Headless GPU drivers inflate container cost. | Zero; `sculta-wasm` runs on CPU/edge. | Fail-closed `--root` + `Cedar` policy wrapper. |

---

## STRIDE Threat Model

| Category | Threat Scenario | Current Mitigation | Residual Gap |
| :--- | :--- | :--- | :--- |
| **Spoofing** | User downloads trojanized binary from `sculta.cc`. | `.sha256` checksums and npm `--provenance`. | Enforce provenance check in Sharbh installer. |
| **Tampering** | Path traversal via `..` or symlink escapes project dir. | Symlink resolution under `--root` / `SCULTA_MCP_ROOT`. | Unrestricted if caller omits `--root`. |
| **Repudiation** | Disputed geometry export or script overwrite. | Opt-in JSONL `--log` / `SCULTA_MCP_LOG`. | Wrap outputs in `srx-verify` signed envelopes. |
| **Information Disclosure** | `load_csv()`/`load_json()` reads host secrets. | `--no-fs`, `--fs-root`, and `--root`. | Default CLI/MCP runs stay unconfined without flags. |
| **Denial of Service** | Deep nested CSG stalls MCP (`#1007`). | `16 MiB` frame cap; `15 s` HTTP timeout on `sculta-server`. | Enforce outer `srx-verify` timeout and memory cap. |
| **Elevation of Privilege** | Untrusted `.blend` or Blender bridge triggers script exec. | `.blend` isolated behind optional external Blender. | Deny `.blend` bridge inside `AirgapLocal` unless approved. |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Unconfined MCP omits `--root`** | Critical | High | Host file read/write | `srx-policy` launch check | Refuse launch without `--root <worktree>`. |
| **Pinned version `< 0.6.0` (`GPL-3.0`)** | High | Medium | Copyleft license violation | SPDX / version gate | Enforce `>= 0.6.0` pin in `Interop` template. |
| **Unofficial mirror (`sculta.cc`) used** | Critical | Low | Malware execution | Checksum / npm provenance | Reject non-official download origins. |
| **Nested CSG stalls MCP (`#1007`)** | Medium | Medium | Agent timeout | Outer `srx-verify` watchdog | Run `eval --critique` or kill worker cleanly. |
| **`.3mf`/`.pdf` export mismatch (`#1012`, `#1017`)** | Low | High | Missing colors or failed file | Strict output check | Export `.glb`/`.svg` until upstream patches land. |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | AI agent builders, indie game developers, robotics teams, and CAD engineers generating checked `.glb`, `.step`, `.3mf`, and `.svg` artifacts without Blender or GPUs. |
| **Positioning & Messaging** | Ultra-compact pure-Rust 3D modeling engine built for language models, replacing heavyweight headless Blender with checked pipe scripts and inline previews. |
| **Distribution & Acquisition Channels** | GitHub Releases (`44,230` stars), zero-install npm WASM (`sculta-3d`), Homebrew Core (`sculta`), `SKILL.md` agent skill, and `~15 MB` Docker image. |
| **Pricing, Packaging & Monetization** | Free open-source `MIT` core (`>= v0.6.0`, `$0`); zero commercial tier disclosed inside the repository. |
| **Sales Motion & Adoption Loop** | Zero-install `npx -y sculta-3d` onboarding feeds straight into `sculta-mcp` integration for Claude Code, Cursor, and Codex. |
| **Ecosystem, Partnerships & Moats** | Sister tools (`Clipen`, `Hullyeah`, `BoneDry`, `Jolteon`, `Planner`), 20-format I/O, GBNF grammar for local LLMs, and strong published `bpy` benchmark comparisons. |
| **Retention, Expansion & Risks** | Rapid release cadence builds adoption, yet closed PRs, open format/perf bugs (`#1007`, `#1012`, `#1017`), spoofed sites (`sculta.cc`), and historical `GPL` confusion raise enterprise friction. |

### Sharbh Counter-GTM Playbook

* **Safe optional attachment:** Connect `sculta-mcp >= 0.6.0` out of process over stdio `MCP` with mandatory `--root <worktree>`, `Cedar` policies, and provenance verification (`FF-GAM-002`, `ADR-0001`, `ADR-0006`).
* **Unified artifact lifecycle:** Track `.sculta` text scripts, inline `.png` renders, and `.glb`/`.step` outputs inside `srx-vcs` diffs and `srx-verify` envelopes (`ADR-0004`, `ADR-0007`).
* **Strict boundary posture:** Keep Node.js, Blender bridges, and historical `GPL` versions outside Sharbh's `Apache-2.0` pure-Rust core (`ADR-0005`).

---

## How Sharbh Surpasses or Uses This

### What Makes It Effective Today

* Replaces multi-gigabyte headless Blender pipelines with a `<9 MB` pure-Rust binary (and `~3 MB` WASM module) delivering deterministic `f64` polyhedral CSG, watertight checks, and zero-GPU PBR renders.
* Exposes a concise 4-tool stdio `MCP` contract (`eval`, `inspect`, `tx`, `export`) with O(1) rollback, semantic edge selectors, and GBNF grammar support.

### How Sharbh Outperforms or Uses It

* **Optional out-of-process `Interop`:** Attaches `sculta-mcp >= 0.6.0` (`MIT`) over stdio `MCP` without linking `sculta` crates into `srxd` or bundling Node.js inside Sharbh's `Apache-2.0` core (`ADR-0001`, `ADR-0006`, `FF-GAM-002`).
* **Fail-closed confinement:** Forces `--root <worktree>` (or `--no-fs` on CLI), `Cedar` mutation rules in `srx-policy`, outer timeouts in `srx-verify`, and `srx-sandbox` isolation (`ADR-0004`, `ADR-0005`, `ADR-0007`).
* **Provenance and VCS receipts:** Verifies GitHub/npm provenance against `sculta.cc` spoofing and records `.sculta` scripts, previews, and exports in `srx-vcs` and `srx-agent` envelopes.

### Structural Weaknesses Sharbh Refuses to Inherit

* No unconfined default filesystem access when callers forget `--root` or `--fs-root`.
* No dependency on versions below `v0.6.0` (`GPL-3.0-or-later`).
* No silent fallback to unverified third-party mirrors such as `sculta.cc`.
* No hidden external Blender execution inside air-gapped or policy-restricted workspaces.

---

## Primary Sources

* [wrong-nebula/sculta GitHub repository](https://github.com/wrong-nebula/sculta)
* [Sculta Architecture Reference](https://github.com/wrong-nebula/sculta/blob/main/docs/explanation/architecture.md)
* [Sculta CLI Reference](https://github.com/wrong-nebula/sculta/blob/main/docs/reference/cli.md)
* [Sculta MCP, JS, and HTTP API Reference](https://github.com/wrong-nebula/sculta/blob/main/docs/reference/apis.md)
* [Sculta Benchmarks](https://github.com/wrong-nebula/sculta/blob/main/docs/BENCHMARKS.md)
* [Sculta SECURITY.md](https://github.com/wrong-nebula/sculta/blob/main/SECURITY.md)
* [Homebrew Core sculta formula](https://formulae.brew.sh/formula/sculta)

---

## Cross-References

* [ADE Landscape Matrix](../../design/landscape.md) (Section 11)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
* [Godot MCP Dossier](../godot-mcp/README.md)
* [Unity MCP Dossier](../unity-mcp/README.md)
* [Bevy BRP Dossier](../bevy-brp/README.md)
