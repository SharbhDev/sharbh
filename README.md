<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./brand/assets/lockup-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./brand/assets/lockup-light.svg" />
    <img src="./brand/assets/lockup-dark.svg" width="460" alt="Sharbh horizontal wordmark lockup: geometric Trishula crest with SHARBH wordmark" />
  </picture>
</p>

<!-- srx:sync:start:narrative_hero -->
<p align="center">
  <strong>Run agents locally. Keep secrets contained.</strong><br />
  Pronounced <strong><code>SHAHRB</code></strong> (<code>/ʃɑːrb/</code>). One immutable pure-Rust kernel governs six native surfaces, eight lazy worker domains, and fail-closed Cedar policies.<br />
  Zero Docker · Zero leaked secrets · Zero telemetry by default.
</p>
<!-- srx:sync:end:narrative_hero -->

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-0F766E?style=flat-square" alt="License: Apache-2.0" /></a>
  <a href="./Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition_2024_%C2%B7_1.92.0+-0F1115?style=flat-square&logo=rust&logoColor=white" alt="Rust Edition 2024, MSRV 1.92.0+" /></a>
  <a href="./specs/README.md"><img src="https://img.shields.io/badge/Workspace-44_Crates_%C2%B7_6_Surfaces-1E293B?style=flat-square" alt="44 crates across 6 native surfaces" /></a>
  <a href="https://github.com/SharbhDev/sharbh/actions/workflows/ci.yml"><img src="https://github.com/SharbhDev/sharbh/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/SharbhDev/sharbh/actions/workflows/docs.yml"><img src="https://github.com/SharbhDev/sharbh/actions/workflows/docs.yml/badge.svg" alt="Docs check status" /></a>
</p>

<p align="center">
  <a href="https://sharbh.dev/"><strong>Website</strong></a> &nbsp;·&nbsp;
  <a href="https://sharbh.dev/contain/"><strong>Attack vs. Contain</strong></a> &nbsp;·&nbsp;
  <a href="https://sharbh.dev/learn/studio/">Developer Proof Studio</a> &nbsp;·&nbsp;
  <a href="https://sharbh.dev/contain/replay/">Receipt Verifier</a> &nbsp;·&nbsp;
  <a href="#see-it-in-action">Preview</a> &nbsp;·&nbsp;
  <a href="#problem-statement">Problem</a> &nbsp;·&nbsp;
  <a href="#six-native-surfaces">Surfaces</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#security-model">Security</a> &nbsp;·&nbsp;
  <a href="#verify-locally">Verify Locally</a> &nbsp;·&nbsp;
  <a href="#roadmap">Roadmap</a>
</p>

## `0.0.1` Trust Strip

| Status Tier | What Exists Today (`VERSION 0.0.1`) | Proof Time &amp; Command |
| :--- | :--- | :--- |
| **`Docs & Specs Today`** | Architecture specs, `15` core principles, `31` ADRs, clean-room tool dossiers, and static `0 B JS` proof receipts on [sharbh.dev/contain/](https://sharbh.dev/contain/). | `< 60 s` in any browser (zero install, zero JS). |
| **`Source-Build Experimental (0.0.1)`** | `44` workspace crates compiling from source (`srx scan`, `srx init`, `srx wrap`, `srx demo --json`). Cedar Gate Tier-3 caveat: macOS Seatbelt reports `BestEffort`. | Minutes from local clone (Rust `1.92.0+`): `cargo run -p srx -- demo --json` |
| **`Target v0.1.0+`** | Signed multi-OS installers (`Checkpoint 0C`), `T3 Code` parity (`Checkpoint 0J`), and `app.*`/`hub.*`/`market.*` origins (not live at `0.0.1`). | Tracked in [design/roadmap.md](./design/roadmap.md). |
| **`License & Privacy`** | Clean-room `Apache-2.0`, zero CLA (DCO `Signed-off-by:`), zero cookies, zero third-party telemetry. Pilot inquiries: `pilots@sharbh.dev`. | [LICENSE](./LICENSE) · [SECURITY.md](./SECURITY.md) |

## Start Here (5 Minutes)

| Goal | First Step | Guide |
| :--- | :--- | :--- |
| **Run it in 5 minutes** | `cargo run -p srx -- demo --json` (offline, zero Docker, zero SSH keys) | [learn/quickstart.md](./learn/quickstart.md) |
| **Submit your first PR** | Fork on GitHub, run `cargo xtask install-hooks`, commit with `git commit -s` | [CONTRIBUTING.md](./CONTRIBUTING.md) |
| **Work with an AI agent** | Run `/start <slug>` in Claude Code, Codex, Cursor, Gemini CLI, OpenCode, or Antigravity | [.agents/doors/start.md](./.agents/doors/start.md) |
| **Explore all tracks** | Browse role handbooks, plain-English terms, and sibling Trika portals | [learn/README.md](./learn/README.md) · [sharbh.dev/learn/](https://sharbh.dev/learn/) |

> **In one line:** One local-first pure-Rust runtime to run, isolate, and verify code agents across six native surfaces with zero Docker and zero leaked secrets.

**Sharbh** replaces heavy Electron shells and permissive agent wrappers with one resident Rust daemon (`srxd`), typed IPC, and fail-closed defaults. Zero accounts, zero cloud lock-in, zero bundled copyleft code.

* **44 pure-Rust crates across 6 surfaces:** Desktop (`gpui`), Terminal (`ratatui`), Mobile & Tablet (`libsrx_mobile`), CLI & Daemon (`srx` / `srxd`), thin Web (`wasm32`), and read-only TV Kiosk.
* **Fail-closed Cedar firewall and scoped credential proxy:** Child processes receive zero raw API keys or SSH sockets; `ScopedReverseProxy` injects tokens only on pinned routes.
* **Independent verification and instant rollback:** Hidden holdout tests (`srx-oracle`), three check lanes (`srx-verify` with `cvc5`), and per-turn `CAS` snapshots power `/undo`.

<!-- srx:sync:start:readme_status -->
> [!NOTE]
> **Release status (`VERSION 0.0.1`):** This repository holds architecture specs, 15 core principles, 32 accepted ADRs, and a release roadmap. **Available today:** the [Cross-ADE feature matrix](./features/matrix.md), the [909-tool audit](./dossiers/README.md), [399 papers](./research/README.md), and [10 crate specs](./specs/README.md). **Next milestone (`v0.1.0`):** a 3-OS Desktop, TUI, Mobile/Relay, Verify/Index, and full pure-Rust RSCode IDE ADE (`38` crates; `9` CLI binaries, `16` desktop binaries, `srx-mobile`, and `srx-relay`).
<!-- srx:sync:end:readme_status -->

---

## See It in Action

<p align="center">
  <img src="./brand/assets/demo.gif" alt="Animated Sharbh demo showing live workspace validation (VERSION 0.0.1) and planned v0.1.0 srx doctor, Cedar firewall, srx-oracle holdout checks, and /context rollback workflow" width="100%" />
</p>
<p align="center"><sub>Live workspace verification (<code>VERSION 0.0.1</code>) and planned <code>v0.1.0</code> runtime workflow</sub></p>

Inspect sandbox status with `srx doctor`, check hidden holdouts with `srx-oracle`, verify policy rules with `srx-verify`, and inspect exact prompt tokens with `/context`:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./brand/assets/terminal-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./brand/assets/terminal-light.svg" />
    <img alt="Sharbh v0.1.0 terminal workflow preview showing srx doctor, srx-verify, srx-oracle, and /context" src="./brand/assets/terminal-dark.svg" width="100%" />
  </picture>
</p>

<p align="center"><sub>Planned <code>v0.1.0</code> workflow preview — active scaffold (<code>VERSION 0.0.1</code>). Local <code>srx-web</code> SSR forms ship in <code>v0.1.0</code> (<code>0I</code>); public <code>app.sharbh.dev</code> blind-relay web access is <code>v0.3.0</code> staged (Access-Gated).</sub></p>

---

## Problem Statement

Current code-agent environments introduce five structural failures for local developers and security-sensitive teams:

1. **Heavy Electron shells:** Chromium and Node runtimes consume `741–2,397 MiB` of idle RAM across multiple processes before a user opens a workspace.
2. **Large idle prompt overhead:** Tools send `19.5K–120K+` background tokens on every turn and lose exact audit trails after lossy compaction.
3. **Secret leakage to child processes:** Raw API keys and SSH sockets sit inside untrusted agent environments with no scoped host proxy.
4. **Unverified agent edits:** Agents read test files, ignore failures, and overwrite workspaces without hidden holdout checks, policy proofs, or instant rollback.
5. **External runtime lock-in:** Many tools require Docker, cloud accounts, or proprietary relays before a first local run.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./brand/assets/budgets-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./brand/assets/budgets-light.svg" />
    <img alt="Sharbh resource and prompt budgets bar chart comparing CI exit budgets against common baselines" src="./brand/assets/budgets-dark.svg" width="100%" />
  </picture>
</p>

All Sharbh figures below are **CI exit budgets**, not released measurements:

| Dimension | Common Code-Agent Tools | Sharbh Target | Release |
| :--- | :--- | :--- | :--- |
| **Idle memory** | `741–2,397 MiB` RAM (Electron shells) | `<50 MB` `srxd`, `<15 MB` `srx-pty`, `<30 MB` `srx-tui` | `v0.1.0` |
| **Desktop memory** | Multi-process Chromium and Node runtimes | `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS` at `1440p`) | `v0.1.0` |
| **Prompt overhead** | `19.5K–120K+` idle tokens per turn | `<1k`-token base prompt and hash-backed log spans (`CAS`) | `v0.1.0` |
| **Secret safety** | API keys and SSH sockets in child env | Zero keys in child env; host proxy injects scoped tokens | `v0.1.0` |
| **Edit rollback** | Manual `git checkout` or lost history | Per-turn `CAS` snapshots and `/undo` rollback | `v0.1.0` |
| **Checks and proofs** | Agents read tests or ignore failures | Isolated hidden holdouts (`srx-oracle`) and 3 check lanes | `v0.1.0` |

---

## Six Native Surfaces

Every surface connects to the same resident `srxd` kernel over authenticated IPC or encrypted relay.

| Surface | Stack | Release | Role |
| :--- | :--- | :--- | :--- |
| **Desktop** | `gpui` (Metal, Vulkan, DirectX) | `v0.1.0` | Multi-pane editor, diff review, terminal, and agent workspace. |
| **Terminal** | `ratatui` over `srx-pty` | `v0.1.0` | Low-RSS client for local shells, tmux replacement, and SSH hosts. |
| **Mobile & Tablet** | `libsrx_mobile` + `srx-relay` | `v0.1.0` | Encrypted iOS and Android companion approvals and session handoff. |
| **CLI & Daemon** | `srx` + `srxd` | `v0.1.0` | Scriptable automation, policy checks, audit export, and headless CI. |
| **Web** | `wasm32` DOM + Canvas2D PTY | `v0.1.0` / `v0.3.0` | `srx-web` zero-JS SSR + operator plugin forms in `v0.1.0` (`0I`); public `app.sharbh.dev` blind-relay access in `v0.3.0` (`<= 2.0 MiB` gzip core, Access-Gated). |
| **TV Kiosk** | `srx-kit::tv` (10-foot read-only UI) | `v0.3.0` | D-pad wallboard (`<= 2 Hz` redraw) with phone step-up approvals. |

<details>
<summary><strong>Planned <code>v0.1.0</code> CLI Preview and Core Capabilities</strong></summary>

**Design preview only — no packaged `v0.1.0` release exists yet (`VERSION 0.0.1`).** Target platforms for `v0.1.0` are macOS, Linux, Windows (ConPTY and Job Objects), iOS, and Android.

```bash
# Planned v0.1.0 workflow (no install package exists yet)
srx doctor                    # Check OS sandbox, Cedar rules, confined PTC, and audit chain
srx config show --defaults    # Show built-in fail-closed defaults and layers
srx surface --ui              # Resolve gpui desktop surface (or launch srx-ui)
srx surface --tui             # Resolve local TUI surface (or run srx on a TTY)
srx scan                      # Audit local AI key, MCP, dotenv, and sandbox exposure offline
srx init                      # Create tighten-only .srx/policy.cedar and .srx/config.toml baseline
srx wrap -- cargo test        # Run any command or agent with ambient secrets stripped
srx audit roi                 # Emit offline signed 3-bucket FinOps audit receipt
srx demo --live --card ./proof/card.png --report ./proof/report.html --share-url  # Live 4-layer proof + HTML report
srx demo --lab org-mdm        # Offline proof lab (org-mdm, optical, grammar, scrub, finops, or ptc)

# In-session commands (planned v0.1.0)
:setup                        # Select a local loopback, BYOK, or BYO CLI agent
/context                      # Inspect exact prompt tokens and tokens per second
/undo                         # Restore files from the last CAS turn checkpoint

srx-lint README.md            # Check prose against Simplified Technical English
```

Core `v0.1.0` scope and guardrails:

* **Worktrees, orchestration, and review:** Ships copy-on-write worktrees (`srx-vcs`), unified task DAG orchestration, hash-anchored diff comments, GitHub plus read-only Linear/Jira views, Markdown/Image/PDF-metadata previews, and code indexing (`srx-index`).
* **Independent verification:** Runs three check lanes (`srx-verify` with `cvc5` policy proofs) and isolated hidden holdout tests (`srx-oracle`) before `Ship` verdicts.
* **Autonomy caps:** Default startup stays at `Manual` or `PairXp` (`SupervisedWave` with gates); `DarkFactory` requires explicit opt-in.
* **Optional external CLI interop:** First-party `srx-agent` runs under native Cedar checks. Optional API-key CLIs run behind scoped proxy injection (`OsSandboxOnly`), and OAuth CLIs require explicit opt-in escrow. Full details live in [design/roadmap.md](./design/roadmap.md) and [specs/README.md](./specs/README.md).

</details>

<!-- srx:sync:start:readme_pitch -->
* **Presentation video, audio, and thesis deck (informational only):** Pre-revenue and pre-incorporation at `0.0.1`. Signed release [`pitch-v0.0.1-r5`](https://github.com/SharbhDev/sharbh/releases/tag/pitch-v0.0.1-r5) (`SHA256SUMS` digest `a2999564e6a4`) · Audio provenance: Kokoro-82M INT8 (Apache-2.0) local neural narration.

https://github.com/user-attachments/assets/2a4a2815-9c7b-4dc9-84e3-d514aa394561

<p align="center">
  <a href="https://sharbh.dev/assets/pitch/media/e6c770862c7c1d597bf72bff3560aee0c7462ed892a448ab8686f4f2d5f50e5d-sharbh-pitch.mp4"><strong>Watch 1080p Video (.mp4)</strong></a> &middot;
  <a href="https://sharbh.dev/assets/pitch/media/e0dff8329416279f8a1897751463cd28f692e37aa78b7cb9ad51c85080869ce1-sharbh-pitch.m4a">Listen Audio (.m4a)</a> &middot;
  <a href="https://sharbh.dev/assets/pitch/media/5b2476879917d1fc8ca918a0b954556b4528fdc51aea4d663723eb21867bcaa9-sharbh-pitch.opus">Listen Audio (.opus)</a> &middot;
  <a href="https://sharbh.dev/assets/pitch/media/a9dce047d506b00d11a0448f23cffbc004b9811a41da9e558de4e7d791436054-captions.vtt">Captions (.vtt)</a> &middot;
  <a href="https://github.com/SharbhDev/sharbh/releases/download/pitch-v0.0.1-r5/sharbh-pitch-0.0.1.pptx">PowerPoint (.pptx)</a> &middot;
  <a href="https://github.com/SharbhDev/sharbh/releases/download/pitch-v0.0.1-r5/sharbh-pitch-0.0.1.pdf">Tagged PDF (.pdf)</a> &middot;
  <a href="https://github.com/SharbhDev/sharbh/releases/download/pitch-v0.0.1-r5/SHA256SUMS">SHA256SUMS</a> &middot;
  <a href="https://github.com/SharbhDev/sharbh/releases/download/pitch-v0.0.1-r5/SHA256SUMS.sig">SHA256SUMS.sig</a> &middot;
  <a href="https://sharbh.dev/investors/">Interactive Web Deck</a>
</p>

<details>
<summary><strong>Preview all 10 slides (Register A SVGs)</strong></summary>

<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-01-light.svg" /><img alt="Slide 01 of 10" src="./pitch/assets/slide-01.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-02-light.svg" /><img alt="Slide 02 of 10" src="./pitch/assets/slide-02.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-03-light.svg" /><img alt="Slide 03 of 10" src="./pitch/assets/slide-03.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-04-light.svg" /><img alt="Slide 04 of 10" src="./pitch/assets/slide-04.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-05-light.svg" /><img alt="Slide 05 of 10" src="./pitch/assets/slide-05.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-06-light.svg" /><img alt="Slide 06 of 10" src="./pitch/assets/slide-06.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-07-light.svg" /><img alt="Slide 07 of 10" src="./pitch/assets/slide-07.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-08-light.svg" /><img alt="Slide 08 of 10" src="./pitch/assets/slide-08.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-09-light.svg" /><img alt="Slide 09 of 10" src="./pitch/assets/slide-09.svg" width="720" /></picture></p>
<p align="center"><picture><source media="(prefers-color-scheme: light)" srcset="./pitch/assets/slide-10-light.svg" /><img alt="Slide 10 of 10" src="./pitch/assets/slide-10.svg" width="720" /></picture></p>

</details>
<!-- srx:sync:end:readme_pitch -->

---

## Architecture

Three strictly isolated web origins pair with six native surfaces over one resident Rust daemon (`srxd`):

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./brand/assets/topology-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./brand/assets/topology-light.svg" />
    <img alt="Sharbh three-surface web and six-surface native topology diagram showing isolated origins, blind srx-relay, and local srxd daemon" src="./brand/assets/topology-dark.svg" width="100%" />
  </picture>
</p>

Terminal sessions (`srx-pty`) survive daemon restarts, and worker processes start only on demand:

```mermaid
flowchart TD
    subgraph Clients["Clients (Framed UDS / Named Pipe RPC)"]
        Cli["srx CLI, Ratatui TUI, gpui Desktop (v0.1.0)"]
        Mob["srx-mobile Phone, Tablet, TV + srx-relay (v0.1.0)"]
        Web["srx-web SSR (0I) / Relay (v0.3.0)"]
    end

    subgraph Kernel["Trusted Kernel (srxd, under 50 MB)"]
        Core["srx-kernel: DAG, Leases, Breakers"]
        Pol["srx-policy: Cedar Policy Gate"]
        Sup["srx-sandbox: Supervisor Facade"]
    end

    subgraph Helpers["Isolated OS Peers and Helpers"]
        Pty["srx-pty: Session Mux + ConPTY (v0.1.0)"]
        Proxy["srx-proxy and srx-jail (v0.1.0)"]
        Oracle["srx-oracle: Hidden Tests (v0.1.0)"]
    end

    subgraph Workers["Lazy Disposable Workers"]
        W1["v0.1.0: agent, llm, vcs, mcp, lint, relay, index, verify"]
        W2["v0.2.0: webview, bots, design, dream"]
        W3["v0.3-0.4: collab, voice, computer, wasm, cluster"]
    end

    Clients -->|"UDS + Peer Creds"| Kernel
    Kernel -->|"Reconnect Secret"| Pty
    Sup -->|"Spawns"| Proxy
    Kernel -->|"AuditorView Barrier"| Oracle
    Kernel -->|"Lease-Bound RPC"| Workers
    Proxy -->|"Scoped Credentials"| Ext["LLM APIs, MCP, Interop Tools"]
```

### Sharbh Trika and Two-Track Architecture

<!-- srx:sync:start:narrative_trinity -->
Sharbh (Track A) builds and ships in pure Rust with zero dependency on Track B research repositories (ADR-0009).

| Track / Wing | Repository | Role |
| :--- | :--- | :--- |
| **ACT-1 PRODUCT** (`sr / srx`) | [SharbhDev/sharbh](https://github.com/SharbhDev/sharbh) | Local-first pure-Rust runtime that isolates code agents with OS sandboxes, Cedar policies, and instant /undo rollback. |
| **SHARBH LABS · ACT-2 R&D** (`pn`) | [SharbhDev/prangri](https://github.com/SharbhDev/prangri) | Security-hardened Apache-2.0 Shulni (.sn) UI toolkit for 512 MiB boards, mobile, tablet, desktop, web, and TV with Safety Capsules. |
| **SHARBH LABS · ACT-2 R&D** (`sn / .sn`) | [SharbhDev/shulni](https://github.com/SharbhDev/shulni) | Independent systems language that compiles explicit effects to strict ISO C11 for constrained hardware. |
<!-- srx:sync:end:narrative_trinity -->

<details>
<summary><strong>Component Memory Budgets (16 GB Host Targets)</strong></summary>

A host **Resource Lease Broker** tracks CPU RSS, GPU VRAM, codec slots, and priority (`Interactive > Foreground > Batch`). It hooks Linux PSI and macOS `memorystatus`.

| Component | Target Budget | Milestone | Notes |
| :--- | :--- | :--- | :--- |
| `srxd` | `<50 MB` idle (`<150 ms` start) | `v0.1.0` | Never evicted; owns `srx-kernel.db` and `srx-audit.db`. |
| `srx-pty` | `<15 MB` base (`<50 ms` start) | `v0.1.0` | One mux per workspace group; survives restarts. |
| `srx-proxy`, `srx-jail` | `<15 MB` proxy per session | `v0.1.0` | Built outside `srxd` to keep `srxd` minimal. |
| `srx-agent`, `srx-llm` | `<40 MB` / `<25 MB` idle | `v0.1.0` | Native `CAS` compaction; local models lease VRAM. |
| `srx-ui`, `srx-tui` | `<= 180 MiB` PSS / `<30 MB` | `v0.1.0` | `gpui` desktop (`<= 250 MiB` `VmRSS`); SSH/CLI client. |
| `srx-relay`, `srx-mobile` | `<25 MB` (`0 MB` idle) / `<80–140 MB` | `v0.1.0` | Lazy `srx-relay bridge` + push; iOS/Android `libsrx_mobile.{a,so}`. |
| `srx-oracle`, `srx-verify`, `srx-index` | `<30 MB` / `<40 MB` / `<30 MB` | `v0.1.0` | Hidden holdouts; `VerifyLane 0/1/2` + `cvc5`; LRU LSP pool. |
| `srx-webview`, `srx-bots`, `srx-dream` | Lazy (`0 MB`) / `<30 MB` / Lazy | `v0.2.0` | Out-of-process browser/PDF (`srx-design`); self-hosted webhooks. |
| `srx-collab`, `srx-web` | `<40 MB` / `<= 2.0 MiB` gzip | `v0.3.0` / `0I` | `loro`, `iroh`, `BEP 52`; `srx-web` loopback SSR in `v0.1.0` (`0I`), public relay in `v0.3.0`. |
| `srx-voice`, `srx-computer` | `10–15 MB` VAD / Lazy (`0 MB`) | `v0.4.0` | `Parakeet` wakes on speech; pure-Rust 3-OS AX + emulator pane. |
| `srx-wasm`, `srx-cluster` | `<25 MB` / `<50 MB` idle | `v0.4.0` | AOT `WASI 0.3`; K8s crates stay walled inside `srx-cluster`. |

Full budget details live in [design/architecture.md](./design/architecture.md).

</details>

<!-- srx:sync:start:readme_adr_drawer -->
<details>
<summary><strong>Accepted Architecture Decisions (32 ADRs)</strong></summary>

Each external library sits behind a first-party Sharbh trait in [adr/README.md](./adr/README.md):

| ADR | Title | Scope |
| :--- | :--- | :--- |
| [ADR-0001](./adr/0001-ui.md) | GPU UI Framework | Desktop client (`srx-ui`), `AccessKit`, and multi-surface UI strategy |
| [ADR-0002](./adr/0002-crdt.md) | CRDT Engine | `ChangeId` provenance, single-writer per-peer COB refs, and `srx-collab` sync schema |
| [ADR-0003](./adr/0003-search.md) | Local Search Backend | `srx-index` storage and crash contract (`srx-index.db`) |
| [ADR-0004](./adr/0004-buffer.md) | Text Buffer Line | `srx-editor` text storage and offset conversions |
| [ADR-0005](./adr/0005-vt.md) | VT Parser Backend | `srx-pty` `VtBackend` trait and terminal escape parsing |
| [ADR-0006](./adr/0006-transport.md) | Agent Runtime and LLM Transport | `srx-agent` loop and `srx-llm` `LlmTransport` |
| [ADR-0007](./adr/0007-sandbox.md) | PTC and Extension Boundary | `v0.1.0` `0G` pure-Rust `srx-wasm`/`srx-wit` (`sharbh:core@1.0.0`), deferred `v0.4.0` `wasmtime >= 48.0.12` LTS AOT (`sharbh:core@2.0.0`), and `srx-policy` (`Cedar`, zero `OPA`/`Z3`). |
| [ADR-0008](./adr/0008-microvm.md) | Cross-Platform MicroVM Sandbox Interop | Optional out-of-process `Tier1MicroVm` `SandboxProvider` using `microsoft/nvx` (`MIT`, `Interop`) on Windows WHP and Linux KVM. |
| [ADR-0009](./adr/0009-shulini.md) | Two-Track Architecture (Track A Baseline and Track B Shulini) | Track A Rust baseline isolation and excluded Track B (`srx-sn`, `srx-sbc`, `Shulini`, `Pratyangira`) |
| [ADR-0010](./adr/0010-pqc.md) | Track A Post-Quantum Cryptography Trust Plane | Track A hybrid PQC TLS 1.3 (`X25519MLKEM768`), external non-LTO `srx-pqc-sys` archive, `srx-policy`/`srx-relay`/`srx-sandbox` trust-plane boundaries, and `G17.1`–`G17.7` |
| [ADR-0011](./adr/0011-inference.md) | Local-First Hybrid LLM Inference | Local-first hybrid LLM routing, `srxd`-owned supervision, 16 GiB `ResourceLeaseBroker`, gated Phase 2 `srx-llm-local`, and Phase 3 DSL rejection |
| [ADR-0012](./adr/0012-font.md) | First-Party Clean-Room Apache-2.0 Nerd Font Suite | Zero-dependency `crates/srx-font`, `Normal` and `Mono` `Apache-2.0` Nerd Font `.ttf` generation, pure-Rust `.ttf` patcher, and `U+E900..=U+E936` `PUA` allocation |
| [ADR-0013](./adr/0013-arcade.md) | Procedural 3D Developer Arcade (`srx-arcade`) | — |
| [ADR-0014](./adr/0014-platforms.md) | Dedicated Platforms, Signed Hub, and Aggregator Interop | `Sharbh Hub`, `Sharbh Gateway`, `Sharbh Catalog`, sibling-repo topology, `DSSE`/`TUF` manifest trust, `ZdrAssurance`, and Hugging Face / OpenCode Zen & Go `Interop` |
| [ADR-0015](./adr/0015-plugin.md) | Unified Plugin Ecosystem and Supply-Chain Boundary | Staged unified `Plugin` ecosystem (`v0.1.0` through `v0.4.0`), `plugin.toml` convergence over `srx-mcp::customizations`, `srx-policy::hub` `DSSE`/`TUF` reuse, non-rewindable trust tables (`KERNEL_SCHEMA_VERSION = 5`), `O(1)` `Cedar` templates, and `UiSlotTree`. |
| [ADR-0016](./adr/0016-blobs.md) | Content-Verified Blob and Torrent Distribution | Content-verified blob distribution (`srx-blob` inside `crates/srx-collab`), `iroh 1.7.0` + `iroh-blobs 0.105.0` default transport, `hub_download.rs` `BEP 52` WebSeed reuse, `.srx/blobs/<name>.toml` pointers, `librqbit 9.1.0` Phase 0 exclusion, and default-off `--features blob-bt` gate. |
| [ADR-0017](./adr/0017-airgap.md) | Zero-RF Air-Gap Operation and Offline Transfer Bundles | Zero-RF `AirgapLocal` verification (`srx doctor --airgap`), `.srx-depot/` offline transfer bundles (`srx-sys --features depot`), `G17.5` `id-MLDSA65-Ed25519-SHA512` detached signing, `StreamingSecretScrubber` + `AirgapExportReceipt`, `KERNEL_V6_USER_VERSION = 6` replay ledger, three-lane `0700` quarantine, and `Shulni`/`Prangri` Trinity boundaries. |
| [ADR-0018](./adr/0018-proximity.md) | Orthogonal BLE 5 Proximity Mesh | Default-off desktop GATT-only BLE 5 sync (`srx-proximity` inside `crates/srx-collab`), `ForegroundManual` session-TTL pairing, `WanFrame`/`x25519`/`SSHSIG` reuse, `bao-tree` `1–4 KiB` leaves, zero-GPL `zbus` Linux adapter, `deny.toml` bans, frozen `SRX_MOBILE_ABI_VERSION = 1`, and `Shulni`/`Prangri` Trinity boundaries. |
| [ADR-0019](./adr/0019-licensing.md) | Sole Apache-2.0 Licensing, DCO, and Sovereignty Boundary | Sole `Apache-2.0` licensing across all `SharbhDev` OSS repositories (`44` workspace crates + `14` excluded crates), `sn-base` `LLVM-exception`, DCO-only contributions, explicit `REUSE.toml`, `5`-submodule HTTPS allowlist, and provenance notes. |
| [ADR-0020](./adr/0020-commercial.md) | Commercial Boundary, Zero-Entitlement Open Core, and Act-2 Trinity Gating | Zero-entitlement `Apache-2.0` workspace boundary, one-way `SharbhDev/sharbh-enterprise` separation, Phase-1 headless seams (`AuditExporter`, `CMD_AUDIT_EXPORT`/`CMD_DIAG_BUNDLE`, `OrgMdm` ACLs, `V-INV-21` DSSE), Act-2 `Shulni`/`Prangri` proof-gate stop-loss, and `cargo xtask validate` enforcement. |
| [ADR-0021](./adr/0021-morph.md) | Adaptive Fidelity and Morphing UI Architecture | Canonical `F0`–`F4` adaptive fidelity profiles (`FF-213`–`FF-216`), uncapped display-native VRR pacing, dual `UiCore` and `UiEffects` resource leases, Three-Zone Optical Render Graph, `INV-SURF-02` `[surface]` lockdown, desktop/TUI/web Morph Sliders, and Stage-2 `Prangri` reuse. |
| [ADR-0022](./adr/0022-mesh.md) | Peer-to-Peer Compute and Inference Mesh | Default-off `srx-mesh` worker (`--features compute-mesh`), 3-ALPN mux (`iroh_blobs::ALPN`, `sharbh/mesh/1`, `sharbh/tensor/1`), `KERNEL_V7_USER_VERSION = 7` (`65` tables), decoupled `srxd` preemption, `Cedar` `inv-15a`–`inv-15f`, `DaemonRuntime::handshake` cap intersection, `0x0B00..=0x0B0F` RPCs, `FF-208`–`FF-212`, Phase 1.5 speculative decoding, and Phase 2 pipeline foundations. |
| [ADR-0023](./adr/0023-benchmarks.md) | Independent ADE Benchmark Boundary, Phase 0 Verification Tier, and Phased Rollout | Unmounted neutral benchmark repository (`<org>/<mark>`), sole `Apache-2.0` code and `CC-BY-4.0` data licenses, Phase 0 `EvidenceTier::DynamicTest` fix in `crates/srx-verify`, zero-stub CI in `.github/workflows/bench-interop.yml`, `Blocked_MissingPrereq` hooks in `crates/srx-xtask`, and zero-crypto `crates/srx-site`. |
| [ADR-0024](./adr/0024-fix.md) | Lean Unified /fix Workflow and Pure-Rust Issue/PR Pipeline | Canonical zero-dependency `srx-flow` issue and read-only PR pipeline, multi-repo `doors.rs` and `worktree.rs` parameterization, `.github/` pure-Rust script policy, aligned Issue Forms, four upgraded front-doors (`/fix`, `/triage`, `/review`, `/land`), and preservation of `ADR-0019` Decision #6. |
| [ADR-0025](./adr/0025-identity.md) | Sharbh Identity Core and Two-Vault Sync | Local `SrxId`, three-role key custody, causal DAG `IdLog`, `SRX-RK1-` Recovery Kit, two-vault `O(N)` `ChaCha20-Poly1305` sync, `srx-identity.db`, `Cedar` `inv-6`/`inv-16a`–`inv-16d`, `0x0D70..=0x0D78` RPCs, `srx id` CLI, `TvEnrollmentView`, and `FF-217`–`FF-222`. |
| [ADR-0026](./adr/0026-tdd.md) | Trinity TDD and Real-Surface UI Testing | `gpui-headless` feature isolation (`K-INV-15` zero `test-support` in `gpui-native`), real-surface oracles (`VisualTestContext`, `srx-tui` `TestBackend` plus Unix PTY `AlacrittyVtBackend`, single `srx-xtask` headless-browser smoke runner, `prangri` `OverlayDispatcher` hit-tests, `shulni` `sn_diff.rs`), and stateless `tests/*.rs` CI Red-First gate. |
| [ADR-0027](./adr/0027-vaults.md) | Sensitive Identity Vaults and Recovery Rotation | Vault `2` (`SecurityPolicy`), Vault `3` (`Secrets`), Vault `4` (`HistoryMemory`), `RecoveryKeySet` rotation, `VaultPurgeChunk` tombstones, `Cedar` `inv-16e`/`inv-16f`, `0x0D79..=0x0D7B` RPCs, and `FF-223`–`FF-225`. |
| [ADR-0028](./adr/0028-testing.md) | Trika TDD, Security Hardening, and Staging Verification | External-only PRs and `refs/heads/refinery/verified` `(tree_oid, base_oid)` staging, `srx-sys` core fail-closed I/O, `SecretDigest` in `srx-proto`, two `clippy.toml` profiles, `srx-verify` lexical scanners and CLI reuse, trusted `merge_base` replay judge, Linux `gpui-headless`, `srx-tui` PTY tests, `srx-web` CSP header tests (with `cdp.rs` deferred), `shulni/adr/0008-testing.md`, `prangri/adr/0010-testing.md`, nightly `cargo-mutants` (`VerifyLane::Lane2`), and `[T1:*]` diagnostics. |
| [ADR-0029](./adr/0029-ptc.md) | Pure-Rust Programmatic Tool Calling (Code Mode) | Pure-Rust read-only `srx-ptc` `Code Mode` inside `crates/srx-wasm/src/ptc/` (`v0.1.0` Checkpoint `0G`, `FF-039`), `srx-proto::ptc` (`0x0330..=0x0339`, `CapFlags::PTC_V1 = 1 << 27`, `WORKER_ID_WASM_PTC_BYTES`), `srxd`-owned `Origin` taint, `Cedar` `AgentPolicyGate`, hybrid `9`-tool `Zone 0` discovery, and `crates/srxd/Cargo.toml` `srx-mcp` reconciliation. |
| [ADR-0030](./adr/0030-quota.md) | Subscription Quota Tracking and Multi-Account Rotation | `CapFlags::QUOTA_POOL_V1`, `0x032C..=0x032F` RPCs, `KERNEL_V9_DDL`, `TrustRing` routing, `Draining` hysteresis, `quota-panel.v1.json`, `srx-relay` `O_NOFOLLOW` range media, and tail-only `srx-mobile` `SyncBatch`. |
| [ADR-0031](./adr/0031-federation.md) | Post-Quantum X-Wing Envelopes, Stateless Federation, and Multi-Profile Isolation | `X-Wing` `envelope_ver = 2` (`identity-pqc`), stateless `OIDC/JWKS` (`EdDSA` and `ES256`) and `did:web` federation (`RFC 8628`), `Cedar` `inv-16g`, `srx-identity.db` `v3`, multi-profile isolation, `0x0D7C..=0x0D7F` RPCs, and `FF-226`–`FF-228`. |
| [ADR-0032](./adr/0032-codemode.md) | Code Mode v0.2.0 Mutations, Encrypted Resume, Trace UI, and BYO MCP | `v0.2.0` extensions to pure-Rust `srx-ptc` `Code Mode` (`NG-1`–`NG-4`, `design/codemode.md`): sequential in-script mutations with LIFO `CAS` rollback, AEAD `srx-ptc-ckpt-v1` suspend/resume (`CapFlags::PTC_V2 = 1 << 33`, `CMD_PTC_RESUME = 0x0331`, `0x033A..=0x033C`, `KERNEL_V11_DDL` `ptc_checkpoints`), Client-plane operator controls (`CMD_PTC_ROLLBACK = 0x033D`, `CMD_PTC_READ_SPAN = 0x033E`, `srx ptc`, TUI `/ptc`, Web `/api/v1/ptc/*` and Operator forms), headless five-surface `srx-kit::ptc_trace::PtcTraceViewModel`, opt-in inbound BYO MCP (`srxd::ptc_mcp`, `srx mcp serve-ptc`), and syntax-only `ptc-js/v1` Lark grammar (`srx-llm/src/ptc_grammar.lark`). |

</details>
<!-- srx:sync:end:readme_adr_drawer -->

---

## Security Model

Three orthogonal axes compile into [Cedar](https://www.cedarpolicy.com/) as the single policy source:

| Axis | Levels | Hard Guard |
| :--- | :--- | :--- |
| **Autonomy** | `Manual` · `PairXp` · `SupervisedWave` · `DarkFactory` | `DarkFactory` plus `Tier 3` blocks without a signed override. |
| **Sandbox** | `Tier 1` (microVM) · `Tier 2` (OS jail) · `Tier 3` (worktree) | `Tier 3` receives zero sockets or tokens; same-UID risk recorded. |
| **Egress** | `AirgapLocal` · `LanVpnMesh` · `InternetRelay` | Default `AirgapLocal`; tainted inputs block high-risk calls in all tiers. |

Five security invariants govern every session:

1. **Scoped credential proxy:** `ScopedReverseProxy` injects tokens only on pinned routes while child tools keep native OS TLS roots. Operators may enable local-CA MITM explicitly.
2. **Action-scoped taint gates:** Untrusted reads mark data spans. `Cedar` blocks tainted shell, plugin, protected-path write, and unpinned network actions without explicit approval.
3. **Hybrid post-quantum trust plane:** Track A pairs `ring` with `libcrux-ml-kem` for `X25519MLKEM768` TLS 1.3 inside the external `-fno-lto` `srx-pqc-sys` archive ([ADR-0010](./adr/0010-pqc.md)).
4. **Honest OS sandbox limits:** macOS `Seatbelt` and older Linux kernels cannot enforce strict kernel airgap alone. `srx doctor` reports `BestEffort` instead of silent downgrade.
5. **Hash-chained local audit ledgers:** Isolated SQLite databases separate kernel state, append-only hash-chained audit logs, search indexes, and rebuildable caches. Details live in [specs/sandbox.md](./specs/sandbox.md).

### Verified Runtime Capabilities

| Area | Maturity | Details |
| :--- | :--- | :--- |
| **Exposure audit and wrapper** | `Source-Build Experimental (0.0.1)` | `srx scan`, `srx init`, `srx wrap -- <cmd>`, `srx demo --live --card --report --share-url`, `srx demo --lab org-mdm|optical|grammar|scrub|finops|ptc`, Windows AppContainer/WFP (`srx-sandbox-sys`), and zero-JS [`/contain/`](https://sharbh.dev/contain/). |
| **Audit, FinOps, repro, and PQC** | `Source-Build Experimental (0.0.1)` | `srx audit roi`, `SEAM-04` `srx_finops_v1` receipts (`srx-llm serve`), `srx llm pool`, `srx-tui` `/quota` and `/accounts`, `cargo xtask release verify-repro`, `srx blob` (`BEP 52`), live `ML-DSA-65` self-test (`srx-verify`), and `cargo xtask pqc cross-track` / `linked-e2e` (`ADR-0010`). |
| **Mesh, PTC, and Sensitive Vaults** | `Source-Build Experimental (0.0.1)` | Compute Mesh `srx-llm spec-plan` / `spec-run` with QUIC failover gate (`ADR-0022`); `srx-ptc` v0.2.0 AEAD checkpoints, `CMD_PTC_RESUME`, and live `srx-agent` resume with stdio BYO MCP; `ADR-0027` Vaults 2–4 (`0x0D79..=0x0D7B`, `inv-16e`/`inv-16f`); `ADR-0031` `X-Wing` envelope v2 with OIDC/JWKS/`did:web` federation (`inv-16g`) and live `linked-e2e` suites (`8c611657`); opt-in `pqc_strict_tls` (`ML-KEM-768` bounds &amp; all-zero share rejection). |
| **Outliner, Sessions, and Web SSR** | `Source-Build Experimental (0.0.1)` | Multi-surface Outliner (`GPUI` `DocsOutline`, `srx-tui` peer Outliner + `BlockStack`, zero-storage `srx-web` SSR/WASM); Sovereign `IdentityDetailView` (PQC/kiosk/`AirgapLocal` filtering) and Operator-only web identity controls (`1c6eb000`); Phase 8 thread capsule keys, TUI `/collab`, and mobile SSRF parity; `Orca` CoW worktrees (`worker --on/--inject`, `inbox ask`, `skills get`, `import orca`); Metal fused QKV/GateUp, F16 QK RoPE, batched quantized KV cache, and `O(1)` incremental decoder (`d2512c7d`); split `--mode media`/`browser` WebView IPC (`3972d88c`); approval `payload_blake3` TOCTOU binding; `srx sessions fork`, `interrupt`, `cancel-inbox`; GPUI 3-Way Merge (`crates/srx-ui/src/gpui/code.rs`). |
| **Independent confinement suite** | `Source-Build Experimental (0.0.1)` | [`SharbhDev/cagebench`](https://github.com/SharbhDev/cagebench) (`v0.0.3`): standalone zero-dep suite, `24` Track B probes, `16` adapters, `6/6` OS×arch CI parity (`Sharbh`: `Unmeasured` per `P-06`, [ADR-0023](./adr/0023-benchmarks.md)). |
| **Sandboxed browser labs** | `Opt-In Island` | 4-Tab [Developer Proof Studio](https://sharbh.dev/learn/studio/) (`srx-island`, `connect-src 'self'`), [Offline Receipt Verifier](https://sharbh.dev/contain/replay/) (`connect-src 'none'`), and 3D Containment Labs ([`/learn/play/metro/`](https://sharbh.dev/learn/play/metro/), [`/learn/play/vault/`](https://sharbh.dev/learn/play/vault/), [`/learn/play/breaker/`](https://sharbh.dev/learn/play/breaker/), [`/learn/play/bastion/`](https://sharbh.dev/learn/play/bastion/)). Core `sharbh.dev` routes and `gh-pages` ship `0 B` JS and `0 B` WASM. |
| **Installers and public relay** | `Planned` | Signed `v0.1.0` multi-OS installers and `v0.3.0` public Access-Gated `app.sharbh.dev` blind-relay web workspace. |

---

## Verify Locally

Clone the repository and use the live research catalog, normative specs, fonts, documentation portal, and pure-Rust validators right now:

| Resource | What You Get Today |
| :--- | :--- |
| [sharbh.dev](https://sharbh.dev/) | Dedicated pure-Rust documentation portal, architecture guides, and verified literature browser. |
| [Attack vs. Contain](https://sharbh.dev/contain/) | Zero-JS 10-second comparison of `Normal AI Agent` beside `Inside Sharbh` with build-time `Cedar` policy parity and `1200x630` Result Cards. |
| [Offline Receipt Verifier](https://sharbh.dev/contain/replay/) | Local-only `WebCrypto Ed25519` and `SHA-256` verifier for `audit.dsse.json` bundles and `sharbh.attack-proof/v1` receipts under `connect-src 'none'`. |
| [ADE Tool Audit](./dossiers/README.md) | Verdict-classified dossiers across terminals, IDEs, agents, sandboxes, and orchestrators. |
| [Feature & Token Matrix](./features/matrix.md) | Side-by-side capability, prompt-overhead, and auth-flow comparisons across tools. |
| [Verified Academic Papers](./research/README.md) | `catalog.yaml`, PRISMA-S receipts, BibTeX, and Sharbh domain briefs. |
| [Normative Crate Specs](./specs/README.md) | Rust trait contracts, IPC frames, SQLite schemas, Cedar rules, and test gates. |
| [Core Principles](./principles/README.md) | Normative Rank 1–4 design rules with conflict precedence and literature backing. |
| [Accepted ADRs](./adr/README.md) | Locked foundation choices, trade-offs, fork paths, and exit triggers. |
| [Sharbh Apache-2.0 Nerd Fonts](./brand/fonts/README.md) | Zero-dependency `srx-font` suite (`Normal`, `Mono`, `Symbols`) with TrueType hinting, Extended Latin, Greek/Math, and Devanagari; generates local `.ttf` files in `dist/fonts/`. |
| [Developer Proof Studio](https://sharbh.dev/learn/studio/) | Four-tab Rust-WASM studio (`#org-mdm` Org Lock, `#optical` Air-Gap QR V1–V12, `#grammar` verified JSON traces, `#scrub` Vaults & Scrub) behind SHA-256 SRI (`connect-src 'self'`). |
| [3D Containment Labs](https://sharbh.dev/learn/play/metro/) | Clean-room WebGL2 PBR originals (`srx-flagship`: [Metro Rail](https://sharbh.dev/learn/play/metro/) and [Obsidian Vault](https://sharbh.dev/learn/play/vault/)) behind a route-scoped CSP airlock. |
| [CEDAR: BREACH Arcade](https://sharbh.dev/learn/play/cedar/) | Procedural WebGL2 containment trainer (`srx-arcade`) behind a route-scoped CSP airlock ([ADR-0013](./adr/0013-arcade.md)). |
| [cagebench Confinement Suite](https://sharbhdev.github.io/cagebench/) | Standalone unmounted zero-dep benchmark (`SharbhDev/cagebench` `v0.0.3`, `24` Track B probes, `16` adapters, `6/6` OS×arch CI parity; `Sharbh` is `Unmeasured` per `P-06`). |

```bash
git clone https://github.com/SharbhDev/sharbh.git && cd sharbh
cargo xtask docs check                                     # Verify links, counts, and style rules
cargo xtask validate                                       # Check pure-Rust layout, TOML, SVGs, and hooks
cargo test --manifest-path crates/srx-docgen/Cargo.toml    # Run zero-dependency pure-Rust doc tests
cargo build -p srx -p srx-oracle && cargo build -p srx-sandbox --bins --features proxy,jail
./target/debug/srx scan --path .                           # Audit local agent key, MCP, dotenv, and sandbox exposure
./target/debug/srx init --dry-run                          # Preview tighten-only .srx/policy.cedar and .srx/config.toml
./target/debug/srx wrap --dry-run -- claude                # Preview fail-closed sandbox confinement and ambient key removal
./target/debug/srx demo --bin-dir ./target/debug --live --keep-evidence ./proof --card ./proof/card.png --report ./proof/report.html --share-url
./target/debug/srx demo --lab org-mdm --json               # Offline lab parity (org-mdm, optical, grammar, scrub, finops, or ptc)
cargo xtask package --target all --dry-run                 # Preview cross-platform package steps
```

---

## Roadmap

<!-- srx:sync:start:readme_roadmap_summary -->
All `44` crates map across four releases (`38 + 3 + 0 + 3 = 44`). Sharbh self-hosts at Checkpoint `0C` (`19` crates).
<!-- srx:sync:end:readme_roadmap_summary -->

| Release | Crates | Scope | Platforms |
| :--- | ---: | :--- | :--- |
| **`v0.1.0`** *(Next)* | `38` | Desktop, TUI, Mobile/Relay, Verify (`cvc5`), Oracle, Index, RSCode, Zed, OpenCode, Web & Voice parity. | macOS, Linux, Windows, iOS, Android, Web |
| **`v0.2.0`** | `+3` (`41`) | Design preview, webhook bots, and dream consolidation. | macOS, Linux, Windows |
| **`v0.3.0`** | `+0` (`41`) | TV and public blind-relay web marketplace parity (`srx-web` local SSR promoted to `v0.1.0` `0I`; `app.sharbh.dev` staged in `v0.3.0`). | Web, TV |
| **`v0.4.0`** | `+3` (`44`) | 3-OS accessibility automation, remote compute, optional K8s, and OTLP telemetry. | AX, SSH, optional K8s |
| **`v1.0.0`** | `44` frozen | Frozen wire and SQLite schemas, `10M` fuzz runs, Miri, `72 h` soak, SBOM, and `sigstore`. | All supported targets |

Full exit gates and per-crate milestones live in [design/roadmap.md](./design/roadmap.md).

---

## Why the Name Sharbh?

<p align="center">
  <img src="./brand/assets/foundry-hero.jpg" alt="Sharbh Hybrid Wave 5 + Cobra 3D foundry render in obsidian titanium, frosted emerald and sapphire glass wings, Trishula on top, crescent moon, crystal cobra, and zero base" width="100%" />
</p>

<p align="center">
  <img src="./brand/assets/hero.jpg" alt="Sharbh: Eight-armed, eight-legged winged Sharabheshwara with harmonized fair emerald-green and cosmic sapphire-blue body, twin volcanoes, fiery solar-eclipse halo, centered silver crescent moon, cobra, and winged lion-minotaur guardians" width="100%" />
</p>

<p align="center">
  <img src="./brand/assets/face.jpg" alt="Sharbh close-up portrait illustration in marbled emerald-green and cosmic sapphire-blue with centered silver crescent moon" width="360" />
</p>

In classical Indian iconography, **Sharabha** is an eight-armed winged guardian that calms unchecked force. **Sharbh** (`SHAHRB`) applies that discipline to autonomous code agents: fast parallel workers governed by one calm, immutable kernel.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./brand/assets/trinity-lockup-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./brand/assets/trinity-lockup-light.svg" />
    <img src="./brand/assets/trinity-lockup-dark.svg" width="820" alt="Sharbh Trika horizontal convergence lockup uniting Shulni, Sharbh, and Prangri" />
  </picture>
</p>

<p align="center">
  <img src="./brand/assets/trinity-banner.jpg" alt="Sharbh Trika panoramic banner showing luminous fair-emerald Shulni rising inward from the left, harmonized Sharbh atop Mount Mandara (Mandar Parvat) with bipedal winged lion-minotaurs at the center apex, and cosmic sapphire-blue Prangri descending inward from the right" width="100%" />
</p>

<p align="center">
  <img src="./brand/assets/social-preview.png" alt="Sharbh (srx) social preview card: Run agents locally. Keep secrets contained. Hybrid Wave 5 + Cobra 3D foundry emblem and matching squircle icon on obsidian grid canvas." width="100%" />
</p>

The **Sharbh Trika** pairs [**Sharbh**](https://sharbh.dev/) (`sr` / `srx`, center) with two wing repositories: [**Shulni**](https://shulni.dev/) ([GitHub](https://github.com/SharbhDev/shulni), `sn` / `.sn`, left wing), a systems and UI language emitting strict ISO C11 and `WASI 0.3`, and [**Prangri**](https://prangri.dev/) ([GitHub](https://github.com/SharbhDev/prangri), `pn`, right wing), a security-hardened Apache-2.0 Shulni (`.sn`) UI toolkit for every screen per `ADR-0003`. See [brand/ICONOGRAPHY.md](./brand/ICONOGRAPHY.md) for asset standards and [brand/social/README.md](./brand/social/README.md) for platform brand kits.

---

## Documentation

<!-- srx:sync:start:readme_docs_table -->
| Doc | Contents |
| :--- | :--- |
| [principles/README.md](./principles/README.md) | 15 normative core principles (`P-01`–`P-15`), Rank 1–4 precedence, and literature backing. |
| [design/roadmap.md](./design/roadmap.md) | `v0.1.0`–`v1.0.0` crate partition (`38 + 3 + 0 + 3 = 44`), exit gates, and pre-kickoff freeze checklist. |
| [specs/README.md](./specs/README.md) | 10 normative Rust crate specifications, workspace DAG, and config map. |
| [design/architecture.md](./design/architecture.md) | Master system architecture, CUJs, alternatives, NFRs, and file-by-file plan. |
| [features/matrix.md](./features/matrix.md) | Cross-ADE feature matrix, token-overhead matrix, and auth-rotation matrix. |
| [adr/README.md](./adr/README.md) | 32 accepted Architecture Decision Records and exit triggers. |
| [AGENTS.md](./AGENTS.md) | Clean-room rules, license allowlist, Mermaid standard, and ASD-STE100 rules. |
<!-- srx:sync:end:readme_docs_table -->

<details>
<summary><strong>Research, Competitive Audit, and Packaging Index</strong></summary>

<!-- srx:sync:start:readme_research_drawer -->
* [principles/README.md](./principles/README.md) — 15 normative core principles (`P-01`–`P-15`), conflict precedence, and literature backing.
* [dossiers/README.md](./dossiers/README.md) — Master index of 909 tool dossiers, 3 workspace audits, and 23 `anomalyco` projects.
* [design/landscape.md](./design/landscape.md) — 16-track verdict ledger (`272 Supersede`, `64 Foundation`, `453 Interop`, `120 Disqualified`), crate audit, and threat model.
* [features/README.md](./features/README.md) — 20 feature docs (`16` subsystem specs, `matrix.md`, `freeze.md`, `unified.md`, and `wishlist.md`).
* [research/README.md](./research/README.md) — 399 verified academic papers (`catalog.yaml`, `papers.yaml`, `references.bib`, and 12 domain briefs).
* [design/sharbh.md](./design/sharbh.md) — Concept brief and cross-track analysis.
* [design/gtm.md](./design/gtm.md) — Master Go-to-Market (GTM) strategy, ICPs, PLG flywheel, and 16-track displacement playbook.
* [design/business.md](./design/business.md) — Business model, two-pillar commercial boundary, unit economics, and permanent Apache-2.0 pledge.
* [design/shop.md](./design/shop.md) — Community merchandise design for `sharbh.shop` (off-`eTLD+1` isolation, Checkpoint `0C` gate, and `ADR-0020` rules).
* [design/enterprise.md](./design/enterprise.md) — Staged 5-horizon Trika enterprise architecture, Regime 1/2 operating gates, and commercial SKU boundary.
* [design/venture.md](./design/venture.md) — Trika 90/10 priority, `M0`–`M4` proof gates, and angel-readiness controls.
* [design/narrative.md](./design/narrative.md) — Canonical problem-led narrative, `brand/narrative.yaml` schema, and honesty gates.
* [design/platforms.md](./design/platforms.md) — Dedicated platforms (`hub.sharbh.dev`, `api.sharbh.dev`, `ADR-0014`), manifest trust, and aggregator interop.
* [design/marketplace.md](./design/marketplace.md) — Federated marketplace catalog, static discovery, and verified distribution.
* [design/plugins.md](./design/plugins.md) — Unified plugin ecosystem (`ADR-0015`), `plugin.toml`, and `O(1)` `Cedar` templates.
* [design/ptc.md](./design/ptc.md) — Pure-Rust read-only `srx-ptc` Code Mode (`v0.1.0` `0G`, `FF-039`), hybrid discovery, and VM taint tracking.
* [design/codemode.md](./design/codemode.md) — Code Mode `v0.2.0` extensions (`ADR-0029`, proposed `ADR-0032`): sequential mutations, AEAD resume, trace UI, and BYO MCP.
* [design/blobs.md](./design/blobs.md) — Content-verified blob and BitTorrent distribution (`srx-blob`, `ADR-0016`).
* [design/inference.md](./design/inference.md) — Local-first hybrid LLM inference (`ADR-0011`), `WeightCasStore`, and KV telemetry.
* [design/quota.md](./design/quota.md) — Subscription quota tracking (`31 d`), sticky multi-account rotation, `TrustRing` policy, and `v0.1` minimal 3-tool canvas (`ADR-0030`).
* [design/sovereignty.md](./design/sovereignty.md) — Hostile-takeover and copyright-claim defense across Sharbh, Shulni, and Prangri.
* [design/airgap.md](./design/airgap.md) — Zero-RF air-gap operation and offline transfer bundles.
* [design/proximity.md](./design/proximity.md) — Orthogonal BLE 5 proximity mesh DTN for offline sync.
* [design/swarm.md](./design/swarm.md) — Swarm command lifecycle, functional roles, and merge orchestration.
* [design/settings.md](./design/settings.md) — Cross-ADE application settings, sensible defaults, and keybindings matrix.
* [design/journeys.md](./design/journeys.md) — End-to-end developer workflow and journey analysis.
* [journeys/README.md](./journeys/README.md) — Executable developer journeys, 6-surface contracts, and SVG wireframe atlases.
* [design/portal.md](./design/portal.md) — Unified web platform design (`sharbhdev.github.io/sharbh`, `sharbh.dev`, `app.sharbh.dev`).
* [design/pillars.md](./design/pillars.md) — Trika `VERSION 0.0.1` public-pillars design, two-tier CSP parity, and zero-telemetry funnel.
* [design/arcade.md](./design/arcade.md) — Procedural 3D developer arcade (`srx-arcade`, `ADR-0013`).
* [design/flagship.md](./design/flagship.md) — Tier-2 Flagship Arcade (`srx-flagship`), WebGL2 PBR engine, and `assets/flagship/` airlock.
* [design/icons.md](./design/icons.md) — Clean-room `Apache-2.0` vector icon system (`srx-icons` and `srx-font`).
* [design/workbench.md](./design/workbench.md) — Native GPUI desktop workbench redesign RFC.
* [design/shell.md](./design/shell.md) — Minimal 2-zone resting shell, unconditional `srx-kit::tools` contract, and lazy out-of-process `srx-webview` supervision.
* [design/view.md](./design/view.md) — Two-phase Universal View (`srx-kit::view`, `srx-ref://`, 6 surface-native views, and 16-tab retirement).
* [design/diligence.md](./design/diligence.md) — M0 CISO discovery guide and 90-second technical angel diligence brief.
* [design/faq.md](./design/faq.md) — Enterprise security, zero-custody, licensing, and Design Partner pilot FAQ.
* [design/proof.md](./design/proof.md) — Offline 4-layer security containment proof (`srx verify drill`, `sharbh.attack-proof/v1`).
* [design/benchmarks.md](./design/benchmarks.md) — Independent open-source cross-ADE benchmark suite, neutral external repo boundary, and paper plan.
* [design/pilot.md](./design/pilot.md) — 15-minute offline CISO Design Partner pilot kit and `SOC 2` evidence crosswalk.
* [design/mesh.md](./design/mesh.md) — Decentralized distributed compute and inference mesh architecture.
* [design/identity.md](./design/identity.md) — P2P-first cryptographic identity (`SrxId`), zero-knowledge multi-surface vaults, and external OIDC/JWKS federation.
* [design/pitch.md](./design/pitch.md) — Trika pitch deck and `/investors/` structure.
* [design/sublime.md](./design/sublime.md) — `0.1.0` Sublime Text core editing parity specification.
* [design/outliner.md](./design/outliner.md) — Clean-room `v0.1.0` Logseq Outliner Core (`FF-227`–`FF-230`), peer `MainStage` view, dual-grammar parser, and multi-surface parity.
* [design/morph.md](./design/morph.md) — Core auto-detected Morphing UI (`F0`–`F4`), uncapped VRR refresh, and dual `UiCore`/`UiGlamour` leases.
* [design/voice.md](./design/voice.md) — Trika verbal identity kit (`brand/VOICE.md`), locked taglines, phonetics, and `Apache-2.0` copy rules.
* [design/t3code.md](./design/t3code.md) — `0.1.0` T3 Code parity and minimal thread-first workbench delta (seven internal tools).
* [design/zed.md](./design/zed.md) — `0.1.0` Zed Editor and Zed Delta full parity specification.
* [design/opencode.md](./design/opencode.md) — Minimal session-first OpenCode Desktop and Mobile surfaces (`0I`, `FF-179`–`FF-186`) and five isolated internal tools.
* [design/antigravity.md](./design/antigravity.md) — Minimalist high-speed Antigravity workbench, 4-tool contextual pane, and 7-surface rollout.
* [design/showcase.md](./design/showcase.md) — "Attack vs. Contain" live showcase (`sharbh.dev/contain/` and `srx demo`).
* [design/replay.md](./design/replay.md) — Phase 2 RFC for `srx demo --card` proof cards and isolated `/contain/replay/` DSSE receipt verification.
* [design/demo.md](./design/demo.md) — Phases 3-6 RFC for hero containment teaser, 2026 threat permalinks, live `srx demo`, Replay tamper demo, and offline HTML reports.
* [design/testing.md](./design/testing.md) — Trika TDD and real-surface UI testing standard across `sharbh`, `prangri`, and `shulni`.
* [design/workflows.md](./design/workflows.md) — Parallel agentic development workflows and merge choreography.
* [design/fix.md](./design/fix.md) — Lean unified `/fix` workflow and pure-Rust `srx-flow` issue and read-only PR pipeline across the Trika.
* [design/brand.md](./design/brand.md) — Dedicated design system specification backing `./brand/`.
* [design/font.md](./design/font.md) — Clean-room `Apache-2.0` Nerd Font suite specification (`crates/srx-font`, `ADR-0012`).
* [brand/DESIGN.md](./brand/DESIGN.md) — Visual design system, OKLCH themes, typography, and Safety Capsule rules.
* [brand/ICONOGRAPHY.md](./brand/ICONOGRAPHY.md) — Brand rules, color tokens, first-party `Apache-2.0` vector IR icons, and TUI glyph fallbacks.
* [brand/VOICE.md](./brand/VOICE.md) — Verbal Identity Kit, locked surface copy, pronunciation, and Apache-2.0 copy guardrails.
* [brand/fonts/README.md](./brand/fonts/README.md) — Clean-room `Apache-2.0` Sharbh Nerd Font suite (14 Normal, Mono, and Symbols variants).
* [scripts/README.md](./scripts/README.md) — pure-Rust `cargo xtask` automation and cross-platform packager (2 manifests/tools, dry-run ready ahead of `v0.1.0`).
<!-- srx:sync:end:readme_research_drawer -->

</details>

* **Presentation video, audio, and thesis deck (informational only):** [sharbh.dev/investors/](https://sharbh.dev/investors/) (narrated `.mp4` video, `.m4a`/`.opus` audio, `.vtt` captions, and zero-JS deck) · [pitch/README.md](./pitch/README.md) (signed `.pptx`/`.pdf` and media downloads; pre-revenue and pre-incorporation at `0.0.1`).

---

## License and Author

Apache-2.0 License — Copyright 2026 Sarvex Jatasra (`sarvex.jatasra@gmail.com`). Zero CLA required (DCO-only via `Signed-off-by:`). Clean-room `Apache-2.0` core ([LICENSE](./LICENSE), [NOTICE](./NOTICE), [DCO](./DCO), [TRADEMARKS.md](./TRADEMARKS.md)); see [AGENTS.md](./AGENTS.md) for the strict Cargo license allowlist.

* **Follow releases:** Star or Watch this repository and track [Releases](https://github.com/SharbhDev/sharbh/releases).
* **Contribute & security:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) · [CONDUCT.md](./CONDUCT.md) · [GOVERNANCE.md](./GOVERNANCE.md) · [MAINTAINERS.md](./MAINTAINERS.md) · [SUPPORT.md](./SUPPORT.md) · [CHANGELOG.md](./CHANGELOG.md).
* **Writing standard:** All Sharbh documentation follows Simplified Technical English (`ASD-STE100 Issue 9`) with zero bundled copyrighted dictionary files.
