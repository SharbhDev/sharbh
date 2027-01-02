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
  Pronounced <strong><code>SHAHRB</code></strong> (<code>/ʃɑːrb/</code>). One pure-Rust kernel runs six native surfaces with CoW worktrees, Cedar policies, and secret proxy isolation without Docker or telemetry.<br />
  Zero Docker · Zero leaked secrets · Zero telemetry by default.
</p>
<!-- srx:sync:end:narrative_hero -->

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-0F766E?style=flat-square" alt="License: Apache-2.0" /></a>
  <a href="./Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition_2024_%C2%B7_1.92.0+-0F1115?style=flat-square&logo=rust&logoColor=white" alt="Rust Edition 2024, MSRV 1.92.0+" /></a>
  <a href="./specs/README.md"><img src="https://img.shields.io/badge/Workspace-44_Crates_%C2%B7_6_Surfaces-1E293B?style=flat-square" alt="44 crates across 6 native surfaces" /></a>
  <a href="https://github.com/Tantrh/sharbh/actions/workflows/ci.yml"><img src="https://github.com/Tantrh/sharbh/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/Tantrh/sharbh/actions/workflows/docs.yml"><img src="https://github.com/Tantrh/sharbh/actions/workflows/docs.yml/badge.svg" alt="Docs check status" /></a>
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
| **`Docs & Specs Today`** | Architecture specs, `15` core principles, `57` ADRs, clean-room tool dossiers, and static `0 B JS` proof receipts on [sharbh.dev/contain/](https://sharbh.dev/contain/). | `< 60 s` in any browser (zero install, zero JS). |
| **`Source-Build Experimental (0.0.1)`** | `44` workspace crates compiling from source (`srx scan`, `srx init`, `srx wrap`, `srx demo --json`). Cedar Gate Tier-3 caveat: macOS Seatbelt reports `BestEffort`. | Minutes from local clone (Rust `1.92.0+`): three commands in [learn/quickstart.md](./learn/quickstart.md) |
| **`Target v0.1.0+`** | Lean `CUJ 1` CLI/TUI ADE (`21` crates, `L0+L1`) with signed installers and `ADEMark` receipts. Desktop, mobile, web, and IDE parity wait for later layers. | Tracked in [design/roadmap.md](./design/roadmap.md). |
| **`License & Privacy`** | Clean-room `Apache-2.0`, zero CLA (DCO `Signed-off-by:`), zero cookies, zero third-party telemetry. Pilot inquiries: `pilots@sharbh.dev`. | [LICENSE](./LICENSE) · [SECURITY.md](./SECURITY.md) |

## Start Here (5 Minutes)

| Goal | First Step | Guide |
| :--- | :--- | :--- |
| **Run it in 5 minutes** | Build the helper binaries, then run `cargo run -p srx -- demo --json` (offline, zero Docker, zero SSH keys) | [learn/quickstart.md](./learn/quickstart.md) |
| **Submit your first PR** | Fork on GitHub, run `cargo xtask install-hooks`, commit with `git commit -s` | [CONTRIBUTING.md](./CONTRIBUTING.md) |
| **Work with an AI agent** | Run `/start <slug>` in Claude Code, Codex, Cursor, Gemini CLI, OpenCode, or Antigravity | [.agents/doors/start.md](./.agents/doors/start.md) |
| **Explore all tracks** | Browse role handbooks, 5 cookbooks, plain-English terms, and sibling Vyuha portals | [learn/README.md](./learn/README.md) · [sharbh.dev/learn/](https://sharbh.dev/learn/) |

## Install (`0.0.1` Pre-GA)

Pre-GA `0.0.1` binaries, fonts, icons, manifests, and multi-arch OCI images ship on every supported channel.

| Channel | Command |
| :--- | :--- |
| **Homebrew (CLI, icons, app, font)** | `brew tap Tantrh/tap && brew install Tantrh/tap/sharbh Tantrh/tap/sharbh-icons && brew install --cask Tantrh/tap/sharbh Tantrh/tap/font-sharbh-nerd-font` |
| **Scoop (Windows)** | `scoop bucket add sharbh https://github.com/Tantrh/scoop-bucket && scoop install sharbh/sharbh` |
| **Verified POSIX Installer** | `curl -fsSL https://sharbh.dev/install.sh \| sh -s -- --tool sharbh` (mirror: `https://tantrh.github.io/sharbh/install.sh`) |
| **Verified PowerShell Installer** | `iwr -useb https://sharbh.dev/install.ps1 \| iex` (mirror: `https://tantrh.github.io/sharbh/install.ps1`) |
| **Nix Flake** | `nix run github:Tantrh/sharbh -- --version` (or `github:Tantrh/packages#sharbh`) |
| **WinGet, AUR, Chocolatey** | Manifests live at [Tantrh/packages](https://github.com/Tantrh/packages) |
| **`cargo-binstall`** | `[package.metadata.binstall]` in `crates/srx/Cargo.toml` |
| **OCI Container (`linux/amd64`, `arm64`)** | `docker run --rm ghcr.io/tantrh/sharbh:0.0.1 --version` |

Verify `SHA256SUMS.sig` with OpenSSH and `.srx/allowed_signers` (principal `sarvex@sharbh`), or verify SLSA v1 provenance:

```sh
ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@sharbh -n file -s SHA256SUMS.sig < SHA256SUMS
gh attestation verify <archive-file> --repo Tantrh/sharbh
gh attestation verify oci://ghcr.io/tantrh/sharbh:0.0.1 --owner Tantrh
```

> **In one line:** One local-first pure-Rust runtime to run, isolate, and verify code agents across six native surfaces with zero Docker and zero leaked secrets.

**Sharbh** replaces heavy Electron shells and permissive agent wrappers with one resident Rust daemon (`srxd`), typed IPC, and fail-closed defaults. Zero accounts, zero cloud lock-in, zero bundled copyleft code.

* **44 pure-Rust crates across five layers:** `v0.1.0` ships the `21`-crate `L0+L1` CLI/TUI core. Desktop, mobile, web, and TV land in later layers.
* **Fail-closed Cedar firewall and scoped credential proxy:** Child processes receive zero raw API keys or SSH sockets; `ScopedReverseProxy` injects tokens only on pinned routes.
* **Independent verification and instant rollback:** `v0.1.0` runs `srx-verify` checks and per-turn `CAS` snapshots for `/undo`. Hidden holdouts (`srx-oracle`) ship in `v0.2.0`.

<!-- srx:sync:start:readme_status -->
> [!NOTE]
> **Release status (`VERSION 0.0.1`):** This repository holds architecture specs, 15 core principles, 57 ADRs (56 accepted, 1 proposed), and a release roadmap. **Available today:** the [Cross-ADE feature matrix](./features/matrix.md), the [1274-tool audit](./dossiers/README.md), [692 papers](./research/README.md), and [10 crate specs](./specs/README.md). **Next milestone (`v0.1.0`):** the lean `CUJ 1` CLI/TUI ADE (`21` crates, `L0+L1`) with CoW worktrees, secret proxy, and signed `ADEMark` receipts. Desktop, mobile, web, and IDE parity wait for later layers.
<!-- srx:sync:end:readme_status -->

---

## See It in Action

<p align="center">
  <img src="./brand/assets/demo.gif" alt="Animated Sharbh demo showing live workspace validation (VERSION 0.0.1) and planned v0.1.0 srx doctor, Cedar firewall, srx-verify checks, and /context rollback workflow" width="100%" />
</p>
<p align="center"><sub>Live workspace verification (<code>VERSION 0.0.1</code>) and planned <code>v0.1.0</code> runtime workflow</sub></p>

Inspect sandbox status with `srx doctor`, verify policy rules with `srx-verify`, and inspect exact prompt tokens with `/context`. Hidden holdouts (`srx-oracle`) ship in `v0.2.0`:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./brand/assets/terminal-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./brand/assets/terminal-light.svg" />
    <img alt="Sharbh v0.1.0 terminal workflow preview showing srx doctor, srx-verify, and /context" src="./brand/assets/terminal-dark.svg" width="100%" />
  </picture>
</p>

<p align="center"><sub>Planned <code>v0.1.0</code> CLI/TUI workflow preview — active scaffold (<code>VERSION 0.0.1</code>). Desktop ships in <code>v0.2.0</code>. Public <code>app.sharbh.dev</code> blind-relay web access is <code>v0.3.0</code> staged (Access-Gated).</sub></p>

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
| **Desktop memory** | Multi-process Chromium and Node runtimes | `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS` at `1440p`) | `v0.2.0` |
| **Prompt overhead** | `19.5K–120K+` idle tokens per turn | `<1k`-token base prompt and hash-backed log spans (`CAS`) | `v0.1.0` |
| **Secret safety** | API keys and SSH sockets in child env | Zero keys in child env; host proxy injects scoped tokens | `v0.1.0` |
| **Edit rollback** | Manual `git checkout` or lost history | Per-turn `CAS` snapshots and `/undo` rollback | `v0.1.0` |
| **Checks and proofs** | Agents read tests or ignore failures | `srx-verify` check lanes in `v0.1.0`; hidden holdouts (`srx-oracle`) in `v0.2.0` | `v0.1.0` / `v0.2.0` |

---

## Six Native Surfaces

Every surface connects to the same resident `srxd` kernel over authenticated IPC or encrypted relay.

| Surface | Stack | Release | Role |
| :--- | :--- | :--- | :--- |
| **Desktop** | `gpui` (Metal, Vulkan, DirectX) | `v0.2.0` | Multi-pane editor, diff review, terminal, and agent workspace. |
| **Terminal** | `ratatui` over `srx-pty` | `v0.1.0` | Low-RSS client for local shells, tmux replacement, and SSH hosts. |
| **Mobile & Tablet** | `libsrx_mobile` + `srx-relay` | `v0.3.0` | Encrypted iOS and Android companion approvals and session handoff. |
| **CLI & Daemon** | `srx` + `srxd` | `v0.1.0` | Scriptable automation, policy checks, audit export, and headless CI. |
| **Web** | `wasm32` DOM + Canvas2D PTY | `v0.3.0` | Local SSR and public `app.sharbh.dev` blind-relay access (`<= 2.0 MiB` gzip core, Access-Gated). |
| **TV Kiosk** | `srx-kit::tv` (10-foot read-only UI) | `v0.3.0` | D-pad wallboard (`<= 2 Hz` redraw) with phone step-up approvals. |

<details>
<summary><strong>CLI Commands: Shipped <code>0.0.1</code> Smoke Tools and Planned <code>v0.1.0</code> Preview</strong></summary>

**Local source build (`VERSION 0.0.1`):** `srx doctor`, `srx scan`, `srx init`, `srx wrap`, `srx demo --json`, and `srx audit roi` build from source today via `cargo run -p srx -- <command>`. No packaged `v0.1.0` installer exists yet. Target platforms for `v0.1.0` are macOS, Linux, and Windows (ConPTY and Job Objects).

```bash
# Shipped 0.0.1 CLI workflow (build from source with cargo run -p srx -- ...)
srx doctor                    # Check OS sandbox, Cedar rules, confined PTC, and audit chain
srx scan                      # Audit local AI key, MCP, dotenv, and sandbox exposure offline
srx init                      # Create tighten-only .srx/policy.cedar and .srx/config.toml baseline
srx wrap -- cargo test        # Run any command or agent with ambient secrets stripped
srx demo --json               # Deterministic 4-layer security containment proof JSON
srx audit roi                 # Emit offline signed 3-bucket FinOps audit receipt

# Planned v0.1.0 surface and interactive commands (no install package exists yet)
srx config show --defaults    # Show built-in fail-closed defaults and layers
srx surface --tui             # Resolve local TUI surface (or run srx on a TTY)
mkdir -p proof && srx demo --live --card ./proof/card.png --report ./proof/report.html --share-url  # Live 4-layer proof + HTML report
srx demo --lab org-mdm        # Offline proof lab (org-mdm, optical, grammar, scrub, finops, or ptc)

# In-session commands (planned v0.1.0)
:setup                        # Select a local loopback, BYOK, or BYO CLI agent
/context                      # Inspect exact prompt tokens and tokens per second
/undo                         # Restore files from the last CAS turn checkpoint

srx-lint README.md            # Check prose against Simplified Technical English
```

Core `v0.1.0` scope and guardrails:

* **Worktrees, orchestration, and review:** Ships copy-on-write worktrees (`srx-vcs`), unified task DAG orchestration, and hash-anchored diff comments. Desktop review views and `srx-index` wait for `v0.2.0`.
* **Independent verification:** Runs `srx-verify` checks before apply. Isolated hidden holdout tests (`srx-oracle`) ship in `v0.2.0`.
* **Autonomy caps:** Default startup stays at `Manual` or `PairXp` (`SupervisedWave` with gates); `DarkFactory` requires explicit opt-in.
* **Optional external CLI interop:** First-party `srx-agent` runs under native Cedar checks. Optional API-key CLIs run behind scoped proxy injection (`OsSandboxOnly`), and OAuth CLIs require explicit opt-in escrow. Full details live in [design/roadmap.md](./design/roadmap.md) and [specs/README.md](./specs/README.md).

</details>

<!-- srx:sync:start:readme_pitch -->
* **Presentation video, audio, and thesis deck (informational only):** Pre-revenue and pre-incorporation at `0.0.1`. Signed release [`pitch-v0.0.1-r5`](https://github.com/Tantrh/sharbh/releases/tag/pitch-v0.0.1-r5) (`SHA256SUMS` digest `a2999564e6a4`) · Audio provenance: Kokoro-82M INT8 (Apache-2.0) local neural narration.

https://github.com/user-attachments/assets/2a4a2815-9c7b-4dc9-84e3-d514aa394561

<p align="center">
  <a href="https://sharbh.dev/assets/pitch/media/e6c770862c7c1d597bf72bff3560aee0c7462ed892a448ab8686f4f2d5f50e5d-sharbh-pitch.mp4"><strong>Watch 1080p Video (.mp4)</strong></a> &middot;
  <a href="https://sharbh.dev/assets/pitch/media/e0dff8329416279f8a1897751463cd28f692e37aa78b7cb9ad51c85080869ce1-sharbh-pitch.m4a">Listen Audio (.m4a)</a> &middot;
  <a href="https://sharbh.dev/assets/pitch/media/5b2476879917d1fc8ca918a0b954556b4528fdc51aea4d663723eb21867bcaa9-sharbh-pitch.opus">Listen Audio (.opus)</a> &middot;
  <a href="https://sharbh.dev/assets/pitch/media/a9dce047d506b00d11a0448f23cffbc004b9811a41da9e558de4e7d791436054-captions.vtt">Captions (.vtt)</a> &middot;
  <a href="https://github.com/Tantrh/sharbh/releases/download/pitch-v0.0.1-r5/sharbh-pitch-0.0.1.pptx">PowerPoint (.pptx)</a> &middot;
  <a href="https://github.com/Tantrh/sharbh/releases/download/pitch-v0.0.1-r5/sharbh-pitch-0.0.1.pdf">Tagged PDF (.pdf)</a> &middot;
  <a href="https://github.com/Tantrh/sharbh/releases/download/pitch-v0.0.1-r5/SHA256SUMS">SHA256SUMS</a> &middot;
  <a href="https://github.com/Tantrh/sharbh/releases/download/pitch-v0.0.1-r5/SHA256SUMS.sig">SHA256SUMS.sig</a> &middot;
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
        Cli["srx CLI and Ratatui TUI (v0.1.0)"]
        Desk["gpui Desktop (v0.2.0)"]
        Mob["srx-mobile Phone, Tablet, TV + srx-relay (v0.3.0)"]
        Web["srx-web SSR and Relay (v0.3.0)"]
    end

    subgraph Kernel["Trusted Kernel (srxd, under 50 MB)"]
        Core["srx-kernel: DAG, Leases, Breakers"]
        Pol["srx-policy: Cedar Policy Gate"]
        Sup["srx-sandbox: Supervisor Facade"]
    end

    subgraph Helpers["Isolated OS Peers and Helpers"]
        Pty["srx-pty: Session Mux + ConPTY (v0.1.0)"]
        Proxy["srx-proxy and srx-jail (v0.1.0)"]
        Oracle["srx-oracle: Hidden Tests (v0.2.0)"]
    end

    subgraph Workers["Lazy Disposable Workers"]
        W1["v0.1.0: agent, llm, vcs, lint, verify, editor, kit"]
        W2["v0.2.0: mcp, oracle, index, collab, debug, dream, ui"]
        W3["v0.3-0.4: relay, web, mobile, voice, wasm, cluster"]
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
Sharbh (Track A, 90% focus) ships in pure Rust. It holds zero dependency on companion repositories (ADR-0009, ADR-0033).

| Track / Wing | Repository | Role |
| :--- | :--- | :--- |
| **FLAGSHIP PRODUCT** (`sr / srx`) | [Tantrh/sharbh](https://github.com/Tantrh/sharbh) | Sharbh runs local code agents across six native surfaces in five monotonic Rust layers with CoW worktrees, secret-injecting srx-proxy, Cedar policies, and instant /undo rollback. |
| **GUI TOOLKIT R&D** (`pn`) | [Tantrh/prangri](https://github.com/Tantrh/prangri) | Prangri builds security-hardened Apache-2.0 UI in Shulni with F0-F5 Optical adaptive fidelity, 48-state contrast audits, and Safety Capsules behind StranglerSeam. |
| **SYSTEMS LANGUAGE R&D** (`sn / .sn`) | [Tantrh/shulni](https://github.com/Tantrh/shulni) | Shulni compiles explicit effects, lexical arenas, opaque secrets, and contracts to strict ISO C11 and WASI 0.3 for constrained boards, MCUs, Prangri UIs, and local AI. |
| **OS SUBSTRATE R&D** (`mn`) | [Tantrh/mandrh](https://github.com/Tantrh/mandrh) | Mandrh isolates autonomous agents in hardware-verified compartments with a 12-op capability ABI, sealed Tier A/B fork_world(), zero-SSH hardened Linux UKI, and channel-bound attestation (ADR-0033). |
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
| `srx-tui` | `<30 MB` | `v0.1.0` | SSH/CLI client. |
| `srx-ui` | `<= 180 MiB` PSS | `v0.2.0` | `gpui` desktop (`<= 250 MiB` `VmRSS`). |
| `srx-verify` | `<40 MB` | `v0.1.0` | `VerifyLane 0/1/2` + `cvc5`. |
| `srx-oracle`, `srx-index` | `<30 MB` / `<30 MB` | `v0.2.0` | Hidden holdouts; LRU LSP pool. |
| `srx-collab`, `srx-dream` | `<40 MB` / Lazy | `v0.2.0` | `LocalCrdtStore`, `iroh`; dream consolidation. |
| `srx-relay`, `srx-mobile` | `<25 MB` (`0 MB` idle) / `<80–140 MB` | `v0.3.0` | Lazy `srx-relay bridge` + push; iOS/Android `libsrx_mobile.{a,so}`. |
| `srx-web` | `<= 2.0 MiB` gzip | `v0.3.0` | Loopback SSR and public relay. |
| `srx-webview`, `srx-bots`, `srx-design` | Lazy (`0 MB`) / `<30 MB` / Lazy | `v0.4.0` | Out-of-process browser/PDF; self-hosted webhooks. |
| `srx-voice`, `srx-computer` | `10–15 MB` VAD / Lazy (`0 MB`) | `v0.4.0` | `Parakeet` wakes on speech; pure-Rust 3-OS AX + emulator pane. |
| `srx-wasm`, `srx-cluster` | `<25 MB` / `<50 MB` idle | `v0.4.0` | AOT `WASI 0.3`; K8s crates stay walled inside `srx-cluster`. |

Full budget details live in [design/architecture.md](./design/architecture.md).

</details>

* **Planned, not in `Cargo.lock`:** `agent-client-protocol-schema`, `lsp-types`.
* **Excluded, not in `Cargo.lock`:** `librqbit`, `rmcp`. Decision records name them as excluded or retired.

<!-- srx:sync:start:readme_adr_drawer -->
<details>
<summary><strong>Architecture Decisions (57 ADRs: 56 Accepted, 1 Proposed)</strong></summary>

Each external library sits behind a first-party Sharbh trait in [adr/README.md](./adr/README.md):

| ADR | Title | Scope |
| :--- | :--- | :--- |
| [ADR-0001](./adr/0001-ui.md) | GPU UI Framework | Desktop client (`srx-ui`), `AccessKit`, and multi-surface UI strategy |
| [ADR-0002](./adr/0002-crdt.md) | CRDT Engine | `ChangeId` provenance, single-writer per-peer COB refs, and `srx-collab` sync schema |
| [ADR-0003](./adr/0003-search.md) | Local Search Backend | `srx-index` storage and crash contract (`srx-index.db`) |
| [ADR-0004](./adr/0004-buffer.md) | Text Buffer Line | `srx-editor` text storage and offset conversions |
| [ADR-0005](./adr/0005-vt.md) | VT Parser Backend | `srx-pty` `VtBackend` trait and terminal escape parsing |
| [ADR-0006](./adr/0006-transport.md) | Agent Runtime and LLM Transport | `srx-agent` loop and `srx-llm` `LlmTransport` |
| [ADR-0007](./adr/0007-sandbox.md) | PTC and Extension Boundary | `v0.4.0` `L4` `srx-wasm`/`srx-wit` signed `WASI 0.3` plugin host (zero-`wasmtime` pure-Rust default host and optional `wasmtime = "=52.0.1"` `aot-wasmtime`), `sharbh:core@1.0.0`/`@2.0.0`, and `srx-policy` (`Cedar`, zero `OPA`/`Z3`). |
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
| [ADR-0019](./adr/0019-licensing.md) | Sole Apache-2.0 Licensing, DCO, and Sovereignty Boundary | Sole `Apache-2.0` licensing across all `Tantrh` OSS repositories (`44` workspace crates + `17` excluded `tools/srx-*` crates), `sn-base` `LLVM-exception`, DCO-only contributions, explicit `REUSE.toml`, `20`-submodule HTTPS allowlist (`6` Vyuha + `14` `apps/<name>`), and provenance notes. |
| [ADR-0020](./adr/0020-commercial.md) | Commercial Boundary, Zero-Entitlement Open Core, and Act-2 Trinity Gating | Zero-entitlement `Apache-2.0` workspace boundary, one-way `Tantrh/sharbh-enterprise` separation, Phase-1 headless seams (`AuditExporter`, `CMD_AUDIT_EXPORT`/`CMD_DIAG_BUNDLE`, `OrgMdm` ACLs, `V-INV-21` DSSE), Act-2 `Shulni`/`Prangri` proof-gate stop-loss, and `cargo xtask validate` enforcement. |
| [ADR-0021](./adr/0021-morph.md) | Adaptive Fidelity and Morphing UI Architecture | Canonical `F0`–`F5` adaptive fidelity profiles (`FF-213`–`FF-216`), uncapped display-native VRR pacing, dual `UiCore` and `UiEffects` resource leases, Three-Zone Optical Render Graph, `INV-SURF-02` `[surface]` lockdown, desktop/TUI/web Morph Sliders, and Stage-2 `Prangri` reuse. |
| [ADR-0022](./adr/0022-mesh.md) | Peer-to-Peer Compute and Inference Mesh | Default-off `srx-mesh` worker (`--features compute-mesh`), 3-ALPN mux (`iroh_blobs::ALPN`, `sharbh/mesh/1`, `sharbh/tensor/1`), `KERNEL_V7_USER_VERSION = 7` (`65` tables), decoupled `srxd` preemption, `Cedar` `inv-15a`–`inv-15f`, `DaemonRuntime::handshake` cap intersection, `0x0B00..=0x0B0F` RPCs, `FF-208`–`FF-212`, Phase 1.5 speculative decoding, and Phase 2 pipeline foundations. |
| [ADR-0023](./adr/0023-benchmarks.md) | Independent ADE Benchmark Boundary, Phase 0 Verification Tier, and Phased Rollout | Unmounted neutral benchmark repository (`<org>/<mark>`), sole `Apache-2.0` code and `CC-BY-4.0` data licenses, Phase 0 `EvidenceTier::DynamicTest` fix in `crates/srx-verify`, zero-stub CI in `.github/workflows/bench-interop.yml`, `Blocked_MissingPrereq` hooks in `crates/srx-xtask`, and zero-crypto `crates/srx-site`. |
| [ADR-0024](./adr/0024-fix.md) | Lean Unified /fix Workflow and Pure-Rust Issue/PR Pipeline | Canonical zero-dependency `srx-flow` issue and read-only PR pipeline, multi-repo `doors.rs` and `worktree.rs` parameterization, `.github/` pure-Rust script policy, aligned Issue Forms, four upgraded front-doors (`/fix`, `/triage`, `/review`, `/land`), and preservation of `ADR-0019` Decision #6. |
| [ADR-0025](./adr/0025-identity.md) | Sharbh Identity Core and Two-Vault Sync | Local `SrxId`, three-role key custody, causal DAG `IdLog`, `SRX-RK1-` Recovery Kit, two-vault `O(N)` `ChaCha20-Poly1305` sync, `srx-identity.db`, `Cedar` `inv-6`/`inv-16a`–`inv-16d`, `0x0D70..=0x0D78` RPCs, `srx id` CLI, `TvEnrollmentView`, and `FF-217`–`FF-222`. |
| [ADR-0026](./adr/0026-tdd.md) | Trinity TDD and Real-Surface UI Testing | `gpui-headless` feature isolation (`K-INV-15` zero `test-support` in `gpui-native`), real-surface oracles (`VisualTestContext`, `srx-tui` `TestBackend` plus Unix PTY `AlacrittyVtBackend`, single `srx-xtask` headless-browser smoke runner, `prangri` `OverlayDispatcher` hit-tests, `shulni` `sn_diff.rs`), and stateless `tests/*.rs` CI Red-First gate. |
| [ADR-0027](./adr/0027-vaults.md) | Sensitive Identity Vaults and Recovery Rotation | Vault `2` (`SecurityPolicy`), Vault `3` (`Secrets`), Vault `4` (`HistoryMemory`), `RecoveryKeySet` rotation, `VaultPurgeChunk` tombstones, `Cedar` `inv-16e`/`inv-16f`, `0x0D79..=0x0D7B` RPCs, and `FF-223`–`FF-225`. |
| [ADR-0028](./adr/0028-testing.md) | Trika TDD, Security Hardening, and Staging Verification | External-only PRs and `refs/heads/refinery/verified` `(tree_oid, base_oid)` staging, `srx-sys` core fail-closed I/O, `SecretDigest` in `srx-proto`, two `clippy.toml` profiles, `srx-verify` lexical scanners and CLI reuse, trusted `merge_base` replay judge, Linux `gpui-headless`, `srx-tui` PTY tests, `srx-web` CSP header tests, pure-Rust `tools/srx-xtask/src/cdp.rs` Web CDP runner, `tools/srx-xtask/src/tdd_metrics.rs` Phase 4 defect metrics engine, `shulni/adr/0008-testing.md`, `prangri/adr/0010-testing.md`, nightly `cargo-mutants` (`VerifyLane::Lane2`), and `[T1:*]` diagnostics. |
| [ADR-0029](./adr/0029-ptc.md) | Pure-Rust Programmatic Tool Calling (Code Mode) | Pure-Rust read-only `srx-ptc` `Code Mode` inside `crates/srx-wasm/src/ptc/` (`v0.1.0` Checkpoint `0G`, `FF-039`), `srx-proto::ptc` (`0x0330..=0x0339`, `CapFlags::PTC_V1 = 1 << 27`, `WORKER_ID_WASM_PTC_BYTES`), `srxd`-owned `Origin` taint, `Cedar` `AgentPolicyGate`, hybrid `9`-tool `Zone 0` discovery, and `crates/srxd/Cargo.toml` `srx-mcp` reconciliation. |
| [ADR-0030](./adr/0030-quota.md) | Subscription Quota Tracking and Multi-Account Rotation | `CapFlags::QUOTA_POOL_V1`, `0x032C..=0x032F` RPCs, `KERNEL_V9_DDL`, `TrustRing` routing, `Draining` hysteresis, `quota-panel.v1.json`, `srx-relay` `O_NOFOLLOW` range media, and tail-only `srx-mobile` `SyncBatch`. |
| [ADR-0031](./adr/0031-federation.md) | Post-Quantum X-Wing Envelopes, Stateless Federation, and Multi-Profile Isolation | `X-Wing` `envelope_ver = 2` (`identity-pqc`), stateless `OIDC/JWKS` (`EdDSA`, `ES256`, `ES384`, `RS256`, and `PS256`) and `did:web` federation (`RFC 8628`), `Cedar` `inv-16g`, `srx-identity.db` `v3`, multi-profile isolation, `0x0D7C..=0x0D7F` RPCs, and `FF-226`–`FF-228`. |
| [ADR-0032](./adr/0032-codemode.md) | Code Mode v0.2.0 Mutations, Encrypted Resume, Trace UI, and BYO MCP | `v0.2.0` extensions to pure-Rust `srx-ptc` `Code Mode` (`NG-1`–`NG-4`, `design/codemode.md`): sequential in-script mutations with LIFO `CAS` rollback, AEAD `srx-ptc-ckpt-v1` suspend/resume (`CapFlags::PTC_V2 = 1 << 33`, `CMD_PTC_RESUME = 0x0331`, `0x033A..=0x033C`, `KERNEL_V11_DDL` `ptc_checkpoints`), Client-plane operator controls (`CMD_PTC_ROLLBACK = 0x033D`, `CMD_PTC_READ_SPAN = 0x033E`, `srx ptc`, TUI `/ptc`, Web `/api/v1/ptc/*` and Operator forms), headless five-surface `srx-kit::ptc_trace::PtcTraceViewModel`, opt-in inbound BYO MCP (`srxd::ptc_mcp`, `srx mcp serve-ptc`), and syntax-only `ptc-js/v1` Lark grammar (`srx-llm/src/ptc_grammar.lark`). |
| [ADR-0033](./adr/0033-mandrh.md) | Mandrh Agentic Operating System Substrate and Sharbh Vyuha Boundary | One-way `mandrh -> sharbh` consumption, `./mandrh` submodule isolation, Two-Ring ABI, two-tier `fork_world()`, hardened zero-SSH Linux `UKI`, `Sharbh Vyuha` Zone-2 taxonomy, `Padmaraga` + `Sphatika` (`345°`) brand anchor, and reserved `srx-proto` wire hooks (`MN-0`–`MN-3`). |
| [ADR-0034](./adr/0034-rings.md) | Five-Layer Monotonic Architecture and Lean v0.1.0 Reslice | Five-layer monotonic crate topology (`L0`–`L4`), lean `v0.1.0` `21`-crate core (`CUJ 1`), `#![no_std]` Unicode guard unification in `srx-proto`, `srx-sys` Unix flag exports, `cargo xtask arch check` ratchet, and global `deny.toml` bans for `biscuit-auth`, `difftastic`, and `aya-ebpf`. |
| [ADR-0035](./adr/0035-protocols.md) | Live Multi-Protocol Runtime, Crate Walls, and Wave Staging | `CapFlags::PROTOCOL_WAVE1_V1` (`1 << 39`), `CapFlags::PROTOCOL_WAVE2_V1` (`1 << 40`), disjoint `rpc_kind` protocol ranges, `SandboxProvider::spawn_piped`, clean-room `srx-mcp` (retiring `rmcp`), `srx-proxy` sole TLS/OAuth/OTLP egress wall, unified `srx-llm` `WireProtocol`, pure-Rust OTLP/HTTP JSON, `agent-client-protocol-schema` and `lsp-types` gated on `cargo deny check`, and Wave 0/1A/1B/2A/2B staging under `ADR-0034`. |
| [ADR-0036](./adr/0036-spaces.md) | Multi-Principal Team Spaces, Cross-Device Supervision, and Zero-SQLite BlindMailbox | Separate multi-principal `SpaceMembershipDag` (`srx-kernel` `L0` re-exported by `srx-collab` `L2`), per-Space `0600` `srx-spaces.db` with `DbCustodyLock`, atomic `RemoveMemberAndRotate` with fresh DEK, two-level `O(N)` `X-Wing` wrap (`identity-pqc`), `PeerRole` mapping with `Cedar` `inv-18a`/`inv-18b`, frozen `SRX_MOBILE_ABI_VERSION = 1` via `ApprovalReceipt` digest folding and `ExtTlvEntry`, `0 B JS` `srx-web` risk-split edit-confirm with `form-action 'self'`, zero-SQLite time-rotated `0600` `srx-relay` `14 d` segments with `peek`/`ack`, `CapFlags::TEAM_SPACES_V1` (`1 << 46`), and `TEAM_SPACES_RANGE` (`0x0DC0..=0x0DCF`). |
| [ADR-0037](./adr/0037-browser.md) | Split-Tier Browser Takeover and Mandrh Viewport Protocol | Split-tier browser execution (`Static` default, opt-in `Tier A` out-of-process Chromium `Interop` with strict per-method CDP allowlist, hostile-default `Tier B` `Mandrh` `Tier1MicroVm` dirty-rect viewport stream), `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`), disjoint `VIEWPORT_RANGE` (`0x0DA0..=0x0DAF`), `Cedar` invariants `inv-19a`/`inv-19b`, `webview_action_digest_v2` payload/file binding, and persistent `0600` consumed-nonce custody in `srx-webview`. |
| [ADR-0038](./adr/0038-frontier.md) | Verified Execution, Hybrid Context Engine, and Local Zero-Gradient Rules | `v0.2.0` Track A RFC for `B1 + B4 + Lean B2`, `CapFlags` `1 << 41..=44`, `FRONTIER_RANGE` (`0x0DB0..=0x0DBF`), `KERNEL_V14_DDL` (`replay_turns_v2`, `shadow_outbox`), `srx-proto` DTOs, `srxd/src/rpc_lanes.rs` lanes, `PtcVmCheckpoint` v2, and `Tier 1` `tests/*.rs` contracts. |
| [ADR-0039](./adr/0039-grok.md) | Grok Build Development Runtime Projection | Native Grok CLI and Grok Build project files for Sharbh development, Core 7 `srx-flow` agent projection, and `hook-guard --runtime grok`. |
| [ADR-0040](./adr/0040-convergence.md) | Sharbh Vyuha v0.1.0 Convergence Architecture | `44`-crate `v0.1.0` convergence (`21 + 8 + 5 + 10 = 44`) over lazy `L2`–`L4` workers, zero-dependency `StateSyncAdapter` seam in `L4` `srx-cluster`, opt-in post-`v0.1.0` Windows `nvx` with accurate `probe_capabilities()`, `LocalCrdtStore` reconciliation, negotiated `Mandrh` `0x0D90..=0x0D98` RPC, pure-Rust plus linear-memory MVP `.wasm` evals, `KERNEL_V15_DDL` `ReviewUnit`, `6` SDLC providers, and `features/ledger.yaml` receipts. |
| [ADR-0041](./adr/0041-schema.md) | Kernel Schema Ladder | `PRAGMA user_version` history of `srx-kernel.db` (`crates/srx-store`) |
| [ADR-0042](./adr/0042-bootstrap.md) | Self-Host Bootstrap Verifier Security (Checkpoint 0C) | External immutable `N-1` verifier bundle, `ed25519_dalek` `DSSE` v1.0 bootstrap manifests and eval receipts, unified `is_bootstrap_protected_path`, scrubbed Refinery/CI launcher, and zero-dependency tool boundary. |
| [ADR-0043](./adr/0043-updater.md) | Release Code Signatures and Updater Rollback Architecture | OS release trust roots, `ReleaseTrustBundle`, `UpdateState`, `Boot Watchdog`, `UpdateRelease` Cedar policy, and non-rewindable SQLite rollback replay (`srx-proto`, `srx-policy`, `srx-store`, `srx-sys`, `srx-sandbox`, `srx`, `srxd`) |
| [ADR-0044](./adr/0044-multica.md) | Multica v0.19.0 Solo v0.1.0 Workflow Parity | Single-node Step Fence, zero-token `Silent Check` Task Wakeups, `Draft` cron merge, `.srx/tasks.toml` environments, `scrub_child_env_allowlist`, `< 150 ms` `srxd` reload, and `"srx_context_receipt_v1"` (`srx-proto`, `srx-sandbox-sys`, `srx-sandbox`, `srx-kernel`, `srx-policy`, `srx-store`, `srx-bots`, `srx-agent`, `srxd`, `srx`) |
| [ADR-0045](./adr/0045-attention.md) | Lexicographic HAVO, Lane 0 Checkers-First, and Future-Cost Badges | `KERNEL_V21_DDL` (`94` tables), `EXT_CAP_HAVO_V1`, `HAVO_RANGE` (`0x0DF0..=0x0DF5`), `srx_havo_v1` audit `ext_jcs`, `inv-havo-1..3`, `Lane 0` `Checkers-First`, `FocusTimer`, CLI (`--delivery-mode`, `srx taste`), and `Web 0 B JS` review badges (`srx-proto`, `srx-kernel`, `srx-policy`, `srx-store`, `srx-agent`, `srx-verify`, `srx-vcs`, `srx-telemetry`, `srx-kit`, `srxd`, `srx`, `srx-web`) |
| [ADR-0046](./adr/0046-ingress.md) | Edge Ingress, ScheduledGrantV1, and Managed CLI Catalog | `KERNEL_V23_DDL` (`96` tables), `EXT_CAP_EDGE_INGRESS_V1`, `EDGE_INGRESS_RANGE` (`0x0148..=0x0151`), `srx_scheduled_grant_v1` audit `ext_jcs`, `inv-sched-1..5`, `srx-bots.db` v4, `RFC 9728`/`RFC 8707` custody boundary, `FF-037` `ManagedCliCatalog`, and `jiff` timezone gate (`srx-proto`, `srx-kernel`, `srx-policy`, `srx-store`, `srx-bots`, `srx-mcp`, `srx-sandbox`, `srx-agent`, `srx-sys`, `srxd`, `srx`) |
| [ADR-0047](./adr/0047-studios.md) | Retain WebGL2 Games with Verified Engineering Narrative and References | `Sharbh Vyuha` web portals (`sharbh`, `shulni`, `prangri`, `mandrh`), `tools/srx-site`, `tools/srx-flagship`, `tools/srx-arcade`, `crates/sn-site`, `crates/pn-site`, `crates/mn-site`, and `GameNarrativeRecord` build-time validation (keeps `adr/0013-arcade.md`, `design/flagship.md`, `design/arcade.md`, and `design/optics.md` active) |
| [ADR-0048](./adr/0048-twin.md) | Stateful Runtime Twins via Mandrh `fork_world()` and Scrubbed OTLP Ingestion (`RFC-C2`) | `EXT_CAP_TWIN_V1`, `MANDRH_RANGE` `0x0D99..=0x0D9C`, `inv-twin-*` Cedar invariants, `RuntimeTwinProvider`, `4 KiB` OTLP skeleton scrubbing, snapshot diffing, `srxd` lane isolation, stale-lease reaping, and six-surface parity (`srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-sandbox`, `srx-telemetry`, `srx-verify`, `srxd`, `srx`, `srx-tui`, `srx-ui`, `srx-web`). |
| [ADR-0049](./adr/0049-speculate.md) | Speculative Drafts, Fail-Closed AC Power Gate, and Bounded Dream Worker (`RFC-H1B`) | `EXT_CAP_SPECULATE_V1`, `DREAM` range `0x0BE0..=0x0BE3`, `KERNEL_V24_DDL` (`97` tables), `PowerSourceProbe`, `inv-speculate-1..4`, `"srx_speculate_v1"` audit `ext_jcs`, `srx-dream --serve`, `srx-telemetry` counters, `srxd` lane isolation, `srx speculate` CLI, `srx diag top`, and `0 B JS` `srx-web` `/speculate` UI (`srx-proto`, `srx-sys`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-dream`, `srx-telemetry`, `srxd`, `srx`, `srx-web`). |
| [ADR-0050](./adr/0050-checkers.md) | Lane 1 Wasm Checker Lifecycle, Canonical ReplayTapeV2, and Contention-Gated OCC (`RFC-H1C`) | `EXT_CAP_CHECKER_LIB_V1`, `HAVO` tail `0x0DF6..=0x0DF8`, `KERNEL_V25_DDL` (`99` tables), `inv-checker-1..3`, `"srx_checker_lib_v1"` audit `ext_jcs`, canonical `ReplayTapeV2` unification, `srx-telemetry` counters, `srxd` broker helpers, `srx checker` CLI, and `0 B JS` `srx-web` `/checkers` UI (`srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-verify`, `srx-telemetry`, `srxd`, `srx`, `srx-web`). |
| [ADR-0051](./adr/0051-chrome.md) | Pointer-Desktop Icon-First Minimal Canvas and Anomaly-Loud Chrome | — |
| [ADR-0052](./adr/0052-envelopes.md) | Delegated Policy Envelopes, Dev/Prod Loops, and Ratified A2A Contracts (`RFC-H2`) | `EXT_CAP_DELEGATED_POLICY_V1`, `EXT_CAP_A2A_CONTRACT_V1`, `HAVO` tail `0x0DF9..=0x0DFF`, `KERNEL_V26_DDL` (`102` tables), `inv-envelope-1..5`, `"srx_envelope_v1"` audit `ext_jcs`, tighten-only overlay verification, `A2A` `TrustRank 0` gate, `srx-telemetry` counters, `srxd` `Lane::Control` revoke, `srx envelope` and `srx ratify` CLI, and `0 B JS` `srx-web` `/envelopes` UI (`srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-verify`, `srx-agent`, `srx-telemetry`, `srxd`, `srx`, `srx-web`). |
| [ADR-0053](./adr/0053-evolution.md) | Off-Box GPU LoRA Adaptation, Value Ranking, and Non-Widening Evolution (`RFC-H3`) | `EXT_CAP_EVOLUTION_V1`, `DREAM` range `0x0BE4..=0x0BE9`, `KERNEL_V27_DDL` (`105` tables), `inv-evolution-1..5`, `"srx_evolution_v1"` audit `ext_jcs`, off-box `>= 64 GiB` GPU LoRA dispatch, `ChangeValueRanker` (`SearchUsdCap <= 2x`), `cedar_smt` non-widening proof, `>= 64`-canary gate, `srxd` `Lane::Control` freeze, `srx evolution` CLI, `srx diag top` counters, and `0 B JS` `srx-web` `/evolution` UI (`srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-telemetry`, `srx-remote`, `srx-llm`, `srx-agent`, `srx-verify`, `srx-oracle`, `srx-dream`, `srxd`, `srx`, `srx-web`). |
| [ADR-0054](./adr/0054-rewrite.md) | First-Party Clean-Room Rewrite Boundary and Composite Surface Ratchet | — |
| [ADR-0055](./adr/0055-graphics.md) | Track A Graphics Policy, Live OrgMdm Surface Wiring, and Confined Shader Path Guard | Track A `Gfx-M1` opacity policy, `INV-SURF-02` lockdown, live `FsMdmPolicyLoader` surface wiring, `K-INV-15` wall checks, and confined `Gfx-M2` user shader path guard (`srx-sys`, `srx-kernel`, `srx-ui`, `srx`, `srx-xtask`). |
| [ADR-0056](./adr/0056-apps.md) | Modular Headless Application Engine Architecture | Three-layer headless engine seams (`Core 4`: `srx-editor`, `srx-pty`, `srx-webview`, `srx-kit`), `14` dedicated `Tantrh/<name>` GitHub repositories submoduled at `apps/<name>/` with live path-linked Layer 0 crates, `20`-submodule HTTPS allowlist, fail-closed capability injection, `cargo xtask wall check`, and multicall `--app` modes. |
| [ADR-0057](./adr/0057-html.md) | First-Party Agent HTML Engine | First-party `Html` execution class inside `srx-webview`, license-clean CSS subset, Layer 0 parse and layout, Layer 1 fetch and optional JavaScript, optional loopback Kitesurf `Interop`, `Cedar` `inv-19c`, and zero new workspace crates. |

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
| **Mesh, PTC, and Sensitive Vaults** | `Source-Build Experimental (0.0.1)` | Compute Mesh `srx-llm spec-plan` / `spec-run` with QUIC failover gate (`ADR-0022`); `srx-ptc` v0.2.0 AEAD checkpoints, `CMD_PTC_RESUME`, TUI `/ptc` controls, Operator web PTC forms (`0396fea7`), `srx ptc` CLI hardening (`cb54a5ab`), and live `srx-agent` resume with stdio BYO MCP; `ADR-0027` Vaults 2–4 (`0x0D79..=0x0D7B`, `inv-16e`/`inv-16f`); `ADR-0031` `X-Wing` envelope v2 with stateless `ES256` OIDC/JWKS (`680bb6d3`), `did:web` federation (`inv-16g`), and live `linked-e2e` suites (`8c611657`); opt-in `pqc_strict_tls` (`ML-KEM-768` bounds &amp; all-zero share rejection). |
| **Outliner, Sessions, and Web SSR** | `Source-Build Experimental (0.0.1)` | Multi-surface Outliner (`GPUI` `DocsOutline`, `srx-tui` peer Outliner + `BlockStack`, zero-storage `srx-web` SSR/WASM, live `srxd` `0x0818..0x081F` IPC `24ddf7de`) and bounded `srx-wasm` outliner patches with CT CAS (`9d25e2df`); unified GPUI/web concentric fidelity radii (`bb42bb66`) with Phase-B `F5 Optical` Dual Kawase and `Dormant0Hz` purge (`b45b98e5`); Sovereign `IdentityDetailView` (PQC/kiosk/`AirgapLocal` filtering), Operator-only web identity controls (`1c6eb000`), and live `srxd` E2E (`116aaaf4`); OIDC/JWKS/`did:web`/X-Wing v2/COB/`CollabDb` hardening (`bdfa27e7`); Phase 8 thread capsule keys, TUI `/collab`, unified delta relay/secret hardening (`f615ce80`), and mobile SSRF parity; `Orca` CoW worktrees (`worker --on/--inject`, `inbox ask`, `skills get`, `import orca`); Metal fused QKV/GateUp, F16 QK RoPE, batched quantized KV cache, and `O(1)` incremental decoder (`d2512c7d`); split `--mode media`/`browser` WebView IPC (`3972d88c`) and `resvg` untrusted SVG preview (`a1428ae5`); Wave 9 Phase 3 `srx-font` crispness (`fca0c4be`); approval `payload_blake3` TOCTOU binding; `srx sessions fork`, `interrupt`, `cancel-inbox`; GPUI 3-Way Merge (`crates/srx-ui/src/gpui/code.rs`). |
| **Independent confinement suite** | `Source-Build Experimental (0.0.1)` | [`Tantrh/cagebench`](https://github.com/Tantrh/cagebench) (`v0.0.3`): standalone zero-dep suite, `24` Track B probes, `16` adapters, `6/6` OS×arch CI parity (`Sharbh`: `Unmeasured` per `P-06`, [ADR-0023](./adr/0023-benchmarks.md)). |
| **Sandboxed browser labs** | `Opt-In Island` | 4-Tab [Developer Proof Studio](https://sharbh.dev/learn/studio/) (`srx-island`, `connect-src 'self'`), [Offline Receipt Verifier](https://sharbh.dev/contain/replay/) (`connect-src 'none'`), and 3D Containment Labs ([`/learn/play/metro/`](https://sharbh.dev/learn/play/metro/), [`/learn/play/vault/`](https://sharbh.dev/learn/play/vault/), [`/learn/play/breaker/`](https://sharbh.dev/learn/play/breaker/), [`/learn/play/bastion/`](https://sharbh.dev/learn/play/bastion/), [`/learn/play/pinball/`](https://sharbh.dev/learn/play/pinball/), [`/learn/play/drift/`](https://sharbh.dev/learn/play/drift/), [`/learn/play/vanguard/`](https://sharbh.dev/learn/play/vanguard/), [`/learn/play/green/`](https://sharbh.dev/learn/play/green/)). Core `sharbh.dev` routes and `gh-pages` ship `0 B` JS and `0 B` WASM. |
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
| [3D Containment Labs](https://sharbh.dev/learn/play/metro/) | Clean-room WebGL2 PBR originals (`srx-flagship`: [Metro Rail](https://sharbh.dev/learn/play/metro/), [Obsidian Vault](https://sharbh.dev/learn/play/vault/), [Vault Breaker](https://sharbh.dev/learn/play/breaker/), [Cyber Bastion](https://sharbh.dev/learn/play/bastion/), [Cyber Pinball](https://sharbh.dev/learn/play/pinball/), [Cyber Drift](https://sharbh.dev/learn/play/drift/), [Cyber Vanguard](https://sharbh.dev/learn/play/vanguard/), [Cyber Green](https://sharbh.dev/learn/play/green/), [Cyber Cue](https://sharbh.dev/learn/play/billiards/), [Cyber Bowl](https://sharbh.dev/learn/play/bowling/), [Cyber Rink](https://sharbh.dev/learn/play/hockey/), [Cyber Stack](https://sharbh.dev/learn/play/stack/), [Cyber Maze](https://sharbh.dev/learn/play/maze/), [Cyber Cycle](https://sharbh.dev/learn/play/cycle/), [Cyber Roll](https://sharbh.dev/learn/play/roll/), [Cyber Cross](https://sharbh.dev/learn/play/cross/), [Cyber Tank](https://sharbh.dev/learn/play/tank/), [Cyber Hop](https://sharbh.dev/learn/play/hop/), [Cyber Invade](https://sharbh.dev/learn/play/invade/), [Cyber Bomber](https://sharbh.dev/learn/play/bomber/), [Cyber Meteor](https://sharbh.dev/learn/play/meteor/), [Cyber Missile](https://sharbh.dev/learn/play/missile/), [Cyber Lander](https://sharbh.dev/learn/play/lander/), [Cyber Viper](https://sharbh.dev/learn/play/viper/), [Cyber Vortex](https://sharbh.dev/learn/play/vortex/), [Cyber Dig](https://sharbh.dev/learn/play/dig/), [Cyber Defend](https://sharbh.dev/learn/play/defend/), [Cyber Joust](https://sharbh.dev/learn/play/joust/), [Cyber Climb](https://sharbh.dev/learn/play/climb/), [Cyber Blitz](https://sharbh.dev/learn/play/blitz/), [Cyber Slice](https://sharbh.dev/learn/play/slice/), [Cyber Burst](https://sharbh.dev/learn/play/burst/), [Cyber Dash](https://sharbh.dev/learn/play/dash/), [Cyber Slide](https://sharbh.dev/learn/play/slide/), [Cyber Vial](https://sharbh.dev/learn/play/vial/), [Cyber Raid](https://sharbh.dev/learn/play/raid/), [Cyber Lode](https://sharbh.dev/learn/play/lode/), [Cyber Rover](https://sharbh.dev/learn/play/rover/), [Cyber Heli](https://sharbh.dev/learn/play/heli/), [Cyber Lift](https://sharbh.dev/learn/play/lift/), [Cyber Dive](https://sharbh.dev/learn/play/dive/), [Cyber Dome](https://sharbh.dev/learn/play/dome/), [Cyber Fort](https://sharbh.dev/learn/play/fort/), [Cyber Disc](https://sharbh.dev/learn/play/disc/), [Cyber Chef](https://sharbh.dev/learn/play/chef/), [Cyber Serve](https://sharbh.dev/learn/play/serve/), [Cyber Rally](https://sharbh.dev/learn/play/rally/), [Cyber Pipe](https://sharbh.dev/learn/play/pipe/), [Cyber Sweep](https://sharbh.dev/learn/play/sweep/), [Cyber Push](https://sharbh.dev/learn/play/push/), [Cyber Flip](https://sharbh.dev/learn/play/flip/), [Cyber Lock](https://sharbh.dev/learn/play/lock/), [Cyber Beam](https://sharbh.dev/learn/play/beam/), [Cyber Sort](https://sharbh.dev/learn/play/sort/), [Cyber Peg](https://sharbh.dev/learn/play/peg/), and [Cyber Pair](https://sharbh.dev/learn/play/pair/)) behind a route-scoped CSP airlock. |
| [CEDAR: BREACH Arcade](https://sharbh.dev/learn/play/cedar/) | Procedural WebGL2 containment trainer (`srx-arcade`) behind a route-scoped CSP airlock ([ADR-0013](./adr/0013-arcade.md)). |
| [cagebench Confinement Suite](https://tantrh.github.io/cagebench/) | Standalone unmounted zero-dep benchmark (`Tantrh/cagebench` `v0.0.3`, `24` Track B probes, `16` adapters, `6/6` OS×arch CI parity; `Sharbh` is `Unmeasured` per `P-06`). |

```bash
git clone https://github.com/Tantrh/sharbh.git && cd sharbh
cargo xtask docs check                                     # Verify links, counts, and style rules
cargo xtask validate                                       # Check pure-Rust layout, TOML, SVGs, and hooks
cargo test --manifest-path tools/srx-docgen/Cargo.toml     # Run zero-dependency pure-Rust doc tests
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
All `44` crates map across four releases (`21 + 8 + 5 + 10 = 44`). Sharbh self-hosts at Checkpoint `0C` (`18` crates).
<!-- srx:sync:end:readme_roadmap_summary -->

| Release | Crates | Scope | Platforms |
| :--- | ---: | :--- | :--- |
| **`v0.1.0`** *(Next)* | `21` | Lean `CUJ 1` CLI/TUI ADE: CoW worktrees, secret proxy, `srx-verify`, and signed `ADEMark` receipts. | macOS, Linux, Windows |
| **`v0.2.0`** | `+8` (`29`) | `L2`: Desktop, oracle, index, MCP, collab, debug, and dream. | macOS, Linux, Windows |
| **`v0.3.0`** | `+5` (`34`) | `L3`: Mobile, relay, web, remote, telemetry, and TV kiosk. | iOS, Android, Web, TV |
| **`v0.4.0`** | `+10` (`44`) | `L4`: Voice, webview, bots, computer use, WASM, cluster, and design. | AX, WASI, optional K8s |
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

The **Sharbh Trika** pairs [**Sharbh**](https://sharbh.dev/) (`sr` / `srx`, center) with two wing repositories: [**Shulni**](https://shulni.dev/) ([GitHub](https://github.com/Tantrh/shulni), `sn` / `.sn`, left wing), a systems and UI language emitting strict ISO C11 and `WASI 0.3`, and [**Prangri**](https://prangri.dev/) ([GitHub](https://github.com/Tantrh/prangri), `pn`, right wing), a security-hardened Apache-2.0 Shulni (`.sn`) UI toolkit for every screen per `ADR-0003`. Together with [**Mandrh**](https://mandrh.dev/) ([GitHub](https://github.com/Tantrh/mandrh), `mn`, capability-isolated Agentic OS substrate per `ADR-0033`), all four repositories form the **Sharbh Vyuha**. See [brand/ICONOGRAPHY.md](./brand/ICONOGRAPHY.md) for asset standards and [brand/social/README.md](./brand/social/README.md) for platform brand kits.

---

## Documentation

<!-- srx:sync:start:readme_docs_table -->
| Doc | Contents |
| :--- | :--- |
| [principles/README.md](./principles/README.md) | 15 normative core principles (`P-01`–`P-15`), Rank 1–4 precedence, and literature backing. |
| [design/roadmap.md](./design/roadmap.md) | `v0.1.0`–`v1.0.0` crate partition (`21 + 8 + 5 + 10 = 44`), exit gates, and pre-kickoff freeze checklist. |
| [specs/README.md](./specs/README.md) | 10 normative Rust crate specifications, workspace DAG, and config map. |
| [design/architecture.md](./design/architecture.md) | Master system architecture, CUJs, alternatives, NFRs, and file-by-file plan. |
| [features/matrix.md](./features/matrix.md) | Cross-ADE feature matrix, token-overhead matrix, and auth-rotation matrix. |
| [adr/README.md](./adr/README.md) | 57 Architecture Decision Records (56 accepted, 1 proposed) and exit triggers. |
| [AGENTS.md](./AGENTS.md) | Clean-room rules, license allowlist, Mermaid standard, and ASD-STE100 rules. |
<!-- srx:sync:end:readme_docs_table -->

<details>
<summary><strong>Research, Competitive Audit, and Packaging Index</strong></summary>

<!-- srx:sync:start:readme_research_drawer -->
* [principles/README.md](./principles/README.md) — 15 normative core principles (`P-01`–`P-15`), conflict precedence, and literature backing.
* [dossiers/README.md](./dossiers/README.md) — Master index of 1274 tool dossiers, 3 Room A source-inspected audits, and 23 `anomalyco` projects.
* [design/landscape.md](./design/landscape.md) — 16-track verdict ledger (`287 Supersede`, `67 Foundation`, `778 Interop`, `142 Disqualified`), crate audit, and threat model.
* [features/README.md](./features/README.md) — 38 feature docs (`34` subsystem specs, `matrix.md`, `freeze.md`, `unified.md`, and `wishlist.md`).
* [research/README.md](./research/README.md) — 692 verified academic papers (`catalog.yaml`, `papers.yaml`, `references.bib`, and 12 domain briefs).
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
* [design/ptc.md](./design/ptc.md) — Pure-Rust read-only `srx-ptc` Code Mode (`v0.4.0`, `FF-039`), hybrid discovery, and VM taint tracking.
* [design/codemode.md](./design/codemode.md) — Code Mode `v0.2.0` extensions (`ADR-0029`, proposed `ADR-0032`): sequential mutations, AEAD resume, trace UI, and BYO MCP.
* [design/blobs.md](./design/blobs.md) — Content-verified blob and BitTorrent distribution (`srx-blob`, `ADR-0016`).
* [design/inference.md](./design/inference.md) — Local-first hybrid LLM inference (`ADR-0011`), `WeightCasStore`, and KV telemetry.
* [design/quota.md](./design/quota.md) — Subscription quota tracking (`31 d`), sticky multi-account rotation, `TrustRing` policy, and `v0.1` minimal 3-tool canvas (`ADR-0030`).
* [design/sovereignty.md](./design/sovereignty.md) — Hostile-takeover and copyright-claim defense across Sharbh, Shulni, and Prangri.
* [design/labs.md](./design/labs.md) — External Room A reference corpus in `SharbhLabs`, `Tantrh` rival cleanup, and zero-code-reuse boundary.
* [design/airgap.md](./design/airgap.md) — Zero-RF air-gap operation and offline transfer bundles.
* [design/proximity.md](./design/proximity.md) — Orthogonal BLE 5 proximity mesh DTN for offline sync.
* [design/swarm.md](./design/swarm.md) — Swarm command lifecycle, functional roles, and merge orchestration.
* [design/settings.md](./design/settings.md) — Cross-ADE application settings, sensible defaults, and keybindings matrix.
* [design/journeys.md](./design/journeys.md) — End-to-end developer workflow and journey analysis.
* [journeys/README.md](./journeys/README.md) — Executable developer journeys, 6-surface contracts, and SVG wireframe atlases.
* [design/portal.md](./design/portal.md) — Unified web platform design (`tantrh.github.io/sharbh`, `sharbh.dev`, `app.sharbh.dev`).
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
* [design/sublime.md](./design/sublime.md) — Sublime Text core editing parity specification after `v0.1.0`.
* [design/outliner.md](./design/outliner.md) — Clean-room Logseq Outliner Core after `v0.1.0` (`FF-227`–`FF-230`), peer `MainStage` view, dual-grammar parser, and multi-surface parity.
* [design/morph.md](./design/morph.md) — Core auto-detected Morphing UI (`F0`–`F4`), uncapped VRR refresh, and dual `UiCore`/`UiGlamour` leases.
* [design/voice.md](./design/voice.md) — Trika verbal identity kit (`brand/VOICE.md`), locked taglines, phonetics, and `Apache-2.0` copy rules.
* [design/t3code.md](./design/t3code.md) — T3 Code parity and minimal thread-first workbench delta after `v0.1.0` (seven internal tools).
* [design/zed.md](./design/zed.md) — Zed Editor and Zed Delta parity specification after `v0.1.0`.
* [design/opencode.md](./design/opencode.md) — Minimal session-first OpenCode Desktop and Mobile surfaces after `v0.1.0` (`FF-179`–`FF-186`) and five isolated internal tools.
* [design/antigravity.md](./design/antigravity.md) — Minimalist high-speed Antigravity workbench, 4-tool contextual pane, and 7-surface rollout.
* [design/showcase.md](./design/showcase.md) — "Attack vs. Contain" live showcase (`sharbh.dev/contain/` and `srx demo`).
* [design/replay.md](./design/replay.md) — Phase 2 RFC for `srx demo --card` proof cards and isolated `/contain/replay/` DSSE receipt verification.
* [design/demo.md](./design/demo.md) — Phases 3-6 RFC for hero containment teaser, 2026 threat permalinks, live `srx demo`, Replay tamper demo, and offline HTML reports.
* [design/testing.md](./design/testing.md) — Trika TDD and real-surface UI testing standard across `sharbh`, `prangri`, and `shulni`.
* [design/workflows.md](./design/workflows.md) — Parallel agentic development workflows and merge choreography.
* [design/fix.md](./design/fix.md) — Lean unified `/fix` workflow and pure-Rust `srx-flow` issue and read-only PR pipeline across the Trika.
* [design/brand.md](./design/brand.md) — Dedicated design system specification backing `./brand/`.
* [design/font.md](./design/font.md) — Clean-room `Apache-2.0` Nerd Font suite specification (`tools/srx-font`, `ADR-0012`).
* [design/manikya.md](./design/manikya.md) — Sharbh Manikya (Ruby) brand identity, palette rules, and surface marks.
* [design/onboarding.md](./design/onboarding.md) — Trika open-source developer onboarding across `sharbh`, `prangri`, and `shulni`.
* [design/reference.md](./design/reference.md) — Source-verified reference and task documentation design.
* [design/reliability.md](./design/reliability.md) — Cross-surface UI reliability, bounded widgets, and `gpui_app.rs` split.
* [design/rings.md](./design/rings.md) — Sharbh five-layer ADE architecture and lean `v0.1.0` cut.
* [design/linkedin.md](./design/linkedin.md) — Tantrh LinkedIn presence across Sharbh Vyuha (4 feeds, 8 entities, federated per-repo assets).
* [design/vyuha.md](./design/vyuha.md) — Eight-repository `Sharbh Vyuha` consolidation design (`sharbh`, `shulni`, `prangri`, `mandrh`, `hub`, `catalog`, `gateway`, `.github`).
* [design/roam.md](./design/roam.md) — Pi Roam multiplayer workspace parity across Places, Things, RBAC, Chat Mode, Canvas, Widgets, and A2A.
* [design/protocols.md](./design/protocols.md) — Multi-protocol live runtime (`MCP`, `ACP`, `LSP`, `OTLP/HTTP`, `ADR-0035`).
* [design/toolkit.md](./design/toolkit.md) — Sharbh-to-Prangri GUI toolkit parity and post-`G14` trigger.
* [design/bots.md](./design/bots.md) — Multi-profile bots and approval-gated automations (Phase 0 `L4` fixes and lean `v0.2`).
* [design/frontier.md](./design/frontier.md) — Frontier-defeat ADE north-star architecture (`B1`–`B4`, five-plane closed loop).
* [design/hardening.md](./design/hardening.md) — `v0.1.0` security and protocol fixes across SQLite WAL, replay, mobile, PTY, and preview isolation.
* [design/spaces.md](./design/spaces.md) — Multi-principal team Spaces (`ADR-0036`), cross-device supervision, and `14 d` `BlindMailbox` (`v0.3`).
* [design/browser.md](./design/browser.md) — Split-tier browser takeover and `Mandrh` `Tier1MicroVm` viewport protocol (`v0.4`).
* [design/assurance.md](./design/assurance.md) — Preventive Track A security controls (`SRX-ASSURE-01..03`, `05..08`) and offline `srx verify gate` receipts.
* [design/convergence.md](./design/convergence.md) — Sharbh Vyuha `v0.1.0` `44`-crate convergence architecture (`ADR-0040`).
* [design/reality.md](./design/reality.md) — Closed-loop reality-to-proof ADE architecture brief.
* [design/review.md](./design/review.md) — Review units with proof metadata (`RFC-A` / `B3-Review`).
* [design/havo.md](./design/havo.md) — Active non-normative Vyuha 18-capability and Lexicographic `HAVO` umbrella map.
* [design/attention.md](./design/attention.md) — Lexicographic `HAVO`, `Lane 0` `Checkers-First`, and future-cost badges (`RFC-H1`).
* [design/speculate.md](./design/speculate.md) — Opt-in AC-only Speculative Drafts and bounded `srx-dream` worker (`RFC-H1B`, draft).
* [design/checkers.md](./design/checkers.md) — `Lane 1` `.wasm` checker lifecycle, canonical `ReplayTapeV2`, and gated OCC (`RFC-H1C`).
* [design/envelopes.md](./design/envelopes.md) — Delegated Policy Envelopes, dev/prod loops, and ratified A2A contracts (`RFC-H2`, draft).
* [design/evolution.md](./design/evolution.md) — Off-box GPU LoRA, value ranking, and non-widening evolution (`RFC-H3`).
* [design/storage.md](./design/storage.md) — Lean disk-bounded developer workflow across the four repositories.
* [design/switchblade.md](./design/switchblade.md) — Deep-link ingress and fast palette summon.
* [design/contracts.md](./design/contracts.md) — Cross-repo contracts and expand-migrate-contract DAGs.
* [design/repro.md](./design/repro.md) — Causal incident reproducers and counterfactual replay.
* [design/twin.md](./design/twin.md) — Stateful runtime twins via `Mandrh` `fork_world()` and scrubbed `OTLP` ingestion (`RFC-C2`).
* [design/multica.md](./design/multica.md) — Solo `v0.1.0` Multica `v0.19.0` clean-room parity design (`KERNEL_V19`).
* [design/ingress.md](./design/ingress.md) — Edge ingress and external automation RFC (`v0.2.0`).
* [design/editorial.md](./design/editorial.md) — Five-site editorial redesign (draft).
* [design/websites.md](./design/websites.md) — Five-website polish, parity, and zero-JS static generator architecture.
* [design/minimal.md](./design/minimal.md) — Pure-canvas ephemeral chrome across six surfaces (`ChromePosture::Canvas` default).
* [design/optics.md](./design/optics.md) — Flagship WebGL2 cinema optics overhaul (`TRON: Legacy` and `TRON: Ares` look-dev).
* [design/updater.md](./design/updater.md) — Release code signatures (`SSHSIG`, TUF, DSSE) and updater rollback architecture.
* [design/bootstrap.md](./design/bootstrap.md) — Self-host bootstrap verifier security (draft, `ADR-0042`).
* [design/branding.md](./design/branding.md) — Cross-site branding alignment notes (draft).
* [design/games.md](./design/games.md) — Grounded WebGL2 game narratives, CUJ 3 track hubs, and build-time reference checks (`ADR-0047`).
* [design/autodetect.md](./design/autodetect.md) — Zero-config host auto-discovery and quota setup (draft).
* [design/canvas.md](./design/canvas.md) — Minimal canvas and adaptive FX design (draft).
* [design/critique.md](./design/critique.md) — Consolidated review report for host auto-discovery.
* [design/graphics.md](./design/graphics.md) — Graphics policy, Track A opacity, and Trika routing (draft).
* [design/graphics-review.md](./design/graphics-review.md) — Consolidated 5-stage review report for graphics policy.
* [design/rewrite.md](./design/rewrite.md) — Clean-room rewrite boundary and composite surface ratchet (draft).
* [design/audit.md](./design/audit.md) — Consolidated 5-stage review report for clean-room rewrite boundary.
* [design/apps.md](./design/apps.md) — Modular headless application engine architecture and standalone graduation (ADR-0056).
* [design/catalog.md](./design/catalog.md) — Five-site feature and design audit and modular apps showcase (draft).
* [design/verdict.md](./design/verdict.md) — Consolidated 5-stage review report for modular headless application engines.
* [design/grounding.md](./design/grounding.md) — Reply grounding, typed presentations, condition restarts, and mandatory tool why (draft).
* [design/html.md](./design/html.md) — First-party agent HTML engine, license-clean CSS subset, and Cedar inv-19c (ADR-0057).
* [design/orca.md](./design/orca.md) — Clean-room Orca surface, worktree lifecycle, and workflow parity.
* [design/recast.md](./design/recast.md) — Clean-room open-source walkthrough and pure-Rust rewrite workflow (/recast).
* [design/remediation.md](./design/remediation.md) — Tantrh 27-repository architecture remediation design (draft).
* [design/moments.md](./design/moments.md) — Experiential product moments and 10-minute launch demo map (draft).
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

* **Follow releases:** Star or Watch this repository and track [Releases](https://github.com/Tantrh/sharbh/releases).
* **Contribute & security:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) · [CONDUCT.md](./CONDUCT.md) · [GOVERNANCE.md](./GOVERNANCE.md) · [MAINTAINERS.md](./MAINTAINERS.md) · [SUPPORT.md](./SUPPORT.md) · [CHANGELOG.md](./CHANGELOG.md).
* **Writing standard:** All Sharbh documentation follows Simplified Technical English (`ASD-STE100 Issue 9`) with zero bundled copyrighted dictionary files.
