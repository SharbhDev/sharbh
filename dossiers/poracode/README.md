# Poracode

* **Category:** Section 2. Multi-Agent Orchestrators & Worktree Control Planes
* **Source / Distribution:** [Porabuild/Poracode](https://github.com/Porabuild/Poracode) *(`poracode.com`, also searched as Paracode)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified, `Copyright 2025-present Serhii Vecherenko`)
* **Language / Stack:** **TypeScript + Rust + Swift + Kotlin** Electron desktop, standalone server, TUI, and mobile multi-agent orchestrator (`src/`, `tui/`, `native/`, `protocol/`, `packages/agents-usage`, `packages/codex-protocol`, `packages/poracode-cli`, `android/`, `ios/`, `chrome-extension/`, `docs/`, `packaging/`, `build/`, `tests/`, `.agents/`, `.claude/`, `SECURITY.md`, `skills-lock.json`, `bun.lock`, `bunfig.toml`, `turbo.json`, `.oxlintrc.json`, `.oxlintrc.type-aware.json`, `vitest.perf.config.ts`, `LICENSE`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **Poracode** (`Porabuild/Poracode`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `Porabuild/Poracode` | SPDX `Apache-2.0` | release `v2.0.0-nightly.202612261830` | stars `129` | pushed `2026-12-26` | verified `2026-12-27` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `poracode` launcher (`packages/poracode-cli`, `npx poracode@nightly`, `install.sh`, `install.ps1`). |
| **TUI** | Full | Ships `tui/` terminal interface; CLI/TUI paths require Node.js `20.11+` and `libatomic1` on minimal Linux. |
| **Desktop GUI** | Full | Electron desktop (`dist/main/main.cjs`) on macOS DMG, Windows NSIS, and Linux AppImage/`.deb`/`.pacman`. |
| **IDE** | Partial | Embeds Monaco editor with LSP support, diffs, PR reviews, and `.agents/`/`.claude/` configs. |
| **Web** | Full | Standalone server (`dist/main/server.cjs`, no Electron or Node.js required) serves PWA/browser client. |
| **Mobile** | Full | Native `ios/` (Swift) and `android/` (Kotlin) companion clients pair over QR/mDNS or relay. |
| **Tablet** | Partial | Shared mobile/web responsive clients; no dedicated tablet-only layout documented. |
| **TV** | None | No wallboard or 10-foot TV display documented. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `129` stars, `17` forks, and `2` open issues on `Porabuild/Poracode` (created `2026-03-30`, default branch `master`).
* **Verified nightly cadence:** `v2.0.0-nightly.202612261830` (`2026-12-26`), `v2.0.0-nightly.202612252332` (`2026-12-26`), `v2.0.0-nightly.202612241928` (`2026-12-24`), and `v2.0.0-nightly.202612221026` (`2026-12-22`); `package.json` declares `2.0.0`, while `README.md` notes 2.x stable is not yet published.
* **Environment variables:** `PORACODE_CHANNEL=nightly`, `PORACODE_VERSION`, `PORACODE_TELEMETRY_ENABLED=0`, `DO_NOT_TRACK=1`, `PORACODE_ALLOW_PLAINTEXT_LAN=1`, `PORACODE_REMOTE_TLS_CERT`, `PORACODE_REMOTE_TLS_KEY`, `PORACODE_REMOTE_TRUSTED_PROXIES`, `PORACODE_LOG_LEVEL`, `PORACODE_REMOTE_ACCESS_PORT`, `GROK_BUILD_API_KEY`, and `CURSOR_API_KEY`.
* **Native helper binaries (`package.json`):** `credstore`, `hostdb-writer`, `hostd`, `chrome-native-host`, `usage-scanner`, `hook`, `pty-job-owner`, `execd`, `relay`, `service-launcher`, `wslfs`, `wslexec`, `forge-http`, `computer-use-helper`, and `mcp-relay`.

---

## Core Concepts and Technical Mechanisms

* **Multi-agent side-by-side orchestrator (`src/`, `tui/`):** Drives `14+` coding agents (`Claude`, `Codex`, `OpenCode`, `Gemini`, `Grok Build`, `Kimi Code`, `Qwen Code`, `Pi`, `Qoder`, `Factory Droid`, `Antigravity`, `Command Code`, `Copilot`, `fx`) plus any `ACP` registry agent.
* **Infinite threads and split layouts:** Mixes terminal-native TUI sessions and structured chat panes across arbitrary horizontal and vertical splits while background threads continue running.
* **Crossagents delegation:** Routes subtasks from one provider thread into another with streaming subagent output and per-task-type routing rules.
* **Built-in MCP app controls (`mcp-relay`):** Exposes internal MCP servers so agents create threads, manage Git worktrees, commit, open/merge PRs, schedule runs, install skills, and change app settings.
* **Agent Experiments and AI judge:** Dispatches one prompt across parallel worktrees, scores diffs and answers with an AI judge, and merges or opens a PR for the winner.
* **Standalone headless server (`dist/main/server.cjs`, `hostd`):** Runs the backend without Electron or Node.js so desktop, PWA, `ios/`, and `android/` clients share one host.
* **Remote SSH and WSL routing (`wslfs`, `wslexec`):** Installs the runtime over SSH onto remote hosts and routes Windows/WSL commands through separate filesystem and exec helpers.
* **Checkpoints and rollback:** Rewinds conversation state and file trees to earlier turns, warning when another active thread shares the same checkout.
* **On-device voice and live usage (`packages/agents-usage`):** Runs local Whisper dictation with optional GPU acceleration and tracks session/weekly provider quotas across subscriptions.
* **Built-in browser, Monaco, and extension (`chrome-extension/`, `chrome-native-host`):** Pairs an in-app browser, Monaco editor with LSP, and Chrome native messaging bridge inside the desktop shell.
* **Relay-bound remote security (`protocol/`, `SECURITY.md`):** Uses loopback-only default bind, scope presets (`operator`/`viewer`), rotating 24h/30-day tokens, QR leaf SHA-256 pinning (native clients only), and relay-bound tokens (`lcb1_...`).
* **Why Sharbh supersedes it:** Sharbh replaces Electron + Monaco + Bun/Node.js + separate Swift/Kotlin/Chrome codebases with one pure-Rust `Apache-2.0` 6-surface `srx-kit`/`srxd` runtime, replaces acknowledged-MITM relay with true E2EE `iroh`, and replaces AI-judge scoring with sealed `Blind Oracle` (`srx-oracle`).

```mermaid
flowchart LR
    UI["Electron / PWA / iOS / Android"] --> Server["Poracode Server (hostd / server.cjs)"]
    Relay["Self-Hostable Relay (lcb1_ Bound Token)"] --> Server
    Server --> PTY["pty-job-owner & execd Helpers"]
    PTY --> Agents["14+ CLI / ACP Agents (Worktrees)"]
    MCP["mcp-relay (Self-Steering App Controls)"] --> Server
    Sharbh["Sharbh Core (srxd + srx-ui + iroh E2EE)"] --> Oracle["srx-oracle (Blind Oracle Gates)"]
```

---

## Release Notes and Feature Evolution

* **`v2.0.0-nightly.202612261830` (`2026-12-26`, `129` stars, `Apache-2.0`):** Active nightly stream shipping nearly daily builds (`2026-12-22`, `2026-12-24`, `2026-12-25`, `2026-12-26`); stable `2.0.0` archives are not yet released (`PORACODE_CHANNEL=nightly`).
* **Rapid feature expansion (`createdAt: 2026-03-30`):** Grew in nine months to a `99 MB` multi-language monorepo spanning TypeScript (`48.2 MB`), Rust (`26.8 MB`), Swift (`10.5 MB`), and Kotlin (`9.7 MB`).
* **Security hardening trail (`SECURITY.md`):** Documents landed fixes (`b3447038b`, `fd2f0fef2`, `fcb206e8e`) closing S1–S9 findings including plaintext `0.0.0.0` binds, unauthenticated port forwards, 30-day non-rotating tokens, missing audit logs, and `X-Forwarded-For` spoofing.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Host JSON config (`--host`, `--port`, `--config`), `skills-lock.json`, `.env.example`, `bunfig.toml`, `docs/TELEMETRY.md`, and `docs/STANDALONE_SERVER.md`.
* **Trust & privacy defaults:** Opt-in-only telemetry (`PORACODE_TELEMETRY_ENABLED=0`, `DO_NOT_TRACK=1`), loopback default bind, `operator` vs. read-only `viewer` pairing ceilings, `Content-Security-Policy: sandbox` on served images, and SVG served as `attachment`.
* **Keybindings:** Supports split-pane navigation, keystroke-triggered local Whisper voice dictation, and terminal/chat switching inside Electron and `tui/`.

---

## Developer Workflow Analysis

1. **Launch parallel threads:** Group branches by Git worktree and mix CLI/TUI agents alongside ACP chat agents in split layouts.
2. **Delegate or compare:** Route subtasks via Crossagents or run Agent Experiments across worktrees with an AI judge before merging.
3. **Review and ship:** Inspect diffs in Monaco/LSP, open in-app PRs, and let automation watch checks and merge.
4. **Follow remotely:** Pair phone (`ios/`/`android/`) or PWA clients via QR fingerprint pinning or self-hosted relay for notifications and approvals.
5. **Recover safely:** Rewind threads with Checkpoints & Rollback when an agent corrupts code.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `129` stars, `17` forks, and `2` open issues on `Porabuild/Poracode` (`Apache-2.0`).
* **Codebase footprint:** `TypeScript 48.2 MB`, `Rust 26.8 MB`, `Swift 10.5 MB`, `Kotlin 9.7 MB`, `JavaScript 3.8 MB`, `CSS 367 KB` (`vitest.perf.config.ts` exists in-tree).
* **Idle RAM, cold start & pane latency:** `Unmeasured` inside the Sharbh benchmark harness (Sharbh enforces `<= 180 MiB` PSS whole-ADE budget).

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-27`; inspect GitHub Security Advisories, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Acknowledged relay MITM (`T7`):** `SECURITY.md` states honestly that the self-hostable relay terminates TLS and remains a full MITM at token scope (`lcb1_...` stops off-relay replay only, not relay compromise).
* **Unauthenticated mDNS TXT & Web/PWA pinning gap:** `_poracode._tcp` mDNS records are unauthenticated; Web/PWA clients cannot pin self-signed LAN leaf fingerprints directly.
* **Self-steering MCP blast radius:** Built-in MCP controls let agents alter settings, schedule runs, install marketplace packages, and merge PRs unless scoped tightly.
* **Pre-2.0 stable gap:** Users must install the nightly channel (`PORACODE_CHANNEL=nightly`) to get the standalone CLI/server archives.

---

## Architectural Trade-offs and Limitations

* **Multi-runtime sprawl vs. single Rust binary:** Coordinating Electron, Bun/Node.js, `15+` native helpers, Monaco, Swift, Kotlin, and a Chrome extension carries steep maintenance cost compared with Sharbh's single pure-Rust workspace.
* **Wrapping external CLIs vs. native kernel:** Brings 14+ BYO agent CLIs fast, yet inherits inconsistent sandboxes, token formats, and Node.js/glibc dependencies (`libatomic1`).
* **AI-judge Experiments vs. deterministic verification:** LLM judges help quick ranking, though they remain non-deterministic and vulnerable to persuasion compared with Sharbh's sealed `Blind Oracle` (`srx-oracle`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`Apache-2.0`** license and exemplary `SECURITY.md` threat model. | Small community (`129` stars, `17` forks) and nightly-only 2.x train. |
| Broad UX parity (desktop, TUI, server, iOS, Android, SSH, Whisper, MCP). | Heavy Electron + Monaco + Bun/Node.js + 15-helper multi-lang stack. |

| Opportunities | Threats |
| :--- | :--- |
| Clear demand for one unified BYO-subscription agent window. | Rapidly crowded category (`MyAgents`, `Agentastic`, `Emdash`, `Paradev`). |
| Honest security posture differentiates from casual Electron wrappers. | Relay MITM (`T7`) and nightly churn slow strict enterprise adoption. |

* **Strategic takeaway:** Respect Poracode's written threat model and cross-surface ambition, yet **`Supersede`** its Electron/multi-runtime stack with pure-Rust `Apache-2.0` `srxd`, `srx-ui`, E2EE `iroh`, and `srx-oracle`.

---

## Competitive Positioning and TCO

| Dimension | Poracode (`v2.0.0-nightly`) | MyAgents | Agentastic.dev | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** *(since v0.6.0)* | Split / Proprietary app | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Supersede`** | **`Supersede`** | **`Supersede`** | Core platform |
| Implementation lang | TS + Rust + Swift + Kotlin | Tauri 2 + Rust + TS | SwiftUI + prebuilt CLI | Pure Rust (`srx-kit`/`srxd`) |
| Remote transport | Relay-bound TLS (ack. MITM) | E2EE AgentNet | Cloud `dt.app` / Slack | True E2EE `iroh` P2P |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS software; users pay BYO agent subscriptions/API keys plus optional self-hosted server/relay hosting.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Developer:** Wants one window mixing terminal agents, structured chat panes, Monaco diffs, and local Whisper voice across parallel Git worktrees.
* **Platform engineer:** Wants a self-hostable standalone server (`dist/main/server.cjs`) with SSH remote runtimes, explicit scope ceilings, and zero forced cloud telemetry.
* **Security operator:** Wants documented threat boundaries (`S1–S9`, `T7`), JSONL audit logs, rotating tokens, and clear disclosures of relay MITM and Web/PWA pinning gaps.
* **Switching costs and lock-in:** Low-to-moderate — BYO agent subscriptions and Git worktrees migrate cleanly, though custom Crossagents routing rules and scheduled workflows need re-creation.

---

## STRIDE Threat Model

| Category | Risk in Poracode (`v2.0.0-nightly`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged `_poracode._tcp` mDNS LAN host | Verify device identity over E2EE `iroh` keys |
| **Tampering** | Compromised relay intercepts TLS stream (`T7`) | Eliminate relay TLS termination via E2EE `iroh` |
| **Repudiation** | Unaudited setting edits by self-steering MCP | Require `Cedar` gates and signed audit logs |
| **Information Disclosure** | Exposed agent usage/prompt data on relay | Keep prompts local; scrub telemetry by default |
| **Denial of Service** | Unbounded parallel agent/helper processes | Enforce `srxd` memory/admission broker budgets |
| **Elevation of Privilege** | MCP tool installs untrusted skill or alters policy | Apply `TrustRank` non-amplification and human gates |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Self-hosted relay compromise (`T7`) | High | Low | Full session takeover at token scope | Relay audit/anomaly alert | Revoke sessions immediately and rotate creds |
| Shared-tree rollback warning ignored | Medium | Medium | Clobbered edits in peer thread | Rollback warning prompt | Isolate every thread in CoW/Git worktree |
| Nightly build regression | Medium | High | Broken CLI/UI/server helper | Release qualification check | Pin prior `PORACODE_VERSION` tag |
| Missing `libatomic1` on minimal Linux | Low | Medium | Bundled Node.js CLI/TUI fails | Startup error check | Install `libatomic1` or use server-only path |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Individual and small-team power users running multiple BYO AI coding agents daily. |
| **Positioning & Messaging** | Markets "One window for all your AI coding agents" (`poracode.com`). |
| **Distribution & Acquisition Channels** | Distributed via `Porabuild/Poracode` (`129` stars), GitHub nightlies, `install.sh`/`ps1`, and `npx`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); BYO agent subscriptions and API keys. |
| **Sales Motion & Adoption Loop** | Zero-telemetry posture and 14+ instant CLI integrations attract multi-agent hackers. |
| **Ecosystem, Partnerships & Moats** | ACP registry support, written `SECURITY.md`, and mobile/PWA companion breadth. |
| **Retention, Expansion & Risks** | Heavy multi-language stack (`99 MB`) and nightly-only 2.x train risk bus-factor drag. |

### Sharbh Counter-GTM Playbook

* **True E2EE over acknowledged MITM:** Highlight zero-trust `iroh` P2P remote control vs. TLS-terminating relay (`T7`).
* **Single pure-Rust runtime:** Replace Electron + Monaco + Bun/Node.js + 15 helpers with one `<= 180 MiB` PSS binary family (`srx`, `srxd`, `srx-ui`).
* **Deterministic grading:** Replace AI-judge Agent Experiments with sealed `Blind Oracle` checks (`srx-oracle`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Poracode Effective Today

* Delivers rare **`Apache-2.0`** multi-surface breadth (desktop, TUI, server, iOS, Android, SSH, WSL, Whisper) paired with a sharp, honest `SECURITY.md` remote-access threat model.

### 2. How Sharbh Outperforms or Uses It

* **Pure-Rust unified stack (`srx-kit`, `srx-ui`, `srx-pty`, `srxd`):** Eliminates Electron, Monaco, Bun/Node.js, and helper sprawl under `Apache-2.0` (`ADR-0006`).
* **True E2EE remote access (`srx-collab`, `iroh`):** Removes the relay TLS-termination trust gap (`T7`).
* **Policy-gated app-control MCP (`srx-mcp::app_control`, `srx mcp app-control`):** Connects to live `srxd` RPC with `plan` and `airgap` defaults. Exposes threads, chats, backends, schedules, subagents, diffs, comments, workspaces, forks, tasks, approvals, pairing, machines, customizations, and diagnostics.
* **Fail-closed remote leases (`srx-remote::forward`, `srx-relay::sni`):** Persists redacted `0600` `FF-003` leases via `forward-check`, `forward-list`, and `forward-revoke`. Validates via `srx relay preview-check`; `srx-relay serve --preview-state-dir --preview-reload-ms` updates routes live.
* **Transactional SSH env sync (`srx-remote::env_sync`):** Persists `0600` snapshots, diffs, and validates SSH environment changes via `srx machine env-sync`. Operators audit or remove targets via `env-list` and `env-clear`.
* **Verified WSL and remote layouts (`srx-remote::wsl`, `srx-remote::layout`):** Enforces `vsock`-only SHA-256 WSL checks via `srx machine wsl-check` and declarative layout validation via `srx machine layout-check`.
* **Offline local voice (`srx-voice`, `srx voice`):** Runs zero-GPL G2P, offline STT/TTS, airgap audio guards, and action barriers via `srx voice self-test`, `dictate`, `phonemize`, and `check`.
* **Signed SSH activation and loopback OAuth (`srx-remote::ssh`, `srx-remote::oauth`):** Verifies Ed25519 remote upgrades with rollback via `srx machine ssh-check` and loopback PKCE `S256` via `oauth-check`.
* **DevContainers and cloud leases (`srx-remote::devcontainer`, `srx-remote::cloud`):** Checks `devcontainer.json` trust grants via `srx machine devcontainer-check`. Manages persistent redacted cloud leases via `cloud-provision`, `cloud-list`, and `cloud-reap`.
* **Federated dispatch and archives (`srx-remote::dispatch`, `srx-remote::archive`):** Validates `--on` dispatch and Cargo offload via `srx machine dispatch-check`. Packs and verifies deterministic archives via `archive-pack` and `archive-verify`.
* **Parallel blind-oracle experiments (`srx-kernel::experiment`, `srx-oracle::experiment`):** Evaluates isolated candidate worktree arms in parallel via `srx verify experiment`.
* **Visual action overlays (`srx-computer::overlay`):** Enforces `INV-GUI-10` redaction masks and verifies guard paths via `srx computer self-test` and `srx computer overlay-demo`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Terminating TLS on an intermediate relay server that can read or hijack live agent sessions.
* Letting agents rewrite application settings, install marketplace code, and merge PRs without `Cedar`/`TrustRank` boundaries.
* Shipping heavyweight multi-runtime desktop shells dependent on Node.js `20.11+`, Electron, and `libatomic1`.

---

## Primary Sources

* [Porabuild/Poracode Repository (Apache-2.0)](https://github.com/Porabuild/Poracode)
* [Poracode Official Site](https://poracode.com)
* [Poracode `v2.0.0-nightly.202612261830` Release](https://github.com/Porabuild/Poracode/releases/tag/v2.0.0-nightly.202612261830)
* [Poracode `LICENSE` (Apache-2.0)](https://github.com/Porabuild/Poracode/blob/master/LICENSE)
* [Poracode `SECURITY.md` Threat Model](https://github.com/Porabuild/Poracode/blob/master/SECURITY.md)

---

## Cross-References

* [MyAgents Dossier](../myagents/README.md)
* [Agentastic.dev Dossier](../agentastic/README.md)
* [Parallel Code Dossier](../parallel-code/README.md)
* [Emdash Dossier](../emdash/README.md)
* [Superset / Paradev Dossier](../superset-paradev/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 2)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Sharbh Hardening and Parity Design](../../design/hardening.md)
* [Design Directory Index](../README.md)
