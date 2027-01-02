# Sharbh Extensive Feature Matrix

* **Author:** Sarvex
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [Unified Matrix](./unified.md) | [Wishlist](./wishlist.md) | [README](../README.md) | [Design Matrix](../design/landscape.md) | [Design Index](../dossiers/README.md) | [ADR Index](../adr/README.md)

Status markers: `Native` (built-in pure Rust), `Plugin` (requires third-party add-on), `Partial` (limited scope), `Cloud` (hosted service required), `External` (separate runtime or CLI), and `None` (absent).

For the locked pre-code feature freeze across `ORCA`, `RSCode`, `OpenCode v2.6.4`, `Zed`, `T3 Code`, and converged ADRs (`FF-001`–`FF-282` plus refused anti-features), see [freeze.md](./freeze.md). For the generated catalog of all analyzed `dossiers/` tools, ADE pain points, feature requests, and `pending-approval` items, see [unified.md](./unified.md) (`cargo xtask track`).

---

## 1. Master Cross-ADE Feature Matrix (19 Domains, 125+ Features)

### 1.1 GPU Terminal and Persistent Multiplexer

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Persistent workspace-group PTY mux | `Native` | `None` | `None` | `Partial` (`opencode-pty`) | `Native` (`orca-terminal-host`) | `None` | `Partial` (session restore) | `srx-pty` ([spec](./terminal.md)) |
| Survives daemon restart (`N-1` skew) | `Native` | `None` | `None` | `Partial` | `Native` | `None` | `Partial` | `srx-pty` ([spec](./terminal.md)) |
| Live binary swap (`prepareHandover`) | `Native` | `None` | `None` | `None` | `Native` (4 MiB swap) | `None` | `None` | `srx-pty` ([spec](./terminal.md)) |
| `OSC 133` / `7501` / `7577` agent blocks | `Native` | `Partial` | `None` | `Partial` | `Native` (`OSC 7501`) | `Partial` | `Native` (proprietary blocks) | `srx-pty` ([spec](./terminal.md)) |
| Pure-Rust VT + opt `libghostty-vt` | `Native` | `Native` (`alacritty`) | `External` (`xterm.js`) | `External` (`xterm.js`/host) | `External` (split JS-VT) | `External` (host TTY) | `Native` / `External` | `VtBackend` (`ADR-0005`) |
| Under `15 MB` base mux RSS | `Native` | `None` | `None` | `Partial` | `None` (Electron host) | `None` | `None` | `srx-pty` ([spec](./terminal.md)) |

### 1.2 Code Editor, AST, and Morphing UI

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Electron-free GPU desktop client | `Native` (`gpui`; macOS, Windows, Linux) | `Native` (`gpui`) | `None` (Electron) | `Partial` (`opencode-desktop`) | `None` (Electron) | `None` (CLI / app) | `Native` (Warp) / `None` (Wave) | `srx-ui` (`ADR-0001`) |
| First-class SSH/CLI `Ratatui` TUI | `Native` (macOS, Windows, Linux) | `None` | `None` | `Native` (OpenTUI) | `None` | `Native` (TUI) | `None` | `srx-tui` ([spec](./editor.md)) |
| Morphing workspace layouts | `Native` | `Partial` | `Partial` | `Partial` | `Partial` | `None` | `Partial` (widgets) | `srx-ui` ([spec](./editor.md)) |
| Rope text buffer (`ropey` + typed offsets) | `Native` | `Native` (`SumTree`) | `External` (Monaco) | `Partial` | `External` (Monaco) | `None` | `Partial` | `srx-editor` (`ADR-0004`) |
| Live `Tree-sitter` + `SCIP` + LRU `LSP` | `Native` | `Native` | `Native` (VS Code) | `None` (`v2.6.4` no LSP) | `External` | `External` (MCP/shell) | `None` | `srx-index` ([spec](./editor.md)) |
| Throttled `AccessKit` (`10–15 Hz`) | `Native` | `Partial` | `Partial` (Electron) | `None` | `Partial` | `Partial` | `Partial` | `srx-ui` (`ADR-0001`) |

### 1.3 Multi-Agent Orchestration and Task DAG

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Durable SQLite-WAL Task DAG IR | `Native` | `None` | `None` | `Partial` (SQLite inbox) | `Native` (Run/Task/Gate) | `Partial` | `Partial` | `srx-kernel` ([spec](./orchestration.md)) |
| Single-active-lease claiming | `Native` | `None` | `None` | `None` | `Partial` | `None` | `None` | `srx-kernel` ([spec](./orchestration.md)) |
| `ultrawork` / `mass ulw` fan-out | `Native` | `None` | `Partial` (bg agents) | `Native` (OmO `SUL-1.0`) | `Native` | `Partial` (subagents) | `Partial` | `srx-kernel` ([spec](./orchestration.md)) |
| Live visual DAG (`Herdr`-style) | `Native` | `None` | `None` | `Native` (`Herdr DAG`) | `Partial` (sidecar list) | `None` | `None` | `srx-ui` ([spec](./orchestration.md)) |
| Cold-context EGM adversarial review | `Native` (`Apache-2.0`) | `None` | `None` | `Partial` (`/hyperplan`) | `None` | `Plugin` | `None` | `srx-agent` ([spec](./orchestration.md)) |
| Read-only advisory sidecar (`TrustRank`) | `Native` | `None` | `None` | `Native` (`Kibitzer`) | `Partial` (50 ms watcher) | `None` | `None` | `srx-agent` ([spec](./orchestration.md)) |

### 1.4 Token Saving and Context Optimization

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Prefix KV-cache stabilization | `Native` | `Partial` | `Cloud` | `Partial` | `None` | `Partial` | `None` | `srx-agent` ([spec](./tokens.md)) |
| Native PTY shell noise filter (`RTK`-class) | `Native` | `None` | `Plugin` | `Plugin` | `None` | `Plugin` (`rtk`) | `None` | `srx-pty` ([spec](./tokens.md)) |
| JSON array collapse (`SmartCrusher`-class) | `Native` | `None` | `Plugin` | `Plugin` | `None` | `Plugin` (`headroom`) | `None` | `srx-agent` ([spec](./tokens.md)) |
| Lossless `CAS` + `read_cas_span` recovery | `Native` | `None` | `Plugin` | `Plugin` | `None` | `Plugin` (`headroom`/`caveman`) | `None` | `srx-agent` ([spec](./tokens.md)) |
| SQLite FTS5/BM25 payload virtualization | `Native` | `None` | `Plugin` | `Plugin` | `None` | `Plugin` (`context-mode`) | `None` | `srx-index` ([spec](./tokens.md)) |
| Under `1k`-token prompt + `SKILL.md` stubs | `Native` | `None` | `Partial` | `Partial` | `Native` (hybrid stubs) | `Partial` (`19.5K+` tax) | `None` | `srx-agent` ([spec](./tokens.md)) |
| Human-facing ASD-STE100 separation | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([spec](./tokens.md)) |

### 1.5 Auth Rotation, Multi-Account, and Provider Routing

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| OS-keyring vault (zero plaintext SQLite) | `Native` | `Native` | `Native` | `None` (`sql.ts` plaintext) | `Partial` (`0600` files) | `Partial` | `Cloud` | `srx-sandbox` ([spec](./auth.md)) |
| Multi-key and multi-org pooling | `Native` | `None` | `Cloud` | `Plugin` (`balancer`) | `None` | `None` | `Cloud` | `srx-llm` ([spec](./auth.md)) |
| Cache-affinity `sticky-cache` pinning | `Native` | `None` | `Cloud` | `Partial` (`antigravity`) | `None` | `None` | `None` | `srx-llm` ([spec](./auth.md)) |
| `429`/`529`/`5xx` cooldown quarantine | `Native` | `None` | `Cloud` | `Plugin` (`failover`) | `None` | `Partial` (same-model backoff) | `Cloud` | `srx-llm` ([spec](./auth.md)) |
| Single-flight OAuth PKCE/DPoP refresh | `Native` | `Partial` | `Cloud` | `Partial` (race risk) | `None` | `Partial` | `Cloud` | `srx-sandbox` ([spec](./auth.md)) |
| Intent fallback ladder + local spillback | `Native` | `None` | `Cloud` | `Native` (OmO chains) | `None` | `None` | `Cloud` | `srx-llm` ([spec](./auth.md)) |

### 1.6 Security, Sandboxing, and Policy Gate

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Three orthogonal control axes | `Native` | `None` | `None` | `None` | `None` (Full Access default) | `Partial` | `None` | `srx-sandbox` ([spec](./security.md)) |
| `cvc5`-checked `Cedar` policy gate | `Native` | `None` | `None` | `None` | `None` (fail-open hooks) | `None` | `None` | `srx-sandbox` ([spec](./security.md)) |
| Local-CA credential-injecting proxy | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox` ([spec](./security.md)) |
| SSRF CIDR block + DNS rebinding pin | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox` ([spec](./security.md)) |
| Untrusted-read taint egress forbid | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox` ([spec](./security.md)) |
| `WASI 0.3` AOT extensions (`v0.4.0`, `psychoscript` cut) | `Native` | `Partial` (`WASM`) | `None` | `None` | `None` | `None` | `None` | `srx-wasm` (`ADR-0007`) |

### 1.7 Verification, Blind Holdouts, and Formal Proofs

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Separate-namespace `srx-oracle` holdout | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-oracle` ([spec](./verification.md)) |
| `Bucket D` / `Bucket N` separation | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-oracle` ([spec](./verification.md)) |
| Three risk-tiered verification lanes | `Native` | `None` | `None` | `Partial` | `None` | `None` | `None` | `srx-verify` ([spec](./verification.md)) |
| Eight `VerificationEnvelope` statuses | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([spec](./verification.md)) |
| `Verus` / `Lean 4` / `Kani` / `cvc5` bridge | `External` (`Interop`) | `None` | `None` | `None` | `None` | `External` | `None` | `srx-verify` ([spec](./verification.md)) |
| Append-only hash-chained `srx-audit.db` | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srxd` ([spec](./verification.md)) |

### 1.8 Native VCS, Git 3.0, Worktrees, and Refinery

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Git 3.0 (`SHA-1` and `SHA-256`) | `Native` (`gix` + `git`/`jj`) | `Partial` | `Partial` | `Partial` | `Partial` | `External` (`git`) | `External` | `srx-vcs` ([spec](./vcs.md)) |
| CoW worktrees (`clonefile` / `FICLONE`) | `Native` | `Partial` | `Partial` | `Partial` | `Native` | `Partial` | `None` | `srx-vcs` ([spec](./vcs.md)) |
| Local Refinery merge queue | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-vcs` ([spec](./vcs.md)) |
| Two-phase `HolisticCheckpoint` | `Native` | `None` | `Partial` | `Partial` (shadow-Git) | `Partial` | `Partial` | `None` | `srx-kernel` ([spec](./vcs.md)) |
| First-class `ChangeId` history graph | `Native` | `Partial` | `None` | `None` | `None` | `None` | `None` | `srx-vcs` ([spec](./vcs.md)) |

### 1.9 Local LLM Inference, Constrained Decoding, and Distillation

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Pure-Rust `srx-llm` catalog (`42` providers) | `Native` | `Partial` | `Cloud` | `Native` | `Partial` | `None` (vendor lock) | `Cloud` | `srx-llm` (`ADR-0006`) |
| `candle-*` / `llama-server` / `mlx-lm` | `Native` / `External` | `Partial` (Ollama) | `None` | `Partial` (Ollama) | `None` | `None` | `None` | `srx-llm` ([spec](./compute.md)) |
| `llguidance` constrained decoding | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-llm` ([spec](./compute.md)) |
| Host VRAM lease + 5 s unload ack | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-kernel` ([spec](./compute.md)) |
| Local distillation and router tuning | `Native` / `External` | `None` | `Cloud` | `None` | `None` | `None` | `None` | `srx-llm` ([spec](./compute.md)) |

### 1.10 Collaboration, CRDT, and Built-in Audio/Video

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Clean-room `LocalCrdtStore` (`ADR-0040`) | `Native` | `Native` (custom CRDT) | `None` | `None` | `None` | `None` | `None` | `srx-collab` (`ADR-0002`) |
| `iroh` QUIC P2P mesh (no SaaS required) | `Native` | `Cloud` (Zed server) | `Cloud` | `None` | `Cloud` (`orca-cloud`) | `None` | `Cloud` | `srx-collab` ([spec](./collaboration.md)) |
| Built-in text, audio, and video rooms | `Native` (`iroh` A/V) | `Native` (audio/screen) | `None` | `None` | `None` | `None` | `None` | `srx-collab` ([spec](./collaboration.md)) |
| Offline-queued `iroh` mailboxes | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-collab` ([spec](./collaboration.md)) |
| Optional `livekit-webrtc` team rooms | `External` | `Native` (LiveKit) | `None` | `None` | `None` | `None` | `None` | `srx-collab` ([spec](./collaboration.md)) |

### 1.11 Voice Coding, Dictation, and Accessibility

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Always-ready `10–15 MB` `Silero VAD` | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-voice` ([spec](./collaboration.md)) |
| On-demand local `Parakeet INT8` STT | `Native` | `None` | `Cloud` | `Partial` (`hex`) | `None` | `Cloud` / `Plugin` | `Cloud` | `srx-voice` ([spec](./collaboration.md)) |
| Voice `Non-Reversible` confirm gate | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-voice` ([spec](./collaboration.md)) |
| Live mic and VAD `ICONOGRAPHY` badges | `Native` | `Partial` | `Partial` | `None` | `None` | `None` | `None` | `srx-ui` ([ICONOGRAPHY](../brand/ICONOGRAPHY.md)) |

### 1.12 Skills, Specs, ASD-STE100, and Benchmarks

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Built-in `SKILL.md` progressive loader | `Native` | `Partial` | `Partial` | `Native` | `Native` | `Native` | `Partial` | `srx-agent` ([spec](./tokens.md)) |
| `srx-lint` (STE-100; optional `harper-core`) | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([spec](./verification.md)) |
| SHA-256 `instruction_blob` delta sync | `Native` | `None` | `None` | `Native` | `None` | `None` | `None` | `srx-agent` ([spec](./tokens.md)) |
| `ADEMark`, `ADE-bench`, `adebench` CI | `External` (`Interop`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([spec](./tokens.md)) |
| `models.dev` offline cost catalog | `Native` (`Foundation`) | `Partial` | `Cloud` | `Native` | `Partial` | `None` | `Cloud` | `srx-llm` ([spec](./auth.md)) |

### 1.13 Database Branching and Data Agents

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Four single-writer SQLite DBs | `Native` | `Partial` | `Partial` | `Partial` (single DB) | `Partial` | `None` | `Partial` | `srxd` ([spec](./vcs.md)) |
| `DbBranchProvider` (`Dolt` / `Neon`) | `External` (`Interop`) | `None` | `None` | `None` | `None` | `External` (MCP) | `None` | `srx-vcs` ([spec](./vcs.md)) |
| Rotating JSONL + opt-in OTLP/HTTP JSON (`SARIF`) | `Native` (`Foundation`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-telemetry` ([spec](./compute.md)) |

### 1.14 Routed Remote Compute, Cluster Burst, and Zero-K8s-Tax Continuum

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Zero K8s/Docker local requirement | `Native` | `Native` | `Native` | `Native` | `Native` | `Native` | `Native` | `srxd` ([spec](./compute.md)) |
| Workload-class and native-arch routing (no emulation) | `Native` (`srx compute`) | `None` | `Cloud` | `None` | `None` | `Cloud` | `None` | `srx-remote` ([spec](./compute.md)) |
| Multi-target SSH, TTL cloud VMs, and pool spillover | `Native` (`@arm + @amd`) | `Partial` (SSH) | `Cloud` | `None` | `None` | `Cloud` | `Cloud` | `srx-remote` ([spec](./compute.md)) |
| Committed-HEAD policy, `0600` `@targets`, zero agent forward | `Native` (tighten-only) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-remote`, `srx-sandbox` ([spec](./compute.md)) |
| Per-step compute receipts, active spans, cache ledger | `Native` (`srx-audit.db`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-remote`, `srx-telemetry` ([spec](./compute.md)) |
| Nine local-default burst traits | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | `srx-cluster` ([spec](./compute.md)) |
| `cargo tree` compile-time K8s wall | `Native` | `None` | `None` | `None` | `None` | `None` | `None` | CI gate ([spec](./compute.md)) |
| One-way `.srx/` to `kagent` CRD export | `External` (`Interop`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-cluster` ([spec](./compute.md)) |

### 1.15 Brand Iconography, TUI Parity, and Resource Budgets

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Lucide` (`ISC`) + monochrome mark | `Native` | `Native` | `Native` | `Partial` | `Partial` | `None` | `Native` | `srx-icons` ([ICONOGRAPHY](../brand/ICONOGRAPHY.md)) |
| BMP Unicode + ASCII TUI fallbacks | `Native` | `None` | `None` | `Partial` | `None` | `Partial` | `None` | `srx-tui` ([ICONOGRAPHY](../brand/ICONOGRAPHY.md)) |
| Never color-only status glyphs | `Native` | `Partial` | `Partial` | `None` | `None` | `None` | `Partial` | `srx-ui` ([ICONOGRAPHY](../brand/ICONOGRAPHY.md)) |
| Under `50 MB` daemon / `<250 MB` UI | `Native` | `Native` (`234 MiB`) | `None` (`741–2,397 MiB`) | `Partial` | `None` (Electron) | `Partial` | `Partial` | Resource Lease Broker ([spec](./orchestration.md)) |

### 1.16 Six Interfaces and Zero-Subscription Git + BitTorrent v2 Suite

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Web thin client (`wasm32` + WebGPU) | `Native` | `None` | `Cloud` | `Partial` | `None` | `Cloud` | `Cloud` | `srx-web` ([spec](./surfaces.md)) |
| Mobile phone app (iOS / Android) | `Native` (`iroh` E2EE) | `None` | `None` | `Partial` (`mobile`) | `None` | `None` | `None` | `srx-mobile` ([spec](./surfaces.md)) |
| Tablet split-pane + stylus ink | `Native` (`>= 768 px`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-mobile` ([spec](./surfaces.md)) |
| Git-backed Notion docs and tables | `Native` (`refs/sharbh/docs`) | `None` | `None` | `None` | `None` | `None` | `Partial` (Drive) | `srx-collab` ([spec](./collaboration.md)) |
| Git-backed Linear issues and boards | `Native` (`refs/sharbh/issues`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-collab` ([spec](./collaboration.md)) |
| BitTorrent v2 (`BEP 52`) blob swarm | `Native` (`BlobSwarm`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-collab` ([spec](./collaboration.md)) |
| `BEP 27` `private=1` swarm isolation | `Native` (no public DHT) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox` ([spec](./collaboration.md)) |
| Blind-TLS port-443 SNI fallback relay | `Native` (`srx-collab` + OS keyring) | `None` | `Cloud` | `Native` (`opentunnel`) | `None` | `Cloud` | `Cloud` | `srx-collab` ([spec](./surfaces.md)) |
| TV 10-foot wallboard (Kiosk / Web / Android TV; tvOS `>= 1.95.0`) | `Native` (`srx-kit::tv`, D-pad + kiosk) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-kit::tv` ([spec](./surfaces.md)) |

### 1.17 Hosting Mega-Workspaces and Software Factories

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `1M+ LOC` polyglot monorepos and submodules | `Native` (CoW + LRU LSP) | `Partial` | `Partial` | `None` | `Partial` | `None` | `None` | `srx-index`, `srx-vcs` ([spec](./workloads.md)) |
| `10–14 h` resumable factory supervision | `Native` (`HolisticCheckpoint`) | `None` | `None` | `None` | `Partial` | `None` | `None` | `srxd`, `srx-pty` ([spec](./workloads.md)) |
| Governed software-factory host | `Native` (`Cedar` + oracle) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox`, `srx-oracle` ([spec](./workloads.md)) |
| Supervised cgroup v2 / `kqueue` / job-object trees | `Native` (zero orphans) | `None` | `None` | `None` | `Partial` | `None` | `None` | `srxd` ([spec](./workloads.md)) |

### 1.18 Frontier 2026–2027 Official and Unofficial Capabilities

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Proactive inbox and webhook triggers (`KAIROS`-class) | `Native` (`Cedar` gated) | `None` | `Partial` | `None` | `None` | `Hidden` (`KAIROS`) | `None` | `srxd` ([spec](./frontier.md)) |
| Sleep-time memory and `.srx/taste.md` (`AUTO_DREAM`) | `Native` (`srx-dream`) | `None` | `None` | `None` | `None` | `Hidden` (`AUTO_DREAM`) | `None` | `srx-dream` ([spec](./frontier.md)) |
| Runtime-instrumented Debug Mode (`DAP` hypotheses) | `Native` (`srx-debug`) | `None` | `Native` (Cursor) | `None` | `None` | `None` | `None` | `srx-debug` ([spec](./frontier.md)) |
| Visual Design Mode (DOM picker + token controls) | `Native` (`srx-design`) | `None` | `Native` (Cursor) | `None` | `None` | `None` | `None` | `srx-design` ([spec](./frontier.md)) |
| `MCP Apps` (`io.modelcontextprotocol/ui`) widgets | `Native` (+ TUI fallback) | `None` | `Partial` | `Native` | `None` | `Native` (Claude) | `None` | `srx-ui`, `srx-tui` ([spec](./frontier.md)) |
| Interactive `SCIP` Codemaps and Auto-Wiki | `Native` (`refs/sharbh/docs`) | `None` | `Native` (Devin) | `None` | `None` | `None` | `None` | `srx-index` ([spec](./frontier.md)) |
| Bidirectional `/teleport`, `/handoff`, `ghost_commit` | `Native` (all 6 surfaces) | `None` | `Native` (Devin) | `Partial` | `None` | `Native` | `None` | `srx-vcs`, `srx-collab` ([spec](./frontier.md)) |
| Live steer, `/tree`, `/fork`, `/btw`, AI Blame | `Native` (`ChangeId`) | `None` | `Native` (Blame) | `Partial` | `None` | `Native` (`steer`) | `None` | `srx-agent` ([spec](./frontier.md)) |
| Lead-Worker routing + `Zeta2` next-edit prediction | `Native` (local `srx-llm`) | `Native` (`Zeta2`) | `Native` (Fusion) | `Partial` | `None` | `None` | `None` | `srx-llm` ([spec](./frontier.md)) |
| Cross-agent discovery + live CLI semantic bridge | `Native` (`TrustRank`) | `Partial` (`ACP`) | `Native` (`.cursor/`) | `Partial` | `None` | `Native` | `None` | `srx-agent`, `srx` ([spec](./frontier.md)) |
| Sensible zero-config defaults and fail-closed precedence | `Native` (zero-config + `srx doctor`) | `Partial` | `Partial` | `Partial` | `None` (Full Access) | `Partial` | `Partial` | `srxd`, `srx` ([spec](./defaults.md)) |
| Self-host bootstrap verifier (`DSSE` `N-1` bundle) | `Native` (`quorum_m >= 2`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([spec](./assurance.md)) |
| Step-fenced task wakeups (zero-token `Silent Check`) | `Native` (`Loop Breaker`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-kernel` ([spec](./orchestration.md)) |
| Lexicographic attention routing (`Checkers-First`) | `Native` (`0 B JS` badges) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify`, `srx-web` ([spec](./havo.md)) |
| Edge webhooks and `ScheduledGrantV1` leases | `Native` (`jiff` + OAuth wall) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-bots`, `srx-relay` ([spec](./ingress.md)) |
| Stateful runtime twins (`4 KiB` scrubbed `OTLP`) | `Native` (`AirgapLocal`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox`, `srx-verify` ([spec](./twin.md)) |
| Speculative background drafts (AC power-gated) | `Native` (`PowerSourceProbe`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-dream`, `srx-store` ([spec](./speculate.md)) |
| Zero-config host auto-discovery (read-only) | `Native` (zero credential harvest) | `Partial` | `Partial` | `Partial` | `Partial` | `Partial` | `Partial` | `srx-kernel`, `srxd` ([spec](./defaults.md)) |
| `Lane 1` Wasm checker lifecycle (`ReplayTapeV2`) | `Native` (OCC + `0 B JS` web) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify`, `srx-wasm` ([spec](./checkers.md)) |
| Delegated policy envelopes and A2A contracts | `Native` (non-widening scopes) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-policy`, `srx-store` ([spec](./envelopes.md)) |

### 1.19 Internet Wishlist Additions (`W-01`–`W-14` and `U-01`–`U-12`)

| Feature | Sharbh (Pure Rust) | Zed / RSCode | Cursor / Windsurf | OpenCode + OmO | Orca | Claude Code / Codex | Warp / Wave | Sharbh Owner and Spec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `.worktreeinclude` + `.env` bootstrap (`W-01`) | `Native` (committed `HEAD`) | `None` | `Partial` | `None` | `Partial` | `Partial` | `None` | `srx-vcs` ([collab.md](../specs/collab.md)) |
| Dynamic per-worktree port registry (`W-02`) | `Native` (`SRX_PORT_*`) | `None` | `None` | `None` | `Partial` | `None` | `None` | `srx-kernel` ([kernel.md](../specs/kernel.md)) |
| Ephemeral `<branch>.srx.localhost` proxy (`W-03`) | `Native` (loopback only) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox` ([sandbox.md](../specs/sandbox.md)) |
| Hard diff-scope ceiling per task (`W-04`) | `Native` (`Disposition::Block`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([verify.md](../specs/verify.md)) |
| AST assertion-balance anti-cheat (`W-05`) | `Native` (`ast-grep-core`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([verify.md](../specs/verify.md)) |
| Mutation-testing hook (`W-06`, `Lane2`) | `Native` (optional) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([verify.md](../specs/verify.md)) |
| Delta-only `CAS` browser snapshots (`W-07`) | `Native` (`<1.5K` tokens) | `None` | `Partial` | `None` | `None` | `Plugin` | `None` | `srx-agent` ([agent.md](../specs/agent.md)) |
| Filtered console/network/perf capture (`W-08`) | `Native` (source-mapped) | `None` | `Partial` | `None` | `None` | `Plugin` | `None` | `srx-debug` ([surfaces.md](../specs/surfaces.md)) |
| Read-only DB `information_schema` MCP (`W-09`) | `Native` (`RO` tx only) | `None` | `None` | `None` | `None` | `Plugin` | `None` | `srx-mcp` ([compute.md](../specs/compute.md)) |
| Expand-contract DB migration checks (`W-10`) | `Native` (clone verified) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([verify.md](../specs/verify.md)) |
| OTLP/Sentry incident-to-PR inbox (`W-11`) | `Native` (`Cedar` gated) | `None` | `None` | `None` | `None` | `Plugin` | `None` | `srxd` ([kernel.md](../specs/kernel.md)) |
| Continuous profiler / flamegraph tool (`W-12`) | `Native` (`CAS` stacks) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-debug` ([agent.md](../specs/agent.md)) |
| Offline SQLite `sync_queue` replay (`W-13`) | `Native` (deterministic) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-kernel`, `srx-collab` ([collab.md](../specs/collab.md)) |
| Cross-tool FTS5 transcript search (`W-14`) | `Native` (`RO`, scrubbed) | `None` | `None` | `None` | `None` | `Plugin` | `None` | `srx-index` ([agent.md](../specs/agent.md)) |
| SSH `cwd` split, `$EDITOR` pipe, shell matrix (`W-14`) | `Native` (Nushell/Fish 4) | `None` | `None` | `None` | `None` | `None` | `Partial` | `srx-pty` ([pty.md](../specs/pty.md)) |
| Repo-scoped voice jargon dictionary (`W-14`) | `Native` (`Parakeet` local) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-voice` ([collab.md](../specs/collab.md)) |
| Turn-scoped diff + 10 s undo toast (`U-01`) | `Native` (`LastTurnOnly`) | `Partial` | `Partial` | `None` | `None` | `None` | `None` | `srx-ui` ([surfaces.md](../specs/surfaces.md)) |
| Four-mode path-glob rules loader (`U-02`) | `Native` (`HEAD` trusted) | `Partial` | `Native` (`.mdc`) | `Partial` | `None` | `Partial` | `None` | `srx-agent` ([agent.md](../specs/agent.md)) |
| LSP vs `Zeta2` `Tab` arbitration (`U-03`) | `Native` (configurable) | `Partial` | `Partial` | `None` | `None` | `None` | `None` | `srx-editor` ([surfaces.md](../specs/surfaces.md)) |
| `<200 ms` cancel + stdin `y/n` detect (`U-04`) | `Native` (`OSC 7501`) | `None` | `None` | `Partial` | `None` | `Partial` | `None` | `srx-pty` ([pty.md](../specs/pty.md)) |
| Lazy `mcp_search` + prompts/resources (`U-05`) | `Native` (per-mode filter) | `None` | `Partial` | `Partial` | `None` | `Partial` | `None` | `srx-agent` ([agent.md](../specs/agent.md)) |
| `PreCompress` hook + `1M+` ceiling (`U-06`) | `Native` (anti-spiral) | `None` | `None` | `Partial` | `None` | `Partial` | `None` | `srx-agent` ([agent.md](../specs/agent.md)) |
| Full `/context` audit + tok/s meter (`U-07`) | `Native` (per-layer bytes) | `None` | `Partial` | `Partial` | `None` | `Partial` | `None` | `srx-ui`, `srx-tui` ([surfaces.md](../specs/surfaces.md)) |
| Signed remote approval sync (`U-08`) | `Native` (`ApprovalReceipt`) | `None` | `None` | `None` | `None` | `None` | `None` | `srxd` ([kernel.md](../specs/kernel.md)) |
| `OSC 1337` cap + contrast Mermaid (`U-09`) | `Native` (`64 MiB` LRU) | `None` | `None` | `None` | `None` | `None` | `Partial` | `srx-pty`, `srx-ui` ([pty.md](../specs/pty.md)) |
| GPU/VRAM/power/disk sparklines (`U-10`) | `Native` (`srx diag top`) | `None` | `None` | `None` | `None` | `None` | `Partial` | `srx-ui`, `srx-tui` ([surfaces.md](../specs/surfaces.md)) |
| Mobile `AskUserQuestion` + blast radius (`U-11`) | `Native` (`MobileApprovalCard`) | `None` | `None` | `None` | `None` | `Partial` | `None` | `srx-mobile` ([surfaces.md](../specs/surfaces.md)) |
| Sleep-safe `ssh-agent` + clean burst (`U-12`) | `Native` (WSL2 normalized) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-remote` ([compute.md](../specs/compute.md)) |
| New-code quality gates + AI Code Assurance | `Native` (`ai_blame_spans` + `DSSE`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([verify.md](../specs/verify.md)) |
| Local `CodeGraph` MCP over `scip_edges` | `Native` (`<=1.5K` cap + `CAS`) | `None` | `Partial` | `None` | `None` | `None` | `None` | `srx-index` ([agent.md](../specs/agent.md)) |
| 3-state `OSV`/`RustSec` reachability SCA | `Native` (`srx-advisory.db`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([verify.md](../specs/verify.md)) |
| Capability-starved package/build confinement | `Native` (`AgentPolicyGate`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-sandbox` ([sandbox.md](../specs/sandbox.md)) |
| Shared linear-time secret matcher + IaC rules | `Native` (zero raw leak) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify` ([verify.md](../specs/verify.md)) |
| Minimal `SARIF 2.1.0` + `IncidentAlert` links | `Native` (`UntrustedExternal`) | `None` | `None` | `None` | `None` | `None` | `None` | `srx-verify`, `srxd` ([verify.md](../specs/verify.md)) |

---

## 2. Token-Saving and Context-Optimization Comparison Matrix

| Capability | Sharbh Native Pipeline | Headroom | RTK | Context Mode | Caveman | LLMLingua-2 | Repomix / Code2Prompt |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **License** | `Apache-2.0` | `Apache-2.0` | `Apache-2.0` (+ Pro) | **`ELv2`** (non-OSI) | `Apache-2.0` (`v3+`) | `MIT` | `MIT` |
| **Verdict** | First-party core | `Supersede` | `Supersede` | `Supersede` | `Supersede` | `Supersede` | `Supersede` |
| **Shell stdout filter** | `Native` (`OSC 133`) | `Partial` | `Native` (`60–90%`) | `Native` (`ctx_execute`) | `Partial` (proxy) | `None` | `None` |
| **Structured JSON collapse** | `Native` (Rust) | `Native` (`SmartCrusher`) | `Partial` | `Native` (FTS5) | `Partial` | `None` | `None` |
| **AST code skeletons** | `Native` (`Tree-sitter`) | `Native` (`CodeAware`) | `None` | `None` | `None` | `None` | `Native` (`Repomix`) / `None` |
| **Lossless `CAS`/`CCR` recovery** | `Native` (`read_cas_span`) | `Native` (`CCR`) | `None` (lossy) | `Native` (SQLite) | `Native` (`ccr`) | `None` (lossy) | `None` |
| **SQLite FTS5/BM25 slicing** | `Native` (`srx-index.db`) | `None` | `None` | `Native` | `None` | `None` | `None` |
| **KV-cache prefix stabilizer** | `Native` | `Native` (`CacheAligner`) | `None` | `None` | `None` | `None` | `None` |
| **Minimal prompt + `SKILL.md` stubs** | `Native` (`<1k` tax) | `None` | `None` | `Partial` | `Native` (skills) | `None` | `None` |
| **STE-100 human boundary** | `Native` (`srx-lint`) | `None` | `None` | `None` | `None` (terse prose) | `None` | `None` |
| **Neural prose compression** | `Optional` (leased) | `Optional` (`Kompress`) | `None` | `None` | `None` | `Native` (`XLM-R`) | `None` |
| **Secret scrubbing** | `Native` (proxy) | `None` | `None` | `None` | `None` | `None` | `Native` (Secretlint) |
| **Runtime overhead** | Zero extra proxy | Python/TS proxy + 500 MB opt | `<10–25 ms` CLI | Node MCP + SQLite | Node proxy | Python/PyTorch | CLI batch run |
| **`AgentPolicyGate` aware** | `Native` | `None` | `None` | `None` | `None` | `None` | `None` |

---

## 3. Auth Rotation, Credential Security, and Routing Comparison Matrix

| Capability | Sharbh Proxy + LLM Worker | OpenCode `v2.6.4` Core | OmO (`SUL-1.0`) | `balancer` / `failover` Plugins | `antigravity-auth` Plugin | CLIProxyAPI | Bifrost / Portkey |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **License** | `Apache-2.0` | `MIT` | `SUL-1.0` | `MIT` | `MIT` | `MIT` (ToS risk) | `Apache-2.0` / `MIT` |
| **Verdict** | First-party core | `Supersede` | `Supersede` | `Supersede` | `Supersede` | **`Disqualified`** | `Interop` |
| **Multi-key / multi-org pool** | `Native` | `None` (single active) | `External` (plugin) | `Plugin` | `Plugin` | `Native` | `Native` |
| **OAuth PKCE/DPoP refresh** | `Native` (single-flight) | `Partial` (race risk) | `External` | `Partial` | `Plugin` | `Native` | `Partial` |
| **Cache-affinity `sticky-cache`** | `Native` (default) | `None` | `None` | `None` (round-robin risk) | `Native` (sticky) | `None` (RR/fill) | `Partial` |
| **`429`/`529`/`5xx` quarantine** | `Native` (`Retry-After`) | `None` (`MissingCredential` only) | `Partial` | `Native` | `Native` | `Native` | `Native` |
| **Dead-key vs rate-limit split** | `Native` | `None` | `None` | `Native` (`failover`) | `Partial` | `Partial` | `Partial` |
| **Intent-to-model fallback ladder** | `Native` | `None` | `Native` (`Capable`/`Deep`) | `Partial` (`key-rotator`) | `None` | `Partial` | `Native` |
| **Local-LLM airgap spillback** | `Native` | `None` | `Partial` | `None` | `None` | `None` | `Partial` |
| **OS keyring (no plaintext DB)** | `Native` | `None` (`sql.ts` plaintext) | `External` | `External` | `External` | `None` | `Partial` (vault ext) |
| **Local-CA proxy + SSRF guard** | `Native` | `None` | `None` | `None` | `None` | `None` | `Partial` |
| **`Cedar` per-agent quota policy** | `Native` | `None` | `None` | `None` | `None` | `None` | `None` |
| **5 SQLite circuit breakers** | `Native` | `None` | `None` | `None` | `None` | `None` | `Partial` (memory) |
| **Official ToS compliance** | `Yes` (strict) | `Yes` | `Yes` | `Yes` | **`Risk`** (IDE OAuth) | **`No`** (scraping) | `Yes` |
| **Zero external proxy hop** | `Yes` | `Yes` | `No` (plugin/proxy) | `Yes` (in-process TS) | `Yes` (in-process TS) | `No` (Go daemon) | `No` (Go/JS daemon) |

---

## 4. Power-Editor and Modal Ergonomics Comparison Matrix

This matrix compares keyboard-first ergonomics across Sharbh and seven reference editors. Sharbh copies zero `GPL-3.0` Emacs/Elisp code and zero proprietary source.

Dossiers: [Sublime Text](../dossiers/sublime-text/README.md) | [Neovim](../dossiers/neovim/README.md) | [LazyVim](../dossiers/lazyvim/README.md) | [Doom Emacs](../dossiers/doom-emacs/README.md)

| Capability | Sharbh (Pure Rust) | Sublime Text | Neovim | LazyVim | Doom Emacs | Helix | Zed / RSCode | Cursor / Windsurf |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Modal grammar (operators, motions, marks, macros) | `Native` (Vim + Helix presets) | `Partial` (Vintage mode) | `Native` (Vim grammar) | `Native` (Neovim core) | `Native` (`Evil` mode) | `Native` (selection-first) | `Partial` (Vim mode) | `Plugin` (Vim extension) |
| Multi-cursor and multi-selection | `Native` (GUI, TUI, tablet) | `Native` (benchmark) | `Plugin` | `Plugin` | `Plugin` (`evil-mc`) | `Native` (core model) | `Native` | `Native` (VS Code) |
| Mnemonic leader-key HUD (`which-key` / `SPC`) | `Native` (`srx-ui` + `srx-tui`) | `None` | `Plugin` | `Native` (`which-key`) | `Native` (`SPC` taxonomy) | `Native` (`SPC` popup) | `Partial` | `Plugin` |
| Fuzzy `Goto Anything` and incremental narrowing | `Native` (files, `@`, `:`, cmds) | `Native` (`Goto Anything`) | `Plugin` (Telescope/fzf) | `Native` (snacks/fzf) | `Native` (Vertico/Consult) | `Native` (pickers) | `Native` (command/file) | `Native` (Quick Open) |
| Two-keystroke screen-jump labels | `Native` (`srx-ui` + `srx-tui`) | `Plugin` | `Plugin` | `Native` (`flash.nvim`) | `Native` (`Avy`) | `Native` (`gw` jump) | `None` | `Plugin` |
| `100 MB+` large-file fluency | `Native` (`ropey` + viewport) | `Native` (benchmark) | `Partial` (plugin tuned) | `Partial` (bigfile extra) | `Partial` (so-long mode) | `Native` (`ropey`) | `Native` (`SumTree`) | `Partial` (Electron RAM) |
| Cold start and idle RAM | `<50 ms` TUI / `<250 MB` GUI | `<100 ms` / `30–80 MB` | `<20 ms` / low RAM | `<50 ms` / moderate | `~1 s` / Elisp GC | `<20 ms` / low RAM | Fast / `~234 MiB` | Slow / `741–2,397 MiB` |
| Magit-class hunk/line staging and rebase | `Native` (`srx-vcs`) | `External` (Sublime Merge) | `Plugin` (Neogit/Fugitive) | `Partial` (gitsigns/lazygit) | `Native` (`Magit`) | `None` | `Partial` (git panel) | `Partial` (SCM panel) |
| Org-mode/Notion plain-text outliner and runbooks | `Native` (`refs/sharbh/docs`) | `None` | `Plugin` (neorg/orgmode) | `Plugin` | `Native` (`Org-mode` / `roam`) | `None` | `None` | `None` |
| Declarative module flags and `srx doctor` | `Native` (`srx sync`/`doctor`) | `None` | `None` (manual Lua) | `Partial` (Extras/checkhealth) | `Native` (`doom sync`/`doctor`) | `Partial` (`hx --health`) | `None` | `None` |
| `WASI 0.3` sandboxed plugin boundary | `Native` (`wasmtime`) | `None` (Python 3.8 GIL) | `None` (LuaJIT full host) | `None` (LuaJIT full host) | `None` (Elisp full host) | `None` (no plugins yet) | `Partial` (`WASM` ext) | `None` (Node ext host) |
| Headless RPC across all 5 surfaces | `Native` (`srx-proto`) | `None` | `Partial` (MessagePack-RPC) | `Partial` (Neovim RPC) | `Partial` (emacsclient) | `None` | `Partial` (desktop/collab) | `Partial` (remote tunnel) |
| `Tree-sitter` + `SCIP` + `LSP` (+ opt `syntect`) | `Native` (opt `syntect` `MIT`) | `Partial` (`.sublime-syntax`) | `Partial` (`Tree-sitter` + `LSP`) | `Partial` (`Tree-sitter` + `LSP`) | `Partial` (`Tree-sitter` + `LSP`) | `Partial` (`Tree-sitter` + `LSP`) | `Partial` (`Tree-sitter` + `LSP`) | `Partial` (`LSP` + TextMate) |
| Native agent, `Cedar`, and `srx-oracle` | `Native` (all three) | `None` | `Plugin` (agent only) | `Plugin` (agent only) | `Plugin` (agent only) | `None` | `Partial` (agent only) | `Partial` (agent only) |

---

## 5. Sharbh Binary-to-Feature Ownership and Exit Budget Matrix

`srx-ui` and `srx-tui` support macOS, Windows, and Linux. See [scripts/README.md](../scripts/README.md) for all desktop, CLI, web, mobile, and tablet release targets.

| Binary | Idle RSS Budget (16 GB Host) | Primary Owned Feature Specs | Verification Lane |
| :--- | :--- | :--- | :--- |
| `srxd` | `<50 MB` (`<150 ms` start) | Orchestration DAG, `srx-vcs`, `srx-sandbox` proxy, 4 DB outbox, 5 breakers | `Tier 0` + `Tier 1` (`turmoil`, `Miri`, `cvc5`) |
| `srx-pty` | `<15 MB` base (`<50 ms` start) | Terminal mux, `OSC 133`/`7501`/`7577`, PTY noise filter (`RTK`-class) | `Tier 0` + `Tier 1` (`proptest`) |
| `srx-oracle` | `<30 MB` idle | Blind holdouts, `Bucket D`/`N`, `srx-oracle.db`, `AuthorView`/`AuditorView` | Isolated mount/K8s NS |
| `srx-agent` | `<40 MB` idle | Token compaction, `CAS`, `read_cas_span`, `SKILL.md`, EGM, advisory sidecar | `Tier 0` + `ADEMark` |
| `srx-index` | `<30 MB` idle (`400 MB–2 GB` LSP) | SQLite FTS5/`sqlite-vec`, `Tree-sitter`, `SCIP`, payload virtualization | `Tier 0` + `Tier 1` |
| `srx-llm` | `<50 MB` manager + VRAM lease | `42`-provider catalog, `sticky-cache` auth pool, `candle-*` local LLMs, `llguidance` | `Tier 0` + `tear-pbt` |
| `srx-verify` | `<40 MB` idle | `srx-lint`, `ast-grep-core`, `cvc5`, DST, `sigstore`, proof bridges | `Tier 0`–`Tier 2` |
| `srx-voice` | `10–15 MB` VAD (`1.5–2 GB` active) | `Silero VAD`, on-demand `Parakeet INT8`, `Non-Reversible` confirm gate | `Tier 0` + latency bench |
| `srx-collab` | `<40 MB` idle | `iroh 1.7` QUIC, `LocalCrdtStore` (`ADR-0040`), `iroh-blobs 0.105` + opt-in `blob-bt` (`BEP 52`), `iroh` A/V | `Tier 1` (`turmoil`) |
| `srx-wasm` | `<25 MB` idle (`v0.4.0`) | `WASI 0.3` (`wasmtime >= 48.0.12` AOT `.cwasm`; `psychoscript` cut) | `Tier 1` + sandbox test |
| `srx-webview` | Lazy (`0 MB` idle, `v0.1.0` `0F` / `ADR-0040`) | Out-of-process browser, visual PDF, and `srx-design` host | Zero `libwebkit` in `srx-ui` |
| `srx-bots` | `<30 MB` idle (`v0.2.0`) | Pure-Rust self-hosted webhooks, `SOUL.md`/`MEMORY.md`, Slack/Linear/GitHub bridges | `TrustRank` + `Cedar` tests |
| `srx-computer` | Lazy (`0 MB` idle, `v0.4.0`) | Pure-Rust 3-OS AX/UIAutomation/AT-SPI + iOS/Android emulator pane | OS permission + `Cedar` tests |
| `srx-cluster` | `<50 MB` idle (not spawned offline) | 9 local-default traits, `kube-rs`, `async-nats`, `SPIFFE`, `kagent` CRDs | CI `cargo tree` wall |
| `srx-ui` / `srx-tui` | `<= 180 MiB` PSS (`<= 250 MiB` `VmRSS` @ `1440p`) / `<30 MB` TUI | `v0.1.0` 3-OS Desktop + TUI, `srx-kit`, `srx-drive` UDS, `PackedViewportFrameV1`, `srx-editor`, `AccessKit`, `ICONOGRAPHY` | `VER-SURF-01..52` |
| `srx-relay` / `srx-mobile` | `<25 MB` (`0 MB` idle) / FFI app (`v0.1.0` `0E`) | Lazy `srx-relay bridge` + push, iOS/Android `libsrx_mobile.{a,so}`, `MobileApprovalCard` (`U-11`) | `Q6` + `16 KB` ELF + `VER-SURF-13/24` |
| `srx-web` | `0 B JS` SSR / `wasm32` (`v0.1.0` / `v0.3.0`) | Strict-CSP zero-storage web UI (`?mode=tv` kiosk) | `390`/`768`/`1440 px` tests |

## 6. Task continuity

The [VS Code study](../plan/recast/t-ade-continuity/spec.md) covers selected source contracts. Some paths are experimental.
Each Sharbh row describes a [planned requirement](../design/continuity.md). The links identify the owner contract and [acceptance cases](../plan/epics/e-ade-continuity.md).
These rows make no claim of implementation or measured parity.

| Phase | Capability | VS Code evidence | Sharbh target | Lead and contract | Acceptance |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P0 | Task identity | A host can serve several windows. Providers own distinct histories. | Recover one task and dispatch intent after a lost reply. | [`srx-kernel`](../specs/kernel.md#task-commit-and-recovery) | [29, 30, 31, 42](../plan/tasks/t-ade-continuity.md#acceptance-criteria) |
| P0 | Approval recovery | Some tools depend on the original client. Another device can answer some prompts. | Bind an answer to one invocation, tool digest and root. | [`srxd`](../specs/agent.md#effect-authority) | [06, 07, 08, 09, 12, 13, 26, 27, 28](../plan/tasks/t-ade-decisions.md#acceptance-criteria) |
| P0 | Client replay | A gap can require a new snapshot and history pages. | Recover the same decision and revision on CLI and TUI. | [`srx-proto`](../specs/proto.md#task-replay) | [10, 32, 33, 34, 44, 45, 48](../plan/tasks/t-ade-resume.md#acceptance-criteria) |
| P1 | Root protection | Chats can select different folders. One workspace can span repositories. | Protect dirty, plain and unborn roots before any write. | [`srx-vcs`](../specs/collab.md#root-protection-and-restore) | [01, 02, 03, 05, 22, 43](../plan/tasks/t-ade-isolation.md#acceptance-criteria) |
| P1 | Complete review | A terminal edit can appear only in the branch diff. | Scan actual files and preserve later edits on restore. | [`srx-vcs`](../specs/collab.md#root-protection-and-restore) | [14, 17, 18, 19, 20, 21](../plan/tasks/t-ade-review.md#acceptance-criteria) |
| P1 | Checked result | The user selects a review scope and integration action. | Recheck selected bytes against the current destination. | [`srx-verify`](../specs/verify.md#candidate-evidence) | [15, 16, 46](../plan/tasks/t-ade-candidate.md#acceptance-criteria) |
| P2 | Parallel work | Attempts can run in separate worktrees. | Enforce child leases and test the combined result. | [`srx-kernel`](../specs/kernel.md#task-commit-and-recovery) | [04, 25, 39](../plan/tasks/t-ade-parallel.md#acceptance-criteria) |
| P3 | Desktop and remote | A phone can show one conversation while a wider layout persists. | Keep task ownership across views and restrict remote control. | [`srx-kit`](../specs/surfaces.md#task-views) | [35, 36, 40, 41](../plan/tasks/t-ade-surfaces.md#acceptance-criteria) |
| P4 | Comparison | A judge can recommend attempts with mutable references. | Freeze inputs and report failures separately from absent checks. | [`srx-agent`](../specs/verify.md#candidate-evidence) | [23, 24](../plan/tasks/t-ade-comparison.md#acceptance-criteria) |
| P4 | Schedules | The host owns local schedules and run history. | Persist one occurrence and recheck authority at dispatch. | [`srx-kernel`](../specs/kernel.md#task-commit-and-recovery) | [11, 37, 38, 47](../plan/tasks/t-ade-schedules.md#acceptance-criteria) |
