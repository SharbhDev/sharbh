# Sharbh Multi-Protocol Live Runtime

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-27
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [ADR-0035](../adr/0035-protocols.md) | [ADR-0034](../adr/0034-rings.md) | [ADR-0032](../adr/0032-codemode.md) | [Normative Specs](../specs/README.md) | [ADR Index](../adr/README.md) | [Features Freeze](../features/freeze.md) | [Workspace Rules](../AGENTS.md)

## Overview

This design defines the upgrade path for Sharbh protocol stacks inside the existing `44` workspace crates. Sharbh keeps `srxd` idle RSS below `50 MiB`, enforces `#![forbid(unsafe_code)]`, and preserves `Cedar` fail-closed policy gates. Sharbh also keeps `AirgapLocal` defaults, `ADR-0034` monotonic `L0`–`L4` layers, and `ADR-0007` deferrals for `wasmtime` `WASI 0.3` AOT.

Seven cold-context Goldfish reviewers audited the live codebase against the anchored wave hypothesis. The audit found echo stubs, unsandboxed subprocess spawners, duplicate wire codecs, and crate-wall traps. [ADR-0035](../adr/0035-protocols.md) locks the accepted architecture, version table, crate walls, and wave staging.

### Protocol Ownership Map

| Protocol | Primary Role | Wire Codec Owner | Runtime Transport Owner | Custody and Policy Gate |
| :--- | :--- | :--- | :--- | :--- |
| **ACP** | Editor to agent turns, modes, plans, diffs, permissions | `srx-agent` (`src/acp/`) | `srx acp` thin shim plus `srx-agent` client | `Cedar`, `ByoExecutionTier`, `FencedSessionPivot` |
| **MCP** | Agent to tools, resources, prompts, tasks, `ui://` apps | `srx-mcp` (`default = []`) | Gated worker plus loopback `srx-proxy` | `srx-proxy` OAuth, `srx-jail`, `Cedar` grants |
| **LSP** | Live per-buffer diagnostics, hover, definitions, rename | `srx-index` (`lsp_client.rs`) | Async `srx-index` worker plus `DefaultLspPool` | `srx-sandbox`, `LinearSecretMatcher`, `srx-proto::unicode` |
| **DAP** | Live debugging, breakpoints, stacks, scrubbed eval | `srx-debug` (`dap.rs`) | Lazy `srx-debug` worker | `AdapterAllowlist`, `srx-jail`, `Cedar` eval gate |
| **SCIP** | Offline or cross-repo symbol graphs in `srx-index.db` | `srx-index` (`scip.rs`) | `srx-index` worker | `O_NOFOLLOW`, size caps, `TrustRank::RepoUnverified` |
| **OTLP / SARIF** | Opt-in GenAI traces and static-analysis results | `srx-telemetry` / `srx-verify` | Lazy `srx-telemetry` worker via `srx-proxy` | Explicit opt-in, `AirgapLocal` deny, secret scrub |
| **LLM Dialects** | Cloud and local model wire framing and streams | `srx-llm` (`http.rs`, `sse.rs`) | `srx-llm` via loopback `srx-proxy` | `BrokerSecretResolver`, `SpendReservationGuard` |

### Canonical Protocol Version Table

This table locks one canonical version for each protocol and eliminates repository label drift.

| Protocol | Locked Wire Version | Fallback / Compatibility Rule | Notes and Retired Labels |
| :--- | :--- | :--- | :--- |
| **ACP** | Integer `protocolVersion: 1` | Official schema only; Sharbh methods under `_srx/*` | Retire custom string `"2.0"` and `"ACP v2"` labels |
| **MCP** | `"2025-11-25"` | Negotiate down to `"2025-06-18"` or `"2025-03-26"` | Replace custom `ui/manifest` with `ui://` plus `_meta.ui.resourceUri` |
| **LSP** | `3.18` capability target | Full `3.17` server fallback with pull diagnostics | Reply to `workspace/configuration`, `client/registerCapability`, progress |
| **DAP** | Framed `Content-Length` DAP | Reference adapters: `lldb-dap` and `debugpy` | Buffered `BufRead` framing plus `configurationDone` lifecycle |
| **SCIP** | Workspace `tree-sitter` (Wave 2A) | Binary `.scip` protobuf deferred to `v0.2.0` | Zero-`protoc` bounded Rust decoder later; no `unsafe` mmap |
| **OTLP** | `semconv-genai-dev` `v1.42.0` | OTLP/HTTP JSON only (no gRPC) | Emit `intValue` for token counts; omit empty `parentSpanId` |
| **SARIF** | `2.1.0` | Round-trip parity across export and ingest | Include `rules[]`, `endLine`, `endColumn`, `partialFingerprints`, `fixes` |
| **LLM** | `WireProtocol` `#[repr(u8)]` | `openai-responses`, `openai-chat`, `anthropic-messages`, `google-gemini`, `aws-bedrock-converse`, `srx-loopback` | Owned solely by `srx-llm`; remove duplicate enum in `srx-agent` |

## Current Codebase Audit

The Goldfish audit inspected live Rust modules and specs. Table rows state verified gaps without speculation.

| Stack | Implemented Today | Stubbed, Disconnected, or Defective |
| :--- | :--- | :--- |
| **ACP** | `crates/srx/src/acp.rs` has bounded `1 MiB` NDJSON framing and forwards `settings/*`, `subagent/*`, `learn/*`, `schedule/*`, and `browser/*` RPCs. | `session/prompt` returns an echo stub and custom `"2.0"` schema. The loop blocks synchronously and omits `default_state_dir()` fallback, so callers see silent `"offline": true` replies. `srxd/src/opencode.rs` (`handle_chat_prompt`) is a second echo stub. `srx-agent acp serve` is a one-line print stub. No outbound `AcpClient` implementation exists. |
| **MCP** | `crates/srx-mcp/` has `McpRouter`, `McpManager`, `StdioMcpClient` (`2025-03-26`), pinning, and `srxd/src/mcp_diag.rs` live stdio RPCs (`0x0340..=0x0345`). | `StdioMcpClient` uses lockstep single-line reads and rejects interleaved notifications or reverse requests. `srxd/src/mcp_diag.rs` bypasses `McpManager` and `srx-sandbox` to call `Command::new` per call. Streamable HTTP is string helpers only. No OAuth 2.1 or RFC 9728 code exists. `srx-agent/src/loop_exec.rs` stubs `mcp_search` and `mcp_invoke`. `srx-kit/src/mcp_host.rs` returns `{"ok":true}` with no `srxd` bridge. `srx/src/mcp.rs` accepts env keys like `KUBECONFIG` that runtime policy rejects. |
| **LSP** | `crates/srx-index/src/lsp_client.rs` (1,844 lines) implements synchronous LSP `3.17` calls; `DefaultLspPool` tracks LRU RSS. | Zero callers exist outside `srx-index` tests. Zero `srx-proto` or `srxd` opcodes exist. `StdioLspTransport` calls raw `Command::new` with `stderr` discarded and no timeout. All server-to-client requests return `-32601`. Cache caps allow `2,048 * 4,096` diagnostics in RAM. `srx-tui` has no `LspOverlayState`. |
| **DAP** | `crates/srx-debug/src/dap.rs` has framed codec and `DapSessionState`. `sandbox.rs` builds `JailPlan`. `store.rs` manages hypotheses and source probes. | No live adapter spawn or event loop exists. No `srx-debug` binary or `CMD_DEBUG_*` opcodes exist. `read_dap_frame_from_reader` reads one byte per syscall. `launch`, `attach`, `configurationDone`, stepping, stack, and variable commands are absent. Direct `srx-kernel.db` writes collide with `K-INV-22` single-writer lock. |
| **SCIP** | `crates/srx-index/src/scip.rs` scans five languages into `srx-index.db` `scip_symbols` and `scip_edges`. | Extraction relies on line-prefix heuristics (`strip_prefix("fn ")`). Zero binary `.scip` protobuf decoding exists. Schema lacks `column`, `end_line`, `package_id`, and `repo_id`. |
| **OTLP / SARIF** | `crates/srx-telemetry` builds scrubbed OTLP JSON (`otlp.rs`) and minimal SARIF `2.1.0` (`sarif.rs`); `srx-verify/src/sarif.rs` ingests SARIF. | `srx-telemetry` is unwired from `srxd` and `srx`, with zero HTTP export. `map_span_to_otlp_json` emits `parentSpanId: null` and `stringValue` for numeric token counts. Export SARIF omits `rules[]`, `endLine`, `endColumn`, `partialFingerprints`, `fixes`, and `invocations`. |
| **LLM Dialects** | `crates/srx-llm/src/{http,sse}.rs` already implement `OpenAiResponses` and `AnthropicMessages` prompt caching and extended thinking. | `HyperLocalClient::build_chat_body` passes default `LlmRequestExtras` and drops `tools_json`, `reasoning_effort`, and `attachments`. `StreamChunk` drops `reasoning_delta`, `thinking_signature`, and `tool_call_delta`. `http.rs` sends `Authorization: Bearer` instead of `x-api-key` for Anthropic. `OpenAiResponses` lacks `store: false` and `response.output_item.{added,done}`. `srx-agent/src/types.rs` keeps a divergent duplicate `LoopbackProxyTransport`. |

Note: On `origin/main`, [ADR-0034](../adr/0034-rings.md) already unified Unicode guards in `srx-proto::unicode` and Unix open flags (`UNIX_O_NOFOLLOW`, `UNIX_O_NONBLOCK`) in `srx-sys`. [ADR-0032](../adr/0032-codemode.md) already added `srxd::ptc_mcp` and `srx mcp serve-ptc` for `v0.2.0` inbound BYO MCP.

## Analysis

### Part A: Five Inventive Contradictions (TRIZ)

1. **Zero-TLS `<50 MiB` `srxd` vs. Authenticated Network Protocols**
   * **Conflict:** `srxd` must stay zero-TLS and below `50 MiB` idle RSS, while Streamable HTTP MCP, OAuth 2.1, and OTLP require HTTPS and SSE.
   * **Transform (Extraction + Intermediary + Cheap Dispensables):** Route all outbound HTTPS, RFC 9728 metadata fetches, OAuth 2.1 PKCE `S256` token custody, and OTLP/HTTP JSON export through lazily spawned `srx-proxy` (`srx-sandbox --features proxy`). Isolate connection pools and semaphores per protocol so slow telemetry or SSE streams never starve LLM turns. Keep `srxd`, `srx-mcp` (`default = []`), `srx-telemetry` (`default = []`), and `srx-agent` permanently zero-TLS.
   * **Secondary Trade-off:** Adds one loopback IPC hop per remote call and 20–50 ms cold start on the first network request.

2. **Four Synchronous Wire Codecs vs. Deadlock-Free Bidirectional RPC**
   * **Conflict:** ACP callbacks, MCP server requests, LSP `workspace/configuration`, and DAP events require full-duplex async IO, while current framers block synchronously on one request at a time.
   * **Transform (Segmentation + Extraction + Inversion):** Unify bounded framers (`NdjsonFramer`, `ContentLengthFramer`, `SseParser`), reuse `srx-proto::unicode` and `srx-sys` open flags (`ADR-0034`), and add `SandboxProvider::spawn_piped` (`srx-sandbox`). Replace lockstep loops with decoupled async reader/writer mux actors, `16 KiB` `StderrRingBuffer` capture, and bounded notification queues. Keep `srx-proto` strictly `#![no_std]` plus `alloc` with zero `serde_json::Value`.
   * **Secondary Trade-off:** Adds async task and channel overhead plus explicit coalescing policies for diagnostic or console bursts.

3. **High-Volume Live Protocol Context vs. `<1k` Hello Tax and Frozen Zone 0**
   * **Conflict:** Live MCP tool catalogs, resource pushes, LSP diagnostics, and SCIP graphs bloat prompts and break KV-cache prefixes if placed in Zone 0.
   * **Transform (Separation in Time + Preliminary Action):** Keep `ZONE0_FROZEN_TOOLS` fixed for every cache epoch. Ingest LSP diagnostics (`<= 4 MiB` LRU per worktree, `150–300 ms` debounce, `<= 1,500`-token inline cap with CAS spill), SCIP graphs, and MCP updates out-of-band. Append compact post-prefix turn deltas below cache breakpoints. Render `MCP Apps` `ui://` markup outside agent context and pass only validated action JSON back.
   * **Secondary Trade-off:** Requires one extra meta-tool lookup (`mcp_search` or `read_cas_span`) for full schemas or diagnostics.

4. **Zero-Config Ergonomics vs. Fail-Closed Security and Binary Pinning**
   * **Conflict:** Manual SHA-256 pinning and strict symlink rejection break Homebrew, Nix, `/tmp`, and upgrades, while raw `Command::new` leaves LSP and MCP unsandboxed.
   * **Transform (Separation by Condition + Self-Service):** Route every protocol subprocess (MCP, LSP, DAP, external ACP) through `SandboxProvider::spawn_piped` (`Tier2OsSandbox`, `AirgapLocal` default for local tools). Canonicalize symlinks at registration time (`resolve-then-pin`), then enforce `O_NOFOLLOW` on the canonical path at spawn. Auto-pin operator-owned read-only air-gapped tools in machine-local `$XDG_STATE_HOME/srx/bin-locks.toml`, while repo-declared, network, and mutating servers remain fail-closed. Turn hash or schema drift into one-click audited re-pin prompts.
   * **Secondary Trade-off:** Requires curated read-only toolchain mount profiles per language and atomic lockfile updates.

5. **Bidirectional ACP Parity vs. Single-Authority Native Agent Execution**
   * **Conflict:** Running Sharbh as both an ACP server and an ACP client risks duplicating session state, policy gates, cancellation, and event streams.
   * **Transform (Inversion + Canonical Turn IR):** Define one canonical Turn Event IR in `srx-proto`. Consolidate one official-schema bidirectional ACP codec in `srx-agent` (`src/acp/`). Turn `srx acp` into a thin shim backed by live `srxd` and `srx-agent` turns. Place `srx-agent` execution behind a `TurnExecutor` trait with `NativeLoopExecutor` and `ExternalAcpExecutor`, so both directions reuse `Cedar`, `TaintTracker`, and `CheckpointLedger`.
   * **Secondary Trade-off:** External IDE writes via `fs/write_text_file` require hash re-verification before local checkpoints advance.

### Part B: Target Architecture Diagram

```mermaid
flowchart TD
    Surfaces["Surfaces: srx, srx-tui, srx-ui, srx-web, srx-mobile"] --> Srxd["srxd Control Plane (zero TLS, under 50 MiB RSS)"]
    IdeHost["External ACP Host (Zed, JetBrains, VS Code)"] --> AcpShim["srx acp Thin Shim"]
    AcpShim --> Srxd
    Srxd -->|"srx-proto IPC"| Agent["srx-agent (ACP codec, TurnExecutor, TaintTracker)"]
    Srxd -->|"srx-proto IPC"| McpW["srx-mcp Worker (gated runtime, default pure)"]
    Srxd -->|"srx-proto IPC"| IndexW["srx-index Worker (async LSP 3.18, SCIP)"]
    Srxd -->|"srx-proto IPC"| DebugW["srx-debug Worker (live DAP, lldb-dap, debugpy)"]
    Srxd -->|"srx-proto IPC"| TelW["srx-telemetry Worker (OTLP/HTTP JSON, SARIF)"]
    Srxd -->|"srx-proto IPC"| LlmW["srx-llm (sole WireProtocol codec owner)"]
    McpW -->|"spawn_piped"| Jail["srx-sandbox (Tier2OsSandbox, srx-jail)"]
    IndexW -->|"spawn_piped"| Jail
    DebugW -->|"spawn_piped"| Jail
    Agent -->|"spawn_piped (external ACP)"| Jail
    McpW -->|"no_auth loopback HTTP"| Proxy["srx-proxy (lazy TLS, OAuth 2.1, SSRF, scrub)"]
    TelW -->|"no_auth loopback HTTP"| Proxy
    LlmW -->|"no_auth loopback HTTP"| Proxy
```

### Part C: Deduplicated Security, Concurrency, UX, and Verification Requirements

* **TrustRank and Taint Propagation:** Assign `UntrustedExternal` to remote HTTP MCP, external ACP, and external SCIP data. Assign `RepoUnverified` to repo LSP diagnostics. Assign `ToolOutput` to confined stdio MCP and DAP outputs. Propagate taint into `TaintTracker` before LLM ingestion.
* **Reverse-RPC Guards:** Gate `sampling/createMessage` behind fail-closed `Cedar` `McpSampling` with zero parent context and micro-USD ceilings. Render `elicitation/create` in non-spoofable UI chrome, run `check_outbound_json_secrets` on answers, and block URL mode in `AirgapLocal`. Require `Cedar` plus session grants on every `ui://` tool call.
* **Unified Human Interaction Queue:** Route `Cedar` approvals, ACP `session/request_permission`, MCP `elicitation/create`, and MCP `sampling/createMessage` into one `srxd` queue with provenance badges (`[Policy: Cedar]`, `[ACP Agent: name]`, `[MCP: server]`). Fail closed in non-interactive runs (`!stdin.is_terminal()`). Cap `allow_always` to session plus tool fingerprint so it never overrides `Cedar` `forbid`.
* **Three-Tier OAuth 2.1 / RFC 9728 UX (Wave 1B, in `srx-proxy --broker`):** Keep 100% of token exchange, PKCE `S256` state, refresh rotation, and keyring custody inside `srx-proxy`. Bind tokens with RFC 8707 `resource` audience `(origin, issuer, scope)`. Fetch metadata from same-origin or operator-approved issuers only with zero HTTP redirects. Use desktop PKCE loopback when a browser exists, switch to RFC 8628 Device Grant or paste-redirect over SSH/TUI, and fail closed with exact remediation in `AirgapLocal`.
* **Crate Walls, `CapFlags`, and `srxd` Lanes:** Allocate coarse `CapFlags::PROTOCOL_WAVE1_V1 = 1 << 39` and `PROTOCOL_WAVE2_V1 = 1 << 40` in `srx-proto` (bits `0..=38` are already assigned through `ROAM_PARITY_V1`). Reserve disjoint `rpc_kind` ranges: `0x0346..=0x034F` (MCP), `0x0355..=0x036F` (ACP, avoiding `0x0350..=0x0354`), `0x0370..=0x037F` (DAP), `0x0830..=0x083F` (LSP, avoiding Outliner Core `0x0810..=0x082F`), `0x0840..=0x084F` (SCIP), and `0x0930..=0x093F` (Telemetry). Add `Lane::Lsp`, `Lane::Debug`, and `Lane::Agent` in `srxd/src/rpc_lanes.rs`. Decouple elicitation and sampling waits from `Lane::Mcp`. Page or CAS-spill payloads above `64 KiB` on `SocketPlane::Client`. Keep `cargo xtask arch check` green under `ADR-0034`.
* **LSP Offsets and Headless `srx-editor`:** Add `PositionEncoding` (`Utf8 | Utf16 | Utf32`) in `srx-proto`. Implement `O(log n)` `position_to_byte` and `byte_to_position` on `RopeBuffer` in `srx-editor` (`ADR-0004`) with surrogate-pair clamping and EOL stripping. Apply `documentChanges` atomically in reverse order with `BufferRev` checks. Keep `srx-editor` free of `tokio` and `srx-index`.
* **DAP Single-Writer and Crash Safety:** Persist hypotheses and probe manifests via `srxd` IPC instead of direct `srx-kernel.db` writes (`K-INV-22`). Record `(pid, started_ns)` and file BLAKE3 digests. On crash recovery, reap `launch` trees (never kill `attach` targets) and mark edited probe files `DirtyConflict` instead of overwriting user edits.
* **UX and Diagnostics Hygiene:** Make `srx acp`, `srx mcp serve`, and `srx -p` resolve `default_state_dir()` automatically and ban silent `"offline": true` success replies. Call `srx_mcp::is_blocked_mcp_env_key` and `validate_launcher` from `srx/src/mcp.rs`. Implement real layer provenance in `srx config show`, live `Cedar` lookup in `srx policy explain`, distinct JSON-RPC error codes (`-32001` policy, `-32002` approval, `-32003` daemon, `-32004` airgap), and `srx doctor --protocols`. Accept kebab-case aliases alongside enum names. Define explicit `MCP Apps` fallbacks: `srx-webview`/iframe on GUI/Web (`v0.2.0`), structured text menu on TUI, metadata notice on CLI, read-only summary on TV.
* **SRE Observability:** Propagate W3C `traceparent` and `EXT_TAG_TRACE_CTX` across every hop from ACP to `srx-proxy`. Attach `16 KiB` `StderrRingBuffer`, per-request timeouts, and `ProcessReapRecord` to every spawned peer. Expose per-protocol connection, queue-depth, and drop counters in `CMD_DIAG_BUNDLE`.
* **Deterministic Two-Tier Proof Bar:**
  1. *CI-Mandatory Offline Tier:* Validate frames against pinned, license-verified upstream JSON Schemas (`Apache-2.0`/`MIT`). Run pure-Rust hermetic loopback and pipe peer tests covering `AirgapLocal` deny, live success, SSE `Last-Event-ID` and `404` reconnect, RFC 9728 SSRF negative tests, UTF-16 emoji positions, mid-turn `session/cancel`, and `SIGKILL` probe recovery.
  2. *Opt-In Real Peer Tier:* Gate external installed-toolchain tests (`rust-analyzer`, `lldb-dap`, `debugpy`, reference MCP/ACP peers) behind `SRX_CONFORMANCE_REAL_PEERS=1` with zero test-time downloads.

## Goals vs. Non-Goals

### In-Scope Goals (Phased Slices)

* **Wave 0 (Prep Consolidation):** Unify `NdjsonFramer`, `ContentLengthFramer`, `SseParser`, pinned-binary SHA-256 verification, and `SandboxProvider::spawn_piped` (reusing `srx-proto::unicode` and `srx-sys` flags from `ADR-0034`). Delete the duplicate HTTP/SSE/LLM codec in `crates/srx-agent/src/types.rs`. Fix `srx/src/mcp.rs` validation drift and promote `--state-dir` to one global flag.
* **Wave 1A (Lean Core, `v0.1.0`):** Ship official-schema `srx acp` server backed by live `srxd` and `srx-agent` turns (removing both echo stubs). Ship client-initiated MCP `2025-11-25` (with `2025-03-26` fallback, structured outputs, `hyper`-backed Streamable HTTP `POST` via `srx-proxy` static auth, and `UiSlotTree`/`TuiFallbackNode` for `ui://`). Ship async `LSP 3.18`/`3.17` inside `srx-index` with `srx-sandbox`, pull diagnostics, mandatory server replies, and IPC projection to `srx-editor`, `srx-ui`, `srx-tui`, and `srx-agent`.
* **Wave 1B (Bidirectional Extensions and Auth, `v0.2.0`):** Ship outbound ACP client (`ExternalAcpExecutor` under `ByoExecutionTier`), full `srx mcp serve` (building on `ADR-0032` `srxd::ptc_mcp`), local OAuth 2.1 PKCE `S256` plus RFC 9728 broker in `srx-proxy`, MCP reverse-RPCs (`Tasks`, `Elicitation`, `Sampling`, `Resource Subscriptions` with `Last-Event-ID` reconnect), and `srx-webview` HTML `ui://` frames (`ADR-0015`).
* **Wave 2A (Live Debug and `tree-sitter` SCIP):** Ship lazy `srx-debug` worker for `lldb-dap` and `debugpy` with crash-safe probe recovery. Upgrade `crates/srx-index/src/scip.rs` from line-prefix heuristics to workspace `tree-sitter`. Defer binary `.scip` protobuf ingestion and cross-repo navigation to `v0.2.0` (`FF-017`).
* **Wave 2B (LLM Parity, Telemetry, and SARIF):** Fix `LlmRequestExtras`, `StreamChunk` deltas, Anthropic `x-api-key` plus thinking-block signatures, and OpenAI Responses `store: false` / `output_item` events inside `srx-llm`. Ship opt-in `srx-telemetry` OTLP/HTTP JSON export via `srx-proxy` (preserving `v0.4.0` crate partition) and full SARIF `2.1.0` export/ingest parity.

### Out-of-Scope Non-Goals

* Adding a `45th` workspace crate or breaking `srx-proto` `#![no_std]` plus `alloc`.
* Linking `rustls`, `hyper`, `tokio` HTTP clients, `llm`, or UI crates into `srxd` default features.
* Pulling `rmcp`, `reqwest`, `opentelemetry-otlp`, `tonic`, `prost-build`, `protoc`, `openssl-sys`, `native-tls`, or `aws-lc-rs`.
* Implementing `A2A`, `AG-UI`, `HTTP/3`, `WebTransport`, `Git 3.0 reftable`, `wasmtime` `WASI 0.3` AOT (`ADR-0007`), or Sharbh-as-LSP-server in these waves.
* Relying on stateful server-side OpenAI Responses `previous_response_id` under ZDR or air-gap modes.
* Implementing OAuth 2.1 Dynamic Client Registration (`RFC 7591`) in Wave 1 while the MCP spec moves toward CIMD.
* Adding `disassemble`, `runInTerminal` reverse-requests, or multi-target attach in initial Wave 2 DAP.

## Alternatives Weighed

* **Adopt `rmcp 3.15.x` for MCP:** Rejected. `rmcp` pulls `reqwest` (banned in `deny.toml`) and `axum`/`tower`, and conflicts with `srx-mcp` linear permits, rug-pull quarantine, and `srxd`'s zero-HTTP wall.
* **Adopt `opentelemetry-otlp` + `tonic` + `prost` gRPC:** Rejected. Pulls over 100 crates and threatens `<50 MiB` RSS for an opt-in exporter. Pure-Rust OTLP/HTTP JSON via loopback `srx-proxy` requires roughly 100 lines.
* **Use `prost-build` + `protoc` for SCIP:** Rejected. Adds a non-Rust C++ compiler tool into air-gapped CI. A bounded zero-`protoc` pure-Rust wire decoder avoids external build tools and `unsafe`.
* **Link `srx-index` or `srx-webview` directly into `srx-editor`, `srx-ui`, or `srx-tui`:** Rejected. Breaks `srx-editor` `wasm32` / `default-features = false` builds and violates `specs/README.md` process walls.
* **Place `serde_json::Value` protocol DTOs in `srx-proto`:** Rejected. Breaks `#![no_std]` plus `alloc` compilation across `srx-editor`, `srx-kit`, and `srx-web`.
* **Ship all experimental MCP `2025-11-25` reverse-RPCs, OAuth, and both ACP directions in one Wave 1:** Rejected by structural and YAGNI review. Creates pipe-buffer deadlocks, spec-churn rewrites, and conflicts with `ADR-0015` (`ui://` HTML in `v0.2.0`), `ADR-0029` (`srx mcp serve` in `v0.2.0`), and `ADR-0032` (`srxd::ptc_mcp` in `v0.2.0`).
* **Keep `LoopbackProxyTransport` in `srx-agent` alongside `srx-llm`:** Rejected. Maintains two drifting OpenAI/Anthropic codecs and duplicates chunked-HTTP and SSE parsing bugs.

## Key Decisions & Next Steps

### Settled Constraints

* Route all outbound HTTPS, OAuth 2.1 tokens, and OTLP export through `srx-proxy`.
* Keep `srx-mcp` (`default = []`), `srx-telemetry` (`default = []`), `srx-editor`, and `srxd` free of TLS and heavy runtime dependencies.
* Consolidate one bidirectional ACP codec in `srx-agent`, one LLM dialect owner in `srx-llm`, and shared framers/hygiene before adding new protocol features.
* Fix both echo stubs (`srx/src/acp.rs` and `srxd/src/opencode.rs`) and replace unsandboxed `Command::new` spawns with `SandboxProvider::spawn_piped`.

### Resolved Trade-Off Decisions (Locked in ADR-0035)

1. **Wave 1A vs. Wave 1B Cut Line:** Adopt the lean split. Wave 1A (`v0.1.0`) ships Wave 0 consolidation, official-schema ACP server, client-initiated MCP `2025-11-25` (`2025-03-26` fallback, Streamable HTTP via `srx-proxy` static auth, `UiSlotTree` fallback), and async LSP `3.18`/`3.17`. Wave 1B (`v0.2.0`) ships outbound ACP client, `srx mcp serve`, local OAuth 2.1 PKCE `S256` / RFC 9728 in `srx-proxy`, MCP reverse-RPCs (`Tasks`, `Elicitation`, `Sampling`, `Resource Subscriptions`), and `srx-webview` HTML `ui://` frames (preserving `ADR-0015`, `ADR-0029`, and `ADR-0032`).
2. **Wave 2A SCIP Scope:** Upgrade `crates/srx-index/src/scip.rs` from line-prefix heuristics to workspace `tree-sitter` in Wave 2A. Defer binary `.scip` protobuf ingestion and cross-repo navigation to `v0.2.0` (`FF-017`).
3. **Permissive Wire-Type Crates vs. First-Party Structs:** Adopt pure-data `Apache-2.0`/`MIT` schema crates (`agent-client-protocol-schema` and `lsp-types`) behind Sharbh wrapper traits after passing `cargo deny check`. Keep MCP, DAP, OTLP, and SARIF structs first-party.

### Spec and ADR Synchronization Status

* Accepted [ADR-0035](../adr/0035-protocols.md) amends [ADR-0006](../adr/0006-transport.md), [ADR-0015](../adr/0015-plugin.md), [ADR-0029](../adr/0029-ptc.md), and [ADR-0032](../adr/0032-codemode.md).
* Waves `0`, `1A`, `1B`, `2A`, and `2B` are implemented on `main` across `srx-proto`, `srx-sandbox`, `srx-editor`, `srxd`, `srx-kernel`, `srx-mcp`, `srx-index`, `srx-debug`, `srx-telemetry`, `srx-verify`, `srx-llm`, `srx-agent`, and `srx`.
* The `v0.2.0` pure-Rust modules landed on `main`: `srx-webview` `ui://` HTML validator and bridge, zero-`protoc` binary `.scip` decoder, pure-Rust `SharbhLspServer`, `A2A v1.0`, and `AG-UI` SSE.
* The `v0.4.0` infrastructure modules landed on `main`: pure-Rust Git 3.0 binary reftable reader (`srx-vcs`), RFC 9114 HTTP/3 and WebTransport framing (`srx-relay`), `WASI 0.3` dual-world negotiation (`srx-wit`), and `wasmtime 48.0.12` `aot-wasmtime` (`srx-wasm`).
* `srx-relay` now includes optional feature `quic-quinn` (`quinn` `0.11`, `rustls` `0.23`, and `ring`) for TLS 1.3 ALPN `h3` WebTransport datagrams. Default `srx-relay` builds keep zero QUIC dependencies.
* `srxd` hosts live `ProtocolSurfaceState` RPCs (`0x0360..=0x0362`). `srx-tui`, `srx-ui`, `srx-web`, `srx`, and `srx-relay` (`/api/v1/protocols/*`) read them, and `srx-agent` (A2A, AG-UI) and `srx-index` (LSP) send updates.
* `SharbhLspServer` supports `workspace/symbol` and `textDocument/references`. `srx-mcp` exposes read-only `srx.protocols.surface` over `CMD_PROTOCOL_SURFACE_GET`.
* `srx protocols` exposes `reftable-check` and `wasi-check`. `srx acp` sends metadata-only `AG-UI` turn events to `srxd`.
* `srx protocols` adds `acp-probe` (`srx-agent` to `srx acp`), `sarif-check`, and an 8-pillar `srx protocols check` gate.
* `srx-telemetry` adds `otlp-check` for `srx protocols check` (`9` pillars) plus live `srx-debug-worker --stdio-ipc` conformance.
* `SharbhLspServer` adds BiDi quick-fix `codeAction` and `completion`. `srx protocols check` verifies 11 pillars across all 8 protocol helper binaries.
* `srx protocols` adds `oauth-check` (`12` pillars) and live `srx mcp listen` StreamableHTTP conformance tests.
* `srx-llm` adds `dialect-check` (`13` pillars across `9` helpers) and `srx acp` propagates W3C `traceparent` via `EXT_TAG_TRACE_CTX`.
* A2A and ACP chat RPCs propagate W3C `traceparent`. Live `srxd` conformance verifies A2A, LSP, ACP, CLI, and StreamableHTTP MCP together.
* `srx-sandbox` adds resolve-then-pin `bin-locks.toml` TOFU custody and `srx protocols check` verifies `14` pillars.
* `LocalSandboxProvider` adds `spawn_piped_pinned`. `srx` adds `doctor --protocols` and `protocols bin-locks` (`pin`, `list`, `verify`).
* MCP, LSP, DAP, and external ACP sandbox transports enforce `bin-locks.toml` pinning through `spawn_piped_pinned`.
* `CMD_DIAG_BUNDLE` exposes per-protocol connection, queue-depth, and drop counters for `mcp`, `lsp`, `dap`, `acp`, `a2a`, and `ag_ui`.
* `srx-debug` adds crash-safe recovery manifests that reap only `launch` targets and mark edited probe files `DirtyConflict`.
* `srxd` hosts the unified human interaction queue on `Lane::Safety` (`0x0363..=0x0365`). `srx protocols check` verifies `15` pillars.
* `srx policy explain` queries live `Cedar`, `srx config show` reports layer provenance, and CLI parsers accept kebab-case aliases.
* `srx acp` resolves `default_state_dir()`, bans silent offline replies, emits `-32001..-32004` codes, and projects `MCP Apps` fallbacks.
* `srx-sandbox` adds `16 KiB` `StderrRingBuffer` and `SandboxProcessReapRecord`. Conformance adds opt-in `SRX_CONFORMANCE_REAL_PEERS=1` checks.
* ACP, DAP, LSP (`srx-index`, `srx-lsp`), and MCP transports attach `16 KiB` `StderrRingBuffer` drains and emit `SandboxProcessReapRecord` audits.
* Updated [design/README.md](./README.md), [adr/README.md](../adr/README.md), [specs/README.md](../specs/README.md), [specs/proto.md](../specs/proto.md), [specs/compute.md](../specs/compute.md), [specs/agent.md](../specs/agent.md), [specs/sandbox.md](../specs/sandbox.md), [features/freeze.md](../features/freeze.md), [design/roadmap.md](./roadmap.md), [design/settings.md](./settings.md), and `.agents/rules/sharbh.md` (rendered to [AGENTS.md](../AGENTS.md)).
* Aligned core protocol dossiers (`a2a`, `acp`, `lsp-dap`, `mcp`, `scip`, `wasm-wasi`), refreshed `features/ledger.yaml`, and exposed unified `srx protocols`, `srx index`, and `srx relay` CLI commands.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` gates MCP tools, sampling, elicitation, and `ui://` bridge calls. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` backs `TrustRank` taint isolation across remote MCP, ACP, and LSP inputs. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Drives canonical `srx-proto::unicode` checks across every protocol boundary. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` grounds frozen Zone 0 and post-prefix diagnostic/MCP deltas. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Capability handles govern `srx-proxy` OAuth slots and `spawn_piped` confinement. |
