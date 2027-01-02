# Local-First Hybrid LLM Inference for Sharbh

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Implemented
* **Date:** 2026-12-20
* **Standard:** ASD-STE100 Issue 9

---

## Overview

Sharbh relies on closed cloud providers for LLMs in default code workflows. This design moves Sharbh to a hybrid architecture for local-first inference on a 16 GiB unified-memory laptop.

Low-latency triage (`Quick`), inline edit predictions (`EditPredict`), and private tasks (`LocalPrivate`) run locally by default. Multi-file work (`Standard`) offers a `/setup` choice between `Local-Only` and `Hybrid`. Complex plans (`Deep`) stay an explicit cloud fallback (opt-in).

Phase 1 delivers a minimal baseline with open-source `Interop` runtimes (`llama-server`, `Ollama`, `mlx-lm`, `mistral-rs`, `vllm`, `SGLang`, `oMLX`, `vllm-mlx`, `Docker Model Runner`, `KTransformers`, and `RamaLama`) behind airgap, stream, and memory-lease walls. External `mistral-rs` (`mistralrs serve`) runs as a loopback `Interop` endpoint, distinct from excluded embedded `mistralrs-core 0.8.1`. It reuses current Sharbh components: `LlmTransport`, `GrammarValidator`, `srx-sandbox`, `srx-kernel` lease helpers, `srx_kernel::ResourceLeaseBroker` (which `srxd` hosts), `LinearSecretMatcher`, and `DeclassificationReceipt`.

Phase 2 builds an optional, crash-isolated `srx-llm-local` binary inside `crates/srx-llm` to preserve the 44-crate cap. It embeds `candle-core 0.11.1`, `candle-nn 0.11.1`, and `candle-transformers 0.11.1` (legacy fallback). It also embeds `tokenizers 0.23.1` (`fancy-regex`), `llguidance`, and `MappedWeightFile` behind `LocalInferEngine`. Wave 3 adds the first-party GQA decoder (`gqa.rs`) and two-slot KV arena (`kv.rs`) behind `SRX_LLM_LOCAL_KV_BACKEND=native|legacy`. Optional `local-infer-metal` turns on Metal support on Apple Silicon. Published `mistralrs-core 0.8.1` requires `hf-hub` and `reqwest` unconditionally, so Sharbh excludes it. The binary enters default use only after it passes 16 GiB parity gates against `llama-server` (and `mlx-lm` on Apple Silicon). Typed contracts use `serde::DeserializeOwned`, `schemars::JsonSchema`, a blanket `SrxContract` trait, and `GrammarValidator` with engine grammar constraints. Sharbh does not build a custom agentic language for Phase 3.

## The Problem

Four defects block local-first inference in Sharbh today:

1. **Cloud dependence raises cost, latency, and egress risk:** Default agent loops route to remote APIs through `srx-proxy` ([adr/0006-transport.md](../adr/0006-transport.md)). High-frequency tasks add remote latency, repeated token cost, and source egress for local tasks.
2. **Broken local transport and discovery stubs:** `LoopbackProxyTransport` ([crates/srx-llm/src/probe.rs](../crates/srx-llm/src/probe.rs)) posts non-standard JSON and lacks SSE streams and mid-token cancel. It estimates token counts as `len / 4` and leaves `soft_unload()` empty. `LocalEndpointProbe` omits `mlx-lm` and connects over raw TCP without HTTP fingerprint checks.
3. **Unenforced airgap and privacy walls:** In [baseline.cedar](../crates/srx-policy/policies/baseline.cedar), `inv-5a-airgap-forbid-egress` skips denial when `context.declassified` is true. It covers only `Srx::Agent` and omits `Srx::Worker`, `Srx::Plugin`, and `Srx::Action::"CallMcp"`. `LocalEndpointProbe` marks every open loopback port safe for `EgressTier::AirgapLocal`. That flaw lets SSH tunnels or ambient daemons leak code.
4. **OOM and swap-thrash risk on 16 GiB laptops:** `VramLeaseGuard` ([crates/srx-llm/src/guard.rs](../crates/srx-llm/src/guard.rs)) subtracts a fixed reserve from 16 GiB. That yields a 10 GiB budget that exceeds free build RAM. On a 16 GiB laptop, budget estimates allocate OS (`4.0–5.5 GiB`), Sharbh (`~0.5 GiB`), `rust-analyzer` (`1.0–2.0 GiB`), and `cargo check` (`1.5–3.5 GiB`), or `7.0–11.5 GiB` total. That leaves `4.5–9.0 GiB` free (`7.0 GiB` typical). A `2.5 GiB` spike reserve leaves **`<= 4.5 GiB`** for active-build LLM memory from `7.0 GiB` typical free RAM. Worst-case `4.5 GiB` free relies on `Elevated` and `Critical` reclaim thresholds. Also, `VramLeaseGuard` bypasses `srx_kernel::ResourceLeaseBroker` in `srxd` ([crates/srx-kernel/src/broker.rs](../crates/srx-kernel/src/broker.rs)).

## Goals

* **Local-first default routes:** Route `Quick`, `EditPredict`, and `LocalPrivate` to local engines by default. Offer `/setup` choice for `Standard` (`Local-Only` or `Hybrid`). Keep `Deep` cloud calls as opt-in fallback.
* **AirgapLocal enforcement and fail-closed privacy:** Fix `baseline.cedar` `inv-5a` for all non-human principals and MCP calls with no `declassified` bypass. Allow only `SupervisedAirgap` workers under `EgressTier::AirgapLocal`. Block cloud egress for `ModelIntent::LocalPrivate` under every tier. Gate online escalation on `LinearSecretMatcher` block-on-match and signed `DeclassificationReceipt`.
* **16 GiB memory coexistence:** Enforce one heavy GPU lease for a model (`> 512 MiB`) under `srxd`. Allow CPU-only `srx-onnx` (`<= 120 MiB`) at `Nominal` pressure. Target `0` OOM/Jetsam kills and `< 10 MiB/s` sustained swap-in (`1-minute` mean window) over a 30-minute build soak. Limit `soft_unload` p95 latency to `<= 2 s` (`2 s` grace). Reap `100%` of workers in `<= 5 s`.
* **Interactive latency and tool accuracy (16 GiB Apple Silicon, `>= 100 GB/s`):**
  * `EditPredict` (`<= 2K` context): p95 TTFT `<= 250 ms`, cancel `<= 50 ms`, decode `>= 30 tok/s` on the active-build default (`3B–4B Q4`).
  * `Quick` / `LocalPrivate` (`8K–14K` context): warm p95 TTFT `<= 1.5 s` and decode `>= 20 tok/s` (target `25 tok/s`).
  * Tool accuracy (`Quick` / `LocalPrivate`): valid tool-call JSON `>= 99.5%` (`< 2%` `GrammarRejected`, pre-retry) and semantic accuracy `>= 95%` on the Sharbh holdout corpus.
* **Minimal control plane in pure Rust and gated Phase 2 worker:** Keep `srx-llm` `< 25 MiB` RSS and `#![forbid(unsafe_code)]`. Reuse current `LlmTransport`, `GrammarValidator`, `srx-sandbox`, and `srx-kernel` lease helpers. Keep the 44-crate cap with `srx-llm-local` as a feature-gated binary built in a separate target directory. Promote `srx-llm-local` only after it passes `cargo-deny` and parity gates against `llama-server` (and `mlx-lm` on Apple Silicon):
  * `>= 85%` decode tok/s and `<= 105%` peak RSS.
  * `>= 99.5%` valid tool-call JSON, `>= 95%` semantic accuracy, and `0` OOMs.
* **Bootstrap, telemetry, and rollback:** Ship these CLI commands:
  * `srx doctor --verify-local`, `srx model import <path>`, `srx route explain`, and `srx llm fit <path>`.
  * `srx llm status --json`, `srx llm reset-quarantine --local-breaker`, `srx llm rollback --to-interop|--to-local-infer`, `srx bench --verify-16gb`, and `cargo xtask bench parity`.

## Non-Goals

* **No custom agentic language or compiler for Phase 3:** Sharbh does not build a custom DSL that compiles to Rust or WASI.
* **No concurrent GPU residency for multiple models on `<= 16 GiB` hosts:** Neural draft models wait for `>= 32 GiB` profiles. Phase 1 uses draft hints from native lookup in `llama-server`.
* **No speculative abstractions upfront:** Defer custom JSON repair (`sap.rs`), the `BAML` verdict flip, and custom AST drafter (`draft.rs`). Defer FD transfer with Unix `SCM_RIGHTS` and thermal/battery backoff until Phase 1 benchmarks show a gap. Zero-dependency GGUF header fit prediction (`fit.rs`), `$XDG_CACHE_HOME/srx/llm-calibration.json`, calibrated lease sizing, `ChatML`/`Llama-3` instruct formatting, bandwidth tok/s estimates, and `active_device` telemetry are implemented in `srx-llm`.
* **No unmanaged loopback daemons under `AirgapLocal`:** Ambient `Ollama`, `mlx-lm`, `lm-studio`, or `vllm` servers never serve `EgressTier::AirgapLocal`.
* **No C/C++ FFI inside `srx-llm`:** `llama.cpp` stays out-of-process (`Interop`). Rust workers do not link `ggml` or `llama-cpp-2`.
* **No `Bucket N` hardware benchmarks in `VerifyLane::Lane0`:** Fast `< 200 ms` `cargo check` loops do not run live inference or memory soaks.

## Open Questions

None. The design settles these architecture boundaries:
* One `LlmTransport` trait serves both local and cloud backends.
* `srxd` owns worker spawn (`srx-llm serve`, `llama-server`, and Phase 2 `srx-llm-local`), OS sandbox confinement, memory leases, PID-to-binary checks, and crash quarantine.
* Read-only confinement in the OS sandbox per model subpath grants `WeightCasStore` access across macOS, Linux, and Windows.
* `srxd` owns safe, inherited framed pipes (`stdin`/`stdout`) for Phase 2 `srx-llm-local` (no `FromRawFd` `unsafe`) and bridges `0x031F..=0x0323` to `srx-llm serve`. Sharbh adds a second control channel only if cancel measurements exceed `50 ms`.

## Critical User Journeys (CUJs)

### CUJ 1: First-Run Local Bootstrap (Online and Airgapped Offline)

* **Given:** A developer installs Sharbh on a 16 GiB laptop with no local models. Case A is online. Case B is airgapped with a GGUF file on disk.
* **When:** The user runs `srx doctor --verify-local` (Case A) or `srx model import /path/to/model.gguf` (Case B), then sends a `Quick` prompt.
* **Then:**
  * Case A checks free RAM and reports local engines (`Ollama`, `mlx-lm`, `lm-studio`, `vllm`). It also offers a SHA-256-pinned download with disk and RAM disclosure. It verifies the checksum on ingest into `WeightCasStore` and passes a smoke check.
  * Case B checks free disk and cache quota. It hashes the GGUF once into `WeightCasStore` with atomic write and rename, confirms conservative 16 GiB fit, and serves the prompt offline.

### CUJ 2: Inline `EditPredict` Alongside `cargo check` on 16 GiB Hardware

* **Given:** A developer edits a multi-crate Rust workspace on a 16 GiB Apple Silicon host (`>= 100 GB/s`). `rust-analyzer` is active and the default `3B–4B Q4` model stays resident.
* **When:** The user types while `cargo check` runs in a terminal pane (`OSC 133` build start).
* **Then:**
  * `EditPredict` uses lookup draft hints and cancels or replaces any active foreground turn (`<= 50 ms`) to target `<= 250 ms` p95 TTFT.
  * `OSC 133` lowers the poll interval for memory pressure in `srxd` from `500 ms` to `50 ms`. If pressure reaches `Elevated`, `srxd` tells `srx-llm` to erase idle KV state and reclaim purgeable buffers. Reclamation targets zero Jetsam kills and `< 10 MiB/s` swap-in. Sharbh shows an async notice when reclamation starts.

### CUJ 3: Fail-Closed Local Stall and Online Cloud Escalation

* **Given:** A developer runs in online `Hybrid` mode (`EgressTier::InternetRelay`) and hits repeated verification failures on a multi-file task.
* **When:** `LoopThrashGuard` trips after local retries fail.
* **Then:**
  * Sharbh does not downgrade to a smaller quant for a capability stall and never sends code silently to a cloud API.
  * `srxd` runs `LinearSecretMatcher` over the candidate payload. Any match blocks escalation and shows the secret match count.
  * On a clean pass, Sharbh shows a `CloudEscalationCard` with exact files, token count, canonical post-redaction `source_digest`, target provider/model, and TTL.
  * Approval mints a signed `DeclassificationReceipt`. The session approval ledger in memory inside `srxd` (keyed by `receipt_id`) tracks allowed files and optional turn limits. Denial or non-interactive CI exits non-zero with no cloud egress.

### CUJ 4: Airgap Enforcement Against Ambient or Spoofed Loopback Ports

* **Given:** An operator sets `EgressTier::AirgapLocal` on a host with ambient `Ollama` and an SSH tunnel on localhost.
* **When:** An agent, worker, or plugin submits a `Quick` or `LocalPrivate` turn, or passes `context.declassified = true` to a cloud endpoint or MCP server.
* **Then:**
  * `baseline.cedar` (`inv-5a-airgap-forbid-egress`) denies remote egress and MCP calls for all non-human principals regardless of `context.declassified`.
  * `srx-llm` ignores ambient daemons and spoofed localhost ports. It routes only to a `SupervisedAirgap` worker that `srxd` confines inside `srx-sandbox`.
  * If no verified local model or supervised worker exists, the turn fails closed with offline recovery steps.

### CUJ 5: Benchmark-Gated Phase 2 Promotion and Rollback

* **Given:** Phase 1 runs on supervised `llama-server`, and the operator enables Phase 2 (`srx-llm-local`) for evaluation.
* **When:** `srx bench --verify-16gb` runs alongside `cargo check`, or a GPU fault crashes `srx-llm-local`.
* **Then:**
  * `srx-llm-local` becomes default only after it passes every gate against `llama-server` and `mlx-lm`. Gates require `>= 85%` tok/s, `<= 105%` peak RSS, `>= 99.5%` valid tool-call JSON, `>= 95%` semantic accuracy, and `0` OOMs.
  * If `srx-llm-local` crashes 5 times within 60 s, `srxd` quarantines its deterministic `WorkerId` with `srx_kernel::apply_worker_crash`. It records a redacted crash envelope and cancels in-flight streams. It falls back to `llama-server` only after it confirms binary presence and GGUF magic bytes.

---

## Technical Plan (Architecture)

### 1. Two-Plane Process Topology and Reuse

Sharbh keeps `srx-llm` as a `< 25 MiB`, `#![forbid(unsafe_code)]` router that depends only on `srx-proto` inside the workspace (default build). `srx-agent` removes its direct Cargo dependency on `srx-llm` ([crates/srx-agent/Cargo.toml](../crates/srx-agent/Cargo.toml)). It uses `srx-proto` IPC (`worker.sock`) so feature unification never pulls GPU or `unsafe` crates into `srx-agent`, `srx-llm`, or `srxd`.

`srxd` stays the single control-plane authority and single database writer ([specs/kernel.md](../specs/kernel.md)). It already links `srx-policy`, `srx-sys`, `srx-kernel`, `srx-store`, and `srx-sandbox`. `srxd` owns worker spawn, OS confinement (`srx-jail` on Linux, Seatbelt on macOS), and process stop. It also owns PID-to-binary checks, 5-in-60-s crash quarantine, secret scans, and memory-lease arbitration. `srxd` spawns `srx-llm serve` on `worker.sock`, forwards inference and local CLI RPCs to it, and bridges pipe frames for Phase 2 `srx-llm-local` (`0x031F..=0x0323`).

```mermaid
flowchart TD
    Agent["srx-agent (No Cargo dependency on srx-llm)"] -->|"srx-proto worker.sock (large inline)"| Srxd["srxd Control Plane (Single DB Writer)"]
    Cli["srx CLI (client.sock and admin.sock)"] -->|"srx-proto UDS"| Srxd
    Srxd --> Cedar["CedarPolicyEngine (inv-5a and inv-5)"]
    Srxd --> Secret["LinearSecretMatcher (block-on-match)"]
    Srxd --> Broker["ResourceLeaseBroker (Single Host Authority)"]
    Srxd --> Lease["srx-kernel lease quarantine (5 in 60 s)"]
    Sys["srx-sys (forbid unsafe, Linux PSI and TCP PID)"] -->|"Safe pressure and PID metrics"| Broker
    Sbox["srx-sandbox (facade over srx-sandbox-sys and srx-jail)"] -->|"macOS host_statistics64, PID check, spawn, stop"| Srxd
    Srxd <-->|"worker.sock: register, leases, RPCs, 0x031F..=0x0328"| SrxLlm["srx-llm serve (under 25 MiB, forbid unsafe)"]
    SrxLlm --> Router["IntentRouter and LlmTransport"]
    SrxLlm --> Cas["WeightCasStore (0700 dir, 0400 files)"]
    subgraph Sandbox["srx-sandbox (Zero-Network Profile and Per-Model RO Subpath)"]
        SupLlama["SupervisedAirgap llama-server (Phase 1)"]
        LocalBin["srx-llm-local (Phase 2: LocalInferEngine and llguidance)"]
    end
    Sbox -->|"Spawn and confine"| Sandbox
    Router -->|"Phase 1: UDS or isolated loopback"| SupLlama
    Srxd <-->|"Phase 2: safe inherited stdin/stdout pipes"| LocalBin
    Router -->|"Online only: loopback HTTP"| Disc["DiscoveredBestEffort (Ollama, mlx-lm, lm-studio, vllm)"]
    Router -->|"Deep or Approved Escalation"| Cloud["Cloud through hyper 1.x to srx-proxy (cloud-transport reserved)"]
```

This design reconciles the `< 50 MB` `srx-llm` limit in [specs/agent.md](../specs/agent.md) and [specs/kernel.md](../specs/kernel.md) to `< 25 MiB`. It updates the `srxd` limit from decimal `< 50 MB` to binary `< 50 MiB` (`specs/kernel.md`, `specs/README.md`, `crates/srxd/src/lib.rs`). It also changes the `soft_unload` timeout note in `specs/agent.md` from `5 s` to `2 s`. It reconciles `state_dir/worker.sock` in `specs/kernel.md`, keeps `srx-verify` on anonymous `socketpair`, amends [adr/0006-transport.md](../adr/0006-transport.md), and documents `LlmTransport::stream()`.

### 2. Security Boundaries and Route Truth Table

#### 2.1 `AirgapLocal` Policy Fix

In [baseline.cedar](../crates/srx-policy/policies/baseline.cedar), `inv-5a-airgap-forbid-egress` removes its `declassified` bypass. It uses a `when`-clause disjunction over `Srx::Agent`, `Srx::Worker`, and `Srx::Plugin`. When `egressTier` is `AirgapLocal`, it forbids `Srx::Action::"CallMcp"` alongside outbound HTTP, A2A, secret injection, and plugin install. `inv-5-egress-require-approval` widens to the same principal disjunction and keeps its four egress actions (`CallMcp` stays under current policy rules for MCP). Under `AirgapLocal`, `CallMcp` also blocks stdio MCP servers at `AgentPolicyGate` callers. Local tools execute as native Sharbh tools, and loopback IPC for `SupervisedAirgap` workers never invokes `EgressHttp`. Inside `srx-llm`, `AirgapLlmGate` enforces the same block for both `EgressTier::AirgapLocal` and `ModelIntent::LocalPrivate`.

#### 2.2 Runtime Security Classes

`LocalEndpointProbe` drops safe tags for raw TCP and scans both IPv4 and IPv6 loopback. It fingerprints ports over HTTP within `< 150 ms` to separate `llama-server` and `mlx-lm` on `:8080`. `srxd` verifies candidate ports with OS PID-to-binary checks before it allows online `DiscoveredBestEffort` routes:

| Runtime Class | Engines | Transport and Isolation | Allowed in `AirgapLocal`? | Lifecycle Owner |
| :--- | :--- | :--- | :--- | :--- |
| **`SupervisedAirgap`** | `llama-server` (Phase 1), `srx-llm-local` (Phase 2) | Private UDS (when supported) or isolated loopback with ephemeral key (`llama-server`); safe inherited `stdin`/`stdout` pipes (`srx-llm-local`); zero-network `srx-sandbox` | **Yes** (only allowed class) | `srxd` through `srx-sandbox` and `srx-kernel` lease state |
| **`DiscoveredBestEffort`** | User `Ollama`, `mlx-lm`, `lm-studio`, `vllm` | Loopback HTTP after `< 150 ms` HTTP fingerprint and `srxd` PID-to-binary check | **No** (hard-blocked) | Read-only discovery; rejects `:cloud` and auto-pull tags |

For `srxd`-spawned `llama-server` children in fallback mode with isolated loopback, `srx-sandbox` network confinement plus an ephemeral API key per launch block unauthenticated loopback connections. No extra PID-to-port lookup is necessary.

#### 2.3 Deterministic Route Truth Table

`EgressTier` variants match [crates/srx-proto/src/policy.rs](../crates/srx-proto/src/policy.rs): `AirgapLocal`, `LanVpnMesh`, and `InternetRelay`. `srx-llm serve` routes `CloudProxy` through a private `srx-proxy` child. Phase 1 still fails closed on `LanVpn` and UI escalation.

| `ModelIntent` | `EgressTier` | Primary Target | On Memory Pressure | On Capability / Grammar / Verification Stall |
| :--- | :--- | :--- | :--- | :--- |
| `EditPredict` | Any | Resident `3B–4B Q4` + lookup draft hints | Trim context / pause during build | Cancel or abstain; never prompt for cloud |
| `Quick` | `AirgapLocal` | `SupervisedAirgap` | Context cap / queue | Fail closed with offline recovery hint |
| `Quick` | `LanVpnMesh` | Local or approved LAN/VPN endpoint | Context cap | Fail closed; block public cloud |
| `Quick` | `InternetRelay` | Local (`SupervisedAirgap` or `DiscoveredBestEffort`) | Context cap | `CloudEscalationCard` -> `DeclassificationReceipt` -> cloud |
| `LocalPrivate` | Any | `SupervisedAirgap` (local only) | Context cap / pause build | Fail closed; cloud escalation forbidden under every tier |
| `Standard` | `AirgapLocal` | `SupervisedAirgap` | Context cap / queue | Fail closed with offline recovery hint |
| `Standard` | `InternetRelay` | `/setup` (`Local-Only` or `Hybrid`) | Context cap (if local) | `Local-Only`: fail closed; `Hybrid`: `CloudEscalationCard` -> receipt |
| `Standard` | `LanVpnMesh` | Local or approved LAN/VPN endpoint | Context cap | Fail closed; block public cloud |
| `Verify` | `AirgapLocal` / `LanVpnMesh` | Distinct local family of models if resident, else `Hold` | Queue or yield | Return `Hold` advisory; no silent self-verification |
| `Verify` | `InternetRelay` | Distinct provider family through `srx-proxy` | N/A | Requires `DeclassificationReceipt` |
| `Deep` | `InternetRelay` | Opt-in cloud through `srx-proxy` | N/A | `StickyCredentialPool` cooldown / rotation; requires `DeclassificationReceipt` in Phase 1 (`inv-5`) |
| `Deep` | `LanVpnMesh` | Largest resident local or approved LAN/VPN model | Context cap / queue | Fail closed; block public cloud |
| `Deep` | `AirgapLocal` | Largest resident `SupervisedAirgap` model | Context cap / queue | Fail closed; no cloud egress |

Every online local-to-cloud escalation runs `LinearSecretMatcher` inside `srxd` to keep `cedar-policy` out of `srx-llm`. **Rule:** Any match blocks escalation and reports the match count; Sharbh never silently redacts and forwards context. The baseline matches 18 literal prefixes ([crates/srx-policy/src/secrets.rs](../crates/srx-policy/src/secrets.rs)). Sharbh tracks wider pattern coverage and category labels for pre-GA work.

Phase 1 reuses `DeclassificationReceipt` unchanged (`#[serde(deny_unknown_fields)]`) and delegates verification to `srx_policy::verify_declassification_receipt`. The receipt binds the canonical post-redaction digest, `destination_scope` (`{scheme}://{host}{path}` in `srx-proxy`; `request.resource_id` in `PolicyEngine::evaluate`), and expiration TTL (`now_ns < expires_ns`). Current `TaskUsdCap` bounds cost. `srx-proxy` extracts and verifies the receipt before it strips anti-spoof headers, confirms the wire body digest, and marks `receipt_id` consumed. A session approval ledger in memory inside `srxd` (keyed by `receipt_id`) tracks allowed files and turn caps and clears on daemon restart. Every later turn re-runs `LinearSecretMatcher` and verifies files stay inside that allowed set; scope expansion shows a delta approval card. Non-interactive CI exits with non-zero status unless an operator authorizes it first.

### 3. Single-Authority 16 GiB Unified-Memory Architecture

#### 3.1 `srx_kernel::ResourceLeaseBroker` and Pressure Signals
`srxd` implements `srx_kernel::ResourceLeaseBroker` over `resource_grants` ([crates/srx-store/src/ddl.rs](../crates/srx-store/src/ddl.rs)). It allows at most one heavy GPU lease (`> 512 MiB`, `Active` or `Revoking`) on `<= 16 GiB` hosts. `srxd` sets `single_gpu_cap` server-side from host RAM. CPU-only `srx-onnx` (`<= 120 MiB`) can co-reside at `Nominal` pressure.

Platform boundaries respect safety rules for current crates:
* `srx-sys` stays `#![forbid(unsafe_code)]`, `serde`-free, and free of GPU crates. It reads memory-pressure metrics on Linux and `/proc` port-to-PID maps in safe Rust.
* `srx-sandbox` exposes safe macOS total/available memory (Mach `host_statistics64`), port-to-PID, PID-to-binary, `current_euid`, and `MappedWeightFile` helpers. `#![deny(unsafe_code)]` `srx-sandbox-sys` ([crates/srx-sandbox-sys/src/lib.rs](../crates/srx-sandbox-sys/src/lib.rs)) implements those helpers.
* Only Phase 2 `srx-llm-local` reports Metal active-memory headroom over IPC. `srxd` never links Metal.

`16 GiB` budget and coexistence rules:
* **Budget:** Estimates allocate OS (`4.0–5.5 GiB`) + Sharbh (`~0.5 GiB`) + `rust-analyzer` (`1.0–2.0 GiB`) + `cargo check` (`1.5–3.5 GiB`) = `7.0–11.5 GiB`. That leaves `4.5–9.0 GiB` free (`7.0 GiB` typical). A `2.5 GiB` spike reserve leaves **`<= 4.5 GiB`** for active-build LLM memory from `7.0 GiB` typical free RAM (`<= 6.5 GiB` idle). Worst-case `4.5 GiB` free relies on the `3_072`/`1_536 MiB` reclaim thresholds.
* **Model default:** Active-build `16 GiB` hosts default to **`3B–4B Q4`**. Larger `7B Q4` models (`~4.5–5.5 GiB`) stay idle or opt-in (`<= 6.5 GiB`).
* **Slot policy:** In Phase 1, `llama-server` cancels or erases the active foreground turn when `EditPredict` arrives. In Phase 2, `srx-llm-local` splits the resident model into two priority KV slots. `Slot 0` uses `<= 2K` for `EditPredict`, and `Slot 1` uses `8K–14K` for foreground work. Preemption occurs on token boundaries within `<= 50 ms`.
* **Pressure and teardown:** `OSC 133` build start reduces the poll interval in `srxd` (`500 ms` to `50 ms`) and does not mutate `CARGO_BUILD_JOBS`. Workers reclaim memory internally (purgeable cache release on macOS in Phase 2, slot erase on `llama-server`, clean page drop on `MappedWeightFile`). `soft_unload` uses a `2 s` grace timeout so unload plus forced process stop and reap finish inside `5 s`.

#### 3.2 Conservative Phase 1 Size Estimates and `WeightCasStore`
* **Phase 1 size estimate:** Phase 1 sizes models conservatively with `file_size_bytes * 1.25 + kv_estimate` and reserves `2.5 GiB` for spikes. Sharbh defers a custom parser for GGUF/safetensors headers, `llmfit` dossier, and calibration cache until Phase 1 benchmarks show a size miss.
* **`WeightCasStore`:** `srx model import` checks free disk space and cache quota, verifies SHA-256 once on ingest, and writes atomically into an operator-owned read-only directory. The OS sandbox of each `SupervisedAirgap` worker grants read-only access only to its assigned model directory. Sharbh verifies metadata at spawn and load time (`< 5 ms` against `sidecar.json`) and raises `WeightDigestMismatch` on mismatch. Sharbh defers FD transfer with Unix `SCM_RIGHTS`.

### 4. Unified Transport, Worker IPC, and Cloud Fallback

* **One `LlmTransport` trait:** Sharbh updates `LlmTransport` ([crates/srx-llm/src/types.rs](../crates/srx-llm/src/types.rs)) so `stream()` returns an incremental `mpsc` receiver of `Result<StreamChunk, LlmError>`. The terminal chunk delivers final `LlmUsage`. Default methods report engine capabilities and KV stats. Sharbh does not add a parallel `LocalInferenceBackend` trait or `StreamEvent` enum.
* **Single HTTP stack:** `srx-llm` does not link `opencode-ai`. Phase 1 uses `HyperLocalClient` (`hyper 1.x` over TCP or `TokioIo` UDS) for local engines (`llama-server`, `Ollama`, `mlx-lm`, `lm-studio`, `vllm`) and loopback `srx-proxy` calls. It supports SSE and Ollama NDJSON streams, `<= 50 ms` cancel, native token counts, and HTTP `soft_unload`. `srxd` owns process `SIGTERM` and forced reap. `Cargo.toml` reserves an empty `cloud-transport = []` feature gate for optional linkage to `opencode-ai` later.
* **Phase 2 worker IPC:** `srxd::sup` owns safe inherited `stdin`/`stdout` pipes to `srx-llm-local` and bridges `0x031F..=0x0323` to `srx-llm serve` over `worker.sock`. Frames carry `srx-proto` payloads up to `MAX_WORKER_PROMPT_BYTES` (`4 MiB` raw UTF-8) and fail with `PromptTooLarge` above cap. That cap reserves margin for typical `2x` expansion of JSON escapes inside `16 MiB` `MAX_FRAME_BYTES`. An async reader task handles inbound frames inside the worker. Sharbh adds a second control channel only if benchmarks show head-of-line stalls above `50 ms`.
* **Single-writer persistence:** `srx-llm` never links `srx-store` or `rusqlite`. It uses `worker.sock` (`SocketPlane::Worker`) to register (`srx-llm serve`), sync quarantine state of the credential pool, and send audit envelopes. `srxd` canonicalizes audit payloads with `canonicalize_json_str`. HTTP `401` errors for static API keys transition to `Quarantined` (distinct from OAuth `AuthExpired`).
* **Minimal shared protocol:** `#![no_std]` `srx-proto::llm` (with `srx-proto::ids` for `TraceId` and `SpanId`) holds shared RPC DTOs and identity types (`AccountHandle`, `BlobDigest`, `CacheRetention`, `CacheMissReason`, `ModelIntent`). `srx-llm`, `srx-agent`, `srx`, and `srxd` share one contract with no circular dependencies. Sharbh defers `N-1` skew shims and config migration/restore CLIs to `v0.1.0` GA.
* **Daemon status command:** `srx-llm status --json` queries `srxd` over `worker.sock` (`CMD_LLM_STATUS`). When `srxd` is absent, it prints offline local-only JSON (`pressure_level: null`, `active_grants: 0`, `active_device: null`). Operator CLI `srx llm status --json` calls `CMD_LLM_STATUS` over `client.sock` and includes `active_device` (`metal`, `cpu`, or `stub`).

### 5. Contracts, Grammars, and Workflows (No Custom DSL)

* **Reuse current `GrammarValidator`:** `crates/srx-llm/src/guard.rs` validates `GrammarConstraint` payloads with `serde_json`. Sharbh pairs `serde::DeserializeOwned` + `schemars::JsonSchema` + a blanket `SrxContract` trait (inside `srx-agent`, no proc-macro crate) with engine-native GBNF (`llama-server`) or `llguidance` (`srx-llm-local`). Decode splits each envelope: a capped prefix of thought tokens precedes the tool-call delimiter, and `AgentPolicyGate` stays outside the decoder.
* **Defer custom repair:** Sharbh defers a JSON repair parser (`SAP`) and the `Supersede` flip in [dossiers/baml/README.md](../dossiers/baml/README.md). That work starts only if Phase 1 misses `>= 99.5%` valid tool-call JSON.
* **Workflows and policy:** Fallback ladders stay in passive tighten-only `.srx/config.toml` (`schema_version = 1`). Authorization stays in `Cedar` (`VerifyLane::Lane1` `cvc5`). Agent DAGs compile into [srx-kernel::dag](../crates/srx-kernel/src/dag.rs). Dynamic plugins stay on the `v0.4.0` `WASI 0.3` roadmap.

### 6. Observability, Local Guards, and Operator CLI

Sharbh propagates 128-bit `TraceId` and 64-bit `SpanId` across `srx-agent -> srxd -> srx-llm`. Audit envelopes travel to `srxd` without raw prompt text. Sharbh batches `EditPredict` telemetry in memory (`5 s` or `50` events) to avoid WAL `fsync` stalls on each keystroke.

| Telemetry Group | Destination | Purpose |
| :--- | :--- | :--- |
| Latency and throughput (`ttft_ms`, `prefill_ms`, `decode_ms`, `decode_tok_per_s`) | `compute_receipts.ext_jcs` | End-to-end SLI records |
| Residency (`kv_cache_bytes`, `kv_quant`, `slot_id`, `grammar_mask_ms`) | `compute_receipts.ext_jcs` | Memory and mask overhead |
| Routes and faults (`engine_kind`, `model_sha256`, `route_decision_reason`) | `audit_events` (`PolicyDecision` / `WorkerHealth`) | Airgap and crash audit trail |

* **Local runaway guards:** Phase 1 keeps the frozen constraint on `breaker_events` (5 values) and maps local runaway loops (`$0` cost) to `AttemptCap`, `LoopThrashGuard`, and per-turn timeouts.
* **Operator CLI:** `srx doctor --verify-local`, `srx model import <path>`, `srx route explain`, `srx llm fit <path>`, `srx llm recommend`, `srx llm kv-quant`, `srx llm status --json`, `srx llm reset-quarantine --local-breaker`, `srx llm rollback --to-interop|--to-local-infer`, `srx bench --verify-16gb`, and `cargo xtask bench parity`.
* **Prompt cache and rollback hardening:** `sse.rs` emits Anthropic top-level `system` and `cache_control` breakpoints, emits OpenAI `prompt_cache_key`, parses `cache_creation_input_tokens`, and merges stream usage across `message_start` and `message_delta`. `srx-llm serve` handles `CMD_LLM_ROLLBACK`, honors `LlmInferRequest.prefix_hash`, and writes redacted cache counts (`kv_slot_id`, `prefix_hash_hex`, token counts, and `cache_miss_reason`) to `compute_receipts.ext_jcs` for all `ModelIntent` calls. `EditPredict` receipts stay batched (`50` events or `5 s`); other intents flush immediately. `gguf_engine.rs` uses `256`-token chunked prefill, exact-append prefix KV reuse with middle-out truncation, and an isolated scratch `KvSlot` for `CacheRetention::None` so `Slot 0` and `Slot 1` stay intact. On a matched 180 s `--with-cargo-check` soak (Apple M5 Max Metal), `srx-llm-local` (`native`) holds `1,665.56 MiB` peak RSS (`rss_ratio: 0.51`), `82.19 ms` TTFT p95, `89.91%` prefix hit, `4.34 ms` cancel p95, `3.7227 MiB/s` swap-in, `100%` JSON and accuracy, and `0` OOMs. Matched `llama-server` reaches `117.72 tok/s` (`3,280.84 MiB` RSS, `112.18 ms` TTFT p95, `0.1432 MiB/s` swap-in), giving `decode_ratio: 0.71` (`83.52` vs `117.72 tok/s`). Supervised `llama-server` stays default until the 30-minute clean-host 16 GiB soak passes. Wave 3E adds zero-copy `seq_len == 1` GQA decode (`gqa.rs`), on-device `pick_argmax_tensor_vob` grammar argmax (`gguf_engine.rs`), and an interruptible `IsolatedSoakTargetDir` in `bench.rs`. It rejects `Cursor::new(mapped.as_slice())` uploads (`4,401.91 MiB` peak RSS vs `2,374.64 MiB` with `File::read()`). Matched 60 s idle parity passes (`decode_ratio: 1.04`, `rss_ratio: 0.73`, `213.23` vs `666.79 ms` TTFT p95). Matched 180 s symmetric `--with-cargo-check` parity passes (`40.57` vs `40.20 tok/s`, `decode_ratio: 1.01`, `2,216.17` vs `3,193.17 MiB` RSS, `rss_ratio: 0.69`, `175.25` vs `425.18 ms` warm TTFT p95, `38.88 ms` cancel p95, `100%` JSON and accuracy, `0` OOMs). On-device grammar argmax lifted `Quick` to `31.37 tok/s` (`+47%`) and `LocalPrivate` to `30.86 tok/s` (`+42%`). Wave 3F adds optional `kv_backend`, `kv_quant`, and `kv_cache_bytes` fields across `HeadroomReport`, `LlmStatusResponse`, and `srx llm status`. It also expands the offline catalog to `39` providers (`verda` and `cerebras/qwen-3-32b`). Wave 3G adds `EngineKind::MistralRs` and port `1234` `owned_by` detection in `probe.rs` so `mistral-rs` does not shadow `lm-studio`. Wave 4A adds opt-in `SRX_LLM_LOCAL_KV_QUANT=q8_0` (`KvQuant::Q8_0`) symmetric per-head-token KV compression inside `kv.rs` and `gqa.rs`. Wave 4B adds `--kv-quant f16|q8_0|q4_0` sizing to `fit.rs`, `srx llm fit`, and `srx llm recommend`. Wave 4C keys `CalibrationStore` v2 by `kv_quant` (`record_calibration_with_kv_quant` plus live `bench-pipe` capture) and adds `--kv-quant f16|q8_0|q4_0` to `cargo xtask bench local-16gb`. Wave 4D adds `[llm] kv_quant` (`f16` default, `q8_0`, `q4_0`) to `LlmConfig` and denies it under `TrustedRepoTightenOnly`. `srxd` passes it to `srx-llm serve`, `srx-llm-local --kv-quant`, and `llama-server`. Wave 4E adds pure-Rust `KvQuant::Q4_0` nibble-packed 4-bit KV compression (`U8` pairs plus per-token scale) in `kv.rs`. It cuts KV RAM by `~3.88x` versus `F16` on Metal and `~7.53x` versus `F32` on CPU and reports `kv_quant: "Q4_0"`. Wave 4F adds `srx llm kv-quant` for user `config.toml`, forwards `--kv-quant` through `srx bench` and `bench-pipe`, and records `kv_quant` in `BenchReport`. Wave 4G fast-fails unsupported GGUF architectures before tokenizer build and emits non-crash `unsupported_model_arch` without worker quarantine. Wave 4H emits live `HeadroomReport` KV bytes before terminal chunks and writes `kv_backend`, `kv_quant`, and `kv_cache_bytes` into `compute_receipts.ext_jcs`. Wave 4I exports peak `kv_cache_mib` and observed `kv_quant` from `bench-pipe` into `BenchReport` and keeps them across `soft_unload`. It also enforces GGUF `sliding_window` attention masks in `gqa.rs` on CPU and Metal. Wave 4J adds `LocalCrashBreaker` to roll back `srx-llm-local` to `Interop` after two crashes in 60 seconds. It also makes `CMD_LLM_ROLLBACK` symmetric and aligns `CMD_LLM_ROUTE_EXPLAIN` with `CMD_LLM_INFER`. Wave 4K adds `srx llm rollback --to-local-infer` and `srx llm reset-quarantine --local-breaker`. `srxd` forwards local crash-breaker resets to `srx-llm serve`. Wave 4L defaults omitted GGUF `head_count_kv` to `head_count` in `gqa.rs` for MHA models. It also parses `sliding_window` in `fit.rs` headers and rejects invalid `kv_cache_mib` values in `bench.rs`. Wave 4M stops native decode cleanly at the KV-slot and RoPE context cap and preserves cached prefixes. It also rejects asymmetric `value_length` or indivisible `embedding_length` in `gqa.rs` and preempts all active foreground streams on `EditPredict`. Wave 4N fixes Anthropic exclusive cache-hit cost math in `router.rs` and adds provider-aware cost calculation. It also clears stale worker telemetry on replacement or fallback and preempts all active foreground requests in `srx-llm serve`. Wave 4O sends `cache_prompt: false` on `llama-server` `CacheRetention::None` requests and merges `timings.cache_n` plus `prompt_cache_hit_tokens` into usage telemetry. It also marks Anthropic `tools[]` with ephemeral `cache_control` within the four-breakpoint limit. Wave 4P aligns `srx-agent` `LoopbackProxyTransport` with Anthropic top-level `system` blocks, `cache_control`, `prompt_cache_key`, `cache_prompt: false`, and cache-usage merge. It also bounds `GqaModel::verify_speculative_batch` against KV and RoPE capacity limits. Wave 4Q estimates MoE decode speed from active expert weight bytes in `fit.rs`. It narrows quantized KV views before dequantization on sliding-window calls in `kv.rs` and `gqa.rs`. It also merges multi-chunk stream usage inside `srx-llm serve`. Wave 4R accepts 1D and 2D shared-expert gate weights for `qwen2moe` in `gqa.rs`. It validates stacked MoE inner dimensions against GGML block sizes. It also reserves `512 MiB` overhead for MoE KV arenas in `kv.rs`. Wave 4S shares `open_verified_regular_readonly` (`O_NOFOLLOW`, `O_NONBLOCK`, and `fstat` identity checks) across `fit.rs`, `gguf_engine.rs`, `serve-stage`, and `pipe-run`. It also wires `--kv-quant` and `max_rope_len` clamps into `serve-stage` and `pipe-run`. Wave 4T hoists system messages for Gemini and Bedrock and adds Bedrock `cachePoint` markers in `sse.rs`. It parses Gemini `finishReason` and Bedrock cache usage tokens across `sse.rs` and `http.rs`. It also applies exclusive cache-hit cost math for Bedrock in `router.rs`. Wave 4U auto-detects Gemini and Bedrock proxy dialects in `http.rs` and pins `id_slot` on cached `llama-server` requests. It rejects BiDi overrides and invalid `--kv-quant` flags in `srx-llm-local`. It also calls `reclaim_clean_pages` after GGUF model upload. Wave 4V builds model-scoped Gemini and Bedrock proxy paths with strict model-ID checks in `http.rs`. It places Gemini attachments on the last user turn only. It also extracts array text blocks across Gemini, Bedrock, and OpenAI Responses in `sse.rs`. Wave 4W enforces strict MIME and base64 validation in `LlmAttachment::validate`. It preserves array content blocks and adds last-user-turn attachment parity across OpenAI, Anthropic, Gemini, and Bedrock in `sse.rs`. Wave 4X keeps Bedrock streams open after `messageStop` to collect trailing `metadata` cache usage in `http.rs`. It adds pre-forward vocabulary bounds checks and on-device `argmax` to `GqaModel` speculative verification in `gqa.rs`. Wave 4Y passes `--parallel 2` to supervised `llama-server` in `srxd` and maps `EditPredict` to `Slot 0` and foreground intents to `Slot 1` in `srx-llm serve`. It adds on-device bonus-token `argmax` and pre-embedding vocabulary bounds in `gqa.rs`. It also canonicalizes `mlx_lm`, `vllm_mlx`, and `llamacpp` owner aliases in `probe.rs` and `http.rs`. Wave 4Z adds `soft_unload_slots` to erase both `Slot 0` and `Slot 1` on supervised `llama-server` pressure events. It sends `anthropic-version: 2023-06-01` on Anthropic proxy calls and propagates Anthropic and OpenAI Responses mid-stream error events in `sse.rs` and `http.rs`. It also replaces full-vocabulary CPU downloads in `GqaModel::verify_speculative_batch` with batched on-device softmax and gather. Wave 5A wires structured-output `GrammarConstraint` framing for OpenAI Chat, OpenAI Responses, and Gemini in `sse.rs` and rejects invalid schemas or `Ebnf` across all five cloud protocols. It adds non-stream `timings` synthesis plus Gemini `functionCall` and Bedrock `toolUse` extraction in `sse.rs`. It also propagates mid-stream OpenAI, Gemini, and Bedrock error events in `sse.rs` and `http.rs`. Wave 5B aligns `srx-agent` `LoopbackProxyTransport` with Anthropic `tools[]` `cache_control` breakpoints, `anthropic-version: 2023-06-01`, structured-output `GrammarConstraint` framing, multi-block Anthropic text extraction, BiDi account guards, and mid-stream error propagation. Wave 5C adds bounded HTTP/1.1 chunked decoding, header-smuggling rejection, and a 30-second timeout to `srx-agent` `LoopbackProxyTransport`. It also records `kv_slot_id` in `compute_receipts.ext_jcs` for supervised two-slot `llama-server` calls in `srx-llm serve`. Wave 5D upgrades `Q8_0` and `Q4_0` KV buffers to 32-element sub-blocks with `F16` overflow clamps in `kv.rs` and `fit.rs`. It adds explicit causal masks in `gqa.rs` to avoid `candle-metal-kernels 0.11.1` out-of-bounds reads on short `head_dim >= 128` prefills. It also answers `CMD_LLM_POOL_HYDRATE` in the `ipc_dst.rs` crash-breaker mock. On 60 s Apple Metal benchmarks, `F16` active-build passes parity (`132.99` vs `155.28 tok/s`, `decode_ratio: 0.86`, `1,917.91` vs `2,748.02 MiB` RSS, `rss_ratio: 0.70`, `36.00 MiB` KV, `100%` JSON and accuracy, `0` OOMs). `Q8_0` idle passes standalone gates (`47.93 tok/s`, `19.12 MiB` KV, `100%` JSON and accuracy, `0` OOMs; `decode_ratio: 0.59` vs `81.28 tok/s`). `Q4_0` idle reaches `100%` JSON and `80.00%` semantic accuracy (vs `llama-server` `79.63%`, `28.32` vs `81.78 tok/s`, `11.25 MiB` KV, `0` OOMs). Wave 5E completes the formal 1,800 s active-build soak on Apple Metal (`F16`, `qwen2.5-coder-3b-instruct-q4_k_m.gguf`, `--with-cargo-check`). Both engines pass standalone gates with `0` OOMs, `100%` JSON and accuracy, and low swap-in (`0.2413` vs `0.2023 MiB/s`). `srx-llm-local` holds `2,710.39` vs `2,673.30 MiB` peak RSS (`rss_ratio: 1.01`), `36.00 MiB` KV, `111.07` vs `224.48 ms` warm TTFT p95, `0.79 ms` cancel p95, `169.94 ms` soft unload p95, and `57.97` vs `496.59 ms` reap max. Sustained decode reaches `76.20` vs `121.65 tok/s` (`decode_ratio: 0.63 < 0.85`) under CPU contention from per-op Metal dispatch. Per the Exit Trigger, supervised `llama-server` stays default and `srx-llm-local` stays opt-in until fused Metal dispatch closes the decode gap. Wave 5F fuses `QKV`/`QK` and `Gate+Up` projections in `gqa.rs`, pre-reshapes `(1, 1, dim)` biases, and runs fused `F16` `QK` RoPE on Metal `seq_len == 1`. It also sets `CANDLE_METAL_COMPUTE_PER_BUFFER=512` by default on macOS in `srxd` and `bench-pipe`. On a matched 60 s active-build Apple Metal run under load `89.01`, `srx-llm-local` passes parity (`42.91` vs `42.98 tok/s`, `decode_ratio: 1.00`, `2,199.23` vs `2,690.73 MiB` RSS, `rss_ratio: 0.82`, `199.83` vs `393.98 ms` warm TTFT p95, `100%` JSON and accuracy, `0` OOMs). `llama-server` stays default until a fresh 1,800 s active-build soak passes parity. Wave 5G compares `CANDLE_METAL_COMPUTE_PER_BUFFER=512` against `256` on sequential 30 s active-build Apple Metal runs (`F16`, `qwen2.5-coder-3b-instruct-q4_k_m.gguf`). Default `512` beats `256` on decode (`56.94` vs `50.37 tok/s`) and warm TTFT p95 (`186.74` vs `240.97 ms`). It also cuts cancel p95 (`2.92` vs `54.05 ms`) and peak RSS (`1,686.12` vs `2,169.78 MiB`), so `512` stays default. During the 1,800 s `llama-server` baseline, host load hit `87.60`, swap reached `6,646.62 MiB`, and swap-in hit `49.12 MiB/s`. That contention dropped `llama-server` to `55.80 tok/s` (`passed: false`, `0` OOMs, `100%` JSON and accuracy). Wave 5G defers the clean 1,800 s parity soak until host load stays below `25` and swap stays below `2 GiB`; `llama-server` stays default. Wave 5H batches K and V tensors along dim `0` for `Q8_0` and `Q4_0` KV buffers in `kv.rs`. It also replaces `O(N^2)` decode in `IncrementalDecoder` (`gguf_engine.rs`) with a sliding-window prefix anchor. In `bench.rs`, `--require-clean-host` fails fast above load `25` or swap `2 GiB`, and parity warns when swap-in hits `10 MiB/s`. On 30 s idle Metal checks, `Q8_0` passes standalone gates at `49.52 tok/s`, `2,110.70 MiB` RSS, `19.12 MiB` KV, and `100%` JSON and accuracy. `Q4_0` reaches `41.19 tok/s` (`+45%` vs Wave 5D), `11.25 MiB` KV, `100%` JSON, and `79.69%` accuracy. Both checks log zero OOMs. Wave 5I adds `GqaModel::verify_ngram_draft_greedy` (`gqa.rs`) and opt-in `BufferNgramDrafter` (`gguf_engine.rs`, `SRX_LLM_LOCAL_NGRAM_DRAFT=1`, default off). On live Apple Metal verbatim-copy A/B (`F16`, `qwen2.5-coder-3b-instruct-q4_k_m.gguf`), both modes emit identical text. Batched `seq_len = 5` verification runs at `59.39` vs `86.79 tok/s` (`2,737.88` vs `2,504.27 MiB` RSS) because `candle-core 0.11.1` leaves Metal `qmv` above `seq_len == 1`. Therefore `BufferNgramDrafter` stays opt-in until batched quantized Metal kernels close that gap. Default `F16` 30 s idle Metal passes standalone gates (`82.48 tok/s`, `98.55 ms` warm TTFT p95, `100%` JSON and accuracy, `0` OOMs). Wave 5L adds native pure-Rust `phi3` GGUF support in `gqa.rs` and `gguf_engine.rs`. It loads native fused `attn_qkv.weight`, optional `attn_qkv.bias`, and fused `ffn_up.weight` `[gate, up]` tensors with shape checks. It also adds general partial RoPE via `ArchSpec.rope_dim` (even `2..=head_dim`) on both `GqaModel` and `GqaStage`. `ChatTemplateStyle::Phi3` detects `<|user|>`, `<|assistant|>`, and `<|end|>` tokens and keeps `EditPredict` raw. `LoadedGgufModel` routes `phi3` to the native backend even when callers request `Legacy`. CPU and Apple Metal `gqa_parity` tests pass (`18/18`) against `quantized_phi3` and partial-RoPE `sliding_window` checks with `Q8_0` KV. Wave 5M adds native pure-Rust `gemma3` GGUF support in `gqa.rs` and `gguf_engine.rs`. It adds hybrid `sliding_window` and global attention masks, dual local and global RoPE tables, and PyTorch tanh GeGLU FFN. It also adds `post_attention_norm`, `post_ffw_norm`, `sqrt(embedding_length)` `embed_scale`, and optional `query_pre_attn_scalar` scaling. `GqaStage` uses global layer indices so multi-stage slices match monolithic `GqaModel`. `ChatTemplateStyle::Gemma` detects `<start_of_turn>` and `<end_of_turn>` tokens and keeps `EditPredict` raw. `LoadedGgufModel` routes `gemma3` to the native backend even when callers request `Legacy`. CPU and Apple Metal `gqa_parity` tests pass (`20/20`) with two-stage split and `Q8_0` KV checks. Wave 5N adds pure-Rust long-context RoPE scaling (`RopeScaling::Linear`, `RopeScaling::Yarn`, and `RopeScaling::LongRope`) across `GqaModel` and `GqaStage` in `gqa.rs`. It parses GGUF scaling metadata with fail-closed validation and supports implicit linear scaling for Gemma 3 checkpoints. It loads optional per-frequency `rope_freqs.weight`, `rope_factors_short.weight`, and `rope_factors_long.weight` tensors and divides inverse frequencies to match GGUF conventions. Gemma 3 local attention layers keep unscaled local RoPE tables. CPU and Apple Metal `gqa_parity` tests pass (`22/22`) across linear, YaRN, LongRoPE, and `rope_freqs.weight` checks with `Q8_0` KV and two-stage split parity. Wave 5O adds ring-buffered sliding-window KV allocation in `kv.rs`, `gqa.rs`, and `gguf_engine.rs` plus hybrid sliding-window KV sizing in `fit.rs`. Sliding-window layers cap physical buffers at `sliding_window + 128` tokens while global layers keep full context capacity. `KvSlot` tracks `max_written_end` and falls back to re-prefill in `truncate_for_reuse` when a deep prefix rewind crosses overwritten ring cells. `fit.rs` parses `sliding_window_pattern` and `sliding_window_type` so `predict_fit` and `Slot 1` sizing match actual ring residency. CPU and Apple Metal `gqa_parity` tests pass (`23/23`) across ring wrap-around, `Q8_0` KV, and rewind guards. Wave 5P adds per-range sliding-window KV sizing (`effective_kv_layer_tokens_for_range`) in `fit.rs` and wires it into `build_fleet_pipeline_plan` in `pipeline.rs`. It also adds `create_kv_slot_with_quant` on `GqaModel` and `GqaStage` in `gqa.rs` so `serve-stage`, `pipe-run`, `spec-serve`, and `spec-run` in `main.rs` allocate ring-buffered sliding-window KV slots automatically. CPU and Apple Metal `gqa_parity` (`24/24`) and `mesh_pipeline` (`22/22`) tests verify per-stage SWA sizing and multi-stage ring wrap-around parity. Wave 5Q adds native pure-Rust `granite` and `granitemoe` GGUF support in `gqa.rs` and `gguf_engine.rs`. It parses `embedding_scale`, `residual_scale`, `logit_scale`, and `attention.scale` with fail-closed validation and uses interleaved RoPE to match GGUF weight layout. `GqaModel` and `GqaStage` apply `residual_scale` on both sublayers and divide final logits by `logit_scale`. `ChatTemplateStyle::Granite` detects `<|start_of_role|>`, `<|end_of_role|>`, and `<|end_of_text|>` tokens and keeps `EditPredict` raw. CPU and Apple Metal `gqa_parity` tests pass (`25/25`) across dense Granite, stacked `granitemoe`, two-stage splits, and `Q8_0` KV checks. Wave 5R adds native pure-Rust `olmo2` and `olmoe` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs`. It validates full-projection QK-norm weights before head reshape, uses NeoX RoPE, and supports post-norm `olmo2` layers without pre-norm weights. For `olmo2` hybrid sliding-window models, it defaults `sliding_window_pattern` to `4` across `gqa.rs` and `fit.rs` and keeps SWA RoPE unscaled. `ChatTemplateStyle::Olmo` detects `<|user|>`, `<|assistant|>`, and `<|endoftext|>` tokens and keeps `EditPredict` raw. CPU and Apple Metal `gqa_parity` tests pass (`26/26`) across post-norm `olmo2`, stacked `olmoe`, two-stage splits, and `Q8_0` KV checks. Wave 5S adds native pure-Rust `smollm3` and `mistral3` GGUF support in `gqa.rs` and `gguf_engine.rs`. It adds per-layer NoPE skipping for `smollm3` (default step `4`) and position-based query temperature scaling for `mistral3` with fail-closed metadata and AdaRMSNorm checks. `ChatTemplateStyle::Mistral` detects `[INST]` and `[/INST]` tokens and keeps `EditPredict` raw. CPU and Apple Metal `gqa_parity` tests pass (`27/27`) across NoPE `smollm3`, temperature-scaled `mistral3`, two-stage splits, and `Q8_0` KV checks. Wave 5T adds native pure-Rust `glm4` and `glm4moe` GGUF support in `gqa.rs`, `lib.rs`, and `gguf_engine.rs`. It adds `MoeGatingFunc::Sigmoid`, bias-adjusted top-k routing (`exp_probs_b.bias`), `expert_weights_scale`, and `leading_dense_block_count` for hybrid dense-plus-MoE checkpoints. It maps `glm4moe` `post_attention_norm` to the pre-FFN norm and rejects multimodal M-RoPE `rope.dimension_sections` fail-closed. It uses partial interleaved RoPE on `glm4` and partial NeoX RoPE on `glm4moe`. `ChatTemplateStyle::Glm4` detects `[gMASK]`, `<sop>`, `<|user|>`, and `<|assistant|>` tokens and suppresses `<think>` blocks for grammar calls. CPU and Apple Metal `gqa_parity` tests pass (`28/28`) across dense `glm4`, hybrid `glm4moe`, two-stage splits, and `Q8_0` KV checks. Wave 5U adds native pure-Rust `starcoder2` and `exaone4` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs`. It adds `LayerNorm` with bias, optional `attn_output.bias`, and non-gated tanh-GELU MLP layers (`ffn_up` and `ffn_down` biases) for `starcoder2`. For `exaone4`, it adds pure post-norm blocks, required per-head QK-norm, and hybrid sliding-window attention (default pattern `4`) with NoPE on global layers. `fit.rs` mirrors the `exaone4` default pattern `4`, and `ChatTemplateStyle::Exaone` detects `[|user|]`, `[|assistant|]`, and `[|endofturn|]` tokens and keeps `EditPredict` raw. CPU and Apple Metal `gqa_parity` tests pass (`29/29`) across `starcoder2`, hybrid SWA `exaone4`, two-stage splits, and `Q8_0` KV checks. Wave 5V adds native pure-Rust `gpt-oss` and `seed_oss` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs`. For `gpt-oss`, it adds `MoeGatingFunc::SoftmaxWeight`, per-head `attn_sinks` softmax correction, clamped `SwigluOai` MoE activation, MoE expert biases, and hybrid SWA pattern `2`. Both `gpt-oss` and `seed_oss` use NeoX RoPE and map `post_attention_norm` to pre-FFN norm, while `seed_oss` adds optional `attention.scale` overrides. `fit.rs` defaults `gpt-oss` SWA pattern to `2`, and `ChatTemplateStyle::Harmony` and `ChatTemplateStyle::SeedOss` wrap prompts while `EditPredict` stays raw. CPU and Apple Metal `gqa_parity` tests pass (`30/30`) across `gpt-oss`, `seed_oss`, two-stage splits, and `Q8_0` KV checks. Wave 5W adds native pure-Rust `command-r` and `cohere2` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (22 architectures total). Both architectures use no-bias `LayerNorm`, interleaved RoPE, parallel attention-plus-FFN residual sums, and multiplicative `logit_scale` factors. Command-R adds optional 2D per-head no-bias `LayerNorm` QK-norm before RoPE, and `cohere2` adds hybrid SWA (default pattern `4`) with NoPE on global layers. `fit.rs` defaults `cohere2` SWA pattern to `4`, and `ChatTemplateStyle::CommandR` wraps turn tokens while `EditPredict` stays raw. CPU and Apple Metal `gqa_parity` tests pass (`31/31`) across `command-r`, `cohere2`, two-stage splits, and `Q8_0` KV checks. Wave 5X adds native pure-Rust `phimoe` and `arcee` GGUF support in `gqa.rs` and `gguf_engine.rs` (24 architectures total). For `phimoe`, it adds `RmsNorm` bias terms, `output.bias` logit offsets, NeoX RoPE, and normalized-softmax MoE routing. For `arcee`, it adds non-gated `ReLU²` FFN layers (`FfnActivation::ReluSqr`), interleaved RoPE, and optional `attention.scale` overrides. CPU and Apple Metal `gqa_parity` tests pass (`32/32`) across `phimoe`, `arcee`, two-stage splits, and `Q8_0` KV checks. Wave 5Y adds native pure-Rust `llama4` and `nemotron` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (26 architectures total). For `llama4`, it adds chunked attention masking, post-RoPE unit-weight QK L2-norm, NoPE-only query temperature tuning, interleaved MoE layers with shared experts, and `ChatTemplateStyle::Llama4`. For `nemotron`, it adds biased `LayerNorm`, NeoX RoPE, and non-gated `ReLU²` FFN layers with optional biases. CPU and Apple Metal `gqa_parity` tests pass (`33/33`) across `llama4`, `nemotron`, multi-chunk prefill, two-stage splits, and `Q8_0` KV checks. Wave 5Z adds native pure-Rust `internlm2` and `minicpm` GGUF support in `gqa.rs` and `gguf_engine.rs` (28 architectures total). For `internlm2`, it uses RMSNorm, interleaved RoPE, optional fused QKV projections, and SwiGLU FFN layers. For `minicpm`, it adds muP default scales (`embedding_scale`, `residual_scale`, and `logit_scale`), optional gated MLP biases, optional `attention.scale` overrides, and `ChatTemplateStyle::MiniCpm`. CPU and Apple Metal `gqa_parity` tests pass (`34/34`) across `internlm2`, `minicpm`, two-stage splits, and `Q8_0` KV checks. Wave 6A adds native pure-Rust `deepseek` and `gemma` GGUF support in `gqa.rs` and `gguf_engine.rs` (30 architectures total). For `deepseek`, it enforces `expert_count > 1`, leading dense blocks, unnormalized softmax MoE routing with `expert_weights_scale`, required shared experts, optional `attention.scale` overrides, interleaved RoPE, and `ChatTemplateStyle::DeepSeek3`. For `gemma`, it adds `sqrt(embedding_length)` embedding scaling, NeoX RoPE, asymmetric `key_length` heads, and GeGLU FFN layers while keeping `gemma2` unsupported. CPU and Apple Metal `gqa_parity` tests pass (`35/35`) across `deepseek`, `gemma`, two-stage splits, and `Q8_0` KV checks. Wave 6B adds native pure-Rust `phi2` and `stablelm` GGUF support in `gqa.rs` and `gguf_engine.rs` (32 architectures total). For `phi2`, it adds biased `LayerNorm`, partial NeoX RoPE, parallel attention-plus-FFN residual sums, non-gated tanh-GELU MLP layers with biases, and required `output.bias`. For `stablelm`, it adds biased `LayerNorm`, partial NeoX RoPE, optional 2D per-head no-bias `LayerNorm` QK-norm, and automatic parallel-versus-sequential residual selection based on `ffn_norm` presence. CPU and Apple Metal `gqa_parity` tests pass (`36/36`) across `phi2`, both `stablelm` modes, two-stage splits, and `Q8_0` KV checks. Wave 6C adds native pure-Rust `exaone`, `ernie4_5`, and `ernie4_5-moe` GGUF support in `gqa.rs` and `gguf_engine.rs` (35 architectures total). For `exaone`, it adds `layer_norm_epsilon` RMSNorm fallback, NeoX RoPE, optional `rope_freqs.weight` scaling, and tied output weights. For `ernie4_5`, it adds interleaved RoPE, RMSNorm, SwiGLU FFN layers, and fail-closed `rope.dimension_sections` checks. For `ernie4_5-moe`, it enforces required `expert_count` and `interleave_moe_layer_step`, combines `leading_dense_block_count` with interleaved MoE layers, enables normalized softmax routing with `exp_probs_b.bias`, and supports optional shared experts. CPU and Apple Metal `gqa_parity` tests pass (`37/37`) across `exaone`, `ernie4_5`, `ernie4_5-moe`, two-stage splits, and `Q8_0` KV checks. Wave 6D adds native pure-Rust `exaone-moe` and `dots1` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (37 architectures total). Both architectures use pre-RMSNorm blocks, NeoX RoPE, required per-head RMS QK-norm, leading dense layers, MoE routing with `exp_probs_b.bias`, and required shared experts. For `exaone-moe`, `gqa.rs` requires sliding-window attention and `expert_gating_func` and defaults the hybrid SWA pattern to `4` with NoPE on global layers. `fit.rs` mirrors the `exaone-moe` default SWA pattern `4`. CPU and Apple Metal `gqa_parity` tests pass (`38/38`) across `exaone-moe`, `dots1`, two-stage splits, and `Q8_0` KV checks. Wave 6E adds native pure-Rust `bailingmoe` and `bailingmoe2` GGUF support in `gqa.rs` and `gguf_engine.rs` (39 architectures total). For `bailingmoe`, it adds interleaved RoPE, softmax MoE routing with optional weight scaling, and required shared experts across layers. For `bailingmoe2`, it adds fused QKV projections, required per-head RMS QK-norm, partial NeoX RoPE, required `expert_gating_func`, leading dense layers, `exp_probs_b.bias`, and required shared experts. CPU and Apple Metal `gqa_parity` tests pass (`39/39`) across `bailingmoe`, `bailingmoe2`, two-stage splits, and `Q8_0` KV checks. Wave 6F adds native pure-Rust `hunyuan-dense` and `hunyuan-moe` GGUF support in `gqa.rs` and `gguf_engine.rs` (41 architectures total). Both architectures apply pre-RMSNorm blocks, NeoX RoPE, and required post-RoPE per-head RMS QK-norm. For `hunyuan-dense`, `gqa.rs` scales `rope_freq_base` from `rope.scaling.alpha` and rejects non-zero `rope.dimension_sections` fail-closed. For `hunyuan-moe`, `gqa.rs` requires `expert_count > 1`, enables normalized softmax MoE routing by default, and requires shared experts across layers. CPU and Apple Metal `gqa_parity` tests pass (`40/40`) across `hunyuan-dense`, `hunyuan-moe`, two-stage splits, and `Q8_0` KV checks. Wave 6G adds native pure-Rust `minimax-m2`, `pangu-embedded`, and `orion` GGUF support in `gqa.rs` and `gguf_engine.rs` (44 architectures total). For `minimax-m2`, it adds full-projection RMS QK-norm, partial NeoX RoPE, required `expert_count > 1`, normalized sigmoid MoE routing, and required `exp_probs_b.bias`. For `pangu-embedded`, it adds NeoX RoPE without global factor tensors, required `attn_output.bias`, tied output weights, and SwiGLU FFN layers. For `orion`, it adds biased `LayerNorm` on attention, FFN, and output norms, NeoX RoPE, and SwiGLU FFN layers. CPU and Apple Metal `gqa_parity` tests pass (`41/41`) across `minimax-m2`, `pangu-embedded`, `orion`, two-stage splits, and `Q8_0` KV checks. Wave 6H adds four control-plane updates in `crates/srx-llm`. In `sse.rs`, `splice_json_object_fields` and `splice_openai_chat_passthrough` rewrite top-level JSON fields by byte range and preserve untouched prefix bytes. In `quota.rs`, lock-free `GcraBucket` tracks theoretical arrival time in one `AtomicU64` word. In `http.rs`, `StreamCommitTracker` marks the pre-first-byte failover boundary and drained stream buffers shrink to `64 KiB`. In `srx-llm serve`, `finalize_stream_usage` estimates output tokens for cancelled streams and records `priced` and `usage_estimated` inside `compute_receipts.ext_jcs`. Wave 6I wires `GcraBucket` and `StreamCommitTracker` into `QuotaTracker` and `LlmRouter`. `QuotaTracker` adds opt-in `LocalRateLimit` admission and token post-charge methods without lock holds across atomics. `LlmRouter::route_stream_live` fails over before the first output byte and commits after the first output byte. Mid-stream errors and cancellations settle partial estimated spend honestly instead of zero-cost release. Wave 6J removes full DOM re-serialization for OpenAI Chat and local engine request prefixes. Both `sse.rs` and `http.rs` validate `messages_json` and `tools_json` with `IgnoredAny` and splice raw bytes in place. That preserves whitespace, key order, floats, and Unicode escapes for prefix caches. `SseParser` also reuses its line buffer and shrinks capacity to `64 KiB` after oversized lines. Wave 6K adds native pure-Rust `qwen`, `plamo`, and `xverse` GGUF support in `gqa.rs` and `gguf_engine.rs` (47 architectures total). For `qwen`, it adds `layer_norm_epsilon` RMSNorm fallback, NeoX RoPE, required fused `attn_qkv` weight and bias, tied output weights, and SwiGLU FFN layers. For `plamo`, it adds pre-RMSNorm without `ffn_norm`, shared-input parallel residual, NeoX RoPE, and SwiGLU FFN layers. For `xverse`, it adds pre-RMSNorm, interleaved RoPE, and SwiGLU FFN layers. CPU and Apple Metal `gqa_parity` tests pass (`42/42`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6L adds native pure-Rust `mellum`, `maincoder`, and `codeshell` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (50 architectures total). For `mellum`, it adds required MoE experts with normalized softmax routing, pre-RoPE RMS QK-norm, NeoX RoPE, and optional hybrid SWA pattern `4`. For `mellum`, `fit.rs` mirrors default SWA pattern `4`, and SWA layers apply unscaled local RoPE. For `maincoder`, it adds interleaved RoPE, required post-RoPE RMS QK-norm, tied output weights, and SwiGLU FFN layers. For `codeshell`, it adds biased `LayerNorm`, NeoX RoPE, required attention and GELU MLP biases, and tied `output.weight` embedding fallback. CPU and Apple Metal `gqa_parity` tests pass (`43/43`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6M adds native pure-Rust `jais2`, `gptneox`, and `olmo` GGUF support in `gqa.rs` and `gguf_engine.rs` (53 architectures total). For `jais2`, it adds biased `LayerNorm`, NeoX RoPE, required biases, non-gated `ReLU^2` MLP layers, and tied output weights. For `gptneox`, it adds biased `LayerNorm`, partial NeoX RoPE, required fused `attn_qkv` and biases, `use_parallel_residual` with separate `ffn_norm`, and `gelu_erf` or `gelu_fast` MLP layers. For `olmo`, it adds non-parametric `LayerNorm`, interleaved RoPE, optional `clamp_kqv`, tied output weights, and SwiGLU FFN layers. CPU and Apple Metal `gqa_parity` tests pass (`44/44`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6N adds native pure-Rust `dbrx`, `falcon`, and `apertus` GGUF support in `gqa.rs` and `gguf_engine.rs` (56 architectures total). For `dbrx`, it adds no-bias `LayerNorm` on `attn_norm` and `attn_output_norm`, fused QKV with `clamp_kqv`, NeoX RoPE, and normalized softmax MoE layers. For `falcon`, it adds biased `LayerNorm`, optional `attn_norm_2` dual-norm parallel residuals, fused QKV, NeoX RoPE, tied output weights, and GELU MLP layers. For `apertus`, it adds pre-RoPE RMS QK-norm, NeoX RoPE, optional `attention.scale`, and non-gated `xIELU` MLP layers with per-layer metadata parameters. CPU and Apple Metal `gqa_parity` tests pass (`45/45`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6O adds native pure-Rust `plamo3`, `arctic`, and `chatglm` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (59 architectures total). For `plamo3`, it adds fused QKV, pre-RoPE RMS QK-norm, post-attention and post-FFN RMS norms, fused SwiGLU FFN layers, NeoX RoPE, and hybrid SWA pattern `8`. For `plamo3`, `fit.rs` mirrors default SWA pattern `8`, and SWA layers apply unscaled local RoPE. For `arctic`, it adds interleaved RoPE and dual residual layers that sum dense SwiGLU FFN and pre-attention normalized softmax MoE branches. For `chatglm`, it adds pre-RMSNorm, partial interleaved RoPE, fused SwiGLU FFN layers, and tied output weights. CPU and Apple Metal `gqa_parity` tests pass (`46/46`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6P adds native pure-Rust `afmoe`, `smallthinker`, and `cohere2moe` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (62 architectures total). For `afmoe`, it adds MuP embedding scaling, sigmoid attention gating, dual RMS norms, hybrid SWA pattern `4` with NoPE, and sigmoid MoE layers. For `smallthinker`, it adds pre-attention MoE routing, ReLU-gated experts, and optional dense-first hybrid SWA pattern `4` with NoPE. For `cohere2moe`, it adds dual norm fallback, parallel MoE residuals with `0.5` shared-expert scaling, dense-first SWA, and multiplicative `logit_scale`. `fit.rs` mirrors `afmoe`, `smallthinker`, and `cohere2moe` SWA patterns. CPU and Apple Metal `gqa_parity` tests pass (`47/47`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6Q adds native pure-Rust `aion`, `flint`, and `maion-coder` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (65 architectures total). All three parse per-layer boolean `sliding_window_pattern` arrays across `gqa.rs` and `fit.rs`. For `aion`, it adds pre-RoPE RMS QK-norm and unscaled local `rope.freq_base_swa` on SWA layers. For `flint`, it adds per-layer `rope_pattern` masks, required `attn_sinks`, leading dense layers, and MoE layers with shared experts. For `maion-coder`, it adds dual RMS norms, global NoPE, and interleaved latent MoE projections (`ffn_latent_down` and `ffn_latent_up`). CPU and Apple Metal `gqa_parity` tests pass (`48/48`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6R adds native pure-Rust `granite_swa`, `bienenelfe1`, and `nanbeige` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (68 architectures total). For `granite_swa`, it adds boolean SWA and optional RoPE masks, required `attn_sinks`, fused stacked MoE experts, and fused shared experts. For `granite_swa`, it also adds scaling multipliers and rejects non-negative `deepstack_mapping`. For `bienenelfe1`, it adds pre-gating router bias selection, dual RMS norms, global NoPE, QK-norm, explicit output weights, and required shared experts. For `nanbeige`, it adds looped shared-weight layers with inter-loop `output_norm` and `fit.rs` logical layer scaling. CPU and Apple Metal `gqa_parity` tests pass (`49/49`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6S adds native pure-Rust `minicpm5_moe`, `ergo`, and `beam` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (71 architectures total). For `minicpm5_moe`, it adds NeoX RoPE, sigmoid attention gates, leading dense layers, and sigmoid MoE layers with optional shared experts. For `ergo`, it adds interleaved RoPE, global NoPE, per-channel residual scales, non-gated `ReLU^2` MoE layers, and per-expert output norms. For `beam`, it adds biased attention gates, deterministic residual blends, power-law NoPE query scaling, and optional final logit softcap. `fit.rs` mirrors `ergo` default SWA pattern `4`. CPU and Apple Metal `gqa_parity` tests pass (`50/50`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6T adds native pure-Rust `bitnet`, `maple`, and `grovemoe` GGUF support in `gqa.rs` and `gguf_engine.rs` (74 architectures total). For `bitnet`, it adds attention and FFN sub-norms, optional `hidden_activation` (`silu` default), NeoX RoPE, and always-tied output weights. For `maple`, it adds boolean SWA masks, optional local `rope.freq_base_swa`, global NoPE, QK-norm, explicit output weights, and clamped SwiGLU MoE layers. For `grovemoe`, it adds NeoX RoPE, QK-norm, softmax MoE layers with sigmoid score selection, and adjugate `chexps` groups scaled by `expert_group_scale`. CPU and Apple Metal `gqa_parity` tests pass (`51/51`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6U adds native pure-Rust `spark2_5`, `hy_v3`, and `muse-glimmer` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (77 architectures total). For `spark2_5`, it adds boolean SWA masks, scaled local RoPE, per-head sigmoid attention gates, gated `GeGLU-erf` MLP layers, and tied output weights. For `hy_v3`, it subtracts `nextn_predict_layers`, adds NeoX RoPE, QK-norm, bare `exp_probs_b`, fused MoE experts, and required shared experts. For `muse-glimmer`, it adds weightless embedding RMSNorm, interleaved RoPE, global NoPE, QK-norm, post-norms (`1e-8`), `logit_scale`, softcap, and explicit output weights. `fit.rs` mirrors `muse-glimmer` default SWA pattern `4` and `hy_v3` `nextn_predict_layers`. CPU and Apple Metal `gqa_parity` tests pass (`52/52`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6V adds native pure-Rust `domynedge`, `muse-spark`, and `mimo2` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (80 architectures total). For `domynedge`, it adds per-layer SWA and RoPE masks, local `rope.dimension_count_swa` tables, weightless Q-norm, learnable K-norm, post-norms, and tied output weights. For `muse-spark`, it adds weightless embedding and per-head output norms, sigmoid gates, alpha-beta residuals, latent MoE with scale-then-norm layers, `logit_scale`, softcap, and explicit output weights. For `mimo2`, it subtracts `nextn_predict_layers`, adds prefix SWA masks, optional `attention.value_scale`, optional `attn_sinks`, dynamic sigmoid MoE layers, and explicit output weights. `fit.rs` mirrors `mimo2` `nextn_predict_layers` subtraction. CPU and Apple Metal `gqa_parity` tests pass (`53/53`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6W adds native pure-Rust `step35`, `laguna`, and `gpt2` GGUF support in `gqa.rs`, `fit.rs`, and `gguf_engine.rs` (83 architectures total). For `step35`, it subtracts `nextn_predict_layers`, halves full-layer RoPE width, and keeps full SWA RoPE width. It adds post-SiLU SwiGLU clamps, optional per-head sigmoid gates, dynamic sigmoid MoE layers with shared experts, and explicit output weights. For `laguna`, it adds NeoX RoPE, optional `rope.dimension_count_swa`, dense-first default SWA pattern `4`, and required QK-norm. It adds required softplus attention gates, sigmoid MoE layers with `exp_probs_b.bias` and shared experts, and tied output weights. For `gpt2`, it skips RoPE, adds learned `position_embd` with bounds checks, and loads LayerNorm biases. It adds fused QKV with biases, non-gated `GeLU-tanh` MLP biases, optional `output.bias`, and tied output weights. `fit.rs` mirrors `step35` `nextn_predict_layers` subtraction and `laguna` dense-first default SWA pattern `4`. CPU and Apple Metal `gqa_parity` tests pass (`54/54`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6X adds native pure-Rust `starcoder`, `bloom`, and `jais` GGUF support in `gqa.rs` and `gguf_engine.rs` (86 architectures total). All three skip RoPE, use biased `LayerNorm`, require fused `attn_qkv` weight and bias, and require `attn_output.bias`. For `starcoder`, it adds required `position_embd.weight` with bounds checks, non-gated `GeLU-tanh` MLP biases, and tied output weights. For `bloom`, it adds required `token_embd_norm` weights and biases, fixed ALiBi `max_bias = 8.0`, non-gated `GeLU-tanh` MLP biases, and tied output weights. For `jais`, it adds optional `jais.attention.max_alibi_bias`, `1.0 / head_dim` attention scale, gated `SwiGLU` MLP biases, and explicit `output.weight`. CPU and Apple Metal `gqa_parity` tests pass (`55/55`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported. Wave 6Y adds native pure-Rust `baichuan`, `mpt`, and `refact` GGUF support in `gqa.rs` and `gguf_engine.rs` (89 architectures total). For `baichuan`, it adds explicit `output.weight`, RMSNorm, interleaved RoPE on 32-layer models, and ALiBi `max_bias = 8.0` on 40-layer models. For `mpt`, it adds optional `position_embd.weight`, optional LayerNorm biases, optional full-projection QK LayerNorm, optional `clamp_kqv`, optional `ffn_act.scales`, and tied output weights. For `refact`, it adds RMSNorm, optional `refact.attention.max_alibi_bias` (default `8.0`), gated `SwiGLU` MLP layers, and tied output weights. CPU and Apple Metal `gqa_parity` tests pass (`56/56`) across two-stage splits and `Q8_0` KV checks. `gemma2` remains unsupported.

---

## Alternatives Considered

### Alternative A: Custom Agentic Language (Phase 3)
* **Pros:** Unifies prompts, schemas, routes, and workflows in one syntax.
* **Cons:** Adds compiler, typechecker, LSP, and debugger maintenance during `0.0.x` pre-ADE work. Conflicts with [adr/0007-sandbox.md](../adr/0007-sandbox.md) (`psychoscript` cut, `WASI 0.3` deferred). Small local models lack data to train on for custom DSLs.
* **Disposition:** Rejected. Blanket `SrxContract`, `GrammarValidator`, engine grammars, passive config, `Cedar`, and `srx-kernel::dag` cover these needs with no compiler cost.

### Alternative B: Dedicated 45th Workspace Crate for `srx-llm-local`
* **Pros:** Separates GPU and `mistralrs-core` dependencies into a separate package.
* **Cons:** Breaks the frozen 44-crate cap in [specs/README.md](../specs/README.md) and [features/freeze.md](../features/freeze.md) without extra OS isolation beyond a separate binary.
* **Disposition:** Rejected. A feature-gated `srx-llm-local` `[[bin]]` inside `crates/srx-llm` preserves the 44-crate cap and isolates build features.

### Alternative C: Neural Draft Models and `7B Q4` Active-Build Default on 16 GiB
* **Pros:** Neural draft models speed newly generated text on high-VRAM hosts; `7B` models score higher on complex edits.
* **Cons:** `7B Q4` (`~4.5–5.5 GiB`) already exceeds the `<= 4.5 GiB` active-build resident set. A `1.3 GiB` neural draft model adds Jetsam and swap-thrash risk.
* **Disposition:** Rejected. `<= 16 GiB` active-build profiles default to `3B–4B Q4` plus lookup draft hints in `llama-server`. `7B Q4` stays idle or opt-in. Sharbh defers neural drafts to `>= 32 GiB`.

### Alternative D: Ambient `Ollama` or `mlx-lm` Under `EgressTier::AirgapLocal`
* **Pros:** Reuses installed daemons offline without weight import.
* **Cons:** Ambient daemons run outside `srx-sandbox`, retain internet access for pulls or `:cloud` tags, and allocate memory outside `srx_kernel::ResourceLeaseBroker`.
* **Disposition:** Rejected. `EgressTier::AirgapLocal` allows only `SupervisedAirgap` workers.

### Alternative E: Parallel `LocalInferenceBackend` Trait and Two Active HTTP Stacks
* **Pros:** Keeps local engine capabilities separate from cloud trait methods.
* **Cons:** Duplicates `LlmTransport` / `StreamChunk` mock hierarchies and doubles HTTP pool and cancel code inside `< 25 MiB` `srx-llm`.
* **Disposition:** Rejected. Update `LlmTransport` directly. Use `hyper 1.x` for Phase 1. Reserve an empty `cloud-transport = []` feature gate for optional linkage to `opencode-ai` later.

### Alternative F: Early `sap.rs`, `fit.rs`, `draft.rs`, and `SCM_RIGHTS`
* **Pros:** Delivers custom JSON repair, exact size estimates from headers, AST lookup hints, and FD-based weight loads in Phase 1.
* **Cons:** Duplicates current `GrammarValidator`, `llama-server --lookup`, `file_size_bytes * 1.25 + kv_estimate`, and read-only sandbox paths per model before Phase 1 shows any shortfall.
* **Disposition:** Deferred to Phase 2 conditional on Phase 1 benchmark gaps.

### Alternative G: C++ FFI Linkage for `llama.cpp` (`llama-cpp-2`)
* **Pros:** Avoids HTTP frame overhead on loopback.
* **Cons:** Breaks `#![forbid(unsafe_code)]`, pulls C++/GPU toolchains into Rust builds, and lets C++ faults abort `srx-llm` ([dossiers/llama-cpp/README.md](../dossiers/llama-cpp/README.md)).
* **Disposition:** Rejected. `llama-server` remains out-of-process (`Interop`).

### Retained Baseline Option
* **Supervised `Interop` (`llama-server` / `Ollama` / `mlx-lm` / `vllm`) without `mistralrs-core`:**
  * **Pros:** Initial model coverage and no GPU compile cost inside Sharbh.
  * **Cons:** Needs external binaries and lacks a two-slot KV partition.
  * **Disposition:** Retained as the Phase 1 baseline and exit-gate benchmark for Phase 2. If `srx-llm-local` falls below `85%` tok/s or exceeds `105%` peak RSS against `llama-server` (and `mlx-lm` on Apple Silicon), supervised `llama-server` stays default.

---

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Pure-Rust GGUF backend dependency risk or Metal maturity | Slower decode than `llama-server`/`mlx-lm`; banned `hf-hub` or `reqwest` deps | Isolate `srx-llm-local` behind `local-infer`, `LocalInferEngine`, and separate target dir; retain `llama-server` until parity gates pass |
| `file_size_bytes * 1.25 + kv_estimate` underestimates MoE/scratchpad RAM | OOM or swap spike on non-dense or MoE architectures | Reserve `2.5 GiB` spike margin; keep `8K` initial cap; trigger `HeaderFitPredictor` only if Phase 1 hits size misses |
| Grammar-mask latency or `< 99.5%` valid tool-call JSON | Higher TTFT or rejected tool calls | Track `grammar_mask_ms` and `GrammarRejected` in `compute_receipts.ext_jcs`; trigger `sap.rs` only if Phase 1 misses `99.5%` |
| Prompt injection against `3B–4B` local models | Unauthorized tool calls or exfiltration attempts | Keep `AgentPolicyGate`, `Cedar`, and `HashAnchoredEdit` outside the decoder; deny `CallMcp` and egress under `AirgapLocal` |
| `WeightCasStore` disk exhaustion offline | Failed imports or low host disk space | Check free disk and quota before ingest; write atomically; fail closed without active-weight deletion |
| Head-of-line stalls on one `stdin`/`stdout` pipe for `4 MiB` prompt | Cancel latency exceeds `50 ms` | Run async reader loop in `srx-llm-local`; measure in `T-INF-12` and add second control channel only if needed |
| `LinearSecretMatcher` 18-prefix baseline misses secrets | Secret leakage on approved online escalation | Block escalation on any match; document gap and track pre-GA expansion of linear patterns and category labels |

---

## Non-Functional Requirements

* **Security and Privacy:**
  * `baseline.cedar` (`inv-5a-airgap-forbid-egress`) forbids outbound HTTP, A2A, MCP, secret injection, and plugin install for `Srx::Agent`, `Srx::Worker`, and `Srx::Plugin` under `EgressTier::AirgapLocal`. It ignores `context.declassified`.
  * `ModelIntent::LocalPrivate` blocks cloud escalation under every `EgressTier`.
  * `srx-llm` stays `#![forbid(unsafe_code)]`, calls `.no_auth()` on remote transports, and never reads provider secrets with `.from_env()`.
  * `SupervisedAirgap` workers run inside zero-network `srx-sandbox` profiles with read-only directory confinement per model.
  * CI verifies default `srx-agent` and default `srx-llm` exclude these crates: `mistralrs`, `candle`, `openssl-sys`, `aws-lc-rs`, `native-tls`, `metal`, `hf-hub`, `rusqlite`, `srx-store`, `srx-sys`, `srx-sandbox`, and `wasmtime`. Optional `srx-sandbox` enters `srx-llm` only under `--features local-infer`.
  * `LinearSecretMatcher` runs in `srxd` and blocks escalation on match; telemetry excludes raw prompt text.
* **Performance and Latency (16 GiB Apple Silicon, `>= 100 GB/s`, concurrent `cargo check` + `rust-analyzer`):**
  * `srx-llm` stays `< 25 MiB` idle RSS; `srxd` stays `< 50 MiB` idle RSS.
  * Metadata checks in `WeightCasStore` at load time complete in `< 5 ms`.
  * `EditPredict` (`<= 2K` context, `3B–4B Q4` default): p95 TTFT `<= 250 ms`, cancel `<= 50 ms`, decode `>= 30 tok/s`.
  * `Quick` / `LocalPrivate` (`8K–14K` context): warm p95 TTFT `<= 1.5 s` and decode `>= 20 tok/s` (target `25 tok/s`).
  * Tool accuracy (`Quick` / `LocalPrivate`): valid tool-call JSON `>= 99.5%` (`< 2%` `GrammarRejected`, pre-retry) and semantic accuracy `>= 95%` on the Sharbh holdout corpus.
  * Residency (30-minute soak): `0` OOM/Jetsam kills and `< 10 MiB/s` sustained swap-in (`1-minute` mean window). Limit `soft_unload` p95 latency to `<= 2 s` (`2 s` grace) and reap `100%` of workers in `<= 5 s`.
  * Phase 2 promotion gate (against `llama-server`, and `mlx-lm` on Apple Silicon):
    * `>= 85%` decode tok/s and `<= 105%` peak RSS.
    * `>= 99.5%` valid tool-call JSON, `>= 95%` semantic accuracy, and `0` OOMs.
* **Rollout and Rollback:**
  * Clean installs default to local-first (`3B–4B Q4` active-build profile); cloud-only opt-in remains selectable in `/setup`.
  * `[llm] engine = "interop"` (`srx llm rollback --to-interop`) switches config to `llama-server`; binary and GGUF magic checks run lazily at `CMD_SUP_SPAWN_LLAMA`. Crash-loop quarantine (`5` crashes in `60 s`) uses deterministic `WorkerId` constants and resets with `srx llm reset-quarantine`.

## Additional Resources

* [ADR-0006: Agent Runtime and LLM Transport](../adr/0006-transport.md)
* [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md)
* [Normative Agent Specification (`specs/agent.md`)](../specs/agent.md)
* [Normative Kernel Specification (`specs/kernel.md`)](../specs/kernel.md)
* [Normative Verification Specification (`specs/verify.md`)](../specs/verify.md)
* [`mistral.rs` Dossier](../dossiers/mistral-rs/README.md) | [`llama.cpp` Dossier](../dossiers/llama-cpp/README.md) | [`Ollama` Dossier](../dossiers/ollama/README.md) | [`BAML` Dossier](../dossiers/baml/README.md)

## Future Improvements

* **Conditional Phase 2 enhancements (only Phase 1 benchmarks trigger these):**
  * `dossiers/llmfit/README.md` if dossier tracking requires a separate upstream audit (`fit.rs`, bandwidth tok/s estimates, and `$XDG_CACHE_HOME/srx/llm-calibration.json` landed in `srx-llm`).
  * Minimal `sap.rs` and `dossiers/baml/README.md` flip to `Supersede` if `GrammarValidator` + engine grammars miss `>= 99.5%` valid tool-call JSON.
  * `BufferNgramDrafter` (or dedicated IPC for AST hints from `srx-editor`) if `llama-server --lookup` misses `<= 250 ms` `EditPredict` TTFT.
  * Second control channel if cancel latency on the `stdin`/`stdout` pipe exceeds `50 ms` under `4 MiB` prompt load.
  * Unix `SCM_RIGHTS` fast path for single-file GGUF FDs if subpath confinement shows measurable overhead.
* **Platform and security extensions:**
  * Outbound TLS (`rustls`) lives inside `srx-proxy`. `srx-llm` talks HTTP to that loopback proxy only.
  * Expanded `LinearSecretMatcher` corpus (`AIza`, JWT `eyJ`, DB URIs, `.env` assignments) with category labels before GA.
  * Thermal and battery `EditPredict` backoff once an OS probe contract lands in `srx-sys` / `srx-sandbox`.
  * Dedicated `TaskComputeSecondsCap` and `TaskLocalTokenCap` DDL columns in a future `schema_version` migration.
  * `PROTO_MINOR = 1.1` `ExtTlvEntry` skew shims and `srx config migrate/restore` CLI at `v0.1.0` GA.
  * Speculative draft routes with neural models (`>= 32 GiB` tier) and pool burst over mTLS LAN/cluster (`Exo` / `vllm`).

---

## Detailed Implementation Plan

### Phase 1A: ADRs, Specifications, Policy, and Workspace Manifests

**Checkpoint:** Run `cargo check -p srx-policy`, `cargo test -p srx-policy`, and `cargo xtask docs check`.

* [adr/0006-transport.md](../adr/0006-transport.md) (`Modify`):
  * Change `< 50 MB` (line 12) to `< 50 MiB`. Change `< 25 MB` (line 20) to `< 25 MiB`. Change `#![deny(unsafe_code)]` (line 27) to `#![forbid(unsafe_code)]`.
  * Document the `LlmTransport::stream()` update and the reserved, empty feature gate (`cloud-transport = []`).
  * Add a Phase 1 `Interop` bootstrap clause.
* [adr/0007-sandbox.md](../adr/0007-sandbox.md) (`Modify`):
  * Remove references to cut `psychoscript`.
* [adr/0011-inference.md](../adr/0011-inference.md) (`Create`) and [adr/README.md](../adr/README.md) (`Modify`):
  * Include the header fields that `AGENTS.md` Section 4 requires (`# Title`, `Author`, `Version`, `Status`, `Standard: ASD-STE100 Issue 9`).
  * Record local-first route rules, `srxd`-owned supervision, `srx_kernel::ResourceLeaseBroker` in `srxd`, and the `3B–4B Q4` active-build default.
  * Record Phase 2 deferral and rejection of a Phase 3 DSL.
  * Register `ADR-0011` in `adr/README.md`.
* [specs/agent.md](../specs/agent.md) (`Modify`):
  * Change the idle RSS limit for `srx-llm` (lines 55, 66) from `< 50 MB` to `< 25 MiB`.
  * Change the `soft_unload` grace timeout on line 182 from `5 s` to `2 s`.
  * Update line 174 (which names native `mistral.rs`) to match the Phase 1 `Interop` baseline and gated Phase 2 worker.
  * Document `LlmTransport::stream()`, `ModelIntent::EditPredict`, `CloudEscalationCard`, and `schema_version = 1` `[llm]` keys.
* [specs/kernel.md](../specs/kernel.md) (`Modify`):
  * Change the limit for `srx-llm` (line 62) to `< 25 MiB`. Change the `srxd` limit (lines 57, 66, 78, 757) from decimal `< 50 MB` to binary `< 50 MiB`.
  * Reconcile `state_dir/worker.sock` (line 75, mode `0600`, `SocketPlane::Worker`). Keep `srx-verify` on anonymous `socketpair`.
  * Document RPC commands `0x0310..=0x0328`.
* [specs/README.md](../specs/README.md) (`Modify`):
  * Change decimal `< 50 MB` on lines 23 and 42 to binary `< 50 MiB`.
* [specs/proto.md](../specs/proto.md) (`Modify`):
  * Document `srx_proto::llm` DTOs, `TraceId([u8; 16])`, `SpanId([u8; 8])`, `EXT_TAG_TRACE_CTX`, `EXT_TAG_REQ_ID`, and `rpc_kind` `0x0310..=0x0328`.
  * Document `encode_handshake_msg`, `decode_handshake_msg`, `encode_worker_frame`, `decode_worker_frame_header`, and `decode_worker_frame`.
* [features/freeze.md](../features/freeze.md) (`Modify`):
  * Note that the `srx-llm-local` binary target preserves the 44-crate cap.
  * Update decimal `25 MB` on lines 76 and 236 to binary `25 MiB`.
* [crates/srx-policy/policies/baseline.cedar](../crates/srx-policy/policies/baseline.cedar) (`Modify`):
  * In `inv-5a-airgap-forbid-egress`, replace `principal is Srx::Agent` with `principal`. Update the comment on line 136 to remove `unless declassified`.
  * Add `when { (principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin) && context.axes.egressTier == "AirgapLocal" }`.
  * Remove `&& !context.declassified`.
  * Add `Srx::Action::"CallMcp"` alongside `Srx::Action::"EgressHttp"`, `Srx::Action::"CallA2a"`, `Srx::Action::"InjectSecret"`, and `Srx::Action::"InstallPlugin"`.
  * In `inv-5-egress-require-approval`, replace `principal is Srx::Agent` with `principal`.
  * Add the `Srx::Agent`, `Srx::Worker`, and `Srx::Plugin` `when` disjunction.
  * Keep `&& context.axes.egressTier != "AirgapLocal"`.
  * Keep the four egress actions and exclude `CallMcp`.
  * Record the normative rule that future `srx-mcp` / `AgentPolicyGate` callers block stdio MCP under `EgressTier::AirgapLocal`. Native Sharbh tools stay enabled. Worker IPC skips `EgressHttp`.
* [crates/srx-policy/tests/policy.rs](../crates/srx-policy/tests/policy.rs) (`Modify`):
  * Update the comment on line 439 to note that `AirgapLocal` denies `EgressHttp` even with a receipt.
  * Update lines 452–455 to `assert!(matches!(eng.evaluate(&req_ok, 10).map(|d| d.verdict), Ok(PolicyVerdict::Forbid { .. })));`.
* `crates/srx-policy/tests/airgap_egress.rs` (`Create`):
  * Assert `EgressTier::AirgapLocal` denies all five actions for `Srx::Agent`, `Srx::Worker`, and `Srx::Plugin` when `context.declassified == true`.
  * Assert `inv-5-egress-require-approval` requires approval for `Srx::Worker` and `Srx::Plugin` under `EgressTier::InternetRelay`.
* [Cargo.toml](../Cargo.toml) (`Modify`) and [deny.toml](../deny.toml) (`Modify` only if license or source checks change):
  * Add `bytes = "1"`.
  * Add `hyper = { version = "1.6", default-features = false, features = ["client", "http1"] }`. Keep `"server"` out of root workspace features so `srx-llm` does not unify it.
  * Add `hyper-util = { version = "0.1", default-features = false, features = ["client", "client-legacy", "http1", "tokio"] }`.
  * Add `http-body-util = "0.1"`.
  * Add `schemars = { version = "0.8", default-features = false, features = ["derive", "impl_json_schema"] }`.
  * Keep `allow-git = []` in `deny.toml`. Defer crates.io `llguidance` and offline GGUF backend version pins to Phase 2 entry.

### Phase 1B: Protocol, Platform Leaves, Sandbox, Proxy, and Store

**Checkpoint:** Run `cargo test -p srx-proto -p srx-sys -p srx-sandbox-sys -p srx-store`. Then run `cargo test -p srx-sandbox --features proxy`.

* [crates/srx-proto/src/version.rs](../crates/srx-proto/src/version.rs) (`Modify`):
  * Document the current `srxd` reservation `0x0010..=0x0016` in `rpc_kind` comments.
  * Add `CMD_LEASE_REQUEST = 0x0310`, `CMD_LEASE_RELEASE = 0x0311`, `CMD_LEASE_STATUS = 0x0312`, and `CMD_PRESSURE_UPDATE = 0x0313`.
  * Add `CMD_LLM_POOL_SYNC = 0x0314`, `CMD_AUDIT_ENVELOPE = 0x0315`, and `CMD_BUILD_STATE = 0x0316`.
  * Add `CMD_LLM_INFER = 0x0317`, `CMD_LLM_STATUS = 0x0318`, `CMD_LLM_ROUTE_EXPLAIN = 0x0319`, and `CMD_LLM_MODEL_IMPORT = 0x031A`.
  * Add `CMD_LLM_RESET_QUARANTINE = 0x031B`, `CMD_LLM_ROLLBACK = 0x031C`, `CMD_LLM_DOCTOR_LOCAL = 0x031D`, and `CMD_LLM_REGISTER = 0x031E`.
  * Add worker pipe IDs for Phase 2: `CMD_WORKER_INFER = 0x031F`, `CMD_WORKER_CANCEL = 0x0320`, `CMD_WORKER_LEASE_REVOKE = 0x0321`, `CMD_WORKER_HEADROOM = 0x0322`, and `CMD_WORKER_LOAD = 0x0323`.
  * Add `srxd` supervision IDs (`SocketPlane::Worker` only): `CMD_SUP_SPAWN_LLAMA = 0x0324`, `CMD_SUP_STOP_WORKER = 0x0325`, `CMD_SUP_VERIFY_PORT = 0x0326`, `CMD_SUP_SPAWN_LOCAL = 0x0327`, and `CMD_LLM_CANCEL = 0x0328`.
  * Add `pub const EXT_TAG_TRACE_CTX: u16 = 0x0001;` (`flags = 0`, 24 raw bytes: `TraceId(16)` then `SpanId(8)`).
  * Add `pub const EXT_TAG_REQ_ID: u16 = 0x0002;` (`flags = 0`, 8 raw LE bytes: `u64` request correlation ID). Copy `EXT_TAG_REQ_ID` verbatim on every reply, stream chunk, and `FrameFlags::ERROR` frame across `worker.sock` and the Phase 2 pipe.
  * Add `pub const MAX_GRAMMAR_BYTES: usize = 4096;` and `pub const MAX_WORKER_PROMPT_BYTES: usize = 4 * 1024 * 1024;`. This raw UTF-8 cap of `4 MiB` keeps `> 7 MiB` headroom for typical `2x` expansion of JSON escapes inside `MAX_FRAME_BYTES`. Control-byte expansion that exceeds `MAX_FRAME_BYTES` fails closed with `ProtoError::FrameTooLarge`. Enforce both caps in `srx-agent/src/ipc.rs` and `srx-llm serve` on `CMD_LLM_INFER` (`0x0317`) as well as on `0x031F`.
* [crates/srx-proto/src/auth.rs](../crates/srx-proto/src/auth.rs) (`Modify`):
  * Import `MAX_HANDSHAKE_FRAME_BYTES` in `use crate::{...}`. Add `use alloc::format;` and `use serde::de::DeserializeOwned;` for `#![no_std]`.
  * Add `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub enum ServerHandshakeReply { Ok(ServerHello), Reject(Reject) }` so clients distinguish `ServerHello` from `Reject`.
  * Add `#![no_std]` pure-bytes handshake helpers (so callers need no direct `postcard` dependency):
    * `pub fn encode_handshake_msg<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtoError>`: write a 4-byte LE length prefix and `postcard::to_allocvec`. Return `ProtoError::FrameTooLarge { len, cap: MAX_HANDSHAKE_FRAME_BYTES }` above cap.
    * `pub fn decode_handshake_msg<T: DeserializeOwned>(frame: &[u8]) -> Result<T, ProtoError>`:
      * Return `ProtoError::TruncatedFrame { needed: 4, available: frame.len() }` if `frame.len() < 4`.
      * Check `len > MAX_HANDSHAKE_FRAME_BYTES` before `4usize.checked_add(len)` and return `ProtoError::FrameTooLarge { len, cap: MAX_HANDSHAKE_FRAME_BYTES }`.
      * Return `ProtoError::TruncatedFrame { needed: 4 + len, available: frame.len() }` if short.
      * Decode with `postcard::take_from_bytes` and reject `!remainder.is_empty()` with `ProtoError::Codec("trailing handshake bytes".into())`.
      * Map `postcard` errors to `ProtoError::Codec(alloc::format!("{e}"))`.
* [crates/srx-proto/src/codec.rs](../crates/srx-proto/src/codec.rs) (`Modify`):
  * Add `FrameFlags::WORKER_LARGE_INLINE` (`1 << 7`) to `FrameFlags` in `codec.rs`. Update the doc comment on line 21.
  * In `encode_frame` (line 124) and `decode_frame_header` (after CRC check at line 181), guard `WORKER_LARGE_INLINE`:
    * Return `ProtoError::ReservedFlagsSet(flags.bits())` if `handshake == true`.
    * Return `ProtoError::PlaneMismatch { expected: SocketPlane::Worker, actual: plane }` if `plane != SocketPlane::Worker`.
  * In `encode_frame` (line 124) and `decode_frame_header` (line 201), exempt `flags.contains(FrameFlags::WORKER_LARGE_INLINE) && plane == SocketPlane::Worker` from the `INLINE_PAYLOAD_CAP` check.
  * Add worker codec helpers (hardcode `SocketPlane::Worker` and `handshake = false`):
    * `pub fn encode_worker_frame(flags: FrameFlags, seq_id: u64, env: &RpcEnvelope) -> Result<Vec<u8>, ProtoError>`. Extract a private `encode_frame_payload` helper so Sharbh encodes `<= 16 MiB` payloads once. Set `WORKER_LARGE_INLINE` if payload exceeds `INLINE_PAYLOAD_CAP`, up to `MAX_FRAME_BYTES`.
    * `pub fn decode_worker_frame_header(header_bytes: &[u8]) -> Result<FrameHeader, ProtoError>` (reject `hdr.plane != SocketPlane::Worker` with `ProtoError::PlaneMismatch`).
    * `pub fn decode_worker_frame(raw: &[u8], seq: &mut StreamSeqTracker) -> Result<(FrameHeader, RpcEnvelope), ProtoError>` (call `decode_worker_frame_header`, not `decode_frame_header`).
  * Enforce the `64 KiB` `INLINE_PAYLOAD_CAP` on all `Client` and `Admin` frames.
* [crates/srx-proto/src/ids.rs](../crates/srx-proto/src/ids.rs) (`Modify`):
  * Add `TraceId(pub [u8; 16])` and `SpanId(pub [u8; 8])` with `Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize`.
  * Keep `srx_proto::LeaseId([u8; 16])` distinct from `srx_kernel::LeaseId(Uuid)`. Reuse `Sha256Digest`.
* `crates/srx-proto/src/llm.rs` (`Create`, add `use alloc::string::String; use alloc::vec::Vec;` and `core::fmt` for `#![no_std]`) and [crates/srx-proto/src/lib.rs](../crates/srx-proto/src/lib.rs) (`Modify`):
  * Move `#![no_std]`-compatible `AccountHandle(pub String)` (`Clone, PartialEq, Eq, Hash, Serialize, Deserialize`, redacted `Debug`) and `BlobDigest(pub ContentDigest)` (`Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize`, `Ord`/`PartialOrd` through `core::cmp::Ordering`, redacted `Debug`).
  * Move `CacheRetention` (`Default = 0`, `None = 1`), `CacheMissReason` (`PrefixChanged = 0`, `CacheRetentionNone = 1`, `AccountRotated = 2`, `TtlExpired = 3`, `ProviderEvicted = 4`), and `ModelIntent` (`Quick = 0`, `Standard = 1`, `Deep = 2`, `Verify = 3`, `LocalPrivate = 4`, `EditPredict = 5`). Derive `#[repr(u8)]` + `serde_repr::Serialize_repr, serde_repr::Deserialize_repr` on all three enums (per `specs/proto.md`).
  * Define `#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde_repr::Serialize_repr, serde_repr::Deserialize_repr)] #[repr(u8)] pub enum PressureLevel { Nominal = 0, Elevated = 1, Critical = 2 }`.
  * Define `LeaseState` (`Active = 0`, `Revoking = 1`, `Released = 2`) with `#[repr(u8)]` + `serde_repr::Serialize_repr, serde_repr::Deserialize_repr`.
  * Define `LlmEngineMode` (`Interop`, `LocalInfer`) and `StandardProfile` (`LocalOnly`, `Hybrid`). Add `#[serde(rename_all = "snake_case")]` for JSON RPC and TOML bodies (`local_infer`, `local_only`). CLI flags `--engine` and `--standard-profile` accept `kebab-case` (`local-infer`, `local-only`).
  * Define `pub const WORKER_ID_LLM_LOCAL_BYTES: [u8; 16]`, `WORKER_ID_LLAMA_SERVER_BYTES: [u8; 16]`, and `WORKER_ID_LLM_SERVE_BYTES: [u8; 16]` (`0x0194_0000_0000_7000_8000_0000_0000_0001..=0003` big-endian) so `srx-llm` and `srxd` share exact IDs.
  * Derive `#[serde(deny_unknown_fields)]` on all RPC and DTO structs below:
    * `MemoryPressureSample { available_bytes: u64, total_bytes: u64, psi_some_avg10_bps: u16, cgroup_current_bytes: Option<u64> }`
    * `ResourceRequestDto { holder_id: [u8; 16], task_id: Option<[u8; 16]>, priority: u8, cpu_rss_bytes: u64, gpu_vram_bytes: u64, codec_slots: u32, ttl_ns: i64, parent_grant_id: Option<[u8; 16]>, enqueued_ns: i64, pid: Option<u32>, single_gpu_cap: bool }`
    * `ResourceGrantDto { grant_id: [u8; 16], holder_id: [u8; 16], effective_priority: u8, cpu_rss_bytes: u64, gpu_vram_bytes: u64, codec_slots: u32, parent_grant_id: Option<[u8; 16]>, expires_ns: i64, soft_unload_sent_ns: Option<i64>, granted_ns: i64, pid: Option<u32>, state: LeaseState }`
    * `LlmUsage { input_tokens: u32, cached_input_tokens: u32, output_tokens: u32, cache_miss_reason: Option<CacheMissReason>, estimated_usd_micros: u64 }` and `StreamChunk { seq: u64, text_delta: String, done: bool, usage: Option<LlmUsage> }`
    * `LlmInferRequest { req_id: u64, session: [u8; 16], intent: ModelIntent, model_id: String, prompt: String, max_tokens: u32, grammar_json: Option<String>, cache_retention: CacheRetention, egress_tier: EgressTier, upstream_host: Option<String>, upstream_scheme: Option<String>, declassification_receipt_b64: Option<String> }` (`declassification_receipt_b64` is base64url-encoded UTF-8 JSON for `DeclassificationReceipt`)
    * `LlmInferChunk { req_id: u64, chunk: StreamChunk }`
    * `LlmStatusResponse { mode: String, local_infer: bool, active_engine: Option<String>, resident_model_sha256: Option<String>, pressure_level: Option<PressureLevel>, active_grants: u32 }` (`mode` in `"interop"|"local_infer"`)
    * `RouteExplainRequest { intent: ModelIntent, egress_tier: EgressTier }` and `RouteExplainResponse { decision: String, reason: String }`
    * `ModelImportRequest { source_path: String }` and `ModelImportResponse { sha256: String, bytes: u64, estimated_mib: u32 }`
    * `ResetQuarantineRequest { worker_id: Option<[u8; 16]>, account_id: Option<[u8; 16]> }`
    * `RollbackRequest { target: LlmEngineMode }`
    * `DoctorLocalResponse { total_mib: u64, available_mib: u64, discovered_engines: Vec<String>, cas_model_count: u32 }`
    * `SpawnLlamaResp { endpoint_url: Option<String>, uds_path: Option<String>, api_key: Option<String> }` (omit `#[derive(Debug)]`; implement redacted `core::fmt::Debug` for `api_key`)
    * `HeadroomReport { metal_recommended_mib: u32, used_mib: u32 }`
    * `ErrorPayload { code: String, message: String }` (sent on `FrameFlags::ERROR` frames)
    * `RouteDecisionDto { trace_id: [u8; 16], span_id: [u8; 8], intent: String, egress_tier: String, engine_kind: String, model_sha256: Option<String>, reason: String }`
    * `WorkerHealthDto { worker_id: [u8; 16], reason: String }`
    * `ComputeReceiptDto { receipt_id: [u8; 16], idempotency_key: [u8; 16], request_digest: [u8; 32], change_id: [u8; 16], target_id: String, input_digest: [u8; 32], duration_ms: u64, llm_ms: u64, cost_micro_usd: u64, ext_jcs: String, created_ns: i64 }`
  * In `crates/srx-proto/src/lib.rs`, add `pub mod llm; pub use llm::*;` (`pub use auth::*;` on line 23 already re-exports `encode_handshake_msg` and `decode_handshake_msg`).
  * Also add `decode_worker_frame`, `decode_worker_frame_header`, and `encode_worker_frame` to `pub use codec::{ ... };`.
* `crates/srx-sys/src/memory.rs` (`Create`) and [crates/srx-sys/src/lib.rs](../crates/srx-sys/src/lib.rs) (`Modify`):
  * Keep `#![forbid(unsafe_code)]`, no `serde`, and no GPU crates.
  * Define `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct RawMemorySample { pub available_bytes: u64, pub total_bytes: u64, pub psi_some_avg10_bps: u16, pub cgroup_current_bytes: Option<u64> }`.
  * Define trait `MemoryPressureProbe { fn sample(&self) -> Result<RawMemorySample, SysError>; }` and concrete struct `pub struct SystemMemoryProbe;` that implements it.
  * On Linux, read cgroup v2 `memory.current`/`memory.max` when bounded; otherwise read `/proc/meminfo` `MemAvailable`. Also read `/proc/pressure/memory` (`psi_some_avg10_bps = 0` if PSI is absent).
  * Add Linux `pub fn total_memory_bytes() -> Result<u64, SysError>` and `pub fn listener_pid_for_port(port: u16) -> Option<u32>`. Scan `/proc/net/tcp` and `/proc/net/tcp6` for state `"0A"` (`TCP_LISTEN`) and loopback or unspecified local addresses. Loopback hex values are `0100007F` (`127.0.0.1`) and `00000000000000000000000001000000` (`::1`). Prefer exact loopback over wildcard. Match the socket inode in `/proc/<pid>/fd/*`.
  * Add Linux `pub fn exe_path_for_pid(pid: u32) -> Option<String>` with `std::fs::read_link(format!("/proc/{pid}/exe"))`.
  * Return `Err(SysError::Unsupported(String))` (or `None` for port/exe lookup) on macOS and Windows.
  * Export `pub mod memory;` and `pub use memory::{MemoryPressureProbe, RawMemorySample, SystemMemoryProbe, exe_path_for_pid, listener_pid_for_port, total_memory_bytes};` in `crates/srx-sys/src/lib.rs`.
  * Note: current `LoopbackPortScanner` in [crates/srx-sys/src/platform.rs](../crates/srx-sys/src/platform.rs) scans only IPv4 Linux `/proc/net/tcp` without PIDs. Do not use it for IPv6 `::1` or PID lookup.
* `crates/srx-sandbox-sys/src/memory.rs` (`Create`), [crates/srx-sandbox-sys/src/sbpl.rs](../crates/srx-sandbox-sys/src/sbpl.rs) (`Modify`), [crates/srx-sandbox-sys/src/process.rs](../crates/srx-sandbox-sys/src/process.rs) (`Modify`), [crates/srx-sandbox-sys/src/lib.rs](../crates/srx-sandbox-sys/src/lib.rs) (`Modify`), and [crates/srx-sandbox-sys/tests/sandbox_sys.rs](../crates/srx-sandbox-sys/tests/sandbox_sys.rs) (`Modify`):
  * Add no external crate to `crates/srx-sandbox-sys/Cargo.toml`; macOS uses the current workspace dependency on `libc`. Keep `#![deny(unsafe_code)]`.
  * In `memory.rs` (`#[cfg(unix)]`, `#[allow(unsafe_code)]` with `// SAFETY:` comments), add `pub fn current_euid() -> Result<u32, SandboxSysError>` with `libc::geteuid()`. Return `Err(SandboxSysError::Unsupported("unsupported OS".into()))` on non-Unix.
  * In `memory.rs` (`#[cfg(target_os = "macos")]`, `#[allow(unsafe_code)]` with `// SAFETY:` comments), add:
    * `total_memory_bytes() -> Result<u64, SandboxSysError>` with `sysctl HW_MEMSIZE`.
    * `available_memory_bytes() -> Result<u64, SandboxSysError>`: call `libc::host_statistics64` with `HOST_VM_INFO64`, `vm_statistics64`, and `libc::host_page_size(host, &mut page_size)`. Release the `mach_host_self()` right with `libc::mach_port_deallocate(libc::mach_task_self(), host)`. Widen `free_count`, `inactive_count`, and `page_size` to `u64` before arithmetic. Sum `(free_count + inactive_count) * page_size` (`free_count` already includes `speculative_count` on XNU).
    * `proc_pidpath(pid: u32) -> Option<String>` and `listener_pid_for_port(port: u16) -> Option<u32>`.
    * Declare macOS `libproc` `extern "C"` functions (`proc_listpids`, `proc_pidinfo`, `proc_pidfdinfo`, `proc_pidpath`) from public Darwin `<sys/proc_info.h>`.
    * Declare constants `PROC_ALL_PIDS = 1`, `PROC_PIDLISTFDS = 1`, `PROC_PIDFDSOCKETINFO = 3`, `PROX_FDTYPE_SOCKET = 2`, `SOCKINFO_TCP = 2`, `TSI_S_LISTEN = 1`, `INI_IPV4 = 0x1`, and `INI_IPV6 = 0x2`.
    * Define nested `#[repr(C)]` Darwin structs and unions (`soi_proto`, `in_sockinfo.insi_laddr`, `insi_faddr`) that match macOS SDK `<sys/proc_info.h>`. Add `size_of` checks: `proc_fdinfo = 8`, `socket_fdinfo = 792`, `in_sockinfo = 80`, `tcp_sockinfo = 120`.
    * Compare `u16::from_be(insi_lport as u16) == port` (`insi_lport` is `libc::c_int` in network byte order). Filter to `TSI_S_LISTEN` and loopback (`127.0.0.1` / `::1`) or unspecified (`0.0.0.0` / `::`) `insi_laddr` from `insi_vflag`. Prefer exact loopback over wildcard.
    * Return `Err(SandboxSysError::Unsupported("unsupported OS".into()))` or `None` on non-macOS.
  * In `memory.rs`, add safe owned `MappedWeightFile::open_readonly(path: &Path) -> Result<Self, SandboxSysError>` (`#[cfg(unix)]`). Open with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`. Wrap the descriptor in `OwnedFd` or `std::fs::File` so errors never leak the FD. Verify `S_ISREG(st_mode)` with `fstat` and reject 0-byte files. Map with `mmap(PROT_READ, MAP_PRIVATE)` and call `munmap` on `Drop`. Add `unsafe impl Send` and `unsafe impl Sync` with `// SAFETY:` comments (immutable `MAP_PRIVATE` map; `Drop` unmaps it). Expose `as_slice(&self) -> &[u8]`, `len(&self) -> usize`, and `is_empty(&self) -> bool`. On non-Unix, add a stub `pub struct MappedWeightFile;`. Its `open_readonly` and `reclaim_clean_pages` return `Err(SandboxSysError::Unsupported("unsupported OS".into()))`. Its `as_slice`, `len`, and `is_empty` return `&[]`, `0`, and `true`.
  * Implement `MappedWeightFile::reclaim_clean_pages(&self) -> Result<(), SandboxSysError>` with `MADV_FREE_REUSABLE` (macOS; footprint totals can lag without `MADV_FREE_REUSE`) and `MADV_DONTNEED` (Linux). Return `Err(SandboxSysError::Unsupported("unsupported OS".into()))` on other Unix targets.
  * Add `allow_loopback_bind: bool`, `allow_unix_socket_dir: Option<String>`, `allow_metal: bool`, and `metal_cache_dir: Option<String>` to `SbplConfig` and `JailPlan`. Add `restrict_socket_umask: bool` and `stdio_piped: bool` to `JailPlan` only.
  * In `sbpl.rs`, when `cfg.allow_metal` is true, emit `(allow iokit-open (iokit-user-client-class "AGXDeviceUserClient") (iokit-user-client-class "AGXSharedUserClient") (iokit-user-client-class "IOAccelerator"))` and `(allow mach-lookup (global-name "com.apple.MTLCompilerService"))`. When `cfg.metal_cache_dir` is `Some(dir)`, expand `dir` with `expand_canonical_variants`. Escape each variant with `escape_sbpl_string`. Emit `(allow file-read* file-write* (subpath dir))`. Keep `deny_network` intact.
  * In `sbpl.rs`, hoist `(deny network*)` once to the top of `if cfg.deny_network` before all allow rules (last-match-wins).
  * In `sbpl.rs`, inside `if cfg.deny_network` and after `(deny network*)`, emit `(allow network-bind (local tcp "localhost:*"))` and `(allow network-inbound (local tcp "localhost:*"))` when `allow_loopback_bind` is true.
  * Inside `if cfg.deny_network`, when `allow_unix_socket_dir` is `Some(dir)`, expand `dir` with `expand_canonical_variants`. Then escape each variant with `escape_sbpl_string`. Emit `(allow network-bind (local unix-socket (subpath socket_dir)))`, `(allow network-inbound (local unix-socket (subpath socket_dir)))`, `(allow network-outbound (remote unix-socket (subpath socket_dir)))`, and `(allow file-read* file-write* (subpath socket_dir))`. Verify the SBPL syntax with `sandbox-exec` on macOS.
  * In `process.rs:80`, forward `allow_loopback_bind`, `allow_unix_socket_dir`, `allow_metal`, and `metal_cache_dir` into `SbplConfig`.
  * When `stdio_piped` is true, set `Stdio::piped()` for `stdin`, `stdout`, and `stderr`. Add `take_stdin(&mut self) -> Option<ChildStdin>`, `take_stdout(&mut self) -> Option<ChildStdout>`, and `take_stderr(&mut self) -> Option<ChildStderr>` on `ChildProcessHandle`.
  * In `process.rs`, inside `if plan.deny_network`, require `crate::probe::probe_host_sandbox().landlock_abi.is_some_and(|v| v >= 4)` directly (else return `Err(SandboxSysError::JailFailed(...))`). Keep `CompatLevel::BestEffort` for `ABI::V5` `AccessFs` extras (so ABI v4 Linux 6.7–6.9 stays functional while Landlock enforces `AccessNet`). Add Linux `NetPort::new(0, AccessNet::BindTcp)` for `allow_loopback_bind`. Landlock cannot filter by IP address; prefer UDS on Linux. Add a `PathBeneath` read-write rule (`AccessFs::from_all(abi)`) for `allow_unix_socket_dir`. Call `apply_linux_jail_in_current_process` only from single-threaded `srx-jail`, never from `pre_exec`.
  * In `process.rs:170`, replace synchronous `handle.wait()` after `SIGKILL` with a `try_wait()` loop. Set `total_deadline = start + Duration::from_secs(5)`. Clamp `grace` to `grace.min(Duration::from_secs(5).saturating_sub(Duration::from_millis(250)))` (`4.75 s`) so `SIGKILL` polls for `>= 250 ms`. Return `Err(SandboxSysError::SpawnFailed("reap timeout".into()))` on timeout.
  * Apply async-signal-safe `libc::umask(0o077)` when `restrict_socket_umask` is true (`0o700` owner-only directories and sockets, `0o600` files).
  * Run it in `apply_linux_jail_in_current_process` and child `pre_exec`.
  * Add `#[allow(unsafe_code)]` and `// SAFETY:` comments.
  * In `lib.rs`, add `#[error("platform capability unavailable: {0}")] Unsupported(String)` to `SandboxSysError`. Export `MappedWeightFile`, `current_euid`, `total_memory_bytes`, `available_memory_bytes`, `listener_pid_for_port`, and `proc_pidpath`.
  * In `crates/srx-sandbox-sys/tests/sandbox_sys.rs`, set the new fields to `false` or `None` at lines 44–49 (`SbplConfig`), 82–90, and 93–101 (`JailPlan`).
* [crates/srx-sandbox/Cargo.toml](../crates/srx-sandbox/Cargo.toml) (`Modify`):
  * Add `bytes = { workspace = true, optional = true }`, `hyper = { workspace = true, optional = true, features = ["client", "server", "http1"] }`, `hyper-util = { workspace = true, optional = true, features = ["client", "client-legacy", "server", "http1", "tokio"] }`, and `http-body-util = { workspace = true, optional = true }`.
  * Add `"dep:bytes"`, `"dep:hyper"`, `"dep:hyper-util"`, and `"dep:http-body-util"` to `proxy = [...]`.
* [crates/srx-sandbox/src/lib.rs](../crates/srx-sandbox/src/lib.rs) (`Modify`), [crates/srx-sandbox/src/provider.rs](../crates/srx-sandbox/src/provider.rs) (`Modify`), [crates/srx-sandbox/src/ssrf.rs](../crates/srx-sandbox/src/ssrf.rs) (`Modify`), and [crates/srx-sandbox/src/bin/srx_jail.rs](../crates/srx-sandbox/src/bin/srx_jail.rs) (`Modify`):
  * Re-export `spawn_confined_process`, `terminate_process_group`, `ChildProcessHandle`, `JailPlan`, `MappedWeightFile`, `current_euid`, `total_memory_bytes`, `available_memory_bytes`, `listener_pid_for_port`, and `proc_pidpath` from `lib.rs`.
  * Change `fn strip_port(authority: &str) -> &str` in `crates/srx-sandbox/src/ssrf.rs:294` to `pub(crate)`. Add `pub(crate) fn match_pinned_allowlist_by_host_path<'a>(host: &str, path: &str, allowlist: &'a [PinnedAllowRule]) -> Option<&'a PinnedAllowRule>` in `ssrf.rs`. Reuse private `has_unsafe_path`, `matches_prefix_boundary`, and the `host.contains('@') || host.chars().any(|c| c.is_control() || c.is_whitespace())` check (`ssrf.rs:196`).
  * Update the `JailPlan` literal on line 216 of `provider.rs` (`allow_loopback_bind: false`, `allow_unix_socket_dir: None`, `allow_metal: false`, `metal_cache_dir: None`, `restrict_socket_umask: false`, `stdio_piped: false`). Add `pub fn terminate_tree_with_grace(&self, handle: &SandboxHandle, grace: Duration) -> Result<(), SandboxError>`. Delegate `terminate_tree` (200 ms) to it.
  * Update the `JailPlan` literal on line 33 of `srx_jail.rs` (`allow_metal: false`, `metal_cache_dir: None`, `stdio_piped: false`). Add `parse_flags(args, flag) -> Vec<String>` for repeatable `--read-only-mount <path>` (replaces hardcoded `{worktree}/plan`). Add `--allow-loopback-bind`, `--allow-unix-socket-dir <path>`, and `--restrict-socket-umask`. Update the `Usage:` string on line 19. Gate `parse_flags` and the new flag variables with `#[cfg(all(target_os = "linux", feature = "jail"))]` (so non-jail builds pass `clippy -D warnings`).
  * On Linux (`#[cfg(all(target_os = "linux", feature = "jail"))]`), import `probe_host_sandbox` and `scrub_child_env` from `srx_sandbox`, plus `std::process::Command` and `std::os::unix::process::CommandExt`. When `strict` is true, require `probe_host_sandbox().landlock_abi.is_some_and(|v| v >= 4)` (do not rely on `can_enforce_airgap_alone`). Otherwise, print an error with `eprintln!` and return `ExitCode::FAILURE`. Call `apply_linux_jail_in_current_process(&plan)`. Then run `Command::new(&command[0]).args(&command[1..]).current_dir(&worktree).env_clear().envs(&scrub_child_env(&std::env::vars().collect::<BTreeMap<_, _>>())).exec()`. Return `ExitCode::FAILURE` on `.exec()` error. Gate lines 48–82 and import lines `6`, `7`, and `10` (keep line `8` ungated) with `#[cfg(not(all(target_os = "linux", feature = "jail")))]`. This satisfies `clippy -D warnings`.
* [crates/srx-sandbox/src/proxy_server.rs](../crates/srx-sandbox/src/proxy_server.rs) (`Modify`) and [crates/srx-sandbox/src/bin/srx_proxy.rs](../crates/srx-sandbox/src/bin/srx_proxy.rs) (`Modify`):
  * Add strict inline RFC 4648 base64url (accept optional `=` pad bytes) and exact hex decoders (no new dependency). Do not reuse `scrub::decode_base64` (lenient) or `codec::decode_hex_exact` (private).
  * Define `#[derive(Deserialize)] pub struct ProxyRunConfig { pub proxy: ProxyConfig, pub upstream_base_url: String }`.
  * Parse `upstream_base_url` strictly as `http://(127.0.0.1|[::1]):<nonzero-u16>` with optional final `/` (reject `@`, path, query, fragment, absent port, or port `0`).
  * Reject `!= 1` `Host` header or `> 1` `X-Srx-Declassification-Receipt` header with HTTP `403`. Strip any `:port` from `Host` with `crate::ssrf::strip_port` (carries the real upstream host, not `127.0.0.1`).
  * Convert `host` to lowercase. Pass raw `path` to `crate::ssrf::match_pinned_allowlist_by_host_path(host, path, &cfg.proxy.allowlist)` (checks control characters before it strips `?`/`#`, as in `ssrf.rs:199-202`). Return HTTP `403` on `None`. Normalize `matched_rule.scheme.to_ascii_lowercase()`. Strip `?query`/`#fragment` into `clean_path`. Build `expected_scope` with `format!("{scheme}://[{host}]{clean_path}")` if `host.contains(':')`, else `format!("{scheme}://{host}{clean_path}")`.
  * Save a clone of the raw `X-Srx-Declassification-Receipt` header value before `validate_proxy_request` strips `x-srx-*` headers. Pass that `Option<&str>` value to `verify_proxy_receipt`.
  * Add `pub fn verify_proxy_receipt(receipt_b64: Option<&str>, body_bytes: &[u8], pubkey: &[u8; 32], expected_scope: &str, consumed: &Mutex<BTreeMap<[u8; 16], i64>>, now_ns: i64) -> Result<(), SandboxError>`. Fail closed with `Err(SandboxError::PolicyDenied(...))` if `None`. Decode base64url to UTF-8 JSON with `serde_json::from_slice::<DeclassificationReceipt>(&bytes)` (`srx-sandbox` links `serde_json`, not `postcard`). In Phase 1, `Deep` through `srx-proxy` also requires a receipt per `inv-5`.
  * Compute the `BLAKE3` `ContentDigest` of the raw wire body and delegate to `srx_policy::verify_declassification_receipt` (`now_ns < expires_ns`). `action_risk` stays in `CedarPolicyEngine::evaluate`.
  * Enforce `max_body_bytes` with `http_body_util::Limited::new` (`0 => DEFAULT_MAX_BODY_BYTES`, converted with `usize::try_from(max_body).unwrap_or(usize::MAX)`). Run `validate_proxy_request(&cfg.proxy, scheme, host, path, body_len, &mut headers)` first (return HTTP `413` directly on `LengthLimitError` before receipt check). Return HTTP `403` on `PolicyDenied`/`SsrfBlocked` and HTTP `413` on `BodyTooLarge`. Then verify the saved receipt header, digest, scope, TTL, and replay. Strip `Transfer-Encoding` and `Connection`. Set `Content-Length` from the buffered body length. Connect to loopback `upstream_base_url`. Keep the path and query, and forward SSE and HTTP/1.1 bodies as streamed chunks.
  * After all validations pass, atomically check and insert `receipt_id: [u8; 16]` into `Mutex<BTreeMap<[u8; 16], i64>>`. Evict expired entries with `consumed.retain(|_, exp| *exp > now_ns)`. Return HTTP `403` (`SandboxError::PolicyDenied(...)`) on mismatch or replay.
  * In `srx_proxy.rs`, keep the `--version` and `--kdf-helper` early returns. After those branches, require `--receipt-pubkey-hex <64-hex>` and `--config-json <path>`. Fail closed if either flag is absent.
  * Limit Phase 1 `srx-proxy` upstream requests to loopback HTTP/1.1 (`upstream_base_url`). Ignore legacy `--listen` (`srx_proxy.rs:21`) and `--mode` (`srx_proxy.rs:22-26`). Bind `127.0.0.1:0` on a `hyper 1.x` `current_thread` runtime. Keep `build_rustls_client_config()`. Replace line 31 output with `{"listen_addr":"127.0.0.1:<port>"}`. Flush stdout.
* [crates/srx-store/src/ddl.rs](../crates/srx-store/src/ddl.rs) (`Modify`), [crates/srx-store/src/lib.rs](../crates/srx-store/src/lib.rs) (`Modify`), [crates/srx-store/src/kernel_db.rs](../crates/srx-store/src/kernel_db.rs) (`Modify`), [crates/srx-store/src/audit_db.rs](../crates/srx-store/src/audit_db.rs) (`Modify`), and [crates/srx-store/tests/store.rs](../crates/srx-store/tests/store.rs) (`Modify`):
  * Keep `KERNEL_V1_DDL` and `KERNEL_V1_USER_VERSION = 1` exported for migration tests. Add `KERNEL_V2_DDL` and `KERNEL_SCHEMA_VERSION = 2`. Re-export them plus `RouteDecisionEvent` and `ComputeReceiptRow` from `crates/srx-store/src/lib.rs` (`mod audit_db;` is private).
  * Add `KernelStore::open_at(path, now_ns)`. Delegate `open(path)` (`kernel_db.rs:41-45`) and `open_in_memory()` (`kernel_db.rs:48-52`) to `SystemTime::now()`.
  * In `kernel_db.rs`, run `KERNEL_V2_DDL` when `user_version == 0` and set `PRAGMA user_version = 2;`. Run transactional `v1 -> v2` `ALTER TABLE` migration when `user_version == 1` and set `PRAGMA user_version = 2;`. Return an error when `user_version > 2`.
  * Add to `resource_grants`: `granted_ns INTEGER NOT NULL DEFAULT 0`, `pid INTEGER NULL CHECK (pid IS NULL OR pid > 0)`, `state TEXT NOT NULL DEFAULT 'Active' CHECK (state IN ('Active','Revoking','Released'))`, and `single_gpu_cap INTEGER NOT NULL DEFAULT 1 CHECK (single_gpu_cap IN (0, 1))`.
  * During `v1 -> v2` backfill, set `granted_ns = now_ns`. Mark `expires_ns <= now_ns` rows `'Released'`. Mark active rows with `soft_unload_sent_ns IS NOT NULL` as `'Revoking'`.
  * Deduplicate heavy GPU rows across both `'Active'` and `'Revoking'` ordered by `expires_ns DESC, grant_id DESC`. Keep the first row and mark older rows `'Released'`.
  * Create index on constant `(single_gpu_cap)`: `CREATE UNIQUE INDEX idx_resource_grants_single_heavy_gpu ON resource_grants(single_gpu_cap) WHERE single_gpu_cap = 1 AND gpu_vram_bytes > 536870912 AND state IN ('Active','Revoking');`.
  * Add to `llm_accounts`: `reason_code TEXT NULL`, `consecutive_faults INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_faults >= 0)`, `retry_wall_ms INTEGER NOT NULL DEFAULT 0 CHECK (retry_wall_ms >= 0)`, and `weight INTEGER NOT NULL DEFAULT 1 CHECK (weight >= 1)`.
  * Keep the 5-value `CHECK` constraint on `breaker_events.kind` unchanged.
  * Default `host_budget_bytes` (`AtomicU64`) to `0` (fail-closed) in `KernelStore::init`. Add `KernelStore::set_host_budget_bytes(&self, usable_bytes: u64)`. Implement `srx_kernel::ResourceLeaseBroker` on `KernelStore`:
    * `request_slot`: open `TransactionBehavior::Immediate`. Return `Ok(None)` if `host_budget_bytes == 0`. Validate `i64::try_from` on `req.cpu_rss_bytes` and `req.gpu_vram_bytes` before bind. (`srxd` validates `ResourceRequestDto.priority` in `1..=3` at the RPC boundary.) First run `UPDATE resource_grants SET state = 'Released' WHERE expires_ns <= ?1 AND state != 'Released'`. Query `SELECT cpu_rss_bytes, gpu_vram_bytes FROM resource_grants WHERE state IN ('Active','Revoking')`. Sum rows and `req` bytes in Rust with checked `u128`/`u64` arithmetic (avoids SQLite `REAL` overflow). Require `<= host_budget_bytes`. Match `rusqlite::Error::SqliteFailure(err, _)` on `err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE` (`2067`) and map to `Ok(None)`. Do not mirror the `kernel_db.rs:733` substring check (PK collisions emit `1555`). Insert `'Active'` with `granted_ns = now_ns` and explicit `single_gpu_cap = i64::from(req.single_gpu_cap)`.
    * `release_slot`: `UPDATE resource_grants SET state = 'Released' WHERE grant_id = ?1` (idempotent; `_now_ns` stays unused to keep `expires_ns` for audit).
    * `update_pressure`:
      * Return `Ok(Vec::new())` on `PressureLevel::Nominal`.
      * Filter `state = 'Active' AND expires_ns > ?1`.
      * On `Elevated`, mark `Batch` grants `'Revoking'`.
      * On `Critical`, mark `Batch` and `Foreground` grants `'Revoking'`.
      * Set `soft_unload_sent_ns = now_ns` and return affected `WorkerId` values.
    * `reclaim_expired_donations`: run `UPDATE resource_grants SET state = 'Released' WHERE expires_ns <= ?1 AND state != 'Released'` and return row count.
    * `promote_aged_batch`: promote `'Active'` `Batch` rows with `expires_ns > ?1 AND granted_ns <= ?2` (`?2 = now_ns.saturating_sub(30_000_000_000)`) to `Foreground`.
    * `list_active_grants(&self, now_ns)`: return rows where `state IN ('Active','Revoking') AND expires_ns > ?1`.
  * Add `KernelStore::sync_llm_account(&self, account_id: [u8; 16], provider: &str, handle_label: &str, auth_kind: &str, status: &str, reason_code: Option<&str>, consecutive_faults: u8, retry_wall_ms: u64, cooldown_until_ns: Option<i64>, weight: u32, now_ns: i64) -> Result<(), KernelError>` (`INSERT ... ON CONFLICT(account_id) DO UPDATE`).
  * Add `KernelStore::reset_llm_account(&self, account_id: [u8; 16], now_ns: i64) -> Result<bool, KernelError>` (`UPDATE llm_accounts SET status = 'healthy', reason_code = NULL, consecutive_faults = 0, retry_wall_ms = 0, cooldown_until_ns = NULL, updated_ns = ? WHERE account_id = ?`; return `updated_rows > 0`).
  * Add `KernelStore::reset_worker_quarantine(&self, worker_id: WorkerId, operator_actor: &str, now_ns: i64) -> Result<bool, KernelError>`. It uses the same SQL as `TaskLeaseStore::clear_quarantine` and returns `updated_rows > 0`. Keep `TaskLeaseStore::clear_quarantine` unchanged.
  * Add `KernelStore::get_worker_health(&self, worker_id: WorkerId) -> Result<Option<WorkerHealth>, KernelError>` to read `worker_health` rows before worker spawn.
  * Add `KernelStore::release_holder_grants(&self, holder_id: WorkerId) -> Result<u64, KernelError>` (`UPDATE resource_grants SET state = 'Released' WHERE holder_id = ?1 AND state != 'Released'`).
  * In `srx-store/src/audit_db.rs`, import `srx_kernel::WorkerId` and `crate::{ComputeReceiptRow, RouteDecisionEvent}`. Keep `pub use srx_proto::{ComputeReceiptDto as ComputeReceiptRow, RouteDecisionDto as RouteDecisionEvent};` in `srx-store/src/lib.rs` (one shared `serde` contract; zero duplication).
  * Populate non-LLM `NOT NULL` columns with `class = "llm"`, `target_kind = "engine"`, `leg_id = "primary"`, `platform_os`, and `platform_arch`. Set all other time columns to `0`.
  * Pass `row.ext_jcs` through `srx_kernel::canonicalize_json_str` before insert. Include canonicalized `ext_jcs` in `compute_receipts.row_hash` (unlike `audit_row_jcs` and `append_breaker_event`, which omit it).
  * Add `append_route_decision(&self, actor: &str, event: &RouteDecisionEvent, now_ns: i64) -> Result<u64, KernelError>` (`AuditCategory::PolicyDecision`).
  * Add `append_worker_crash(&self, actor: &str, worker_id: WorkerId, reason: &str, ext_jcs: &str, now_ns: i64) -> Result<u64, KernelError>` (`AuditCategory::WorkerHealth`). Insert directly into `audit_events (..., ext_jcs, ...)` inside `TransactionBehavior::Immediate`. (`audit_row_jcs` and `verify_chain` omit `ext_jcs`.)
  * Add `append_compute_receipt(&self, row: &ComputeReceiptRow) -> Result<u64, KernelError>`. Run `INSERT OR IGNORE` and select `seq` by `(idempotency_key, leg_id)` on duplicate (return `KernelError::Storage` if a duplicate `receipt_id` yields zero rows). Write `ttft_ms`, `prefill_ms`, `decode_ms`, `decode_tok_per_s`, `kv_cache_bytes`, `kv_quant`, `slot_id`, and `grammar_mask_ms` in `ext_jcs`.
  * Update `crates/srx-store/tests/store.rs:33` assertion to `assert_eq!(kernel.user_version(), Ok(2));`.

### Phase 1C: Kernel Broker, Config, and `srxd` Daemon Supervision

**Checkpoint:** Run `cargo test -p srx-kernel -p srxd`.

* [crates/srx-kernel/src/broker.rs](../crates/srx-kernel/src/broker.rs) (`Modify`):
  * Delete the local `PressureLevel` enum and re-export `PressureLevel`, `LeaseState`, and `MemoryPressureSample` from `srx_proto`.
  * Add `pub fn classify_pressure(sample: &MemoryPressureSample) -> PressureLevel`. Return `Critical` if `available_bytes < 1536 MiB` or `psi_some_avg10_bps >= 2500` (25%). Return `Elevated` if `available_bytes < 3072 MiB` or `psi_some_avg10_bps >= 500` (5%). Otherwise, return `Nominal`.
  * Add `pub pid: Option<u32>` and `pub single_gpu_cap: bool` to `ResourceRequest`.
  * Add `pub pid: Option<u32>`, `pub granted_ns: i64`, and `pub state: LeaseState` to `ResourceGrant`.
  * Add `fn list_active_grants(&self, now_ns: i64) -> Result<Vec<ResourceGrant>, KernelError>` to `ResourceLeaseBroker`.
* [crates/srx-kernel/src/config.rs](../crates/srx-kernel/src/config.rs) (`Modify`):
  * Keep `ConfigResolver::resolve()` unchanged.
  * Add `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct LlmConfig { pub schema_version: u32, pub engine: LlmEngineMode, pub standard_profile: StandardProfile, pub weight_cache_quota_gib: u32, pub llama_server_path: Option<String> }` (defaults: `1`, `Interop`, `LocalOnly`, `16`, `None`).
  * Add private `PartialLlmConfig` (no `deny_unknown_fields`, all `Option<...>`) for partial layer merges with dotted keys.
  * Default `schema_version` to `1` if absent in a partial layer.
  * Add default trait method `resolve_llm(&self, org_mdm_jcs: Option<&str>, cli_jcs: Option<&str>, trusted_repo_head_jcs: Option<&str>, user_global_jcs: Option<&str>, repo_trusted: bool) -> Result<LlmConfig, KernelError>`.
  * Return `KernelError::ConfigWeakenDenied("unsupported schema_version".into())` when `schema_version != 1`.
  * Under `repo_tighten_only == true`, deny `local_only -> hybrid` or larger `weight_cache_quota_gib`. Also deny `engine.is_some()` or `llama_server_path.is_some()` (as in `apply_layer` at `config.rs:132-137`).
  * Add `pub fn toml_to_jcs(raw_toml: &str) -> Result<String, KernelError>` to flatten nested `[llm]` TOML keys to dotted JSON keys (`llm.engine`, `llm.standard_profile`, `llm.weight_cache_quota_gib`, `llm.llama_server_path`, `schema_version`).
  * Add `pub fn set_llm_engine_in_toml(raw_toml: &str, engine: LlmEngineMode) -> Result<String, KernelError>` with the current `toml_edit` dependency in `srx-kernel` (re-exported through `pub use config::*;` at `crates/srx-kernel/src/lib.rs:57`).
* [crates/srxd/Cargo.toml](../crates/srxd/Cargo.toml) (`Modify`):
  * Add `"io-util"` to `tokio` features.
* `crates/srxd/src/sup.rs` (`Create`):
  * Define `WORKER_ID_LLM_LOCAL`, `WORKER_ID_LLAMA_SERVER`, and `WORKER_ID_LLM_SERVE` from `srx_proto::WORKER_ID_*_BYTES` with `WorkerId(uuid::Uuid::from_bytes(...))`.
  * Define `pub struct OutboundFrame { pub flags: FrameFlags, pub env: RpcEnvelope }`.
  * Define `SupCmd`: `SetLlmServeWriter { tx: mpsc::Sender<OutboundFrame> }`, `ClearLlmServeWriter`, `RelayWorkerFrame { flags: FrameFlags, env: RpcEnvelope }`, `SpawnLlmServe { reply: oneshot::Sender<Result<u32, String>> }`, `SpawnLlama { model_path: String, reply: oneshot::Sender<Result<SpawnLlamaResp, String>> }`, `SpawnLlmLocal { model_path: String, reply: oneshot::Sender<Result<(), (String, String)>> }`, `StopWorker { worker_id: WorkerId, grace_ms: u64, reply: oneshot::Sender<bool> }`, `BuildState { active: bool, reply: oneshot::Sender<u64> }`, `VerifyPortBinary { port: u16, reply: oneshot::Sender<Option<String>> }`, and `Shutdown`.
  * Hold each active `ChildProcessHandle` in `sup.rs` (keyed by `WorkerId`). Reap and remove exited handles on natural exit or crash.
  * For Phase 2 `srx-llm-local`, own its synchronous `std::process` pipes inside `sup.rs`. Spawn OS threads (`std::thread::spawn`) for `ChildStdin`, `ChildStdout`, and `ChildStderr`. The `stdout` thread uses `blocking_send`; Tokio tasks use `.await`. Forward inbound `RelayWorkerFrame` (`0x031F`, `0x0320`, `0x0321`, `0x0323`) to the writer thread. If no active `srx-llm-local` writer exists, reply `FrameFlags::ERROR` (`code: "worker_not_running"`) with `EXT_TAG_REQ_ID`.
  * Relay `0x031F..=0x0323` replies and `0x0322` pushes as `OutboundFrame` values to `srx-llm serve` (`mpsc::Sender<OutboundFrame>`). Maintain an independent `0`-based pipe `seq_id` and `StreamSeqTracker` per `srx-llm-local` spawn (never copy `hdr.seq_id` across the relay). Preserve `EXT_TAG_REQ_ID` verbatim. `srxd` keeps zero dependency on `srx-llm`.
  * Track `active_pipe_reqs: HashMap<u64, u16>` (`id -> kind`) in `sup.rs` for in-flight `0x031F..=0x0321` and `0x0323` IDs. Remove an ID on normal reply (`0x0320`, `0x0321`, `0x0323`), terminal `StreamChunk.done == true` (`0x031F`), or `ERROR`. On `srx-llm-local` exit or `stdout` EOF, send `FrameFlags::ERROR` (`code: "worker_crashed"`) for each saved `kind` and ID. Call `KernelStore::release_holder_grants` for that `WorkerId`. Then clear the map.
  * Check `KernelStore::get_worker_health(WORKER_ID_LLM_LOCAL)` on `SpawnLlmLocal`. If the row shows `WorkerState::Quarantined` (5 crashes in 60 s) or `WorkerState::Evicted`, reply `Err(("worker_quarantined".into(), message))`. If it shows `WorkerState::Backoff` and `now_ns < next_eligible_ns`, reply `Err(("worker_backoff".into(), message))`. `srxd` relays that `ErrorPayload` so `srx-llm serve` falls back to `CMD_SUP_SPAWN_LLAMA`.
  * Expose `SupHandle { tx: mpsc::Sender<SupCmd> }` (bounded `64`). Start only the supervisor thread inside `DaemonRuntime::open` (dedicated Tokio runtime, single-thread). Do not spawn `srx-llm serve` during `DaemonRuntime::open` (keep `srxd/tests/daemon.rs` cold start `< 500 ms`).
  * `srxd/src/main.rs` owns coalesced `SpawnLlmServe` waiters (`Vec<oneshot::Sender<Result<(), String>>>`) and shares `llm_serve_spawn: Arc<(AtomicU32, AtomicBool, tokio::sync::Notify)>` (`pid`, `spawn_in_progress`, wake) with `sup.rs`. `sup.rs` sets `spawn_in_progress = true` before `spawn()`, stores `pid` (`Ordering::Release`), clears `spawn_in_progress` (`Ordering::Release`), and calls `notify_waiters()` before its `oneshot` reply. On `spawn()` `Err(_)`, store `0` into `pid`, clear `spawn_in_progress` (`Ordering::Release`), and call `notify_waiters()`. Trigger `SupCmd::SpawnLlmServe` on `0x0317`, `0x0319`, `0x031A`, and `0x031D` if unregistered (never on `0x0328`). Wait up to `5 s` for `CMD_LLM_REGISTER`. On timeout, stop `WORKER_ID_LLM_SERVE`, store `0` into `pid`, and return `ErrorPayload { code: "llm_unavailable", message }`.
  * When `srx-llm serve` fails to spawn or times out on registration:
    * `0x0318` returns offline `LlmStatusResponse` (`mode` from `DaemonRuntime.llm_config`, `local_infer: false`, `active_engine: None`, `resident_model_sha256: None`, `pressure_level: current_pressure`, `active_grants` from `kernel_db.list_active_grants(now_ns)` or `0` on error).
    * `0x031D` returns `discovered_engines: []` and `cas_model_count: 0`.
    * `0x0328` returns `{ cancelled: false }`.
    * `0x031B` still resets SQLite state.
  * Create disjoint sibling directories (mode `0700`): `state_dir/run/scratch/`, `state_dir/run/sock/`, `state_dir/run/keys/`, and `state_dir/run/metal-cache/`. Never mount parent `state_dir/run/` directly.
  * On `Shutdown` or `StopWorker`, run `srx_sandbox::terminate_process_group(&mut child, Duration::from_millis(grace_ms))` on a dedicated OS thread. Call `KernelStore::release_holder_grants` for each stopped `WorkerId`. Delete `state_dir/run/keys/llama.key` if present. Rely on the bounded reap loop (`5 s`) from Phase 1B (`process.rs:170`).
  * Populate `JailPlan::clean_env` through `scrub_child_env` (never pass `DYLD_LIBRARY_PATH` or `LD_LIBRARY_PATH`, which `env.rs` always strips):
    * For `srx-llm serve`: `PATH`, `HOME`, `TMPDIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `LOCALAPPDATA`, and `LANG`.
    * For `llama-server` and `srx-llm-local`: `PATH`, `TMPDIR = state_dir/run/scratch/`, `HOME = state_dir/run/scratch/`, and `LANG`. Co-located dynamic libraries require `@rpath`/`@executable_path`/`$ORIGIN` RPATH or static linkage.
  * Spawn `srx-llm serve --worker-sock <worker_sock> --weight-cache-quota-gib <n> --engine <interop|local-infer> --standard-profile <local-only|hybrid> --egress-tier <airgap-local|lan-vpn-mesh|internet-relay>` (sibling of `current_exe()` or `PATH`). Track its handle under `WORKER_ID_LLM_SERVE` and return its PID on `SpawnLlmServe.reply`. On `SpawnLlmLocal`, locate `srx-llm-local` as a sibling of `current_exe()` or on `PATH`.
  * On Linux, locate sibling `srx-jail` binary (else `PATH`). Launch `srx-jail` through `srx_sandbox::spawn_confined_process` (`stdio_piped = true`, `use_seatbelt_if_available = false`). Drain `stderr` until EOF on a dedicated OS thread. For `llama-server`, also drop `stdin` and drain `stdout` until EOF on a dedicated OS thread.
    * Pass `--worktree state_dir/run/scratch/` and `--strict-airgap`.
    * Add `--read-only-mount` for `<model_dir>` (parent of `model_path`) and the worker executable directory. Mount a separate directory for co-located libraries too.
    * For `llama-server` in UDS mode, pass `--allow-unix-socket-dir state_dir/run/sock/` and `--restrict-socket-umask`. In loopback fallback mode, pass `--allow-loopback-bind` and `--read-only-mount state_dir/run/keys/`.
  * On macOS, launch with `srx_sandbox::spawn_confined_process`:
    * Set `worktree_root = state_dir/run/scratch/`, `deny_network = true`, and `use_seatbelt_if_available = true`.
    * Set `allow_metal = true`, `metal_cache_dir = Some(state_dir/run/metal-cache)`, and `stdio_piped = true`.
    * Add `<model_dir>` and the canonical directory of the worker executable (plus a directory for co-located libraries if separate) to `read_only_mounts`.
    * For `llama-server`, mount `state_dir/run/keys/` read-only for `llama.key` fallback. Set `allow_unix_socket_dir = Some(state_dir/run/sock/)` or `allow_loopback_bind = true`.
    * For `srx-llm-local`, keep `allow_unix_socket_dir = None` and `allow_loopback_bind = false`.
    * Drain `stderr` until EOF on a dedicated OS thread (`std::thread::spawn`) for both workers. For `llama-server`, also drop `stdin` and drain `stdout` until EOF on a dedicated OS thread.
  * Record crashes through persistent `TaskLeaseStore::record_worker_crash` (wraps `srx_kernel::apply_worker_crash`, 5 crashes in 60 s) for the deterministic `WorkerId`.
  * Find `llama-server` from `LlmConfig.llama_server_path` or `PATH`. Check the 4-byte `b"GGUF"` magic and `.gguf` suffix before fallback.
  * Run `llama-server --help`. If it lists `--socket`, pass `--model <model_path> --socket <uds_path>` inside `state_dir/run/sock/` (`0700`). Otherwise, if `--help` lists `"unix socket"` or `".sock"` under `--host`, pass `--model <model_path> --host <uds_path>`. In both UDS branches, unlink any stale `<uds_path>` (ignore `NotFound`) and set `restrict_socket_umask = true`. Wait up to `15 s` for the socket file (poll `try_wait()` to exit immediately).
  * Otherwise, remove any stale `state_dir/run/keys/llama.key`. Generate 16 random bytes from `/dev/urandom` on Unix (fail closed on Windows until a CSPRNG lands). Write 32 hex characters with `OpenOptionsExt::mode(0o600)`. Pass `--model <model_path> --host 127.0.0.1 --port 0 --api-key-file <key_path>`. Redact `SpawnLlamaResp.api_key` from logs and `Debug`. Wait up to `15 s` for piped `stderr` `"listening on http://127.0.0.1:<port>"` (poll `try_wait()` to exit immediately).
  * Probe `llama-server --help` and pass `--lookup`, `--slots`, and `--cache-type-k q4_0` only when `--help` lists them.
  * Implement `VerifyPortBinary` with `srx_sys::listener_pid_for_port` + `exe_path_for_pid` (Linux) or `srx_sandbox::listener_pid_for_port` + `proc_pidpath` (macOS).
  * Expose `pub fn check_escalation_payload(payload: &str) -> Result<(), usize>` (`LinearSecretMatcher`, returns `Err(match_count)` on match).
  * Expose `ApprovalLedger` (`insert_session`, `check_turn_files`) for `ApprovalSession { allowed_file_paths: Vec<String>, max_turns: Option<u32>, expires_ns: i64 }` (default TTL `900 s`; restarts clear it). Sharbh defers interactive RPCs for UI escalation to the UI phase; `T-INF-06` tests `check_escalation_payload` directly.
  * Track a reference count and `host_total_bytes: Option<u64>` for `CMD_BUILD_STATE`.
    * Never overwrite `host_budget_bytes = 0` when `host_total_bytes` is `None`.
    * On `<= 16 GiB` hosts, set `4_831_838_208` (`4.5 GiB`) when count `> 0` and `6_979_321_856` (`6.5 GiB`) when idle. On `> 16 GiB` hosts, keep `total_bytes.saturating_sub(8_589_934_592)` (`8 GiB`) for both states. Decrement reference count on `Idle` with `saturating_sub(1)`.
    * Reduce the poll interval from `500 ms` to `50 ms` while count `> 0`.
    * On each poll tick, sample OS pressure and call `KernelStore::update_pressure`. On `Elevated`, set `advisory_reclaim = true` only on transition into `Elevated` (with `>= 5 s` cooldown). Push unsolicited `0x0313` (`FrameFlags::empty()`) whenever `revoke` is non-empty or `advisory_reclaim` is true. On `Critical`, push `0x0313` with revoked `worker_ids` (`advisory_reclaim: false`).
    * Reset the `300 s` safety timer on each `Active` event. When it expires, restore `500 ms`, reset reference count to `0`, and restore the idle budget.
* [crates/srxd/src/lib.rs](../crates/srxd/src/lib.rs) (`Modify`) and [crates/srxd/src/main.rs](../crates/srxd/src/main.rs) (`Modify`):
  * Update doc comment on line 4 of `crates/srxd/src/lib.rs` from decimal `< 50 MB` to binary `< 50 MiB`.
  * Declare `pub mod sup;` in `crates/srxd/src/lib.rs` so `crates/srxd/tests/llm_sup_dst.rs` accesses `check_escalation_payload`, `ApprovalLedger`, `SupCmd`, `SupHandle`, `WORKER_ID_LLM_LOCAL`, and `WORKER_ID_LLAMA_SERVER`.
  * Add `.filter(|v| !v.is_empty())` on `XDG_STATE_HOME` and `HOME` in `default_state_dir()` (`srxd/src/main.rs:59-67`) to match `crates/srx/src/main.rs:1313-1321`.
  * Wrap `kernel_db` and `audit_db` inside `DaemonRuntime` in `Arc<Mutex<...>>` so `sup.rs` shares them.
  * In Phase 1, load only user global config from `$XDG_CONFIG_HOME/srx/config.toml` (fallback: `$HOME/.config/srx/config.toml`; filter empty values on both). Do not read `.srx/config.toml` until repo-trust verification exists. Map `NotFound` to `None`. Fail closed with `DaemonError::Config` on malformed TOML. Pass `repo_trusted = false` and `trusted_repo_head_jcs = None` to `resolve_llm` (matches `srxd/src/lib.rs:155`). Keep tighten-only `.srx/config.toml` tests in `T-INF-20`.
  * Add `worker_sock: PathBuf` (`state_dir/worker.sock`, mode `0600`, `SocketPlane::Worker`) alongside `client.sock` and `admin.sock`.
  * In `DaemonRuntime::open`, compute `total_bytes` (`srx_sys::total_memory_bytes` on Linux, `srx_sandbox::total_memory_bytes` on macOS, `Err` on other OSes). Leave `host_budget_bytes` at `0` (fail-closed) if `total_memory_bytes()` returns `Err(_)`. Otherwise, call `kernel_db.set_host_budget_bytes(if total_bytes <= 16 GiB { 6_979_321_856 } else { total_bytes.saturating_sub(8_589_934_592) })` (`8 GiB`). Active builds under `CMD_BUILD_STATE` lower the `<= 16 GiB` budget to `4_831_838_208`.
  * Store `SupHandle` and `llm_config: Mutex<LlmConfig>` inside `DaemonRuntime`. On `CMD_LEASE_REQUEST`, convert `ResourceRequestDto.priority` (`1..=3`) to `ResourcePriority` (else `ErrorPayload { code: "bad_request" }`). Set `single_gpu_cap` server-side from host RAM (`total_bytes.is_none_or(|b| b <= 16 GiB) => true`).
  * Decode `EXT_TAG_TRACE_CTX` (`0x0001`) from `RpcEnvelope.ext_bytes`. Copy `(TraceId, SpanId)` into `RouteDecisionDto` (when zeroed) and into `ext_jcs` for `WorkerHealth` and `ComputeReceipt` (if empty).
  * On `CMD_AUDIT_ENVELOPE` (`0x0315`, one event per RPC in `DaemonRuntime::handle_rpc`), deserialize `payload_json` by `category`:
    * `PolicyDecision` -> `RouteDecisionDto` -> `AuditStore::append_route_decision`
    * `WorkerHealth` -> `WorkerHealthDto` -> `AuditStore::append_worker_crash` (pass canonicalized `ext_jcs`)
    * `ComputeReceipt` -> `ComputeReceiptDto` -> `AuditStore::append_compute_receipt` (canonicalize `ext_jcs` with `srx_kernel::canonicalize_json_str`)
  * On `CMD_LLM_RESET_QUARANTINE`, return `ErrorPayload { code: "bad_request" }` if both fields are `None`.
  * Reset `worker_id` with `KernelStore::reset_worker_quarantine` and `account_id` with `KernelStore::reset_llm_account`.
  * Forward `0x031B` when `account_id.is_some()` and a live `srx-llm serve` registration exists. Await its `{ reset: bool }` reply and OR it into `account_reset`.
  * Return `{ reset: worker_reset || account_reset }`.
  * On `CMD_LLM_ROLLBACK`, stop active `srx-llm serve` (`WORKER_ID_LLM_SERVE`), `llama-server`, and `srx-llm-local` workers first so the next request uses the new `--engine`. Call `KernelStore::release_holder_grants` for each stopped worker. Update `DaemonRuntime.llm_config`. Read `$XDG_CONFIG_HOME/srx/config.toml` (treat `NotFound` as `""`; fallback: `$HOME/.config/srx/config.toml`; filter empty values on both). Call `srx_kernel::set_llm_engine_in_toml`. Call `create_dir_all` on parent. Write atomically (temp file, `fsync`, rename).
  * In `srxd/src/main.rs` (`#[cfg(unix)]`), remove stale `.sock` files after `srxd` acquires `srxd.lock`. Bind `client.sock`, `worker.sock`, and `admin.sock` with mode `0600`. Assign each connection a monotonic `conn_id: u64`.
  * Enforce the `SocketPlane` ACL table below on every command in `0x0310..=0x0328`.
  * Perform the 3-step handshake with `srx_proto::encode_handshake_msg` / `decode_handshake_msg` (no `postcard` dependency in `srxd`):
    1. Client sends `ClientHello` (`auth: HandshakeAuth::OsPeerCredOnly`, `plane == target_plane`).
    2. Check `hello.plane == listener_plane` and `stream.peer_cred()?.uid() == srx_sandbox::current_euid()?`. Then call `DaemonRuntime::handshake(&hello)`. On success, reply `ServerHandshakeReply::Ok(ServerHello)`. On error, reply `ServerHandshakeReply::Reject(Reject)` (`code = 403` for plane/UID mismatch, `400` otherwise) and close.
    3. Client sends `Ready { negotiated, reconnect_mac: None }`. Server reads `decode_handshake_msg::<Ready>` and checks `ready.negotiated == server_hello.negotiated`. Both sides then enter `RpcEnvelope` frames (`serde_json` bodies for `0x0310..=0x0328`).
  * Reuse `encode_handshake_msg` / `decode_handshake_msg` and `ServerHandshakeReply` in `srx-llm/src/client.rs`, `srx-agent/src/ipc.rs`, and `srx/src/main.rs`.
  * Run sync DB and config commands (`0x0310..=0x0315`) inside `DaemonRuntime::handle_rpc`.
  * Handle `CMD_LLM_REGISTER` (`0x031E`) in `srxd/src/main.rs` async loop. Loop with `let notified = notify.notified(); tokio::pin!(notified); notified.as_mut().enable();`. Re-check `if !spawn_in_progress.load(Ordering::Acquire) { break; }` before `notified.await`. Then read `expected = pid.load(Ordering::Acquire)` and fail when `expected == 0`. Verify `stream.peer_cred()?.pid().and_then(|p| u32::try_from(p).ok()) == Some(expected)` (ignore body `pid`). Reject duplicates while live. Record `llm_serve_conn_id = Some(conn_id)`. Send `SupCmd::SetLlmServeWriter { tx }` to `sup.rs`. Store `tx`. Wake coalesced waiters.
  * On `SocketPlane::Worker` (leave `Admin` allowed), restrict `0x0310`, `0x0311`, `0x0313`, `0x0314`, and `0x0315` to `conn_id == llm_serve_conn_id` (`unauthorized_plane`). Restrict `0x031F..=0x0327` to `conn_id == llm_serve_conn_id` with no `Admin` exception. Reject any inbound `0x0322` frame on `worker.sock` with `bad_request` (push only). On disconnect of `llm_serve_conn_id`, clear `llm_serve_conn_id`. Store `0` into `llm_serve_spawn.0`. Call `release_holder_grants` for active LLM workers. Send `SupCmd::ClearLlmServeWriter`.
  * Spawn a task (`tokio::spawn`) per inbound request in `srxd/src/main.rs` so `SupHandle` awaits never stall the reader loop. Run `CMD_BUILD_STATE` (`0x0316`), `CMD_LLM_ROLLBACK` (`0x031C`), supervisor (`0x0324..=0x0327`), relay, and stream commands (`0x0317..=0x031B`, `0x031D`, `0x031F..=0x0323`, `0x0328`) in `srxd/src/main.rs`. Relay `0x031F`, `0x0320`, `0x0321`, and `0x0323` with `SupCmd::RelayWorkerFrame`. On `0x031C`, `.await` `SupCmd::StopWorker` for all active LLM workers. Then update `llm_config` and write `config.toml`.
  * Use `.await` on `SupHandle` and the writer channel (`mpsc::Sender<OutboundFrame>`) of `srx-llm serve`. Never call `blocking_send` / `blocking_recv` on the `current_thread` Tokio runtime.
  * Compute `current_pressure: Option<PressureLevel>`:
    * Linux: `Some(...)` from `SystemMemoryProbe::sample()`.
    * macOS: `Some(...)` from `srx_sandbox::{total_memory_bytes, available_memory_bytes}` (`psi_some_avg10_bps = 0`, `cgroup_current_bytes = None`).
    * Other OSes: `None`. Skip pressure updates on `None`.
  * Assign a daemon-unique monotonic `relay_id: u64` for `EXT_TAG_REQ_ID` on each forwarded call. On `0x0317`, check `(req.egress_tier as u8) > (self.axes.egress as u8)` and fail closed with `ErrorPayload { code: "airgap_blocked" }`. Also require `EXT_TAG_REQ_ID` to equal `LlmInferRequest.req_id` (else `bad_request`). Exempt `0x031F..=0x0323` and pass `EXT_TAG_REQ_ID` verbatim between `srx-llm serve` and `sup.rs`.
  * Keep a forward map from `relay_id` to `(caller_tx, conn_id, orig_req_id, kind, pending_reply)` with `orig_req_id: Option<u64>`. `PendingReply::ResetQuarantine { db_reset: bool }` holds `0x031B` state so replies return `db_reset || reply.reset`.
  * Keep a reverse map from `(conn_id, orig_req_id)` to `relay_id` for `CMD_LLM_INFER` streams only. Reject duplicate in-flight keys with `bad_request`.
  * Rewrite both `EXT_TAG_REQ_ID` and `LlmInferRequest.req_id` to `relay_id` on forward. On reply, echo `EXT_TAG_REQ_ID` only if `orig_req_id` is `Some(id)`. Rewrite `LlmInferChunk.req_id` back to `id` on stream chunks.
  * On `CMD_LLM_CANCEL`, query `reverse_map` with `(conn_id, cancel_body.req_id)`. Return `{ cancelled: false }` if absent or if `srx-llm serve` is unregistered. Otherwise, rewrite the JSON body `req_id` to `stream_relay_id` and mint a fresh `cancel_relay_id` for `EXT_TAG_REQ_ID`. Echo the `EXT_TAG_REQ_ID` of the cancel frame on reply.
  * Each writer task owns its `seq_id` (monotonic per `StreamSeqTracker`). Only `SocketPlane::Worker` writers call `encode_worker_frame`. `Client` and `Admin` writers call `encode_frame(conn_plane, flags, seq_id, &env, false)`.
  * Evict both maps on single-shot reply, `LlmInferChunk.chunk.done == true`, `FrameFlags::ERROR`, or peer disconnect. On `srx-llm serve` disconnect, send `ErrorPayload` to waiters. On caller disconnect mid-stream, mint a fresh `cancel_relay_id` and send synthetic `CMD_LLM_CANCEL` to `srx-llm serve`. Do not insert it into `forward_map`. Ignore unmatched frames for evicted `relay_id`s across `0x0317..=0x031B`, `0x031D`, and `0x0328`.
  * Forward `0x0317`, `0x0319`, `0x031A`, and `0x0328` to `srx-llm serve` on `worker.sock`. Forward `0x0318` and `0x031D` when registered, and `0x031B` when `account_id.is_some()` and registered.
  * On `CMD_LLM_STATUS` (`0x0318`), intercept the `srx-llm serve` reply (pass `FrameFlags::ERROR` through unchanged). Overwrite `pressure_level: current_pressure` and `active_grants`. Re-serialize and reply.
  * On `CMD_LLM_DOCTOR_LOCAL` (`0x031D`), compute `total_mib` and `available_mib` inside `srxd` (`0` on probe failure). Intercept the `srx-llm serve` reply (pass `FrameFlags::ERROR` through unchanged). Overwrite those two fields. Re-serialize and reply.
  * Send each streamed `LlmInferChunk` frame with the next outbound `FrameHeader.seq_id` that the writer task assigns. Copy `EXT_TAG_REQ_ID` and keep `LlmInferChunk.req_id == orig_req_id`.
  * Encode errors on `FrameFlags::ERROR` frames as `ErrorPayload { code, message }` and copy `EXT_TAG_REQ_ID`.
  * Send `SupCmd::Shutdown` from `srxd/src/main.rs` when `handle_rpc` returns `should_shutdown = true` (`CMD_SHUTDOWN`, `0x0016`) or when `ctrl_c()` completes.
  * Register RPC handlers for `0x0310..=0x0328` (all structs use `#[serde(deny_unknown_fields)]` and `serde_json` bodies):

| RPC Kind | ID | `SocketPlane` ACL | Request Body | Response Body |
| :--- | :--- | :--- | :--- | :--- |
| `CMD_LEASE_REQUEST` | `0x0310` | `Worker` (`srx-llm` only), `Admin` | `ResourceRequestDto` | `Option<ResourceGrantDto>` |
| `CMD_LEASE_RELEASE` | `0x0311` | `Worker` (`srx-llm` only), `Admin` | `{ grant_id: [u8; 16] }` | `{ released: bool }` |
| `CMD_LEASE_STATUS` | `0x0312` | `Client`, `Worker`, `Admin` | `{}` | `{ grants: Vec<ResourceGrantDto>, pressure: Option<PressureLevel> }` |
| `CMD_PRESSURE_UPDATE` | `0x0313` | `Worker` (`srx-llm` only), `Admin` (or unsolicited `srxd` push) | `MemoryPressureSample` (push: `{ level: PressureLevel, revoke: Vec<[u8; 16]>, advisory_reclaim: bool }`) | `{ level: PressureLevel, revoke: Vec<[u8; 16]> }` (`worker_ids`; none on push) |
| `CMD_LLM_POOL_SYNC` | `0x0314` | `Worker` (`srx-llm` only), `Admin` | `{ account_id: [u8; 16], provider: String, handle_label: String, auth_kind: String, status: String, reason_code: Option<String>, consecutive_faults: u8, retry_wall_ms: u64, cooldown_until_ns: Option<i64>, weight: u32 }` (`auth_kind` in `static_api_key\|oauth`; `status` in `healthy\|cooldown\|auth_expired\|quarantined`) | `{ ok: bool }` |
| `CMD_AUDIT_ENVELOPE` | `0x0315` | `Worker` (`srx-llm` only), `Admin` | `{ category: String, payload_json: String }` (`category` in `PolicyDecision\|WorkerHealth\|ComputeReceipt`; `srxd` sets `actor = "srx-llm"` and runs `canonicalize_json_str`) | `{ seq: u64 }` |
| `CMD_BUILD_STATE` | `0x0316` | `Client`, `Worker`, `Admin` | `{ state: String }` (`"Active"` / `"Idle"`) | `{ poll_interval_ms: u64 }` |
| `CMD_LLM_INFER` | `0x0317` | `Worker` | `LlmInferRequest` | Stream of `LlmInferChunk` |
| `CMD_LLM_STATUS` | `0x0318` | `Client`, `Worker`, `Admin` | `{}` | `LlmStatusResponse` |
| `CMD_LLM_ROUTE_EXPLAIN` | `0x0319` | `Client`, `Admin` | `RouteExplainRequest` | `RouteExplainResponse` |
| `CMD_LLM_MODEL_IMPORT` | `0x031A` | `Client`, `Admin` | `ModelImportRequest` | `ModelImportResponse` |
| `CMD_LLM_RESET_QUARANTINE` | `0x031B` | `Admin` | `ResetQuarantineRequest` | `{ reset: bool }` |
| `CMD_LLM_ROLLBACK` | `0x031C` | `Admin` | `RollbackRequest` | `{ active_engine: String }` |
| `CMD_LLM_DOCTOR_LOCAL` | `0x031D` | `Client`, `Admin` | `{}` | `DoctorLocalResponse` |
| `CMD_LLM_REGISTER` | `0x031E` | `Worker` | `{ pid: u32, version: String }` | `{ ok: bool }` |
| `CMD_WORKER_INFER` | `0x031F` | `Worker` (`srx-llm` only, opaque relay) | `WorkerInferReq` | Stream of `StreamChunk` |
| `CMD_WORKER_CANCEL` | `0x0320` | `Worker` (`srx-llm` only, opaque relay) | `{ req_id: u64 }` | `{ ok: bool }` |
| `CMD_WORKER_LEASE_REVOKE` | `0x0321` | `Worker` (`srx-llm` only, opaque relay) | `LeaseRevoke` | `LeaseRevokeAck` |
| `CMD_WORKER_HEADROOM` | `0x0322` | `Worker` (`srx-llm` only, opaque relay) | `HeadroomReport` | None (one-way worker push; `sup.rs` relays it) |
| `CMD_WORKER_LOAD` | `0x0323` | `Worker` (`srx-llm` only, opaque relay) | `{ model_path: String }` | `{ ok: bool }` |
| `CMD_SUP_SPAWN_LLAMA` | `0x0324` | `Worker` (`srx-llm` only) | `{ model_path: String }` | `SpawnLlamaResp` |
| `CMD_SUP_STOP_WORKER` | `0x0325` | `Worker` (`srx-llm` only) | `{ worker_id: [u8; 16], grace_ms: u64 }` | `{ stopped: bool }` |
| `CMD_SUP_VERIFY_PORT` | `0x0326` | `Worker` (`srx-llm` only) | `{ port: u16 }` | `{ exe_path: Option<String> }` |
| `CMD_SUP_SPAWN_LOCAL` | `0x0327` | `Worker` (`srx-llm` only) | `{ model_path: String }` | `{ ok: bool }` (spawns process only; caller sends `0x0323` to load) |
| `CMD_LLM_CANCEL` | `0x0328` | `Worker` | `{ req_id: u64 }` | `{ cancelled: bool }` |

### Phase 1D: `srx-llm`, `srx-agent` IPC Split, and `srx` CLI

**Checkpoint:** Run `cargo check --workspace` and `cargo test -p srx-llm -p srx-agent -p srx`.

* [crates/srx-llm/Cargo.toml](../crates/srx-llm/Cargo.toml) (`Modify`):
  * Limit workspace dependencies to `srx-proto`. Exclude `srx-store`, `rusqlite`, `srx-sys`, `srx-sandbox` (default build), and `tree-sitter`.
  * Add `bytes.workspace = true`, `hyper = { workspace = true, features = ["client", "http1"] }`, `hyper-util = { workspace = true, features = ["client", "client-legacy", "http1", "tokio"] }`, and `http-body-util.workspace = true`.
  * Add `rustix.workspace = true` under `[target.'cfg(unix)'.dependencies]`.
  * Reserve empty `cloud-transport = []` feature gate.
* [crates/srx-llm/src/types.rs](../crates/srx-llm/src/types.rs) (`Modify`) and [crates/srx-llm/src/lib.rs](../crates/srx-llm/src/lib.rs) (`Modify`):
  * Delete local `AccountHandle`, `BlobDigest`, `CacheRetention`, `CacheMissReason`, `ModelIntent`, `LlmUsage`, and `StreamChunk`; re-export them from `srx_proto`.
  * Remove `OS_HEADROOM_MB` and `LoopbackProxyTransport` re-exports from `lib.rs`. Re-export `SPIKE_RESERVE_MIB`.
  * Add `pub declassification_receipt_b64: Option<String>`, `pub upstream_host: Option<String>`, and `pub upstream_scheme: Option<String>` (informational; `srx-proxy` takes `scheme` from `cfg.proxy.allowlist`) to `LlmRequest`.
  * Add `notify: Arc<tokio::sync::Notify>` to `CancelToken` so `cancel()` wakes prefill waits within `<= 50 ms`. Call `notify_waiters()` in `cancel()`.
  * Define `#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)] pub enum RuntimeClass { SupervisedAirgap, DiscoveredBestEffort }`.
  * Define `EngineCapabilities { supports_sse: bool, supports_grammar: bool, supports_lookup: bool, max_ctx_tokens: u32 }`.
  * Define `KvResidencyStats { kv_cache_bytes: u64, kv_quant: String, slot_id: u8 }`.
  * Derive `Serialize, Deserialize` and `#[serde(deny_unknown_fields)]` on `WorkerInferReq { req_id: u64, model_label: String, prompt: String, max_tokens: u32, grammar: GrammarConstraint, intent: ModelIntent }`, `LeaseRevoke { grant_id: [u8; 16], grace_ms: u64 }`, and `LeaseRevokeAck { grant_id: [u8; 16], released: bool }`.
  * Update `LlmTransport::stream()` to `async fn stream(&self, account: &AccountHandle, req: LlmRequest, cancel: CancelToken) -> Result<tokio::sync::mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError>` (capacity `64`).
  * Add default methods `capabilities(&self) -> Result<EngineCapabilities, LlmError>` (default all false / `0`) and `kv_stats(&self) -> Result<Option<KvResidencyStats>, LlmError>` (default `Ok(None)`).
  * Keep `LlmError::InsufficientMemory { required_mb: u32, budget_mb: u32 }` (MiB semantics). Update `#[error(...)]` at `types.rs:170` from `MB` to `MiB`.
  * Add `UnsupportedKvQuant { quant: String }`, `ResidencyHysteresisActive { retry_after_ms: u64 }`, `PromptTooLarge { bytes: usize, cap_bytes: usize }`, and `WeightDigestMismatch { expected: String, actual: String }`.
  * Add `AuthKind { StaticApiKey, OAuth }` and `AccountLeaseGuard { handle: AccountHandle, active_counter: Arc<AtomicU32> }` (`Drop` decrements counter; expose `pub fn handle(&self) -> &AccountHandle` and `pub fn active_count(&self) -> u32`).
  * Update `CredentialPool::select()` to return `Result<AccountLeaseGuard, LlmError>`.
  * Export `pub mod http; pub mod router; pub mod cas; #[cfg(unix)] pub mod client;` in `lib.rs` (declare `pub mod ipc;` in Phase 2). Re-export all new `types.rs` types (`RuntimeClass`, `EngineCapabilities`, `KvResidencyStats`, `WorkerInferReq`, `LeaseRevoke`, `LeaseRevokeAck`, `AuthKind`, `AccountLeaseGuard`) at crate root.
* [crates/srx-llm/src/guard.rs](../crates/srx-llm/src/guard.rs) (`Modify`):
  * Change `DEFAULT_SOFT_UNLOAD_MS` from `5_000` to `2_000`. Update the doc comment on line 145 (`5 s` -> `2 s`).
  * Delete `pub const OS_HEADROOM_MB: u32 = 6_144;` (line 15) and replace it with `pub const SPIKE_RESERVE_MIB: u32 = 2_560;`.
  * Replace `last_transition_ms: Option<u64>` with `last_transition_ns: Option<i64>`.
  * Update `VramLeaseGuard::admit_model(&mut self, req: &ModelResidencyRequest, available_mib: u32, now_ns: i64)` to subtract `SPIKE_RESERVE_MIB` (`2_560 MiB` / `2.5 GiB`) from `available_mib`. Keep `pub host_memory_mb: u32` for `VramLeaseGuard::new` compatibility; `admit_model` uses the passed `available_mib`.
  * Widen `guard.rs:170` to accept `Q8_0` and `Q4_0` (case-insensitive). Return `UnsupportedKvQuant` on other values. Update the doc comment on `admit_model` (`guard.rs:156`).
  * Scale `hysteresis_ms` with `i64::try_from(self.hysteresis_ms).unwrap_or(i64::MAX).saturating_mul(1_000_000)` to compare against `now_ns.saturating_sub(prev).max(0)`. Return `ResidencyHysteresisActive { retry_after_ms: u64::try_from(remaining_ns.div_ceil(1_000_000)).unwrap_or(0) }`.
  * Keep `&self` on `AirgapLlmGate::check_remote_allowed(&self, intent: ModelIntent, class: Option<RuntimeClass>) -> Result<(), LlmError>`.
  * Block remote calls when `intent == ModelIntent::LocalPrivate` under every `EgressTier`. When `self.egress_tier == EgressTier::AirgapLocal`, block every call where `class != Some(RuntimeClass::SupervisedAirgap)`.
* [crates/srx-llm/src/pool.rs](../crates/srx-llm/src/pool.rs) (`Modify`):
  * Define `PoolSyncUpdate { account_id: [u8; 16], provider: String, handle_label: String, auth_kind: AuthKind, status: QuarantineState, reason_code: Option<String>, consecutive_faults: u8, retry_wall_ms: u64, weight: u32 }`. Derive `account_id = sha256(handle.0)[..16]` and `handle_label = handle.0.clone()`. Derive `CMD_LLM_POOL_SYNC.cooldown_until_ns` from `QuarantineState::Cooldown { until_ns, .. }`. Map `QuarantineState` to wire strings: `Active -> "healthy"`, `Cooldown -> "cooldown"`, `AuthExpired -> "auth_expired"`, `Quarantined -> "quarantined"`.
  * Define trait `PoolSyncSink: Send + Sync { fn sync_account(&self, row: PoolSyncUpdate); }` with `pub fn set_sync_sink(&self, sink: Arc<dyn PoolSyncSink>)` (backed by `std::sync::Mutex<Option<Arc<dyn PoolSyncSink>>>`; never held across `.await`).
  * Add `auth_kind: AuthKind` to `AccountSlot` and change `active_requests: u32` to `Arc<AtomicU32>` (update `LeastLoaded` comparison).
  * Add `pub async fn add_account_with_kind(&self, provider: &str, handle: AccountHandle, weight: u32, auth_kind: AuthKind)`. Default `add_account` to `AuthKind::OAuth`.
  * Add `pub async fn reset_account_by_id(&self, account_id: [u8; 16]) -> bool`. Match `sha256(slot.handle.0)[..16] == account_id` and reset state, faults, and retry wall time. Drop the lock. Then call `PoolSyncSink`. Also fire `PoolSyncSink` from `reset_account`, `report_status` (`200..=299` recovery), and `refresh_once()` (`Active` on `Ok`, `Quarantined { reason_code: 401 }` on `Err`).
  * In `select()`, call `active_counter.fetch_add(1, Ordering::SeqCst)` on both the `sticky_pins` hit path and the rotation path. Return `AccountLeaseGuard`.
  * On HTTP `401` for `AuthKind::StaticApiKey`, set `QuarantineState::Quarantined { reason_code: 401 }`. In `refresh_once()` (`pool.rs:317-322`), short-circuit `Quarantined { reason_code: 401 }` with `Err(LlmError::PermissionDenied { status: 401 })` so it never calls `refresher.refresh()`.
  * Drop the `PoolInner` mutex lock. Then call `PoolSyncSink::sync_account` on HTTP `401`, `402`, `403`, `429`, and `529` transitions.
* [crates/srx-llm/src/probe.rs](../crates/srx-llm/src/probe.rs) (`Modify`):
  * Delete `LoopbackProxyTransport`.
  * Keep port `8080` once in `DEFAULT_PROBE_PORTS` (disambiguate `llama-server` and `mlx-lm` over HTTP inside one probe task). Include `Ollama` (`11434`), `lm-studio` (`1234`), and `vllm` (`8000`). Update the doc comments at `probe.rs:38` and `probe.rs:52`.
  * Scan both `127.0.0.1` and `[::1]` (bracketed in `Host` header) within `MAX_PROBE_BUDGET_MS = 150`. Use a bounded `TcpStream` helper (`Connection: close`, `HTTP/1.0` GET or chunked decode, `256 KiB` cap). Deduplicate dual-stack listeners on the same port (`127.0.0.1` wins).
  * Fingerprint each port over HTTP.
  * When `with_targets` uses a non-default port, dispatch by target name substring (such as `"ollama"` for `"mock-ollama"`):
    * `11434`: `GET /api/tags`. Skip entries where `remote_host.is_some()` or name ends with `:cloud` or `:latest-cloud`. Reject the endpoint only if zero local models remain.
    * `8080`: `GET /health` that returns `{ "status": ... }` matches `llama-server`. Otherwise, `GET /v1/models` with `data[].owned_by == "mlx-lm"` matches `mlx-lm`.
    * `1234`: `GET /v1/models` with HTTP `200` and a valid JSON object that has a `data` array matches `lm-studio`.
    * `8000`: `GET /v1/models` with HTTP `200` and a valid JSON object that has a `data` array matches `vllm`.
  * Replace `airgap_local_safe: bool` with `runtime_class: RuntimeClass` (`DiscoveredBestEffort`).
* `crates/srx-llm/src/client.rs` (`Create`, `#[cfg(unix)]`):
  * Implement an `async` UDS client for `srxd` `worker.sock` (`SocketPlane::Worker`) with `encode_handshake_msg` / `decode_handshake_msg` and `ServerHandshakeReply`. Use one monotonic `AtomicU64` for all outbound `EXT_TAG_REQ_ID` values. Assign outbound `seq_id` only inside the writer task. Keep separate waiter maps for `mpsc::Sender` stream channels (`0x031F`, evicted on `done == true` or `ERROR`) and single-shot `oneshot::Sender` replies. Route inbound `FrameFlags::RESPONSE | FrameFlags::ERROR` frames by `EXT_TAG_REQ_ID`. Run `tokio::spawn` per inbound request into the `serve` handler so outbound RPCs never deadlock the reader loop.
  * Send `CMD_LLM_REGISTER`, `CMD_LEASE_*`, `CMD_LLM_POOL_SYNC`, `CMD_AUDIT_ENVELOPE`, `CMD_LLM_STATUS`, `CMD_SUP_*`, and Phase 2 bridged `0x031F..=0x0323` commands.
* `crates/srx-llm/src/http.rs` (`Create`):
  * Define `EngineKind { LlamaServer, Ollama, MlxLm, LmStudio, Vllm, Proxy }` and `HyperLocalClient { base_url: String, #[cfg(unix)] uds_path: Option<PathBuf>, kind: EngineKind, active_model: Option<String>, api_key: Option<String>, slot_id: u8 }` (default `slot_id = 0`).
  * Define `HyperLocalClient::new(base_url: String, kind: EngineKind, uds_path: Option<PathBuf>, active_model: Option<String>, api_key: Option<String>, slot_id: u8) -> Result<Self, LlmError>`. Keep `DEFAULT_HTTP_TIMEOUT_MS = 30_000` and `MAX_HTTP_RESPONSE_BYTES = 16 MiB` (`probe.rs:24-26`). Reject non-loopback `base_url`, `@`, query, fragment, or port `0` (when `uds_path` is `None`) with `LlmError::NonLoopbackRejected`. On Unix, allow `http://localhost` when `uds_path` is `Some`. On non-Unix, reject `uds_path.is_some()` with `TransportFailed`.
  * When `uds_path` is `Some` on Unix, connect with `tokio::net::UnixStream`, `hyper_util::rt::TokioIo`, and `hyper::client::conn::http1::handshake`. When `uds_path` is `None`, connect with `tokio::net::TcpStream` and `TokioIo`.
  * Set `Authorization: Bearer <key>` when `api_key` is `Some`.
  * For `EngineKind::Proxy`, require `req.upstream_host` (else return `LlmError::TransportFailed { detail: "missing upstream_host for proxy".into() }`). Also require `req.declassification_receipt_b64` (else return `LlmError::AirgapBlocked`). Connect to loopback `base_url` with the target path (such as `/v1/chat/completions`). Set HTTP `Host` to `upstream_host`. Attach `X-Srx-Declassification-Receipt`. (Do not attach `X-Srx-Account` in Phase 1.)
  * Reject `c == '\0' || c.is_control()` in `api_key`, `upstream_host`, `declassification_receipt_b64`, `account.0`, and request path (as in `probe.rs:134-142`).
  * Map HTTP status codes (as in `probe.rs:197-208`). Map `402` to `BillingExhausted`, `401`/`403` to `PermissionDenied { status }`, `429`/`529` to `RateLimited { retry_after_ms }` (`Retry-After`), and other non-2xx to `TransportFailed`.
  * Implement `LlmTransport::complete()` (`choices[0].message.content` for OpenAI; `message.content` with `"stream": false` for `Ollama` `/api/chat`). Use `active_model.as_deref().unwrap_or(&req.model_id)` for `"model"`, and return `TransportFailed` on invalid `req.messages_json`.
  * Implement `LlmTransport::stream()` with an SSE parser for OpenAI and an NDJSON parser for `Ollama` `/api/chat`. Include `"stream_options": { "include_usage": true }` for OpenAI requests. Pin `let notified = cancel.notify.notified(); tokio::pin!(notified); notified.as_mut().enable();` before you check `cancel.is_cancelled()`. Then await `notified` in a `biased;` `tokio::select!` with the cancel arm first (`<= 50 ms`).
  * Map `GrammarConstraint` per endpoint:
    * `Ollama`: `JsonObject -> "format": "json"`, `JsonSchema(s) -> "format": <parsed JSON>`, `Ebnf(_) -> Err(LlmError::GrammarRejected)`.
    * `llama-server`: `Ebnf(g) -> "grammar": g`. `JsonObject` and `JsonSchema(s)` use the same `response_format` JSON shape as `mlx-lm` and `vllm` below.
    * `mlx-lm`, `lm-studio`, `vllm`, `Proxy`: `JsonObject -> { "type": "json_object" }`, `JsonSchema(s) -> { "type": "json_schema", "json_schema": { "schema": <parsed JSON> } }`, `Ebnf(_) -> Err(LlmError::GrammarRejected)`.
  * Read native token counts from `prompt_eval_count`/`eval_count` on `Ollama` `/api/chat` (send `options.num_predict`) and `usage` on OpenAI `/v1/chat/completions` (send `max_tokens`).
  * For `Ollama` `soft_unload`, send `POST /api/chat` with `{ "model": active_model, "keep_alive": 0 }` (no-op `Ok(())` when `active_model` is `None`).
  * For `llama-server` `soft_unload`, send `POST /slots/{slot_id}?action=erase` (process `SIGTERM` stays in `srxd::sup`).
  * For `MlxLm`, `LmStudio`, `Vllm`, and `Proxy`, return `Ok(())` from HTTP `soft_unload`.
* `crates/srx-llm/src/router.rs` (`Create`):
  * Define `RouteDecision { Local(RuntimeClass, EngineKind), LanVpn(String), CloudProxy, Hold(String), Deny(String) }`.
  * Define `pub fn select_route(intent: ModelIntent, tier: EgressTier, available_local: Option<(RuntimeClass, EngineKind)>, has_distinct_local: bool, lan_endpoint: Option<&str>, profile: StandardProfile) -> RouteDecision`. Reject `DiscoveredBestEffort` for `ModelIntent::LocalPrivate` under every `EgressTier` and for all intents under `AirgapLocal`.
  * Define `RouterState { active_fg_cancel: Option<CancelToken> }` to cancel or erase the active foreground turn when `EditPredict` arrives.
* `crates/srx-llm/src/cas.rs` (`Create`):
  * Define `WeightSidecar { sha256: String, dev: u64, ino: u64, byte_size: u64, mtime_ns: i64 }`. Store it as `<weights>/<sha256_hex>/sidecar.json` with `serde_json` to avoid a YAML crate.
  * Store weights at `<weights>/<sha256_hex>/model.gguf` under `$XDG_DATA_HOME/srx/weights/` (apply `.filter(|v| !v.is_empty())`; fallback: `~/.local/share/srx/weights/`, `~/Library/Application Support/srx/weights/`, or `%LOCALAPPDATA%\srx\weights\`).
  * Hash with a `64 KiB` SHA-256 buffer first. Reject files without the 4-byte `b"GGUF"` magic or with `0` bytes (`LlmError::TransportFailed`). Skip quota checks on idempotent re-import if both `<sha256_hex>/model.gguf` and `sidecar.json` exist. Otherwise, sum current `model.gguf` sizes under `weights_dir` plus `file_size_bytes` and require `<= u64::from(quota_gib) * 1_073_741_824`. Call `create_dir_all` on `weights_dir` (or check its nearest ancestor) before Unix `rustix::fs::statvfs` (`u64::from(f_bavail).saturating_mul(f_frsize)`). Require `>= file_size_bytes + 2 GiB`; skip on non-Unix. Return `LlmError::InsufficientMemory` on failure.
  * Expose `pub fn import_model(src: &Path, weights_dir: &Path, quota_gib: u32) -> Result<ModelImportResponse, LlmError>`.
  * Write to a temporary file and call `fsync`. Capture `(dev, ino, byte_size, mtime_ns)` with `fstat` from that synced temp file. Write and rename `sidecar.json` (mode `0400`; clear read-only attribute on Windows before retry overwrite) first. Then rename `model.gguf` (mode `0400`) into the `0700` directory. Use `rustix::fs::openat` (`OFlags::NOFOLLOW`) on Unix and `std::fs` on Windows. On non-Unix, store `dev = 0` and `ino = 0`.
  * Expose `pub fn verify_model(model_path: &Path) -> Result<WeightSidecar, LlmError>`. At load time (`< 5 ms`), inspect `std::fs::symlink_metadata` (and `OFlags::NOFOLLOW` on Unix) on both `model.gguf` and `sidecar.json`. Verify `(dev, ino, byte_size, mtime_ns)` against `sidecar.json` (on non-Unix, verify `byte_size` and `mtime_ns`). Return `WeightDigestMismatch` on mismatch or symlink.
  * Export `pub fn estimate_model_mib(file_size_bytes: u64, ctx_tokens: u32) -> u32` as `u32::try_from(file_size_bytes.saturating_mul(5).div_ceil(4).div_ceil(1024 * 1024) + (ctx_tokens.div_ceil(1024) as u64) * 64).unwrap_or(u32::MAX)`. `import_model` uses default `ctx_tokens = 8_192` (`512 MiB` KV, which matches the `8K` initial cap).
* [crates/srx-llm/src/main.rs](../crates/srx-llm/src/main.rs) (`Modify`):
  * Update `probe` display line to print `engine.engine`, `engine.host`, `engine.port`, `engine.latency_ms`, and `engine.runtime_class`.
  * Add `serve --worker-sock <path> --weight-cache-quota-gib <n> --engine <interop|local-infer> --standard-profile <local-only|hybrid> --egress-tier <airgap-local|lan-vpn-mesh|internet-relay>` (`#[cfg(unix)]`; exit `1` on non-Unix). Connect to `srxd` and register with `CMD_LLM_REGISTER`. Run `cas::import_model` inside `tokio::task::spawn_blocking`. Pass a no-op `TokenRefresher` stub for Phase 1 (`Err(LlmError::PermissionDenied { status: 401 })`) to `StickyCredentialPool::new`. Hold `RouterState`, `resident: Option<ResidentWorker>` (`worker_id`, `model_sha256`, `grant_id`, `expires_ns`, `endpoint_or_uds`, `api_key`), `active_cancels: HashMap<u64, CancelToken>` (by `relay_id`), and `active_grants: HashMap<[u8; 16], [u8; 16]>` (`worker_id -> grant_id` from `0x0310` replies). Embed each turn's `trace_id` and `span_id` into `ComputeReceiptDto.ext_jcs` before you buffer it. Buffer `EditPredict` `ComputeReceiptDto` events (`5 s` or `50` events) and send one event per `0x0315` RPC (`category: "ComputeReceipt"`). Dispatch forwarded `0x0317..=0x031B`, `0x031D`, and `0x0328` RPCs. Consume inbound `0x0322` pushes (update headroom state or ignore); do not return `bad_request`.
  * On `0x0328`, call `token.cancel()`. Both the cancel handler and stream task call `active_cancels.remove(&req_id)`. The stream task must call `remove` before it sends `done == true` or a terminal `FrameFlags::ERROR`. Send that terminal frame only if `remove` returns `Some(_)`. Otherwise, the cancel handler owns `FrameFlags::ERROR` (`code: "stream_cancelled"`, on the `0x0317` `EXT_TAG_REQ_ID`). Normal `done == true` emits no `ERROR`. Reply `{ cancelled: removed }`.
  * For `0x0317`, enforce `(req.egress_tier as u8) > (egress_ceiling as u8) => ErrorPayload { code: "airgap_blocked" }`. On `EditPredict`, take and cancel `RouterState.active_fg_cancel` (and erase the `llama-server` foreground slot if active). On foreground intents (`Quick`, `Standard`, `LocalPrivate`, `Verify`), store the turn token in `active_fg_cancel` and clear it on exit. Next, run `select_route` and dispatch all five variants:
    * `Local(DiscoveredBestEffort, _)`: verify port with `0x0326` (`CMD_SUP_VERIFY_PORT`) and call loopback HTTP (no CAS, spawn, or `0x0310`).
    * `Local(SupervisedAirgap, _)`: resolve `model_id` as a 64-hex SHA-256 in `WeightCasStore` (or the sole/newest CAS entry if empty; else `bad_request`). If `resident` matches `(worker_id, model_sha256)` and `now_ns + 30_000_000_000 < resident.expires_ns`, reuse `resident`. Otherwise, if `resident` is `Some`, send `0x0325` and `0x0311`. Then remove `resident.worker_id` from `active_grants` and set `resident = None`. Stop `resident` (`0x0325` + `0x0311`) when its `300 s` idle TTL expires. Call `cas::verify_model` and `cas::estimate_model_mib(sidecar.byte_size, 8_192)`. Send `0x0310` with `ResourceRequestDto { holder_id: WORKER_ID_LLAMA_SERVER_BYTES or WORKER_ID_LLM_LOCAL_BYTES, task_id: None, priority: 2, cpu_rss_bytes: 0, gpu_vram_bytes: u64::from(estimated_mib) * 1_048_576, codec_slots: 0, ttl_ns: 300_000_000_000, parent_grant_id: None, enqueued_ns: now_ns, pid: None, single_gpu_cap: true }` (return `insufficient_memory` if `Ok(None)`). Update `active_grants` before both `0x0324` and `0x0327`. Then send `0x0324` or `0x0327`. On `0x0324`/`0x0327` failure, send `0x0311` and remove the failed `worker_id` from `active_grants`. After `0x0327` succeeds, send `0x0323` (`CMD_WORKER_LOAD`). On `0x0323` failure, send `0x0325` and `0x0311`. Remove the failed `worker_id` from `active_grants` before fallback or error return. On fallback to `llama-server` (after `0x0327` or `0x0323` failure), send a fresh `0x0310` for `WORKER_ID_LLAMA_SERVER_BYTES`. Update `active_grants` and send `0x0324`. Store `resident`. Send `0x0311` and remove `active_grants` on stop.
    * `Hold(_)` / `Deny(_)`: return `ErrorPayload { code: "airgap_blocked" }`.
    * `LanVpn(_)`: return `ErrorPayload { code: "policy_denied" }` until LAN transport lands.
    * `CloudProxy`: spawn a private `srx-proxy`, keep `HyperLocalClient` on loopback, and stream the provider reply.
  * For `0x0319`, pass current discovered or resident local engine, `has_distinct_local` from `active_grants.len() > 1`, and `lan_endpoint: None` to `select_route`.
  * On unsolicited `0x0313` push, handle every `worker_id` in `revoke` for both `Elevated` and `Critical`. For `llama-server`, run `soft_unload` best-effort (`<= 2 s`). Then always send `0x0325` before `0x0311`. For `srx-llm-local`, send `0x0321` with the real `grant_id` from `active_grants`. Escalate to `0x0325` on timeout or `released: false`. Then send `0x0311`. Remove `worker_id` from `active_grants`. Clear `resident = None` if `resident` matches `worker_id`.
  * When `advisory_reclaim == true` and `srx_proto::WORKER_ID_LLM_LOCAL_BYTES` holds a grant not in `revoke`, erase idle KV slots. Then send advisory `0x0321` (`grant_id: [0u8; 16]`, `grace_ms: 0`). For `llama-server` only, skip slot erase during an active foreground turn (never send `0x0321` to `llama-server`).
  * Map `LlmInferRequest` to `LlmRequest`:
    * Wrap `prompt` into `[{"role":"user","content":prompt}]`.
    * Map `grammar_json` to `GrammarConstraint::None` or `JsonSchema(s)`.
    * Generate a 16-byte `boot_nonce` at `serve` startup (`SystemTime::now()` nanos + `std::process::id()`). Derive `idempotency_key` from `SHA-256(boot_nonce || session || req_id.to_le_bytes())[..16]` (keep `relay_id` for RPC correlation only).
    * Derive `prefix_hash` from `BlobDigest(ContentDigest::compute(prompt.as_bytes()))`.
    * Forward `cache_retention`, `upstream_host`, `upstream_scheme`, and `declassification_receipt_b64`.
  * Return `pressure_level: None, active_grants: 0` on `0x0318` and `total_mib: 0, available_mib: 0` on `0x031D` so `srxd` fills daemon-owned fields. Call `StickyCredentialPool::reset_account_by_id` on `0x031B`.
  * Keep plain output from `srx-llm status`. Add `status --json` (optional `--worker-sock <path>`, default `state_dir/worker.sock` with `.filter(|v| !v.is_empty())`) to query `CMD_LLM_STATUS` on Unix. On non-Unix or when `srxd` is absent, return offline JSON `{ mode, local_infer, active_engine: null, resident_model_sha256: null, pressure_level: null, active_grants: 0 }`.
* [crates/srx-agent/Cargo.toml](../crates/srx-agent/Cargo.toml) (`Modify`):
  * Remove `srx-llm` dependency. Add `schemars.workspace = true`. Add `tokio` features `"net"` and `"io-util"`.
* [crates/srx-agent/src/types.rs](../crates/srx-agent/src/types.rs) (`Modify`) and [crates/srx-agent/src/lib.rs](../crates/srx-agent/src/lib.rs) (`Modify`):
  * Replace `srx_llm` import with `pub use srx_proto::{AccountHandle, BlobDigest, CacheRetention, ModelIntent};` and add `AgentError::TransportFailed { detail: String }`.
  * Export `pub mod contract; #[cfg(unix)] pub mod ipc;` and re-export `ModelIntent` in `lib.rs`.
* `crates/srx-agent/src/contract.rs` (`Create`), `crates/srx-agent/src/ipc.rs` (`Create`), and [crates/srx-agent/src/runtime.rs](../crates/srx-agent/src/runtime.rs) (`Modify`):
  * In `contract.rs`, define `ContractError { MissingDelimiter, DuplicateDelimiter, InvalidJson(String) }`.
  * Define `pub trait SrxContract: DeserializeOwned + JsonSchema { fn json_schema_str() -> String; }` and its blanket implementation (use `.unwrap_or_else(|_| "{}".to_owned())`, no `.unwrap()` or `.expect()`).
  * Add `pub const TOOL_ENVELOPE_DELIM: &str = "<<<SRX_TOOL_JSON>>>";` and `pub fn split_tool_envelope(raw: &str) -> Result<(&str, &str), ContractError>` to reject absent or duplicate delimiters.
  * In `ipc.rs` (`#[cfg(unix)]`), resolve `worker.sock` with the same `.filter(|v| !v.is_empty())` `state_dir` rule as `srxd`.
  * Expose `pub async fn connect(sock_path: PathBuf) -> Result<Self, AgentError>` and `pub async fn infer_stream(&self, req: LlmInferRequest, trace_ctx: Option<(TraceId, SpanId)>) -> Result<tokio::sync::mpsc::Receiver<Result<LlmInferChunk, AgentError>>, AgentError>` on `AgentIpcClient` with `tokio::net::UnixStream` and `FrameFlags::WORKER_LARGE_INLINE`.
  * Mirror `srx-llm/src/client.rs`: split `UnixStream` into a writer task and a reader task. The writer owns monotonic `seq_id`. The reader routes `RESPONSE | ERROR` frames by `EXT_TAG_REQ_ID` into `pending_streams` (evict on `done == true` or `ERROR`).
  * Enforce `MAX_WORKER_PROMPT_BYTES` and `MAX_GRAMMAR_BYTES` before encode. Map violations to `AgentError::TransportFailed { detail: "prompt_too_large" }`.
  * Run the 3-step handshake with `ServerHandshakeReply`.
  * Attach `EXT_TAG_REQ_ID = req.req_id` (or allocate one monotonic `u64` for both) and `EXT_TAG_TRACE_CTX`.
  * Map `FrameFlags::ERROR` (`ErrorPayload`) to `AgentError::TransportFailed { detail }`.
  * In `runtime.rs`, add `#[cfg(unix)] pub async fn dispatch_intent(client: &AgentIpcClient, req: LlmInferRequest, trace_ctx: Option<(TraceId, SpanId)>) -> Result<tokio::sync::mpsc::Receiver<Result<LlmInferChunk, AgentError>>, AgentError>` (delegates to `client.infer_stream(req, trace_ctx)`).
* [crates/srx/src/main.rs](../crates/srx/src/main.rs) (`Modify`):
  * Use synchronous `srx_proto::UnixUdsTransport` (`#[cfg(unix)]`) with `encode_handshake_msg`, `decode_handshake_msg`, and `ServerHandshakeReply`. Use two-phase bounded reads on `recv_frame`. Set `cap = 4 - buf.len()` or `FRAME_HEADER_LEN - buf.len()`. For handshake phase 2, reject `len > MAX_HANDSHAKE_FRAME_BYTES` and use `checked_add`. Then set `cap = needed - buf.len()`. Return an error on EOF (`chunk.is_empty()`). Return exit `1` on non-Unix until Windows pipes land. `crates/srx/Cargo.toml` already declares `serde_json`.
  * Send `0x0318..=0x031A` and `0x031D` over `client.sock`; send `0x031B` and `0x031C` over `admin.sock`. `EXT_TAG_REQ_ID` is optional on `0x0318..=0x031D`.
  * Register these CLI subcommands:
    * `srx doctor --verify-local` and `srx model import <path>`
    * `srx route explain --intent <quick|standard|deep|verify|local-private|edit-predict> --egress <AirgapLocal|LanVpnMesh|InternetRelay|airgap-local|lan-vpn-mesh|internet-relay>` (extend `parse_egress` at line 1304 to accept kebab-case too)
    * `srx llm status --json`, `srx llm rollback --to-interop`, and `srx bench --verify-16gb`
    * `srx llm reset-quarantine (--worker <id> | --account <id>)` (reuse `uuid::Uuid::parse_str(...).map(|u| *u.as_bytes())`; `srx/Cargo.toml:31` already lists `uuid`)
  * `srx bench --verify-16gb` forwards `--engine`, `--model`, `--worker-bin`, `--endpoint`, `--duration-secs`, `--corpus`, and `--with-cargo-check` to `cargo xtask bench local-16gb` inside the repository. Defaults are `--engine llama-server --duration-secs 1800 --with-cargo-check`. It exits `1` with guidance outside the repository.
  * Exit codes: `0` (pass), `1` (runtime error), `2` (policy or airgap block), or `3` (memory or fit failure). Map `ErrorPayload.code` as follows:
    * Exit `2`: `airgap_blocked`, `policy_denied`, `unauthorized_plane`.
    * Exit `3`: `insufficient_memory`, `prompt_too_large`, `weight_digest_mismatch`.
    * Exit `1`: `bad_request`, `llm_unavailable`, `worker_crashed`, `worker_quarantined`, `worker_backoff`, `worker_not_running`, `stream_cancelled`, and any other error code.

### Phase 2: Native Worker (`srx-llm-local`, Gated on Phase 1 Baseline)

**Checkpoint:**
* Run `cargo build --release -p srx-llm --bins --features local-infer --target-dir target/local-infer`. On Apple Silicon, use `--features local-infer-metal`. This builds `srx-llm` and `srx-llm-local`. `cargo xtask bench local-16gb` refuses debug builds unless you pass `--allow-debug-build`.
* Run `cargo test -p srx-llm --features local-infer --target-dir target/local-infer`.
* Run `cargo deny check --manifest-path crates/srx-llm/Cargo.toml --features local-infer`.

* [crates/srx-llm/Cargo.toml](../crates/srx-llm/Cargo.toml) (`Modify`) and [crates/srx-llm/src/lib.rs](../crates/srx-llm/src/lib.rs) (`Modify`):
  * Add `[[bin]] name = "srx-llm-local" path = "src/local.rs" required-features = ["local-infer"]`.
  * Add optional `srx-sandbox = { workspace = true, optional = true }` and `"dep:srx-sandbox"` to `local-infer` (default `srx-llm` builds exclude it).
  * Add `"io-std"` to `tokio` features in `crates/srx-llm/Cargo.toml` for async `tokio::io::stdin()` and `stdout()`.
  * Pin crates.io `candle-core 0.11.1`, `candle-nn 0.11.1`, and `candle-transformers 0.11.1` (legacy fallback) under `--features local-infer`. Pin `tokenizers 0.23.1` (`default-features = false`, `features = ["fancy-regex"]`) and `llguidance 1.11.0` (`default-features = false`, `features = ["lark"]`). Keep `mistralrs-core 0.8.1` excluded because it requires `hf-hub` and `reqwest`. Wrap `gqa.rs`, `kv.rs`, and legacy fallback behind `LoadedGgufModel`, `LocalInferEngine`, and `SRX_LLM_LOCAL_KV_BACKEND=native|legacy`.
  * On Apple M5 Max (30 s Metal streaming SSE, `qwen2.5-coder-3b-instruct-q4_k_m.gguf`), Wave 3B `native` reaches `112.88 tok/s` against `llama-server` `109.09 tok/s` (`decode_ratio: 1.03`). Peak RSS is `2,053.22 MiB` against `3,277.94 MiB` (`rss_ratio: 0.63`). Warm TTFT p95 is `43.98 ms` against `122.60 ms`, prefix hit rate is `89.28%`, and cancel p95 is `0.16 ms`. JSON and semantic accuracy hit `100%` with `0` OOMs. During active `--with-cargo-check` soak, `native` holds `100.32 tok/s`, `49.34 ms` TTFT p95, `1.39 ms` cancel p95, and `0` OOMs.
  * Declare `pub mod ipc;` in `lib.rs` with zero `local-infer` `cfg` attributes.
  * In `crates/srx-llm/src/main.rs`, add Phase 2 `bench-pipe --model <path> --worker-bin <path>`. Spawn `--worker-bin` with `std::process::Command` and `Stdio::piped()` inside `std::thread::spawn`. Speak line-delimited JSON with `srx-xtask` on its own `stdin`/`stdout`. Translate commands to binary `srx_proto` frames on `--worker-bin`:
    * Requests: `{"op":"load"}` -> `0x0323`, `{"op":"soft_unload"}` -> `0x0321` (`grant_id: [0u8; 16]`, `grace_ms: 2_000`), `{"op":"quit"}` -> close `stdin` and wait. For `{"op":"infer",...}`, send `0x031F`: `{"op":"infer","id":1,"prompt":"...","max_tokens":256,"intent":"quick","model_label":"local","grammar_json":null,"cancel_after_ms":null}`. Parse `intent` strings manually into `ModelIntent`. Map `grammar_json` to `GrammarConstraint::None` or `JsonSchema(s)` and forward `model_label` into `WorkerInferReq` (optional `0x0320` cancel).
    * Replies: `{"id":1,"ok":true,"ttft_ms":42,"decode_tok_per_s":35.2,"cancel_ms":null,"soft_unload_ms":null,"text":"...","error":null}` (`id = 0` for `load`, `soft_unload`, `quit`).
* `crates/srx-llm/src/ipc.rs` (`Create`):
  * Frame bidirectional messages over safe inherited `stdin` (from `srxd::sup`) and `stdout` (to `srxd::sup`) pipes. Use `srx_proto::encode_worker_frame` and `decode_worker_frame` with `serde_json` bodies for `rpc_kind` `0x031F..=0x0323`:
    * `CMD_WORKER_INFER` (`0x031F`): request `WorkerInferReq` -> stream `StreamChunk` (`RESPONSE`) or `ErrorPayload` (`ERROR`).
    * `CMD_WORKER_CANCEL` (`0x0320`): request `{ req_id: u64 }` -> `{ ok: bool }` (`RESPONSE`). Both the cancel handler and stream task call `remove(&req_id)` on the active map. The stream task must call `remove` before it sends `done == true` or a terminal `FrameFlags::ERROR`. Send that terminal frame only if `remove` returns `Some(_)`. Otherwise, the cancel handler owns `FrameFlags::ERROR` (`code: "stream_cancelled"`, on the `0x031F` `EXT_TAG_REQ_ID`). Normal `done == true` emits no `ERROR`. Reply `{ ok: removed }`.
    * `CMD_WORKER_LEASE_REVOKE` (`0x0321`): request `LeaseRevoke` -> `LeaseRevokeAck` (`RESPONSE`).
    * `CMD_WORKER_HEADROOM` (`0x0322`): worker-initiated `HeadroomReport { metal_recommended_mib: u32, used_mib: u32 }` (no reply).
    * `CMD_WORKER_LOAD` (`0x0323`): request `{ model_path: String }` -> `{ ok: bool }` (`RESPONSE`) or `ErrorPayload` (`ERROR`).
  * Cap prompt payloads at `MAX_WORKER_PROMPT_BYTES` (`4 MiB` raw UTF-8) and grammar payloads at `MAX_GRAMMAR_BYTES` (`4 KiB`). Enforce both caps before the sender encodes and after the receiver decodes. Return `PromptTooLarge` above either cap.
  * Define `WorkerRequest` (`Load { model_path: String }`, `Infer { req: WorkerInferReq }`, `Cancel { req_id: u64 }`, `LeaseRevoke { revoke: LeaseRevoke }`) and `WorkerEvent` (`Chunk { chunk: StreamChunk }`, `Error { code: String, message: String }`, `CancelAck { ok: bool }`, `LoadAck { ok: bool }`, `LeaseRevokeAck { ack: LeaseRevokeAck }`, `HeadroomReport { metal_recommended_mib: u32, used_mib: u32 }`). Correlate events with `EXT_TAG_REQ_ID`.
  * Run an async reader task so large payloads do not block `Cancel` or `LeaseRevoke`.
* `crates/srx-llm/src/local.rs` (`Create`):
  * Keep `#![forbid(unsafe_code)]`. Direct all logs and backend diagnostics to `stderr` so `stdout` carries only binary frames. On `CMD_WORKER_LEASE_REVOKE` (`0x0321`, and advisory `grace_ms: 0`), reclaim clean `mmap` pages on CPU with `srx_sandbox::MappedWeightFile::reclaim_clean_pages`.
  * Wrap `LocalInferEngine` with split-envelope `llguidance` (`<<<SRX_TOOL_JSON>>>`).
  * Partition two priority KV slots (`Slot 0` `<= 2K`, `Slot 1` `8K–14K`, `<= 50 ms` token-boundary preemption).
  * Report Metal active-memory headroom over `WorkerEvent::HeadroomReport`.

### Exact Test Files and Deterministic Verification Matrix

* `crates/srx-policy/tests/airgap_egress.rs` (`Create`)
* [crates/srx-policy/tests/policy.rs](../crates/srx-policy/tests/policy.rs) (`Modify`)
* [crates/srx-sandbox-sys/tests/sandbox_sys.rs](../crates/srx-sandbox-sys/tests/sandbox_sys.rs) (`Modify` — update `SbplConfig` and `JailPlan` literals at lines 44–49, 82–90, and 93–101)
* `crates/srx-sandbox/tests/proxy_receipt.rs` (`Create` — `#![cfg(feature = "proxy")]`)
* `crates/srx-store/tests/lease_migration.rs` (`Create`)
* [crates/srx-store/tests/store.rs](../crates/srx-store/tests/store.rs) (`Modify`)
* `crates/srxd/tests/llm_sup_dst.rs` (`Create`)
* [crates/srx-llm/tests/llm.rs](../crates/srx-llm/tests/llm.rs) (`Modify`):
  * Update `StallTransport::stream` (lines 51–74), `pool.select` / `assert_eq!` (lines 168–178), and `now_ms -> now_ns` conversion (lines 204, 214, 217, 220).
  * Update `ResidencyHysteresisActive` (line 218) and `AirgapLlmGate::check_remote_allowed` (lines 226–230).
  * For the `7B Q4` budget, pass `available_mib = 9_216`. Then `9_216 - 2_560 = 6_656 MiB` admits `fits` (`5_824 MiB`) and rejects `too_big`. (`7_168 - 2_560 = 4_608 MiB` is the usable active-build budget.)
  * Remove `LoopbackProxyTransport` (lines 5, 265–266, 310, 326, 357). Port or delete its section at lines 324–382 inside `loopback_http_hardening_grammar_and_pool_safety` (keep lines 384–434). Add `declassification_receipt_b64: None`, `upstream_host: None`, and `upstream_scheme: None` on `LlmRequest` literals (lines 272–282, 312–322).
  * Update `mock-ollama` (lines 291–303) to return HTTP `200 OK` JSON `/api/tags` with one local model (`{"models":[{"name":"qwen2.5-coder:3b"}]}`) and check `runtime_class`.
* `crates/srx-llm/tests/local_router_dst.rs` (`Create` — Phase 1D)
* `crates/srx-llm/tests/ipc_dst.rs` (`Create` — Phase 2, `#![cfg(feature = "local-infer")]`)
* `crates/srx-agent/tests/contract_dispatch.rs` (`Create`)
* `crates/srx-xtask/src/bench.rs` (`Create`):
  * Accept `--engine <llama-server|mlx-lm|srx-llm-local>`, `--model <path>`, `--worker-bin <path>`, `--endpoint <url>`, `--duration-secs <u64>`, `--corpus <path>`, and `--with-cargo-check`. Defaults match `srx bench --verify-16gb` (`--engine llama-server --duration-secs 1800 --with-cargo-check`). Speak HTTP/1.1 with `std::net::TcpStream` for `llama-server` and `mlx-lm`. With `--endpoint`, skip spawn and report lifecycle metrics as `null`. Without `--endpoint`, spawn `llama-server --model <path> --host 127.0.0.1 --port 0` plus the matched flags `--ctx-size 16384 --parallel 2 --kv-unified` (the srx `Slot 0` + `Slot 1` budget; replace them with `--llama-args "<flags>"`; do not add `--cache-ram 0`, which drops the prefix-hit rate) and parse `stderr` `"listening on http://127.0.0.1:<port>"`. For `mlx-lm`, spawn `mlx_lm.server --model <path> --port <free>` and wait for `/v1/models`. Send `POST /slots/0?action=erase` for `llama-server` `soft_unload` (`null` for `mlx-lm`). On Unix, invoke `kill` from `PATH` (fallback `/bin/kill`) with `-TERM <pid>` and poll `try_wait()` up to `2 s`. Then call `child.kill()` (`SIGKILL`) and reap in `<= 5 s`. Run `srx-llm-local` through `srx-llm bench-pipe --model <path> --worker-bin <path>` (default `target/local-infer/release/srx-llm-local`) so `srx-xtask` stays zero-dependency. Send the same `max_tokens` (`256`) to every engine and `temperature: 0` to HTTP engines (`srx-llm-local` decodes greedily). Count a reply as correct when the value of the first expected key equals `expected_answer` (trimmed, ASCII case-insensitive), not when the reply contains it. When a corpus item has an `expected_json` object, every key in it must also match. Record `peak_footprint_mib` next to `peak_rss_mib` and write a `settings` fingerprint (build profile, server flags, sampling, `max_tokens`, schema transport) into each report. `bench parity` reports `footprint_ratio` and lists settings that differ in `warnings`, including `llama-server` flags that are not the matched defaults or are unknown (`--endpoint`).
  * When `--corpus` is absent, use a synthetic JSON array of `{ id, intent, prompt, expected_json_keys, expected_answer }`.
  * With `--with-cargo-check`, spawn `cargo check --workspace` in a loop with `std::process::Command`.
  * Sample swap-in deltas from `vm_stat` (parse page size from header on macOS) or `/proc/vmstat` (Linux).
  * On macOS, measure `peak_rss_mib` in bytes with `/usr/bin/time -l -o <file>`. Keep `stderr` separate. Find the inner worker PID with `pgrep -P <time_pid>` before `SIGTERM`.
  * On Linux, sample `/proc/<pid>/status` `VmHWM` (KiB) before `try_wait()` reaps the child.
  * Count `oom_kills` from child exit signal (`SIGKILL`).
  * Map each item `intent` to `EditPredict` or `Quick` pass thresholds (see Verification Plan below).
  * Use an inline JSON scanner for `--corpus`, HTTP, and `bench-pipe` replies.
  * Format output JSON without external crates. Emit these keys:
    * `host_ram_gib`, `duration_secs`, `peak_rss_mib`, `swap_in_mib_per_s_1m_mean_max`, `oom_kills`, `ttft_p95_ms`, `cancel_p95_ms`, `decode_tok_per_s`, `soft_unload_p95_ms`, `reap_max_ms`, `valid_tool_json_pct`, `semantic_accuracy_pct`, `per_intent`, and `passed`.
    * `per_intent` stores `ttft_p95_ms` and `decode_tok_per_s` for each intent.
  * Exit `0` on pass or `1` on breach.
* [crates/srx-xtask/src/lib.rs](../tools/srx-xtask/src/lib.rs) (`Modify` — add `pub mod bench;`)
* [crates/srx-xtask/src/main.rs](../tools/srx-xtask/src/main.rs) (`Modify` — dispatch `bench local-16gb`; `Cargo.toml` excludes `crates/srx-xtask` from the workspace root)

| ID | Test File | Test Function | Input / Scenario | Pass Assertion |
| :--- | :--- | :--- | :--- | :--- |
| `T-INF-01` | `crates/srx-llm/tests/local_router_dst.rs` | `oauth_single_flight_refresh` | 8 concurrent expired OAuth requests | Exactly 1 refresh runs; `AccountLeaseGuard` active count returns to `0` |
| `T-INF-02` | `crates/srx-llm/tests/local_router_dst.rs` | `http_402_billing_quarantine` | Provider returns HTTP `402` | Account enters `Quarantined` state; `PoolSyncSink` fires |
| `T-INF-03` | `crates/srx-llm/tests/local_router_dst.rs` | `static_key_401_and_oauth_401` | Static key and OAuth return HTTP `401` | Static key enters `Quarantined { reason_code: 401 }`; OAuth enters `AuthExpired` |
| `T-INF-04` | `crates/srx-policy/tests/airgap_egress.rs` | `inv_5a_denies_all_non_human_airgap` | `Srx::Agent`, `Srx::Worker`, `Srx::Plugin` + 5 actions + `context.declassified == true`; also `inv-5` under `InternetRelay` | Cedar denies all 15 `AirgapLocal` cases; `inv-5` requires approval |
| `T-INF-05` | `crates/srx-llm/tests/local_router_dst.rs` | `rejects_spoofed_8080_and_ollama_cloud` | Mock `:8080` non-`llama-server` and `Ollama` `/api/tags` `:cloud` entry | `:8080` rejected for `AirgapLocal`; `:cloud` tag rejected |
| `T-INF-06` | `crates/srxd/tests/llm_sup_dst.rs` | `secret_matcher_blocks_escalation` | Payload with 2 baseline secret prefixes | Escalation blocked; reports `match_count = 2` |
| `T-INF-07` | `crates/srx-sandbox/tests/proxy_receipt.rs` | `proxy_verifies_digest_and_blocks_replay` | Spawn `srx-proxy` with valid receipt, tampered body, expired TTL, replayed `receipt_id` | First passes; tamper, expiry, and replay return HTTP `403` |
| `T-INF-08` | `crates/srx-llm/tests/local_router_dst.rs` | `cas_rejects_symlink_and_modified_sidecar` | Symlinked GGUF and altered `mtime_ns` | Returns `WeightDigestMismatch` |
| `T-INF-09` | `crates/srx-store/tests/lease_migration.rs` | `v1_to_v2_single_heavy_gpu_index` | Pre-populated `v1` DB opened with `open_at`; insert `('Active','Active')`, `('Active','Revoking')` heavy GPU grants, plus `<= 120 MiB` CPU | Migration succeeds; both heavy GPU conflicts fail `UNIQUE`; CPU succeeds |
| `T-INF-10` | `crates/srxd/tests/llm_sup_dst.rs` | `soft_unload_2s_and_reap_5s` | Unresponsive worker ignores `SIGTERM` | Grace expires at `2 s`; `srxd` reaps process `<= 5 s` |
| `T-INF-11` | `crates/srxd/tests/llm_sup_dst.rs` | `quarantine_5_in_60s_fallback` | 5 crashes in 60 s with `llama-server` and valid GGUF | `WORKER_ID_LLM_LOCAL` enters quarantine; runtime falls back to `llama-server` |
| `T-INF-12` | `crates/srx-llm/tests/ipc_dst.rs` | `pipe_cancel_under_max_prompt` | `MAX_WORKER_PROMPT_BYTES` prompt + mid-stream `Cancel` | Cancel `<= 50 ms`; records whether Phase 2 needs a second channel |
| `T-INF-13` | `crates/srx-llm/tests/ipc_dst.rs` | `prompt_too_large_above_cap` | `MAX_WORKER_PROMPT_BYTES + 1` bytes | Returns `LlmError::PromptTooLarge` |
| `T-INF-14` | `crates/srx-llm/tests/local_router_dst.rs` | `lan_vpn_and_verify_hold` | `Quick` under `LanVpnMesh`; `Verify` with one resident model on a 16 GiB host | Blocks public cloud; `Verify` returns `Hold` |
| `T-INF-15` | `crates/srx-llm/tests/local_router_dst.rs` | `edit_predict_cancels_foreground` | Active `Quick` stream when `EditPredict` arrives | Foreground stream cancels `<= 50 ms` |
| `T-INF-16` | `crates/srx-agent/tests/contract_dispatch.rs` | `blanket_contract_split_envelope` | Struct that implements `DeserializeOwned + JsonSchema`; absent or duplicate delimiter | Valid case splits at `<<<SRX_TOOL_JSON>>>`; invalid returns `ContractError` |
| `T-INF-17` | `crates/srxd/tests/llm_sup_dst.rs` | `build_state_refcount_and_trace_tlv` | Two concurrent `Active` then `Idle` calls; `EXT_TAG_TRACE_CTX` frame | Poll interval stays at `50 ms` until reference count `0` (or `300 s`); trace decoded |
| `T-INF-18` | `crates/srx-llm/tests/local_router_dst.rs` | `http_sse_unload_and_vram_errors` | Mock `Ollama` NDJSON + `keep_alive: 0`; `llama-server` slot erase; unsupported KV quant and hysteresis | Parses native usage; returns `UnsupportedKvQuant` and `ResidencyHysteresisActive` |
| `T-INF-19` | `crates/srx-kernel/src/broker.rs` unit test | `pressure_threshold_classification` | Boundary `MemoryPressureSample` values | Returns expected `Nominal`, `Elevated`, and `Critical` levels |
| `T-INF-20` | `crates/srx-kernel/src/config.rs` unit test | `toml_jcs_and_tighten_only` | Tighten-only repo TOML and `set_llm_engine_in_toml` round-trip | Denies `local_only -> hybrid`; updates `engine = "interop"` |
| `T-INF-21` | `crates/srx/src/main.rs` unit test | `cli_exit_codes` | Pass, runtime error, airgap block, fit failure | Returns exit codes `0`, `1`, `2`, `3` |

---

### Verification Plan

Verification follows `VerifyLane` and `Bucket D` / `Bucket N` rules in [specs/verify.md](../specs/verify.md):

* **Compilation, Crate Wall, and License Gates (`VerifyLane::Lane0` / CI, `Bucket D`):**
  * Run `cargo check --workspace` (target `< 200 ms` incremental budget; no GPU crates in default graph). Do not run `cargo check --workspace --all-features` or `cargo test --workspace --all-features`. Both commands pull `local-infer` into the default `target/` directory.
  * Run `cargo tree -p srx-agent --all-features`, `cargo tree -p srx-llm`, and `cargo tree -p srx-llm --no-default-features`. Verify that no output contains `mistralrs`, `candle`, `openssl-sys`, `aws-lc-rs`, `native-tls`, `metal`, `hf-hub`, `rusqlite`, `srx-store`, `srx-sys`, `srx-sandbox`, or `wasmtime`.
  * Run `cargo deny check licenses bans sources`.
  * Run `cargo clippy --workspace --all-targets -- -D warnings`.
  * Run `cargo xtask docs check` and `cargo xtask flow agents check`.
  * *(Phase 2 only)* Run `cargo build --release -p srx-llm --bins --features local-infer --target-dir target/local-infer` (`local-infer-metal` on Apple Silicon).
  * *(Phase 2 only)* Run `cargo test -p srx-llm --features local-infer --target-dir target/local-infer`.
  * *(Phase 2 only)* Run `cargo deny check --manifest-path crates/srx-llm/Cargo.toml --features local-infer`.
* **Deterministic Unit, Property, Replay, and DST Gates (`VerifyLane::Lane0` and `VerifyLane::Lane1`, `Bucket D`):**
  * Run `cargo test -p srx-policy -p srx-proto -p srx-sys -p srx-sandbox-sys -p srx-store -p srx-kernel -p srxd -p srx-llm -p srx-agent -p srx`.
  * Run `cargo test -p srx-sandbox --features proxy`.
  * Run `cargo build -p srx-sandbox --bin srx-jail --features jail`.
  * Run the 19 Phase 1 deterministic tests (`T-INF-01..=11`, `T-INF-14..=21`). Run `T-INF-12` and `T-INF-13` under the Phase 2 `--features local-infer` command above.
* **Hardware-in-the-Loop 16 GiB Soak and Parity Gates (`VerifyLane::Lane2` / Release CI, `Bucket N`):**
  * Run `srx bench --verify-16gb` on a 16 GiB Apple Silicon host (`>= 100 GB/s`). Run it for 30 minutes with concurrent `cargo check` and `rust-analyzer`. (`cargo xtask bench local-16gb` implements this command.)
  * Pass criteria:
    * `EditPredict` (`<= 2K` context, `3B–4B Q4` default): p95 TTFT `<= 250 ms`, cancel `<= 50 ms`, decode `>= 30 tok/s`.
    * `Quick` / `LocalPrivate` (`8K–14K` context): warm p95 TTFT `<= 1.5 s`, decode `>= 20 tok/s` (target `25 tok/s`).
    * Tool accuracy (`Quick` / `LocalPrivate`): valid tool-call JSON `>= 99.5%` (`< 2%` `GrammarRejected`, pre-retry), semantic accuracy `>= 95%` on the Sharbh holdout corpus.
    * Residency (30-minute soak): `0` OOM/Jetsam kills and `< 10 MiB/s` sustained swap-in (`1-minute` mean window). Limit `soft_unload` p95 latency to `<= 2 s` (`2 s` grace). Reap `100%` of workers in `<= 5 s`.
    * *(Phase 2 gate)* `srx-llm-local` must meet all criteria above. It must also reach `>= 85%` decode tok/s and `<= 105%` peak RSS against `llama-server` (and `mlx-lm` on Apple Silicon).

---

## Delivery Ledger

* **Status summary:** Phase 1 and Phase 2 local-first hybrid inference are live in Track A. Phase 3 custom DSL stays excluded as a non-goal.
* **Delivered scope:**
  * Phase 1 delivers `srxd` worker supervision, the `16 GiB` `ResourceLeaseBroker`, `AirgapLocal` (`inv-5a`), `WeightCasStore`, `fit.rs`, and CLI commands.
  * Phase 2 delivers `srx-llm-local` on pure-Rust `candle` GGUF with `gqa.rs`, `kv.rs`, Metal support, and Qwen, Llama, Phi3, and Gemma3 models.
  * Formal 30-minute active-build Metal soak parity (`f883480c9`) records `112.88 tok/s` versus `109.09 tok/s`, `0.63x` RSS, `100%` accuracy, and `0` OOMs.
* **Key commits:** `973fa8b2b`, `16961bea8`, `5992f8b05`, `c03e33ce7`, `348809805`, `1f7df2aab`, `b40a56e82`, `f883480c9`, `257c5384e`, `b5e632716`, and `06acdd64a`.
* **Live verification:**
  * `srx-proto --test llm_proto` passes `4/4`.
  * `srx-llm --test llm` passes `37/37`.
  * `srxd --test llm_relay_backpressure` passes `3/3`.
  * `srxd --test llm_sup_dst` passes `7/7`.
  * `cargo tree` walls stay clean for `srx-llm` and `srx-agent`.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Inference Design |
| :--- | :--- | :--- | :--- |
| [`2211.17192`](https://arxiv.org/abs/2211.17192) | `adopt` | [decoding](../research/decoding.md) | Speculative decoding accelerates autoregressive generation without output distribution drift. |
| [`2410.13344v1`](https://arxiv.org/abs/2410.13344v1) | `adopt` | [decoding](../research/decoding.md) | `Cerberus` gates parallel decoding by entropy to avoid wasted compute on hard steps. |
| [`2502.05111v2`](https://arxiv.org/abs/2502.05111v2) | `adopt` | [decoding](../research/decoding.md) | Fast grammar-constrained decoding backs `llguidance` masking inside `srx-llm`. |
| [`2406.18665v4`](https://arxiv.org/abs/2406.18665v4) | `adopt` | [decoding](../research/decoding.md) | `RouteLLM` validates cost-aware routing from local small models to larger backends. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` motivates hysteresis and KV-cache reuse across multi-turn sessions. |
| [`2305.14314`](https://arxiv.org/abs/2305.14314) | `adopt` | [decoding](../research/decoding.md) | `QLoRA` defines adapter memory bounds supporting the `>= 32 GiB` adaptation gate. |
| [`2606.11817v3`](https://arxiv.org/abs/2606.11817v3) | `threat` | [decoding](../research/decoding.md) | Grammar-constrained jailbreaks require post-decode `Cedar` and sandbox enforcement. |
| [`2603.03305v2`](https://arxiv.org/abs/2603.03305v2) | `counterpoint` | [decoding](../research/decoding.md) | Structured-generation token overhead motivates minimal schemas aligned with prompts. |
