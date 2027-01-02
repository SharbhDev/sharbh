# ADR-0007: PTC and Extension Boundary

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** 2026-12-19
* **Scope:** `v0.4.0` `L4` `srx-wasm`/`srx-wit` signed `WASI 0.3` plugin host (zero-`wasmtime` pure-Rust default host and optional `wasmtime = "=52.0.1"` `aot-wasmtime`), `sharbh:core@1.0.0`/`@2.0.0`, and `srx-policy` (`Cedar`, zero `OPA`/`Z3`).

## Context

Sharbh isolates user-installed extensions from host OS access without duplicating policy engines. At `v0.1.0` `0G`, `crates/srx-wit/wit/sharbh-core.wit` (`package sharbh:core@1.0.0;`) and pure-Rust `crates/srx-wasm` (`module.rs`, zero `wasmtime` dependency) satisfy contract parity (`FF-116`, `FF-154`, `FF-164`). Sharbh defers `wasmtime >= 48.0.12` LTS AOT and `sharbh:core@2.0.0` modular worlds to `v0.4.0` and keeps formal policy checks in `srx-verify`.

Sharbh keeps one typed extension runtime and `AgentPolicyGate` to avoid a second untyped script VM.

## Decision

Sharbh splits `srx-wasm`/`srx-wit` cleanly between `0G` pure-Rust contract parity and `v0.4.0` `wasmtime` AOT, and removes `OPA`/`Z3` from `srx-policy`:

1. **`v0.1.0` `0G` pure-Rust contract (`srx-wasm`, `srx-wit`):** Keep live `package sharbh:core@1.0.0;` (`blob-store`, `tool-host`, `event-stream`, `codemode`, `world plugin`, `world codemode-runner`) intact inside pure-Rust `crates/srx-wasm` (`module.rs`, zero `wasmtime` dependency) for `FF-116`, `FF-154`, and `FF-164`.
2. **`v0.4.0` `wasmtime` AOT host (`sharbh:core@2.0.0`):** Run polyglot extensions on **`WASI 0.3` (`wasmtime >= 48.0.12` LTS)** with portable `.wasm` digests in lockfiles (never `.cwasm`), `fuel` caps, `16 MiB` `put-blob` caps, and opaque invocation-scoped `cas-handle` grants.
3. **Formal policy checks (`srx-verify`):** Run `cedar-policy-symcc 0.8+` against external `cvc5` (`BSD-3-Clause`, `Interop`) inside `VerifyLane::Lane1`, not inside `srx-policy`.

Neither runtime acts as a sole security boundary. Every host tool call crosses Sharbh's single **`AgentPolicyGate`** (`Cedar` with uniform `SecurityContext` and Step 0 receipt verification).

## Consequences

### Positive

* Polyglot durable plugins (Rust, MoonBit, Blood, Fire) run under LTS Cranelift CVE maintenance and capability-typed `srx-wit` contracts.
* Shared `srx-wit` types deploy `async-distributable` components to optional cluster `wasmCloud` without rewriting interfaces.
* Single-runtime `WASI 0.3` scope avoids maintaining a second untyped JS bytecode VM.

### Trade-offs and Mitigations

* Single-runtime `WASI 0.3` focuses CI adversarial escape, `fuel`, timeout, and `AgentPolicyGate` bypass tests on one engine.
* `wasmtime` ships frequent major versions with periodic Cranelift CVEs. Sharbh pins the `48.0.x` LTS branch and tracks patch releases.

## First-Party Library and Fork Path

Sharbh may author a first-party pure-Rust typed `srx-ptc` bytecode interpreter bound directly to `srx-wit` schemas and `AgentPolicyGate` if short-lived scripts need faster startup than `wasmtime`. Under [ADR-0009](./0009-shulini.md), the `Shulini` `sn-host` (`wasm32`/`WASI 0.3`) backend waits for `v0.4.0` `srx-wasm`.

## Future Enhancements

* Enable full WASI 0.3 async `stream<T>` and `future<T>` plugin hooks.
* Pass bulk plugin payloads over zero-copy `SCM_RIGHTS` shared-memory rings.
* Resume paused PTC scripts deterministically from `toBytes` snapshots after human `Cedar` approvals and daemon restarts.
* Verify third-party extensions through a cached `sigstore` attestation manifest.
* Burst `async-distributable` `srx-wit` components transparently onto cluster `wasmCloud` lattices.

## Alternatives Rejected

* **`OPA`/`Z3` inside `srx-policy`:** Pulls extra policy engines and banned `z3-sys` instead of `Cedar` plus out-of-process `cvc5` in `srx-verify`.

## Addendum (`2026-12-21`, `design/swarm.md`)

`Cedar` Invariant `9b` (`inv-9b-plan-explore-write-tools`, `FF-133`) uses `Long` `context.actionRisk` (`0..=5`) to block unpinned write MCP, tool, and A2A calls and non-LLM `InjectSecret` in `Plan` and `Explore` mode. Lane-C External Scouts receive zero private repository or `/map` symbols and use `PinnedAllowRule { max_redirects: 0, credential_slot: "" }`.

## Addendum (`2026-12-23`, `ADR-0015` / `design/plugins.md`)

[ADR-0015](./0015-plugin.md) aligns `srx-wit` and `srx-wasm` with the unified plugin ecosystem and [ADR-0014](./0014-platforms.md):

* Keep live `crates/srx-wit/wit/sharbh-core.wit` (`package sharbh:core@1.0.0;`) intact for `v0.1.0` `0G` pure-Rust `srx-wasm` (`module.rs`, zero `wasmtime` dependency).
* Defer `wasmtime >= 48.0.12` LTS AOT, local `.cwasm` caching (lockfiles pin portable `.wasm` only), `HubArtifactClass::WasiPlugin`, and `sharbh:core@2.0.0` modular worlds to `v0.4.0`.
* In `sharbh:core@2.0.0`, align `gate-decision` to four-state `PolicyVerdict` (`allow`, `require-approval`, `require-declassification`, `deny`), replace unscoped `cas-stream.read-span(digest)` with opaque invocation-scoped `cas-handle` grants (`16 MiB` `put-blob` cap), and cancel suspended async host calls on emergency CRL revoke (`<= 1 s`).

## Addendum (`2026-12-26`, `ADR-0029` / `design/ptc.md`)

[ADR-0029](./0029-ptc.md) ships pure-Rust `#![forbid(unsafe_code)]` `srx-ptc` (`PtcVmRunner`) inside `crates/srx-wasm/src/ptc/` for `v0.1.0` `0G` read-only `FF-039`:

* Deletes `CodemodeRunner` and the `0G` `PtcOutcome::Suspended` path; keeps `sharbh:core@1.0.0` intact.
* Runs disposable `srx-wasm --worker-ptc --worker-fd <fd>` workers under 3-OS `srx-jail` (`JailPlan::inherit_handles`) with `srxd`-owned `Origin` taint and `AgentPolicyGate`.
* Keeps `wasmtime >= 48.0.12` LTS AOT deferred to `v0.4.0` durable polyglot plugins (`FF-172`).

## Addendum (`2026-12-27`, `FF-172`)

`crates/srx-wasm` now ships an optional `--features aot-wasmtime` backend pinned to `wasmtime = "=52.0.1"` (upgraded from `48.0.12`) under `#![forbid(unsafe_code)]`:

* Enables `epoch_interruption`, `trigger_crl_revoke_interrupt`, and `Trap::Interrupt => WasmError::Timeout` for prompt CRL revocation.
* Persists ephemeral `0600` `.cwasm` cache files while lockfiles pin portable `.wasm` digests only.
* Adds `InvocationCasHandleTable` (`64` handles, `32 KiB` chunks) and `InvocationEventLog` (`64` events, `4 KiB` payloads, sanitize-before-redact).
* Binds capability-gated `sharbh:core@2.0.0` (`cas-store`, 4-state `policy-gate`, `event-stream`) and `wasi:clocks/monotonic-clock@0.3.0` via `SandboxedWasmHost::invoke_v2_with_events`.

## Addendum (`2027-01-02`, `#1536` `WASI 0.3` Gate Resolution)

`ADR-0007` and [design/roadmap.md](../design/roadmap.md) agree on the release boundary per [ADR-0040](./0040-convergence.md):

* `v0.1.0` ships the `21` `L0+L1` crates with zero `srx-wasm` or `srx-wit` linkage.
* The signed `WASI 0.3` plugin release gate moves to `v0.4.0` (`L4`) with `srx-wasm` and `srx-wit`.
* `crates/srx-wasm` enforces `Ed25519` manifest signatures, offline Sigstore bundles, CRL checks, and declared WIT capabilities.
* Default builds use the pure-Rust host (`wasmparser =0.254.2`, zero `wasmtime` linkage) and fail closed on unbacked `v2` host imports.
* Optional `--features aot-wasmtime` uses `wasmtime = "=52.0.1"` under `#![forbid(unsafe_code)]` for `wasi:clocks/monotonic-clock@0.3.0` and `sharbh:core@2.0.0` host imports.
* `wasmtime` stays inside `srx-wasm` and outside `srxd`, `srx-editor`, and `srx-web`.

## Exit Trigger

Author `srx-ptc` or evaluate another `WASI` runtime if `wasmtime` LTS incurs an unpatched sandbox-escape CVE or misses startup budgets in CI.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Decision |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar supplies formally analyzable, fail-closed authorization policies. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Capability-based control-flow isolation defends against prompt injection by design. |
| [`2512.01295`](https://arxiv.org/abs/2512.01295) | `adopt` | [security](../research/security.md) | Systems security foundations frame explicit trust boundaries around agent tools. |
| [`2605.18991`](https://arxiv.org/abs/2605.18991) | `adopt` | [security](../research/security.md) | OS-level enforcement outperforms prompt-only guardrails for tool-use containment. |

## Cross-References

* [ADR Index](./README.md)
* [ADR-0009: Two-Track Architecture](./0009-shulini.md)
* [ADR-0015: Unified Plugin Ecosystem](./0015-plugin.md)
* [ADR-0014: Dedicated Platforms, Signed Hub, and Aggregator Interop](./0014-platforms.md)
* [Sharbh Plugin Ecosystem Design](../design/plugins.md)
* [Security Research Brief](../research/security.md)
* [Sharbh Concept Brief](../design/sharbh.md)
