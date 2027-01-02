# Feature Spec: Programmatic Tool Calling and Code Mode

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/ptc.md](../design/ptc.md) | [design/codemode.md](../design/codemode.md) | [specs/sandbox.md](../specs/sandbox.md) | [specs/proto.md](../specs/proto.md) | [ADR-0029](../adr/0029-ptc.md) | [ADR-0032](../adr/0032-codemode.md)

This document summarizes pure-Rust `srx-ptc` Code Mode execution, taint custody, and resumable traces.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_codemode -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Sandboxed Scripted Tool Chaining | In Source (v0.0.1) | `v0.1.0` | `srx-wasm`, `srx-proto`, `srxd`, `srx-kit`, `srx-llm`, `srx-agent` |
<!-- srx:sync:end:feature_spec_codemode -->

* **Read-only Code Mode (`v0.1.0`):** Pure-Rust `srx-ptc` sandbox inside `srx-wasm` with daemon-owned `Origin` taint and hybrid `Zone 0` discovery ([ADR-0029](../adr/0029-ptc.md)).
* **Mutations and resume (`v0.2.0`):** Sequential in-script mutations, LIFO `CAS` rollback, AEAD `srx-ptc-ckpt-v1` suspend/resume, trace UI, and opt-in BYO MCP ([ADR-0032](../adr/0032-codemode.md)).
* **Primary crates:** `srx-wasm`, `srx-proto`, `srxd`, `srx-policy`, `srx-kit`, `srx-llm`, `srx-agent`, and `srx`.
* **Detailed contracts:** Read [design/ptc.md](../design/ptc.md), [design/codemode.md](../design/codemode.md), and row `FF-039` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Capability-scoped tool execution isolates scripted chains from untrusted data taint. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar evaluates every tool invocation emitted inside `srx-ptc` scripts. |
