# Feature Spec: Live Multi-Protocol Runtime

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/protocols.md](../design/protocols.md) | [specs/proto.md](../specs/proto.md) | [specs/compute.md](../specs/compute.md) | [ADR-0035](../adr/0035-protocols.md)

This document summarizes live protocol convergence for `MCP`, `ACP`, `LSP`, `DAP`, `SCIP`, `OTLP`, and `SARIF`.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_protocols -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Live MCP, ACP, LSP, DAP, and Telemetry Protocols | In Source (v0.0.1) | `v0.1.0` | `srx-mcp`, `srx-agent`, `srx-index`, `srx-debug`, `srx-telemetry`, `srx` |
<!-- srx:sync:end:feature_spec_protocols -->

* **Clean-room `MCP` (`2025-11-25`):** Retires `rmcp`; negotiates Streamable HTTP, `Last-Event-ID`, sandboxed stdio via `spawn_piped`, and opt-in `srx mcp serve` ([ADR-0035](../adr/0035-protocols.md)).
* **`ACP` (`v1` and `v2`):** Runs the `srx acp` JSON-RPC 2.0 server and sandboxed outbound `ExternalAcpExecutor`.
* **Code intelligence and telemetry:** Connects async `LSP 3.18`/`3.17`, `DAP`, `SCIP`, local `SARIF 2.1.0`, and opt-in `OTLP/HTTP` JSON behind `srx-proxy`.
* **Primary crates:** `srx-mcp`, `srx-agent`, `srx-index`, `srx-debug`, `srx-telemetry`, `srx-llm`, `srx-sandbox`, `srx-proto`, and `srx`.
* **Detailed contracts:** Read [design/protocols.md](../design/protocols.md) and rows `FF-035`, `FF-056`, `FF-115`, `FF-137`, `FF-147`, and `FF-264` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2605.18991`](https://arxiv.org/abs/2605.18991) | `adopt` | [security](../research/security.md) | Process isolation grounds `spawn_piped` stdio MCP confinement behind `srx-proxy`. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar gates reverse-RPC requests across `MCP` and `ACP` transports. |
