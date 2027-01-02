# Feature Spec: Speculative Background Drafts and Dream Worker

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/speculate.md](../design/speculate.md) | [specs/agent.md](../specs/agent.md) | [specs/kernel.md](../specs/kernel.md) | [ADR-0049](../adr/0049-speculate.md)

This document summarizes bounded background speculative drafts, fail-closed AC power gating, and the local dream worker.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_speculate -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Speculative Background Drafts and Power-Gated Dream | In Source (v0.0.1) | `v0.2.0` | `srx-proto`, `srx-sys`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-dream`, `srxd`, `srx`, `srx-web` |
<!-- srx:sync:end:feature_spec_speculate -->

* **Fail-closed power gate (`v0.2.0`):** Require confirmed AC power via `PowerSourceProbe` before launching idle background drafts ([ADR-0049](../adr/0049-speculate.md)).
* **Bounded draft storage (`v0.2.0`):** Persist draft proposals under `KERNEL_V24_DDL` with Cedar `inv-speculate-1..4` guards and a freeze kill-switch.
* **Operator controls (`v0.2.0`):** Inspect, promote, or drop drafts through `srx speculate`, `diag top` counters, and the `0 B JS` `/speculate` web view.
* **Primary crates:** `srx-proto`, `srx-sys`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-dream`, `srx-telemetry`, `srxd`, `srx`, and `srx-web`.
* **Detailed contracts:** Read [design/speculate.md](../design/speculate.md) and row `FF-275` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2410.13344v1`](https://arxiv.org/abs/2410.13344v1) | `adopt` | [decoding](../research/decoding.md) | Adaptive speculative execution motivates bounded idle draft generation with explicit rejection gates. |
| [`2407.01489v2`](https://arxiv.org/abs/2407.01489v2) | `counterpoint` | [agents](../research/agents.md) | Low-cost baseline repairs guide budget caps on speculative background work. |
