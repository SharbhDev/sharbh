# Feature Spec: Lane 1 Wasm Checkers and Canonical Replay

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/checkers.md](../design/checkers.md) | [specs/verify.md](../specs/verify.md) | [specs/sandbox.md](../specs/sandbox.md) | [ADR-0050](../adr/0050-checkers.md)

This document summarizes sandboxed custom checker modules, canonical replay tapes, contention-gated concurrency control, and zero-JS web review controls.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_checkers -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Sandboxed Custom Checker Lifecycle and Replay | In Source (v0.0.1) | `v0.2.0` | `srx-proto`, `srx-policy`, `srx-store`, `srx-verify`, `srx-wasm`, `srx-kernel`, `srxd`, `srx-web` |
<!-- srx:sync:end:feature_spec_checkers -->

* **Custom checker lifecycle (`v0.2.0`):** Load, verify, promote, and revoke optional `Lane 1` checker modules under `KERNEL_V25_DDL` ([ADR-0050](../adr/0050-checkers.md)).
* **Canonical replay tapes (`v0.2.0`):** Store deterministic `ReplayTapeV2` records so checkers reproduce failures offline without network access.
* **Contention-gated concurrency (`v0.2.0`):** Guard checker promotion and state updates with optimistic concurrency checks and `0 B JS` `/checkers` review views.
* **Primary crates:** `srx-proto`, `srx-policy`, `srx-store`, `srx-verify`, `srx-wasm`, `srx-kernel`, `srxd`, and `srx-web`.
* **Detailed contracts:** Read [design/checkers.md](../design/checkers.md) and row `FF-278` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | Deterministic state replay grounds repeatable custom checker verification runs. |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Reward-hacking risks motivate sandboxed checker lifecycles and blind replay gates. |
