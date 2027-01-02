# Feature Spec: Lexicographic Attention Routing and HAVO

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/attention.md](../design/attention.md) | [design/havo.md](../design/havo.md) | [specs/verify.md](../specs/verify.md) | [ADR-0045](../adr/0045-attention.md)

This document summarizes lexicographic human-attention ordering, fast pre-checks, active focus timers, and future-cost badges.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_havo -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Lexicographic Attention Routing and Fast Pre-Checks | In Source (v0.0.1) | `v0.1.0` | `srx-proto`, `srx-kernel`, `srx-policy`, `srx-store`, `srx-verify`, `srx-web` |
<!-- srx:sync:end:feature_spec_havo -->

* **Lexicographic ordering (`v0.1.0`):** Separate hard correctness gates from review priority so attention budgets never weaken policy checks ([ADR-0045](../adr/0045-attention.md)).
* **Fast `Lane 0` pre-checks (`v0.1.0`):** Run cheap static checks first before queuing changes for human approval (`Checkers-First`).
* **Active focus and future-cost badges (`v0.1.0`):** Track active review time with `FocusTimer`, calibrate preferences via `srx taste`, and render `0 B JS` review badges.
* **Primary crates:** `srx-proto`, `srx-kernel`, `srx-policy`, `srx-store`, `srx-agent`, `srx-verify`, `srx-vcs`, `srx-telemetry`, `srx-kit`, `srxd`, `srx`, and `srx-web`.
* **Detailed contracts:** Read [design/attention.md](../design/attention.md), [design/havo.md](../design/havo.md), and row `FF-272` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Reward-hacking risks motivate separating hard verification gates from review-speed scores. |
| [`2407.01489v2`](https://arxiv.org/abs/2407.01489v2) | `counterpoint` | [agents](../research/agents.md) | Low-cost deterministic passes anchor `Lane 0` pre-checks before deeper agent work. |
