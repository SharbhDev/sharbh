# Feature Spec: Off-Box GPU Adaptation and Non-Widening Evolution

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/evolution.md](../design/evolution.md) | [specs/verify.md](../specs/verify.md) | [ADR-0053](../adr/0053-evolution.md)

This document summarizes off-box GPU LoRA contracts, heuristic value ranking, non-widening policy proofs, and zero-JS web freeze controls.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_evolution -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Off-Box GPU Adaptation and Value Ranking | In Source (v0.0.1) | `v0.4.0` | `srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-telemetry`, `srx-remote`, `srx-llm`, `srx-agent`, `srx-verify`, `srx-oracle`, `srx-dream`, `srxd`, `srx`, `srx-web` |
<!-- srx:sync:end:feature_spec_evolution -->

* **Off-box GPU LoRA contracts (`v0.4.0`):** Submit scrubbed `ReplayTapeV2` distillation jobs with constant-time `base_model_sha256` verification and at most `2` retained adapter generations ([ADR-0053](../adr/0053-evolution.md)).
* **Heuristic value ranking (`v0.4.0`):** Guide prefix-shared tree search under bounded budgets. Rankers cannot emit `Verified` status or read holdouts (`inv-evolution-3`).
* **Non-widening promotion and `< 5 s` freeze (`v0.4.0`):** Require canary pass, `>= +500` bp `pass^3` gain, human receipt, and `cedar_smt` proof before promotion. Route emergency freeze (`0x0BE9`) over `Lane::Control` and `0 B JS` `/evolution`.
* **Primary crates:** `srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-telemetry`, `srx-remote`, `srx-llm`, `srx-agent`, `srx-verify`, `srx-oracle`, `srx-dream`, `srxd`, `srx`, and `srx-web`.
* **Detailed contracts:** Read [design/evolution.md](../design/evolution.md) and row `FF-282` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2505.10978v3`](https://arxiv.org/abs/2505.10978v3) | `validate` | [agents](../research/agents.md) | `GiGPO` informs anchor-state exports for scrubbed `ReplayTapeV2` distillation. |
| [`2509.21240v3`](https://arxiv.org/abs/2509.21240v3) | `validate` | [agents](../research/agents.md) | `Tree-GRPO` guides `parent_turn_id` prefix-shared fork rollouts in guided search. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking risks motivate `LocalOracleBarrier` and `inv-evolution-3`. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` enforces `source_min_trust_rank >= 3` and `trust_rank <= min(sources)`. |
