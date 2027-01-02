# Feature Spec: Self-Hosted Bots, Automations, and Connectors

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/bots.md](../design/bots.md) | [specs/agent.md](../specs/agent.md)

This document summarizes solo multi-profile bots, approval-gated automations, HMAC webhooks, and self-hosted chat connectors.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_bots -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Self-Hosted Bots, Automations, and Webhooks | In Source (v0.0.1) | `v0.2.0` | `srx-bots`, `srx-relay`, `srx-store`, `srx-policy`, `srxd`, `srx` |
<!-- srx:sync:end:feature_spec_bots -->

* **Bot runtime (`v0.2.0`):** `24` templates, signed `@mention` group rooms with rank clamping, `SOUL.md`/`MEMORY.md` lanes, and isolated `srx-bots.db` custody ([design/bots.md](../design/bots.md)).
* **Connectors and webhooks (`v0.2.0`):** Local-direct connectors via `srx-proxy` secret refs, self-hosted Slack/Discord/GitHub/Linear bridges via `srx-relay`, HMAC replay/DLQ webhooks, and offline `bot-eval`.
* **Primary crates:** `srx-bots`, `srx-relay`, `srx-policy`, `srx-store`, `srx-sandbox`, `srxd`, and `srx`.
* **Detailed contracts:** Read [design/bots.md](../design/bots.md) and rows `FF-034`, `FF-099`–`FF-104`, and `FF-228` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2503.13657v3`](https://arxiv.org/abs/2503.13657v3) | `threat` | [orchestration](../research/orchestration.md) | Multi-agent failure modes motivate `@mention` hop caps and rank clamping in bot rooms. |
| [`2611.12856v1`](https://arxiv.org/abs/2611.12856v1) | `validate` | [orchestration](../research/orchestration.md) | Executable harness checks guide offline `bot-eval` scoring. |
