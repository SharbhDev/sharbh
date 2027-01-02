# Feature Spec: Edge Ingress, Scheduled Grants, and CLI Catalog

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/ingress.md](../design/ingress.md) | [specs/agent.md](../specs/agent.md) | [specs/proto.md](../specs/proto.md) | [ADR-0046](../adr/0046-ingress.md)

This document summarizes authenticated webhook ingress, time-bounded scheduled grant leases, OAuth custody walls, and managed CLI catalogs.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_ingress -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Edge Webhooks, Scheduled Grants, and CLI Catalog | In Source (v0.0.1) | `v0.2.0` | `srx-proto`, `srx-kernel`, `srx-policy`, `srx-store`, `srx-bots`, `srx-mcp`, `srx-relay`, `srx-agent` |
<!-- srx:sync:end:feature_spec_ingress -->

* **Edge webhook ingress (`v0.2.0`):** Validate signed external triggers inside `srx-relay` and dispatch bounded jobs without exposing host secrets ([ADR-0046](../adr/0046-ingress.md)).
* **Scheduled grant leases (`v0.2.0`):** Issue canonical `ScheduledGrantV1` leases with Cedar `inv-sched-1..5` guards, `jiff` timezone checks, and `srx-bots.db` v4 trigger rules.
* **OAuth custody and CLI catalog (`v0.2.0`):** Keep external tokens behind `RFC 9728` and `RFC 8707` proxy boundaries with a pinned `7 d` `ManagedCliCatalog`.
* **Primary crates:** `srx-proto`, `srx-kernel`, `srx-policy`, `srx-store`, `srx-bots`, `srx-mcp`, `srx-relay`, `srx-sandbox`, `srx-agent`, `srx-sys`, `srxd`, and `srx`.
* **Detailed contracts:** Read [design/ingress.md](../design/ingress.md) and row `FF-273` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2503.13657v3`](https://arxiv.org/abs/2503.13657v3) | `threat` | [orchestration](../research/orchestration.md) | Automated trigger loops motivate strict grant budgets and replay bounds on webhook ingress. |
| [`2611.12856v1`](https://arxiv.org/abs/2611.12856v1) | `validate` | [orchestration](../research/orchestration.md) | Executable harness checks verify scheduled grant expiry and policy revocation paths. |
