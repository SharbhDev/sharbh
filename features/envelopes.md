# Feature Spec: Delegated Policy Envelopes and Ratified Contracts

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/envelopes.md](../design/envelopes.md) | [specs/verify.md](../specs/verify.md) | [specs/sandbox.md](../specs/sandbox.md) | [ADR-0052](../adr/0052-envelopes.md)

This document summarizes delegated policy envelopes, dev-to-prod feedback loops, ratified agent-to-agent contracts, and zero-JS web review controls.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_envelopes -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Delegated Policy Envelopes and Ratified Agent Contracts | In Source (v0.0.1) | `v0.3.0` | `srx-proto`, `srx-policy`, `srx-store`, `srx-telemetry`, `srxd`, `srx`, `srx-web` |
<!-- srx:sync:end:feature_spec_envelopes -->

* **Signed policy envelopes (`v0.3.0`):** Bound delegated agent authority strictly inside human-approved scopes that cannot widen downstream ([ADR-0052](../adr/0052-envelopes.md)).
* **Dev-to-prod feedback loops (`v0.3.0`):** Route scrubbed runtime evidence back into verification gates without leaking secrets or bypassing approvals.
* **Ratified contracts (`v0.3.0`):** Record signed agent-to-agent agreements and expose operator review controls on `0 B JS` `/envelopes`.
* **Primary crates:** `srx-proto`, `srx-policy`, `srx-store`, `srx-telemetry`, `srxd`, `srx`, and `srx-web`.
* **Detailed contracts:** Read [design/envelopes.md](../design/envelopes.md) and row `FF-279` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2503.13657v3`](https://arxiv.org/abs/2503.13657v3) | `threat` | [orchestration](../research/orchestration.md) | Multi-agent failure modes motivate explicit signed envelopes for delegated task execution. |
| [`2611.12856v1`](https://arxiv.org/abs/2611.12856v1) | `validate` | [orchestration](../research/orchestration.md) | Executable contract checks validate envelope expiry, non-widening rules, and revocation paths. |
