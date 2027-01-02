# Feature Spec: Team Spaces and Multiplayer Roam

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/spaces.md](../design/spaces.md) | [design/roam.md](../design/roam.md) | [specs/collab.md](../specs/collab.md) | [ADR-0036](../adr/0036-spaces.md)

This document summarizes multiplayer `Places`/`Things` workspaces, role-bearing invites, and multi-principal Team Spaces.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_spaces -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Multiplayer Workspaces, Invites, and Sketch Canvas | In Source (v0.0.1) | `v0.1.0` | `srx-proto`, `srx-policy`, `srx-store`, `srx-kit`, `srxd`, `srx-ui`, `srx-web`, `srx-mobile`, `srx` |
| Multi-Principal Team Spaces and Blind Mailbox | In Source (v0.0.1) | `v0.3.0` | `srx-kernel`, `srx-collab`, `srx-store`, `srx-relay`, `srx-web`, `srx-mobile` |
<!-- srx:sync:end:feature_spec_spaces -->

* **Multiplayer Roam (`v0.1.0`):** Hierarchical `Places`/`Things`, `4`-rung RBAC, scoped invites, `Chat Mode`, `ReturnsDoc`, `Handoff`, `Canvas`, declarative `Widgets`, `Inbox`, and `12`-step onboarding ([design/roam.md](../design/roam.md)).
* **Team Spaces (`v0.3.0`):** `SpaceMembershipDag`, per-Space `0600` `srx-spaces.db`, atomic `RemoveMemberAndRotate`, zero-SQLite `14 d` `BlindMailbox`, and `0 B JS` edit-confirm ([ADR-0036](../adr/0036-spaces.md)).
* **Primary crates:** `srx-kernel`, `srx-collab`, `srx-store`, `srx-relay`, `srx-policy`, `srx-kit`, `srx-ui`, `srx-web`, `srx-mobile`, `srxd`, and `srx`.
* **Detailed contracts:** Read [design/roam.md](../design/roam.md), [design/spaces.md](../design/spaces.md), and rows `FF-241`–`FF-248` and `FF-265` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2604.23560v1`](https://arxiv.org/abs/2604.23560v1) | `validate` | [crdt](../research/crdt.md) | Local-first access-control verification maps multi-principal space roles to `Cedar` rules. |
| [`2606.31759v2`](https://arxiv.org/abs/2606.31759v2) | `threat` | [crdt](../research/crdt.md) | Post-compromise revocation motivates fresh DEK rotation on member removal. |
