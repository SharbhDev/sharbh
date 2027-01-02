# Feature Spec: Identity, Encrypted Vaults, and Federation

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/identity.md](../design/identity.md) | [specs/kernel.md](../specs/kernel.md) | [specs/collab.md](../specs/collab.md) | [ADR-0025](../adr/0025-identity.md) | [ADR-0027](../adr/0027-vaults.md) | [ADR-0031](../adr/0031-federation.md)

This document summarizes local `SrxId` identity, encrypted vault sync, and stateless federation across Sharbh crates.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_identity -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Local Cryptographic Identity and Recovery Kit | In Source (v0.0.1) | `v0.2.0` | `srx-store`, `srx-collab`, `srx-policy`, `srxd`, `srx` |
| Sensitive Policy, Secret, and History Vaults | In Source (v0.0.1) | `v0.3.0` | `srx-store`, `srx-policy`, `srx-collab`, `srxd` |
| Stateless Federation and Isolated Profiles | In Source (v0.0.1) | `v0.4.0` | `srx-store`, `srx-policy`, `srx-collab`, `srxd`, `srx` |
<!-- srx:sync:end:feature_spec_identity -->

* **Identity core (`v0.2.0`):** Local `SrxId` genesis, causal `IdLog` DAG, `SRX-RK1-` recovery kit, and Vault `0`/`1` sync ([ADR-0025](../adr/0025-identity.md)).
* **Sensitive vaults (`v0.3.0`):** Vault `2` policy apply receipts, Vault `3` static BYOK secrets, and Vault `4` scrubbed history ([ADR-0027](../adr/0027-vaults.md)).
* **Post-quantum federation (`v0.4.0`):** `X-Wing` hybrid envelopes, stateless `OIDC/JWKS`, `did:web`, and isolated multi-profile storage ([ADR-0031](../adr/0031-federation.md)).
* **Primary crates:** `srx-proto`, `srx-store`, `srx-policy`, `srx-collab`, `srx-sandbox-sys`, `srx-kit`, `srxd`, and `srx`.
* **Detailed contracts:** Read [design/identity.md](../design/identity.md) and rows `FF-217`–`FF-228` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2606.31759v2`](https://arxiv.org/abs/2606.31759v2) | `threat` | [crdt](../research/crdt.md) | Epoch key rotation supports post-compromise revocation without corrupting causal `IdLog` history. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar enforces fail-closed vault access and approval-receipt invariants. |
