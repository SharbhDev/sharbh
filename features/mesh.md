# Feature Spec: P2P Compute Mesh, Blob Swarms, and BLE Proximity

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/blobs.md](../design/blobs.md) | [design/proximity.md](../design/proximity.md) | [design/mesh.md](../design/mesh.md) | [specs/collab.md](../specs/collab.md) | [ADR-0016](../adr/0016-blobs.md) | [ADR-0018](../adr/0018-proximity.md) | [ADR-0022](../adr/0022-mesh.md)

This document summarizes content-verified blob swarms, default-off BLE 5 proximity sync, and P2P compute offload.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_mesh -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Content-Verified Blob Swarms and Compute Mesh | In Source (v0.0.1) | `v0.4.0` | `srx-collab`, `srx-remote`, `srx-llm`, `srxd`, `srx` |
| Default-Off BLE Proximity Sync | In Source (v0.0.1) | `v0.3.0` | `srx-collab`, `srx-sandbox-sys`, `srxd`, `srx` |
<!-- srx:sync:end:feature_spec_mesh -->

* **Blob distribution:** `iroh-blobs` default transport, allowlisted `BEP 19` WebSeeds, `.srx/blobs/<name>.toml` pointers, and opt-in `blob-bt` (`BEP 52`) ([ADR-0016](../adr/0016-blobs.md)).
* **BLE 5 proximity (`v0.3.0`):** Default-off desktop GATT-only `srx-proximity` worker with `ForegroundManual` TTL pairing and zero GPL `libdbus-1` ([ADR-0018](../adr/0018-proximity.md)).
* **Compute mesh (`v0.4.0`):** Default-off `srx-mesh` worker, 3-ALPN mux, decoupled `srxd` preemption, and `Cedar` peer trust rules ([ADR-0022](../adr/0022-mesh.md)).
* **Primary crates:** `srx-collab`, `srx-remote`, `srx-llm`, `srx-store`, `srx-policy`, `srx-kit`, `srxd`, and `srx`.
* **Detailed contracts:** Read [design/blobs.md](../design/blobs.md), [design/proximity.md](../design/proximity.md), [design/mesh.md](../design/mesh.md), and rows `FF-200`–`FF-202` and `FF-208`–`FF-212` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`10.1016/j.jpdc.2017.08.003`](https://doi.org/10.1016/j.jpdc.2017.08.003) | `adopt` | [crdt](../research/crdt.md) | Delta-state synchronization guides compact offline transfers over proximity and blob channels. |
| [`2406.18665v4`](https://arxiv.org/abs/2406.18665v4) | `adopt` | [decoding](../research/decoding.md) | Cost-aware routing informs federated offload scoring across personal mesh peers. |
