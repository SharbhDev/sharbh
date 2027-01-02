# Feature Spec: Track A Assurance and Proof-Carrying Review

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/assurance.md](../design/assurance.md) | [design/proof.md](../design/proof.md) | [design/convergence.md](../design/convergence.md) | [specs/verify.md](../specs/verify.md) | [ADR-0040](../adr/0040-convergence.md)

This document summarizes preventive Track A assurance controls, offline containment drills, and proof-carrying review units.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_assurance -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Self-Host Bootstrap Verifier | In Source (v0.0.1) | `v0.1.0` | `srx-verify`, `srx-policy`, `srx-store`, `srxd` |
| Offline Containment Drills and Signed Proof Cards | In Source (v0.0.1) | `v0.1.0` | `srx`, `srx-sandbox`, `srx-oracle`, `srx-verify` |
| Preventive Assurance and Monotonic Architecture Gates | In Source (v0.0.1) | `v0.1.0` | `srx-verify`, `srx-policy`, `srx-store`, `srx-cluster`, `srxd` |
| Cross-Repo Contracts and Causal Incident Reproducers | In Source (v0.0.1) | `v0.3.0` | `srx-verify`, `srx-vcs`, `srxd` |
<!-- srx:sync:end:feature_spec_assurance -->

* **Seven Track A controls (`v0.1.0`):** `SRX-ASSURE-01`–`03` and `05`–`08`, clean-room boundaries, bounded VCS range scans, pinned `SARIF` proof, fail-closed Wasm allowlists, and single-writer audit custody ([design/assurance.md](../design/assurance.md)).
* **Offline containment proof (`v0.1.0`):** Standalone `srx verify drill`, `sharbh.attack-proof/v1` receipts, and `0 B JS` `/contain/` showcase ([design/proof.md](../design/proof.md)).
* **Proof-carrying review and contracts (`v0.1.0`–`v0.4.0`):** `ReviewUnit` evidence seams (`ADR-0040`), cross-repo contract DAGs, causal repro slicing, and draft `HAVO` attention routing.
* **Primary crates:** `srx-verify`, `srx-oracle`, `srx-policy`, `srx-sandbox`, `srx-store`, `srx-vcs`, `srxd`, and `srx`.
* **Detailed contracts:** Read [design/assurance.md](../design/assurance.md), [design/proof.md](../design/proof.md), and rows `FF-203` and `FF-267` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Test-overfitting risks motivate blind holdout verification and proof-carrying reviews. |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | Property-based checking grounds deterministic offline containment drills. |
