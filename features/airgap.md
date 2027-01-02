# Feature Spec: Zero-RF Air-Gap, PQC, and Offline Depots

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/airgap.md](../design/airgap.md) | [specs/sandbox.md](../specs/sandbox.md) | [specs/kernel.md](../specs/kernel.md) | [ADR-0010](../adr/0010-pqc.md) | [ADR-0017](../adr/0017-airgap.md)

This document summarizes zero-RF `AirgapLocal` verification, hybrid post-quantum TLS, and `.srx-depot/` offline transfer bundles.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_airgap -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Hybrid Post-Quantum Transport Security | In Source (v0.0.1) | `v0.2.0` | `srx-sandbox`, `srx-sandbox-sys`, `srx-policy` |
| Air-Gapped Mode and Offline Transfer Bundles | In Source (v0.0.1) | `v0.2.0` | `srx-sys`, `srx-sandbox`, `srx-store`, `srx-kernel`, `srx` |
<!-- srx:sync:end:feature_spec_airgap -->

* **Hybrid PQC trust plane:** `X25519MLKEM768` TLS 1.3 and external `-fno-lto` `srx-pqc-sys` archive behind strict ACVP KAT gates ([ADR-0010](../adr/0010-pqc.md)).
* **Offline depot bundles (`v0.2.0`):** Single `.srx-depot/` format, pre-pack `StreamingSecretScrubber`, single-use `AirgapExportReceipt`, `0700` quarantine import, and `srx doctor --airgap` ([ADR-0017](../adr/0017-airgap.md)).
* **Primary crates:** `srx-sys`, `srx-sandbox`, `srx-sandbox-sys`, `srx-policy`, `srx-store`, `srx-kernel`, `srx-onnx`, `srx-vcs`, and `srx`.
* **Detailed contracts:** Read [design/airgap.md](../design/airgap.md) and rows `FF-195`–`FF-199` and `FF-260` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`RFC9162`](https://www.rfc-editor.org/rfc/rfc9162) | `adopt` | [security](../research/security.md) | Append-only cryptographic audit receipts ground offline bundle import verification. |
| [`2605.18991`](https://arxiv.org/abs/2605.18991) | `adopt` | [security](../research/security.md) | OS-level network isolation enforces zero-RF `AirgapLocal` guarantees. |
