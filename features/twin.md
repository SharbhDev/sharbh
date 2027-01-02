# Feature Spec: Stateful Runtime Twins and Scrubbed OTLP Replay

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/twin.md](../design/twin.md) | [specs/verify.md](../specs/verify.md) | [specs/sandbox.md](../specs/sandbox.md) | [ADR-0048](../adr/0048-twin.md)

This document summarizes isolated stateful runtime twins, scrubbed trace ingestion, and clean lease teardown across all six surfaces.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_twin -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Stateful Runtime Twins and Scrubbed Trace Replay | In Source (v0.0.1) | `v0.4.0` | `srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-sandbox`, `srx-telemetry`, `srx-verify`, `srx-web` |
<!-- srx:sync:end:feature_spec_twin -->

* **Isolated twin execution (`v0.4.0`):** Delegate stateful incident replays to `Mandrh` `fork_world()` snapshots or an optional `Tier1MicroVm` behind `RuntimeTwinProvider` ([ADR-0048](../adr/0048-twin.md)).
* **Scrubbed `OTLP` ingestion (`v0.4.0`):** Strip secrets, raw bodies, and sensitive headers inside a `4 KiB` trace skeleton before any twin consumes telemetry.
* **Fail-closed containment (`v0.4.0`):** Keep every twin inside `AirgapLocal`, enforce Cedar `inv-twin-*` rules, reap stale leases at startup, and render `0 B JS` `/twin` views.
* **Primary crates:** `srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-sandbox`, `srx-telemetry`, `srx-verify`, `srxd`, `srx`, `srx-tui`, `srx-ui`, and `srx-web`.
* **Detailed contracts:** Read [design/twin.md](../design/twin.md) and row `FF-274` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | Deterministic state-reset replay informs repeatable snapshot testing inside isolated twins. |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Evaluation leakage risks motivate `AirgapLocal` isolation and scrubbed trace inputs. |
