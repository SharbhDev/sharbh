# Feature Spec: Knowledge Outliner and Local Graph

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/outliner.md](../design/outliner.md) | [specs/surfaces.md](../specs/surfaces.md)

This document summarizes the clean-room `Apache-2.0` dual-grammar outliner, lazy local graph index, and advanced `v0.4.0` extensions.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_outliner -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Dual-Grammar Outliner and Local Backlink Graph | In Source (v0.0.1) | `v0.1.0` | `srx-editor`, `srx-index`, `srx-kit`, `srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx` |
| Datalog Queries, Spaced Repetition, and Whiteboards | In Source (v0.0.1) | `v0.4.0` | `srx-index`, `srx-editor`, `srx-kit`, `srx-wasm`, `srx-wit` |
<!-- srx:sync:end:feature_spec_outliner -->

* **Core outliner (`v0.1.0`):** Lossless Markdown block tree, daily journals, backlinks, flat queries, `BlockStack`, `expected_blake3` patch writes, passive `.edn` import, and six-surface parity ([design/outliner.md](../design/outliner.md)).
* **Advanced extension (`v0.4.0`):** Stratified Datalog queries, Org-mode grammar, integer `SM-2` spaced repetition, force Graph View, YAML Whiteboards, PDF ink sidecars, and `WASI 0.3` hooks.
* **Primary crates:** `srx-editor`, `srx-index`, `srx-kit`, `srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx-proto`, `srxd`, and `srx`.
* **Detailed contracts:** Read [design/outliner.md](../design/outliner.md) and rows `FF-229`–`FF-232` and `FF-237`–`FF-240` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`10.1002/spe.4380251203`](https://doi.org/10.1002/spe.4380251203) | `adopt` | [editor](../research/editor.md) | Rope storage keeps large block trees responsive during incremental edits. |
| [`10.1017/s0956796820000088`](https://doi.org/10.1017/s0956796820000088) | `adopt` | [editor](../research/editor.md) | Incremental dependency invalidation guides lazy backlink and query updates. |
