# Feature Spec: Plugins, Customizations, and Marketplace

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/plugins.md](../design/plugins.md) | [design/marketplace.md](../design/marketplace.md) | [design/platforms.md](../design/platforms.md) | [specs/sandbox.md](../specs/sandbox.md) | [ADR-0014](../adr/0014-platforms.md) | [ADR-0015](../adr/0015-plugin.md)

This document summarizes unified `plugin.toml` packages, signed Hub taps, and marketplace discovery.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_plugins -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Signed Plugins, Skills, and Static Marketplace | In Source (v0.0.1) | `v0.1.0` | `srx-mcp`, `srx-wasm`, `srx-wit`, `srx-policy`, `srx-kernel`, `srx-kit`, `srxd`, `srx-web` |
<!-- srx:sync:end:feature_spec_plugins -->

* **Unified manifests (`v0.1.0`):** `plugin.toml` schema, RFC 8785 `JCS` digests, regular-file `BLAKE3` lockfiles, and non-rewindable trust tables ([ADR-0015](../adr/0015-plugin.md)).
* **Signed distribution (`v0.2.0`):** `DSSE`/`TUF` static Git taps, witness age-gates, and declarative foreign importers ([ADR-0014](../adr/0014-platforms.md)).
* **Discovery (`v0.2.0`–`v0.3.0`):** Static `0 B JS` Hub marketplace shards and read-only `srx-web` browse ([design/marketplace.md](../design/marketplace.md)).
* **AOT runtime (`v0.4.0`):** `WASI 0.3` `wasmtime` execution behind strict capability imports ([ADR-0007](../adr/0007-sandbox.md)).
* **Primary crates:** `srx-mcp`, `srx-wasm`, `srx-wit`, `srx-policy`, `srx-kernel`, `srx-kit`, `srxd`, `srx-web`, and `srx`.
* **Detailed contracts:** Read [design/plugins.md](../design/plugins.md) and rows `FF-167`–`FF-174` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Capability isolation bounds untrusted plugins and `WASI 0.3` host imports. |
| [`W2967772953`](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Supply-chain attestation grounds `DSSE`/`TUF` tap verification and lockfile provenance. |
