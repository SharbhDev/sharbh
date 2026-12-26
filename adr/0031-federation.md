# ADR-0031: Post-Quantum X-Wing Envelopes, Stateless Federation, and Multi-Profile Isolation

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-26`
* **Amends:** [ADR-0025](./0025-identity.md), [ADR-0027](./0027-vaults.md)
* **Scope:** `X-Wing` `envelope_ver = 2` (`identity-pqc`), stateless `OIDC/JWKS` (`EdDSA` and `ES256`) and `did:web` federation (`RFC 8628`), `Cedar` `inv-16g`, `srx-identity.db` `v3`, multi-profile isolation, `0x0D7C..=0x0D7F` RPCs, and `FF-226`–`FF-228`.

## Context

[ADR-0025](./0025-identity.md) shipped local `SrxId` core and Vaults `0`–`1`. [ADR-0027](./0027-vaults.md) added sensitive Vaults `2`–`4`, `ApprovalReceipt` gating, and `RecoveryKeySet` rotation.

Three capabilities complete the `v0.4.0` sovereign identity roadmap without adding a hosted identity server:

1. **Quantum-Resistant Recovery and Sync (`X-Wing`):** Classical `X25519` stanzas (`envelope_ver = 1`) expose recorded ciphertext to harvest-now, decrypt-later attacks. Existing `SRX-RK1-` kits already expand deterministically into an `X-Wing` seed.
2. **Stateless Enterprise Federation (`OIDC/JWKS`, `did:web`, `RFC 8628`):** Organizations want verifiable attestation links between a local `SrxId` and external issuers without running a custom Sharbh OIDC Provider or central `@handle` registry.
3. **Multi-Profile Isolation:** Operators separate work and personal identities on one host without sharing SQLite state, admin keys, or recovery kits.

## Decision

1. **`X-Wing` Hybrid Envelopes (`FF-226`, `envelope_ver = 2`):** Add opt-in `srx-collab` feature `identity-pqc` (`identity-sync` plus `srx-sandbox-sys/pqc-compsig`). Expand the existing `32 B` `SRX-RK1-` seed via `derive_recovery_xwing_seed` into `ML-KEM-768` (`64 B` keygen seed) and `X25519` (`32 B` secret key). Wrap each recipient DEK with `mlkem768_encapsulate`, ephemeral `X25519`, and `xwing_combine` (`encap_pk` = `1120 B`, public key = `1216 B`). Enforce `enforce_min_envelope_ver` unconditionally on open and reject downgrades with `EnvelopeDowngradeRejected` (`10`).
2. **Stateless Federation (`FF-227`, `Interop` Only):** Add pure-Rust `did:web` validation, `RFC 8628` device-flow validation, and stateless `OIDC/JWKS` (`EdDSA` / `OKP` `Ed25519` and `ES256` / `EC` `P-256`) JWT verification inside `srx-collab` with zero new crates. Gate `ES256` verification behind `srx-collab/identity-sync` (`ring`) and enable it in `srxd` while `srx-collab` keeps `default = []`. Reject `alg: none`, unsupported algorithms, cross-algorithm JWK mismatches, IP/loopback/traversal `did:web` hosts, expired tokens, and claim mismatches with `FederationTokenInvalid` (`11`). Enforce `Cedar` invariant `inv-16g-identity-federation-guard` on `BindFederation` to block `sourceTrustRank < 4`, `AirgapLocal`, and `TvKiosk`. Persist non-deletable `federated_bindings` in `srx-identity.db` `user_version = 3` (`BEFORE DELETE` `ABORT` trigger, revoke-only).
3. **Multi-Profile Isolation (`FF-228`):** Isolate optional named profiles under `<state_dir>/profiles/<slug>` with strict lowercase ASCII slugs (`[a-z0-9][a-z0-9_-]{0,31}`). Reject traversal, separators, symlinks, uppercase letters, and hidden characters with `ProfileIsolationViolation` (`12`). Keep separate `srx-identity.db` and `.identity-admin.seed` files per profile. Allocate Client-plane-only RPCs `CMD_ID_FEDERATION_BIND` (`0x0D7C`), `CMD_ID_FEDERATION_LIST` (`0x0D7D`), `CMD_ID_FEDERATION_REVOKE` (`0x0D7E`), and `CMD_ID_PROFILE_LIST` (`0x0D7F`). Keep `srx-audit.db` frozen at `user_version = 1`, `SRX_MOBILE_ABI_VERSION = 1`, `srx-collab` at `default = []`, and zero new crates in `Cargo.lock`.

## Consequences

### Positive

* Printed `SRX-RK1-` Recovery Kits upgrade seamlessly to hybrid `ML-KEM-768 + X25519` (`X-Wing`) without reprinting.
* Enterprise issuers bind through stateless `EdDSA` JWKS verification with zero hosted Sharbh OIDC Provider or SaaS liability.
* Operators keep isolated work and personal `SrxId` profiles on one machine with strict filesystem and symlink walls.

### Negative

* `X-Wing` encapsulation requires the excluded `srx-pqc-sys` static archive at build time (`SRX_PQC_SYS_LIB_DIR`); builds without it fail closed.
* `OIDC/JWKS` verification supports `EdDSA` (`Ed25519`) and `ES256` (`P-256` via `srx-collab/identity-sync`); legacy `RS256` or SAML issuers require an external bridge.
* Each profile manages its own device enrollment and vault epochs independently.

## Alternatives Considered

* **Host a central `id.sharbh.dev` OIDC Provider and `@handle` registry:** Rejected because uptime, abuse, moderation, and GDPR costs violate [ADR-0019](./0019-licensing.md) and [design/business.md](../design/business.md).
* **Link `srx-pqc-sys` directly into `srx-collab` default features or `srxd`:** Rejected to preserve `K-INV-15` walls and keep default `srx-collab` free of external PQC archives.
* **Share one `srx-identity.db` across profiles with a `profile_id` column:** Rejected because one SQLite bug or backup leak would expose every profile key.

## Exit Trigger

Revisit this ADR when:

* `OIDC/JWKS` federation requires `RS256` or hardware-backed `Sigstore` Fulcio online transparency verification.
* Mobile shells require `SRX_MOBILE_ABI_VERSION = 2` for native `X-Wing` key wrap or multi-profile switching.
* Automated online JWKS refresh is added behind an explicit `srx-proxy` outbound allowlist.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`2612.10400v1`](https://arxiv.org/abs/2612.10400v1) | `baseline` | [transport](../research/transport.md) | *PQC Migration in QUIC* frames FIPS 203 `ML-KEM-768` size budgets and hybrid rollout trade-offs. |
| [`10.1109/milcom67113.2026.11820137`](https://doi.org/10.1109/milcom67113.2026.11820137) | `threat` | [transport](../research/transport.md) | *Federated Key Transparency* motivates treating relays and issuers as untrusted without strict binding checks. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | *Cedar* enforces `inv-16g` (`BindFederation` trust rank, egress, and kiosk guards). |

## Cross-References

* [ADR-0025: Sharbh Identity Core and Two-Vault Sync](./0025-identity.md)
* [ADR-0027: Sensitive Identity Vaults and Recovery Rotation](./0027-vaults.md)
* [ADR-0010: Track A Post-Quantum Cryptography Trust Plane](./0010-pqc.md)
* [Sharbh Identity Design](../design/identity.md)
* [Feature Freeze Ledger](../features/freeze.md)
