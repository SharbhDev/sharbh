# ADR-0052: Delegated Policy Envelopes, Dev/Prod Loops, and Ratified A2A Contracts (`RFC-H2`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2027-01-01`
* **Scope:** `EXT_CAP_DELEGATED_POLICY_V1`, `EXT_CAP_A2A_CONTRACT_V1`, `HAVO` tail `0x0DF9..=0x0DFF`, `KERNEL_V26_DDL` (`102` tables), `inv-envelope-1..5`, `"srx_envelope_v1"` audit `ext_jcs`, tighten-only overlay verification, `A2A` `TrustRank 0` gate, `srx-telemetry` counters, `srxd` `Lane::Control` revoke, `srx envelope` and `srx ratify` CLI, and `0 B JS` `srx-web` `/envelopes` UI (`srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-verify`, `srx-agent`, `srx-telemetry`, `srxd`, `srx`, `srx-web`).

## Context

[design/envelopes.md](../design/envelopes.md) (`RFC-H2`) adds three human-ratified automation loops inside the frozen `44`-crate Track A workspace:

1. Dev/prod closed loops (`srx-bots` alerts trigger `RFC-C2` twin reproduction and queue patch proposals).
2. Company-as-a-compiler loops (scrubbed telemetry turns into hypotheses and proof proposals for human review).
3. Cross-company `A2A` contract negotiations (external counteroffers stay locked at `TrustRank 0` until human ratification).

Because `ADR-0050` advanced `srx-kernel.db` to `KERNEL_V25_USER_VERSION = 25` (`99` tables), `RFC-H2` lands additively as `KERNEL_V26_DDL` (`102` tables).

## Decision

1. **Disjoint wire contract (`0x0DF9..=0x0DFF`):** Negotiate `EXT_CAP_DELEGATED_POLICY_V1 = "delegated_policy_v1"` and `EXT_CAP_A2A_CONTRACT_V1 = "a2a_contract_v1"` inside `EXT_TAG_CAP_EXT_V2` (`0x0009`). Spend `0` primary `CapFlags` bits. Allocate opcodes `0x0DF9..=0x0DFF` in the `HAVO` tail. Append `"delegated"` to `ALLOWED_FREEZE_SCOPES`.
2. **Additive `KERNEL_V26_DDL` (`102` tables):** Add `STRICT` tables `delegated_envelopes` (`NonRewindable`), `ratification_proposals` (`Rewindable`), and `a2a_contract_negotiations` (`Rewindable`, SQL `CHECK (peer_trust_rank = 0)`) without `IF NOT EXISTS`. Add `trg_org_policy_state_delegated_monotonic` to block epoch rollback on `'delegated:*'`. Pin digests transactionally in `cas_pins` under `owner_kind = "delegated_envelope"`.
3. **Cedar deny-wins invariants (`inv-envelope-1..5`):** Enforce the `P-03` ceiling (`actionRisk >= 3`, `ForcePush`, `DeclassificationReceipt`, `OrgMdmRotate`) in `inv-envelope-1`. Block revoked, expired, exhausted, or frozen envelopes on `MintDelegatedEnvelope`, `RatifyProposal`, and `StepA2aNegotiation` in `inv-envelope-2`. Restrict mint, revoke, and ratify to human operators in `inv-envelope-3`. Require tighten-only proof on custom overlays in `inv-envelope-4`. Require a human receipt outside `AirgapLocal` for `A2A` `Ratified` state in `inv-envelope-5`.
4. **Tighten-only verification without upward links:** Expose `verify_delegated_envelope_overlay` in `srx-verify::cedar_smt`. Inside `srxd`, validate custom overlays via `srx_policy::{inspect_cedar_policies, CedarPolicyEngine::with_forbid_overlays}` so `srxd` adds zero dependency on `srx-verify`.
5. **Fast `Lane::Control` revocation and audit:** Route `CMD_DELEGATED_ENVELOPE_REVOKE` (`0x0DFC`) to `Lane::Control` so `revoke --all` finishes under `5 s` while `Lane::Review` is saturated. Record lifecycle events under `"srx_envelope_v1"` (`<= 2048` bytes) in frozen `srx-audit.db` `v1`.
6. **CLI, diagnostics, and `0 B JS` Web UI:** Add `srx envelope <mint|list|dry-run|revoke>`, `srx ratify <list|decide>`, `srx diag top` counters (`delegated_frozen`, `delegated_envelope_denials_total`), and `0 B JS` `srx-web` `GET /envelopes` with CSRF-protected `POST /envelopes/revoke-all` and `POST /ratify/<id>/<decision>`.

## Consequences

* **Positive:** Ships delegated policy envelopes, ratification queues, and `TrustRank 0` `A2A` negotiation inside `44` Track A crates with `0` new external Cargo dependencies, `0` upward `L0`–`L4` edges, `0` primary `CapFlags` bits spent, and `srx-audit.db` frozen at `user_version = 1`.
* **Trade-off:** `OQ-H2-1..3` policy defaults are now resolved: VPC `iroh`/mTLS `<= 5 s` heartbeat freeze, `7`/`14`-day proposal TTLs, and `quorum_m >= 2` team signatures for custom overlays. Operators must still deploy a local VPC relay for cross-host revocation.

## Verification

* Commit `2f47903a0`: `srx-proto` `envelopes_wire` (`2/2`, default and `--features ed25519`), `srx-policy` `envelope_policy` (`2/2`) and lib (`80/80`), `srx-kernel` `audit`, `srx-store` lib, `schema_freeze`, `kernel_v25`, `clippy -D warnings`, `srx-xtask arch check --strict`.
* Commit `d30c3afed`: `srx-verify` `cedar_smt` (`6/6`), `srx-agent` `a2a` (`3/3`), `srx-telemetry` `envelopes` (`1/1`), `clippy -D warnings`, `srx-xtask arch check --strict`.
* Commit `d66561740`: `srx-policy` `envelope_policy` (`2/2` after `inv-envelope-2-bounds` fix), `srxd` `rpc_lanes` (`8/8`) and `envelopes_rpc_e2e` (`2/2`, incl. `< 5 s` `Lane::Control` `revoke --all` with saturated `Lane::Review`), `clippy -D warnings`, `srx-xtask arch check --strict`.
* Commit `0b45f2761`: `srx-web` `envelopes_web_e2e` (`1/1`), `srx` `envelopes` CLI tests, `clippy -D warnings`, `srx-xtask arch check --strict`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policies enforce `inv-envelope-1..5` and tighten-only overlays. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` locks remote `A2A` payloads to `TrustRank 0` outside trusted control flow. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking risks motivate human ratification queues on compiler and ops loops. |
| [`in-toto` (`W2967772953`)](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Signed layout attestations ground `proof_bundle_blake3` and decision receipts. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Micro-kernel isolation keeps `srx-bots` and `srx-agent` outside `L0` `srxd` RSS bounds. |

## Cross-References

* [RFC-H2: Delegated Policy Envelopes](../design/envelopes.md)
* [HAVO Umbrella](../design/havo.md)
* [ADR-0041: Kernel Schema Ladder](./0041-schema.md)
* [ADR-0046: Edge Ingress and ScheduledGrantV1](./0046-ingress.md)
* [ADR-0050: Lane 1 Wasm Checkers and Gated OCC](./0050-checkers.md)
