# RFC-H2: Delegated Policy Envelopes, Dev/Prod Loops, and Ratified A2A Contracts

* **Author:** Sarvex ☠ Jatasra (@sarvex) <sarvex.jatasra@gmail.com>
* **Version:** `0.0.1`
* **Status:** Implemented ([ADR-0052](../adr/0052-envelopes.md))
* **Date:** `2027-01-01`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [HAVO Umbrella](./havo.md) | [RFC-H1 Attention](./attention.md) | [RFC-H1B Speculate](./speculate.md) | [RFC-H1C Checkers](./checkers.md) | [Checkpoint 0C Bootstrap](./bootstrap.md) | [Review Units (RFC-A)](./review.md) | [Contracts (RFC-B)](./contracts.md) | [Reproducers (RFC-C1)](./repro.md) | [Runtime Twins (RFC-C2)](./twin.md) | [Edge Ingress](./ingress.md) | [Frontier](./frontier.md) | [Convergence](./convergence.md) | [Enterprise](./enterprise.md) | [Business Model](./business.md) | [ADR-0020: Commercial](../adr/0020-commercial.md) | [ADR-0034: Rings](../adr/0034-rings.md) | [ADR-0038: Frontier](../adr/0038-frontier.md) | [ADR-0040: Convergence](../adr/0040-convergence.md) | [ADR-0041: Schema](../adr/0041-schema.md) | [ADR-0042: Bootstrap](../adr/0042-bootstrap.md) | [ADR-0045: Attention](../adr/0045-attention.md) | [ADR-0046: Ingress](../adr/0046-ingress.md) | [ADR-0048: Twins](../adr/0048-twin.md) | [ADR-0049: Speculate](../adr/0049-speculate.md) | [ADR-0050: Checkers](../adr/0050-checkers.md) | [ADR-0052: Envelopes](../adr/0052-envelopes.md) | [Core Principles](../principles/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `A2A Negotiation State` | Finite state record for cross-company API contract proposals received through `srx-agent::a2a` at `TrustRank 0`. |
| `Curated Template` | Pre-audited policy preset (`read_only_triage`, `twin_repro_patch`, `canary_rollback_only`, `a2a_draft_negotiator`). |
| `DelegatedPolicyEnvelopeV1` | Human-signed, tighten-only Cedar policy overlay with TTL, micro-USD cap, and `< 5 s` revocation. |
| `Monotonic Revocation Epoch` | Non-rewindable `org_policy_state` counter scoped to `'delegated:*'` that blocks replay after revoke. |
| `P-03 Ceiling` | Hard rule that forbids standing delegation of `NonReversible`, `ForcePush`, `DeclassificationReceipt`, or binding external acts. |
| `Permission Scope` | Plain-English UI name for one active `DelegatedPolicyEnvelopeV1` and its allowed actions. |
| `Ratification Proposal` | Queued proof-carrying draft produced by a bounded loop that waits for human sign-off. |
| `Tighten-Only Lattice` | Overlay rule verified by `srx-verify::cedar_smt` that can restrict `baseline.cedar` but never widen it. |

---

## Overview

`RFC-H2` defines **Delegated Policy Envelopes** and three human-ratified automation loops inside the frozen `44`-crate Track A workspace:

1. **Dev/prod closed loop (`#14`):** `srx-bots` alerts (`hop_count <= 2`) trigger `RFC-C1`/`RFC-C2` twin reproduction and queue a proof-carrying patch proposal.
2. **Company as a compiler (`#15`):** Product, QA, security, and growth agents turn scrubbed telemetry into hypotheses, draft experiments, and `Proof Receipt` proposals.
3. **Cross-company A2A contracts (`#16`):** External agent counteroffers enter via `srx-agent::a2a` at `TrustRank 0` and wait for human ratification before invoking `RFC-B` `contract_batches`.

This RFC builds atop landed `RFC-A`, `RFC-B`, `RFC-C1`, `RFC-C2` ([ADR-0048](../adr/0048-twin.md)), `RFC-H1` ([ADR-0045](../adr/0045-attention.md)), `RFC-H1B` ([ADR-0049](../adr/0049-speculate.md)), Checkpoint `0C`/`0C-B` ([ADR-0042](../adr/0042-bootstrap.md)), and `ADR-0046` (`scheduled_grants`).

It targets `KERNEL_V26_DDL` (`102` tables, additive after `RFC-H1C` `KERNEL_V25_DDL` = `99` tables), spends `0` primary `CapFlags` bits, occupies the remaining `7` slots in `0x0DF9..=0x0DFF`, and keeps `srx-audit.db` frozen at `user_version = 1`.

### Distinction From `scheduled_grants` (`ADR-0046`)

`scheduled_grants` ([ingress.md](./ingress.md)) authorizes one unattended single-prompt timer or webhook execution pinned to a `prompt_blake3`. `delegated_envelopes` govern multi-step loops with tighten-only Cedar overlays, `ratification_proposals` queues, cross-company `a2a_contract_negotiations` state machines, and cross-host `EmergencyFreezeFrameV1` revocation scopes (`"delegated"`).

---

## The Problem

Autonomous production loops and external agent-to-agent negotiations fail badly without strict authority ceilings:

1. **Silent policy drift:** Ad-hoc agent prompts widen permissions over time until agents execute destructive or external acts without human review.
2. **Slow revocation:** Emergency stops trapped behind busy review queues fail to halt active loops during a 3 AM outage.
3. **Cross-company prompt injection:** Remote A2A counteroffers carry untrusted text (`TrustRank 0`) that can hijack code edits or bind legal commitments if auto-accepted.
4. **Opaque scopes:** Raw Cedar policy files confuse operators who need clear action previews, TTLs, and spend caps before they sign.

`RFC-H2` resolves all four risks with tighten-only envelopes, `< 5 s` `Lane::Control` revocation, mandatory ratification queues, and curated plain-English templates.

---

## Goals

* Enforce the `P-03` ceiling: forbid standing delegation of `ActionRisk::NonReversible`, `ForcePush`, `DeclassificationReceipt` minting, or `OrgMdm` key rotation.
* Verify tighten-only monotonicity via `srx-verify::cedar_smt` before Sharbh mints any custom overlay.
* Revoke all active envelopes within `< 5 s` via `CMD_DELEGATED_ENVELOPE_REVOKE` (`0x0DFC`, `Lane::Control`) and `org_policy_state` `'delegated:*'`.
* Route all `DevProd`, `Compiler`, and `A2aContract` outputs through `ratification_proposals` before external or protected mutation.
* Keep remote A2A payloads locked to `peer_trust_rank = 0` until a human ratifies the proposal and triggers `RFC-B` `contract_batches` (`0x0DE5..=0x0DEA`).
* Spend `0` primary `CapFlags` bits and add `0` Track A crates (`44` frozen).

## Non-Goals

* Allowing any standing envelope to authorize `NonReversible`, `ForcePush`, `DeclassificationReceipt`, or unilateral binding external commitments without a `GOVERNANCE.md` `P-03` amendment.
* Re-implementing `scheduled_grants` single-prompt timers/webhooks (owned by [ingress.md](./ingress.md), `ADR-0046`).
* Training LoRA adapters, world models, or evolving agent policies (owned by `RFC-H3`).
* Linking `Tantrh/sharbh-enterprise` code or entitlement gates inside public `Tantrh` repositories ([ADR-0020](../adr/0020-commercial.md)).
* Modifying `srx-audit.db` `user_version = 1` or exceeding `2048` bytes per `"srx_envelope_v1"` entry.

## Open Questions

* **`OQ-H2-1` (Resolved — Disconnected VPC revocation):** Propagate signed `EmergencyFreezeFrameV1` (`selector_scope = "delegated"`) over the VPC `iroh` QUIC mesh (`srx-relay` / self-hosted mTLS relay) on `Lane::Control`, backed by a `<= 5 s` fail-closed local heartbeat lease that freezes `org_policy_state` `'delegated:*'` on partition.
* **`OQ-H2-2` (Resolved — Default proposal TTL):** Expire unreviewed `ratification_proposals` fail-closed after `7` days for `DevProd` and `A2aContract`, and after `14` days for `Compiler`.
* **`OQ-H2-3` (Resolved — Custom overlay limits):** Require `quorum_m >= 2` human signatures on team workspaces for custom non-template Cedar overlays; single-maintainer local workspaces use `quorum_m = 1` with a dry-run receipt.

---

## Critical User Journeys (CUJs)

### CUJ 1: Dev/Prod Closed Loop With Dry-Run Preview

* **Given:** An operator selects curated template `twin_repro_patch` and runs `CMD_DELEGATED_ENVELOPE_DRY_RUN` (`0x0DFB`).
* **When:** The operator signs `DelegatedPolicyEnvelopeV1` (`0x0DF9`), and `srx-bots` receives an alert (`hop_count <= 2`).
* **Then:** Sharbh reproduces the alert in an `RFC-C2` twin, builds a patch proof bundle, stores a `Pending` row in `ratification_proposals` (`loop_kind = 'DevProd'`), and applies zero production changes until human ratification.

### CUJ 2: `< 5 s` Emergency Revocation at 3 AM

* **Given:** Multiple delegated loops run while `Lane::Review` is saturated.
* **When:** The operator runs `srx envelope revoke --all` (`CMD_DELEGATED_ENVELOPE_REVOKE`, `0x0DFC`, `Lane::Control`).
* **Then:** `srxd` advances `org_policy_state` `'delegated:*'` monotonically, marks all envelopes revoked, cancels active steps in `< 5 s` with zero daemon restart, and appends `"srx_envelope_v1"` to `srx-audit.db`.

### CUJ 3: Company-as-a-Compiler Ratified Experiment

* **Given:** An active `read_only_triage` or `twin_repro_patch` envelope links scrubbed `srx-telemetry` metrics to `plan_exec_links`.
* **When:** Agents emit a hypothesis, draft experiment, and `Proof Receipt`.
* **Then:** Sharbh queues the result in `ratification_proposals` (`loop_kind = 'Compiler'`) and lets a human accept or reject it via `CMD_RATIFY_PROPOSAL_DECIDE` (`0x0DFE`).

### CUJ 4: Cross-Company A2A Contract Negotiation

* **Given:** Two organizations exchange `A2aAgentCard` messages via `srx-agent::a2a` (`CallA2a`, `EXT_CAP_A2A_CONTRACT_V1`).
* **When:** A remote peer sends a counteroffer payload.
* **Then:** Sharbh stores the payload in CAS at `peer_trust_rank = 0`, advances `a2a_contract_negotiations` to `Counteroffered` or `VerifiedDraft`, and blocks `RFC-B` `contract_batches` creation until a human signs `RatifyProposal` (`inv-envelope-5`).

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
    subgraph L0["L0 Core (srxd stays under 50 MiB)"]
        PRT["srx-proto (envelopes.rs, quorum_crypto.rs)"]
        POL["srx-policy (inv-envelope-1..5, P-03 ceiling)"]
        DB["srx-store (KERNEL_V26_DDL, 102 Tables)"]
        AUD["srx-kernel (audit srx_envelope_v1)"]
        DMN["srxd (Control 0x0DFC, Review, Serial)"]
    end
    subgraph L1["L1 Agent and Verify"]
        A2A["srx-agent::a2a (TrustRank 0 Ingress)"]
        VER["srx-verify (cedar_smt, RFC-B contracts)"]
    end
    subgraph L3L4["L3-L4 Loops and Surfaces"]
        TEL["srx-telemetry and srx-web (0 B JS)"]
        BOT["srx-bots (hop_count max 2)"]
    end
    ENT["sharbh-enterprise (Optional OrgMdm Fleet Revoke)"]
    PRT --> POL
    POL --> DMN
    DMN --> DB
    DMN --> AUD
    DMN --> A2A
    DMN --> VER
    BOT --> DMN
    DMN --> TEL
    ENT -. "One-Way Consumer" .-> DMN
```

### 1. Wire Contract (`crates/srx-proto/src/envelopes.rs`, `quorum_crypto.rs`, `version.rs`)

* **Capability tokens inside `EXT_TAG_CAP_EXT_V2 = 0x0009`:** Add `EXT_CAP_DELEGATED_POLICY_V1 = "delegated_policy_v1"` and `EXT_CAP_A2A_CONTRACT_V1 = "a2a_contract_v1"`. Spend `0` primary `CapFlags` bits.
* **Opcode allocation inside `0x0DF9..=0x0DFF` (`7` slots, zero collisions):**

| Constant | Opcode | `srxd` Lane | Purpose |
| :--- | :--- | :--- | :--- |
| `CMD_DELEGATED_ENVELOPE_MINT` | `0x0DF9` | `Lane::Serial` | Validate tighten-only overlay and persist signed envelope. |
| `CMD_DELEGATED_ENVELOPE_LIST` | `0x0DFA` | `Lane::Review` | List active, expired, and revoked envelopes. |
| `CMD_DELEGATED_ENVELOPE_DRY_RUN` | `0x0DFB` | `Lane::Review` | Preview allowed actions, TTL, and micro-USD cap before signing. |
| `CMD_DELEGATED_ENVELOPE_REVOKE` | `0x0DFC` | `Lane::Control` | Emergency `< 5 s` revoke (`4` permits; supports `--all`). |
| `CMD_RATIFY_PROPOSAL_LIST` | `0x0DFD` | `Lane::Review` | List pending and decided ratification proposals. |
| `CMD_RATIFY_PROPOSAL_DECIDE` | `0x0DFE` | `Lane::Serial` | Record human ratify or reject decision with receipt digest. |
| `CMD_A2A_NEGOTIATION_STEP` | `0x0DFF` | `Lane::Serial` | Advance `TrustRank 0` A2A negotiation state machine. |

* **Freeze scope extension:** Append `"delegated"` to `ALLOWED_FREEZE_SCOPES` in `crates/srx-proto/src/quorum_crypto.rs` (`["global", "enclave", "team", "principal", "repo", "delegated"]`).
* **Versioned DTOs (`#[serde(deny_unknown_fields)]`):** `EnvelopeTemplateId`, `DelegatedPolicyEnvelopeV1`, `EnvelopeDryRunRespV1`, `RatificationProposalV1`, `A2aNegotiationStateV1`.

### 2. Storage Contract (`KERNEL_V26_DDL`, `102` Tables)

Add three `STRICT` tables and one monotonic trigger in `crates/srx-store/src/ddl.rs` after `RFC-H1C` `KERNEL_V25_DDL` (`99` tables). Omit `IF NOT EXISTS` and run `.pre-v26.bak` CoW backup (with synced regular-copy fallback on ext4 and Windows).

```sql
CREATE TABLE delegated_envelopes (
    envelope_id          BLOB PRIMARY KEY CHECK (length(envelope_id) = 16),
    workspace_id         BLOB NOT NULL CHECK (length(workspace_id) = 16),
    template_id          TEXT NOT NULL CHECK (template_id IN ('read_only_triage','twin_repro_patch','canary_rollback_only','a2a_draft_negotiator','custom')),
    tighten_cedar_blake3 BLOB NOT NULL CHECK (length(tighten_cedar_blake3) = 32),
    issuer_pubkey        BLOB NOT NULL CHECK (length(issuer_pubkey) = 32),
    signature            BLOB NOT NULL CHECK (length(signature) = 64),
    revocation_epoch     INTEGER NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
    revoked_ns           INTEGER NULL,
    max_usd_total_micro  INTEGER NOT NULL CHECK (max_usd_total_micro >= 0),
    spent_micro_usd      INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    not_before_ns        INTEGER NOT NULL,
    expires_ns           INTEGER NOT NULL CHECK (expires_ns > not_before_ns),
    created_ns           INTEGER NOT NULL
) STRICT;

CREATE TABLE ratification_proposals (
    proposal_id             BLOB PRIMARY KEY CHECK (length(proposal_id) = 16),
    envelope_id             BLOB NOT NULL CHECK (length(envelope_id) = 16),
    loop_kind               TEXT NOT NULL CHECK (loop_kind IN ('DevProd','Compiler','A2aContract')),
    proof_bundle_blake3     BLOB NOT NULL CHECK (length(proof_bundle_blake3) = 32),
    status                  TEXT NOT NULL CHECK (status IN ('Pending','Ratified','Rejected','Expired')),
    decision_receipt_blake3 BLOB NULL CHECK (decision_receipt_blake3 IS NULL OR length(decision_receipt_blake3) = 32),
    created_ns              INTEGER NOT NULL,
    decided_ns              INTEGER NULL
) STRICT;

CREATE TABLE a2a_contract_negotiations (
    negotiation_id     BLOB PRIMARY KEY CHECK (length(negotiation_id) = 16),
    peer_card_blake3   BLOB NOT NULL CHECK (length(peer_card_blake3) = 32),
    peer_trust_rank    INTEGER NOT NULL CHECK (peer_trust_rank = 0),
    state              TEXT NOT NULL CHECK (state IN ('Proposed','Counteroffered','VerifiedDraft','Ratified','Rejected','Expired')),
    contract_batch_id  BLOB NULL CHECK (contract_batch_id IS NULL OR length(contract_batch_id) = 16),
    payload_cas_blake3 BLOB NOT NULL CHECK (length(payload_cas_blake3) = 32),
    updated_ns         INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_org_policy_state_delegated_monotonic
BEFORE UPDATE ON org_policy_state
WHEN OLD.org_scope LIKE 'delegated:%'
 AND (NEW.policy_epoch < OLD.policy_epoch OR NEW.freeze_epoch < OLD.freeze_epoch)
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db org_policy_state delegated epochs are monotonic');
END;
```

* **Transactional `cas_pins`:** Pin `tighten_cedar_blake3`, `proof_bundle_blake3`, `decision_receipt_blake3`, `peer_card_blake3`, and `payload_cas_blake3` inside the same SQLite transaction.
* **Frozen `srx-audit.db` v1 namespace:** Append mint, revoke, ratify, reject, and A2A step events under `"srx_envelope_v1"` (`<= 2048` bytes, `schema_ver: 1`) in `audit_events.ext_jcs`.

### 3. Tighten-Only Cedar Lattice and `P-03` Ceiling (`inv-envelope-1..5`)

Add four actions to `crates/srx-policy/schema/srx.cedarschema`: `MintDelegatedEnvelope`, `RevokeDelegatedEnvelope`, `RatifyProposal`, and `StepA2aNegotiation`.

* **`inv-envelope-1` (`P-03` ceiling):** Forbid any delegated envelope from authorizing `ActionRisk::NonReversible`, `ForcePush`, `DeclassificationReceipt` minting, or `OrgMdm` key rotation.
* **`inv-envelope-2` (bounds):** Forbid envelope execution when `revoked == true`, `nowNs >= expiresNs`, `spentMicroUsd >= maxUsdTotalMicro`, or `org_policy_state` `'delegated:*'` is frozen.
* **`inv-envelope-3` (human-only control):** Forbid `MintDelegatedEnvelope`, `RevokeDelegatedEnvelope`, and `RatifyProposal` from `Agent`, `Worker`, `Plugin`, `TvKiosk`, `KioskViewer`, and `Observer`.
* **`inv-envelope-4` (tighten-only proof):** Require `srx-verify::cedar_smt` tighten-only verification (`forbid`-only or strictly narrower predicate) before minting any `custom` envelope overlay.
* **`inv-envelope-5` (A2A ratification gate):** Forbid `StepA2aNegotiation` from entering `Ratified` or calling `RFC-B` `contract_batches` without a human `RatifyProposal` receipt and `airgapLocal == false`.

### 4. Three Bounded Loops

* **Dev/prod closed loop (`DevProd`):** Reuse `srx-bots` `bot_sdlc_cursors` (`hop_count <= 2`, `LoopDetected`), `RFC-C1` reproducers (`0x0DBC..=0x0DBF`), `RFC-C2` twins (`0x0D99..=0x0D9C`), and `RFC-A` `ReviewUnit`. Proposals wait in `ratification_proposals`.
* **Company as a compiler (`Compiler`):** Join scrubbed `srx-telemetry` anomalies with `plan_exec_links` and `multi_repo_projects`. Draft experiments emit a `Proof Receipt` and stop at human ratification.
* **Cross-company A2A contracts (`A2aContract`):** Validate remote agent cards with `srx_agent::a2a::parse_and_validate_agent_card` (`CallA2a`). Store remote payloads strictly at `peer_trust_rank = 0`. Ratification unlocks `RFC-B` `CMD_CONTRACT_BATCH_CREATE` (`0x0DE5`).

### 5. Plain-English `Permission Scope` UX and 3 AM SRE Observability

* **Curated templates:** Ship `read_only_triage`, `twin_repro_patch`, `canary_rollback_only`, and `a2a_draft_negotiator` with plain-English summaries and mandatory dry-run preview before signing.
* **Emergency stop and safe mode:** `srx envelope revoke --all` runs on `Lane::Control` (`0x0DFC`). `srx --safe-mode` suspends all delegated loop dispatch locally.
* **Observability:** Propagate `EXT_TAG_TRACE_CTX` (`TraceId(16) || SpanId(8)`) across `srxd`, `srx-bots`, `srx-agent`, and `srx-telemetry`. Expose `delegated_envelope_denials_total` in `srx diag top`.

---

## Alternatives Considered

### Alternative A: Let Envelopes Widen `baseline.cedar` or Run `NonReversible` Actions

* **Pros:** Fewer human ratification clicks on destructive tasks.
* **Cons:** Violates `P-03` and permits irreversible blast radius from one compromised alert or prompt.
* **Reason for Rejection:** Rejected by author: enforce tighten-only Cedar overlays verified by `cedar_smt` and keep the `P-03` ceiling absolute.

### Alternative B: Reuse `scheduled_grants` Without `delegated_envelopes`

* **Pros:** Avoids three new `STRICT` tables.
* **Cons:** `scheduled_grants` pins a single prompt hash for unattended timer/webhook runs; it cannot express multi-step overlays, ratification queues, or A2A state machines.
* **Reason for Rejection:** Rejected by author: keep `ADR-0046` focused on single-prompt ingress and isolate multi-step governance in `KERNEL_V26_DDL`.

### Alternative C: Autonomous Binding Cross-Company A2A Commitments

* **Pros:** Faster external API migration negotiation.
* **Cons:** Turns `TrustRank 0` remote agent text into legal or breaking-change commitments.
* **Reason for Rejection:** Rejected by author: require `peer_trust_rank = 0` and human `RatifyProposal` before `RFC-B` `contract_batches` execution.

### Alternative D: Put `CMD_DELEGATED_ENVELOPE_REVOKE` on `Lane::Serial`

* **Pros:** Shares queue handling with mint and decide RPCs.
* **Cons:** Saturated serial or review queues delay emergency stops past `< 5 s`.
* **Reason for Rejection:** Rejected by author: place `0x0DFC` strictly on `Lane::Control` (`4` permits).

---

## Strategic Analysis Frameworks

### 1. SWOT Analysis

* **Strengths:** Composes landed `RFC-A`, `RFC-B`, `RFC-C1`, `RFC-C2`, `srx-bots`, and `srx-agent::a2a` with zero new crates.
* **Weaknesses:** Human ratification still gates final promotion, and custom Cedar overlays need `cedar_smt` validation latency.
* **Opportunities:** Gives regulated teams auditable dev/prod loops and safe cross-org API negotiation without surrendering control.
* **Threats:** Alert storms saturating `ratification_proposals` or cross-host revocation lag in disconnected VPCs.

### 2. STRIDE Threat Model

| Threat | Surface | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Forged envelope or fake peer A2A agent card. | Ed25519 signature check and `parse_and_validate_agent_card`. |
| **Tampering** | Custom overlay widens `baseline.cedar` or rewinds epoch. | `inv-envelope-4` (`cedar_smt`) and monotonic trigger. |
| **Repudiation** | Disputed ratification or silent revoke. | `"srx_envelope_v1"` hash-chained entries in `srx-audit.db`. |
| **Disclosure** | Remote A2A leaks internal secrets. | `peer_trust_rank = 0`, `AirgapLocal` deny, `LinearSecretMatcher`. |
| **DoS** | Bot loop oscillation or saturated review queue. | `hop_count <= 2` (`LoopDetected`) and `Lane::Control` `0x0DFC`. |
| **EoP** | Delegated loop runs `ForcePush` or `NonReversible`. | `inv-envelope-1` (`P-03` ceiling). |

### 3. Competitive Positioning and TCO

* **Differentiation:** Competitors grant broad standing tokens to autonomous ops agents. Sharbh provides mathematically tighten-only overlays, `< 5 s` revocation, and proof-carrying ratification queues.
* **TCO impact:** Bounded micro-USD caps and `hop_count <= 2` stop runaway alert-retry spend.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **On-call SRE:** Wants alerts reproduced in twins with safe patches waiting for one click at 3 AM, plus `srx envelope revoke --all`.
* **CISO:** Needs hard proof that standing automation cannot execute `ForcePush` or `NonReversible` acts.
* **Switching costs:** Standard Cedar policies, A2A v1.0 cards, and Git/CAS bundles remain portable.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Mitigation |
| :--- | :--- | :--- |
| Policy-widening overlay escapes validation | Critical | Fail-closed `inv-envelope-4` plus stop-loss `freeze_epoch` trigger. |
| Cross-company prompt injection in A2A payload | High | `CHECK (peer_trust_rank = 0)` plus mandatory human `RatifyProposal`. |
| Revocation blocked by saturated worker pool | Critical | `CMD_DELEGATED_ENVELOPE_REVOKE` isolated on `Lane::Control`. |

### 6. Go-to-Market (GTM) Strategy

* Ship solo `Apache-2.0` envelopes, dry-run previews, and ratification queues inside public `sharbh` (`v0.3.0+`) after `H1 -> H2` gates pass. Deliver fleet-wide `OrgMdm` envelope distribution inside private `Tantrh/sharbh-enterprise` ([enterprise.md](./enterprise.md)).

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This RFC |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policies enforce `inv-envelope-1..5` and tighten-only overlays. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` locks remote A2A payloads to `TrustRank 0` outside trusted control flow. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking risks motivate human ratification queues on compiler and ops loops. |
| [`in-toto` (`W2967772953`)](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Signed layout attestations ground `proof_bundle_blake3` and decision receipts. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Micro-kernel isolation keeps `srx-bots` and `srx-agent` outside `L0` `srxd` RSS bounds. |

---

## Detailed Implementation Plan

### Target Files to Create or Modify

1. `crates/srx-proto/src/envelopes.rs` (`Create`), `quorum_crypto.rs` (`Modify`), `version.rs` (`Modify`), `lib.rs` (`Modify`): `EXT_CAP_DELEGATED_POLICY_V1`, `EXT_CAP_A2A_CONTRACT_V1`, `0x0DF9..=0x0DFF`, `"delegated"` freeze scope, and versioned DTOs.
2. `crates/srx-policy/schema/srx.cedarschema`, `policies/baseline.cedar`, `tests/envelope_policy.rs` (`Modify`/`Create`): Four actions and `inv-envelope-1..5` (`P-03` ceiling).
3. `crates/srx-store/src/ddl.rs` and `envelopes.rs` (`Modify`/`Create`): `KERNEL_V26_DDL` (`102` tables), three `STRICT` tables, `trg_org_policy_state_delegated_monotonic`, transactional `cas_pins`.
4. `crates/srx-kernel/src/audit.rs` (`Modify`): `"srx_envelope_v1"` `ext_jcs` namespace (`<= 2048` bytes).
5. `crates/srx-verify/src/cedar_smt.rs` (`Modify`): Tighten-only overlay verifier for `inv-envelope-4`.
6. `crates/srx-agent/src/a2a.rs` (`Modify`): Wire `TrustRank 0` negotiation steps into `a2a_contract_negotiations`.
7. `crates/srxd/src/rpc_lanes.rs` and `envelopes.rs` (`Modify`/`Create`): Route `0x0DFC` (`Control`), `0x0DFA..=0x0DFB`/`0x0DFD` (`Review`), `0x0DF9`/`0x0DFE..=0x0DFF` (`Serial`).
8. `crates/srx/src/main.rs`, `crates/srx-telemetry/src/`, `crates/srx-web/src/` (`Modify`): `srx envelope mint|list|dry-run|revoke --all`, `srx ratify`, `delegated_envelope_denials_total`, and `0 B JS` `/envelopes` view.

### Verification Plan

* Run `cargo test -p srx-policy --test envelope_policy` verifying `inv-envelope-1..5` deny `NonReversible`, `ForcePush`, expired/revoked envelopes, agents, and unratified A2A steps.
* Run `cargo test -p srx-verify --test cedar_smt` with positive (tighten-only `forbid`) and negative (widened `permit`) overlays.
* Run `cargo test -p srx-store` verifying `KERNEL_V25_DDL -> KERNEL_V26_DDL` backup/rollback and `trg_org_policy_state_delegated_monotonic`.
* Verify `CMD_DELEGATED_ENVELOPE_REVOKE` halts active loops in `< 5 s` under saturated `Lane::Review`.
* Confirm `srx-xtask arch check --strict` and `srx-xtask docs check` pass with `44` crates unchanged.
