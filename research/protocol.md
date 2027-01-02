# Sharbh Academic Research Protocol

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-23
* **Version:** `0.0.1`
* **Status:** Active Normative Protocol
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)

This protocol defines the research engine that builds, verifies, and updates `research/`. It replaces ad-hoc arXiv queries with one auditable pipeline powered by pure-Rust `srx-research`.

## Research Pipeline

```mermaid
flowchart LR
    Q["Multi-Channel Query Packs"] --> R["PRISMA-S Receipt Ledger"]
    R --> G["Two-Gate Triage and Trust Ladder"]
    G --> C["Local Full-Text Cache (.srx/research-cache)"]
    G --> Cat["Authoritative catalog.yaml"]
    C --> Cat
    Cat --> V["Deterministic View Render"]
    V --> Chk["Fail-Closed srx-research check"]
```

## 1. Authoritative Source and Generated Views

* `research/catalog.yaml` (`sharbh.research-catalog/v1`) is the single source of record.
* `srx-research render` generates `research/README.md`, all twelve `research/<domain>.md` briefs, `research/papers.yaml`, and `research/references.bib`.
* Do not edit generated views by hand. Update `research/catalog.yaml` and run `cargo xtask research sync`.
* `research/receipts.jsonl` (`sharbh.research-receipt/v1`) records every discovery and resolution query as append-only JSONL.

## 2. Twelve-Domain Sharbh Registry

Every admitted paper maps to exactly one primary domain slug. Every domain maps to specific Sharbh specifications and ADRs.

| Domain Slug | Title | Linked Specs and ADRs | Primary Search Blind Spots |
| :--- | :--- | :--- | :--- |
| `agents` | Coding Agents and ADE Benchmarks | `specs/agent.md`, `specs/pty.md` | Test overfitting, harness effects, scaffold bias |
| `orchestration` | Multi-Agent Orchestration and Review | `specs/kernel.md` | Coordination failures, Task DAG scheduling, merge queues |
| `security` | Agent Security, Sandboxing, and Prompt Injection | `specs/sandbox.md`, `adr/0007-sandbox.md`, `adr/0008-microvm.md` | Capability isolation, MicroVMs, stored injection, Cedar |
| `verification` | Formal Verification, Rust, and Proof Assistants | `specs/verify.md` | Aliasing models, Verus, Kani, SMT solvers, TLA+ |
| `memory` | Agent Memory and Code Indexing | `specs/agent.md`, `adr/0003-search.md` | Hybrid RRF retrieval, SCIP graphs, memory forgetting |
| `decoding` | Constrained Decoding and Local LLM Routing | `specs/agent.md`, `adr/0006-transport.md` | CFG masking bias, speculative decoding, router cost |
| `crdt` | CRDTs and Local-First Collaboration | `specs/collab.md`, `adr/0002-crdt.md` | Eg-walker, undo semantics, local-first replicas |
| `fuzzing` | Vulnerability Discovery and Fuzzing | `specs/verify.md` | Coverage-guided PBT, shrinking, corpus mutation |
| `editor` | Text Buffers, Incremental Parsing, and Code Editing | `specs/surfaces.md`, `adr/0004-buffer.md`, `adr/0001-ui.md` | Ropes, piece tables, incremental GLR parsing, edit prediction |
| `terminal` | Terminal Emulation, Escape Security, and CLI Agents | `specs/pty.md`, `adr/0005-vt.md` | VT escape injection, rendering latency, shell benchmarks |
| `transport` | QUIC, NAT Traversal, HTTP/3, and End-to-End Messaging | `specs/collab.md`, `specs/proto.md`, `adr/0006-transport.md` | IETF RFCs, hole punching, MLS group security |
| `voice` | Streaming ASR, TTS, VAD, and Full-Duplex Voice Agents | `specs/collab.md` | TDT decoders, neural codecs, turn-taking latency |

## 3. Multi-Channel Sources and Deduplication

Query scholarly literature across four channels instead of arXiv alone:

1. **arXiv API (`arxiv`):** Pin versions (`YYMM.NNNNNvN`) for preprints. Check arXiv mirror first before filing under another channel.
2. **CrossRef DOI (`doi`):** Resolve peer-reviewed venue metadata (`OOPSLA`, `POPL`, `PLDI`, `NSDI`, `ICSE`, `SIGCOMM`, `TACAS`, `ICLR`, `NeurIPS`).
3. **OpenAlex (`openalex`):** Run broad discovery queries and citation checks using `mailto=sarvex.jatasra@gmail.com`.
4. **IETF RFC Editor (`ietf-rfc`):** Resolve normative wire-protocol specifications (`RFC9000`, `RFC9114`, `RFC9420`).

Deduplicate all admitted records on `canonical_id` (`arxiv:YYMM.NNNNN`, `doi:10.xxxx/...`, or `rfc:NNNN`). `srx-research` also rejects cross-channel normalized-title duplicates (`DUPLICATE_TITLE`). Record rejected candidates inside `rejected[]` in `research/catalog.yaml` so future sweeps skip them.

## 4. Two-Gate Admission Contract

Every candidate must pass two sequential gates:

1. **Gate 1 (Relevance and Alignment):** The work must directly inform, validate, threaten, or baseline at least one concrete Sharbh crate, `specs/*.md`, or `adr/*.md` file. Off-domain work (for example RTL hardware, clinical medicine, or generic asset generation) enters `rejected[]` with a `reason_code`.
2. **Gate 2 (Evidence and Claim Depth):** The candidate must support at least one falsifiable `ClaimCard` with concrete `claim`, `evidence`, `sharbh_implication`, and an existing `target_artifact` file path.

## 5. Trust Ladder and Adjudication

Assign one Trust Tier to each record. Model memory (`T0`) and unverified rumors (`T7`) never enter the catalog.

| Tier | Source Class | Default GRADE | Admitted as Sole Anchor? |
| :--- | :--- | :--- | :--- |
| `T1` | Peer-reviewed paper, pinned arXiv preprint, IETF RFC, independent evaluation | `high` | Yes |
| `T2` | Official benchmark board, proceedings note, maintainer-adjudicated errata | `moderate` | Yes |
| `T3` | Lab technical report, system card, model card | `low` | Yes (with caveat) |
| `T4` | Third-party aggregator running its own evaluation | `low` | Yes (with caveat) |
| `T5` | Engineering record (issue, PR, security advisory, postmortem) | `low` | Yes (with caveat) |
| `T6` | Secondary host or scraper board | `very-low` | No (discovery lead only) |
| `T7` | Unreproduced social post or blog | None | No |
| `T0` | Model memory or recollection | None | No |

Record one `adjudication` (`peer-reviewed`, `preprint`, `standards-rfc`, `maintainer-adjudicated`, `reproduced-third-party`, `open-with-reproduction`, `disputed`, `withdrawn`) and one `liveness` (`active`, `superseded`, `frozen`, `retired`, `retracted`).

## 6. GRADE Confidence Rubric

Assign `grade_confidence` (`high`, `moderate`, `low`, `very-low`) and list at least one contributing domain in `confidence_domains`:

* **Default:** `tier-default`.
* **Downgrade domains:** `risk-of-bias`, `inconsistency`, `indirectness`, `imprecision`, `publication-bias`.
* **Upgrade domains:** `replicated`, `dose-response`, `admission-against-interest`.

`srx-research check` rejects any record whose `grade_confidence` exceeds its Trust Tier default without an upgrade domain.

## 7. Bounded Stopping Rule and Reuse Policy

Evaluate serial query sweeps with `cargo xtask research stop-eval` (`research_stop/v1`):

* Minimum queries per sweep: `3`; maximum queries per sweep: `25`; citation hop cap: `1`.
* Rolling window: `k = 2`; marginal yield threshold: `0.10` novel claims per evaluated candidate.
* Stop reasons: `marginal_yield_below_threshold`, `max_queries_reached`, `rate-limited`, `anti-bot-deferred`.

Check source freshness with `cargo xtask research due --class <source-class> --query <q>` before firing network calls:

* Immutable (`arxiv-versioned`, `doi-published`, `standards-rfc`, `pinned-commit`): never due again once fetched.
* `24h` TTL: `arxiv-listing`, `openalex-query`, `crossref-query`.
* `72h` TTL: `openreview-forum`, `leaderboard`, `model-card`.
* `7d` TTL: `web-spec`.

## 8. Window Coverage Ledger (`swept[]`) and CLI Mutations

Record every sweep in `catalog.yaml` under `swept[]` with `from`, `to`, `run`, `battery`, `domains`, `hits_evaluated`, `admitted`, `rejected`, and `notes`. A `targeted` or `seed` sweep never closes a `full`-battery date window.

Use the validated `srx-research` mutation subcommands instead of hand edits to `research/catalog.yaml`:

* `cargo xtask research admit --file <paper-or-array.json>` validates Trust Tier, GRADE rules, claims, artifact paths, and STE prose before admission.
* `cargo xtask research reject --id <canonical-id> --title <t> --url <u> --domain <d> --code <reason_code> --reason <text>` adds negative-dedup entries.
* `cargo xtask research record-sweep --from <YYYY-MM-DD> --to <YYYY-MM-DD> --battery full|targeted|seed --domains <d1,d2|all> --hits <n> --admitted <n> --rejected <n> --notes <text>` logs sweep coverage.

## 9. Clean-Room Local Full-Text Cache

* Run `cargo xtask research fetch --id <canonical-id> --write-digests` to download a PDF, extract text locally, and record SHA-256 digests in `catalog.yaml`.
* Files land in gitignored `.srx/research-cache/<domain>/<stem>.pdf` and `.md`.
* `srx-research` computes pure-Rust SHA-256 digests and stores metadata in `.srx/research-cache/index.json`.
* `srx-research check` fails closed if any `.pdf` file appears inside `research/`.

## 10. Pre-Commit Validation Commands

```bash
cargo xtask research sync
cargo xtask research stats
cargo xtask research check --strict
cargo xtask research audit-citations
cargo xtask research audit-coverage --strict
cargo xtask docs sync
cargo xtask docs check
```

You can also invoke these commands through the `srx research` front-door.

* `research check --strict` enforces eleven-axis domain floors: `min_domain_papers = 53`, `min_peer_reviewed = 38`, `min_recent = 39` (`2025+`), `min_adopt = 13`, `min_validate = 10`, `min_baseline = 10`, `min_multi_claim = 10`, `min_cached_pdf = 10`, `min_threat = 10`, `min_counterpoint = 10`, `require_threat`, and `require_counterpoint`.
* `.githooks/pre-commit` enforces `research check --strict`, `audit-citations`, and `audit-coverage --strict` on every commit outside worker mode.
* `research audit-coverage --strict` requires evidence sections on five normative families: `active_specs`, `subsystem_features`, `active_adrs`, `active_principles`, and `active_design`. It accepts `## 6. Evidence Base` or `## Research Evidence Base` on core principles. It also enforces a `95%` catalog citation floor and a `90%` per-domain citation floor.

## Cross-References

* [Research Index](./README.md)
* [Authoritative Catalog](./catalog.yaml)
* [Discovery Receipts](./receipts.jsonl)
* [Normative Specifications Index](../specs/README.md)
* [ADR Index](../adr/README.md)
* [Workspace Rules](../AGENTS.md)
