# ADR-0032: Code Mode v0.2.0 Mutations, Encrypted Resume, Trace UI, and BYO MCP

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-26`
* **Amends:** [ADR-0029](./0029-ptc.md), [ADR-0007](./0007-sandbox.md)
* **Scope:** `v0.2.0` extensions to pure-Rust `srx-ptc` `Code Mode` (`NG-1`–`NG-4`, `design/codemode.md`): sequential in-script mutations with LIFO `CAS` rollback, AEAD `srx-ptc-ckpt-v1` suspend/resume (`CapFlags::PTC_V2 = 1 << 33`, `CMD_PTC_RESUME = 0x0331`, `0x033A..=0x033C`, `KERNEL_V11_DDL` `ptc_checkpoints`), Client-plane operator controls (`CMD_PTC_ROLLBACK = 0x033D`, `CMD_PTC_READ_SPAN = 0x033E`, `srx ptc`, TUI `/ptc`, Web `/api/v1/ptc/*` and Operator forms), headless five-surface `srx-kit::ptc_trace::PtcTraceViewModel`, opt-in inbound BYO MCP (`srxd::ptc_mcp`, `srx mcp serve-ptc`), and syntax-only `ptc-js/v1` Lark grammar (`srx-llm/src/ptc_grammar.lark`).

## Context

[ADR-0029](./0029-ptc.md) ships read-only `srx-ptc` `Code Mode` inside `v0.1.0` Checkpoint `0G` (`FF-039`). Four follow-on items (`NG-1`–`NG-4`) were deferred to `v0.2.0`: mutating script orchestration, cross-restart checkpoint resume, unified multi-surface trace UI, and opt-in inbound BYO MCP plus local grammar guidance.

All four extensions keep zero new external Cargo dependencies and stay inside the frozen `44`-crate `Track A` cap (`38 + 3 + 0 + 3 = 44`).

## Decision

1. **Sequential mutations and LIFO rollback (`NG-1`):** Run local write tools inside `srx-ptc` only when `allow_mutations = true` and `AgentMode` is `Build` or `General`. Keep `Promise.all` strictly read-only (`PTC_E005_MIXED_PROMISE_ALL`). Capture per-step `CAS` pre-images (`owner_kind = "ptc_preimage"`). Roll back prior writes in reverse LIFO order on abort, deny, cancel, or budget error. Return `TurnRollbackHandle` behind `OverlayKind::UndoToast` on clean completion. Require explicit `non_reversible: true` approval for `ActionRisk::ExternalMutation`.
2. **Encrypted `CAS` suspend and resume (`NG-2`):** Allocate `CapFlags::PTC_V2 = 1 << 33` (after `OUTLINER_GRAPH_V1 = 1 << 32`). Activate `CMD_PTC_RESUME` (`0x0331`) and worker opcodes `0x033A..=0x033C` (`PTC_MAX_CHECKPOINT_BYTES = 15 MiB`). Add `PtcDiagCode::E011CheckpointDrift` (`11`). Persist metadata in `KERNEL_V11_DDL` table `ptc_checkpoints` (`24 h` TTL, single-use `approval_nonce`). Seal VM snapshots using `ring` `HKDF-SHA256` and `AES-256-GCM` with full metadata AAD and `0600` key custody (`crates/srxd/src/ptc_crypto.rs`). Purge checkpoints on `Supervisor::on_crl_revoke`.
3. **Five-surface headless trace UI and operator controls (`NG-3`):** Ship unconditionally compiled, `wasm32`-clean `PtcTraceViewModel` in `crates/srx-kit/src/ptc_trace.rs`. Strip ANSI, OSC, control, and bidi characters before `LinearSecretMatcher` redaction. Wire Desktop (`MainStage`, `DiffDrawer`, `Esc`-blocked `OverlayKind::ApprovalCard`, `OverlayKind::UndoToast`), TUI (`render_ptc_trace_lines` and `/ptc` slash commands), Web (zero-JS HTML, `/api/v1/ptc/*`, Operator-only `/workspace/daemon/ptc/{resume,rollback}` forms, zero controls on `WEB_SHARE_READONLY_V1`), Mobile (`MobilePtcTraceState` over frozen `MobileApprovalCard`), and TV kiosk read-only `StatusBar` pill (`INV-SURF-10`). Add Client-plane opcodes `CMD_PTC_ROLLBACK` (`0x033D`) and `CMD_PTC_READ_SPAN` (`0x033E`, `32 KiB` cap) and `srx ptc <status|cancel|resume|rollback|read-span>`. Keep `CMD_PTC_RUN` (`0x0330`) strictly on `Worker | Admin`.
4. **Opt-in inbound BYO MCP and local Lark grammar (`NG-4`):** Gate inbound MCP behind tighten-only `ptc.inbound_mcp_enabled = false` in `crates/srxd/src/ptc_mcp.rs` and `srx mcp serve-ptc`. Enforce bounded CRLF-safe NDJSON framing and `srx_sys` confined reads. Strip control and bidi characters before `scrub_mcp_text`. Expose strictly `search_tools` and `execute_code`, stamp every caller `TrustRank::UntrustedExternal`, force read-only execution without per-session write opt-in, and record caller identity in `srx-audit.db`. Add syntax-only `crates/srx-llm/src/ptc_grammar.lark` (with `try_stmt` parity) wired via `GrammarConstraint::Ebnf` (`--features local-infer`) with corpus parity tests against `srx-wasm`.

## Consequences

### Positive

* Enables atomic multi-step script edits with zero partial files on failure or policy deny.
* Preserves suspended approval workflows across `srxd` restarts without storing plaintext VM heaps on disk.
* Shares one headless, secret-scrubbed view model across all five Sharbh surfaces while keeping TV kiosks read-only.
* Exposes `Code Mode` to external CLI agents fail-closed and reduces `PTC_E001` fallback turns on local models.

### Negative

* `Promise.all` remains read-only; concurrent writes still require sequential `await` steps.
* External side effects (`ActionRisk::ExternalMutation`) cannot roll back automatically.
* Local grammar guidance requires `--features local-infer` and covers syntax only, never policy enforcement.

## Alternatives Considered

* **Parallel mutating `Promise.all` waves:** Rejected because concurrent writes break deterministic LIFO rollback and drift checks.
* **Plaintext checkpoint files in `CAS`:** Rejected because VM heaps can contain sensitive intermediate file data.
* **Separate per-surface trace state structs:** Rejected to avoid drift on `Esc` blocking, secret scrubbing, and TV read-only rules.
* **Enable inbound BYO MCP by default:** Rejected because external callers default to `TrustRank::UntrustedExternal`.

## Exit Trigger

Revisit this ADR when:

* `v0.4.0` enables `wasmtime >= 48.0.12` LTS AOT durable polyglot plugins (`FF-172`).
* Multi-agent remote resume requires cross-host checkpoint replication beyond one `srxd` daemon key.
* Telemetry shows `ptc_grammar.lark` drifts from `srx-wasm`'s `ptc-js/v1` parser on real workloads.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`2402.01030v4`](https://arxiv.org/abs/2402.01030v4) | `adopt` | [agents](../research/agents.md) | CodeAct motivates scriptable multi-step tool execution inside one turn. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL backs `TrustRank::UntrustedExternal` stamping on inbound BYO MCP calls. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Capability handles govern `TurnRollbackHandle` and `read_cas_span` access. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar evaluates sequential mutation and `ExternalMutation` approval policies. |
| [`2606.11817v3`](https://arxiv.org/abs/2606.11817v3) | `adopt` | [decoding](../research/decoding.md) | Constrains local grammar usage strictly to syntax, never security enforcement. |
| [`2611.29546v1`](https://arxiv.org/abs/2611.29546v1) | `threat` | [terminal](../research/terminal.md) | ParseGap drives shared corpus parity tests between `ptc_grammar.lark` and `srx-ptc`. |
| [`2603.02277v3`](https://arxiv.org/abs/2603.02277v3) | `threat` | [security](../research/security.md) | Confinement threats justify AEAD checkpoint sealing and CRL revocation purges. |

## Cross-References

* [ADR Index](./README.md)
* [ADR-0029: Pure-Rust PTC (Code Mode)](./0029-ptc.md)
* [ADR-0007: PTC and Extension Boundary](./0007-sandbox.md)
* [Code Mode v0.2.0 Design](../design/codemode.md)
* [Proto Spec](../specs/proto.md) | [Sandbox Spec](../specs/sandbox.md) | [Agent Spec](../specs/agent.md) | [Surfaces Spec](../specs/surfaces.md)
* [Feature Freeze Ledger](../features/freeze.md)
