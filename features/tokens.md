# Feature Spec: Six-Stage Token Optimization

* **Author:** Sarvex
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Owners:** `srx-agent`, `srx-pty`, `srx-index`, `srx-llm`
* **ADRs:** [ADR-0003](../adr/0003-search.md), [ADR-0006](../adr/0006-transport.md), [ADR-0011](../adr/0011-inference.md)
* **References:** [Feature Matrix](./matrix.md) | [Headroom](../dossiers/headroom/README.md) | [RTK](../dossiers/rtk/README.md) | [Context Mode](../dossiers/context-mode/README.md) | [Caveman](../dossiers/caveman/README.md) | [LLMLingua](../dossiers/llmlingua/README.md) | [Repomix](../dossiers/repomix/README.md) | [Code2Prompt](../dossiers/code2prompt/README.md)

Sharbh cuts input and output token waste inside pure Rust. It replaces separate Node.js, Python, and CLI proxy chains with one policy-aware pipeline.

---

## 1. Six-Stage Compression Pipeline

```mermaid
flowchart LR
    Raw["Raw Tool Output or Prompt"] --> S1["Stage 1: Prefix Cache Stabilizer"]
    S1 --> S2["Stage 2: PTY Shell Filter (OSC 133)"]
    S2 --> S3["Stage 3: JSON and AST Compactor"]
    S3 --> S4["Stage 4: SQLite FTS5 Virtualizer"]
    S4 --> S5["Stage 5: Lossless CAS and read_cas_span"]
    S5 --> S6["Stage 6: Minimal Prompt and STE-100 Gate"]
    S6 --> Llm["srx-llm Transport"]
```

### Stage 1: Prefix Cache Stabilizer (`CacheAligner` Equivalent)
* Move volatile timestamps, request IDs, and ephemeral environment headers out of the prompt prefix into the live tail.
* Keep system instructions, repository trees, and `SKILL.md` stub lists byte-stable across turns.
* Project byte-stable prefixes onto Anthropic top-level `system` + `cache_control` breakpoints and OpenAI `prompt_cache_key`, merging `message_start` and `message_delta` usage counts (`cache_creation_input_tokens` billed at `1.25x`).
* Isolate local inference prefixes in volatile RAM two-slot `KvArena` (`Slot 0` for `EditPredict`, `Slot 1` for foreground) with `O(1)` longest-common-prefix reuse and an ephemeral scratch slot for `CacheRetention::None`.
* Track `cached_input_tokens`, `cache_creation_input_tokens`, `cache_miss_reason`, `kv_slot_id`, and `prefix_hash_hex` per call inside redacted `compute_receipts.ext_jcs` and `srx-audit.db`.

### Stage 2: PTY Shell Filter (`RTK` Equivalent)
* Filter verbose `OSC 133` command blocks (`cargo test`, `pytest`, `git status`, `npm test`, `docker logs`) inside `srx-pty`.
* Strip ANSI progress bars, passing-test chatter, and repeated headers while counts, paths, and failure traces stay intact.
* Target `60–90%` raw stdout reduction under `10 ms` per block without shell-alias hacks.

### Stage 3: JSON and AST Compactor (`SmartCrusher` and `Repomix` Equivalent)
* Collapse repeated JSON arrays, deduplicate schema keys, and flatten boilerplate fields in pure Rust.
* Build Tree-sitter signature skeletons for low-priority source files before full-body omission.
* Always preserve `SAFETY:` comments, public contracts, and compiler directives.

### Stage 4: SQLite FTS5/BM25 Virtualizer (`Context Mode` Equivalent)
* Index tool outputs above a configured byte threshold inside `srx-index.db` (per [ADR-0003](../adr/0003-search.md)).
* Return compact BM25-ranked snippets matched to the active task query instead of dumping raw multi-kilobyte payloads.
* Keep zero `ELv2` code and zero external `~/.context-mode` databases.

### Stage 5: Lossless `CAS` Recovery (`CCR` Equivalent)
* Write full uncompressed raw bytes of every filtered or compacted payload to local Content-Addressable Storage (`CAS`).
* Expose one native tool, `read_cas_span(hash, offset, len)`, inside `srx-agent`.
* Agents fetch exact original lines on demand instead of rerunning expensive builds or tests.

### Stage 6: Minimal Prompt, Stubs, `llguidance`, and STE-100 Boundary
* Run minimal prompt mode under `1,000` tokens against `ADEMark` "hello tax" baselines (`19.5K–120K+` in common tools).
* Lock the fixed `9`-tool `Zone 0` hybrid discovery prefix (`<= 1,400` tokens; measured `613` tokens) in `srx-agent` ([ADR-0029](../adr/0029-ptc.md)). Serve on-demand `.d.ts` stubs through `search_tools`, wrap `execute_code` output in `ToolOutputEnvelope` (`4 KiB` inline cap + `CAS` spill), and verify `>= 50%` token and round-trip reduction (plus `<= 1.00x` on `small_core`) with `cargo xtask bench codemode`.
* Extend `Code Mode` (`v0.2.0`, [ADR-0032](../adr/0032-codemode.md)) with 7-fixture `cargo xtask bench codemode` receipts (`multi_edit_checkpoint`: `0.057` token ratio, `8 -> 3` round trips; `rollback_guard`: `0.061` token ratio, `6 -> 2` round trips). Supply syntax-only `ptc_grammar.lark` via `llguidance` (`--features local-infer`) to cut `PTC_E001` fallback turns.
* Load `50–100`-token `SKILL.md` stubs at startup and expand full skill bodies only on trigger.
* Sync unchanged instruction files via SHA-256 `instruction_blob` deltas.
* Enforce structured tool payloads with `llguidance` constrained decoding on local models.
* Run optional neural prose compression (inspired by `LLMLingua-2` and `Kompress`) only on non-code prose inside `srx-llm` under VRAM leases.
* Keep terse compaction strictly inside agent-to-tool traffic. Keep all human-facing docs, PR summaries, CLI help, UI labels, and errors in ASD-STE100 Issue 9.

---

## 2. Trade-offs and Mitigations

| Risk | Mitigation |
| :--- | :--- |
| Over-compression triggers extra retry turns. | Store every raw byte in `CAS` and measure net session cost (not single-turn ratio) in `ADEMark`. |
| Dynamic edits break provider KV-cache prefixes. | Pin static context first and push diffs and tool logs to the tail. |
| Neural compression corrupts code or errors. | Block neural passes on code blocks, JSON, paths, diffs, and stack traces. |
| AST stripping drops safety invariants. | Whitelist `SAFETY:`, `INVARIANT:`, and doc-contract comments inside `Tree-sitter` queries. |

---

## 3. Verification Targets

* Run `ADEMark` (`zqkra/ademark`) out-of-process to track "hello tax" tokens, net task tokens, and cold start.
* Assert byte-exact round-trip equality between raw payloads and `read_cas_span` reads in `proptest`.
* Measure `cargo test` and `git status` filter latency under `10 ms` on 1 MB fixtures.

---

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`10.1145/1571941.1572114`](https://doi.org/10.1145/1571941.1572114) | `adopt` | [memory](../research/memory.md) | Reciprocal Rank Fusion combines ranked context spans without score calibration. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` grounds prefix pinning and KV-cache reuse across turns. |
| [`2612.21797v1`](https://arxiv.org/abs/2612.21797v1) | `validate` | [memory](../research/memory.md) | Retrieval-to-prompt diagnostics track context loss during compact packing. |
| [`2603.03305v2`](https://arxiv.org/abs/2603.03305v2) | `counterpoint` | [decoding](../research/decoding.md) | Structured-generation overhead motivates concise schemas aligned with prompts. |
