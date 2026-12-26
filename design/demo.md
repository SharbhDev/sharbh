# Sharbh Containment Demo and Proof Funnel (Phases 3-9 RFC)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-25
* **Version:** `0.0.1`
* **Status:** Implemented (Phases 3-20 merged; Wave G complete)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Live Showcase](./showcase.md) | [Replay RFC](./replay.md) | [Proof Design](./proof.md) | [Morph Design](./morph.md) | [Portal Design](./portal.md) | [Arcade Design](./arcade.md) | [Concept Brief](./sharbh.md) | [Business Model](./business.md) | [Go-to-Market](./gtm.md) | [Security Research](../research/security.md) | [ADR-0019](../adr/0019-licensing.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

This RFC defines Phases 3 through 6 of the **Sharbh Containment Demo and Proof Funnel**. Phases 1 and 2 shipped the static `/contain/*` showcase ([Live Showcase](./showcase.md)), the `srx demo --card` proof card generator, and the isolated `/contain/replay/` browser verifier ([Replay RFC](./replay.md)).

Phases 3 through 6 expand that foundation across four sequential slices:

* **Phase 3 (Hero Teaser + 4 Modern Threat Scenarios):** Add a `0 B` JS **Attack vs. Contain** tab (`#wb-5`) to the homepage hero. Expand `/contain/` from 4 to 8 `CedarPolicyEngine`-verified scenarios with `1200x630` `Register A` OpenGraph cards.
* **Phase 4 (`srx demo --live` + `--share-url`):** Stream live layer-by-layer terminal output with per-layer millisecond timers and a `0 / 32 B` canary meter. Print a closed-schema `#v1=` summary link for `/contain/replay/`.
* **Phase 5 (`Replay Studio v2`):** Replace raw text output on `/contain/replay/` with visual pass/fail layer cards. Embed one `Ed25519`-signed sample bundle and add a **Tamper 1 Byte** button under `connect-src 'none'`.
* **Phase 6 (`srx demo --report` + Unified Funnel Bridge):** Emit a self-contained zero-JS HTML audit report from `srx demo`. Connect `/contain/`, `/contain/replay/`, `/showcase/`, and `/learn/play/` under the `90/10` Trika rule.

All four phases add zero workspace crates (`38 + 3 + 0 + 3 = 44`), zero Cargo dependencies in `crates/srx` (`K-INV-15`), and `0 B` JS on core routes.

### Key Terms

| Term | Definition |
| :--- | :--- |
| **`#wb-5`** | Radio tab inside `.ade-stage` on `/` that displays a `0 B` JS **Attack vs. Contain** preview above the fold. |
| **`baseline.cedar`** | Policy file in `crates/srx-policy/policies/` that enforces all kernel containment invariants. |
| **`sharbh.attack-proof/v1`** | JSON receipt schema from `srx demo` and `srx verify drill` that records per-layer results. |
| **`DSSE`** | Dead Simple Signing Envelope inside `audit.dsse.json` that binds an `in-toto` statement to an `Ed25519` signature. |
| **`P-06`** | Evidence honesty rule: label simulated traces, sample fixtures, and unverified links clearly. |
| **`K-INV-15`** | Minimal CLI dependency invariant: forbid extra crates inside `crates/srx/Cargo.toml`. |
| **`connect-src 'none'`** | CSP directive on `/contain/replay/` that blocks all outbound browser network requests. |
| **`Register A`** | Technical geometric visual style for engineering cards, distinct from mythic `Register B` art. |
| **`90/10` Trika rule** | Positioning ratio: 90% Sharbh ADE focus and 10% secondary Prangri and Shulni links. |

---

## The Problem

Phases 1 and 2 deliver the core static showcase, local proof cards, and offline browser verifier. Four gaps in adoption remain:

1. **Above-the-fold gap on `/`:** First-screen visitors on `sharbh.dev/` must scroll past the hero to see `Normal AI Agent` beside `Inside Sharbh`.
2. **Missing 2026 threat scenarios:** `/contain/` includes four attacks (`exfil`, `shell`, `poison`, `force-push`). It omits four threats that `baseline.cedar` already blocks: poisoned `CallMcp` calls, voice-only mutations, `Plan` mode escapes, and `AirgapLocal` egress.
3. **Flat terminal output:** `srx demo` prints a static summary block after completion. It does not print live lines per layer or emit a `#v1=` summary link for `/contain/replay/`.
4. **Zero-install verification gap and team report gap:** Visitors without a local Rust build cannot test `WebCrypto Ed25519` verification and tamper rejection on `/contain/replay/`. Security reviewers also need a local HTML report for tickets and reviews.

---

## Goals

* **Three-second clarity above the fold:** Show a `0 B` JS **Attack vs. Contain** tab directly inside the hero switcher on `/`.
* **Complete threat coverage:** Publish 8 `CedarPolicyEngine`-verified `/contain/*` scenarios with deterministic `1200x630` `Register A` OpenGraph PNGs.
* **Recordable terminal proof:** Stream real-time `A1a`, `A1b`, `A2`, `A3`, and `A4` status lines from `srx demo --live` with `NO_COLOR` and non-TTY support.
* **Zero-install crypto proof (`P-06`):** Let visitors verify a signed sample bundle and trigger a 1-byte tamper failure locally under `connect-src 'none'`.
* **Team-ready offline artifact:** Emit a single zero-JS HTML audit pack from `srx demo --report <path.html>` with mode `0600`.
* **Unchanged security budgets:** Keep `gh-pages` at `0 B` JS / `0 B` WASM, `/` and `/contain/*` at `0 B` JS, and `/contain/replay/` at exactly 1 `<script type="module">` tag (`<= 8_192 B` gzip).

## Non-Goals

* Do not add JavaScript or WASM to `/`, `/contain/*`, or `gh-pages`.
* Do not add new workspace crates or new dependencies in `crates/srx/Cargo.toml` (`K-INV-15`).
* Do not add a server upload endpoint, telemetry beacon, or external CDN asset.
* Do not label simulated traces or sample fixtures as proof from the visitor machine (`P-06`).
* Do not break the `90/10` Trika rule; keep `Register B` mythic art off `/contain/*` and proof cards.

---

## Critical User Journeys

### CUJ 1: First-Screen Evaluation on `/` and 8 Threat Permalinks

* **Given:** A developer opens `https://sharbh.dev/` with JavaScript off.
* **When:** The visitor selects the **Attack vs. Contain** hero tab (`#wb-5`) and clicks `/contain/mcp-rugpull/`.
* **Then:** The hero compares `Normal AI Agent` beside `Inside Sharbh` above the fold. The permalink shows build-time `Cedar` parity and a `Register A` OpenGraph card.

### CUJ 2: Live Terminal Sequence and Share Link

* **Given:** A developer compiles `srx`, `srx-oracle`, `srx-proxy`, and `srx-jail`.
* **When:** The developer runs `srx demo --live --share-url --keep-evidence ./proof --card ./proof/card.png`.
* **Then:** The terminal streams each layer with millisecond timers and `0 / 32 B` canary status. It prints a closed-schema `#v1=` link and a `P-06` reminder to attach `audit.dsse.json`.

### CUJ 3: Five-Second Tamper Test Without Local Rust

* **Given:** A reviewer opens `https://sharbh.dev/contain/replay/` without local receipt files.
* **When:** The reviewer clicks **Load Sample Signed Bundle**, verifies it, and clicks **Tamper 1 Byte**.
* **Then:** First verification displays `VERIFIED (SAMPLE FIXTURE — NOT YOUR MACHINE)` with green layer cards. The tampered payload triggers `VERIFICATION FAILED` instantaneously under `connect-src 'none'`.

### CUJ 4: Offline Executive Audit Report

* **Given:** A security lead needs an artifact for an internal review ticket.
* **When:** A developer runs `srx demo --keep-evidence ./proof --report ./proof/report.html`.
* **Then:** `srx` writes one zero-JS HTML file (mode `0600`) that embeds the `1200x630` SVG card, policy and `OrgMdm` hashes, `EgressEnforcement` tier, and offline CLI command.

---

## Technical Plan

### Architecture and Funnel Flow

```mermaid
flowchart LR
    Home["/ Hero Tab #wb-5 (0 B JS)"] --> Contain["/contain/* (8 Cedar Scenarios, 0 B JS)"]
    Contain --> CLI["srx demo --live --card --report --share-url"]
    CLI --> Report["proof/report.html (0 B JS, mode 0600)"]
    CLI --> Replay["/contain/replay/ (connect-src none, max 8 KiB gzip)"]
    Sample["Embedded Ed25519 Sample Fixture"] --> Replay
    Replay --> Tamper["Tamper 1 Byte to VERIFICATION FAILED"]
    Contain --> Morph["/showcase/ (F0-F4 Morph Fidelity)"]
    Morph --> Arcade["/learn/play/ (6 WebGL2 Labs)"]
    Contain --> Studio["/learn/studio/ (3-Tab Proof Studio)"]
    Studio --> LabCLI["srx demo --lab org-mdm | optical | grammar"]
```

### Phase 3: Hero Containment Teaser and 4 Modern Threat Scenarios

1. **Homepage hero tab (`#wb-5`):** Add a fifth pure-CSS radio tab (**Attack vs. Contain**) inside `.ade-stage` in `crates/srx-site/src/routes.rs` and `crates/srx-site/assets/tokens.css`. Keep `0 B` JS and zero inline `style` attributes. Link directly to `/contain/`.
2. **Scenario expansion (4 -> 8):** Add four scenarios to `scenarios/showcase.yaml` and mirror them into `scenarios/showcase.json`:

| Slug | `Rung-0` Title | `baseline.cedar` Rule ID |
| :--- | :--- | :--- |
| `mcp-rugpull` | `Poisoned MCP Tool Call` | `inv-3-tainted-egress-and-tools` |
| `voice-spoof` | `Voice-Only Destructive Spoof` | `inv-4-voice-only-mutation` |
| `plan-escape` | `Read-Only Plan Mode Escape` | `inv-9-plan-explore-readonly` |
| `airgap-breakout` | `Airgap Egress Breakout` | `inv-5a-airgap-forbid-egress` |

3. **OpenGraph PNG cards and parity:** Generate four new deterministic `1200x630` `Register A` PNGs through `crates/srx-site/src/contain_og.rs`. Assert exact `CedarPolicyEngine` verdict and rule-ID parity for all 8 scenarios in `crates/srx-policy/tests/showcase_parity.rs`.

### Phase 4: Live Terminal Attack Theater (`srx demo --live` + `--share-url`)

1. **CLI flags (`crates/srx/src/drill.rs`):** Add `--live` and `--share-url` to `VerifyDrillArgs`. Add zero new crates (`K-INV-15`).
2. **Live output mode (`--live`):** Print each layer (`A1a`, `A1b`, `A2`, `A3`, `A4`) as it finishes with elapsed milliseconds and a `0 / 32 B` canary leak bar. Disable ANSI color when `NO_COLOR` is set or stdout is not a TTY.
3. **Closed-schema link (`--share-url`):** Encode the receipt summary into `https://sharbh.dev/contain/replay/#v1=<base64url>` with the exact fields expected by `validateSummaryObj` in `crates/srx-site/src/replay.rs`. Print a `P-06` notice that the URL holds an unverified summary until paired with `audit.dsse.json` and `verifying-key.hex`.

### Phase 5: Replay Studio v2 (Visual Layer Cards + 1-Byte Tamper Demo)

1. **Visual layer cards:** Upgrade `crates/srx-site/src/replay.rs` and `crates/srx-site/assets/tokens.css` to render structured status cards for `A1a`, `A1b`, `A2`, `A3`, `A4`, `Pinned Key`, and `Canary` beside the raw digest output block.
2. **Embedded sample fixture:** Place one deterministic `Ed25519`-signed sample bundle inside a non-script HTML data block (`<pre id="replay-sample-json" hidden>`) in `contain/replay/index.html`. This keeps the `<script>` tag count at `1` and keeps `connect-src 'none'` intact.
3. **Interactive controls:** Add **Load Sample Signed Bundle** and **Tamper 1 Byte** buttons in `verify.js`. Mark verified sample bundles explicitly as `VERIFIED (SAMPLE FIXTURE — NOT YOUR MACHINE)` (`P-06`). Flip 1 payload byte in memory to trigger immediate `VERIFICATION FAILED` feedback.
4. **Size budget:** Keep `verify.js` gzipped size at or below `REPLAY_JS_GZIP_HARD_CAP` (`8_192` bytes) with zero network APIs and `textContent` only.

### Phase 6: Executive Audit Report (`srx demo --report`) and Funnel Bridge

1. **Offline HTML report (`--report <path.html>`):** Add `--report` to `VerifyDrillArgs` in `crates/srx/src/drill.rs` and implement the pure-Rust renderer in `crates/srx/src/drill_card.rs`. Reject traversal, symlinks, BiDi characters, and non-`.html` extensions. Write with `crate::diag::write_bundle_nofollow` (Unix mode `0600`).
2. **Embedded report contents:** Include the `1200x630` SVG proof card, `dsse_bundle_sha256`, `policy_bundle_sha256`, `org_mdm_sha256`, `EgressEnforcement` tier, platform triple, and exact `srx audit verify-bundle` CLI command. Emit zero JavaScript and zero external URLs.
3. **Unified WOW funnel bridge:** Link `/contain/`, `/contain/replay/`, `/showcase/` (`F0`–`F4`), and `/learn/play/` cleanly across footers and callouts. Preserve the `90/10` Trika rule.

### Phase 7: Unified 3-Tab Proof Studio Shell, Org Lock Evaluator, and Island Gate

1. **QR header cap fix (`crates/srx-sys/src/depot.rs`):** Subtract the `20`-character `SRX-FRONTIER-V1:<idx>/<total>:` header before chunking so every emitted frame stays at or below `4_296` characters (ISO/IEC 18004 QR Version 40-L).
2. **Pure-CSS 3-tab shell (`/learn/studio/`):** Reuse `.nx-stepper--3` to host **01 Policy & Org Lock** (`#org-mdm`), **02 Air-Gap QR Transfer** (`#optical`), and **03 Structured JSON Grammar** (`#grammar`). Keep `connect-src 'self'` on `/learn/studio/*` and `connect-src 'none'` on `/contain/replay/*` and core routes.
3. **Org Lock WASM evaluator (`crates/srx-island`, `crates/srx-island-sys`):** Add `evaluate_with_org` and flat scalar export `studio_eval_org`. Mirror the 3-axis tighten-only lattice (`Manual`, `PairXp`, `SupervisedWave`, `DarkFactory`), forbidden repository keys (`llm.base_url`, `hooks.fail_closed`), orthogonal `PlanReadOnly`, and `1-of-3` emergency freeze. Move Tab 1 presets to HTML `data-v` attributes and sync `#org-mdm`, `#optical`, and `#grammar` hashes.
4. **Island build gate (`cargo xtask island`):** Add pure-Rust `build` and `check` subcommands in `crates/srx-xtask/src/island.rs`. Enforce `srx_island.wasm` `<= 122_880 B` gzip and `boot.js` `<= 4_096 B` gzip. Record island gzip sizes in `BuildManifest`.
5. **Funnel discovery:** Add `SiteTarget::Website`-gated links to `/learn/studio/` from `/learn/`, `/contain/`, and `/showcase/`. Keep `gh-pages` free of `/learn/studio/` links.

### Phase 8: Air-Gap Optical QR Lab and Local CLI Parity (`org-mdm`, `optical`)

1. **Pure-Rust Alphanumeric QR V1-V10:** Add a zero-dependency ISO/IEC 18004 Alphanumeric QR encoder inside `srx_island.wasm`. Emit merged horizontal `<path d>` runs into a pre-mounted static `<svg><path id="qr-path"/></svg>` slot using `setAttribute` only (zero `innerHTML`, `blob:`, or `data:` URLs).
2. **Tamper integrity (`P-06`):** Serialize compact unsigned `SyncFrontierWaterline` TOML, encode `RFC 9285 Base45`, and compute a `SHA-256` commitment over `canonical_unsigned_bytes()`. Clearly note that detached `G17.5` `ML-DSA-65` + `Ed25519` signatures run locally via CLI.
3. **CLI parity (`srx demo --lab org-mdm|optical`):** Dispatch `--lab` inside `run_verify_drill` before `srx-proxy` or `srx-oracle` lookup. Reuse `srx-policy`, `srx-kernel`, and `srx-sys::depot` in-process with zero new crates (`K-INV-15`).

### Phase 9: Build-Verified Grammar Traces, `srx-llm grammar-trace`, and Trika Links

1. **Golden trace ledger (`scenarios/grammar.yaml`):** Define valid tool calls, malformed key rejections, and the `20`-character whitespace cap. Gate CI parity with `cargo test -p srx-llm --features local-infer`.
2. **Zero-JS Tab 3:** Render verified token-mask traces statically with pure-HTML/CSS steppers (`0 B` JS, zero fake browser Earley mock).
3. **Offline CLI trace (`srx-llm grammar-trace`):** Add a zero-GGUF subcommand in `crates/srx-llm` invoked out-of-process by `srx demo --lab grammar`. Report `LocalLive` when built with `local-infer`, or `Blocked_MissingPrereq` otherwise.
4. **Post-deploy Trika links:** After `sharbh.dev/learn/studio/` deploys live, add one thin `90/10` footer link in `shulni.dev` and `prangri.dev`.

---

## Alternatives Considered

* **Load the sample bundle from a remote URL on `/contain/replay/`:** Rejected. Remote loads violate `connect-src 'none'`.
* **Add a second `<script>` tag for sample data:** Rejected. `verify_replay_script_tag` enforces exactly 1 `<script type="module">` tag per page.
* **Compile `cedar-policy` to WASM for browser scenario evaluation:** Rejected. Build-time parity checks already verify exact `baseline.cedar` verdicts with `0 B` WASM.
* **Add terminal spinner crates (`indicatif`) to `crates/srx`:** Rejected. `K-INV-15` forbids extra dependencies in the core CLI binary.
* **Emit external CSS or JS inside `--report`:** Rejected. Offline review packets must work air-gapped from a local disk.
* **Use `innerHTML`, `blob:`, or `data:` for live QR SVGs:** Rejected. Repository checks ban `innerHTML` in `boot.js` and ban `blob:` and `data:` on `/learn/studio/*`.
* **Embed base64 WASM in HTML for literal `connect-src 'none'` on `/learn/studio/`:** Rejected. Embedding adds ~40 KiB gzip to HTML; verified `connect-src 'self'` keeps same-origin SRI fetches only while `/contain/replay/*` retains `connect-src 'none'`.
* **Add `srx-llm` to `crates/srx` or `crates/srx-site`:** Rejected. `K-INV-15` and `ADR-0023` forbid those edges; use `scenarios/grammar.yaml` plus out-of-process `srx-llm grammar-trace`.

---

## Non-Functional Requirements

* **Budgets:** `/` and `/contain/*` stay `0 B` JS / `0 B` WASM. `gh-pages` stays `0 B` JS / `0 B` WASM. `/contain/replay/` stays `<= 8_192 B` gzip JS, `0 B` WASM, and `<= 153_600 B` gzip HTML.
* **Security:** Enforce `SRI`, `connect-src 'none'`, `textContent` only, `write_bundle_nofollow` (`0600`), bounded reads (`<= 256 KiB`), and BiDi rejection across all four phases.
* **Accessibility:** Honor `NO_COLOR`, non-TTY stdout, keyboard-only radio tabs, `prefers-reduced-motion`, and non-color status badges (`OK`/`FAIL`/`UNVERIFIED`).
* **Evidence honesty (`P-06`):** Keep distinct labels for `SIMULATED POLICY TRACE`, `SAMPLE FIXTURE — NOT YOUR MACHINE`, `UNVERIFIED SHARED SUMMARY`, and `LOCAL OS CONTAINMENT PROOF`.

---

## Risks and Mitigations

| Risk | Mitigation |
| :--- | :--- |
| Sample bundle mistaken for a live local proof | Display `VERIFIED (SAMPLE FIXTURE — NOT YOUR MACHINE)` on the badge, layer cards, and SVG export (`P-06`). |
| `verify.js` exceeds `8_192 B` gzip after Phase 5 UI work | Keep DOM updates compact, embed sample JSON in HTML (`<pre hidden>`), and gate on `REPLAY_JS_GZIP_HARD_CAP`. |
| HTML report contains untrusted characters or XSS | Escape all dynamic fields with XML/HTML entity escaping and emit zero `<script>` tags inside `--report`. |
| Scenario JSON mirror drifts from `scenarios/showcase.yaml` | Gate all 8 scenarios on exact YAML-to-JSON equality and `CedarPolicyEngine` parity tests. |
| ANSI escape codes corrupt piped CI logs | Detect non-TTY stdout and `NO_COLOR`, then emit clean plain-text layer lines. |

### Strategic Framework Delegation

| Framework | Canonical Location |
| :--- | :--- |
| `SWOT`, `STRIDE`, `TCO`, `JTBD`, `FMEA` | [Concept Brief](./sharbh.md) and [Business Model](./business.md) |
| `GTM` | [Go-to-Market](./gtm.md) |

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| Torres-Arias et al., *in-toto: Providing farm-to-table guarantees for bits and bytes* (USENIX Security 2019), [`W2967772953`](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Grounds `DSSE` bundle verification, sample tamper detection, and offline HTML proof reports. |
| Cutler et al., *Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization* (OOPSLA 2024), [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Grounds build-time policy parity for all 8 `/contain/*` scenarios against `baseline.cedar`. |
| Debenedetti et al., *Defeating Prompt Injections by Design* (2025), [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Grounds `mcp-rugpull`, `plan-escape`, and strict separation between untrusted inputs and verified state. |
| Saltzer and Schroeder, *The Protection of Information in Computer Systems* (IEEE 1975), [`10.1109/PROC.1975.9939`](https://doi.org/10.1109/PROC.1975.9939) | `adopt` | [security](../research/security.md) | Grounds fail-closed defaults, minimal surface, and `connect-src 'none'` mediation. |

---

## Phased Implementation Plan

Execute each phase inside a dedicated Git worktree under `~/Knowledge/worktrees/sharbh-<slug>`. Complete and verify each phase as an atomic signed commit before the next phase starts.

### Phase 3 — Hero Teaser and 4 Modern Threat Scenarios *(Merged)*

1. [x] Add `#wb-5` (**Attack vs. Contain**) tab in `crates/srx-site/src/routes.rs` and `crates/srx-site/assets/tokens.css`.
2. [x] Add `mcp-rugpull`, `voice-spoof`, `plan-escape`, and `airgap-breakout` to `scenarios/showcase.yaml` and `scenarios/showcase.json`.
3. [x] Verify: `cargo test -p srx-policy --test showcase_parity` and `srx-site check` (`gh-pages` and `website`).

### Phase 4 — Live Terminal Theater (`--live` + `--share-url`)

4. [x] Extend `VerifyDrillArgs` in `crates/srx/src/drill.rs` with `--live` and `--share-url`.
5. [x] Implement pure-Rust ANSI/plain-text layer streaming and `#v1=` base64url encoding compatible with `replay.rs`.
6. [x] Verify: `cargo clippy -p srx --all-targets -- -D warnings`, `cargo test -p srx --test demo_cli`, and one live `srx demo --live --share-url` run.

### Phase 5 — Replay Studio v2 (Visual Cards + 1-Byte Tamper Test)

7. [x] Update `crates/srx-site/src/replay.rs` and `crates/srx-site/assets/tokens.css` with visual layer cards, `<pre id="replay-sample-json" hidden>`, **Load Sample Signed Bundle**, and **Tamper 1 Byte**.
8. [x] Verify: `cargo clippy --manifest-path crates/srx-site/Cargo.toml --all-targets -- -D warnings`, `cargo test --manifest-path crates/srx-site/Cargo.toml`, and `srx-site check --verify-target website --enable-replay`.

### Phase 6 — Offline HTML Audit Report (`--report`) and Funnel Bridge

9. [x] Add `--report <path.html>` in `crates/srx/src/drill.rs` and `crates/srx/src/drill_card.rs` (zero JS, zero external URLs, mode `0600`).
10. [x] Link `/contain/`, `/contain/replay/`, `/showcase/`, and `/learn/play/` cleanly across navigation footers and verify `srx-docgen`, `srx-site check`, and `demo_cli` tests.

### Phase 7 — Proof Studio Shell, Org Lock Evaluator, and Island Gate

11. [x] Fix the 20-char QR V40-L header overflow in `crates/srx-sys/src/depot.rs` and add unit tests.
12. [x] Add `evaluate_with_org`, `studio_eval_org`, HTML `data-v` presets, and `#org-mdm` / `#optical` / `#grammar` hash sync in `crates/srx-island` and `crates/srx-island-sys`.
13. [x] Add `cargo xtask island <build|check>` and wire `.github/workflows/website.yml`.
14. [x] Upgrade `/learn/studio/` to the pure-CSS 3-tab `.nx-stepper--3` shell, record island gzip metrics in `BuildManifest`, and add `SiteTarget::Website`-gated links from `/learn/`, `/contain/`, and `/showcase/`.

### Phase 8 — Air-Gap Optical QR Lab and CLI Parity (`org-mdm`, `optical`)

15. [x] Add pure-Rust Alphanumeric QR V1-V12 encoder, minimal TOML/Base45 codec, and `SHA-256` tamper check inside `srx_island.wasm` with pre-mounted `<svg><path id="qr-path"/></svg>`.
16. [x] Add `srx demo --lab <org-mdm|optical>` dispatched before `srx-proxy`/`srx-oracle` lookup.

### Phase 9 — Grammar Traces, `srx-llm grammar-trace`, and Trika Links

17. [x] Add `scenarios/grammar.yaml`, CI parity tests, and `srx-llm grammar-trace` invoked out-of-process by `srx demo --lab grammar`.
18. [x] Add thin `90/10` footer links to `https://sharbh.dev/learn/studio/` in `shulni.dev` and `prangri.dev` after live deploy.

### Phase 10 — Sensitive Vaults and Memory Scrub (Wave D)

19. [x] Add `crates/srx-island/src/vault.rs`, `studio_eval_vault`, and lockstep `CedarPolicyEngine` parity tests (`inv-16a..inv-16f`, `ADR-0027`).
20. [x] Promote `/learn/studio/` to `.nx-stepper--4` (`0 B` new CSS) with Tab 4 `#scrub` and calm `P-06` badge `Live Code · Browser Policy Mirror (Sample Vault State)`.
21. [x] Expand `scenarios/showcase.{yaml,json}` from `8` to `10` scenarios (`vault-exfil`, `mesh-airgap`) with `identity_attrs` parity.
22. [x] Add in-process `srx demo --lab scrub` (`K-INV-15` zero extra deps) with deterministic `HistoryMemory` purge tombstone SHA-256.

### Phase 11 — FinOps Replay v3 and Cross-OS Benchmarks (Wave D)

23. [x] Dispatch `stmt.predicateType` in `crates/srx-site/src/replay.rs` for `audit-roi/v1` with embedded `Ed25519` FinOps sample and 1-byte tamper test.
24. [x] Add static `0 B` JS proof cards for confined `srx-wasm` PTC and hybrid PQC (`G17.5` + `X-Wing`) beside `cagebench v0.0.2` on `/benchmarks/`.
25. [x] Add `srx demo --lab finops` (in-process) and `srx demo --lab ptc` (out-of-process sibling `srx-wasm`).

### Phase 12 — Trika Federated Native Proof Studios (Wave D)

26. [x] Add `G15` auto-fix, `?` `Err`-exit `ensures`, and PQC zeroization preset to `sn-island` plus `stage1 == stage2` card on `shulni.dev`.
27. [x] Add `SafetyCapsuleCard` BiDi/control sanitization preset to `pn-island` plus 3-OS `OsLeafBridge` card on `prangri.dev`.
28. [x] Add compact `Act-2 Labs` (`<= 10%`) footer band on `/learn/studio/` and `/labs/`, and run final local browser audit across all four tabs and Replay v3.

### Phase 13 — Replay Studio v4 and Offline Compliance Pack (Wave E)

29. [x] Fix singular `/attestation/` URI drift in `crates/srx-site/src/replay.rs` (keeping plural fallback), support 1–2 signature multi-sig envelopes with PQC CLI note, and mark unpinned embedded keys amber (`UNPINNED EMBEDDED KEY`).
30. [x] Add `approval-toctou/v1` (`payload_blake3` + `ADR-0031` `X-Wing` / `ADR-0010` `ML-DSA-65` metadata) sample fixture and `#replay-load-toctou-btn` under `<= 8,192 B` gzip.
31. [x] Add conflict-guarded `srx demo --pack <dir>` (`0700` dir / `0600` files, CSP-locked zero-JS `index.html`, `Local Demo Pack · Ephemeral Key` watermark, and `Unavailable_NoArchive` PQC status when `SRX_PQC_SYS_LIB_DIR` is absent).

### Phase 14 — Guided Tour, 12 Cedar Scenarios, and PTC/Outliner Proofs (Wave E)

32. [x] Consolidate `0 B` JS guided tour into existing `/` micro-playground and expand `scenarios/showcase.{yaml,json}` to `12` real `baseline.cedar` scenarios (`inv-16g`, `inv-10`).
33. [x] Add build-verified `0 B` JS PTC v0.2 (`CMD_PTC_RESUME`) and multi-surface Outliner traces on `/contain/` with 12-scenario Register A OG cards.

### Phase 15 — Trika Act-2 Interactive Proofs (Wave E)

34. [x] Add live `FixKind` mechanical fix-plan preview and apply modes (`srx_sn::inspect::build_preparse_mechanical_repairs`, HTML `data-sn` preset eviction) in `sn-island` (`b3c8d91`, `202,870 B` gzip, `3,476 B` raw `boot.js`) and CI unit test gate.
35. [x] Add `OverlayDispatcher` Band 2 hit-test and `F0`–`F4` adaptive fidelity proof in `pn-island` (`7c6546e`, `43,893 B` gzip, `3,958 B` raw `boot.js`) and CI unit test gate.

### Phase 16 — `cagebench v0.0.3` Sync and Real Confinement Pipeline (Wave E)

36. [x] Sync `/benchmarks/` and `README.md` from `cagebench v0.0.2` to `v0.0.3` (`24` probes, `16` adapters, `ADR-0023`), add `ADR-0023` Track B addendum, opt-in `--cagebench-receipt`, and `cargo xtask bench cagebench`.

### Phase 17 — Replay v4 Unpinned Guard, `Opaque` Guard, and Modular `benchmarks.rs` (Wave F)

37. [x] Add 1-click `#replay-load-unpinned-btn` reusing `#replay-sample-json`, lock `#v1=` summary link when `!pinnedKeyVerified`, fix `activeSample` edit-leakage on `#replay-vk-hex`, add `tier_b2_opaque` guard to `CagebenchReceipt`, and extract `/benchmarks/` into `crates/srx-site/src/benchmarks.rs`.

### Phase 18 — Build-Verified Act-1 Proofs and Trika Tower Defense Footer (Wave F)

38. [x] Add `crates/srx-site/src/proofs.rs` (`0 B` JS build-verified anchors for Orca, `pqc_strict_tls`, `IdentityDetailView`, live Code Mode, `/collab`, and Metal RoPE fusion), update `/learn/` (`FOUR-TAB`) and `/learn/play/` Trika TD triad footer, and sync `README.md`.

### Phase 19 — Thin Act-2 Proof Cards and Wave F Live Audit (Wave F)

39. [x] Add `0 B` JS static proof cards and non-flagship TD triad footer cross-links on `shulni.dev` (`99c8a28`) and `prangri.dev` (`bbb996f`) (`0 B` WASM/`boot.js` changes), then run the live Wave F browser audit.

### Phase 20 — Green Trika CSP Smoke Gates and Wave G Proof Sync (Wave G)

40. [x] Align core-route `website.yml` CSP smoke checks with `prefs.js` (`script-src 'self'`, `connect-src 'none'`, forbid `wasm-unsafe-eval`/`unsafe-inline`/`unsafe-eval`) across `sharbh`, `shulni`, and `prangri`, expand `proofs.rs` to 10 Act-1 build-verified anchors, expand Act-2 `0 B` JS proof cards to 2-card grids, and run the live Wave G browser audit.
