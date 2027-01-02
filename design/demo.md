# Sharbh Containment Demo and Proof Funnel (Phases 3-9 RFC)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-25
* **Version:** `0.0.1`
* **Status:** Implemented (Phases 3-23 merged; Wave J complete)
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

All four phases add zero workspace crates (`21 + 8 + 5 + 10 = 44`), zero Cargo dependencies in `crates/srx` (`K-INV-15`), and `0 B` JS on core routes.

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

### Phase 21 — Prangri Header Overlap Fix, 14 Act-1 Anchors, and Trika Pinball Triad (Wave H)

41. [x] Fold `Density` into `#morph-popover` on `prangri.dev` (on top of `b52e959`), expand `proofs.rs` to `14` Act-1 build-verified anchors, add `Trika 3D Tactical Pinball Triad` cross-links across `sharbh.dev`, `shulni.dev`, and `prangri.dev`, cite `9a5ce633`/`55b08ced`/`34d7387f`/`ec352b1f`, and run the live Wave H browser audit.

### Phase 22 — Trika README Parity and 16-Anchor Proof Milestone (Wave I)

42. [x] Sync `shulni/README.md` and `prangri/README.md` with Waves F–I milestones, cite `ed5a300c` on `shulni.dev` and `2e856298` on `prangri.dev`, expand `proofs.rs` to `16` Act-1 build-verified anchors (`9d25e2df`, `fca0c4be`), sync `README.md`, and run the live Wave I browser audit.

### Phase 23 — Mandrh Labs Card, F5 Optical Dual Kawase Proofs, and Zero Flagship Labels (Wave J)

43. [x] Surface `Mandrh` (`ADR-0033`, `Sharbh Vyuha` Zone-2) on `/labs/` with `MN-0..MN-3`, expand `proofs.rs` to `18` Act-1 build-verified anchors (`518db02b`, `01f49aa6`), cite Prangri `d5b67345` and `a9e1a76e`, retire all remaining `TIER-2 FLAGSHIP` eyebrows across Trika sites, and run the live Wave J browser audit.

### Phase 24 — 20 Act-1 Anchors, Pure-Rust Deploy Receipts, and Mandrh Build-Verified Site (Wave K)

44. [x] Expand `proofs.rs` to `20` Act-1 build-verified anchors (`24ddf7de`, `bb42bb66`, `bdfa27e7`), add pure-Rust `rustls` deploy and `G18` `F5` receipts on `shulni.dev` and `prangri.dev`, add a 6-crate build-verified table and `website.yml` manifest fix on `Tantrh/mandrh`, and run the live Wave K browser audit.

### Phase 25 — Full Sharbh Vyuha Narrative Overhaul (Wave L)

45. [x] Unify core concepts, features, `brand/narrative.yaml`, `brand/VOICE.md`, `design/narrative.md`, static sites, `llms.txt`, and `README.md` across all four `Sharbh Vyuha` repositories (`Sharbh`, `Shulni`, `Prangri`, and `Mandrh`), and verify all four live domains in a browser audit.

### Phase 26 — 24 Act-1 Anchors, 4-Triad Cross-Links, and Mandrh Graduated Gate Sync (Wave M)

46. [x] Expand `proofs.rs` to `24` Act-1 build-verified anchors (`c84f25fa`, `b5e63271`, `381e876a`, `a9bb8d4e`), link all four Trika 3D triads across `sharbh.dev`, `shulni.dev`, and `prangri.dev`, sync graduated `MN-0`..`MN-3.1` sub-gates on `/labs/` and `mandrh.dev`, and verify all four live domains.

### Phase 27 — 28 Act-1 Anchors and Mandrh 4-Kata Parity (Wave N)

47. [x] Expand `proofs.rs` to `28` Act-1 build-verified anchors (`a6eb8d56`, `5c6f5f32`, `83d1671e`, `25c470e7`), sync Mandrh's 4-kata count dynamically with a `5-Min Quickstart` hero CTA, and verify live `mandrh.dev` and `sharbh.dev` deployments.

### Phase 28 — 32 Act-1 Anchors, Mandrh Federated Studio Link, and Stage 2/M2 Proofs (Wave O)

48. [x] Expand `proofs.rs` to `32` Act-1 build-verified anchors (`dd9c2616`, `466ffa81`, `702d55da`, `00f02aca`), link `Mandrh Compartment Studio` on `/learn/studio/` and `/labs/`, cite Shulni `2d819a4` (`SN-MEM-01/03/04`, `Str` slices, `F32`/`F64`) and Prangri `M2` controls (`d3c506a`, `052fb33`), and verify all four live domains.

### Phase 29 — 36 Act-1 Anchors, Tantrh Parity, and Hardening Proofs (Wave P)

49. [x] Expand `proofs.rs` to `36` Act-1 build-verified anchors (`4c03b8bc`, `5af99777`, `87a1e741`, `caa2f827`), align `Tantrh` (`/company/tantrh`) LinkedIn posture across `Prangri` and `Mandrh`, cite `sn-xtask` and `M2` hardening waves, and verify all four live domains.

### Phase 30 — 40 Act-1 Anchors, Mandrh SRI Cache-Busting, and Vyuha Wave Q Proofs (Wave Q)

50. [x] Expand `proofs.rs` to `40` Act-1 build-verified anchors (`2a1712536`, `105ea6dca`, `ece3e6cea`, `46272e5bc`), cache-bust `prefs.js?v=<hash>` on `mandrh.dev`, cite `sn-verify` and `pn-web`/`pn-sbc` hardening waves, and verify all four live domains.

### Phase 31 — 44 Act-1 Anchors, Mandrh Airlock/QOI/Scene Proofs, and Vyuha Wave R Sync (Wave R)

51. [x] Expand `proofs.rs` to `44` Act-1 build-verified anchors (`b312784f8`, `fb170e935`, `94a377c95`, `c46a20f30`), sync Mandrh airlock/QOI/scene/`10`-kata proofs, sync Shulni `sn-bridge`/`sn-lsp` hardening and GBNF guard proofs, sync Prangri `M3A` `PaintContext` and Billiards Quartet proofs, and verify all four live domains.

### Phase 32 — 48 Act-1 Anchors, 972-Dossier Full Budget, and Vyuha Wave S Sync (Wave S)

52. [x] Expand `proofs.rs` to `48` Act-1 build-verified anchors (`226d0236c`, `1629287b3`, `90c75ae80`, `e88f126a9`), bump `GH_PAGES_FULL_MAX_BYTES` to `96 MB` for `972` dossiers, fix Prangri `23`-gate ledger assertions, and sync all five live Tantrh domains.

### Phase 33 — 52 Act-1 Anchors, PBR v2 Flagship Fix, and Vyuha Wave T Sync (Wave T)

53. [x] Expand `proofs.rs` to `52` Act-1 build-verified anchors (`fe2631f4e`, `46cb60b57`, `96c4341e5`, `92612b527`), fix Prangri `pn-flagship` `bowl.rs` `ParticleDraw::streak`, and sync all five live Tantrh domains.

### Phase 34 — 56 Act-1 Anchors, Tantrh fmt Unblock, and Vyuha Wave U Sync (Wave U)

54. [x] Expand `proofs.rs` to `56` Act-1 build-verified anchors (`868ed9ef5`, `74d6607c2`, `ec0c8da8c`, `d387e5b3d`), run `cargo fmt` on `Tantrh/tantrh` `tn-site`, and sync all five live Tantrh domains.

### Phase 35 — 60 Act-1 Anchors, tools/ Relocation CI Fix, and Vyuha Wave V Sync (Wave V)

55. [x] Expand `tools/srx-site/src/proofs.rs` to `60` Act-1 build-verified anchors (`5f9837479`, `8436aadee`, `5abfabfa6`, `5559a293a`), update sibling `website.yml`/`pages.yml` paths to `tools/srx-font` and `tools/srx-brand`, and sync all five live Tantrh domains.

### Phase 36 — 64 Act-1 Anchors, Diff-Comments/Burst-Guard Proofs, and Vyuha Wave W Sync (Wave W)

56. [x] Expand `tools/srx-site/src/proofs.rs` to `64` Act-1 build-verified anchors (`8c4fa9e72`, `4f6bbfb3b`, `2b89c3a27`, `b129c684c`), align `12` offline katas across all `tantrh.com` stage panes and product cards, and sync all five live Tantrh domains.

### Phase 37 — 68 Act-1 Anchors, 52-Game Neon Maze Quartet, and Vyuha Wave X Sync (Wave X)

57. [x] Expand `tools/srx-site/src/proofs.rs` to `68` Act-1 build-verified anchors (`72d85a41d`, `94ba11d0b`, `f3278172c`, `faea464c5`), register `"bots"` in `guide_eyebrow`, sync `980` dossiers and the `52`-game Neon Maze Quartet across `tantrh.com`, and verify all five live Tantrh domains.

### Phase 38 — 72 Act-1 Anchors, PBR v3 + 52 Katas, 996 Dossiers, and Vyuha Wave Y Sync (Wave Y)

58. [x] Expand `tools/srx-site/src/proofs.rs` to `72` Act-1 build-verified anchors (`4f6d49083`, `8011136c5`, `b7ba05c3a`, `74559183f`), align `996` dossiers and `13` offline katas (`52` total) across `tantrh.com`, and verify all five live Tantrh domains.

### Phase 39 — 76 Act-1 Anchors, 56-Game Light-Cycles Quartet, and Vyuha Wave Z Sync (Wave Z)

59. [x] Expand `tools/srx-site/src/proofs.rs` to `76` Act-1 build-verified anchors (`574b2ce6f`, `b5e145f47`, `bb0aaeefd`, `b665130d9`), sync the `56`-game `14`-genre 3D Light-Cycles Quartet, Shulni Stage 2 contract parity, and Mandrh `uart_console`/`virtio_blk` across `tantrh.com`, and verify all five live Tantrh domains.
60. [x] Expand `tools/srx-site/src/proofs.rs` to `80` Act-1 build-verified anchors (`77b48aa3b`, `625309a9f`, `9f9f08a75`, `6896a8abf`), fix `srx-site`/`srx-xtask` `rustfmt` drift, sync `1,004` clean-room dossiers, Shulni `ADR-0009` oracle retirement, Prangri `DisplayOp v2`/`GlyphProvider`/`pn-island`, and Mandrh `acpi_dmar`/`initrd_cpio`/`quote_cache`/`virtio_rng`/native release pipeline across `tantrh.com`, and verify all five live Tantrh domains.
61. [x] Expand `tools/srx-site/src/proofs.rs` to `84` Act-1 build-verified anchors (`e9d38a3ea`, `b89a506ae`, `1842c64c6`, `50d23780d`), register `browser`/`hardening`/`spaces` guide eyebrows in `tools/srx-site/src/routes.rs`, fix `Tantrh/tantrh` `deploy.yml` `tools/srx-font` sparse-checkout path, sync exact kata counts (`16`/`16`/`15`/`15`) and Wave AB pillar milestones across `tantrh.com`, and verify all five live Tantrh domains.
62. [x] Expand `tools/srx-site/src/proofs.rs` to `88` Act-1 build-verified anchors (`c78f66739`, `4661d3ef6`, `a95cc2f05`, `9f9bdbfb5`), fix `tools/srx-docgen` formatting drift, sync 64-game / 64-kata Vyuha Quartet parity (`16` offline katas on all four pillars) and Wave AC pillar milestones across `tantrh.com`, and verify all five live Tantrh domains.
63. [x] Expand `tools/srx-site/src/proofs.rs` to `92` Act-1 build-verified anchors (`e152e071a`, `e5bd364f6`, `b8fc81d77`, `bd6ec0077`), sync `1,012` clean-room dossiers, exact kata counts (`16`/`16`/`17`/`17`), and Wave AD pillar milestones across `tantrh.com`, and verify all five live Tantrh domains.
64. [x] Expand `tools/srx-site/src/proofs.rs` to `96` Act-1 build-verified anchors (`0ce3c7278`, `0a62499e0`, `8b5643f86`, `5570c45e8`), sync exact kata counts (`17`/`17`/`17`/`18`) and Wave AE pillar milestones across `tantrh.com`, and verify all five live Tantrh domains.
65. [x] Expand `tools/srx-site/src/proofs.rs` to `100` Act-1 build-verified anchors (`db6400291`, `100247cbf`, `ba6b9dece`, `254720677`), fix `Tantrh/shulni` `sn-xtask` formatting drift, sync exact kata counts (`18`/`17`/`17`/`18`) and Wave AF pillar milestones across `tantrh.com`, and verify all five live Tantrh domains.
66. [x] Expand `tools/srx-site/src/proofs.rs` to `104` Act-1 build-verified anchors (`97c30363a`, `83992f090`, `1ba2706e1`, `2217e07d1`), sync `1,013` clean-room dossiers, `72`-game / `72`-kata quartet parity (`18`/`18`/`18`/`18`), fix `Tantrh/mandrh` Ubuntu 26.04 `qemu-system-arm` CI, and verify all five live Tantrh domains.
67. [x] Expand `tools/srx-site/src/proofs.rs` to `108` Act-1 build-verified anchors (`1aabb6841`, `788f859e0`, `5a089a343`, `70af76ce0`), sync `1,029` clean-room dossiers, exact kata counts (`19`/`19`/`18`/`18`), `Substrate-K` `K1`–`K5`, and Wave AH pillar milestones across `tantrh.com`, and verify all five live Tantrh domains.
68. [x] Expand `tools/srx-site/src/proofs.rs` to `112` Act-1 build-verified anchors (`c6ae5a3fd`, `158acd60b`, `ba54a1ba2`, `cd8395c80`), register `"convergence"` in `guide_eyebrow`, sync `1,045` clean-room dossiers, `76`-game / `76`-kata quartet parity (`19`/`19`/`19`/`19`), PBR v5 hero rigs, Shulni `ADR-0011`, Prangri `M3B Batch 8` (`58/58`), and Mandrh `K8` VMID / `AF_UNIX FramePull` across `tantrh.com`, and verify all five live Tantrh domains.
69. [x] Expand `tools/srx-site/src/proofs.rs` to `116` Act-1 build-verified anchors (`04fb39af1`, `e2456bf4d`, `4e3591f4e`, `e2aadcdfc`), sync `1,053` clean-room dossiers, exact kata counts (`20`/`20`/`20`/`19`), PBR v6 rain ripples/Fresnel plasma, Shulni `libFuzzer`/UBSan and worker LSP delegation, Prangri `kit-driver` adapters, and Mandrh `Substrate-K K10-K11` across `tantrh.com`, and verify all five live Tantrh domains.
70. [x] Expand `tools/srx-site/src/proofs.rs` to `120` Act-1 build-verified anchors (`5db6a0a5a`, `94e9fc4fb`, `c1549329e`, `86875b925`), sync `1,061` clean-room dossiers, `80`-game / `80`-kata quartet parity (`20`/`20`/`20`/`20`), Mandrh `Substrate-K K12–K13` SMP EL2, Shulni `sn-sys` spool wire emitters, Prangri `kit-driver` native fonts + `/cookbook-pn-kit/`, and light-mode hero-mark emblems across `tantrh.com`, and verify all five live Tantrh domains.
71. [x] Expand `tools/srx-site/src/proofs.rs` to `124` Act-1 build-verified anchors (`61d497705`, `779f4882c`, `f5fc96826`, `98d4ba254`), sync `84`-game / `84`-kata quartet parity (`21`/`21`/`21`/`21` with `Cyber`/`Forge`/`Prism`/`Summit Meteor`), `KERNEL_V15_DDL`, Wave 5N `NavHistory`, Shulni `sn-lsp` `in-process-oracle` gate, and Mandrh `Substrate-K K14` nested S1+S2 MMU / `HPFAR_EL2` / hardware GICv2 `GICH`/`GICV` vIRQ across `tantrh.com`, and verify all five live Tantrh domains.
72. [x] Expand `tools/srx-site/src/proofs.rs` to `128` Act-1 build-verified anchors (`2960e8545`, `acfcb27f3`, `07269c10d`, `5eaee760a`), sync `1,069` clean-room dossiers, `88`-game / `88`-kata quartet parity (`22`/`22`/`22`/`22` with `Cyber`/`Forge`/`Prism`/`Summit Missile`), Prangri `63/63` M3B catalog, Shulni `t-v04-oracle-decouple`, `PBR v7`, and Mandrh `Substrate-K K15–K18` (`VirtIO 1.2` DMA, `FDT v17 DTB`, `PSCI 0.2`, trapped `vUART`) across `tantrh.com`, and verify all five live Tantrh domains.
73. [x] Expand `tools/srx-site/src/proofs.rs` to `132` Act-1 build-verified anchors (`b4a1bf9d2`, `dbcaf198f`, `f8a0bfd78`, `398f914cc`), sync `1,077` clean-room dossiers, `92`-game / `92`-kata quartet parity (`23`/`23`/`23`/`23` with `Cyber`/`Forge`/`Prism`/`Summit Lander`), `PBR v8`, Prangri `M3B Batch 10` `68/68` catalog, `SN-ASSURE`/`PN-ASSURE`/`MN-ASSURE`, Shulni multi-CC DDC and worker LSP, and Mandrh `Substrate-K K19–K21` with live ARM `SMMUv3` `IOMMU` across `tantrh.com`, and verify all five live Tantrh domains.
74. [x] Expand `tools/srx-site/src/proofs.rs` to `136` Act-1 build-verified anchors (`442ec1b21`, `353ef5462`, `038ed8c15`, `2282233d4`), sync `1,085` clean-room dossiers, `Cyber Viper` Kata 24 on Sharbh (exact `24`/`23`/`23`/`23` kata counts), Shulni complete worker LSP delegation (`8cf014db2`), and Mandrh `Substrate-K K22` `PCIe ECAM` + `SMMUv3` Stage-2 `STE` binding (`df3f70cfd`) across `tantrh.com`, and verify all five live Tantrh domains.
75. [x] Expand `tools/srx-site/src/proofs.rs` to `140` Act-1 build-verified anchors (`69f891e56`, `6330f14f5`, `768584de2`, `b19fa68e7`), sync `13/13` Prangri mobile widget wiring, `Forge Viper` Kata 24 on Shulni (exact `24`/`24`/`23`/`23` kata counts), Prangri `M3B Batches 9-10` in `WorkbenchM3bChrome`/`PnKitHost` with RGBA readback and `FfiFaultRing`, and Mandrh `Substrate-K K23` PCIe `virtio-rng` DMA + `SMMUv3` `F_TRANSLATION` + `HostStatusV2`/`WorldForkV2` + `MN-ASSURE-04`/`05` across `tantrh.com`, and verify all five live Tantrh domains.
76. [x] Expand `tools/srx-site/src/proofs.rs` to `144` Act-1 build-verified anchors (`8e2fa85fa`, `aa406aa9a`, `2db73e80c`, `7093efee8`), sync `1,109` clean-room dossiers, `96`-game / `96`-kata `Viper` quartet parity (`24`/`24`/`24`/`24`), `PBR v10`–`v11` HDR/AgX, Prangri `M3B Batch 11` `73/73` catalog + `PN-ASSURE-01..06`, Shulni `SN-ASSURE-01`/`03` + `3-CC` C23 DDC + `studio-wasm` flat exports, and Mandrh `Substrate-K K24–K25` driver-VM passthrough/crash quarantine/SMMUv3 VMID rebind + `MN-ASSURE-02`/`03` across `tantrh.com`, and verify all five live Tantrh domains.
77. [x] Expand `tools/srx-site/src/proofs.rs` to `148` Act-1 build-verified anchors (`47d232676`, `13a2e5d60`, `fd846fa1b`, `752ed78b1`), sync `100`-game / `100`-kata `Vortex` quartet parity (`25`/`25`/`25`/`25`), 3D Foundry favicons + `foundry-hero` backdrop, pinned `Roboto v2.138` / `Go Mono`, pure-Rust `exaone`/`ernie4_5` GGUF, live `A2A`/`LSP` streams, Orca worker dispatch, Prangri `M3B Batch 12` `78/78` + canonical zero-JS website components + `PN-ASSURE-05` + `M20`, Shulni `sn-verify` v1.33/v2.30 + `G2` Run 24 + `cargo-binstall`, and Mandrh `Summit Vortex` + Kata 25 + font edge-cache CI fix across `tantrh.com`, and verify all five live Tantrh domains.
78. [x] Expand `tools/srx-site/src/proofs.rs` to `152` Act-1 build-verified anchors (`dde3c1d4f`, `bcbac26ae`, `2d90a04c5`, `6d0b72186`), sync `104`-game / `104`-kata `Dig` quartet parity (`26`/`26`/`26`/`26`), live `QOI`/`PNG` `/browser` frames, `CMD_SDLC_*` RPC handlers + Item 14 convergence suites, `SRX-ASSURE-07` Wasm section-8 guard, optical TOML leading-zero guards across Sharbh/Shulni/Prangri, and Mandrh `Substrate-K K26–K27` (`4 KiB L3` SMMUv3 `F_PERMISSION` + `EVENTQ` `SPI 106` preemption and live quarantine) across `tantrh.com`, and verify all five live Tantrh domains.
79. [x] Expand `tools/srx-site/src/proofs.rs` to `156` Act-1 build-verified anchors (`0b6e56423`, `e3d4db36c`, `f3e3b98ae`, `0354138f3`), sync Wave 21 `Cyber Defend` and `Forge Defend` Kata 27 (`27`/`27`/`26`/`26`), `PBR v11.1`, `78/78` Batch 12 live Settings parity, `exaone-moe`/`dots1` GGUF, Wave 5S editor, `61/61` v1.0.0 GA backlog, `M1` immutable SHA-256 CSS and manifest v2, `SN-ASSURE-04`/`06`, `PN-ASSURE-04`/`05`, `MN-ASSURE-01`/`06`, Mandrh `Substrate-K K28` PCIe MSI-X `GICv2M` + `CMD_SYNC` `SPI 108`, and hashed CSS `website.yml` checks across all five Tantrh domains.
80. [x] Expand `tools/srx-site/src/proofs.rs` to `160` Act-1 build-verified anchors (`bda21ca8b`, `9774d789b`, `602854c00`, `36999e104`), fix immutable `_headers` rules for content-hashed CSS stems on `sharbh.dev` and `shulni.dev` (matching Prangri `f54c7f8`), sync `1,117` clean-room dossiers, `108`-game / `108`-kata `Defend` quartet parity, `pn-web` zero-JS components, `bailingmoe`/`bailingmoe2` GGUF, `FF-003` forward leases, `Wave 5T` editor, `M3b Batch 5` parity, `OpenCode` Wave 21 live `srxd` E2E (`e5c0e9578`), Shulni `sn-verify` v1.35/v2.32 and `OQ-5` `T_link`, Prangri `M22` fuzz-smoke and `PN-ASSURE-04`, and Mandrh `Substrate-K K30` SMMUv3 Stage-1 CD and `GERROR` `SPI 109` recovery across all five Tantrh domains.
81. [x] Expand `tools/srx-site/src/proofs.rs` to `164` Act-1 build-verified anchors (`f88e148d5`, `53e768da8`, `f922e0070`, `f06917ef0`), sync `1,133` clean-room dossiers, Wave 22 `Cyber Joust` and `Forge Joust` Kata 28 (`28`/`28`/`27`/`27`, `110` live games), `minimax-m2`/`pangu-embedded`/`orion` GGUF, `Wave 5V` editor, `RFC-A Wave A1-2`, `M3` `0 B` JS `script-src 'none'` on Prangri/Mandrh/Tantrh, Shulni `ADR-0009` zero-oracle soak/SBOM and `OQ-5` Phase 0, Prangri `PBR v13`/`hello_world`/`pn-gui`/`FirstHourReceipt`/`M24`, and Mandrh `Substrate-K K31` SMMUv3 2-level `STRTAB`, `TLBI_NH_VA`, and Stage-1 ASID switch across all five Tantrh domains.
82. [x] Expand `tools/srx-site/src/proofs.rs` to `168` Act-1 build-verified anchors (`fb54ac01d`, `3955386a7`, `f80208c42`, `e1bd962b3`), sync `112`-game / `112`-kata Wave 22 `Joust` quartet parity (`28`/`28`/`28`/`28`), `PBR v14` TRON Legacy & Ares cinema optics, `M3` `0 B` JS `script-src 'none'` and `M4` hero fold across all five domains, pure-canvas Phases 1–2 (`design/minimal.md`), Wave 6H `srx-llm`, `SRX-ASSURE-04`, Shulni `60/60` self-compile + `stage0` seed DDC + `sn-verify` v1.37/v2.34, Prangri `Prism Joust` / `pn-gui` packaging / `M25` / six-surface Band 2 seal, and Mandrh `Summit Joust` + measured `K0`–`K31` receipts across all five Tantrh domains.
83. [x] Expand `tools/srx-site/src/proofs.rs` to `172` Act-1 build-verified anchors (`bc608ca05`, `fea662261`, `98ba28a42`, `4d2903349`), sync `116`-game / `116`-kata Wave 23 `Climb` quartet parity (`29`/`29`/`29`/`29`), `PBR v15` nocturnal obsidian glass TRON look-dev, `464` verified research papers (`252` peer-reviewed, `584` claims), `RFC-A Wave A1-3a`, Phase 4 pure-canvas, Wave 6I `srx-llm` failover and `QuotaTracker GCRA`, Shulni `67/67` self-host + `G2` Run 26 + `sn-verify` v1.38/v2.35, Prangri `Prism Climb` / `pn-kit` / `pn-desktop` / Wave 3 `Cf` parity, and Mandrh `Summit Climb` + canonical `400/500/700` typography across all five Tantrh domains.
84. [x] Expand `tools/srx-site/src/proofs.rs` to `176` Act-1 build-verified anchors (`99520029d`, `86aabcfac`, `95589add8`, `9f728e779`), sync `1,157` clean-room dossiers, `488` verified research papers (`276` peer-reviewed, `608` claims), `120`-game / `120`-kata Wave 24 `Blitz` quartet parity (`30`/`30`/`30`/`30`), `PBR v17` Wave 3 TRON cinema optics, WIT `sharbh:core`, live SSE/OAuth/proxy/OTLP/Wave 5X/`M3b Batch 9`, Shulni `Stage 2b==2c` self-host seed + `SN-SEM-01` checked integer traps + `sn-verify` v1.40/v2.37, Prangri `Prism Blitz` / `M28` / `20` ABI headers / `Rust 1.101.0`, and Mandrh `Summit Blitz` + Tantrh UI headings across all five Tantrh domains.
85. [x] Expand `tools/srx-site/src/proofs.rs` to `180` Act-1 build-verified anchors (`e875f70e4`, `7136c61c6`, `9e64bcead`, `7ec967497`), sync `1,166` clean-room dossiers, `500` verified research papers (`288` peer-reviewed, `620` claims), `124`-game / `124`-kata Wave 25 `Slice` quartet parity (`31`/`31`/`31`/`31`), `PBR v18` Wave 4 TRON table and arena optics, multi-repo `srx-flow` manifests and delegators, zero-dependency `srx-icons` leaf crate, 11-pillar LSP BiDi check, SARIF URI fingerprints, safe undo conflict guard, Shulni `wrap_*` builtins + 12-commit hardening, Prangri `pn-web` SSRF/ARIA guards, and Mandrh `Summit Slice` across all five Tantrh domains.
86. [x] Expand `tools/srx-site/src/proofs.rs` to `184` Act-1 build-verified anchors (`dbd42f2d8`, `8bbf96d28`, `14cd6fb65`, `76eb43b44`), sync `128`-game / `128`-kata Wave 26 `Burst` quartet parity (`32`/`32`/`32`/`32`), `srx-computer` three-OS native accessibility bridge, Waves 1–2 deep-link ingress and palette summon, `srx-wasm` `wasmparser` migration, OpenCode Wave 25, `21/21` Metal pure-canvas captures, prebuilt `tools-target` hook routing across all four pillar repos, 10-commit Sharbh kernel/collab/vcs/llm/proximity hardening, and Prangri 13-crate modular split + Zone-0 airgap badge across all five Tantrh domains.
87. [x] Expand `tools/srx-site/src/proofs.rs` to `188` Act-1 build-verified anchors (`a9302c083`, `b5924e934`, `df2bb9b80`, `62f3df607`), sync `132`-game / `132`-kata Wave 27 `Dash` quartet parity (`33`/`33`/`33`/`33`), `srx-flow` raw-cargo guardrail and `rust-analyzer` `targetDir`, `srx-tui` turn-0 canvas hint and `editorial.md` five-site redesign spec, `0A`/`0C` gate-ID verification closing gap `#1473`, `srx-tui`/`srx-ui` proximity disclosure sanitization, `pn-seam` `AirgapViewModel::validate` with `CONIN$`/`CONOUT$` reserved stems, and fail-closed `pkg-check` CLI flag and path guards across all five Tantrh domains.
88. [x] Expand `tools/srx-site/src/proofs.rs` to `192` Act-1 build-verified anchors (`a428b1a9a`, `95090edfc`, `f3d7e93aa`, `3e40abf68`), sync five-site Architectural Editorial redesign and `nx.css` v2 (`Phases 1` and `2A`–`2E`), `136`-game / `136`-kata Wave 28 `Slide` quartet parity (`34`/`34`/`34`/`34`) plus Wave 29 `Vial` Kata 35 on `sharbh`/`shulni`, mandatory `SpendReservationSink` and tighten-only `srxd` policy bundles, `M3b Batch 12` cross-surface widgets, `v0.2.0+` signed updater rollback RFC, OAuth/policy/MCP/agent hardening, Shulni Pi Zero 2 W / RP2350 probes with compiler/reg/site/xtask hardening, and Prangri `M30` bounded sanitization with `pn-site` hardening across all five Tantrh domains.
89. [x] Expand `tools/srx-site/src/proofs.rs` to `196` Act-1 build-verified anchors (`377495fd4`, `e69fcca60`, `3828e4db3`, `d8062ee77`), sync `512` verified research papers (`300` peer-reviewed, `632` claims), `140`-game / `140`-kata Wave 29 `Vial` quartet parity (`35`/`35`/`35`/`35`) plus Wave 30 `Raid` Kata 36 on `sharbh`/`shulni`, Wave 5Z editor transforms and `srx edit -w` pipe, 15-commit `srx-verify` and RFC-B `srx-vcs` contract saga wave, OpenCode Wave 26, outliner macros, Orca TUI controls, port 443 unprivileged SNI fallback, Shulni `sn-verify` v1.44/v2.41 with Run 29 `G2` and `sn-lsp` hardening, Prangri `Prism Vial` with probe hardening and non-incremental pre-push, and Mandrh `Summit Vial` with SPDM 1.3 `MN-ASSURE-01` attestation across all five Editorial v2 websites.
90. [x] Expand `tools/srx-site/src/proofs.rs` to `200` Act-1 build-verified anchors (`acc29af9e`, `66b835a28`, `3d52d4bd7`, `133ea67b1`), sync `524` verified research papers (`312` peer-reviewed, `644` claims), `144`-game / `144`-kata Wave 30 `Raid` quartet parity (`36`/`36`/`36`/`36`), sans-serif `Roboto Mono v3.000`, `/learn/play/:game/*` CSP consolidation, RFC-B contract RPCs and `0 B` JS web routes, 16 native editor grammars, `srx-index` retrieval bench, 10-commit `computer`/`collab`/`FinOpsExtV1`/`vcs`/`airgap`/`roam` hardening, Shulni pure-`.sn` `sn-verify` worker with trapping integer helpers and `sn-xtask`/`sn-lsp` hardening, Prangri `Prism Raid` with `M31` 22-composite sanitization, `DtnSpoolHudView::validate`, and `pn-desktop`/`pn-arcade` hardening, and Mandrh `Summit Raid` with `mn-crypto` and KVM `mn1-live` CI across all five Editorial v2 websites.
91. [x] Expand `tools/srx-site/src/proofs.rs` to `204` Act-1 build-verified anchors (`2ed682da4`, `fca7a2a98`, `55f148659`, `929f48c08`), sync `1,174` dossiers, `43` ADRs, `536` verified research papers (`324` peer-reviewed, `656` claims), `148`-game / `148`-kata Wave 31 `Lode` quartet parity (`37`/`37`/`37`/`37`) plus Wave 32 `Rover` Kata 38 on `sharbh`/`shulni`, five-site `nx.css` v3 and v3.1 hardware-adaptive morphing rollout, Cedar `RequireApproval` `ApprovalGate`, Updater Waves A–B (`ADR-0043`), `ADR-0042` bootstrap security RFC, `RFC-C1` causal incident reproducers and `/repro`, `44/44` `srx-sys` clippy ratchet, Shulni pure-`.sn` `studio_wasm` island with `sn-verify` `v1.47/v2.44` and `strict_caps`, Prangri Waves BE–BF (`Prism Raid`/`Prism Lode`, `/components/` gallery, `M31`–`M33`), and Mandrh `Summit Lode` with Ed25519 `SSHSIG`.
92. [x] Expand `tools/srx-site/src/proofs.rs` to `208` Act-1 build-verified anchors (`861bbe55c`, `bb0c8d0fc`, `2883a02bc`, `59fdce678`), sync `1,182` dossiers, `45` ADRs, `548` verified research papers (`336` peer-reviewed, `668` claims), `152`-game / `152`-kata Wave 32 `Rover` quartet parity (`38`/`38`/`38`/`38`), `Multica v0.19.0` solo parity (`ADR-0044`), `RFC-H1` `HAVO` attention engine (`ADR-0045`), encrypted `srxd` Restore Points, Checkpoint `0C` launcher and binary locks, Wave `6O` GGUF models, secret-safe outliner export, passive `.zed` inspection, `srx mcp remote`, 14-commit `srx-policy`/`srx-kit` security sweep, Shulni native `pkg-lock` and `-33.6 KiB` WASM helper sharing with `sn-verify` `v1.49/v2.46`, Prangri `Prism Rover` with Wave 3 `Q16.16` `APCA-W3`/`OKLab` LUTs and `M34`–`M35` fuzz-smoke, and Mandrh `Summit Rover` with v2 brand assets and KVM `guest_boot` CI.
93. [x] Expand `tools/srx-site/src/proofs.rs` to `212` Act-1 build-verified anchors (`c0a30b9a1`, `a5ff993bc`, `00d81c6d5`, `305b18b5c`), sync `48` ADRs, `560` verified research papers (`348` peer-reviewed, `680` claims), `ADR-0046` edge ingress (`KERNEL_V22` scheduled grants, Ed25519 webhooks), `ADR-0047` Phase 0 game retirement (`302` redirects retaining pure-Rust `*-island` studios) after the `156`-game Wave 33 `Heli` milestone, `ADR-0048` `RFC-C2` runtime twins (`/twin` `0 B` JS route), `nx.css` v3.2, strict v2 brand CI, Shulni `--depot SN-BUNDLE-V1` with Run 31 `G2` and self-hosted narrowing/typedefs, Prangri `Prism Heli` with `M36` and `K-INV-12` hardening, and Mandrh `Summit Heli` with signed `sharbh-binaries.lock`.
94. [x] Expand `tools/srx-site/src/proofs.rs` to `216` Act-1 build-verified anchors (`327227c49`, `8c56b3732`, `3c52d0e69`, `5988b08c1`), sync `49` ADRs, `584` verified research papers (`372` peer-reviewed, `704` claims), `ADR-0049` `RFC-H1B` speculative shadow synthesis (AC power idle gate, `/speculate` `0 B` JS UI), live tool-call streaming, pure-Rust `ruzstd` updater deltas, Wave `6R` GGUF models, live edge webhooks, `44/44` clippy-ratchet clean, brand v3 polish across all five domains, Wave 34 `Lift` `160`-game quartet, Shulni `1 MiB` host buffers with `G17.4` `PQC_PROFILE`, `sn-verify` `v1.51/v2.48`, and `-12.0 KiB` WASM helper sharing, Prangri Wave 3 integer SDF AA rasterizer with `M37`–`M38` and `SHULNI_SHA` `8c495047`, and Mandrh `Summit Lift` with 6-commit `mn-site` hardening.
95. [x] Expand `tools/srx-site/src/proofs.rs` to `220` Act-1 build-verified anchors (`1688053a8`, `f2673b74d`, `9e582a039`, `e02a64918`), sync `52` ADRs, `608` verified research papers (`396` peer-reviewed, `728` claims), `ADR-0050` `RFC-H1C` checkers, `ADR-0051` chrome governance and Track A `Gfx-M1` opacity, `ADR-0052` `RFC-H2` delegated envelopes (`/envelopes` `0 B` JS UI), offline host discovery, live `/btw`, Tier A CDP AX refs, `nx.css` v3.3 tonal elevation, brand v4 Trio shields, Wave 35 `Dive` `164`-game quartet, Shulni `sn-shader` Phase 1 WGSL verifier with WASM `-22.9 KiB` and self-hosted `guide`/`stdlib-index`/`grammar-ebnf`, Prangri `Gfx-M1` `BackdropLeaf` with `ThemePackV1`, `47` grounded game narratives, and `M39`–`M40`, and Mandrh `XChaCha20-Poly1305` v2 `STATE` AEAD with `Summit Dive`.
96. [x] Expand `tools/srx-site/src/proofs.rs` to `224` Act-1 build-verified anchors (`382a42634`, `c3c91f5df`, `aaa373050`, `534fd3ec5`), sync `53` ADRs (`ADR-0053` `RFC-H3` off-box GPU evolution, `KERNEL_V27_DDL`), `66` capabilities (`62` built today), zero-mock live `srxd` TUI/CLI E2E CI gates, tonal card framing, `xtask` `validate.rs` hardening, Wave 36 `Dome` `168`-game quartet, Shulni self-hosted `inspect-wave --json`, `sn-shader` `emit_naga` labels, and `sn-xtask` CLI hardening, Prangri Wave 3 `R8` glyph atlas in `wave3/pn_render/src/glyph_atlas.sn` with six-surface Miri bounds, and Mandrh `Summit Dome` with non-unix entropy clippy parity.
97. [x] Expand `tools/srx-site/src/proofs.rs` to `228` Act-1 build-verified anchors (`d9797aa82`, `a8e63bdb6`, `5cb1f38c3`, `bf63219cb`), sync `1,230` dossiers, `55` ADRs (`ADR-0054` rewrite boundary, `ADR-0055` graphics policy), `620` verified research papers (`408` peer-reviewed, `740` claims), Composite Surface Ratchet, headless Chromium Web CDP E2E CI gate, Zed inline canvas multi-cursor, worktree `ThreadFirst` terminal split, cross-surface Logseq outliner, Wave 37 `Fort` `172`-game quartet, Shulni `ADR-0013` `RFC-H4` and `ADR-0014` `SRXSPK01`, Prangri `Gfx-M2` `ADR-0018`, and Mandrh `Summit Fort`.
98. [x] Expand `tools/srx-site/src/proofs.rs` to `232` Act-1 build-verified anchors (`008796859`, `99ad915bf`, `80fb727a0`, `0c016b99a`), sync `1,231` dossiers (clean-room LispM dossier), `55` ADRs, `620` verified research papers, `nx.css` v3.4 borderless tables and diptychs across all five domains, Stage 4 cross-OS window controls, `srxd` PTY test runner with TUI `/clear` and `/export`, atomic nofollow hardening across Hub/flow/pitch/blob/mesh workers, Wave 38 `Disc` `176`-game quartet, Shulni self-hosted `cas-index`/`cas-patch` with `ADR-0015`, Prangri Wave BL–BM rollup (`Gfx-M2` `ADR-0018`, `M41`, `Prism Disc`), and Mandrh TPM EK root pinning with `Summit Disc`.
99. [x] Expand `tools/srx-site/src/proofs.rs` to `236` Act-1 build-verified anchors (`a09dc2d4a`, `11cf4b84d`, `4e99f6298`, `0749af1b4`), sync `56` ADRs (`ADR-0056` modular headless app engine), evolution `FF-282`, review/ship app-control MCP, strict ACP `-32001..-32004` codes, outliner block-ref/tag autocomplete and live web favorites, `OnceLock` `LinearSecretMatcher`, Wave 39 `Chef` `180`-game quartet, Shulni self-hosted `budget` with Tarjan stack closure and `sn-shader` TOCTOU guards, Prangri Wave 3 `F5` optical blur `.sn` and `Prism Chef`, and Mandrh `DEF-MN-02` with `50`-game `disc` narrative CI fix.
100. [x] Expand `tools/srx-site/src/proofs.rs` to `240` Act-1 build-verified anchors (`ed4036a8e`, `250d6abf5`, `6f5c2e343`, `32cbf37a9`), sync Wave 40 `Serve` `184`-game quartet and Wave 41 `Cyber Rally` `188` games, `nx.css` v3.5 across all five domains, v4 vector-traced brand marks, `srx-flow recast verify` Stages 1-2, confined `sn-shader` stdio interop (`VER-SURF-106`), scoped `srx-proxy` HTTPS provider chat with 4-surface UDS swarm E2E, Mandrh `K32` EL2 scheduler and `K-INV-12` hardening, Shulni `sn-shader` Ed25519 pack attestation with Run 33 G2 and `Forge Serve`, and Prangri `SRXSPK01` parser with `ADR-0019`, `design/xr.md`, and `Prism Serve`.
101. [x] Expand `tools/srx-site/src/proofs.rs` to `244` Act-1 build-verified anchors (`a50b710f1`, `30321ef5e`, `8dd593ff8`, `4cb7a4c62`), sync `14` Tantrh `apps/<name>` submodule allowlist and `ADR-0056` amendment, `nx.css` v3.5 legacy border strip, live `AirgapLocal` optical frontier guards across `srx-tui`/`srx-ui`/`srx-mobile`, `srx-agent` HTTPS `proxy_bin` confinement and seed zeroization, Mandrh `K33`–`K35` measured boot, SMP EL2 live vCPU migration, and Stage-2 CoW `fork_world` SHA-256 rollback, and Shulni `sn-lsp` `graphSummary` payload validation with `cfg(miri)` decode bounds.
102. [x] Expand `tools/srx-site/src/proofs.rs` to `248` Act-1 build-verified anchors (`217560edf`, `4f6c18373`, `ae61fa421`, `ff10d9503`), sync Wave 124 dossiers (`1,231 -> 1,239`), Wave 41 `Rally` `188`-game quartet parity across all four pillars, Rex elevation levels on subpage borders across all four pillar sites, Prangri widget presenters in `srx-ui` and auto-hide window/canvas anchors, `ConfigSyncScope` and `srx config inspect`, `srx-xtask` atomic nofollow writes and Miri bounds, Mandrh `K36` `CPTR_EL2.TFP` lazy FP/SIMD `Q0-Q31` isolation and `Summit Rally`, Shulni native worker `lsp_query` parity for zero-oracle `sn-lsp` and GCC C23 buffer widening, and Prangri `Prism Rally` Kata 47 with Rex elevation subpages.
103. [x] Expand `tools/srx-site/src/proofs.rs` to `252` Act-1 build-verified anchors (`94404277a`, `f430d3511`, `d5035ad38`, `5245dc9ad`), sync `632` verified research papers (`420` PR, `752` claims), `1,240` dossiers (Kitesurf Interop) with first-party `srx-webview` `Html` engine, `srx-lsp`/`srx-pair` daily-loop workers, Wave 42 `Pipe` `192`-game quartet and Wave 43 `Cyber Sweep` `196` games, Layer 0 `srx-kit` `chat_dag`/`kit-ade` Wave 1D graduation, native `step35`/`laguna`/`gpt2` GGUF, pure-Rust LaTeX and live `@eN` Browser viewport, Mandrh `K37`–`K38` traps/`GICH` multi-LR and `Summit Pipe`, Shulni `RP2350` G5 SRAM receipt, self-host `fmt`/`fix`/`repo-map`/`frontier-*`, `sn-verify` `v1.54`/`v2.51`, and `Forge Pipe`, and Prangri clean-room `shadcn` 6-surface parity, `xr_peer_v1` codec in `pn-seam`, and `Prism Pipe`.
104. [x] Expand `tools/srx-site/src/proofs.rs` to `256` Act-1 build-verified anchors (`f1fcca0dd`, `cd197cb60`, `08ac042bb`, `6bb2888a8`), sync `644` verified research papers (`432` PR, `764` claims), `wasmtime 52.0.1` with PTC checkpoint invariants, six-surface opt-in offline usage rollups (`0x0383`), multicall `--app` modes, `HashAnchoredAnnotation`, unified `srx-web` `/workspace` RBAC/SSE composer and `interactive.css` Rex elevation across all four pillars, Prangri `b1326e80` `shadcn` kit Wave 1 parity, outliner and RSCode split-pane editor upgrades, scoped `CloudProxy`, native `starcoder`/`bloom`/`jais` GGUF, Mandrh `K39`–`K40` and `Summit Sweep`, Shulni `Forge Sweep`, native `mcp` stdio parity, and `sn-verify` `v1.55`/`v2.52`, and Prangri Wave BR–BS rollup (`Prism Pipe`, `Prism Sweep`, `shadcn` six-surface parity, `xr_peer_v1`, and `M42` fuzz-smoke #52).
105. [x] Expand `tools/srx-site/src/proofs.rs` to `260` Act-1 build-verified anchors (`916071b58`, `b80603e85`, `e507232ea`, `756f62340`), sync `656` verified research papers (`444` PR, `776` claims), Wave 44 `Push` `200`-game quartet and Wave 45 `Cyber Flip` `204` games (`50k` SLOC cap), HAVO `H0->H1` exit gate closed with accepted Prangri `ADR-0021` `xr_peer_v1`, Prangri `shadcn` kit Wave 2 (`108/108` parity), RSCode Phase 3 Explorer/Activity Bar, Zed context menus and breadcrumbs, Sublime search-as-you-type, live `/diff` and outliner upgrades, app-control MCP workspace/fork/machine tools, v1.2 Gemini CLI/OpenCode offline usage rollups (`host_usage_rollup.updated` SSE v2), real Chromium FD 3/4 CDP pipe, Wave 2B `apps/sutrh` Layer 0 seams, `23` Track A `VER-SURF` CI suites, native `baichuan`/`mpt`/`refact` GGUF, Mandrh `K42` traps and `Summit Push`, Shulni `Forge Push`, self-host `emit-wasm`/`graph`, and `sn-verify` `v1.56`/`v2.53`, and Prangri `Prism Push`, `ADR-0021`, and `M43` fuzz-smoke #53.
106. [x] Expand `tools/srx-site/src/proofs.rs` to `262` Act-1 build-verified anchors (`41abb9069`, `fc857b727`), sync durable chat session lifecycle and redacted backend discovery app-control MCP tools with live E2E, L3 context menu elevation and bottom-right status toast dock, Wave 2B secondary pure-seam CI wall gate with Verification Plan sign-off, RFC 9728 exact resource path match in ingress, dark-default `nx.css` and softened SVG elevation across Tantrh sites (`71f89e423`, `dc014cb54`, `49969282b`), Mandrh v4 traced README lockup (`383c6bbdc`), Shulni `sn-shader` SPIR-V 1.3 header and non-zero BLAKE3 guard (`5ae97f49b`), and Prangri Wave 45 `Prism Flip` Kata 51 (`f020627de`, `204` games).
107. [x] Expand `tools/srx-site/src/proofs.rs` to `266` Act-1 build-verified anchors (`83382caa9`, `8d15c4f29`, `ef6944428`, `54b28c557`), sync `668` verified research papers (`456` PR, `788` claims), `1,264` dossiers (Wave 127 Core 4 `./apps/` rivals), Wave 46 `Lock` `208`-game quartet and Wave 47 `Beam` `212` games on Shulni/Prangri, `108/108` Prangri `shadcn` kit Ratatui TUI presenters, RSCode Phases 4–5 (Quick Access, Git SCM, Run/Debug/Testing), Sublime Find/Replace/Goto and Web `/editor`, Desktop/TUI/Web/Mobile Pi Roam workbench, secondary engines `apps/{shakh,shodh,suchi}`, pure-Rust `crc32c` LUT (`ADR-0057`) and dynamic `ratchet`, `ffi_header` C11/Swift emitter, 3-OS `bench budgets`, native `qwen2vl`/`qwen3vl`/`chameleon`/`grok`/`ricursive` GGUF, `SHM_REF` viewport PNGs, `FencedSessionPivot`, Mandrh `K43` traps and `Summit Lock`, Shulni 24-CLI zero-cargo bootstrap and `sn-verify` `v1.57`/`v2.54`, and Prangri Wave BU–BV rollup (`Prism Flip`, `Prism Lock`, `Prism Beam`, `sentinel.sn`, `M44` fuzz-smoke #54).
108. [x] Expand `tools/srx-site/src/proofs.rs` to `268` Act-1 build-verified anchors (`d155f7eb8`, `f2589a7b3`), wire `EXT_CAP_XR_PEER_V1` handshake and `Lane::Review` staging, sync Wave 48 `Cyber Sort`/`Forge Sort` (`216` games), clean-HOME `doctor` and 3-OS sandbox confinement CI gate, `srx-store` orphaned migration backup sidecar pruning (`dc5db7c74`), Mandrh `K45` PSCI 1.0 `cpu_suspend`/`cntv` wakeup (`35a1eb4e7`) and `K46` SMP `vgicd` cross-vCPU SGI IPI relay (`2f901db0e`), and Shulni redacted fix-plan withholding (`#422`, `0f24cb5c3`).
109. [x] Expand `tools/srx-site/src/proofs.rs` to `271` Act-1 build-verified anchors (`7a0c68dd2`, `703d38a9b`, `198e55fa4`), replace `crc32fast` in `srx-proto` with a pure-Rust IEEE CRC32 LUT, retire extracted `srx-editor` Zone 2 paths (`ADR-0056`), sync `1,266` dossiers (`purple`, `sculta`) and `design/catalog.md`, align `ADR-0007` `WASI 0.3` `v0.4.0` signed plugin gate, harden `srxd` blob and `srx` airgap/checksum checks, wire `srx-tui` Roam overlay actions, complete Wave 48 `Sort` `216`-game quartet (`Summit Sort`, `Prism Sort`), and sync Mandrh `K48` plus 14-commit hardening and Shulni `#424`–`#467`.
110. [x] Expand `tools/srx-site/src/proofs.rs` to `273` Act-1 build-verified anchors (`6b9b1b35b`, `030a0b156`), sync Wave 49 `Cyber Peg` Kata 55 (`220` games), `wasm32` `LocalRpcClient` gate (`65f346247`), `clippy::expect_used` cleanup (`b054ddeb2`), `hyper-util 0.1.23` (`18dd8f760`), and Mandrh `K49` `virtio-balloon` Stage-2 reclaim and rogue PFN guard (`171379294`) plus `#61` `K32` and `#62` `K46` wait bounds.
111. [x] Expand `tools/srx-site/src/proofs.rs` to `276` Act-1 build-verified anchors (`32eb89a96`, `63aa20bb0`, `fa94e85d7`), sync Wave 128 `./apps/` secondary and host rivals (`1,274` dossiers), `design/catalog.md` EGM review (`55df35d6f`), GPUI plugins pane Prangri empty and alert presenters, file-open and SQLite symlink-ancestor hardening (`3d0e7c292`, `d278060f1`), Mandrh `K50` `virtio-fs` plus `#54`/`#63`/`mn-xtask` hardening, Shulni Wave 49 `Forge Peg` (`cd52a80bb`, `220` games) plus `#424`/`#468`/`#469`/`ProofCertificateV1`, and Prangri `#403`–`#413` rendering, WebGPU glyph, IME, overlay, and glyph-buffer hardening.
