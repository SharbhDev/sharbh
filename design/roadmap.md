# Sharbh Release Roadmap (`v0.1.0` to `v1.0.0`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-28
* **Version:** `0.0.1`
* **Status:** Approved (`ADR-0034` amended by [ADR-0040](../adr/0040-convergence.md))
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Cross-References:** [architecture.md](./architecture.md) | [sharbh.md](./sharbh.md) | [rings.md](./rings.md) | [convergence.md](./convergence.md) | [ADR-0034](../adr/0034-rings.md) | [ADR-0040](../adr/0040-convergence.md) | [INDEX.md](../dossiers/README.md) | [features/freeze.md](../features/freeze.md) | [features/plan.md](../features/plan.md) | [specs/README.md](../specs/README.md) | [adr/README.md](../adr/README.md) | [AGENTS.md](../AGENTS.md) | [ADR-0041](../adr/0041-schema.md)
* **Excluded, not in `Cargo.lock`:** `loro`, `rmcp`.

> **Amendment Notice (`2026-12-29`):** [ADR-0040](../adr/0040-convergence.md) promotes all `44` crates (`21 + 8 + 5 + 10 = 44`) into `v0.1.0` through lazy `L2`–`L4` workers (`srxd <50 MiB` idle RSS). The four architectural layer groups in Section 3 (`L0+L1 = 21`, `L2 = 8`, `L3 = 5`, `L4 = 10`) stay intact.

---

## 1. Release Principles

* **Version-tier rule:** Keep `VERSION` at `0.0.1` (optional `0.0.x`) during pre-ADE foundation work. Start `0.1.0-alpha.1` only when the lean `L0+L1` CLI/TUI ADE passes the readiness gate. Ship `0.1.0` GA only after signed `ADEMark`, secret-leak, and anti-gaming receipts publish.
* **Lean `v0.1.0` cut:** [ADR-0034](../adr/0034-rings.md) and [rings.md](./rings.md) set `v0.1.0` to the `21`-crate `L0+L1` core. That cut covers `CUJ 1`: first-run solo engineer, CLI, TUI, CoW worktrees, secret proxy, and deterministic checks.
* **Deferred parity:** Desktop (`srx-ui`), mobile, web, TV, hidden holdouts (`srx-oracle`), MCP, index, and IDE parity wait until `v0.1.0` publishes signed receipts. Those crates stay in the `44`-crate workspace.
* **Self-hosting gate:** Checkpoint `0C` ships a 3-OS TUI + `srx-agent` + `srx-vcs` loop from the `L0+L1` set. Sharbh builds later layers inside Sharbh after `v0.1.0` receipts publish.
* **Accepted ADRs through [ADR-0035](../adr/0035-protocols.md):** Keep the `srxd`/`srx-pty` split, `gpui`, SQLite FTS5, `ropey`, and `alacritty_terminal`. [ADR-0040](../adr/0040-convergence.md) replaces `loro` with `LocalCrdtStore`. Keep pure-Rust `srx-llm` and clean-room `srx-mcp`. Ship `srx-mcp` in `v0.2.0`. Ship `srx-wasm`, `srx-wit`, and `srx-ptc` `Code Mode` in `v0.4.0`.
* **No premature runtime scaffolding:** `17` excluded packages (`tools/srx-brand`, `tools/srx-docgen`, `tools/srx-dossier`, `tools/srx-flow`, `tools/srx-font`, `tools/srx-pitch`, `tools/srx-research`, `tools/srx-site`, `tools/srx-track`, `tools/srx-xtask`, `tools/srx-pqc-sys`, `tools/srx-arcade`, `tools/srx-arcade-sys`, `tools/srx-flagship`, `tools/srx-flagship-sys`, `tools/srx-island`, `tools/srx-island-sys`) run outside the runtime Cargo workspace (`--manifest-path tools/<name>/Cargo.toml`). Runtime `v0.1.0` crates start at Checkpoint `0A`.
* **Exact crate conservation:** All `44` workspace crates map across four minor releases (`21 + 8 + 5 + 10 = 44`). Layer `L2` ships in `v0.2.0`, layer `L3` ships in `v0.3.0`, and layer `L4` ships in `v0.4.0`.
* **ADE capability plan:** Section 6 places each ADE capability on the earliest release that already owns the crate. `v0.1.0` takes only `L0+L1` slices. Later slices wait for the matching `L2`–`L4` crates.
* **Fail-closed safety floor:** `v0.1.0` ships zero silent downgrades, zero default Full Access, zero plaintext secrets, and zero auto-trusted repository configs.
* **Unmeasured budgets:** Idle RSS, cold-start, and token figures stay `Unmeasured` until shared-hardware receipts publish. Do not treat target budgets as shipped results.

---

## 2. Milestone Flow

```mermaid
flowchart LR
    V00["v0.0.1 (Design Hold)"] --> C0A["0.0.x (0A: Foundation, 6 Crates)"]
    C0A --> C0B["0.0.x (0B: Sandbox, PTY, Icons, CLI, +7)"]
    C0B --> C0C["0.0.x (0C: Self-Host TUI/VCS/Agent)"]
    C0C --> V01["v0.1.0 (CUJ 1: 21-crate L0+L1 core)"]
    V01 --> V02["v0.2.0 (L2: Desktop, Oracle, Index, MCP, Collab, +8 = 29)"]
    V02 --> V03["v0.3.0 (L3: Mobile, Relay, Web, Remote, Telemetry, +5 = 34)"]
    V03 --> V04["v0.4.0 (L4: Voice, WASM, Cluster, Design, Drive, +10 = 44)"]
    V04 --> V10["v1.0.0 (GA Soak, Fuzz, Schema Freeze)"]
```

---

## 3. Exact 44-Crate Partition (`21 + 8 + 5 + 10 = 44`)

| Release | Checkpoint | Count | Crates / Binaries | Platform Scope |
| :--- | :--- | ---: | :--- | :--- |
| **`v0.1.0`** | `0A` (`0.0.x` Pre-ADE Foundation) | 6 | `srx-proto`, `srx-proto-sys`, `srx-policy`, `srx-sys`, `srx-kernel`, `srx-store` | macOS + Linux + Windows |
| **`v0.1.0`** | `0B` (`0.0.x` Pre-ADE Foundation) | 7 | `srx-sandbox-sys`, `srx-sandbox` (`srx-proxy`, `srx-jail`), `srxd`, `srx-pty-sys`, `srx-pty`, `srx`, `srx-icons` | macOS + Linux + Windows (ConPTY + Job Objects) |
| **`v0.1.0`** | `0C` (`0.0.x` Pre-ADE Self-Host) | 5 | `srx-tui`, `srx-llm`, `srx-agent`, `srx-vcs`, `srx-lint` | macOS + Linux + Windows |
| **`v0.1.0`** | `0F` (`v0.1.0` `CUJ 1` GA) | 3 | `srx-verify`, `srx-editor`, `srx-kit` | macOS + Linux + Windows |
| **`v0.2.0`** | `L2` workbench and verify extras | 8 | `srx-oracle`, `srx-dream`, `srx-mcp`, `srx-collab`, `srx-index-sys`, `srx-index`, `srx-ui`, `srx-debug` | macOS + Linux + Windows |
| **`v0.3.0`** | `L3` thin surfaces and sync | 5 | `srx-relay`, `srx-web`, `srx-mobile`, `srx-remote`, `srx-telemetry` | iOS, Android, Web, SSH |
| **`v0.4.0`** | `L4` capability packs | 10 | `srx-voice`, `srx-webview`, `srx-bots`, `srx-computer`, `srx-onnx`, `srx-wit`, `srx-wasm`, `srx-cluster`, `srx-design`, `srx-drive` | AX, WASI, optional K8s |
| **`v1.0.0`** | GA Graduation | 0 | All `44` crates frozen under `1.0` wire and DDL compatibility | All supported targets |

`v0.1.0` crate count is `6 + 7 + 5 + 3 = 21`. Checkpoint `0C` cumulative count is `18` crates. The scanner records that `0C` running total as the self-host checkpoint.

### 3.1 `v0.1.0` `CUJ 1` Scope

* **CLI and TUI (`srx`, `srx-tui`, `srxd`):** First-run mode prompt, `srx doctor`, `srx scan`, `srx wrap`, `srx demo`, and interactive TUI on a TTY.
* **Secret containment:** Child tools receive zero raw API keys. `ScopedReverseProxy` injects tokens only on pinned routes.
* **CoW worktrees (`srx-vcs`):** Isolate each agent edit. Save a Restore Point on apply.
* **Deterministic checks (`srx-verify`):** Run the fastest repo check or target tests before merge. `Bucket D` stays above `Bucket N`.
* **Headless editor kit (`srx-editor`, `srx-kit`, `srx-icons`):** Keep TUI frames local. Desktop `gpui` (`srx-ui`) waits for `v0.2.0`.
* **Out of `v0.1.0`:** `srx-oracle`, `srx-mcp`, `srx-index`, `srx-ui`, mobile, web, TV, WASM, voice, and IDE parity clones.

### 3.2 Later-Layer Scope

* **`v0.2.0` (`L2`):** Desktop workbench, hidden holdouts, semantic index, MCP, collab rooms, debugger, and dream consolidation.
* **`v0.3.0` (`L3`):** Mobile companion, relay, web workspace, remote hosts, and telemetry.
* **`v0.4.0` (`L4`):** Voice, out-of-process webview, bots, computer use, ONNX, WASM/WIT, cluster, design mode, and CI drive harness.
* **Parity RFCs:** Zed, RSCode, OpenCode, T3 Code, Sublime, Outliner, and Pi Roam stay deferred until the matching layer ships.

### 3.3 Cargo Decoupling and Isolation Walls

* **Separate `srx-sandbox` binary build:** Build `srx-proxy` and `srx-jail` with `--bins --features proxy,jail` apart from `srxd`.
* **`gix` `default-features = false`:** Lock `srx-vcs` to local object, ref, and index features.
* **Layer ratchet:** `cargo xtask arch check` rejects upward `L_i -> L_j` edges where `j > i`.
* **`srx-mcp` stays `L2`:** `v0.1.0` `srxd` talks to MCP through IPC after the lean cut, not through an `L0` Cargo edge.

### 3.4 `v0.1.0` Safety and Ergonomics Floor

* **Edit rollback:** Save `CAS` pre-image backups and keep `/undo` after the toast expires.
* **Autonomy caps:** Default startup stays at `Manual` or `PairXp`. `DarkFactory` requires explicit opt-in.
* **Protected-path write guard:** Deny unapproved writes to `.srx/`, `Cargo.toml`, `deny.toml`, and `.github/workflows/`.
* **OS confinement transparency:** Record `BestEffort` when macOS Seatbelt or Windows Job Objects cannot enforce airgap alone.
* **Same-UID residual risk:** Record same-UID compromise risk when the OS cannot isolate ptrace peers.

### 3.5 Packaged Binary Counts

Each count is cumulative from `0A` to the column. `srx-proxy` and `srx-jail` come from the `srx-sandbox` crate. A test in `srx-xtask` compares this table with the packager lists.

| Binary set | `0A` | `0B` | `0C` | `0F` | `L2` | `L3` | `L4` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `V01_CLI_BINS` | 0 | 5 | 8 | 9 | 10 | 10 | 11 |
| `V01_DESKTOP_BINS` | 0 | 5 | 8 | 9 | 12 | 13 | 16 |

---

## 4. Milestone Exit Gates

### Checkpoint `0A` (`0.0.x` Pre-ADE Foundation — 6 Crates)

* `cargo test -p srx-proto-sys -p srx-proto -p srx-policy -p srx-sys -p srx-kernel -p srx-store` passes on macOS, Linux, and Windows.
* `srx-audit.db` creates the append-only hash-chained tables and passes JCS golden vectors.
* `srx-policy` passes protected-path denial tests and secret-matcher parity checks.

### Checkpoint `0B` (`0.0.x` Pre-ADE Foundation — 7 Crates, Cumulative 13)

* `srxd` starts under the `<50 MB` idle RSS target. Publish a measured receipt before GA.
* `srx-pty` survives `srxd` restart across UDS and Windows Named Pipes.
* `srx doctor` prints `EgressEnforcement` on a clean `HOME`.

### Checkpoint `0C` (`0.0.x` Pre-ADE Self-Hosting Milestone — +5 = 18 Crates)

* `srx-tui`, `srx-llm`, `srx-agent`, `srx-vcs`, and `srx-lint` build on macOS, Linux, and Windows.
* `srx-vcs` passes CoW worktree cloning and `PlainFolder` config restriction.
* No packaged installer ships at `0C`. Source builds remain experimental at `VERSION 0.0.1`.

### `v0.1.0` `CUJ 1` GA (`21` Crates)

* The `21` `L0+L1` crates pass the readiness gate on macOS, Linux, and Windows.
* Signed `ADEMark` receipts publish idle RSS, cold start, and token overhead.
* Secret-canary runs report `0` leaked secret bytes from child tools.
* Anti-gaming checks reject test skips and assertion drops.
* Desktop, mobile, web, TV, `srx-oracle`, and MCP stay deferred.

### `v0.2.0` (`L2` — +8 = 29 Crates)

* Ships `srx-ui`, `srx-oracle`, `srx-index`, `srx-index-sys`, `srx-mcp`, `srx-collab`, `srx-debug`, and `srx-dream`.
* Desktop workbench and hidden holdouts start only after `v0.1.0` receipts publish.

### `v0.3.0` (`L3` — +5 = 34 Crates)

* Ships `srx-mobile`, `srx-relay`, `srx-web`, `srx-remote`, and `srx-telemetry`.
* Public `app.sharbh.dev` blind-relay access stays Access-Gated.
* `cargo xtask package --target relay` builds `srx-relay` and writes the relay archive and `Containerfile.relay`.
* `cargo xtask package --target mobile` builds `srx-mobile`. macOS with Xcode builds the Apple `XCFramework`. `cargo-ndk` builds Android `jniLibs`.
* A mobile pass on one host does not prove the other platform. CI runs both targets with `--dry-run` only, which builds nothing.
* These two commands replace the Checkpoint `0E` shell-script gate. [ADR-0040](../adr/0040-convergence.md) moves both crates into `v0.1.0`.

### `v0.4.0` (`L4` — +10 = 44 Crates)

* Ships voice, webview, bots, computer use, ONNX, WASM/WIT, cluster, design, and drive.
* Enforces the signed `WASI 0.3` plugin release gate (`srx-wasm` default pure-Rust host and optional `wasmtime 52.0.1` `aot-wasmtime`) per [ADR-0007](../adr/0007-sandbox.md).
* `cargo tree` keeps Kubernetes crates inside `srx-cluster`.

### Multi-Protocol Live Runtime Status ([ADR-0035](../adr/0035-protocols.md))

* **Completed Waves `0`, `1A`, `1B`, `2A`, and `2B`:** Record `CapFlags::PROTOCOL_WAVE1_V1` (`1 << 39`) and `CapFlags::PROTOCOL_WAVE2_V1` (`1 << 40`). Keep official `srx acp` and live `srxd` ACP relay.
* **Completed `v0.2.0` and `v0.4.0` modules:** Land `srx-webview` `ui://` HTML bridge, zero-`protoc` binary `.scip` decoder, pure-Rust `SharbhLspServer`, `A2A v1.0`, `AG-UI` SSE, Git 3.0 binary reftable reader (`srx-vcs`), RFC 9114 HTTP/3 and WebTransport framing (`srx-relay`), `WASI 0.3` dual-world negotiation (`srx-wit`), and `wasmtime 52.0.1` `aot-wasmtime` (`srx-wasm`).
* **Layer mapping:** `srx-mcp`, `srx-index`, and `srx-debug` ship in `v0.2.0`. `srx-telemetry` ships in `v0.3.0`. `srx-wasm` and `srx-wit` ship in `v0.4.0`.
* **Optional QUIC transport:** `srx-relay` ships optional feature `quic-quinn` (`quinn` `0.11`, `rustls` `0.23`, and `ring`) for TLS 1.3 ALPN `h3` WebTransport datagrams. Default builds keep zero QUIC dependencies.
* **Live protocol surface:** `srxd` hosts `0x0360..=0x0362` RPCs. `srx-tui`, `srx-ui`, `srx-web`, `srx`, and `srx-relay` (`/api/v1/protocols/*`) read state, and `srx-agent` and `srx-index` send live updates.

### Antigravity Six-Surface Parity Status ([ADR-0040](../adr/0040-convergence.md))

* **Implemented `v0.1.0` slice (`FF-255`–`FF-258`):** All six surfaces implement Antigravity browser, media, design, settings, and `ACP v2` parity.
* **Browser and Design RPCs:** `srxd` serves `0x00C6..=0x00C9` (bounds `1..=4096`, control-free input `<= 4096 B`, read-only `list` history) and `0x00EF..=0x00F0` (`srx-design`).
* **Pure-Rust media worker:** `srx-webview --mode media` serves `0x00CA` and `0x00D8` (`hayro` PDF, `resvg` `.svg`, `.svgz` rejected fail-closed, `32 KiB` inline PNG cap).
* **Settings, ACP, and website:** `work_mode`, `browser_tab_muted`, `37`-method `ACP v2` (including `media/stat` and `media/preview`), and `0 B JS` `/antigravity/` schemas ship live.

### `v1.0.0` General Availability Graduation

* Freeze wire protocol `1.0` and primary SQLite schemas with documented deprecation windows.
* Complete fuzz, Miri, soak, SBOM, and `sigstore` attestation gates.
* `VERSION` stays below `1.0.0` until those gates pass.

---

## 5. Pre-Kickoff Freeze Checklist

Complete these items in the kickoff PR (`0.0.x` Pre-ADE Foundation):

### 5.1 Wire Protocol, Cross-Platform IPC, and Storage Freeze

* Derive `serde_repr` on every unit `#[repr(u8)]` enum in `srx-proto`.
* Use `srx_proto::OwnedIpcHandle` and `SocketOwnershipProbe` for cross-platform IPC.
* Freeze `srx-audit.db` JCS golden vectors. Do not run `ALTER TABLE` on `srx-audit.db`.
* Keep the `srx-kernel.db` ladder forward-only. The schema is at `user_version = 16` with `85` tables ([ADR-0041](../adr/0041-schema.md)).
* Keep `gix` `default-features = false` inside `srx-vcs`.

### 5.2 License and `cargo-deny` Freeze

* **`Q5` (`Unicode-3.0`) closed:** Add crate-scoped `[[licenses.exceptions]]` in `deny.toml` for transitive data-table crates and keep notice text in `NOTICE`. Never add `Unicode-3.0` to global `allow`.
* **`ring` clarification:** Add `[[licenses.clarify]]` plus a scoped exception for `ring` (`ISC AND MIT AND OpenSSL`). Ban `openssl-sys`, `onig`, `mupdf`, `espeak-ng-sys`, `espeak-rs`, and `OFL-1.1` bundled fonts.
* **`webpki-roots` floor:** Ban `webpki-roots < 0.26.11` (`MPL-2.0`).
* **HTTP and MCP walls:** Declare no direct `reqwest` or `rmcp` dependency per [ADR-0035](../adr/0035-protocols.md). `deny.toml` allows `reqwest` only below `iroh`, `iroh-relay`, and `n0-dns-resolver`.
* Keep `librqbit`, `biscuit-auth`, `difftastic`, and `aya-ebpf` on the deny list.

### 5.3 Open Question Triggers

* **`Q2` (`gpui` pin) closed:** `srx-ui` pins `gpui = "=0.3.0"`. [ADR-0001](../adr/0001-ui.md) records the checksums and the patch provenance.
* Record `BestEffort` for macOS Seatbelt and Windows Job Objects.
* Limit `srx-mobile` C ABI work to `v0.3.0`.

---

## 6. ADE Capability Plan

This section plans the ADE capability list. It keeps [ADR-0034](../adr/0034-rings.md) intact.
`v0.1.0` ships the `21`-crate `L0+L1` core. Leave index, review, MCP, desktop, and bot work for later layers.

Each row names one capability, the `v0.1.0` slice, and the later close.
A slice is feasible in `v0.1.0` only when `L0` or `L1` already owns the crate.

```mermaid
flowchart TD
    Cap["ADE capability list"] --> V01["v0.1.0 L0+L1 slices"]
    V01 --> Gate["CUJ 1 ADEMark receipts"]
    Gate --> V02["v0.2.0 intent, receipts, pins"]
    V02 --> V03["v0.3.0 semantic merge and review"]
    V03 --> V04["v0.4.0 fleet identity and bot triage"]
```

### 6.1 Placement Rule

* Put a runtime slice in `v0.1.0` only when an `L0` or `L1` crate can ship it.
* Use the `21`-crate `L0+L1` list in [rings.md](./rings.md).
* A `tools/` package such as `srx-flow` may ship a `v0.1.0` intake tag.
* Keep `srx-index`, `srx-mcp`, `srx-ui`, `srx-web`, `srx-mobile`, and `srx-bots` work on the release that ships those crates.
* Do not add crates to the `21`-crate `v0.1.0` core for this list.
* Close a capability only when the later slice lands. Treat a `v0.1.0` slice as a floor.

### 6.2 Capability Map

| ID | Capability | `v0.1.0` slice | Later close |
| :--- | :--- | :--- | :--- |
| `ADE-01` | Per-agent sandbox | Ship plain detached worktrees in `srx-vcs`. Bind `PortLeaseRegistry` in `srxd`. Route builds through leased external `CARGO_TARGET_DIR` slots ([storage.md](./storage.md)). | `v0.2.0`: `DbBranchProvider` per worktree DB. Per-agent background services. |
| `ADE-02` | Pre-merge conflict check | Run `git merge-tree` on Refinery batches. Keep static glob checks. | `v0.2.0`: enforce `file_edit_intents`. `v0.3.0`: AST, symbol, and contract checks across active branches. |
| `ADE-03` | Multi-agent coordination | Keep `task_leases` and worktree owner hooks. | `v0.2.0`: ship `/work` DAG waves. Add pre-write intent locks. Bind planner-to-worker ownership on every write. |
| `ADE-04` | Triage control plane | CLI and TUI list sessions as blocked, ready, active, or failed. | `v0.2.0`: add desktop. `v0.3.0`: add web and mobile. `v0.4.0`: add bots and one inbox. |
| `ADE-05` | Verifiable receipts | Record command, exit code, and file digests on the hash-chained verify receipt. | `v0.2.0`: `ReplayTapeV2` stores full command logs and permission vectors on every change. |
| `ADE-06` | Stateful review | Keep hash-anchored diff comments. | `v0.3.0`: group diffs by intent. Show cross-branch impact. Persist dismissed comments. |
| `ADE-07` | Canonical repo rules | Keep `.agents/` as the source. Render Core 7 projections with zero drift. | `v0.2.0`: project durable memory through the same source. |
| `ADE-08` | Pinned compaction | Keep Zone 0 pins, `CompactionReport` counts, and CAS recovery. | `v0.2.0`: user pin file, `InvariantHeader`, and a per-entry prune manifest. |
| `ADE-09` | Portable sessions | `srxd` owns durable CLI and TUI sessions with move, export, and import. | `v0.3.0`: phone and web resume the same session with no local fork. |
| `ADE-10` | On-demand tool load | Freeze Zone 0 tools in `srx-agent`. | `v0.2.0`: `srx-mcp` loads a schema only when the agent calls that tool. |
| `ADE-11` | Ranked repo retrieval | Keep bounded grep in the `v0.1.0` agent loop. `srx-index` stays out of the `21`-crate core. | `v0.2.0`: `MapProvider` IPC to `srx-index`. Close full call graphs (`FF-017`). |
| `ADE-12` | Scoped agent identity | Keep proxy egress and the audit chain. Child tools receive no raw secrets. | `v0.2.0`: short-lived per-agent credentials. `v0.4.0`: fleet identity across cluster workers. |
| `ADE-13` | Runtime guardrails | Enforce Cedar, sandbox, and write bounds in `srxd`. | `v0.2.0`: fail-closed hooks on BYO CLIs. Move builtin tool checks out of the agent loop. |
| `ADE-14` | Untrusted-input isolation | Tag tool and webhook bytes with `TrustRank`. Enforce Cedar `inv-3*`. Tag `srx-flow` issue and PR intake. | `v0.2.0`: tag every forge comment before the agent loop. |
| `ADE-15` | Risk-tiered approvals | Auto-allow read-only local tools. Queue `RequireApproval` for destructive tools. | `v0.2.0`: batch irreversible and external actions into one human gate. |
| `ADE-16` | Hard budget ceilings | Enforce `TaskUsdCap` and `CampaignUsdCap`. Record spend on every `srx-llm` call. Block agent self-raise. | `v0.2.0`: per-session cap. Only authenticated `admin.sock` `operator_reset` reopens a tripped cap. |
| `ADE-17` | Thrash and loop pause | Pause on identical errors, edit-revert cycles, compaction spirals, and `AttemptCap`. | `v0.2.0`: persist guards in `unified_loop_runs` across `srxd` restart. Pause every worker on one trip. |

### 6.3 `v0.1.0` Exit Addendum

`v0.1.0` GA still requires signed `ADEMark`, secret-leak, and anti-gaming receipts. The ADE slices below sit beside that `CUJ 1` gate. They do not add crates.

* `ADE-01`: parallel worktrees bind distinct ports and run builds through leased external `CARGO_TARGET_DIR` slots with zero local `target/` directories ([storage.md](./storage.md)).
* `ADE-02`: Refinery rejects a text conflict from `git merge-tree` before human review.
* `ADE-03`: worktree owner hooks refuse a write into another session worktree.
* `ADE-04`: `srx` and `srx-tui` group local sessions into the four action buckets.
* `ADE-05`: each verified change writes one receipt with command, exit code, and file digests.
* `ADE-07`: `cargo xtask flow agents check` reports zero drift.
* `ADE-08`: compaction keeps pinned Zone 0 entries and reports drop counts.
* `ADE-09`: a CLI session resumes in TUI from `srxd` state.
* `ADE-10`: Zone 0 stays at the frozen tool set.
* `ADE-12`: child tools receive no raw provider secrets.
* `ADE-13`: Cedar denies a protected-path write even when the agent asks to skip the check.
* `ADE-14`: `TrustRank 0` input cannot write `plan/**` without a `DeclassificationReceipt`.
* `ADE-15`: a read-only local tool runs without a prompt. A destructive tool waits for approval.
* `ADE-16`: a task that exceeds `TaskUsdCap` stops. The agent cannot raise the cap.
* `ADE-17`: three identical tool errors pause the loop.

`ADE-06` and `ADE-11` stay open at `v0.1.0` GA. `ADE-06` closes in `v0.3.0`. `ADE-11` starts and closes in `v0.2.0`.

### 6.4 Later Exit Gates

* **`v0.2.0`:** Close `ADE-01` DB, cache, and background-service isolation. Close `ADE-02` `file_edit_intents`.
* **`v0.2.0`:** Close `ADE-03` `/work` waves and intent locks. Add desktop to `ADE-04`.
* **`v0.2.0`:** Close `ADE-05` full proof bundles. Close `ADE-07` memory projection.
* **`v0.2.0`:** Close `ADE-08` prune manifests. Close `ADE-10` on-demand schema load.
* **`v0.2.0`:** Close `ADE-11` with `MapProvider` IPC and `FF-017` call graphs.
* **`v0.2.0`:** Close `ADE-12` per-agent credentials. Close `ADE-13` fail-closed BYO hooks.
* **`v0.2.0`:** Close `ADE-14` forge taint. Close `ADE-15` batched gates.
* **`v0.2.0`:** Close `ADE-16` session caps with `operator_reset`. Close `ADE-17` durable pause.
* **`v0.3.0`:** Close `ADE-02` semantic merge. Close `ADE-06` intent review.
* **`v0.3.0`:** Close `ADE-09` phone and web session resume. Add web and mobile to the triage plane.
* **`v0.4.0`:** Close `ADE-04` with bots and one inbox. Close `ADE-12` fleet identity.
* **`v0.4.0`:** Keep `AirgapLocal` deny on remote identity export.

---

### 6.5 Task continuity

The [continuity design](./continuity.md) adds a test sequence to the capability map.
The [implementation plan](../plan/epics/e-ade-continuity.md) assigns owners and acceptance cases.
Phase order does not change release dates, crate placement or freeze status.

* P0 extends `ADE-04`, `ADE-09` and `ADE-15`. Prove local recovery and one decision across CLI and TUI.
* P1 extends `ADE-01`, `ADE-05` and `ADE-06`. Protect every root and test the selected result before apply.
* P2 extends `ADE-02`, `ADE-03` and `ADE-16`. Limit child work and test the combined result.
* P3 extends `ADE-04` and `ADE-09`. Add desktop and editor first. Add remote clients at their release layer.
* P4 adds fixed comparisons and host schedules after P3. Require independent checks and durable run identities.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Microkernel minimality justifies the lean `L0+L1` `v0.1.0` cut. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` anchors staged policy enforcement across `v0.1.0` to `v1.0.0` milestones. |
| [`10.1145/3381052.3381315`](https://doi.org/10.1145/3381052.3381315) | `adopt` | [security](../research/security.md) | Firecracker proves lightweight microVM isolation works for untrusted roadmap tiers. |
| [`2409.14252v1`](https://arxiv.org/abs/2409.14252v1) | `adopt` | [crdt](../research/crdt.md) | Eg-walker underpins `loro` sync planning for `v0.2.0` collab. |
