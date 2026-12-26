# Sharbh Architecture Decision Records (`adr/`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-24
* **Version:** `0.0.1`
* **Status:** 29 Accepted, 2 Proposed
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)

These records lock Sharbh's foundation crates and runtime boundaries. Each record documents trade-offs, a first-party library or fork path, future enhancements, rejected options, and an exit trigger.

<!-- srx:sync:start:adr_index_summary -->
* **Accepted Records:** 32 | **Version:** `0.0.1`

| ID | Title | Status | Scope |
| :--- | :--- | :--- | :--- |
| [ADR-0001](./0001-ui.md) | GPU UI Framework | **Accepted** | Desktop client (`srx-ui`), `AccessKit`, and multi-surface UI strategy |
| [ADR-0002](./0002-crdt.md) | CRDT Engine | **Accepted** | `ChangeId` provenance, single-writer per-peer COB refs, and `srx-collab` sync schema |
| [ADR-0003](./0003-search.md) | Local Search Backend | **Accepted** | `srx-index` storage and crash contract (`srx-index.db`) |
| [ADR-0004](./0004-buffer.md) | Text Buffer Line | **Accepted** | `srx-editor` text storage and offset conversions |
| [ADR-0005](./0005-vt.md) | VT Parser Backend | **Accepted** | `srx-pty` `VtBackend` trait and terminal escape parsing |
| [ADR-0006](./0006-transport.md) | Agent Runtime and LLM Transport | **Accepted** | `srx-agent` loop and `srx-llm` `LlmTransport` |
| [ADR-0007](./0007-sandbox.md) | PTC and Extension Boundary | **Accepted** | `v0.1.0` `0G` pure-Rust `srx-wasm`/`srx-wit` (`sharbh:core@1.0.0`), deferred `v0.4.0` `wasmtime >= 48.0.12` LTS AOT (`sharbh:core@2.0.0`), and `srx-policy` (`Cedar`, zero `OPA`/`Z3`). |
| [ADR-0008](./0008-microvm.md) | Cross-Platform MicroVM Sandbox Interop | **Accepted** | Optional out-of-process `Tier1MicroVm` `SandboxProvider` using `microsoft/nvx` (`MIT`, `Interop`) on Windows WHP and Linux KVM. |
| [ADR-0009](./0009-shulini.md) | Two-Track Architecture (Track A Baseline and Track B Shulini) | **Accepted** | Track A Rust baseline isolation and excluded Track B (`srx-sn`, `srx-sbc`, `Shulini`, `Pratyangira`) |
| [ADR-0010](./0010-pqc.md) | Track A Post-Quantum Cryptography Trust Plane | **Accepted** | Track A hybrid PQC TLS 1.3 (`X25519MLKEM768`), external non-LTO `srx-pqc-sys` archive, `srx-policy`/`srx-relay`/`srx-sandbox` trust-plane boundaries, and `G17.1`–`G17.7` |
| [ADR-0011](./0011-inference.md) | Local-First Hybrid LLM Inference | **Accepted** | Local-first hybrid LLM routing, `srxd`-owned supervision, 16 GiB `ResourceLeaseBroker`, gated Phase 2 `srx-llm-local`, and Phase 3 DSL rejection |
| [ADR-0012](./0012-font.md) | First-Party Clean-Room Apache-2.0 Nerd Font Suite | **Accepted** | Zero-dependency `crates/srx-font`, `Normal` and `Mono` `Apache-2.0` Nerd Font `.ttf` generation, pure-Rust `.ttf` patcher, and `U+E900..=U+E936` `PUA` allocation |
| [ADR-0013](./0013-arcade.md) | Procedural 3D Developer Arcade (`srx-arcade`) | **Accepted** | — |
| [ADR-0014](./0014-platforms.md) | Dedicated Platforms, Signed Hub, and Aggregator Interop | **Accepted** | `Sharbh Hub`, `Sharbh Gateway`, `Sharbh Catalog`, sibling-repo topology, `DSSE`/`TUF` manifest trust, `ZdrAssurance`, and Hugging Face / OpenCode Zen & Go `Interop` |
| [ADR-0015](./0015-plugin.md) | Unified Plugin Ecosystem and Supply-Chain Boundary | **Accepted** | Staged unified `Plugin` ecosystem (`v0.1.0` through `v0.4.0`), `plugin.toml` convergence over `srx-mcp::customizations`, `srx-policy::hub` `DSSE`/`TUF` reuse, non-rewindable trust tables (`KERNEL_SCHEMA_VERSION = 5`), `O(1)` `Cedar` templates, and `UiSlotTree`. |
| [ADR-0016](./0016-blobs.md) | Content-Verified Blob and Torrent Distribution | **Accepted** | Content-verified blob distribution (`srx-blob` inside `crates/srx-collab`), `iroh 1.7.0` + `iroh-blobs 0.105.0` default transport, `hub_download.rs` `BEP 52` WebSeed reuse, `.srx/blobs/<name>.toml` pointers, `librqbit 9.1.0` Phase 0 exclusion, and default-off `--features blob-bt` gate. |
| [ADR-0017](./0017-airgap.md) | Zero-RF Air-Gap Operation and Offline Transfer Bundles | **Accepted** | Zero-RF `AirgapLocal` verification (`srx doctor --airgap`), `.srx-depot/` offline transfer bundles (`srx-sys --features depot`), `G17.5` `id-MLDSA65-Ed25519-SHA512` detached signing, `StreamingSecretScrubber` + `AirgapExportReceipt`, `KERNEL_V6_USER_VERSION = 6` replay ledger, three-lane `0700` quarantine, and `Shulni`/`Prangri` Trinity boundaries. |
| [ADR-0018](./0018-proximity.md) | Orthogonal BLE 5 Proximity Mesh | **Accepted** | Default-off desktop GATT-only BLE 5 sync (`srx-proximity` inside `crates/srx-collab`), `ForegroundManual` session-TTL pairing, `WanFrame`/`x25519`/`SSHSIG` reuse, `bao-tree` `1–4 KiB` leaves, zero-GPL `zbus` Linux adapter, `deny.toml` bans, frozen `SRX_MOBILE_ABI_VERSION = 1`, and `Shulni`/`Prangri` Trinity boundaries. |
| [ADR-0019](./0019-licensing.md) | Sole Apache-2.0 Licensing, DCO, and Sovereignty Boundary | **Accepted** | Sole `Apache-2.0` licensing across all `SharbhDev` OSS repositories (`44` workspace crates + `14` excluded crates), `sn-base` `LLVM-exception`, DCO-only contributions, explicit `REUSE.toml`, `5`-submodule HTTPS allowlist, and provenance notes. |
| [ADR-0020](./0020-commercial.md) | Commercial Boundary, Zero-Entitlement Open Core, and Act-2 Trinity Gating | **Accepted** | Zero-entitlement `Apache-2.0` workspace boundary, one-way `SharbhDev/sharbh-enterprise` separation, Phase-1 headless seams (`AuditExporter`, `CMD_AUDIT_EXPORT`/`CMD_DIAG_BUNDLE`, `OrgMdm` ACLs, `V-INV-21` DSSE), Act-2 `Shulni`/`Prangri` proof-gate stop-loss, and `cargo xtask validate` enforcement. |
| [ADR-0021](./0021-morph.md) | Adaptive Fidelity and Morphing UI Architecture | **Proposed** | Canonical `F0`–`F4` adaptive fidelity profiles (`FF-213`–`FF-216`), uncapped display-native VRR pacing, dual `UiCore` and `UiEffects` resource leases, Three-Zone Optical Render Graph, `INV-SURF-02` `[surface]` lockdown, desktop/TUI/web Morph Sliders, and Stage-2 `Prangri` reuse. |
| [ADR-0022](./0022-mesh.md) | Peer-to-Peer Compute and Inference Mesh | **Accepted** | Default-off `srx-mesh` worker (`--features compute-mesh`), 3-ALPN mux (`iroh_blobs::ALPN`, `sharbh/mesh/1`, `sharbh/tensor/1`), `KERNEL_V7_USER_VERSION = 7` (`65` tables), decoupled `srxd` preemption, `Cedar` `inv-15a`–`inv-15f`, `DaemonRuntime::handshake` cap intersection, `0x0B00..=0x0B0F` RPCs, `FF-208`–`FF-212`, Phase 1.5 speculative decoding, and Phase 2 pipeline foundations. |
| [ADR-0023](./0023-benchmarks.md) | Independent ADE Benchmark Boundary, Phase 0 Verification Tier, and Phased Rollout | **Accepted** | Unmounted neutral benchmark repository (`<org>/<mark>`), sole `Apache-2.0` code and `CC-BY-4.0` data licenses, Phase 0 `EvidenceTier::DynamicTest` fix in `crates/srx-verify`, zero-stub CI in `.github/workflows/bench-interop.yml`, `Blocked_MissingPrereq` hooks in `crates/srx-xtask`, and zero-crypto `crates/srx-site`. |
| [ADR-0024](./0024-fix.md) | Lean Unified /fix Workflow and Pure-Rust Issue/PR Pipeline | **Accepted** | Canonical zero-dependency `srx-flow` issue and read-only PR pipeline, multi-repo `doors.rs` and `worktree.rs` parameterization, `.github/` pure-Rust script policy, aligned Issue Forms, four upgraded front-doors (`/fix`, `/triage`, `/review`, `/land`), and preservation of `ADR-0019` Decision #6. |
| [ADR-0025](./0025-identity.md) | Sharbh Identity Core and Two-Vault Sync | **Accepted** | Local `SrxId`, three-role key custody, causal DAG `IdLog`, `SRX-RK1-` Recovery Kit, two-vault `O(N)` `ChaCha20-Poly1305` sync, `srx-identity.db`, `Cedar` `inv-6`/`inv-16a`–`inv-16d`, `0x0D70..=0x0D78` RPCs, `srx id` CLI, `TvEnrollmentView`, and `FF-217`–`FF-222`. |
| [ADR-0026](./0026-tdd.md) | Trinity TDD and Real-Surface UI Testing | **Accepted** | `gpui-headless` feature isolation (`K-INV-15` zero `test-support` in `gpui-native`), real-surface oracles (`VisualTestContext`, `srx-tui` `TestBackend` plus Unix PTY `AlacrittyVtBackend`, single `srx-xtask` headless-browser smoke runner, `prangri` `OverlayDispatcher` hit-tests, `shulni` `sn_diff.rs`), and stateless `tests/*.rs` CI Red-First gate. |
| [ADR-0027](./0027-vaults.md) | Sensitive Identity Vaults and Recovery Rotation | **Accepted** | Vault `2` (`SecurityPolicy`), Vault `3` (`Secrets`), Vault `4` (`HistoryMemory`), `RecoveryKeySet` rotation, `VaultPurgeChunk` tombstones, `Cedar` `inv-16e`/`inv-16f`, `0x0D79..=0x0D7B` RPCs, and `FF-223`–`FF-225`. |
| [ADR-0028](./0028-testing.md) | Trika TDD, Security Hardening, and Staging Verification | **Proposed** | External-only PRs and `refs/heads/refinery/verified` `(tree_oid, base_oid)` staging, `srx-sys` core fail-closed I/O, `SecretDigest` in `srx-proto`, two `clippy.toml` profiles, `srx-verify` lexical scanners and CLI reuse, trusted `merge_base` replay judge, Linux `gpui-headless`, `srx-tui` PTY tests, `srx-web` CSP header tests (with `cdp.rs` deferred), `shulni/adr/0008-testing.md`, `prangri/adr/0010-testing.md`, nightly `cargo-mutants` (`VerifyLane::Lane2`), and `[T1:*]` diagnostics. |
| [ADR-0029](./0029-ptc.md) | Pure-Rust Programmatic Tool Calling (Code Mode) | **Accepted** | Pure-Rust read-only `srx-ptc` `Code Mode` inside `crates/srx-wasm/src/ptc/` (`v0.1.0` Checkpoint `0G`, `FF-039`), `srx-proto::ptc` (`0x0330..=0x0339`, `CapFlags::PTC_V1 = 1 << 27`, `WORKER_ID_WASM_PTC_BYTES`), `srxd`-owned `Origin` taint, `Cedar` `AgentPolicyGate`, hybrid `9`-tool `Zone 0` discovery, and `crates/srxd/Cargo.toml` `srx-mcp` reconciliation. |
| [ADR-0030](./0030-quota.md) | Subscription Quota Tracking and Multi-Account Rotation | **Accepted** | `CapFlags::QUOTA_POOL_V1`, `0x032C..=0x032F` RPCs, `KERNEL_V9_DDL`, `TrustRing` routing, `Draining` hysteresis, `quota-panel.v1.json`, `srx-relay` `O_NOFOLLOW` range media, and tail-only `srx-mobile` `SyncBatch`. |
| [ADR-0031](./0031-federation.md) | Post-Quantum X-Wing Envelopes, Stateless Federation, and Multi-Profile Isolation | **Accepted** | `X-Wing` `envelope_ver = 2` (`identity-pqc`), stateless `OIDC/JWKS` (`EdDSA` and `ES256`) and `did:web` federation (`RFC 8628`), `Cedar` `inv-16g`, `srx-identity.db` `v3`, multi-profile isolation, `0x0D7C..=0x0D7F` RPCs, and `FF-226`–`FF-228`. |
| [ADR-0032](./0032-codemode.md) | Code Mode v0.2.0 Mutations, Encrypted Resume, Trace UI, and BYO MCP | **Accepted** | `v0.2.0` extensions to pure-Rust `srx-ptc` `Code Mode` (`NG-1`–`NG-4`, `design/codemode.md`): sequential in-script mutations with LIFO `CAS` rollback, AEAD `srx-ptc-ckpt-v1` suspend/resume (`CapFlags::PTC_V2 = 1 << 33`, `CMD_PTC_RESUME = 0x0331`, `0x033A..=0x033C`, `KERNEL_V11_DDL` `ptc_checkpoints`), Client-plane operator controls (`CMD_PTC_ROLLBACK = 0x033D`, `CMD_PTC_READ_SPAN = 0x033E`, `srx ptc`, TUI `/ptc`, Web `/api/v1/ptc/*` and Operator forms), headless five-surface `srx-kit::ptc_trace::PtcTraceViewModel`, opt-in inbound BYO MCP (`srxd::ptc_mcp`, `srx mcp serve-ptc`), and syntax-only `ptc-js/v1` Lark grammar (`srx-llm/src/ptc_grammar.lark`). |
<!-- srx:sync:end:adr_index_summary -->

## First-Party Library and Fork Policy

Sharbh treats every `Foundation` crate as a replaceable dependency behind an internal trait.

* If an upstream crate meets Sharbh's needs, link it behind the trait and pin its version.
* If an upstream crate lacks required capabilities, fork permissive allowlisted code with attribution or build a new clean-room pure-Rust `srx-*` crate.
* Never copy source code, prompts, templates, or verbatim schemas from copyleft, source-available, proprietary, or all-rights-reserved repositories.

## Decision Summary

| ADR | Gate | Status | Chosen Stack | License | Unlocked Spec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [ADR-0001](./0001-ui.md) | GPU UI Framework | **Accepted** | `gpui` (`0.3.x`, patched) behind semantic `srx-kit` seam | `Apache-2.0` | Desktop client and `AccessKit` |
| [ADR-0002](./0002-crdt.md) | CRDT Engine | **Accepted** | `loro 1.20.0` (Eg-walker) | `MIT` | `ChangeId` provenance and `srx-collab` |
| [ADR-0003](./0003-search.md) | Local Search Backend | **Accepted** | Bundled SQLite FTS5 (`srx-index.db`, `srx-index-sys`) | `MIT` / Public Domain | `srx-index` (`ort = "=2.0.0-rc.15"`) |
| [ADR-0004](./0004-buffer.md) | Text Buffer Line | **Accepted** | `ropey 1.6.x` with typed offsets | `MIT` | `srx-editor` |
| [ADR-0005](./0005-vt.md) | VT Parser Backend | **Accepted** | `alacritty_terminal 0.26.x` + `srx-pty-sys` | `Apache-2.0` / `MIT` | `srx-pty` `VtBackendFactory` |
| [ADR-0006](./0006-transport.md) | Agent Runtime and Transport | **Accepted** | First-party loop + patched `opencode-ai` | `Apache-2.0` / `MIT` deps | `srx-agent` and `srx-llm` |
| [ADR-0007](./0007-sandbox.md) | Extension and Policy Boundary | **Accepted** | `WASI 0.3` AOT (`v0.4.0`), `Cedar` + `cvc5` | `Apache-2.0 WITH LLVM-exception` | `srx-wasm` (`psychoscript` cut) |
| [ADR-0008](./0008-microvm.md) | Cross-Platform MicroVM Interop | **Accepted** | Out-of-process `microsoft/nvx` (`Interop`, zero `GPL-2.0` bundle) | `MIT` (external guest kernel) | `srx-sandbox` Windows WHP `Tier1MicroVm` |
| [ADR-0009](./0009-shulini.md) | Two-Track Architecture | **Accepted** | Track A Rust baseline + excluded Track B (`srx-sn` ISO C11, `srx-sbc`) | `Apache-2.0` (`sn-base`: `LLVM-exception`) | [design/shulini.md](../design/shulini.md) (`G0`–`G17`) |
| [ADR-0010](./0010-pqc.md) | Track A PQC Trust Plane | **Accepted** | `ring` + `libcrux-ml-kem` `CryptoProvider`, external `-fno-lto` `srx-pqc-sys` (`.a`) | `Apache-2.0` | `OQ-6` closed; `G17.1`–`G17.7` |
| [ADR-0011](./0011-inference.md) | Local-First Hybrid LLM Inference | **Accepted** | Phase 1 `Interop` (`hyper 1.x`); gated Phase 2 `srx-llm-local` (`mistralrs-core` + `llguidance`) | `Apache-2.0` / `MIT` deps | [design/inference.md](../design/inference.md) |
| [ADR-0012](./0012-font.md) | Clean-Room Apache-2.0 Nerd Font Suite | **Accepted** | Zero-dep `srx-font` (`Normal` + `Mono` + `Symbols` TTFs, patcher, `U+E900..=U+E936` PUA) | `Apache-2.0` | [design/font.md](../design/font.md) |
| [ADR-0013](./0013-arcade.md) | Procedural 3D Developer Arcade | **Accepted** | Excluded zero-dep `srx-arcade` + `srx-arcade-sys` (WebGL2, 6-export ABI, `/learn/play/cedar/*` SRI) | `Apache-2.0` | [design/arcade.md](../design/arcade.md) |
| [ADR-0014](./0014-platforms.md) | Dedicated Platforms, Signed Hub, and Aggregator Interop | **Accepted** | Sibling-repo `Sharbh Hub` + `Sharbh Gateway` (`metered`/`pack`), `DSSE`+`TUF`, HF & OpenCode Zen/Go `Interop` | `Apache-2.0` | [design/platforms.md](../design/platforms.md) |
| [ADR-0015](./0015-plugin.md) | Unified Plugin Ecosystem | **Accepted** | `plugin.toml` + `JCS` + `BLAKE3`, `srx-mcp`, `Cedar`, `UiSlotTree`, `ADR-0014` `DSSE`/`TUF`, `WASI 0.3` (`0G`/`v0.4.0`) | `Apache-2.0` / `LLVM-exception` deps | [design/plugins.md](../design/plugins.md) |
| [ADR-0016](./0016-blobs.md) | Content-Verified Blob and Torrent Distribution | **Accepted** | `iroh 1.7.0` + `iroh-blobs 0.105.0` (`ring`), `hub_download.rs`, `BEP 52` codec (`librqbit 9.1.0` excluded) | `Apache-2.0` / `MIT` deps | [design/blobs.md](../design/blobs.md) |
| [ADR-0017](./0017-airgap.md) | Zero-RF Air-Gap Operation and Offline Transfer Bundles | **Accepted** | `.srx-depot/` slices (`srx-sys --features depot`), `G17.5` (`3,405 B`), `StreamingSecretScrubber`, `srx-kernel.db` `v6`, `Shulni`/`Prangri` walls | `Apache-2.0` | [design/airgap.md](../design/airgap.md) |
| [ADR-0018](./0018-proximity.md) | Orthogonal BLE 5 Proximity Mesh | **Accepted** | Desktop GATT-only `srx-proximity` (`--features proximity-ble`), `zbus` (`BlueZ`), `WanFrame`/`x25519`/`bao-tree`, `Shulni`/`Prangri` walls | `Apache-2.0` / `MIT` deps | [design/proximity.md](../design/proximity.md) |
| [ADR-0019](./0019-licensing.md) | Sole Apache-2.0 Licensing and Sovereignty | **Accepted** | Sole `Apache-2.0`, `sn-base` `LLVM-exception`, DCO 1.1, explicit `REUSE.toml`, 4-repo HTTPS allowlist | `Apache-2.0` | [design/sovereignty.md](../design/sovereignty.md) |
| [ADR-0020](./0020-commercial.md) | Commercial Boundary and Zero-Entitlement Open Core | **Accepted** | Zero-entitlement `validate` gate, one-way `sharbh-enterprise`, Phase-1 seams (`0x0076`/`0x0077`, `DSSE`), Act-2 `M4`/`G14` stop-loss | `Apache-2.0` | [design/business.md](../design/business.md) |
| [ADR-0021](./0021-morph.md) | Adaptive Fidelity and Morphing UI | **Proposed** | `srx-kit::morph` (`F0`–`F4`), uncapped VRR, dual `UiCore`/`UiEffects` leases, Zone 0–2 graph | `Apache-2.0` | [design/morph.md](../design/morph.md) |
| [ADR-0022](./0022-mesh.md) | Peer-to-Peer Compute and Inference Mesh | **Accepted** | Default-off `srx-mesh` (`--features compute-mesh`), 3-ALPN mux, `v7` preemption, `Cedar` `inv-15a`–`inv-15f` | `Apache-2.0` / `MIT` deps | [design/mesh.md](../design/mesh.md) |
| [ADR-0023](./0023-benchmarks.md) | Independent ADE Benchmark Boundary | **Accepted** | Unmounted `<org>/<mark>`, `DynamicTest` tier, zero-stub CI, `Blocked_MissingPrereq`, zero-crypto `srx-site` | `Apache-2.0` / `CC-BY-4.0` | [design/benchmarks.md](../design/benchmarks.md) |
| [ADR-0024](./0024-fix.md) | Lean Unified /fix Workflow | **Accepted** | Canonical `srx-flow` issue/PR pipeline, multi-repo `doors.rs`, `.github/` script policy, aligned templates | `Apache-2.0` | [design/fix.md](../design/fix.md) |
| [ADR-0025](./0025-identity.md) | Sharbh Identity Core and Two-Vault Sync | **Accepted** | Local `SrxId`, causal DAG `IdLog`, `SRX-RK1-`, `O(N)` `ChaCha20-Poly1305` two-vault sync, `Cedar` `inv-16a`–`inv-16d` | `Apache-2.0` | [design/identity.md](../design/identity.md) |
| [ADR-0026](./0026-tdd.md) | Trinity TDD and Real-Surface UI Testing | **Accepted** | `gpui-headless` isolation (`K-INV-15`), `VisualTestContext`, Unix PTY oracle, single `srx-xtask` CDP runner, stateless CI Red-First gate | `Apache-2.0` | [design/testing.md](../design/testing.md) |
| [ADR-0027](./0027-vaults.md) | Sensitive Identity Vaults | **Accepted** | Vault `2` `ApprovalReceipt`, Vault `3` static BYOK + rotation checklist, Vault `4` Merkle scrub + tombstones, `Cedar` `inv-16e`/`inv-16f` | `Apache-2.0` | [design/identity.md](../design/identity.md) |
| [ADR-0028](./0028-testing.md) | Trika TDD, Security Hardening, and Staging Verification | **Proposed** | External-only PRs + `refinery/verified`, `srx-sys`/`SecretDigest`/`clippy.toml`, `srx-verify` CLIs, Linux `gpui-headless`, nightly `cargo-mutants` | `Apache-2.0` | [design/testing.md](../design/testing.md) |
| [ADR-0029](./0029-ptc.md) | Pure-Rust PTC (Code Mode) | **Accepted** | Pure-Rust `srx-ptc` (`crates/srx-wasm/src/ptc/`), `0x0330..=0x0339`, `srxd` `Origin` taint, `9`-tool `Zone 0` | `Apache-2.0` | [design/ptc.md](../design/ptc.md) |
| [ADR-0030](./0030-quota.md) | Subscription Quota Tracking and Multi-Account Rotation | **Accepted** | `CapFlags::QUOTA_POOL_V1`, `0x032C..=0x032F`, `KERNEL_V9_DDL`, `TrustRing`, `Draining`, `quota-panel.v1.json`, `SyncBatch < 256 KiB` | `Apache-2.0` | [design/quota.md](../design/quota.md) |
| [ADR-0031](./0031-federation.md) | Post-Quantum X-Wing Envelopes, Stateless Federation, and Multi-Profile Isolation | **Accepted** | `X-Wing` `v2` (`identity-pqc`), stateless `OIDC/JWKS` + `did:web`, `Cedar` `inv-16g`, `srx-identity.db` `v3`, multi-profile isolation | `Apache-2.0` | [design/identity.md](../design/identity.md) |
| [ADR-0032](./0032-codemode.md) | Code Mode v0.2.0 Mutations, Encrypted Resume, Trace UI, and BYO MCP | **Accepted** | `CapFlags::PTC_V2 = 1 << 33`, `0x0331`/`0x033A..=0x033C`, `KERNEL_V11` `ptc_checkpoints`, 5-surface `PtcTraceViewModel`, `srxd::ptc_mcp`, `ptc_grammar.lark` | `Apache-2.0` | [design/codemode.md](../design/codemode.md) |

## Trade-offs and Future Enhancements Matrix

| ADR | Primary Trade-off | Mitigation | First-Party / Fork Path | Key Future Enhancements |
| :--- | :--- | :--- | :--- | :--- |
| [ADR-0001](./0001-ui.md) | Missing table/editor widgets; `cbindgen` build dep; unthrottled `AccessKit` | Patch `gpui_platform_apple`; throttle `AccessKit`; build `srx-editor` and `srx-kit` | Fork `gpui` or build `srx-gui` over `srx-kit` | Partial-damage paint, `srx-drive` UDS harness, narrow `<768 px`, `wasm32` |
| [ADR-0002](./0002-crdt.md) | Non-Yjs wire bytes; undo vs checkpoint split | JSON/OT edge bridge; separate `Keystroke Undo` | Fork `loro` or build clean-room `srx-crdt` | Binary `iroh` deltas, `ChangeId` compaction, MLS mailboxes, time-travel UI |
| [ADR-0003](./0003-search.md) | Slower than `tantivy` on huge regex queries; alpha vectors | Optional `Zoekt`; rebuildable schema stamp | Build safe pure-Rust `srx-search` | Merkle SHA-256 skip, `SCIP` PageRank RRF, quantized HNSW/IVF |
| [ADR-0004](./0004-buffer.md) | `char`-to-byte conversion; no generic `SumTree` | Typed offset newtypes and `proptest` round-trips | Fork `ropey` or build clean-room `srx-rope` | `ropey 2.0` bytes, multi-cursor CAS, `O(log n)` block heights, `>100 MB` paging |
| [ADR-0005](./0005-vt.md) | Kitty gaps on pure-Rust default; optional Zig SBOM | Feature-gate `libghostty-vt` behind `VtBackend` | Fork `alacritty_terminal` or build `srx-vt` | Pure-Rust Kitty parity, `DEC 2026`, LZ4 scrollback, `100 KB/5 KB` `FlowControl` |
| [ADR-0006](./0006-transport.md) | Pre-1.0 (`0.1.1`) churn; block `.from_env()` | Pin revisions behind `LlmTransport`; use `.no_auth()` | Fork `opencode-ai` or build `srx-transport` | Fallback chains, `60k`-lead compaction, local+remote router, `CAS` `read_cas_span` |
| [ADR-0007](./0007-sandbox.md) | `WASI 0.3` LTS Cranelift CVEs | Pin `wasmtime 48.0.x` LTS; run `AgentPolicyGate` | Build clean-room `srx-ptc` (`psychoscript` removed) | WASI 0.3 async streams, `SCM_RIGHTS` SHM, `toBytes` resume, `wasmCloud` burst |
| [ADR-0008](./0008-microvm.md) | Alpha CLI churn; external Linux guest kernel | Pin CLI version; external SHA-256/`sigstore` image | Switch `SandboxProvider` to `Firecracker`/`microsandbox` | Warm VM pools, unified `sigstore` manifest, VSOCK `srx-proto` |
| [ADR-0009](./0009-shulini.md) | Dual-track drift; C11 toolchain pin; bus factor | `G16` `N-1` decoders, `OQ-1` digests, `G0`/`G2`/`G14` stop-losses | Pure-Rust Track A stays intact if gates fail | `OQ-5` native emitters vs. C11, RFC split, SLSA attestation |
| [ADR-0010](./0010-pqc.md) | External `.a` build; `CryptoProvider` churn; raw dumps | Pre-strip `objdump`, ACVP KATs, `< 32 B` armor headers | Swap to PQCA `mldsa-native`/`mlkem-native` | Close `OQ-7`, `v0.4.0` `WIT` padded crypto calls |
| [ADR-0011](./0011-inference.md) | External `Interop` binaries; `mistralrs-core` compile cost | `WeightCasStore`, `2.5 GiB` spike reserve, `local-infer` gate | Retain supervised `llama-server` as default | `HeaderFitPredictor`, `sap.rs`, `SCM_RIGHTS`, outbound TLS |
| [ADR-0012](./0012-font.md) | Geometric outlines lack hinting; subset NF v3 icons | Pure-Rust `srx-font` emits `Normal`, `Mono`, and `Symbols` + patcher | Keep `srx-font` zero-dep standalone tool; patch `Go` / `Go Mono` | TrueType hinting, full NF v3 coverage, Indic scripts |
| [ADR-0013](./0013-arcade.md) | WebGL2 only; DOM HUD; no `#r=` replay in M1 and M2 | Classic normal-DOM pure-CSS fallback; `sha256` SRI airlock | Standalone `srx-arcade` (`forbid`) + `srx-arcade-sys` (`deny`) | Titles 2–4, WebGPU, `#r=` replay, submodule aggregation |
| [ADR-0014](./0014-platforms.md) | External aggregators lack wire-verifiable `ZDR`; sibling repo sync | 3-tier `ZdrAssurance`, `srx-proxy` body checks, `UserPinned`, JCS golden vectors | Sibling repos (`hub`, `gateway`); static Hub pre-GA | Outbound `tokio-rustls`, `4 MiB` chunk verify, quantization canaries, `WASI 0.3` manifests |
| [ADR-0015](./0015-plugin.md) | No `v0.1.0` hosted store or compiled Tree-sitter; macOS/Windows strict hook floor | Static `Sharbh Hub` + custom `Tap`, `.scm` + `syntect`, hook lifting, `Tier 1` microVM | Reuse `srx-mcp`, `srx-kit`, `srx-policy`, `srx-store`, `srx-verify`, `ADR-0014` | `srx-ptc`, `toBytes` resume, `wasmCloud`, `M-of-N` taps |
| [ADR-0016](./0016-blobs.md) | No live public BitTorrent peer-wire in default `v0.3.0`; `BEP 9` omits `piece layers` | `iroh-blobs 0.105.0` + `hub_download.rs` + `.torrent` export; `V2WirePeersUnsupported` fail-closed | First-party `BEP 52` codec + `BlobSwarm`; fork or clean-room `iroh` fallback | Phase 5 `--features blob-bt`, Windows AppContainer, `--anchor`, safetensors |
| [ADR-0017](./0017-airgap.md) | No `X-Wing` mailboxes yet; manual USB handling; external `.a` archive | `.srx-depot/` only, `StreamingSecretScrubber`, local seal before receipt commit, `G17.5` fail-closed | Pure-Rust `srx-sys/src/depot.rs` + narrow `srx-pqc-sys` FFI; `Shulni`/`Prangri` zero-dep walls | `bao-tree` wireless streaming, `X-Wing` mailboxes, `mls-rs` (`v0.4.0`), optical QR |
| [ADR-0018](./0018-proximity.md) | Desktop-only v1; no background discovery or relay; `0x2A00` hostname leak | `ForegroundManual` only, `inv-13d`/`inv-14a`/`inv-8`, aggregated audit rollups, `deny.toml` bans | Pure-Rust `srx_collab::dtn` + `zbus` (`MIT`); zero-BLE `Prangri` wall | Mobile ABI v2, `CarrierPeer` relay, `L2CAP CoC`, `Shulni` `sn-sys` GATT adapter |
| [ADR-0019](./0019-licensing.md) | Forks keep perpetual `Apache-2.0` code rights; enterprise revenue shifts to SLA/indemnity | Section 6 `TRADEMARKS.md`, DCO 1.1, explicit `REUSE.toml`, 4-repo HTTPS allowlist | Track A + `srx-font`/`srx-icons` + sibling repos sole `Apache-2.0` | `v0.1.0` custodial Purpose Trust, multi-class trademark filings, `OQ-S3` counsel sign-off |
| [ADR-0020](./0020-commercial.md) | Trust-based PO reconciliation pre-`$1M` ARR; no DRM lockouts | `validate` zero-entitlement gate, HSM/DSSE bundles, split CI validation vs. signing | One-way `SharbhDev/sharbh-enterprise` consuming `Apache-2.0` crates | Pilot `#1` LOI repo launch, HA `srx-control serve`, Year-2+ FIPS builds |
| [ADR-0021](./0021-morph.md) | Unprobed OS APIs fail closed to `<= Balanced`; backdrop changes wait for next window | `ProbeHealth::Unsupported` cap, `UiEffects` preemption, Zone 0 opaque lockdown, `INV-SURF-02` | Pure-data `srx-kit::morph` (`forbid`); Stage-2 `Prangri` reuse after `G14`/`M4` | `ShaderPassId` catalog, DXGI/Wayland tearing, `shulni.dev`/`prangri.dev` parity |
| [ADR-0022](./0022-mesh.md) | Resident `srx-mesh` worker when enabled; preempted turns hold (`exit 75`) | Decoupled `srxd` `SIGKILL`/reap, `60 s` cooldown, `AirgapLocal` block, `16 MiB`/`256 MiB` relay caps | First-party `srx-mesh` inside `srx-collab` (`--features compute-mesh`) + pure `srx-remote` | `Tier1MicroVm` `TeamPeer` compute, wired `--dedicated` pipeline tests, MoE support |
| [ADR-0023](./0023-benchmarks.md) | External repo waits on `OQ-B1`–`OQ-B3` and `0C`; no built-in site crypto | `DynamicTest` tier, zero-stub CI, `Blocked_MissingPrereq` hooks, `--require-interop` | Unmounted `<org>/<mark>` with sole `Apache-2.0` code and `CC-BY-4.0` data | Phase 1A Track B probes, Phase 1B/2 paper, out-of-process receipt verify |
| [ADR-0024](./0024-fix.md) | External PRs wait on maintainer SSH-signed landing; lazy intake checks | Full-diff `Bucket D` scan, pinned `commit_id` review, static profile validator | Canonical zero-dep `crates/srx-flow` shared by `pn-xtask` and `sn-xtask` | Post-`v0.1.0` `pr merge`, `intake.yml`, Checkpoint `0C` `ForgeProvider` |
| [ADR-0025](./0025-identity.md) | Static `PK_rec` lacks PCS; `X25519` interim wrap pre-`X-Wing` | Non-secret Vault `0`/`1` only, `SRX-RK1-` redaction, detached TV writer sigs | Optional `srx-collab` `--features identity-sync` + `srx-identity.db` | `v0.3.0` sensitive vaults, `v0.4.0` OIDC/JWKS + `X-Wing` `v2` |
| [ADR-0026](./0026-tdd.md) | CI replay targets `tests/*.rs`; `CiTier 2` GPU runners deferred | `gui wall`, assertion-deletion checks, `VisualTestContext`, `DOCUMENT_CSP` assertions | Separate `std`-only `srx-xtask`/`pn-xtask`/`sn-xtask` + `gpui-headless` split | `CiTier 2` Lavapipe/WARP/macOS offscreen, off-Git baselines, ConPTY promotion |
| [ADR-0027](./0027-vaults.md) | Manual BYOK provider rotation; software-only hosts blocked from Vault `3` | `ApprovalReceipt`, `inv-16e`/`inv-16f`, `StreamingSecretScrubber`, `VaultPurgeChunk` | Opt-in `vault-history-scrub` + `srx-identity.db` `v2` | `v0.4.0` `X-Wing` `v2` + OIDC/JWKS (`RFC 8628`) |
| [ADR-0028](./0028-testing.md) | External-only PRs rely on `audit-main.yml` for bypass detection; `--offline` does not block TCP | `merge_base` judge, `[T1:TRUST]`, `[dev-dependencies]` quarantine, `check_pre_push` fail-closed | Core `srx-sys`, `SecretDigest`, two `clippy.toml` profiles, `srx-verify` CLIs | `cdp.rs`, `Red-Compile` matching, `CiTier 2` GPU runners |
| [ADR-0029](./0029-ptc.md) | `0G` read-only `ptc-js/v1` rejects TypeScript annotations; fresh worker spawn per run | `2`-error `LoopThrashGuard` fallback; 3-OS `srx-jail`; `Cedar` `AgentPolicyGate` | Pure-Rust `srx-ptc` in `srx-wasm` (`#![forbid(unsafe_code)]`, zero VM crates) | `v0.2.0` sequential mutations, `CMD_PTC_RESUME`, trace UI, `v0.4.0` `wasmtime` AOT |
| [ADR-0030](./0030-quota.md) | Off-device usage drifts `Estimated` counters; one-time `TrustRing` tagging required | Official `2xx`/`429` headers, `Draining` hysteresis, `Cedar` `TrustRing` isolation, `KERNEL_V9_DDL` | First-party `srx-llm` `QuotaTracker`/`StickyCredentialPool`, `O_NOFOLLOW` `pread` range media | `v0.2.0` `srx-webview` Browser/Media, `v0.4.0` `srx-mesh` spillover, Mobile ABI `v2` |
| [ADR-0031](./0031-federation.md) | `srx-pqc-sys` archive needed for `X-Wing`; `EdDSA` only for `OIDC/JWKS` | `enforce_min_envelope_ver`, `inv-16g`, revoke-only `federated_bindings`, strict slug dirs | Opt-in `identity-pqc` + `srx-identity.db` `v3` | `ES256`/`Sigstore`, online `srx-proxy` JWKS refresh, mobile ABI `v2` |
| [ADR-0032](./0032-codemode.md) | `Promise.all` stays read-only; external mutations cannot auto-rollback | LIFO `CAS` rollback, `HKDF-SHA256`+`AES-256-GCM` `srx-ptc-ckpt-v1`, `E011` drift check, `INV-SURF-10` | `srx-kit::ptc_trace`, `srxd::ptc_crypto`/`ptc_mcp`, `srx-llm/src/ptc_grammar.lark` | `v0.4.0` `wasmtime` AOT durable plugins (`FF-172`) |

## Dependency Map to Normative Specs

```mermaid
flowchart LR
    ADR1["ADR-0001: gpui"] --> S1["Desktop UI + AccessKit"]
    ADR2["ADR-0002: loro"] --> S2["DeltaDB + srx-collab"]
    ADR3["ADR-0003: SQLite FTS5"] --> S3["srx-index"]
    ADR4["ADR-0004: ropey 1.6.x"] --> S4["srx-editor"]
    ADR5["ADR-0005: alacritty_terminal"] --> S5["srx-pty"]
    ADR6["ADR-0006: opencode-ai"] --> S6["srx-agent + srx-llm"]
    ADR7["ADR-0007: WASI 0.3 AOT (v0.4.0)"] --> S7["srx-wasm + Cedar/cvc5"]
    ADR8["ADR-0008: nvx MicroVM Interop"] --> S8["srx-sandbox Windows WHP Tier 1"]
    ADR9["ADR-0009: Two-Track Shulini"] --> S9["Excluded Track B (srx-sn + srx-sbc)"]
    ADR10["ADR-0010: Track A PQC"] --> S10["ring + libcrux + srx-pqc-sys (.a)"]
    ADR11["ADR-0011: Local-First Inference"] --> S11["srxd leases + Phase 1 Interop + Phase 2 srx-llm-local"]
    ADR12["ADR-0012: Apache-2.0 Nerd Font Suite"] --> S12["srx-font + Normal/Mono/Symbols TTFs + srx-icons PUA"]
    ADR13["ADR-0013: Procedural 3D Arcade"] --> S13["srx-arcade + srx-arcade-sys (WebGL2 airlock)"]
    ADR14["ADR-0014: Dedicated Platforms"] --> S14["Sharbh Hub + Gateway + HF/OpenCode Interop"]
    ADR15["ADR-0015: Unified Plugin Ecosystem"] --> S15["plugin.toml + JCS + UiSlotTree + DSSE/TUF + WASI 0.3"]
    ADR16["ADR-0016: Blob and Torrent Distribution"] --> S16["iroh-blobs + BEP 52 codec + hub_download (librqbit 9.1.0 excluded)"]
    ADR17["ADR-0017: Air-Gap and Offline Bundles"] --> S17["srx-depot + G17.5 + kernel v6 + Shulni/Prangri walls"]
    ADR18["ADR-0018: BLE 5 Proximity Mesh"] --> S18["srx-proximity GATT + zbus + WanFrame + Shulni/Prangri walls"]
    ADR19["ADR-0019: Sole Apache-2.0 Licensing"] --> S19["LICENSE + DCO + REUSE + 4-repo submodules"]
    ADR20["ADR-0020: Commercial Boundary"] --> S20["Zero-entitlement gate + Phase-1 seams + Act-2 stop-loss"]
    ADR21["ADR-0021: Adaptive Fidelity (Proposed)"] --> S21["srx-kit::morph + VRR + Zone 0-2 + FF-213..216"]
    ADR22["ADR-0022: Compute and Inference Mesh"] --> S22["srx-mesh + v7 preemption + inv-15a..15f + FF-208..212"]
    ADR23["ADR-0023: Independent ADE Benchmarks"] --> S23["Unmounted external repo + DynamicTest + Zero-Stub CI"]
    ADR24["ADR-0024: Lean Unified /fix Workflow"] --> S24["Canonical srx-flow + Read-Only PR Audit + Script Policy"]
    ADR25["ADR-0025: Sharbh Identity Core"] --> S25["SrxId + DAG IdLog + Two-Vault Sync + FF-217..222"]
    ADR26["ADR-0026: Trinity TDD & UI Testing"] --> S26["gpui-headless + CDP Smoke + Stateless Red-First CI"]
    ADR27["ADR-0027: Sensitive Identity Vaults"] --> S27["Vaults 2-4 + inv-16e/f + FF-223..225"]
    ADR28["ADR-0028: Trika TDD & Hardening (Proposed)"] --> S28["refinery/verified + srx-sys + cargo-mutants"]
    ADR29["ADR-0029: Pure-Rust PTC (Code Mode)"] --> S29["srx-ptc + 0x0330..0x0339 + Origin taint"]
    ADR30["ADR-0030: Quota & Multi-Account"] --> S30["QUOTA_POOL_V1 + KERNEL_V9 + 3-tool canvas"]
    ADR31["ADR-0031: X-Wing, Federation & Profiles"] --> S31["X-Wing v2 + OIDC/JWKS + inv-16g + FF-226..228"]
    ADR32["ADR-0032: Code Mode v0.2.0"] --> S32["PTC_V2 + AEAD Resume + 5-Surface Trace + BYO MCP"]
```

## Cross-References

* [Core Principles](../principles/README.md)
* [Normative Specifications Index](../specs/README.md)
* [Sharbh Concept Brief](../design/sharbh.md)
* [ADE Landscape Matrix](../design/landscape.md)
* [Design Directory Index](../dossiers/README.md)
* [arXiv Research Index](../research/README.md)
* [Root README](../README.md)
