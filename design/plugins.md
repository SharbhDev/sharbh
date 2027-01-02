# Sharbh Plugin Ecosystem Design

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Implemented
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2026-12-23`
* **Scope:** Staged unified `Plugin` ecosystem (`v0.1.0` through `v0.4.0`), `plugin.toml` convergence over `srx-mcp::customizations`, `srx-policy::hub` `DSSE`/`TUF` reuse, non-rewindable trust state (`KERNEL_SCHEMA_VERSION = 5`), `O(1)` `Cedar` templates, and `UiSlotTree`.
* **Cross-References:** [ADR-0015: Unified Plugin Ecosystem](../adr/0015-plugin.md) | [ADR-0014: Dedicated Platforms and Signed Hub](../adr/0014-platforms.md) | [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md) | [Design Index](./README.md) | [Feature Freeze](../features/freeze.md)

---

## Overview

Sharbh needs one clean-room plugin ecosystem across six surfaces (`CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile/Tablet`, and `TV`).

Each `Plugin` packages up to nine contribution types (`Skill`, `Rule`, `Subagent`, `Hook`, `McpServer`, `UiSlot`, `Theme`, `Language`, and `WasmComponent`). One `plugin.toml` manifest (`schema_version = 1`), one RFC 8785 `JCS` signature envelope, one `BLAKE3` Merkle lockfile (`plugins.lock`), and one `Cedar` policy model govern every `Plugin`.

Sharbh stages delivery without manifest rewrites:

* **`v0.1.0` (`0A`–`0F`, Minimal Kernel):** Zero new Track A crates. Supports `UserGlobal` local and pinned Git bundles, `SKILL.md` (`manual_only: true`), `MCP` servers, passive rules, `UserGlobal`-only themes (`INV-SURF-02`), `.scm` query overlays with bounded `syntect` DFAs and operator-approved `SandboxTier 2` LSP profiles, and `srx-kit::UiSlotTree` as the sole required `v0.1.0` plugin UI IR. `srx-webview` binary arrives at `0F` for workbench, browser, and PDF panels (`FF-144`, `FF-154`).
* **`v0.1.0` (`0G`, Pure-Rust `WASI` Contract):** Ships existing pure-Rust `srx-wasm` (`module.rs`, zero `wasmtime` dependency) and live `crates/srx-wit/wit/sharbh-core.wit` (`package sharbh:core@1.0.0;`, `world plugin`, `world codemode-runner`) for `FF-116`, `FF-154`, and `FF-164` symlink-safe tar unpack.
* **`v0.2.0` (Repo Trust, `Sharbh Hub` Tap, and Importers):** Adds repo-scoped `.srx/plugins.toml` (`TrustedRepoHead`), `DSSE`/`TUF`/`Ed25519` static Git `Tap` reuse over `srx-policy::hub` (`Sharbh Hub` sparse-index from [ADR-0014](../adr/0014-platforms.md) plus custom private `Tap`s and `SSHSIG`), witness-anchored `72 h` age-gates (`FF-037`), 3-state `crlState`, `[plugins.mirrors]`, declarative-only foreign imports (`FF-101`, opaque shell hooks marked `Quarantined`), and optional third-party plugin `ui://` frames inside `srx-webview` (`FF-095`).
* **`v0.3.0` (Web `ui://` and Read-Only `TV`):** Adds sandboxed iframe `MCP Apps` inside `srx-web` (`FF-106`) and read-only `TV` projection (`FF-080`).
* **`v0.4.0` (`wasmtime` AOT and Fleet Scale):** Adds `wasmtime >= 48.0.12` LTS AOT execution, `.cwasm` caching (lockfiles pin portable `.wasm` only), `HubArtifactClass::WasiPlugin` ([ADR-0014](../adr/0014-platforms.md) Phase 4), `sharbh:core@2.0.0` modular worlds (`cas-handle`, 4-state `policy-gate`), OCI transport (`rustls` + `ring`), offline Sigstore/Rekor `TrustedRoot`, `iroh` CRL gossip, and `srx-cluster`/`wasmCloud` burst.

---

## Key Terms and Checkpoints

| Term | Definition |
| :--- | :--- |
| **`Track A`** | The frozen 44-crate pure-Rust Sharbh ADE workspace (`21 + 8 + 5 + 10 = 44` per [roadmap.md](./roadmap.md)). |
| **`0A`–`0G`** | `v0.1.0` checkpoints: `0A` foundation, `0B` sandbox/PTY, `0C` TUI/agent/`srx-mcp`, `0D` desktop GUI, `0E` mobile/relay, `0F` verify/index/`srx-webview`, `0G` pure-Rust `srx-wasm`/`srx-wit`/debug. |
| **`SafetyCapsuleLock`** | Immutable kernel chrome tokens in `srx-icons` that user themes cannot override. |
| **`HolisticCheckpoint`** | Workspace rollback snapshot that combines Git state and SQLite state (`srx-kernel.db`). |
| **`SandboxTier 1` / `2`** | `Tier 1`: microVM isolation (`nvx` or KVM). `Tier 2`: OS sandbox (Landlock, Seatbelt, AppContainer/Job Object). |
| **`ResourceLeaseBroker`** | `srxd` memory and VRAM lease arbiter. Rank `0` items evict before Rank `1` (`srx-index`/LSP). |
| **`Zone 0`** | Fixed startup prompt context inside `PromptAssembler` (`<= 8` stubs, `<= 600` tokens total). |
| **`TrustRank`** | Ordered taint lattice: `UntrustedExternal < RepoUnverified < ToolOutput < UserGlobal < OperatorSigned`. |
| **`ActionRisk`** | Risk enum (`ReadOnly` to `ExternalDestructive`); `LocalReversible` permits low-risk signed subset renewal. |
| **`RSCode`** | Permissive `Apache-2.0` Rust IDE reference project tracked in [roadmap.md](./roadmap.md). |

---

## The Problem

Sharbh currently splits extensibility across four competing schemas and runtimes:

1. **Schema fragmentation:** On `origin/main`, the workspace already holds `srx_mcp::customizations::PluginBundleManifest` (`plugin.json`), `srx_wit::manifest::PluginManifest` (`Ed25519` + `SigstorePin`), `srx_proto::hub::HubManifest`/`HubDsseEnvelope`, and `srx_verify::dsse::DsseEnvelope`.
2. **Runtime and license constraints:** Rival hosts rely on Node/Bun JavaScript processes, native `.dylib`/`.so` libraries, or mandatory SaaS marketplaces. Those choices violate Sharbh's `<50 MiB` `srxd` idle-RSS budget, `AirgapLocal` default, clean-room `Apache-2.0` boundary, and `Cedar` confinement rules.
3. **Supply-chain exposure (`OWASP ASI04`):** Unpinned packages, forgeable Git commit dates, unsafe archive extraction, raw YAML ambiguity, and auto-activated repo files create prompt-injection, TOCTOU, and revocation-rollback defects.
4. **Live codebase gaps:** `crates/srx-policy/src/engine.rs` overloads `peer_verified` on `Srx::Plugin` principals (lines `328`–`339`, line `336`) and hardcodes `signed = false` on `Srx::Plugin` resources (line `385`, line `391`). `crates/srx-proto/src/version.rs` allocates `CapFlags` bits `16` and `17`, which [specs/proto.md](../specs/proto.md) omits. [specs/kernel.md](../specs/kernel.md) has no plugin trust tables and drifts on table count (`54` vs. live `57`).

---

## Existing Code Convergence Map

Zero 45th crate and zero fifth manifest format are allowed. Each plugin responsibility maps to an existing module:

| Existing Module | Current Role on `origin/main` | Convergence Action (`ADR-0015`) |
| :--- | :--- | :--- |
| `crates/srx-mcp/src/customizations.rs` | `PluginBundleManifest` (`plugin.json`), `PluginRegistry`, `SidecarManifest`, `LifecycleHookRule`, `RuleTrigger`, `CustomizationLayer`, `CMD_CUSTOMIZATION_LIST = 0x006E`. | Parse canonical `plugin.toml` (`schema_version = 1`) here. Bridge legacy `plugin.json` during `v0.1.0` with a `srx doctor` deprecation warning. |
| `crates/srx-mcp/src/skill.rs` & `manager.rs` | `SkillInstaller` atomic CAS swap, `MAX_ZONE0_SKILL_STUBS = 8` / `600` tokens, Bidi checks, `McpManager`. | Reuse atomic CAS swap and Bidi checks. Put regular-file `BLAKE3` Merkle hashing in `srx-mcp` (zero `0C -> 0F` dependency on `srx-verify`). |
| `crates/srx-policy/src/hub.rs` & `crates/srx-proto/src/hub.rs` | `HubManifest`, `HubDsseEnvelope`, `Tuf*Metadata`, `ALLOWED_BASE_SPDX`, `is_allowed_hub_spdx`, `mirror_locator`, `verify_static_hub_snapshot`. | Sole `DSSE v1 PAE` (`Ed25519`) + `TUF` + SPDX verifier (per [ADR-0014](../adr/0014-platforms.md) Decision 3). Do not duplicate inside `srx-verify`. |
| `crates/srx-verify/src/dsse.rs` | Separate `in-toto` `DsseSignature` envelope. | Keep for verification receipts only; converge plugin signatures onto `srx-policy::hub`. |
| `crates/srx-wit/wit/sharbh-core.wit` & `manifest.rs` | Live `package sharbh:core@1.0.0;` (`blob-store`, `tool-host`, `event-stream`, `codemode`, `world plugin`, `world codemode-runner`), `PluginManifest`, `SigstorePin`. | Keep `1.0.0` intact for `0G` pure-Rust `srx-wasm` (`module.rs`). Defer `2.0.0` modular worlds and `wasmtime` AOT to `v0.4.0`. |
| `crates/srx-kit/src/mcp_host.rs` (+ `srx-proto`/`srx-mcp`) | `TuiFallbackNode`, `McpAppManifest` (duplicated across 3 crates). | Reconcile all three `McpAppManifest` types into `srx-proto::UiSlotTree` + `srx-kit` renderer. |

---

## Goals

* **G-1 (Single contract):** Converge on `plugin.toml` (`schema_version = 1`), RFC 8785 `JCS` JSON via Sharbh's existing pure-Rust serializer, and `plugins.lock` (`BLAKE3` Merkle root).
* **G-2 (44-crate conservation):** Reuse existing crates (`srx-mcp`, `srx-policy`, `srx-kernel`/`srx-store`, `srx-kit`, `srx-proto`, `srx-webview`, `srx-wasm`, `srx-wit`) with zero 45th crate.
* **G-3 (Fail-closed trust):** Enforce zero auto-activation on clone, committed-`HEAD` `.srx/plugins.toml` reads, non-rewindable revocation state, `HolisticCheckpoint` reconciliation, and bounded `O(1)` `Cedar` templates.
* **G-4 (Decentralized supply chain):** Support offline bundles, pinned Git commits, static Git `Tap` indexes (`Sharbh Hub` via `srx-policy::hub`), `[plugins.mirrors]`, and highest-assurance witness `72 h` age-gates without mandatory SaaS.
* **G-5 (Native six-surface UI):** Ship `srx-kit::UiSlotTree` as the sole required `v0.1.0` plugin UI IR across six surfaces; activate optional plugin `ui://` frames in `srx-webview` (`v0.2.0`) and `srx-web` (`v0.3.0`).
* **G-6 (Bounded resources):** Keep idle plugins at `0 MiB` RAM (Eviction Rank `0`), default plugin `SKILL.md` stubs to `manual_only: true` (`Zone 0 <= 8` / `<= 600` tokens), quarantine per `(plugin_id, bundle_digest)`, and ship `srx --safe-mode`.
* **G-7 (Safe foreign import):** Import declarative assets (`SKILL.md`, pinned `MCP`, themes, `.scm`/LSP) in `v0.2.0` under `Transpile != Endorse`; mark all foreign shell hooks `Quarantined` for manual review.
* **G-8 (Strategic compliance):** Include all six mandatory Sharbh analytical frameworks per `AGENTS.md` Section 3 (`SWOT`, `STRIDE`, `Competitive Positioning and TCO`, `Jobs-to-be-Done`, `FMEA`, and `GTM`).

---

## Non-Goals

* **NG-1:** No mandatory central SaaS registry or hosted marketplace.
* **NG-2:** No native Rust `.dylib`/`.so` dynamic plugins.
* **NG-3:** No Node/Bun JavaScript extension host or VS Code `exthost` bridge.
* **NG-4:** No 45th Track A crate (`srx-plugin`) and no separate `specs/plugin.md`.
* **NG-5:** No YAML parser dependency inside `srxd` or `srx-kernel`.
* **NG-6:** No `ALTER TABLE` or new tables inside frozen `srx-audit.db` (`7` tables, `14` triggers).
* **NG-7:** No plugin-supplied compiled Tree-sitter binaries or in-process `wasmtime` inside `srx-editor` (`FF-042`).
* **NG-8:** No repo-scoped activation of `theme`, `font`, or `icon` contributions (`INV-SURF-02`).
* **NG-9:** No automatic shell-hook-to-`Cedar`/`ast-grep` lifting inside `srx-mcp` (parser-differential hazard).

---

## Resolved Anchors

* **Anchor 1 (`KERNEL_SCHEMA_VERSION = 5`):** `crates/srx-store/src/ddl.rs` is at `KERNEL_SCHEMA_VERSION = 4` (`57` tables). Five plugin `STRICT` tables land in `KERNEL_SCHEMA_VERSION = 5` (`57 + 5 = 62`).
* **Anchor 2 (`specs/compute.md` `srx-mcp` section):** Current [specs/compute.md](../specs/compute.md) Section `1.1` omits `srx-mcp` (lists only `srx-remote`, `srx-cluster`, `srx-telemetry`). This batch adds `srx-mcp` to Section `1.1` and inserts Section `2.7` after `2.6` (`DbIntrospect`).
* **Anchor 3 (`features/freeze.md` IDs):** Live max ID is `FF-166`. New plugin rows use `FF-167` through `FF-172` (table in Detailed Implementation Plan).
* **Anchor 4 (`INV-SURF-02`):** [specs/surfaces.md](../specs/surfaces.md) line `1051` reserves `INV-SURF-02` for repo `[theme]`/`[fonts]`/`[icons]` bans. This batch fixes the duplicate `INV-SURF-02` label on line `166` (`FileIconResolver` BiDi -> `INV-SURF-24`).

---

## Critical User Journeys (CUJs)

### CUJ 1: Offline Local Plugin Install (`v0.1.0`)

* **Given:** A developer runs `srx` in `AirgapLocal` mode with a local `plugin.toml` directory bundle (`SKILL.md`, `UserGlobal` theme, `.scm` overlay).
* **When:** The developer runs `srx plugin install ./my-bundle`.
* **Then:** `srx-mcp` parses `plugin.toml` and emits RFC 8785 `JCS` JSON. It computes the regular-file `BLAKE3` Merkle root and rejects symlinks, hardlinks, and case collisions. It checks WCAG `>= 4.5:1` contrast without changes to `SafetyCapsuleLock`. It stages in `0700` temporary storage and commits to CAS. `srxd` writes `plugins_installed` (`manual_only: true`) and a `FULL`-sync `audit_events` row. Direct `UserGlobal` local installs skip the `72 h` age-gate.

### CUJ 2: Cloned Repository Plugin Approval (`v0.2.0`)

* **Given:** A repository commits `.srx/plugins.toml` and `.srx/plugins.lock` with one `MCP` server, one `UiSlotTree` chip, and one repo theme entry.
* **When:** A developer opens the repository and invokes the `MCP` tool on `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile/Tablet`, or `TV`.
* **Then:** `srxd` reads `.srx/plugins.toml` strictly from committed `HEAD`. It rejects the repo theme (`INV-SURF-02`) and offers `"Install to UserGlobal?"`. It keeps the plugin `Dormant` until first use and blocks execution with a five-bucket capability diff. Non-TTY `CLI` exits immediately with `srx plugin approve <id> --digest blake3:<hex>`. `TUI`/`GUI` displays a banner that does not take focus (`Alt+A`). `Mobile/Tablet` displays `PluginApprovalCard` with OS `BiometricAssertion`. `TV` displays a read-only chip plus companion QR step-up. `srxd` records approved grants in `plugin_repo_approvals`.

### CUJ 3: Declarative Foreign Bundle Import (`v0.2.0`)

* **Given:** A developer owns a Claude, Cursor, Antigravity, or Codex folder with `SKILL.md`, an `MCP` manifest that calls `npx -y` and `${API_TOKEN}`, and two shell `PreToolUse` hooks.
* **When:** The developer runs `srx plugin import --from claude ./foreign-dir --dry-run` and confirms import.
* **Then:** Sharbh prints a four-bucket Compatibility Report (`Imported Native`, `Adapted`, `Quarantined`, `Unsupported`). It clamps imported text to `TrustRank::UntrustedExternal` (`Transpile != Endorse`). It strips Bidi and ANSI escapes. It blocks `npx -y` and `${API_TOKEN}` until pinned to a local binary and keyring `SecretSlot`. It marks both shell hooks `Quarantined` for manual migration (zero automatic shell-hook lifting). It writes the transpiler 3-tuple into `plugins.lock`.

### CUJ 4: Emergency CRL Revocation and `HolisticCheckpoint` Restore (`v0.2.0`)

* **Given:** An active plugin appears in a `DSSE`/`TUF` `Tap` CRL tombstone, and the developer later restores a `HolisticCheckpoint`.
* **When:** `srxd` refreshes the `Tap` index and restores the workspace checkpoint.
* **Then:** `srxd` bypasses the `5 s` drain, cancels async host calls via `CancellationToken`, kills the worker within `<= 1 s` (`INV-SURF-08`), and unmounts UI slots. After restore, `plugin_revocations` and `plugin_taps` remain unchanged. `srxd` reconciles `plugins_installed` and `plugin_repo_approvals` against restored `HEAD` `.srx/plugins.lock`, demotes mismatches to `Dormant`, and blocks the revoked digest from activation.

### CUJ 5: Pure-Rust `srx-wasm` (`0G`) vs. `wasmtime` AOT (`v0.4.0`)

* **Given:** A signed portable `.wasm` plugin targets `sharbh:core@1.0.0` `world plugin` in `0G` (pure-Rust `srx-wasm`), or `sharbh:core@2.0.0` in `v0.4.0` (`wasmtime >= 48.0.12` LTS).
* **When:** A host invokes the plugin five times and it fails five times within `60 s`.
* **Then:** The host traps on fuel or timeout bounds and quarantines only `(bad_plugin_id, bundle_digest)`. Healthy sibling plugins remain `Active`.

### CUJ 6: Safe-Mode Incident Recovery (`v0.1.0`)

* **Given:** A broken user-installed `MCP` plugin or hook blocks normal startup or exceeds RAM limits.
* **When:** The operator runs `srx --safe-mode` (or `srx --no-plugins`), `srx doctor --json`, and `srx plugin explain <id>`.
* **Then:** `srx` boots with zero third-party plugins active (`ConfigLayer::Cli`). `srx doctor` reports CAS integrity, `crlState`, quarantine state, `Zone 0` token use, and determining `Cedar` policy IDs.

---

## Technical Plan (Architecture)

### 1. System Topology and Crate Wall (44-Crate Cap)

`srxd` links zero `srx-mcp`, `srx-kit`, or `srx-verify` crates. All client rendering stays inside client binaries, and all plugin install, fetch, and verification calls cross `srx-proto` IPC:

```mermaid
flowchart TD
    Clients["Clients: srx, srx-tui, srx-ui, srx-web, srx-mobile (render srx-kit UiSlotTree)"] -->|"srx-proto (PLUGIN_V1 bit 18, rpc 0x0F00..=0x0FFF)"| Daemon["srxd / srx-kernel (Zero YAML, Zero HTTP/TLS, Zero UI)"]
    Daemon --> Store["srx-store (KERNEL_SCHEMA_VERSION = 5, 62 tables)"]
    Daemon --> Audit["srx-audit.db (frozen 7 tables, FULL-sync receipts)"]
    Daemon --> Policy["srx-policy (O(1) Cedar templates + hub.rs DSSE/TUF/SPDX)"]
    Daemon -->|"srx-proto IPC"| Mcp["srx-mcp worker (customizations.rs, skill.rs, manager.rs, plugin.rs)"]
    Mcp -->|"SandboxTier 2 fetch"| Proxy["srx-proxy (Git, Tap, mirror rewrite, OCI v0.4.0)"]
    Clients --> WebView["srx-webview (0F workbench; v0.2.0 optional plugin ui://)"]
    Daemon -->|"0G pure-Rust / v0.4.0 wasmtime AOT"| Wasm["srx-wasm + srx-wit (sharbh:core@1.0.0; 2.0.0 v0.4.0)"]
```

### 2. Manifest, Canonical Signing, and Lockfile

* **Format:** Use `plugin.toml` (`schema_version = 1`), `.srx/plugins.toml` (`v0.2.0`), and `plugins.lock`. Zero YAML crates enter the workspace (`FF-002`, `FF-126`).
* **Forward compatibility:** Keep `#[serde(deny_unknown_fields)]` on all known tables. Isolate future extension stanzas under `[ext.<feature>]` paired with `required_features` and `optional_features`.
* **Canonical `JCS` and TOML safety:** Reject TOML floats (`NaN`/`Inf`) and datetimes inside `plugin.toml`. Serialize normalized manifests to RFC 8785 `JCS` JSON via Sharbh's existing pure-Rust serializer helper.
* **Digest discipline:** Pin algorithm-prefixed digests everywhere (`blake3:<hex>` for `bundle_merkle_blake3` and approval `--digest`; `sha256:<hex>` for `manifest_jcs_sha256` and `DSSE`/Sigstore interop). Reject symlinks, hardlinks, `.gitmodules`, LFS pointers, `.gitattributes` filters, special files, APFS NFC/NFD and case collisions, and tar symlink escapes (`FF-164`). Set `core.fsmonitor=false`, `core.hooksPath=/dev/null`, and disable Git filters during pinned Git fetches.
* **SPDX default:** Reuse `srx-policy::hub::ALLOWED_BASE_SPDX` and `is_allowed_hub_spdx` as the default allowlist (warn on non-allowlisted `UserGlobal` installs; block under `OrgMdm`).
* **Transpiler 3-tuple (`v0.2.0`):** Foreign imports pin `(upstream_source_digest, transpiler_rule_version, resolved_capabilities_jcs_sha256)`.
* **Portable `.wasm` only:** Lockfiles pin portable `.wasm` digests only (never machine-local `.cwasm`).

### 2.1 Canonical Plugin ID Validator and WASM Host Lock Discipline

* **Single `srx-proto` validator:** Converge duplicated `plugin_id` checks in `crates/srx-kernel/src/plugin/manifest.rs`, `crates/srx-mcp/src/plugin.rs`, `crates/srx-kit/src/mcp_host.rs`, `crates/srx-webview/src/plugin_frame.rs`, `crates/srx-wasm/src/runtime.rs`, and `crates/srx-wit/src/manifest.rs::verify_plugin_manifest` onto one shared `srx_proto::validate_canonical_plugin_id(id: &str, allow_builtin: bool)` helper. Placing it in `srx-proto` avoids any reverse `0C -> 0G` crate dependency.
* **Validation invariants:** Preserve `[a-z0-9_-]` segment characters, an ASCII alphanumeric first character, `allow_builtin` for `srx/*`, and Windows reserved device-name rejection. Accept canonical `<ns>/<name>` identifiers inside `srx_wit::verify_plugin_manifest`.
* **Lock release before callbacks:** Require every `WasmHostDispatcher` implementation (`crates/srx-wasm/src/module.rs`, `crates/srx-wasm/src/runtime.rs`) to drop internal mutex locks before it calls guest or host callbacks. This prevents re-entrant deadlocks across host dispatch paths.

### 3. Distribution, `ADR-0014` `DSSE`/`TUF`, Age-Gate, and 3-State `crlState`

* **`v0.1.0`:** `UserGlobal` local directories/archives and pinned Git commits verified by `blake3:<hex>`. Zero taps, zero OCI, zero Sigstore.
* **`v0.2.0` (`FF-037`):**
  * Reuse [ADR-0014](../adr/0014-platforms.md) `DSSE v1 PAE` (`Ed25519`) + `TUF`-aligned delegated hierarchy in `srx-policy::hub` with static `< 2 MiB` `Sharbh Hub` (`Tantrh/hub`) as default official `Tap`. Allow custom private `Tap`s and `SSHSIG`/`Ed25519` for private/`AirgapLocal` plugins. Forbid repo-level `Tap` overrides (`ConfigWeakenDenied`).
  * **Highest-assurance witness age-gate (fixes `min()` inversion):** Rank witness timestamps by assurance: (1) verified `rekor_integrated_time` (`v0.4.0`), (2) `signed_tap_first_seen_ns` from an official or `OrgMdm`-pinned `Tap`, (3) `local_audit_first_seen_ns`. Never accept a lower-assurance timestamp to override a fresher higher-assurance witness. Apply the `72 h` minimum age period to remote updates; exempt direct `UserGlobal` local directory installs. Support audited `--bypass-age-gate --reason "..."`.
  * **3-state `crlState`:** Replace boolean `pluginCrlFresh` with `Fresh | Stale | UnboundLocal` in `Cedar` `SecurityContext`. Tighten privileged plugins to `require_approval` only when `crlState == "Stale"` (bound `Tap` expired or unreachable). Keep `UnboundLocal` pinned offline plugins usable in `AirgapLocal`. Forbid silent `Tap -> UnboundLocal` downgrade without an audited receipt.
  * **`[plugins.mirrors]`:** `UserGlobal`/`OrgMdm` URL rewriting without changes to repo `.srx/plugins.toml`.
* **`v0.4.0`:** `HubArtifactClass::WasiPlugin`, pure-Rust OCI Distribution v1.1 puller over `srx-sandbox` (`hyper` + `tokio-rustls` + `ring`), pure-Rust offline Sigstore/Rekor `TrustedRoot` verifier in `srx-policy`, and `iroh` CRL gossip.

### 4. SQLite Schema (`KERNEL_SCHEMA_VERSION = 5`) and `HolisticCheckpoint`

Reconcile `specs/kernel.md` from `54` to `57` tables at `user_version = 4` (adding `file_edit_intents`, `unified_loop_runs`, `local_usage_events`), then add five `STRICT` tables in `v4 -> v5` (`62` total):

* `plugins_installed` (PK `plugin_id`) — installed digest, scope, state, `TrustRank`, SPDX, manifest hash, timestamps, optional transpiler metadata.
* `plugin_repo_approvals` (PK `(repo_root_hash, plugin_id)`) — approved `blake3:<hex>` digest, capability-set `sha256:<hex>`, signer pin, surface. Committed-`HEAD`-only (`PlainFolder` and unhashed `path:` banned).
* `plugin_revocations` (PK `(target_kind, target_value)`) — `target_kind CHECK (target_kind IN ('PluginId','BundleDigest','SignerKeyPin'))`, monotonic `epoch`, reason, `tap_id`, `revoked_at_ns`, nullable `expires_ns` (`BundleDigest` tombstones never expire).
* `plugin_health` (PK `(plugin_id, bundle_cas_digest)`) — ephemeral crash counter (`5`/`60 s`), backoff, quarantine timestamps.
* `plugin_taps` (PK `tap_id`) — TUF `root_version`, `snapshot_version`, `timestamp_version`, `crl_epoch`, `last_verified_ns`, `crl_expires_ns`, `trust_root_sha256`.

**`HolisticCheckpoint` safety:** Keep `plugin_revocations` and `plugin_taps` strictly non-rewindable. Reconcile `plugins_installed` and `plugin_repo_approvals` against restored `HEAD` `.srx/plugins.lock` and `plugin_revocations` after restore (demote mismatches to `Dormant`). Have `run_orphan_gc` protect every digest referenced by `plugins_installed` directly so a rewound `cas_pins` row cannot drop an active plugin blob.

`srxd` writes `FULL`-sync receipts into existing `srx-audit.db` tables (`audit_events`, `attestations`, `tombstones`) under `AuditCategory::PluginEvent`.

### 5. Eleven-State Lifecycle FSM and Conflict Precedence

```mermaid
flowchart LR
    Staged["Staged (0700 temp)"] -->|"JCS + BLAKE3 + SPDX"| Verified["Verified"]
    Staged -->|"GC orphan"| Purged["Purged"]
    Verified -->|"Repo idle default"| Dormant["Dormant"]
    Dormant -->|"First use"| Pending["PendingApproval"]
    Verified -->|"Cap/Trust gate"| Pending
    Verified -->|"UserGlobal allow"| Active["Active"]
    Verified -->|"CRL hit"| Revoked["Revoked"]
    Pending -->|"Human receipt"| Active
    Pending -->|"Deny or timeout"| Disabled["Disabled"]
    Pending -->|"CRL hit"| Revoked
    Active -->|"Disable (5 s max)"| Draining["Draining"]
    Active -->|"Upgrade"| Staged
    Active -->|"5 faults in 60 s"| Quarantined["Quarantined"]
    Draining -->|"Clean drain"| Disabled
    Quarantined -->|"Unquarantine"| Active
    Quarantined -->|"Disable"| Disabled
    Quarantined -->|"Remove"| Uninstalling["Uninstalling"]
    Active -->|"CRL/kill (max 1 s)"| Revoked
    Draining -->|"Immediate kill"| Revoked
    Quarantined -->|"Immediate kill"| Revoked
    Disabled -->|"Re-enable (CRL check)"| Active
    Disabled -->|"Remove"| Uninstalling
    Revoked -->|"Remove"| Uninstalling
    Uninstalling -->|"Release refs"| Purged
```

* **CRL kill:** Wrap async host calls in per-plugin `CancellationToken` plus worker `SIGKILL` hard timeout at `<= 1 s` (`INV-SURF-08`).
* **Precedence:** Namespace `<ns>/<name>` (`srx/*` reserved `BuiltIn`). Order: `BuiltIn < UserGlobal < TrustedRepoHead < Cli < OrgMdm` (security tighten-only). Plugins cannot shadow built-in commands or `Esc`, `Alt+A`, and `Shift+Esc`.
* **Hook order:** `OrgMdm -> BuiltIn -> UserGlobal -> TrustedRepoHead` (deny-wins, `SRX_HOOK_DEPTH=0`). Keep first-party `.agents/hooks.yaml` separate and visible in `srx plugin hooks --list`.
* **Subset renewal:** Signed updates with `new_caps` subset of `approved_caps` and `ActionRisk <= LocalReversible` renew automatically; higher-risk updates re-prompt.

### 6. `Cedar` Policy Model (`srx-policy`)

* Fix live `crates/srx-policy/src/engine.rs` bug: replace `req.context.peer_verified` in the `"Plugin" =>` principal arm (lines `328`–`339`, line `336`) and hardcoded `false` in the `Srx::Plugin` resource arm (line `385`, line `391`) with real `plugins_installed` attributes.
* Preserve live `PqcKem`, `PqcSign`, and `Entropy` actions in `crates/srx-policy/schema/srx.cedarschema`. Expand `Srx::Plugin` (`pluginId`, `revoked`, `quarantined`, `trustOrigin`, `repoId`, `grantedCaps`), add `crlState` to `SecurityContext`, and add `ApproveRepoPlugin`, `RunPluginHook`, and `MountPluginSlot`.
* Guard root `plugin.toml` in `crates/srx-policy/src/paths.rs` with `segments.len() == 1 && last == "plugin.toml"`.
* Evaluate bounded `O(1)` static `Cedar` templates. Forbid `Agent`, `Worker`, `Plugin`, and `Peer` with `surfaceKind == "TvKiosk"` (no `Srx::TvKiosk` entity exists) from `ApproveRepoPlugin`, `InstallPlugin`, and `InjectSecret`.

### 7. Wire Protocol, `UiSlotTree`, and `srx plugin` CLI

* Allocate `CapFlags::PLUGIN_V1 = 1 << 18` (`PQC_ENVELOPE_V2 = 1 << 17`). Reserve `rpc_kind` `0x0F00..=0x0FFF`. Keep `PushEventKind::Plugin = 4` (`crates/srx-proto/src/surfaces.rs:365`) strictly for `<= 2,600 B` E2E mobile push boxes (separate from desktop `0x0F00..=0x0FFF` RPC pushes).
* Reconcile the three duplicate `McpAppManifest` copies into `srx-proto::UiSlotTree` + `srx-kit` renderer across all six surfaces. Keep optional third-party plugin `ui://` frames in `srx-webview` (`v0.2.0`) and `srx-web` (`v0.3.0`).
* **Approval UX:** Five plain-English buckets (`Files`, `Network/Egress`, `Commands/Hooks`, `Tools/MCP`, `UI Surfaces`) plus `Publisher/Age`. Non-TTY `CLI` exits with `srx plugin approve`; `TUI`/`GUI` uses `Alt+A`; `Mobile/Tablet` uses `PluginApprovalCard` + OS `BiometricAssertion`; `TV` uses read-only chip + QR; `Voice` requires keyboard/touch/biometric confirmation (`Cedar` Invariant 4).

| Command | Purpose |
| :--- | :--- |
| `srx plugin {init,dev,validate,preview}` | Author, watch (`DEV-UNSIGNED`), validate, and preview plugins locally. |
| `srx plugin {install,list,enable,disable,remove}` | Manage plugin lifecycle (`UserGlobal` or approved repo scope). |
| `srx plugin {approve,revoke,unquarantine}` | Record approval (`blake3:<hex>`), emergency revoke, or clear quarantine. |
| `srx plugin {import,reimport} --from <vendor>` | Declarative-only foreign import (`v0.2.0`); `--dry-run` prints 4-bucket report. |
| `srx plugin {explain,hooks --list}` | Show `TrustRank`, `Cedar` policy IDs, `crlState`, and hook order. |
| `srx --safe-mode` / `srx --no-plugins` | Boot with zero third-party plugins active (`ConfigLayer::Cli`). |

### 8. Resource Limits and Foreign Import Safety

* **Defaults:** `plugin_skill_manual_only = true` (`Zone 0 <= 8` / `<= 600` tokens across all inline stubs; note individual stub ceiling `100` tokens must still fit `600` total). Idle plugins sit at `0 MiB` RAM (Eviction Rank `0`). Active stdio `MCP` cap: `128 MiB` (`100 MiB` default per generic plugin; `512 MiB` aggregate active plugin ceiling). Disk cache: `<= 100 MiB`/plugin, `<= 1 GiB` total. Quarantine: `5` faults/`60 s`.
* **Foreign imports (`v0.2.0`):** Two-phase no-execution fetch plus offline field extraction; strip Bidi/ANSI (`INV-SURF-24`) and run `K-INV-12` `SecretMatcher`; clamp to `TrustRank::UntrustedExternal`; block `npx`/`uvx`/`bunx`/`sh -c`/`${ENV}` until pinned to local binaries and `srx-proxy` keyring `SecretSlot`s; mark all foreign shell hooks `Quarantined` (require `SandboxTier 1` microVM or audited override in strict `AirgapLocal` on macOS/Windows).
* **Archive and Git hardening:** Cap extracted archive size (`100 MiB`), entry count (`1,024`), path depth (`16`), and compression ratio (`100:1`).

### 9. Plugin Authoring Quickstart

1. Create a starter plugin bundle with `srx plugin init acme/hello --template starter --dir ./hello`.
2. Check the manifest, SPDX license, secret scan, and Merkle digest with `srx plugin validate ./hello`.
3. Watch local edits in `DEV-UNSIGNED` mode with `srx plugin dev ./hello --watch`.
4. Add `--via-daemon` to stage each valid edit into `srxd` as `Dormant`.
5. Show the five capability buckets and `UiSlotTree` summary with `srx plugin preview ./hello`.
6. Install the bundle into the daemon with `srx plugin install ./hello --via-daemon`.
7. Approve the pinned digest with `srx plugin approve acme/hello --digest blake3:<hex> --repo <path> --via-daemon`.
8. Audit a foreign pack offline with `srx plugin import --from claude ./vendor-pack --dry-run`.
9. Start Sharbh with zero active third-party plugins with `srx --safe-mode`.

Note: `dev --watch --via-daemon` sets `TrustRank::UntrustedExternal` and `activate: false`, so edits never auto-activate.

Use the committed reference bundle at `scenarios/plugin/` and showcase scenario at `scenarios/plugin.yaml` to run `VER-PLUG-01` locally.

---

## Strategic Frameworks

### SWOT Analysis

| Quadrant | Assessment |
| :--- | :--- |
| **Strengths** | Zero 45th crate; converges four existing schemas onto `plugin.toml` + `srx-policy::hub`; non-rewindable revocations; `O(1)` `Cedar`; native `UiSlotTree` on six surfaces. |
| **Weaknesses** | No hosted marketplace UI in `v0.1.0`; macOS/Windows strict `AirgapLocal` opaque shell hooks require `Tier 1` microVM or override; `wasmtime` AOT waits for `v0.4.0`. |
| **Opportunities** | Serves teams leaving high-RAM Node plugin hosts and unpinned `MCP`/`SKILL.md` packs (`OWASP ASI04`); enables airgapped enterprise mirrors via `Sharbh Hub` sparse-index. |
| **Threats** | Compromised upstream keys, typosquatting, approval fatigue if diffs grow verbose, and rapid churn in external agent bundle formats. |

### STRIDE Threat Model

| Threat | Attack Scenario | Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Repo theme mimics `Cedar` approval sheet; backdated `Tap` bypasses `72 h` age-gate; `TV`/`Voice` approves plugin. | `INV-SURF-02`, immutable `SafetyCapsuleLock`, highest-assurance witness precedence, `Cedar` forbids `Peer(TvKiosk)`/`Voice` approval. | Compromised hardware biometric enclave or signing key. |
| **Tampering** | Symlink/tar escape, NFC/NFD collision, `HolisticCheckpoint` clears CRL, `cas_pins` GC deletes active blob. | Regular-file `BLAKE3` Merkle root, archive caps, non-rewindable `plugin_revocations`/`plugin_taps`, `plugins_installed` GC protection. | Kernel exploit breaking OS process isolation. |
| **Repudiation** | Operator approves or bypasses age-gate without audit proof. | `FULL`-sync `srx-audit.db` rows (`AuditCategory::PluginEvent`) with hash chain. | Operator deletes entire local data directory. |
| **Information Disclosure** | `npx`/`${ENV}` leaks host secrets; public Rekor leaks private repo names. | Keyring `SecretSlot` mapping, `K-INV-12` scrub, `SSHSIG` default for private/`AirgapLocal`. | Authorized `MCP` plugin exfiltrates data within grant. |
| **Denial of Service** | Crashing plugin harms siblings; excessive inline skills overflow `Zone 0`; broken hook prevents startup. | Per-`(plugin_id, digest)` quarantine, `manual_only: true` default, `srx --safe-mode`, `CancellationToken` + `SIGKILL <= 1 s`. | Disk pressure near `1 GiB` cache cap until GC. |
| **Elevation of Privilege** | Imported foreign prompt gets `OperatorSigned` rank; repo `Tap` override bypasses pins; shell hook escapes Seatbelt. | `Transpile != Endorse`, `ConfigWeakenDenied` on repo `Tap` overrides, `Tier 1` microVM or override on macOS/Windows. | Zero-day guest escape inside microVM or `wasmtime` (`v0.4.0`). |

### Competitive Positioning and TCO

| Platform | Runtime and Host | Idle RAM | Policy and Supply Chain | Zero-SaaS Airgap | Operator Cost Drivers |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VS Code / Open VSX** | Node.js `exthost` + Electron | High (`exthost` + renderer) | Marketplace trust prompt; unsandboxed JS | Private mirror server | Host RAM + VSIX mirroring |
| **Zed** | `wasmtime` + Tree-sitter | Low (lazy WASM) | Limited capabilities; no `Cedar`/CRL | Partial | Narrow agent surface |
| **Claude/Cursor/OpenCode** | Node/Bun + stdio `MCP` | Medium (per server) | Unpinned `npx`/`uvx`, flat shell hooks | Weak | Manual CVE and script audits |
| **Sharbh (`v0.1.0`–`v0.4.0`)** | Zero Node, zero `.dylib`; declarative to `WASI 0.3` | `0 MiB` idle (Rank `0`) | `BLAKE3` Merkle, `DSSE`/`TUF`, 3-state `crlState`, `O(1)` `Cedar` | Native (`Sharbh Hub` Git mirror) | Zero SaaS registry fee |

### Jobs-to-be-Done, Personas, and Switching Costs

| Persona | Core Job | Key Feature | Switching Cost Mitigation |
| :--- | :--- | :--- | :--- |
| **Systems Developer** | Install skills, `.scm` queries, and `MCP` tools at low RAM. | `plugin.toml` + `srx plugin init/dev/validate` | Single TOML file; no build step for declarative packs. |
| **Team Tech Lead** | Share pinned repo plugins without auto-run clone risk. | `.srx/plugins.toml` + `plugins.lock` + lazy approval | Subset renewal avoids repeated approval prompts on rebase. |
| **Security Engineer** | Mirror plugins offline, enforce SPDX, revoke digests fast. | `Sharbh Hub` Git `Tap` + `[plugins.mirrors]` + CRL | Plain Git mirror + `Ed25519`/`SSHSIG` keys; zero SaaS. |
| **Migrating Agent User** | Reuse existing `SKILL.md` and `MCP` packs safely. | `srx plugin import --dry-run` (`v0.2.0`) | Four-bucket report + guided `SecretSlot` pinning. |

### Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Detection | Mitigation and Recovery |
| :--- | :--- | :--- | :--- | :--- |
| Revoked plugin restored by checkpoint | Critical | Medium | Rollback test + `srx doctor` | Exclude `plugin_revocations`/`plugin_taps`; re-check CRL on every activation. |
| Rewound `cas_pins` drops active plugin blob | High | Low | GC integration test | `run_orphan_gc` protects digests in `plugins_installed` directly. |
| Stale mirror replays pre-CRL `Tap` | High | Medium | Monotonic `root_version`/`crl_epoch` | Reject rollback; set `crlState = Stale`. |
| `npx`/`uvx` attempts fetch in `AirgapLocal` | High | High | Import validator + `srx-proxy` | Block at import; require pinned binary + `SecretSlot`. |
| Plugin `SKILL.md` overflows `Zone 0` | Medium | High | `PromptAssembler` + `srx doctor` | Default `manual_only: true`; global `<= 8` / `<= 600` cap. |
| Broken user hook blocks startup | High | Medium | Fault counter | `srx --safe-mode` + per-`(plugin_id, digest)` quarantine. |
| Transpiler upgrade drifts lockfile hash | Medium | High | 3-tuple mismatch | Pin `(source, rule_ver, caps)`; explicit `srx plugin reimport`. |

### Go-to-Market (GTM) Strategy

* **Phase 1 (`v0.1.0` Developer Wedge):** Ship zero-config `srx plugin init/validate/install` for solo developers migrating `SKILL.md` and `MCP` packs with `0 MiB` idle RAM and clean-room `Apache-2.0` licensing.
* **Phase 2 (`v0.2.0` Team and Airgap Adoption):** Ship `.srx/plugins.toml` committed-`HEAD` sharing, `Sharbh Hub` static Git sparse-index (`ADR-0014`), `[plugins.mirrors]`, and declarative `srx plugin import` (`--from claude|cursor|antigravity|codex`) to reduce migration friction.
* **Phase 3 (`v0.4.0` Enterprise Platform):** Unlock signed `WASI 0.3` `HubArtifactClass::WasiPlugin` distribution, OCI mirrors, and offline Sigstore roots for regulated engineering organizations.

---

## Alternatives Considered

* **Agent-bundle-only scope:** Omits future editor, verifier, and UI extension points, forcing separate manifests and security models later.
* **Pull `wasmtime` AOT ahead of `v0.4.0`:** Adds Cranelift compile cost and CVE maintenance to `v0.1.0` while pure-Rust `srx-wasm` (`0G`) already satisfies `FF-116`/`FF-154`/`FF-164`.
* **Mandatory hosted SaaS registry:** Conflicts with `AirgapLocal` default, creates high-value typosquatting targets, and adds moderation and uptime costs.
* **Pure decentralized URLs with zero catalog:** Leaves discovery manual and omits a standard CRL revocation feed (`Sharbh Hub` solves both with zero SaaS).
* **JS `exthost` or native Rust `cdylib` plugins:** Breaks idle-RAM budgets, ABI stability, crash isolation, and `Cedar` confinement.
* **Tiered auto-load on clone:** Exposes indirect prompt injection via `SKILL.md` and UI spoofing against `INV-SURF-02`.
* **Edge-parsed `plugin.yaml`:** Adds a YAML parser dependency and diverges from `FF-002`, `FF-126`, and `.srx/*.toml`.
* **Separate 45th `srx-plugin` crate:** Violates the frozen 44-crate cap and duplicates `srx-mcp::customizations`.
* **Parallel `DSSE`/`TUF` format outside `srx-policy::hub`:** Duplicates `ADR-0014` verification and `ALLOWED_BASE_SPDX`.
* **Automatic shell-hook-to-`Cedar`/`ast-grep` lifting:** Parser-differential risk (`ParseGap`); foreign shell hooks stay `Quarantined` in `v0.2.0`.
* **Dynamic per-plugin generated `Cedar` policy files:** Prevents bounded `O(1)` policy-set `cvc5`/`cedar-policy-symcc` SMT proofs.
* **Git commit dates for age-gates or `.cwasm` in lockfiles:** Forgeable timestamps and unsafe cross-arch native code execution.

---

## Non-Functional Requirements

* **Security:** `O_NOFOLLOW` FD loads, `K-INV-12` secret scrub, `FULL`-sync `srx-audit.db` receipts, `SSHSIG` default for private/`AirgapLocal`, zero `ALTER TABLE` on `srx-audit.db`.
* **Performance and SLOs:** `0 MiB` idle RSS (Rank `0`); `<= 1 s` CRL kill; `5 s` normal drain; `srx plugin install` p95 `< 500 ms` (local declarative bundle); `Zone 0 <= 8` / `<= 600` tokens; `128 MiB` stdio `MCP`; `512 MiB` aggregate active plugin RAM; `<= 100 MiB`/plugin and `<= 1 GiB` total cache.
* **Rollout and downgrade:** `schema_version = 1` with `[ext.<feature>]`; forward-only `KERNEL_SCHEMA_VERSION = 5` migration (older binaries reject `user_version = 5` cleanly and print upgrade command); `srx --safe-mode` and `srx --no-plugins`.
* **Supply chain:** Strict Cargo license allowlist (`deny.toml`), zero YAML in `srxd`, zero HTTP/TLS in `srxd`/`srx-kernel`/`srx-store`/`srx-vcs`.

## Future Improvements

* **`v0.4.0` `wasmtime >= 48.0.12` AOT & `.cwasm` cache:** Add portable-`.wasm`-only lockfiles plus OS-verified local `.cwasm` cache when startup benchmarks require it.
* **`v0.4.0` `sharbh:core@2.0.0` modular worlds:** Introduce `cas-handle` and 4-state `policy-gate` without breaking `1.0.0`.
* **`srx-ptc` exit trigger:** Author pure-Rust `srx-ptc` if `wasmtime` misses CVE or startup budgets ([ADR-0007](../adr/0007-sandbox.md)).
* **Enterprise `M-of-N` Tap quorum:** Align custom enterprise `Tap`s with `ADR-0014` Root threshold signatures.

---

## Detailed Implementation Plan

### Reserved Feature Freeze Rows (`features/freeze.md`, Section 10.3)

| ID | Capability | Source Lineage | Owner Crate(s) | Milestone | Reuse Posture and Security Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FF-167` | Unified `plugin.toml` (`schema_version = 1`), RFC 8785 `JCS`, regular-file `BLAKE3` Merkle lockfile, `customizations.rs` convergence | [ADR-0015](../adr/0015-plugin.md) | `srx-mcp`, `srx-policy` | `v0.1.0` | Supersede. Bridge legacy `plugin.json`; reject symlinks/LFS/case/NFC-NFD collisions, TOML floats/datetimes, and tar escapes (`FF-164`). |
| `FF-168` | Non-rewindable trust tables (`KERNEL_SCHEMA_VERSION = 5`, `62` tables), `HolisticCheckpoint` reconciliation + GC protection, 11-state FSM, `AuditCategory::PluginEvent` | [ADR-0015](../adr/0015-plugin.md) | `srx-store`, `srx-kernel`, `srxd` | `v0.1.0`/`v0.2.0` | Supersede. Keep `plugin_revocations`/`plugin_taps` non-rewindable; `run_orphan_gc` protects `plugins_installed`; `<= 1 s` CRL kill. |
| `FF-169` | Unified `srx-kit::UiSlotTree` IR (`CapFlags::PLUGIN_V1 = 1 << 18`, `0x0F00..=0x0FFF`), six-surface approval UX, `INV-SURF-02` theme wall, `srx --safe-mode`/`--no-plugins` | [ADR-0015](../adr/0015-plugin.md) | `srx-proto`, `srx-kit`, `srx-ui`, `srx-tui`, `srx` | `v0.1.0`/`v0.2.0` | Supersede. Reconcile 3 `McpAppManifest` copies; keep `PushEventKind::Plugin = 4` strictly `<= 2,600 B` mobile push box. |
| `FF-170` | Repo-scoped `.srx/plugins.toml` (`TrustedRepoHead`), `DSSE`/`TUF` static Git `Tap` (`Sharbh Hub` via `srx-policy::hub`), witness `72 h` age-gate, 3-state `crlState`, `[plugins.mirrors]` | [ADR-0015](../adr/0015-plugin.md), [ADR-0014](../adr/0014-platforms.md) | `srx-mcp`, `srx-policy`, `srx-sandbox` | `v0.2.0` | Supersede. Highest-assurance witness precedence; exempt local `UserGlobal` installs; forbid repo `Tap` overrides. |
| `FF-171` | Clean-room declarative foreign importers (`srx plugin import --from <claude\|cursor\|antigravity\|codex>`) | [ADR-0015](../adr/0015-plugin.md) | `srx-mcp`, `srx-policy`, `srx-sandbox` | `v0.2.0` | Supersede. `Transpile != Endorse` (`UntrustedExternal`); block `npx`/`uvx`/`${ENV}` until pinned; foreign shell hooks `Quarantined` (zero auto-lift). |
| `FF-172` | `wasmtime >= 48.0.12` AOT host, `HubArtifactClass::WasiPlugin`, `sharbh:core@2.0.0` modular WIT worlds, OCI (`rustls`+`ring`), offline Sigstore, `iroh` CRL gossip | [ADR-0015](../adr/0015-plugin.md), [ADR-0007](../adr/0007-sandbox.md) | `srx-wasm`, `srx-wit`, `srx-policy`, `srx-sandbox` | `v0.4.0` | Foundation + Supersede. Portable `.wasm` in lockfiles only; opaque `cas-handle` and 4-state `policy-gate`. |

### Target Files to Create or Modify

#### A. Design and ADR Records (`0.0.1`)

1. `./plugins.md` (`Modify` — `Done`): This reconciled design document.
2. `./README.md` (`Modify` — `Done`): Registered `plugins.md`.
3. `../adr/0015-plugin.md` (`Modify` — `Done`): Reconciled ADR matching `origin/main` and `/egm-review`.
4. `../adr/0007-sandbox.md` (`Modify` — `Done`): Reconciled `0G` pure-Rust vs `v0.4.0` `wasmtime` AOT body and addendum.
5. `../adr/README.md` (`Modify` — `Done`): `15` accepted ADRs synced via `cargo xtask docs sync`.
6. `./roadmap.md` (`Modify` — `Done`): Updated acceptance line for accepted ADRs (`All twenty ADRs accepted`).

#### B. Feature Freeze and Single-Owner Specifications (Zero `specs/plugin.md`)

7. `../features/freeze.md` (`Modify` — `Done`): Fixed `FF-016` table count, added `ADR-0015` cross-refs to `FF-037`, `FF-095`, `FF-101`, `FF-116`, `FF-142`, `FF-154`, `FF-164`, and appended Section `10.3` (`FF-167`–`FF-172`).
8. `../specs/proto.md` (`Modify` — `Done`): Documented `CapFlags` bits `16`, `17`, and `18` (`PLUGIN_V1`), `0x0F00..=0x0FFF`, `PushEventKind::Plugin = 4`, `UiSlotTree`, and `sharbh:core@1.0.0`/`2.0.0`.
9. `../specs/kernel.md` (`Modify` — `Done`): Reconciled `57` tables, defined `KERNEL_SCHEMA_VERSION = 5` (`62` tables), excluded `plugin_revocations`/`plugin_taps` from `HolisticCheckpoint`, protected `plugins_installed` during GC, and specified the 11-state FSM.
10. `../specs/sandbox.md` (`Modify` — `Done`): Preserved `PqcKem`/`PqcSign`/`Entropy`, expanded `Srx::Plugin`, added `crlState` and `ApproveRepoPlugin`/`RunPluginHook`/`MountPluginSlot`, fixed `engine.rs` notes, and recorded `srx-policy::hub` reuse.
11. `../specs/compute.md` (`Modify` — `Done`): Added `srx-mcp` to Section `1.1` and inserted Section `2.7` (`plugin.toml`, `JCS`, `BLAKE3` Merkle, `[plugins.mirrors]`, and declarative importers).
12. `../specs/agent.md` (`Modify` — `Done`): Locked `manual_only: true` default (`Zone 0 <= 8` / `<= 600` tokens) and `Transpile != Endorse` `TrustRank` clamping.
13. `../specs/surfaces.md` (`Modify` — `Done`): Fixed duplicate `INV-SURF-02` (`-> INV-SURF-24`), documented `UiSlotTree`, staged `ui://` hosts, six-surface approval UX, and `srx plugin` / `--safe-mode` / `--no-plugins` CLI contracts.

#### C. Staged Runtime Crates (`v0.1.0` to `v0.4.0`, Zero 45th Crate)

14. `../crates/srx-proto/src/version.rs`, `../crates/srx-proto/src/surfaces.rs`, `../crates/srx-proto/src/daemon_rpc.rs`, `../crates/srx-proto/src/hub.rs` (`Modify` — `Done`): Added `PLUGIN_V1`, `0x0F00..=0x0F0C`, `UiSlotTree`, `PluginPushApprovalCard`, and hub DTOs.
15. `../crates/srx-policy/schema/srx.cedarschema`, `../crates/srx-policy/policies/baseline.cedar`, `../crates/srx-policy/src/lib.rs`, `../crates/srx-policy/src/engine.rs`, `../crates/srx-policy/src/paths.rs`, `../crates/srx-policy/src/hub.rs` (`Modify` — `Done`): Fixed `engine.rs`, added `O(1)` rules, guarded root `plugin.toml`, and added witness precedence and 3-state `crlState`.
16. `../crates/srx-store/src/ddl.rs`, `../crates/srx-kernel/src/checkpoint.rs`, `../crates/srx-kernel/src/gc.rs` (`Modify` — `Done`): Added `KERNEL_SCHEMA_VERSION = 5` (`62` tables), `HolisticCheckpoint` reconciliation, `plugins_installed` GC protection, 11-state FSM, and Rank `0` eviction.
17. `../crates/srx-mcp/Cargo.toml`, `../crates/srx-mcp/src/lib.rs`, `../crates/srx-mcp/src/customizations.rs`, `../crates/srx-mcp/src/skill.rs`, `../crates/srx-mcp/src/manager.rs`, `../crates/srx-mcp/src/plugin.rs` (`Modify`/`Create` — `Done`): Added `plugin.toml` parsing, legacy `plugin.json` bridge, `BLAKE3` Merkle hashing, theme and `.wasm` validation, and declarative importers.
18. `../crates/srx-kit/src/mcp_host.rs`, `../crates/srx/src/main.rs`, `../crates/srx-ui/src/main.rs`, `../crates/srx-tui/src/main.rs`, `../crates/srx-webview/src/main.rs`, `../crates/srx-web/src/lib.rs`, `../crates/srx-mobile/src/security.rs` (`Modify` — `Done`): Unified `UiSlotTree`, enforced `INV-SURF-02`, wired `srx plugin` / TUI / GUI / Web / Mobile biometric approval, `--safe-mode`, and `ui://` hosts.
19. `../Cargo.toml`, `../crates/srx-wasm/src/aot.rs`, `../crates/srx-sandbox/src/oci.rs`, `../crates/srx-policy/src/sigstore.rs`, `../crates/srx-wit/wit/sharbh-core.wit`, `../crates/srx-collab/src/crl.rs` (`Modify`/`Create` — `Done`): Added optional `wasmtime = "=48.0.12"` (`aot-wasmtime`), pure-Rust OCI v1.1 puller (`oci-fetch`), offline Sigstore/Rekor verifier, `sharbh:core@2.0.0`, and `iroh` CRL gossip.

### Verification Plan

* **Immediate doc/spec gates (`0.0.1`):** `cargo xtask docs sync`, `cargo xtask docs check`, `cargo xtask design audit`, `cargo xtask design check --require-frameworks`, `cargo xtask track check`, `cargo xtask research check`, `cargo xtask version check`, and `cargo xtask validate` (all exit `0`).
* **Policy tests (`v0.1.0`+):** `cvc5` `Lane1` proofs and unit tests asserting `engine.rs` populates real `Srx::Plugin` attributes and denies revoked/quarantined plugins, `Peer(TvKiosk)` approvals, repo themes, and `crlState == Stale` privileged bypasses.
* **Storage, FSM, and supply-chain tests (`v0.1.0`/`v0.2.0`):** `HolisticCheckpoint` restore keeps `plugin_revocations`/`plugin_taps` and `plugins_installed` blobs intact across `run_orphan_gc`; witness precedence rejects backdated custom `Tap`; `<= 1 s` CRL kill cancels suspended async host call; `5` faults/`60 s` quarantine one `(plugin_id, digest)`; `cargo deny check` confirms zero YAML, zero banned TLS crates, and allowlisted licenses.
* **Surface and `v0.4.0` tests:** Six-surface approval UX tests, `srx --safe-mode` recovery smoke test, `srx plugin import --dry-run` 4-bucket report test, and `v0.4.0` `WASM-01` adversarial suite.

---

## Delivery Ledger

All staged plugin milestones (`FF-167`–`FF-172`, `v0.1.0` through `v0.4.0` foundations) landed on `origin/main` inside the frozen `44`-crate workspace.

| Phase | Commits | Summary |
| :--- | :--- | :--- |
| **`v0.1.0` Core (`FF-167`–`FF-169`)** | `19ca8ffc9`, `192e37d76`, `0b272da8a`, `3bd56350a` | Built `plugin.toml`, `BLAKE3` Merkle hash checks, `KERNEL_SCHEMA_VERSION = 5`, 11-state FSM, `Cedar` attributes, `UiSlotTree`, and `srx plugin` CLI. |
| **`v0.2.0`–`v0.3.0` (`FF-169`–`FF-171`)** | `41560a341`, `2bef834e4`, `9bac3a3ce`, `b9c67ba86`, `89581676e` | Added `plugins.lock`, NFC/NFD checks, `INV-SURF-02` wall, foreign importers, fault quarantine, Rank-0 leases, and Web/TUI/UI slots. |
| **`v0.4.0` AOT & Supply Chain (`FF-172`)** | `a3b9c14e7`, `77700c3a5`, `a1324072f`, `d42076381`, `379d6603d`, `fab9bae20`, `3e877ee79`, `dd9c2616f`, `49f667f81`, `861bc2563`, `fd2617eba`, `8ddfa7307`, `1166dc72e`, `1629287b3`, `4f6bbfb3b`, `4f5bffd67`, `89346dd22`, `9f9f08a75`, `461ecb15c`, `511f128af`, `1f1a6d1ad`, `663250e8c`, `52270cc2a`, `3495ce92b`, `83426790d`, `aa22f6db5`, `becb632a0`, `c030e908c`, `e0ae04c66`, `39e5450df`, `8548290e8`, `8a6e766ac`, `928c6d876`, `436ab3911`, `40b7ef62c`, `88c3f4189`, `90faba48b`, `37199f2d0`, `782f95f49`, `2ff7bc683`, `3e1496e0a`, `ac41048e5`, `19265d784`, `0e7737ea8`, `db0a08c45`, `4ad485e39`, `247253841`, `d278060f1` | Shipped optional `wasmtime 48` LTS AOT, OCI v1.1, offline Sigstore, `iroh` CRL gossip, `sharbh:core@2.0.0` bindings, Hub WASI CLI, and cluster burst. |

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar policy evaluation enforces `Srx::Plugin` capability grants and `cvc5` `Lane1` proofs. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Capability-scoped authority bounds plugin permissions, digest quarantine, and revocation behavior. |
| [`2603.02277v3`](https://arxiv.org/abs/2603.02277v3) | `threat` | [security](../research/security.md) | Sandbox escape benchmarks motivate strict WASI 0.3 isolation and adversarial `WASM-01` plugin gates. |

## Cross-References

* [ADR-0015: Unified Plugin Ecosystem](../adr/0015-plugin.md)
* [ADR-0014: Dedicated Platforms, Signed Hub, and Aggregator Interop](../adr/0014-platforms.md)
* [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md)
* [ADR-0011: Local-First Hybrid LLM Inference](../adr/0011-inference.md)
* [Normative Protocol Spec](../specs/proto.md) | [Kernel Spec](../specs/kernel.md) | [Sandbox Spec](../specs/sandbox.md) | [Compute Spec](../specs/compute.md) | [Agent Spec](../specs/agent.md) | [Surfaces Spec](../specs/surfaces.md)
* [Feature Freeze Ledger](../features/freeze.md)
