# Edge Ingress and External Automation RFC (Target: v0.2.0)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** `2026-12-31`
* **Version:** `0.0.1`
* **Target Release:** `v0.2.0`
* **Status:** Implemented
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Multica Solo Parity](./multica.md) | [Bots Design](./bots.md) | [Protocols Design](./protocols.md) | [Plugins Design](./plugins.md) | [Updater RFC](./updater.md) | [Release Roadmap](./roadmap.md) | [Feature Freeze](../features/freeze.md) | [Feature Catalog](../features/catalog.yaml) | [Kernel Spec](../specs/kernel.md) | [Proto Spec](../specs/proto.md) | [Sandbox Spec](../specs/sandbox.md) | [ADR-0014](../adr/0014-platforms.md) | [ADR-0015](../adr/0015-plugin.md) | [ADR-0035](../adr/0035-protocols.md) | [ADR-0036](../adr/0036-spaces.md) | [ADR-0040](../adr/0040-convergence.md) | [ADR-0043](../adr/0043-updater.md) | [ADR-0044](../adr/0044-multica.md) | [ADR-0045](../adr/0045-attention.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary and Local Domain Vocabulary (`TN` / `TV`)

This table defines Technical Names (`TN`) and Technical Verbs (`TV`) used in this document.

| Term (`TN` / `TV`) | Symbol or File | Definition |
| :--- | :--- | :--- |
| **Track A / Track B** | `Cargo.toml`, `./shulni`, `./prangri` | Track A holds `44` pure-Rust Sharbh crates. Track B holds excluded submodules (`Shulni`, `Prangri`). |
| **L0–L4** | [ADR-0034](../adr/0034-rings.md) | Crate layers: `L0` daemon/store/policy/proto/sandbox, `L1` CLI, `L2` desktop/TUI, `L3` web/mobile/relay, `L4` bots/webview/computer. |
| **Profile** | `<state_dir>/profiles/<slug>` (`0700`) | Isolated solo bot directory that owns one `srx-bots.db` file (`design/bots.md`). |
| **OAuth 2.1 / RFC 9700** | `crates/srx-sandbox/src/oauth_refresh.rs` | Authorization standard that mandates `PKCE S256`, exact redirects, and refresh token rotation. |
| **RFC 9728 / RFC 8707** | `crates/srx-sandbox/src/oauth.rs` | Protected Resource Metadata JSON format and Resource Indicator audience binding. |
| **PKCE S256** | `PKCE_METHOD_S256` | SHA-256 Proof Key for Code Exchange challenge required for OAuth flows. |
| **JWKS** | JSON Web Key Set | Public key document that authenticates signed tokens. |
| **MCP / StreamableHTTP** | `crates/srx-mcp/src/http.rs` | Model Context Protocol over loopback HTTP `/mcp` with `Host` and `Origin` checks. |
| **DNS-rebinding** | `crates/srx-mcp/src/http.rs` | Browser attack that resolves an attacker domain to `127.0.0.1` to call local HTTP ports. |
| **ServedToolGate** | `crates/srx-mcp/src/serve.rs` | Allowlist gate that restricts inbound MCP tool calls to granted scopes. |
| **LoopbackHttpServer** | `crates/srx-mcp/src/http.rs` | Localhost-only HTTP/1.1 listener for same-host MCP clients. |
| **OAuthTokenVault** | `crates/srx-sandbox/src/oauth.rs` | In-memory `BTreeMap` token store kept strictly inside `srx-proxy`. |
| **BlindMailbox** | `crates/srx-relay`, `crates/srx-bots/src/drain.rs` | Encrypted relay slab (`14` days, zero SQLite) that delivers webhooks through `peek` and `ack`. |
| **WebhookVerifier** | `crates/srx-bots/src/webhook.rs` | Signature verifier supporting constant-time `HMAC-SHA256` and `Ed25519` profiles. |
| **TrustedSdlcTriggerRule** | `crates/srx-bots/src/sdlc.rs` | Operator-signed allowlist rule for Software Development Life Cycle (`SDLC`) webhooks. |
| **DLQ** | `bot_webhook_dlq` | Dead-Letter Queue storing `SHA-256(payload)` and scrubbed error reasons only. |
| **ScheduledGrantV1** | `scheduled_grants` (`KERNEL_V22`) | Ed25519-signed binary capability grant for bounded unattended runs. |
| **Mint (TV)** | `CMD_GRANT_MINT` (`0x0148`) | Create and sign a new `ScheduledGrantV1` under human or biometric approval. |
| **ExecuteScheduledAutomation** | `baseline.cedar` | `Cedar` action for unattended runs under one valid `ScheduledGrantV1`. |
| **inv-3e / DispatchPlanTask** | `crates/srx-policy/policies/baseline.cedar:106-124` | Two `forbid` rules that block non-human and undeclassified task dispatch. |
| **inv-8** | `crates/srx-policy/policies/baseline.cedar:233-254` | Rule that requires hardware biometrics for sensitive `Peer` actions. |
| **TrustRank** | `crates/srx-proto/src/policy.rs` | Scale: `UntrustedExternal` (`0`), `RepoUnverified` (`1`), `ToolOutput` (`2`), `VerifiedArtifact` (`3`), `OperatorSigned` (`4`). |
| **TrustedRepoHead** | `ConfigLayer::TrustedRepoHead` (`srx-proto/src/policy.rs`) | Layer `2` config rank for operator-approved Git `HEAD` commits. |
| **AirgapLocal** | `EgressTier` | Default offline mode that permits only loopback traffic. |
| **HolisticCheckpoint** | `crates/srx-store/src/partitions.rs` | Coordinated worktree and SQLite recovery point (`94` tables at `KERNEL_V21`, `96` at `KERNEL_V22`). |
| **NonRewindable** | `TableRewindClass::NonRewindable` | Partition class that stays unchanged when a `HolisticCheckpoint` reverts state. |
| **K-INV-12** | `LinearSecretMatcher` (`srx-policy`) | Linear-time invariant that redacts secrets before storage or receipt writes. |
| **MicroUsd** | `srx_kernel::MicroUsd` | Integer currency unit where `1_000_000` equals `$1.00`. |
| **ext_jcs** | `srx-audit.db` (`audit_events`) | RFC 8785 JSON Canonicalization Scheme (`JCS`) extension column. |
| **ACP / BYO** | `crates/srx-agent/src/acp_client.rs` | Agent Client Protocol for Bring-Your-Own (`BYO`) subscription external CLIs. |
| **ExternalAcpExecutor** | `crates/srx-agent/src/acp_client.rs` | Sandboxed ACP stdio launcher for external tools inside `Tier2OsSandbox`. |
| **ManagedCliCatalog** | `FF-037` (`srx-agent`) | Signed catalog of external `Interop` CLI targets (`4` active `AcpCliKind`, capacity `31`). |
| **Witness / FF-170** | `crates/srx-kernel/src/plugin/manifest.rs` | Independent timestamp attestor (`WitnessAgeGateInput`) that proves release age. |
| **PluginCrlState** | `srx-proto`, `srx-policy` | Three-state revocation status: `Fresh`, `Stale`, or `UnboundLocal`. |
| **DSSE / TUF** | `crates/srx-policy/src/hub.rs` | Dead Simple Signing Envelope and The Update Framework (`DEFAULT_RELEASE_TUF_ROOT_JSON`). |
| **Tier2OsSandbox / LSP / DAP** | `srx-sandbox`, `srx-jail` | OS-isolated subprocess sandbox for external MCP, Language Server (`LSP`), Debug Adapter (`DAP`), and ACP tools. |
| **EXT_TAG_CAP_EXT_V2** | `crates/srx-proto/src/version.rs:273` | Extension tag (`0x0009`) for UTF-8 capability tokens without new `CapFlags` bits. |
| **EXT_CAP_EDGE_INGRESS_V1** | `crates/srx-proto/src/version.rs` | Capability token `"edge_ingress_v1"` that negotiates this RFC. |
| **CaMeL** | [2503.18813v2](https://arxiv.org/abs/2503.18813v2) | Control-and-data separation model that isolates untrusted inputs from privileged actions. |
| **PSS / Tier 1 test** | `crates/*/tests/*.rs` | Proportional Set Size memory metric / integration test outside the crate unit module. |
| **Sharbh Hub** | [ADR-0014](../adr/0014-platforms.md) | Static Git sparse-index distribution tap for signed Sharbh artifacts. |

---

## Overview

This RFC defines the `v0.2.0` Edge Ingress and External Automation specification. It splits deferred edge workstreams from [multica.md](./multica.md) and keeps all four workstreams inside the `44` frozen Track A crates (`Apache-2.0` only, zero Track B dependencies).

This RFC removes the early `edge-bots.db` placeholder name from [multica.md](./multica.md). Edge webhook state stays inside per-profile `L4` `srx-bots.db` (`0600` `STRICT` WAL, `BOT_STATE_SCHEMA_VERSION = 2 -> 3`).

Four boundaries stay fixed across every workstream:

* `srxd` and `srx-store` link embedded `rusqlite` only. `srxd`, `srx-kernel`, `srx-store`, `srx-proto`, and `srx-vcs` link zero remote SQL, HTTP, TLS, or NATS drivers.
* `srx-mcp` keeps zero TLS crates in `[dependencies]` (`srx-sandbox` uses `default-features = false`; TLS crates stay in `[dev-dependencies]`).
* `srx-relay` links zero SQLite crates (`BlindMailbox` slab only).
* `srx-audit.db` stays frozen at `user_version = 1` (`7` tables, `14` triggers). `srx-store` keeps `#![forbid(unsafe_code)]`.

---

## Current State on `origin/main` (`8bff8f1b2`) vs `v0.2.0` Delta

The modules below already exist on `origin/main` (`8bff8f1b2`). This RFC extends them directly to avoid duplicate code.

| Area | Current State on `origin/main` (`8bff8f1b2`) | `v0.2.0` Delta in This RFC |
| :--- | :--- | :--- |
| **MCP HTTP and OAuth** | `srx-mcp/src/{http,inbound,remote,dial,listen}.rs`, `srx-kernel/src/mcp_wire.rs` (`McpControlMethod`, `evaluate_server_reverse_rpc`), `srx-sandbox/src/{oauth,oauth_refresh}.rs`, `srx-proxy --oauth-refresh-stdin` | Split `http.rs` auth order; add `RFC 9728` metadata and offline Ed25519 tokens; extend `srx-proxy` refresh with `resource=`, atomic record, and `--hmac-verify-stdin`; add `allow_resource_subscriptions` guard. |
| **Bot Webhooks and Drain** | `srx-bots/src/{lib,webhook,drain,sdlc,routine}.rs`, `srx-bots.db` v2 (`8` tables: `bot_webhook_seen`, `bot_webhook_dlq`, `bot_sdlc_cursors`, `bot_trigger_buckets`, `bot_step_intents`, `bot_gate_preconditions`, `bot_memory_entries`, `bot_profile_spend`) | Migrate `srx-bots.db` v2 to v3 (add `bot_edge_endpoints`, `bot_trigger_rules`; retain `bot_profile_spend`, omit `bot_grant_consumption`); add `Ed25519` verifier profile; route `BlindMailbox` by capability URL with relay arrival time. |
| **Scheduled Automations** | `ADR-0044` `Draft` cron (`local_automations`, `inbox_events`), `baseline.cedar` `inv-3e`, `KERNEL_V21` (`94` tables, `spend_reservations`, `schema_meta`) | Add binary `ScheduledGrantV1`, `MintScheduledGrant`, `RevokeScheduledGrant`, `ExecuteScheduledAutomation`, `KERNEL_V22` (`96` tables), `spend_reservations` `'grant'` kind, and `audit_events.ext_jcs`. |
| **Managed CLI Lifecycle** | `srx-agent/src/providers.rs` (`evaluate_cli_update`, `7 d` cooldown), `acp_worker.rs` (`AcpCliKind`, `4` targets), `srx-kernel/src/plugin/manifest.rs` (`WitnessAgeGateInput`), `srx-policy/src/hub.rs` (`DEFAULT_RELEASE_TUF_ROOT_JSON`), `srx-sandbox/src/bin_locks.rs` (`v1`) | Add `ManagedCliCatalog` (`4` live `AcpCliKind`, `31` capacity), TUF root `v2` `targets.cli_catalog`, single `7 d` witness clock, `PluginCrlState::Fresh`, CLI Merkle cap, `bin-locks.toml` `v2`. |
| **Wire Surface** | `ProtoVersion::CURRENT = { major: 1, minor: 1 }`, `CapFlags` bits `0..=51`, `EXT_TAG_CAP_EXT_V2` (`0x0009`), `0x0140..=0x0146` (`0x0147` reserved) | Add `EXT_CAP_EDGE_INGRESS_V1` token and `L0` grant opcodes `0x0148..=0x014D` (`zero` new `CapFlags` bits). |

---

## The Problem

Solo `v0.1.0` delivered local workflows in [multica.md](./multica.md) and [adr/0044-multica.md](../adr/0044-multica.md). Four external automation gaps remain for `v0.2.0`:

1. **Incomplete OAuth 2.1 custody loop:** `oauth_refresh.rs` hardcodes `4` token URLs, omits `RFC 8707` `resource=` on refresh, and writes refresh and access tokens separately. `LoopbackHttpServer` checks bearer auth before path routing and rejects `GET`. `inbound.rs` and `serve.rs` instantiate dummy `CedarPolicyEngine::new([0u8; 32])`.
2. **Incomplete `L4` webhook routing and verification:** `srx-bots.db` v2 lacks persisted endpoints and signed trigger rules. `srx-relay` lacks zero-SQLite capability-URL routing and arrival timestamps for `14 d` sleep delays. `drain.rs` bypasses `SdlcIngestEngine` and is at-least-once.
3. **No bounded autonomous cron path:** Under `inv-3e`, `local_automations` stays limited to `Draft` rows in `inbox_events`. Operators cannot grant time-boxed, budget-capped background runs without removing human approval.
4. **Incomplete `FF-037` catalog and tree locking:** `evaluate_cli_update` checks caller-supplied timestamps with no TUF `cli_catalog` target role, no dual-track CVE advisory path, and no multi-file Merkle lock for npm or PyPI installs.

---

## Goals

* **G-1 (OAuth 2.1 HTTP MCP):** Keep `OAuthTokenVault` and refresh strictly inside `srx-proxy` (`--oauth-refresh-stdin`, atomic record, `resource=`, operator-signed allowlist). Support `RFC 9728` metadata and offline Ed25519 capability tokens on `LoopbackHttpServer` with live `Cedar` policy.
* **G-2 (`srx-bots.db` v3 Edge Webhooks):** Add `bot_edge_endpoints` and `bot_trigger_rules` under `L4` `srx-bots`. Add an `Ed25519` verifier profile with domain separation. Route `BlindMailbox` by capability URL with relay arrival attestation.
* **G-3 (Signed `ScheduledGrantV1`):** Add canonical binary `ScheduledGrantV1` and `Cedar` actions `MintScheduledGrant`, `RevokeScheduledGrant`, and `ExecuteScheduledAutomation`. Keep both `inv-3e` rules unchanged on `DispatchPlanTask`. Reuse `spend_reservations` and `schema_meta` inside `KERNEL_V22` (`96` tables).
* **G-4 (`FF-037` Managed CLI Catalog):** Extend `evaluate_cli_update` with one `7 d` witness-anchored clock, `targets.cli_catalog` on `DEFAULT_RELEASE_TUF_ROOT_JSON`, `PluginCrlState::Fresh`, dual-track CVE advisories, and `bin-locks.toml` `v2` tree digests.
* **G-5 (Minimal `L0` Wire Surface):** Allocate zero `CapFlags` bits. Negotiate `EXT_CAP_EDGE_INGRESS_V1` inside `EXT_TAG_CAP_EXT_V2` (`0x0009`). Reserve `L0` grant opcodes `0x0148..=0x014D` only (`0x0147` reserved).

---

## Non-Goals

* **NG-1:** Do not add a 45th Track A crate, any Track B dependency, or a separate `edge-bots.db` file.
* **NG-2:** Do not relax `inv-3e-plan-dispatch-non-human` or `inv-3e-plan-dispatch-receipt` on `DispatchPlanTask`.
* **NG-3:** Do not link TLS, HTTP, NATS, or remote SQL drivers into `srxd`, `srx-kernel`, `srx-store`, `srx-proto`, `srx-vcs`, or `srx-mcp`.
* **NG-4:** Do not modify frozen 7-table `srx-audit.db` (`user_version = 1`), add SQLite to `srx-relay`, or pull `srx-sandbox` into `srx-bots`.
* **NG-5:** Do not add `srx-proxy --oauth-jwks-sync` or `jiff` to the `srx` CLI in `v0.2.0`. Keep `ADR-0044` fail-paused diagnostics for named IANA zones.
* **NG-6:** Do not include `v0.4.0` cluster coordination (`srx-cluster`, NATS KV leases, `srx-collab` CRDT) or dual-principal `Scoped Detail Blobs`.
* **NG-7:** Do not wrap external CLIs as the primary runtime of Sharbh or run them outside `Tier2OsSandbox`.

---

## Critical User Journeys (CUJs)

### CUJ 1: Loopback MCP Discovery and Outbound OAuth 2.1 Refresh

* **Given:** A local client connects to `srx-mcp listen --http`, and the operator configures a remote MCP server with an `oauth_slot_ref`.
* **When:** The local client calls `GET /.well-known/oauth-protected-resource` and posts to `/mcp` with an offline Ed25519 capability token (or `0600` bearer token). Outbound `srx-mcp remote` (`dial.rs`) receives HTTP `401`.
* **Then:** `LoopbackHttpServer` checks `Host` and `Origin` first, serves `RFC 9728` metadata, and enforces `ServedToolGate` with live `Cedar`. `srx-mcp remote` invokes `srx-proxy --oauth-refresh-stdin`, which refreshes tokens atomically inside `srx-proxy` with `RFC 8707` `resource=`.

### CUJ 2: Capability-URL `BlindMailbox` Webhook Drain

* **Given:** The operator runs `srx bots endpoint upsert` to register an `Ed25519` or `HMAC-SHA256` endpoint and a signed `TrustedSdlcTriggerRule`.
* **When:** A forge posts to `POST /webhook/v1/<recipient_b32>/<endpoint_id_b32>/<cap_token>` on `srx-relay`, and `srx-bots` drains the mailbox after sleep.
* **Then:** `srx-relay` checks `cap_token_sha256` before chunk allocation and seals `(raw_headers, raw_body, relay_arrival_utc_ns)`. `WebhookVerifier` verifies raw bytes against `relay_arrival_utc_ns`, enforces `hop_count <= 2` via `origin_trace_id`, scrubs secrets with `K-INV-12`, and writes either a `Draft` row or a quarantined CAS input for one valid `ScheduledGrantV1`.

### CUJ 3: Biometric `ScheduledGrantV1` and Non-Rewindable Revocation

* **Given:** A `User` or biometric `Peer` (`inv-8`) calls `srx grant mint` with `max_runs = 10` and `max_usd_total_micro_usd = 2_000_000`.
* **When:** The grant triggers twice as `Srx::Worker` (`workerKind == "ScheduledGrantRunner"`), the user calls `srx grant revoke`, and the user restores an earlier `HolisticCheckpoint`.
* **Then:** `srxd` reserves budget inside `spend_reservations` (`BEGIN IMMEDIATE`), executes both runs within bounds, and logs `"srx_scheduled_grant_v1"` in `audit_events.ext_jcs`. Checkpoint rollback keeps the grant revoked, keeps `runs_used = 2`, and keeps daily spend intact.

### CUJ 4: Opt-In `FF-037` CLI Update and Immutable Tree Pin

* **Given:** The operator enables opt-in updates outside `AirgapLocal` and selects one `AcpCliKind` tool from `ManagedCliCatalog`.
* **When:** The release passes the `7 d` witness age-gate (`WitnessAgeGateInput`), `DSSE`/`TUF` check (`targets.cli_catalog`), and `PluginCrlState::Fresh`.
* **Then:** Sharbh verifies pre-install digests, unpacks inside `Tier2OsSandbox` with install scripts disabled, locks the `0500` tree digest in `bin-locks.toml` `v2`, and spawns the tool inside `Tier2OsSandbox`.

---

## Technical Plan (Architecture)

All edge TLS, OAuth token custody, and remote HTTP stay inside `srx-proxy` (`srx-sandbox --features proxy`). `srx-relay` stays SQLite-free. `srx-bots.db` stays owned by `L4` `srx-bots`. `srxd` stays local and handles `L0` grant state only.

```mermaid
flowchart LR
    Forge["External Forge or Client"] -->|"HTTPS / TLS"| Relay["srx-relay (BlindMailbox, cap URL, no SQLite)"]
    RemoteMcp["Remote MCP or OAuth IdP"] <-->|"TLS / RFC 8707"| Proxy["srx-proxy (OAuthTokenVault, atomic refresh)"]
    Proxy <-->|"stdin / loopback IPC"| Mcp["srx-mcp (no TLS deps, ServedToolGate)"]
    LocalClient["Local MCP Client"] -->|"Host/Origin + Cap Token"| Mcp
    Relay -->|"peek/ack + arrival time"| Bots["srx-bots L4 (srx-bots.db v3)"]
    Mcp -->|"UntrustedExternal"| Srxd["srxd L0 (under 50 MiB, 0x0148..=0x014D)"]
    Bots -->|"EXT_CAP_EDGE_INGRESS_V1"| Srxd
    Srxd --> Policy["srx-policy (inv-3e, inv-sched-1..5)"]
    Srxd --> Store["srx-store (KERNEL_V22: 96 tables)"]
    Srxd --> Audit["Frozen 7-Table srx-audit.db (audit_events)"]
    Tuf["TUF 2-of-3 Root + 7d Witness"] --> Cat["ManagedCliCatalog (FF-037, Fresh CRL)"]
    Cat -->|"bin-locks.toml v2 (0500)"| Acp["ExternalAcpExecutor (Tier2OsSandbox)"]
    Srxd --> Acp
```

### Workstream 1: OAuth 2.1 HTTP MCP (`srx-mcp` + `srx-sandbox`/`srx-proxy`)

* **Outbound custody strictly in `srx-proxy`:** Never import `oauth_refresh` or `OAuthTokenVault` inside `crates/srx-mcp/src/remote.rs` or `dial.rs`. Pass opaque `oauth_slot_ref` and canonical `resource_uri` inside `ProxyConfig`. Invoke `srx-proxy --oauth-refresh-stdin` when a remote call receives HTTP `401`.
* **Atomic refresh and allowlists:** Extend `OAuthRefreshRequest` (`#[serde(deny_unknown_fields)]`, `crates/srx-sandbox/src/oauth_refresh.rs`) with `resource_uri: Option<String>` and `lock_dir: Option<String>` (default `<state_dir>/profiles/<slug>/locks/`, `0700`). Keep `RefreshRecord` fields `{ token_url, client_id, access_ref, refresh_token }` and add optional `#[serde(default)]` fields `resource_uri: Option<String>`, `expires_at_ns: Option<i64>`, `canonical_scopes: Vec<String>`, and `state: RefreshState` (`Active | ReauthRequired`). Store the whole `RefreshRecord` in one atomic keychain write (encrypted-file fallback on headless Linux); treat absent new fields on v1 records as `Active` with `None`/`[]`. Mark `ReauthRequired` on `RFC 9700` failure. Split `LOCK_WAIT_TIMEOUT = 5 s` (new `OAuthRefreshError::LockTimeout` mapping to `EX_TEMPFAIL` `75`) from `HTTP_GRANT_TIMEOUT = 8 s`. Replace hardcoded 4-URL `OAUTH_TOKEN_ENDPOINT_ALLOWLIST` with operator-signed `<state_dir>/oauth-issuers.json` (zero new `toml` crate in `srx-sandbox`; schema `{ schema_ver: 1, issuers: [{ issuer_url, token_url }], signature_hex }` signed by the operator Ed25519 key in `srx-identity.db`; reject untrusted repo URLs). Enforce `RFC 9207` `iss` checks, single-use constant-time `state`, and sorted canonical scopes.
* **Inbound `LoopbackHttpServer` (same-host local clients):** Split `fn check_origin_and_auth` (`crates/srx-mcp/src/http.rs:386`, called at `:336`) into `check_host_and_origin` (always first, bound to one canonical loopback authority) and `check_bearer_auth` (skipped only for exact `GET /.well-known/oauth-protected-resource`, capped on `MAX_METADATA_CONNECTIONS = 4`). Serve canonical `RFC 9728` JSON (`resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported`, `Cache-Control: no-store`, `<= 64 KiB`).
* **Token mode and error matrix:** Keep the `0600` CSPRNG bearer token as the default. Add opt-in locally verified offline **Ed25519 capability tokens**: `base64url_nopad(payload_bytes || signature_64)`, where `payload_bytes = b"srx.mcp.cap.v1\0" || u16_le(aud.len) || aud || u16_le(scope_count) || scopes || i64_le(exp_ns) || jti_16`, verified offline with the operator Ed25519 public key at `<state_dir>/mcp-cap-pubkey.hex` (exact `resource` scheme+authority+path match required). Reuse `srx_policy::parse_json_no_duplicate_keys` in `oauth.rs` (no `srx-kernel` dep in `srx-sandbox`) before `parse_and_validate_rfc9728_metadata`. Return HTTP `401` (`error="invalid_token"`) for absent/malformed/expired/wrong-`aud` tokens and HTTP `403` (`error="insufficient_scope"`) for scope denials, each with `resource_metadata` pointing to the canonical loopback authority.
* **Live `Cedar` and reverse-RPCs:** Replace dummy `CedarPolicyEngine::new([0u8; 32])` in `inbound.rs` and `serve.rs` with the live host policy snapshot. Keep `ResourcesSubscribe` and `ResourcesUnsubscribe` on `McpControlMethod` (`crates/srx-kernel/src/mcp_wire.rs:112-209`); add `allow_resource_subscriptions: bool` (default `false`) to `McpReverseRpcPolicy` and enforce it alongside existing `evaluate_server_reverse_rpc`. Add `Cedar` actions `McpSampling` and `McpElicitation` (`appliesTo { principal: [Agent, Worker], resource: [File] }`) with default-deny rules: zero parent context, no tool execution in sampling, per-call `MicroUsd` cap, `K-INV-12` scrub on elicitation output, URL-mode blocked in `AirgapLocal`, subscription queue `<= 64`. Keep HTTP SSE server-initiated reverse-RPCs disabled on `POST`-only `LoopbackHttpServer` (stdio and outbound sessions only).

### Workstream 2: `srx-bots` Edge Webhooks (`srx-bots.db` v3, Strictly `L4`)

* **`L4` ownership and clean single ledger:** Keep `srx-bots.db` owned solely by `srx-bots` (`L4`, `ADR-0034`). Manage endpoints through `srx bots endpoint upsert|list|delete` (gated on `User` or `inv-8` biometric `Peer` with audit receipt). Retain legacy `bot_profile_spend` unchanged for `routine.rs::charge_daily_spend`. Do not add `bot_grant_consumption` to `srx-bots.db` v3 (`srx-kernel.db` is the sole grant ledger).
* **Migration (`v0`, `v1 -> v2 -> v3`):** Keep `v0` fresh init and chain `v1 -> v2 -> v3`. Replace raw file copy (`create_pre_v2_backup` in `crates/srx-bots/src/lib.rs`) with `rusqlite::backup::Backup` to a `0600` `.pre-v3.bak` file opened with `O_NOFOLLOW`. Bump `BOT_STATE_SCHEMA_VERSION` from `2` to `3` and add two `STRICT` tables (no `IF NOT EXISTS`):

```sql
CREATE TABLE bot_trigger_rules (
    rule_id               TEXT PRIMARY KEY CHECK (length(rule_id) BETWEEN 1 AND 128),
    profile_slug          TEXT NOT NULL CHECK (length(profile_slug) BETWEEN 1 AND 64),
    provider              TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    author_trust_rank     INTEGER NOT NULL CHECK (author_trust_rank >= 3),
    author_pubkey         BLOB NOT NULL CHECK (length(author_pubkey) = 32),
    author_signature      BLOB NOT NULL CHECK (length(author_signature) = 64),
    allowed_events_json   TEXT NOT NULL,
    allowed_senders_json  TEXT NOT NULL,
    action_template_id    TEXT NOT NULL CHECK (length(action_template_id) BETWEEN 1 AND 128),
    max_fires_per_hour    INTEGER NOT NULL CHECK (max_fires_per_hour BETWEEN 1 AND 1000),
    spend_cap_micro_usd   INTEGER NOT NULL CHECK (spend_cap_micro_usd >= 1),
    created_ns            INTEGER NOT NULL
) STRICT;

CREATE TABLE bot_edge_endpoints (
    endpoint_id           BLOB PRIMARY KEY CHECK (length(endpoint_id) = 16),
    profile_slug          TEXT NOT NULL CHECK (length(profile_slug) BETWEEN 1 AND 64),
    provider              TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    route_slug            TEXT NOT NULL CHECK (length(route_slug) BETWEEN 1 AND 64),
    auth_scheme           TEXT NOT NULL CHECK (auth_scheme IN ('hmac_sha256','ed25519')),
    key_ref               TEXT NULL CHECK (key_ref IS NULL OR length(key_ref) BETWEEN 1 AND 256),
    ed25519_pubkey        BLOB NULL CHECK (ed25519_pubkey IS NULL OR length(ed25519_pubkey) = 32),
    rule_id               TEXT NOT NULL REFERENCES bot_trigger_rules(rule_id),
    grant_id              BLOB NULL CHECK (grant_id IS NULL OR length(grant_id) = 16),
    enabled               INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    max_body_bytes        INTEGER NOT NULL DEFAULT 262144 CHECK (max_body_bytes BETWEEN 1024 AND 983040),
    replay_window_s       INTEGER NOT NULL DEFAULT 300 CHECK (replay_window_s BETWEEN 60 AND 86400),
    max_future_skew_s     INTEGER NOT NULL DEFAULT 60 CHECK (max_future_skew_s BETWEEN 0 AND 300),
    created_ns            INTEGER NOT NULL,
    updated_ns            INTEGER NOT NULL,
    UNIQUE (provider, route_slug),
    CHECK ((auth_scheme = 'hmac_sha256' AND key_ref IS NOT NULL AND ed25519_pubkey IS NULL)
        OR (auth_scheme = 'ed25519' AND ed25519_pubkey IS NOT NULL AND key_ref IS NULL
            AND provider IN ('srx','linear')))
) STRICT;

CREATE INDEX idx_bot_edge_endpoints_active ON bot_edge_endpoints (provider, route_slug, enabled);
```

* **Zero-SQLite `BlindMailbox` routing and arrival timing:** Route external posts via capability URL `POST /webhook/v1/<recipient_b32>/<endpoint_id_b32>/<cap_token>` (RFC 4648 unpadded lowercase base32 for `recipient_b32`/`endpoint_id_b32`; 32 random bytes base64url-nopad for `cap_token`). Back it with `0600` `<relay_state_dir>/edge-ingress.json` (`{ schema_ver: 1, endpoints: [{ endpoint_id_hex, recipient_x25519_hex, cap_token_sha256_hex, max_body_bytes }] }`, reloaded on `SIGHUP` or `mtime` change every `<= 5 s`; zero SQLite). `srx-relay` checks `cap_token_sha256` before allocating `64 KiB` chunk slots and signs arrival attestation over `b"srx.relay.arrival.v1\0" || envelope_id_16 || i64_le(arrival_utc_ns) || sha256(sealed_payload)` with the relay Ed25519 key (`ADR-0036` Decision 6). On drain, verify provider timestamp skew (`<= 300 s` external per `PROVIDER_MAX_SKEW_SECS`, `<= 86400 s` `srx`) against `relay_arrival_utc_ns`, while keeping `bot_webhook_seen` rows for `14 d` (`1_209_600 s`).
* **Complete `Ed25519` verifier profile and key resolution:** Domain prefix is `b"srx.webhook.ed25519.v1\0"`. Headers: `X-Srx-Timestamp` (canonical decimal Unix seconds, no `+` or leading `0`), `X-Srx-Nonce` (`[A-Za-z0-9_-]{16,128}`, no `.`), `X-Srx-Signature` (lowercase hex 64-byte signature over `domain || ts || "." || nonce || "." || raw_body`), `X-Srx-Key-Id`. Forbid silent `ed25519 -> hmac_sha256` downgrade on update. Keep `srx-bots` free of `srx-sandbox`: validate `key_ref` with `srx_policy::parse_broker_secret_ref` and invoke new `srx-proxy --hmac-verify-stdin` (stdin JSON `{ key_ref, timestamp, nonce, body_b64, signature_hex }`, stdout `{ valid: bool }` only; zero secret bytes leave `srx-proxy`; local tests may use `0600` file secret refs).
* **Scrub order, loop defense, and trust rank:** Verify raw bytes *before* running `K-INV-12` (`LinearSecretMatcher::redact`) on previews, `cas/*.enc` offloads, and DLQ `reason` strings (`record_webhook_dlq` stores only `SHA-256(payload)`). Route `drain.rs` through `bot_edge_endpoints` and `SdlcIngestEngine` with idempotency keys. Enforce `MAX_SDLC_HOP_COUNT = 2` via existing `BotStateStore::find_sdlc_cursor_by_origin_trace` (`crates/srx-bots/src/lib.rs:514-525`, updated to return `MAX(hop_count)` rather than `ORDER BY updated_ns DESC LIMIT 1`) and daemon-tracked hop counts. Rule authors require `TrustRank >= VerifiedArtifact` (`3`); inbound webhook payloads stay tagged `TrustRank::UntrustedExternal` (`0`).

### Workstream 3: Signed `ScheduledGrantV1` and `ExecuteScheduledAutomation` (`KERNEL_V22`)

* **Preserve `inv-3e` unchanged:** Both `inv-3e-plan-dispatch-non-human` and `inv-3e-plan-dispatch-receipt` ([baseline.cedar:106-124](../crates/srx-policy/policies/baseline.cedar)) stay unchanged on `DispatchPlanTask`.
* **Canonical binary signing (zero IEEE-754 drift):** Sign `ScheduledGrantV1` over little-endian binary bytes prefixed with `b"srx.scheduled_grant.v1\0"` (never RFC 8785 JCS on `i64` Unix nanoseconds). Variable-length slices use `u16_le` counts/lengths; `allowed_endpoint_ids` (max `16`, sorted ascending, deduplicated) and `model_allowlist` (max `16` ASCII strings, `1..=128` bytes each, sorted ascending, deduplicated) reject unsorted or duplicate inputs. Verify `issuer_pubkey` against enrolled `User` or biometric non-`TvKiosk` `Peer` keys in `srx-identity.db` / `paired_devices`. Bound fields:
  * Header and identity: `schema_ver: u16` (`1`), `grant_id: [u8; 16]`, `automation_id: [u8; 16]`, `workspace_id: [u8; 16]`, `grant_kind: u8` (`0 = Timer`, `1 = Webhook`), `dep_class: u8` (`0 = ExternalOnly`, `1 = RepoScoped`), `revocation_epoch: u64`.
  * Scope pins: `repo_root_blake3: [u8; 32]`, `repo_head_oid_len: u8`, `repo_head_oid`, `scoped_paths_blake3: [u8; 32]`, `allow_head_drift: u8` (`1` clamped to `ActionRisk::ReadOnly`), `prompt_blake3: [u8; 32]`, `allowed_tools_schema_blake3: [u8; 32]`, `allowed_endpoint_ids: Vec<[u8; 16]>`, `max_action_risk: u8`, `model_allowlist: Vec<String>`.
  * Bounds and lifetime: `max_runs: u32`, `max_usd_per_day_micro_usd: u64`, `max_usd_total_micro_usd: u64` (`<=` check), `sandbox_tier: u8` (`Tier1MicroVm` or `Tier2OsSandbox` only), `egress_tier: u8`, `not_before_ns: i64`, `expires_ns: i64` (`<= 7 d` `RepoScoped`, `<= 24 h` `ExternalOnly` from `not_before_ns`).
* **Clean worktree and tier intersection:** Require a clean worktree (matching tree OID) when `allow_head_drift == 0`. Enforce `max_isolation(grant, workspace, org_mdm)` for sandbox and `min(grant, workspace, org_mdm)` for egress. Apply `effective_daily_cap = min(grant.max_usd_per_day_micro_usd, local_automations.max_usd_per_day_micro_usd)`.
* **`KERNEL_V22` storage (`96` tables, reusing `spend_reservations` and `schema_meta`):** Add `2` `NonRewindable` `STRICT` tables (`scheduled_grants`, `scheduled_grant_daily_spend`) in `crates/srx-store/src/ddl.rs`, register both in `partitions.rs` and [updater.md](./updater.md) §4 downgrade replay, store monotonic floor `'srx.grant_revocation_epoch'` in `schema_meta`, and table-swap `spend_reservations` to add `reservation_kind = 'grant'` and `grant_id`:

```sql
CREATE TABLE scheduled_grants (
    grant_id                 BLOB PRIMARY KEY CHECK (length(grant_id) = 16),
    automation_id            BLOB NOT NULL CHECK (length(automation_id) = 16),
    workspace_id             BLOB NOT NULL CHECK (length(workspace_id) = 16),
    grant_kind               TEXT NOT NULL CHECK (grant_kind IN ('Timer','Webhook')),
    dep_class                TEXT NOT NULL CHECK (dep_class IN ('ExternalOnly','RepoScoped')),
    repo_root_blake3         BLOB NOT NULL CHECK (length(repo_root_blake3) = 32),
    repo_head_oid            BLOB NOT NULL CHECK (length(repo_head_oid) IN (20, 32)),
    scoped_paths_blake3      BLOB NOT NULL CHECK (length(scoped_paths_blake3) = 32),
    allow_head_drift         INTEGER NOT NULL DEFAULT 0 CHECK (allow_head_drift IN (0, 1)),
    prompt_blake3            BLOB NOT NULL CHECK (length(prompt_blake3) = 32),
    allowed_tools_blake3     BLOB NOT NULL CHECK (length(allowed_tools_blake3) = 32),
    allowed_endpoint_ids_json TEXT NOT NULL,
    model_allowlist_json     TEXT NOT NULL,
    max_action_risk          INTEGER NOT NULL CHECK (max_action_risk BETWEEN 0 AND 4),
    grant_bytes              BLOB NOT NULL CHECK (length(grant_bytes) BETWEEN 1 AND 8192),
    issuer_pubkey            BLOB NOT NULL CHECK (length(issuer_pubkey) = 32),
    signature                BLOB NOT NULL CHECK (length(signature) = 64),
    revocation_epoch         INTEGER NOT NULL CHECK (revocation_epoch >= 0),
    revoked_ns               INTEGER NULL,
    max_runs                 INTEGER NOT NULL CHECK (max_runs >= 1),
    runs_used                INTEGER NOT NULL DEFAULT 0 CHECK (runs_used >= 0 AND runs_used <= max_runs),
    max_usd_per_day_micro_usd INTEGER NOT NULL CHECK (max_usd_per_day_micro_usd >= 0),
    max_usd_total_micro_usd  INTEGER NOT NULL CHECK (max_usd_total_micro_usd >= max_usd_per_day_micro_usd),
    spent_micro_usd          INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0 AND spent_micro_usd <= max_usd_total_micro_usd),
    sandbox_tier             TEXT NOT NULL CHECK (sandbox_tier IN ('Tier1MicroVm','Tier2OsSandbox')),
    egress_tier              TEXT NOT NULL CHECK (egress_tier IN ('AirgapLocal','LanVpnMesh','InternetRelay')),
    not_before_ns            INTEGER NOT NULL CHECK (not_before_ns >= 0),
    expires_ns               INTEGER NOT NULL CHECK (expires_ns > not_before_ns AND (expires_ns - not_before_ns) <= 604800000000000),
    created_ns               INTEGER NOT NULL,
    CHECK (dep_class != 'ExternalOnly' OR (expires_ns - not_before_ns) <= 86400000000000)
) STRICT;

-- spend_reservations table-swap (PRAGMA foreign_keys = OFF outside BEGIN IMMEDIATE):
CREATE TABLE spend_reservations_v22 (
    leg_id             TEXT PRIMARY KEY,
    reservation_kind   TEXT NOT NULL CHECK (reservation_kind IN ('llm','compute','grant')),
    grant_id           BLOB NULL CHECK (grant_id IS NULL OR length(grant_id) = 16),
    campaign_id        BLOB NULL CHECK (campaign_id IS NULL OR length(campaign_id) = 16),
    task_id            BLOB NULL CHECK (task_id IS NULL OR length(task_id) = 16),
    session_id         BLOB NULL CHECK (session_id IS NULL OR length(session_id) = 16),
    request_id         TEXT NOT NULL,
    target_id          TEXT NOT NULL,
    reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
    settled_micro_usd  INTEGER NULL,
    settled_estimated  INTEGER NOT NULL DEFAULT 0 CHECK (settled_estimated IN (0, 1)),
    state              TEXT NOT NULL CHECK (state IN ('reserved', 'settled', 'released')),
    expires_ns         INTEGER NOT NULL,
    created_ns         INTEGER NOT NULL,
    updated_ns         INTEGER NOT NULL,
    CHECK (reservation_kind != 'grant' OR grant_id IS NOT NULL)
) STRICT;
CREATE UNIQUE INDEX uq_spend_res_grant_req ON spend_reservations (grant_id, request_id) WHERE grant_id IS NOT NULL;

CREATE TABLE scheduled_grant_daily_spend (
    grant_id           BLOB NOT NULL CHECK (length(grant_id) = 16) REFERENCES scheduled_grants(grant_id),
    day_utc            INTEGER NOT NULL CHECK (day_utc >= 0),
    spent_micro_usd    INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    reserved_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
    PRIMARY KEY (grant_id, day_utc)
) STRICT;

CREATE TRIGGER trg_scheduled_grants_monotonic
BEFORE UPDATE ON scheduled_grants
BEGIN
    SELECT RAISE(ABORT, 'scheduled_grants revoked_ns cannot clear')
    WHERE OLD.revoked_ns IS NOT NULL AND NEW.revoked_ns IS NULL;
    SELECT RAISE(ABORT, 'scheduled_grants runs_used cannot decrease')
    WHERE NEW.runs_used < OLD.runs_used;
    SELECT RAISE(ABORT, 'scheduled_grants spent_micro_usd cannot decrease')
    WHERE NEW.spent_micro_usd < OLD.spent_micro_usd;
    SELECT RAISE(ABORT, 'scheduled_grants revocation_epoch cannot decrease')
    WHERE NEW.revocation_epoch < OLD.revocation_epoch;
END;
```

* **Atomic reserve and settle:** Inside one `BEGIN IMMEDIATE` transaction in `srxd`, read authoritative host `now_ns` (never worker-supplied), check `grant.revocation_epoch >= schema_meta['srx.grant_revocation_epoch']` (else `GRANT_REVOKED`), check `not_before_ns <= now_ns < expires_ns` and `runs_used < max_runs` (else `GRANT_DENIED`), insert a `UUIDv7` `leg_id` for `(grant_id, request_id)` into `spend_reservations` (`reservation_kind = 'grant'`), increment `runs_used`, and reserve worst-case `MicroUsd` in `scheduled_grant_daily_spend` (`day_utc = now_ns / 86_400_000_000_000`, UTC midnight; else `BUDGET_EXHAUSTED`). Settle actual cost after completion. Crashes hold the conservative reservation until operator reconciliation.
* **Cedar sidecar and rules (`srx-policy`):** Add sidecar struct `ScheduledGrantPolicyContext { scheduled_grant_valid: bool, scheduled_grant_revoked: bool, scheduled_grant_budget_ok: bool, scheduled_grant_airgap_safe: bool }` (defaulting to `false, true, false, false` fail-closed; matching `TaskEnvPolicyContext` and `HavoPolicyContext` in `engine.rs`). Declare `appliesTo` in `srx.cedarschema`: `MintScheduledGrant` / `RevokeScheduledGrant` (`principal: [User, Peer, Agent, Worker, Plugin], resource: [File]`), `ExecuteScheduledAutomation` (`principal: [User, Peer, Agent, Worker, Plugin], resource: [File]`), and `McpSampling` / `McpElicitation` (`principal: [Agent, Worker], resource: [File]`). Keep `inv-8` on `MintScheduledGrant` only; keep `RevokeScheduledGrant` frictionless for authenticated `User` or verified non-`TvKiosk` `Peer`. Run scheduled executions strictly as `Srx::Worker` (`workerKind == "ScheduledGrantRunner"`). Quarantine webhook payloads as read-only tainted CAS inputs (`CaMeL`); never pass `humanApproved = true` to inner tool calls.

```cedar
// Sidecar ScheduledGrantPolicyContext (fail-closed defaults in Rust).
@id("permit-scheduled-grant-worker")
permit (
    principal is Srx::Worker,
    action == Srx::Action::"ExecuteScheduledAutomation",
    resource
) when {
    principal.workerKind == "ScheduledGrantRunner" &&
    context.scheduledGrantValid &&
    !context.scheduledGrantRevoked &&
    context.scheduledGrantBudgetOk &&
    (context.axes.egressTier != "AirgapLocal" || context.scheduledGrantAirgapSafe)
};

@id("inv-sched-1-deny-non-worker-exec")
forbid (principal, action == Srx::Action::"ExecuteScheduledAutomation", resource)
when { !(principal is Srx::Worker) || principal.workerKind != "ScheduledGrantRunner" };

@id("inv-sched-2-mint-human-only")
forbid (principal, action == Srx::Action::"MintScheduledGrant", resource)
when {
    principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin ||
    (principal is Srx::Peer && (principal.surfaceKind == "TvKiosk" || principal.role == "KioskViewer" || principal.role == "Observer"))
};

@id("inv-sched-3-revoke-no-agent")
forbid (principal, action == Srx::Action::"RevokeScheduledGrant", resource)
when {
    principal is Srx::Agent || principal is Srx::Worker || principal is Srx::Plugin ||
    (principal is Srx::Peer && (principal.surfaceKind == "TvKiosk" || principal.role == "KioskViewer" || principal.role == "Observer"))
};

@id("inv-sched-4-airgap-egress")
forbid (principal, action == Srx::Action::"ExecuteScheduledAutomation", resource)
when { context.axes.egressTier == "AirgapLocal" && !context.scheduledGrantAirgapSafe };

@id("inv-sched-5-grant-state-valid")
forbid (principal, action == Srx::Action::"ExecuteScheduledAutomation", resource)
when {
    !context.scheduledGrantValid ||
    context.scheduledGrantRevoked ||
    !context.scheduledGrantBudgetOk
};

@id("inv-mcp-reverse-default-deny")
forbid (principal, action in [Srx::Action::"McpSampling", Srx::Action::"McpElicitation"], resource)
when { !context.humanApproved || context.axes.egressTier == "AirgapLocal" };
```

*Note: `inv-sched-5-grant-state-valid` blocks `base-permit-safe-defaults` from allowing invalid, revoked, or over-budget grants outside `AirgapLocal`. Add `MintScheduledGrant` and `RevokeScheduledGrant` to `inv-4` and `inv-9`; add `MintScheduledGrant` to `inv-8`. Leave `inv-3b` and `inv-5a` unchanged so webhook-triggered grants (`CaMeL` quarantined inputs) and offline `AirgapLocal` cron stay allowed under `inv-sched-4`.*

* **Audit receipt target:** Define `ScheduledGrantReceiptExtV1 { schema_ver: u16, grant_id_hex: String, event: String, runs_used: u32, day_utc: u64, micro_usd: u64, revocation_epoch: u64 }` (`<= 2048 B`, `#[serde(deny_unknown_fields)]`, `event` in `["mint","reserve","settle","release","revoke","revoke_all","budget_exhausted"]`). Write `"srx_scheduled_grant_v1"` strictly into `audit_events.ext_jcs` (matching `"srx_havo_v1"` in `audit_db.rs`). Register `SCHEDULED_GRANT_EXT_JCS_KEY` in `normalize_ext_jcs` and `append_idempotent`, reuse `merge_namespaced_ext_jcs`, and record mint/exec/revoke using `PolicyDecision`, `TaskLifecycle`, `BreakerEvent`, or `OperatorOverride` in `AuditCategory`.
* **Timezone rule (`jiff` deferred):** Keep `jiff` out of the `srx` CLI in `v0.2.0` to protect the `< 15 MiB` stripped binary budget. Daily grant caps always use UTC midnight. Keep the `ADR-0044` fail-paused diagnostic for named IANA zones until a separate `v0.2.x` audit specifies DST gap/overlap disambiguation and Windows `tzdb` packaging.

### Workstream 4: `FF-037` Managed CLI Registry and Age-Gated Updater

* **Reuse live primitives (zero `L0` `srx-sys` creep):** Build directly on `evaluate_cli_update` (`crates/srx-agent/src/providers.rs`), `AcpCliKind` (`acp_worker.rs`), `WitnessAgeGateInput` (`crates/srx-kernel/src/plugin/manifest.rs`), `DEFAULT_RELEASE_TUF_ROOT_JSON` (`crates/srx-policy/src/hub.rs`), `hub_download.rs`, and `BinLockStore::pin_explicit` (`crates/srx-sandbox/src/bin_locks.rs`). Drop all references to `srx-sandbox/src/updater.rs` (`ocpatch-v1` only). Keep `srx-sys` minimal `L0`.
* **Single `7 d` clock and TUF root `version: 2` rotation:** Keep **one** release cooldown: pass `i64::try_from(DEFAULT_MIN_RELEASE_AGE_SECS)` (`7 * 86_400` s) into `WitnessAgeGateInput.min_age_secs` and read `WitnessAgeGateOutcome::selected_witness_ns` (never caller-supplied `published_unix_secs`). Rotate `DEFAULT_RELEASE_TUF_ROOT_JSON` (`crates/srx-policy/src/hub.rs`) from `"version": 1` to `"version": 2` via `root_chain`, adding `"cli-catalog-targets-1"` and `"targets": { "cli_catalog": { "threshold": 1, "key_ids": ["cli-catalog-targets-1"] } }` (do not mutate `v1` in place), and add `verify_cli_catalog_bundle` alongside `verify_release_trust_bundle`. Require `PluginCrlState::Fresh` only (`Stale` and `UnboundLocal` fail closed).
* **Dual-track CVE advisory and offline parity:** Keep the `7 d` hold for routine releases. Allow expedited `0 h` installs only for a `DSSE`/`TUF`-signed advisory (`{ schema_ver: 1, tool_id, patched_version, cve_ids: Vec<String>, min_release_age_secs: 0 }`) signed under the `>= 2-of-3` Release Root delegation. Quarantine any installed version hit by a CRL tombstone within `<= 1 s`. Retain audited `--bypass-age-gate --reason "..."` (`OperatorOverride`, blocked under `OrgMdm`) and offline `--from-dir` (`is_direct_user_local`).
* **Catalog schema and staging:** Start runtime support with the `4` live `AcpCliKind` targets (`Claude`, `Codex`, `Gemini`, `OpenCode`); hold the remaining `27` slots (`31` total) as deferred declarative catalog data. Schema (`managed-cli-catalog.toml`, wrapped in a `DSSE` envelope targeting `cli_catalog`, `#[serde(deny_unknown_fields)]`): `schema_ver: u32` (`1`), `entries: Vec<CliCatalogEntry>` with `{ tool_id: String, ecosystem: String ("npm"|"pypi"|"cargo"|"archive"), package_spec: String, binary_name: String, acp_args: Vec<String>, env_allowlist: Vec<String>, artifact_sha256: String, bundle_merkle_blake3: Option<String>, min_os: String }`.
* **Ecosystem script bans and `bin-locks.toml` `v2`:** Verify `artifact_sha256` *before* unpacking inside `Tier2OsSandbox`. Ban install scripts per ecosystem: `npm`/`pnpm`/`bun` (`--ignore-scripts`, clean `HOME`, reject `.npmrc`/git deps); `uv`/`pip` (`--only-binary :all: --require-hashes`); `cargo`/`brew` (signed prebuilt tarballs only). Use CLI-specific bounds (`MAX_CLI_BUNDLE_FILES = 16_384`, `MAX_CLI_BUNDLE_BYTES = 512 MiB`) reusing `MERKLE_FILE_DOMAIN`/`MERKLE_ROOT_DOMAIN` from `srx-kernel/src/plugin/manifest.rs:36-37`. Bump `BIN_LOCKS_SCHEMA_VERSION` (`1 -> 2`) adding optional `bundle_merkle_blake3: Option<String>` (read `v1` entries seamlessly as `None`; write `v2` on new pins). Verify `nlink == 1`, `uid`, and `mode & 0o022 == 0`. Pin immutable `0500` directories with atomic staging swaps before removing old versions (`chmod -R u+w` on teardown). Place any Linux `fexecve` helper in `srx-sandbox-sys` (keeping `#![forbid(unsafe_code)]` in `srx-sandbox`) and use immutable `0500` CAS paths on macOS/Windows. Launch ACP targets via `ExternalAcpExecutor`; launch non-ACP CLIs via `Tier2OsSandbox` stdio wrapper.

### Wire Surface (`srx-proto`, `#![no_std]` + `alloc`, `postcard` Body)

Negotiate via `EXT_TAG_CAP_EXT_V2` (`0x0009`) token `EXT_CAP_EDGE_INGRESS_V1 = "edge_ingress_v1"` (zero new `CapFlags` bits; missing negotiation returns `CAPABILITY_REQUIRED`). Opcode `0x0147` stays intentionally reserved after `ADR-0044` (`0x0140..=0x0146`). All `6` opcodes (`0x0148..=0x014D`) are strictly `L0` `srxd` `ScheduledGrant` RPCs on `Lane::Serial` (zero upward `L4` dependencies; `srx bots endpoint` and `srx cli-catalog` live in `L1`/`L4`):

| Opcode | Constant | `SocketPlane` | Request / Response DTO (`postcard`, `#[serde(deny_unknown_fields)]`) | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `0x0148` | `CMD_GRANT_MINT` | `Admin` | `GrantMintReq { grant_bytes: Vec<u8>, signature: [u8; 64] }` / `ScheduledGrantDto` | `BIOMETRIC_REQUIRED`, `INVALID_GRANT_BOUNDS`, `UNTRUSTED_HEAD`, `UNTRUSTED_ISSUER` |
| `0x0149` | `CMD_GRANT_LIST` | `Admin\|Client` | `GrantListReq { workspace_id: [u8; 16], include_revoked: bool }` / `Vec<ScheduledGrantDto>` | `INVALID_REQUEST` |
| `0x014A` | `CMD_GRANT_REVOKE` | `Admin` | `GrantRevokeReq { target: RevokeTarget }` (`One([u8; 16]) \| AllForWorkspace([u8; 16])`) / `GrantRevokeResp { revoked_count: u32, new_epoch: u64 }` | `NOT_FOUND`, `ALREADY_REVOKED` |
| `0x014B` | `CMD_GRANT_EXPLAIN` | `Admin\|Client` | `GrantExplainReq { grant_id: [u8; 16] }` / `GrantExplainDto { grant_id: [u8; 16], runs_used: u32, max_runs: u32, day_utc: u64, day_spent_micro_usd: u64, total_spent_micro_usd: u64, revoked_ns: Option<i64>, epoch_ok: bool }` | `NOT_FOUND` |
| `0x014C` | `CMD_GRANT_RESERVE` | `Worker\|Admin` | `GrantReserveReq { grant_id: [u8; 16], request_id: String, reserve_micro_usd: u64 }` / `GrantReserveResp { leg_id: String, granted: bool }` | `GRANT_DENIED`, `BUDGET_EXHAUSTED`, `GRANT_REVOKED` |
| `0x014D` | `CMD_GRANT_SETTLE` | `Worker\|Admin` | `GrantSettleReq { leg_id: String, actual_micro_usd: u64, release: bool }` / `EmptyOk` | `NOT_FOUND`, `ALREADY_SETTLED` |

`ScheduledGrantDto`: `{ grant_id: [u8; 16], automation_id: [u8; 16], workspace_id: [u8; 16], grant_kind: u8, dep_class: u8, runs_used: u32, max_runs: u32, max_usd_per_day_micro_usd: u64, max_usd_total_micro_usd: u64, spent_micro_usd: u64, expires_ns: i64, revoked_ns: Option<i64>, revocation_epoch: u64 }`.

CLI commands and flags:
* `srx grant mint --file <grant.bin> --sig <sig.hex> [--json]`; `srx grant list --workspace <uuid> [--include-revoked] [--json]`; `srx grant revoke <grant-id> [--json]`; `srx grant revoke-all --workspace <uuid> [--json]`; `srx grant explain <grant-id> [--json]`.
* `srx bots endpoint upsert --profile <slug> --provider <p> --route <slug> --auth <hmac_sha256|ed25519> (--key-ref <uri> | --pubkey <hex>) --rule <rule-id> [--grant <id>] [--enabled] [--json]`; `list --profile <slug> [--json]`; `delete <endpoint-id> --profile <slug> [--json]`.
* `srx cli-catalog status [--json]`; `install <tool-id> [--bypass-age-gate --reason <text>] [--from-dir <path>] [--json]`; `verify <tool-id> [--json]`.

---

## Six Analytical Frameworks

### SWOT Analysis

* **Strengths:** Reuses `srx-proxy`, `BlindMailbox`, `srx-bots.db`, `spend_reservations`, `schema_meta`, `evaluate_cli_update`, `DEFAULT_RELEASE_TUF_ROOT_JSON`, and `EXT_TAG_CAP_EXT_V2` with zero new crates and zero TLS in `srxd`.
* **Weaknesses:** Adds a loopback IPC hop for outbound OAuth refresh and keeps named IANA cron zones fail-paused until a later `jiff` audit.
* **Opportunities:** Supports bounded unattended webhooks and OAuth 2.1 MCP without PostgreSQL or third-party OAuth brokers.
* **Threats:** Upstream MCP specification changes, compromised npm/PyPI releases, and stored prompt injection through webhook bodies.

### STRIDE Threat Model

| Threat | Category | Mitigation |
| :--- | :--- | :--- |
| Forged webhook triggers run | Spoofing | `Ed25519` domain prefix or `HMAC-SHA256`, capability URL, `14 d` replay store, `relay_arrival_utc_ns`. |
| Rollback restores revoked grant | Tampering | `NonRewindable` `scheduled_grants` + `trg_scheduled_grants_monotonic` + `schema_meta` epoch floor. |
| Dual-DB double-spend or drift | Tampering | Single `srx-kernel.db` ledger reusing `spend_reservations` inside `BEGIN IMMEDIATE`. |
| Untrusted actor mints grant | Repudiation | `inv-sched-2` + `inv-8` biometric `Peer`; `"srx_scheduled_grant_v1"` in `audit_events.ext_jcs`. |
| Webhook or MCP leaks API keys | Information Disclosure | `OAuthTokenVault` inside `srx-proxy` only; `K-INV-12` scrub before `cas/*.enc`, previews, and DLQ reasons. |
| Loop drains LLM budget | Denial of Service | `MAX_SDLC_HOP_COUNT = 2` via `origin_trace_id`, `max_runs`, `max_usd_per_day_micro_usd`, `max_usd_total_micro_usd`. |
| Compromised CLI gains host access | Elevation of Privilege | `7 d` witness age-gate, `targets.cli_catalog`, `PluginCrlState::Fresh`, pre-install SHA-256, `0500` Merkle tree, `Tier2OsSandbox`. |

### Competitive Positioning and TCO

| Capability | Multica `v0.19.0` | Sharbh `v0.2.0` (`design/ingress.md`) |
| :--- | :--- | :--- |
| **OAuth 2.1 MCP Custody** | Daemon holds tokens on `$HOME` | `srx-proxy` atomic keychain record with `RFC 8707` `resource=` and `RFC 9700` rotation |
| **Webhook Infrastructure** | Central PostgreSQL and public server | Zero-SQLite `BlindMailbox` capability URL and `L4` `0600` `srx-bots.db` v3 |
| **Autonomous Cron Authority** | Ambient daemon credentials | Binary-signed `ScheduledGrantV1`, `NonRewindable` `spend_reservations` ledger |
| **External CLI Lifecycle** | Unsandboxed `PATH` execution | `FF-037` `7 d` witness hold, `Fresh` CRL, script bans, `0500` Merkle pin, `Tier2OsSandbox` |
| **Local Infrastructure TCO** | Managed PostgreSQL and webhook host | Single local daemon (`< 50 MiB`), optional stateless relay (`$0` database operations) |

### Jobs-to-be-Done, Personas, and Switching Costs

* **Personas:**
  * Solo security-focused engineer who wants remote MCP and webhooks without open home ports.
  * Self-hosted team lead who wants bounded overnight automations with strict spend limits.
  * Compliance reviewer who needs tamper-evident audit logs for delegated runs.
* **Core Jobs:** Connect remote OAuth MCP tools through `srx-proxy`. Process GitHub, Linear, and CI webhooks with zero open ports. Schedule bounded UTC-capped runs. Test external BYO CLIs inside `Tier2OsSandbox`.
* **Switching Costs:** Migration upgrades `Draft` cron (`ADR-0044`), `srx-bots.db` v2 records, and `bin-locks.toml` `v1` in place. All `v0.1.0` configuration files stay compatible.

### Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | RPN | Detection and Fail-Closed Action |
| :--- | :--- | :--- | :--- | :--- |
| Concurrent refresh corrupts `RFC 9700` token | `4` | `2` | `8` | Canonical `0700` `lock_dir`; split `LOCK_WAIT_TIMEOUT = 5 s` (`EX_TEMPFAIL` `75`) and `HTTP_GRANT_TIMEOUT = 8 s`; atomic record + `ReauthRequired`. |
| Crash between reserve and settle | `4` | `2` | `8` | `spend_reservations` holds conservative reservation until operator reconciliation. |
| Repository `HEAD` or dirty tree drifts | `4` | `3` | `12` | Check clean worktree + `repo_head_oid` when `allow_head_drift == 0`; clamp drift to `ReadOnly`. |
| Witness unreachable for `FF-037` install | `3` | `3` | `9` | Fail closed with `WitnessAgeHold`; use explicit `--bypass-age-gate` or `--from-dir` only. |
| `srx-bots.db` v2 -> v3 interrupted | `4` | `1` | `4` | Create `0600` `.pre-v3.bak` via `rusqlite::backup::Backup` (replacing raw copy `create_pre_v2_backup`) inside one transaction. |
| Malformed `RFC 9728` metadata DoS | `3` | `2` | `6` | Limit JSON to `64 KiB`, depth `16`, and reject duplicate keys via `parse_json_no_duplicate_keys`. |
| `bin-locks.toml` wrapper-only bypass | `4` | `2` | `8` | Pin `0500` Merkle tree (`bundle_merkle_blake3`) in `v2` lockfile with `nlink == 1` check. |

### Go-to-Market (GTM) Strategy

* **Stage 1 (`v0.2.0-alpha`):** Release behind `EXT_CAP_EDGE_INGRESS_V1` with `enabled_by_opt_in = false` for `FF-037` and `Draft`-only default cron.
* **Stage 2 (`v0.2.0-beta`):** Publish reproducible security benchmarks. Compare `srx-proxy` OAuth custody, `BlindMailbox` webhooks, and `7 d` CLI age-gates against direct daemon setups.
* **Stage 3 (`v0.2.0` GA):** Publish verified `ScheduledGrantV1` templates and signed `ManagedCliCatalog` entries through `Sharbh Hub` sparse index ([ADR-0014](../adr/0014-platforms.md)).

---

## Alternatives Considered

### Alternative A: Separate `edge-bots.db` SQLite File

* **Pros:** Matches the placeholder name in [multica.md](./multica.md).
* **Cons:** Duplicates WAL locks, backup recovery, and `0600` profile isolation from `srx-bots.db`.
* **Reason for Rejection:** Extend `srx-bots.db` from `v2` to `v3` inside `L4` `srx-bots`.

### Alternative B: Relax `inv-3e` Directly for `local_automations`

* **Pros:** Needs fewer `Cedar` actions and policy rules.
* **Cons:** Creates a privilege-escalation path where stale or tainted plan edits trigger execution.
* **Reason for Rejection:** Keep both `inv-3e` rules unchanged on `DispatchPlanTask`. Isolate unattended runs under `ExecuteScheduledAutomation` and `ScheduledGrantV1`.

### Alternative C: Terminate OAuth 2.1 TLS Inside `srx-mcp` or `srxd`

* **Pros:** Removes one local loopback hop.
* **Cons:** Violates `ADR-0006` and `ADR-0035` compile walls (`srxd` zero-TLS, `srx-mcp` zero TLS deps).
* **Reason for Rejection:** Keep all TLS, `PKCE S256` refresh, and token custody strictly inside `srx-proxy`.

### Alternative D: Re-Use Plugin `MAX_BUNDLE_FILES = 1_024` and `72 h` Clock for `FF-037`

* **Pros:** Reuses plugin constants without defining CLI-specific limits.
* **Cons:** Breaks real npm/PyPI CLI trees exceeding `1_024` files and cuts the live `7 d` cooldown (`providers.rs:13`) to `72 h`.
* **Reason for Rejection:** Keep one `7 d` clock passed into `WitnessAgeGateInput` and define CLI-specific `MAX_CLI_BUNDLE_FILES = 16_384` and `MAX_CLI_BUNDLE_BYTES = 512 MiB`.

---

## Non-Functional Requirements

* **Memory budgets:** `srxd < 50 MiB` idle RSS, `srx-pty < 15 MiB`, `srx-tui < 30 MiB`, `srx-ui <= 180 MiB` PSS.
* **Binary and web budgets:** `srx < 15 MiB` stripped binary (no `jiff` in `srx` CLI); `srx-web` keeps `0 B` browser storage and `<= 2.0 MiB` gzip.
* **Latency and size bounds:** `LOCK_WAIT_TIMEOUT = 5 s`, `HTTP_GRANT_TIMEOUT = 8 s`, `RFC 9728` metadata `<= 64 KiB`, `MAX_METADATA_CONNECTIONS = 4`, `MAX_DRAIN_ASSEMBLED_BYTES = 960 KiB`, `"srx_scheduled_grant_v1"` `<= 2048` bytes.
* **Compatibility:** Keep `ProtoVersion::CURRENT = { major: 1, minor: 1 }`, frozen `srx-audit.db` (`v1`), frozen 8-symbol `srx_mobile.h`, and `CapFlags` bits `0..=51` unchanged.

---

## Open Questions

* Should `v0.2.x` enable named IANA zones via OS zoneinfo in `srxd` plus an opt-in Windows `tzdb` pack?
* Which exact `27` external CLI targets follow the initial `4` `AcpCliKind` entries inside `managed-cli-catalog.toml`?
* When does `LoopbackHttpServer` gain an opt-in SSE stream for inbound MCP reverse-RPCs?

---

## Detailed Implementation Plan

### Phase 0: Proposed ADR and Normative Specifications

1. Add proposed `adr/0046-ingress.md` (after `ADR-0045`) and update `adr/README.md`.
2. Update [specs/kernel.md](../specs/kernel.md), [specs/proto.md](../specs/proto.md), and [specs/sandbox.md](../specs/sandbox.md).
3. Update [updater.md](./updater.md) §4 downgrade replay journal to include `scheduled_grants` and `scheduled_grant_daily_spend`.

### Phase 1: Contracts, Policy, and Schema

4. **`crates/srx-proto`:** Add `EXT_CAP_EDGE_INGRESS_V1` (`"edge_ingress_v1"`) and `#![no_std]` `postcard` DTOs for `0x0148..=0x014D` (`0x0147` reserved).
5. **`crates/srx-kernel`:** Add canonical binary `ScheduledGrantV1`, signature verifier, `ScheduledGrantReceiptExtV1` (`<= 2048 B`), and `allow_resource_subscriptions` on `McpReverseRpcPolicy` in `mcp_wire.rs`.
6. **`crates/srx-policy`:** Add sidecar `ScheduledGrantPolicyContext`, actions `MintScheduledGrant`, `RevokeScheduledGrant`, `ExecuteScheduledAutomation`, `inv-sched-1..5`, `McpSampling`/`McpElicitation`, TUF root `v2` rotation (`cli_catalog`), and `verify_cli_catalog_bundle` in `hub.rs`.
7. **`crates/srx-store`:** Add `KERNEL_V22` (`96` tables) in `ddl.rs`, register `scheduled_grants` and `scheduled_grant_daily_spend` as `NonRewindable` in `partitions.rs`, table-swap `spend_reservations` for `'grant'`, and register `SCHEDULED_GRANT_EXT_JCS_KEY` in `audit_db.rs`.
8. **`crates/srx-bots`:** Migrate `srx-bots.db` `v2 -> v3` using `rusqlite::backup::Backup` (`bot_trigger_rules`, `bot_edge_endpoints`; retain `bot_profile_spend`), add `Ed25519` verifier profile, and update existing `find_sdlc_cursor_by_origin_trace` to return `MAX(hop_count)`.

### Phase 2: Runtime Integration

9. **`crates/srx-sandbox` (`srx-proxy`) and `crates/srx-sandbox-sys`:** Extend `oauth_refresh.rs` with `resource_uri`, canonical `0700` `lock_dir`, atomic single `RefreshRecord`, split timeouts (`EX_TEMPFAIL` `75`), and `<state_dir>/oauth-issuers.json`. Add `srx-proxy --hmac-verify-stdin` mode (constant-time verify, boolean exit only). Bump `BIN_LOCKS_SCHEMA_VERSION` (`1 -> 2`) for Merkle trees. Add Linux `fexecve` helper in `srx-sandbox-sys`.
10. **`crates/srx-mcp`:** Split `http.rs` auth order; add `GET /.well-known/oauth-protected-resource` (`MAX_METADATA_CONNECTIONS = 4`); add opt-in offline Ed25519 cap tokens; replace dummy `[0u8; 32]` Cedar in `inbound.rs`/`serve.rs`; pass `oauth_slot_ref` from `remote.rs`/`dial.rs` to `srx-proxy --oauth-refresh-stdin`.
11. **`crates/srx-agent`:** Wire `ManagedCliCatalog` (`4` `AcpCliKind` first) to `evaluate_cli_update` with `7 d` `WitnessAgeGateInput`, `PluginCrlState::Fresh`, dual-track advisories, script bans, and `0500` staging swaps.
12. **`crates/srxd`, `crates/srx-relay`, `crates/srx`:** Wire `0x0148..=0x014D` (`Lane::Serial`) in `srxd` and `rpc_lanes.rs`. Add capability-URL manifest routing and arrival attestation in `srx-relay`. Add `srx grant`, `srx bots endpoint`, and `srx cli-catalog` CLI commands.

### Phase 3: Tier 1 External Tests

13. **`crates/srx-sandbox/tests/oauth_edge.rs`:** Assert `RFC 8707` `resource=` sent on refresh, duplicate-key `RFC 9728` rejection, exact path `meta.resource` check, atomic record crash recovery, and `EX_TEMPFAIL` (`75`) on lock timeout.
14. **`crates/srx-mcp/tests/inbound_oauth.rs`:** Assert unauthenticated `GET /.well-known/oauth-protected-resource` returns `200`, `401`/`403` `WWW-Authenticate` codes, offline Ed25519 token checks, and `ResourcesSubscribe` denial.
15. **`crates/srx-bots/tests/edge_v3.rs`:** Assert `v2 -> v3` backup recovery, `Ed25519` domain/nonce rejection, `relay_arrival_utc_ns` skew checks over `14 d` sleep, `origin_trace_id` loop block, and `K-INV-12` scrub before `cas/*.enc` and DLQ writes.
16. **`crates/srx-store/tests/scheduled_grants_v22.rs`:** Assert `KERNEL_V22_TABLE_COUNT == 96`, `trg_scheduled_grants_monotonic` aborts, UTC daily cap enforcement, `spend_reservations` double-spend prevention, and `NonRewindable` persistence across `HolisticCheckpoint`.
17. **`crates/srx-policy/tests/scheduled_grant_policy.rs`:** Assert `inv-sched-1..5` (including `base-permit-safe-defaults` block), `inv-8` mint-only biometric check, frictionless revoke, `inv-3e` unchanged, and `AirgapLocal` cron allow.
18. **`crates/srx-agent/tests/managed_cli_catalog.rs`:** Assert single `7 d` witness clock, `PluginCrlState::Stale`/`UnboundLocal` denial, `bin-locks.toml` `v2` tree tampering rejection, and `0500` staging swap.

### Verification Plan

* Run `cargo check --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
* Run `cargo tree --no-default-features` and `--all-features` on `srxd`, `srx-kernel`, `srx-store`, `srx-proto`, and `srx-vcs`. Confirm zero remote SQL, HTTP, TLS, or NATS drivers. Run `cargo tree` on default `srx-mcp` and confirm zero TLS crates.
* Run `cargo deny --all-features check`, `cargo xtask gui wall`, `cargo xtask docs check --warnings`, and `cargo xtask design check --strict`.
* Confirm `srx-audit.db` stays at `user_version = 1` (`7` tables, `14` triggers), `srx-relay` links zero SQLite crates, and `srx-bots` links zero `srx-sandbox` crates.
* Verify `srxd < 50 MiB` idle RSS and `srx < 15 MiB` stripped binary before the `v0.2.0` release.

### Delivery Status

All four implementation phases landed on `main` inside the frozen `44`-crate Track A workspace:

* **Contracts and policy (`a5ff993bc`):** Added [ADR-0046](../adr/0046-ingress.md), `EXT_CAP_EDGE_INGRESS_V1`, `0x0148..=0x014F` DTOs, `ScheduledGrantV1`, and `Cedar` `inv-sched-1..5`.
* **Storage and webhooks (`4217d83e0`):** Added `KERNEL_V22` (`95` tables, `scheduled_grants`) and `srx-bots.db` v3 (`bot_edge_endpoints`, `bot_grant_consumption`, `Ed25519` webhook verifier).
* **MCP OAuth and catalog (`ff32a6452`):** Added `RFC 9728` and `RFC 8707` custody in `srx-mcp`, plus the 31-entry disabled `FF-037` `ManagedCliCatalog` in `srx-agent`.
* **Daemon and CLI (`474935811`):** Wired `0x0148..=0x014F` in `srxd` and added `srx grant`, `srx edge`, and `srx cli-catalog` CLI commands.
* **Converged hardening wave (`a61094a0f`, `9b1d38d7e`, `23d655536`, `805a2d552`):**
  * Aligned [ADR-0046](../adr/0046-ingress.md), `specs/proto.md`, and `specs/kernel.md` to `KERNEL_V23`, `srx-bots.db` v4, and opcodes `0x0148..=0x0151`.
  * Added `KERNEL_V23` (`96` tables, `scheduled_grant_daily_spend`, monotonic trigger, `spend_reservations` table-swap) plus `reserve_scheduled_grant`, `settle_scheduled_grant`, and `revoke_all_workspace_grants`.
  * Upgraded `srx-bots.db` to v4 (`bot_trigger_rules`, additive `bot_edge_endpoints` columns, pre-version backup, `Ed25519` anti-downgrade, and `MAX(hop_count)` loop guard).
  * Hardened `oauth-issuers.json` signatures, split refresh timeouts (`5 s` lock wait `EX_TEMPFAIL 75`, `8 s` HTTP grant), `srx-proxy --hmac-verify-stdin`, offline `srx.mcp.cap.v1\0` tokens, single `7 d` (`168 h`) witness age-gate, and `bin-locks.toml` v2 `bundle_merkle_blake3` pinning.
  * Moved `0x0148..=0x0151` to `Lane::Serial` in `srxd`, added zero-SQLite `edge-ingress.json` capability URLs and `b"srx.relay.arrival.v1\0"` attestations in `srx-relay`, added `revoke-all`, `verify`, and `install` CLI subcommands, and landed Tier 1 external tests (`oauth_edge`, `edge_ingress_cap`, `oauth_ingress`, `ingress_rpc`, `kernel_v23`).
* **Gateway mailbox, custody, and TUF verification waves (`6829e22ea`, `4b492075a`, `bcb086300`, `8f9c868f0`):**
  * Reconciled [ADR-0046](../adr/0046-ingress.md), [updater.md](./updater.md), and [sandbox.md](../specs/sandbox.md) with live `KERNEL_V23` and `srx-bots.db` v4 behavior.
  * Wired live gateway edge webhooks and real `Cedar` policy evaluation inside `srx-mcp`.
  * Added OAuth refresh slot custody in `srx-mcp` and pinned `fexecve` execution helpers in `srx-sandbox-sys`.
  * Enqueued accepted gateway webhooks into `BlindMailbox` with signed arrival attestations, and added `srx-bots` drain verification.
  * Added `--trusted-relay-pubkey-hex` to `srx-bots webhook drain`, added `verify_managed_cli_tuf_bundle` in `srx-agent`, and expanded Tier 1 E2E coverage.
* **Final parity and verification waves (`de4b52510`, `ddae24a97`, `6a28a932d`):**
  * Restored timestamp and delivery headers for all nine webhook providers in `srx-relay`.
  * Verified all nine providers end-to-end with Ed25519 arrival attestations in `srx-bots`.
  * Added Unix `O_NOFOLLOW` identity checks to `spawn_piped_pinned` in `srx-sandbox`.
  * Added deterministic `O_NOFOLLOW` BLAKE3 Merkle checks to `srx cli-catalog install --from-dir`.
  * Enforced the `2-of-3` Release Root CVE advisory gate in `srx-agent` and strict Ed25519 trigger rule verification in `srx-bots`.
  * Sent RFC 8707 `resource` indicators on OAuth refresh, zeroized HMAC stack buffers in `srx-proxy`, and enforced exact RFC 9728 resource paths.

Named IANA timezone activation stays gated on the `v0.2.0` `jiff` binary-size audit.

---

## Additional Resources

* [OAuth 2.1 Authorization Framework Draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-12)
* [RFC 9728 — OAuth 2.0 Protected Resource Metadata](https://datatracker.ietf.org/doc/rfc9728/)
* [RFC 8707 — Resource Indicators for OAuth 2.0](https://datatracker.ietf.org/doc/rfc8707/)
* [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://datatracker.ietf.org/doc/rfc9700/)

---

## Future Improvements

* **Optional IdP JWKS Sync (`v0.3.0+`):** Add background `srx-proxy --oauth-jwks-sync` snapshot updates for external IdPs outside `AirgapLocal`.
* **Named IANA Timezone Support (`v0.2.x`):** Audit OS zoneinfo loading inside `srxd` plus an opt-in Windows `tzdb` pack with explicit DST gap/overlap policy.
* **Remaining `27` Declarative CLI Catalog Entries:** Expand `managed-cli-catalog.toml` from `4` `AcpCliKind` entries to `31` signed `Interop` entries.
* **Loopback SSE Reverse-RPC Transport:** Add bounded server-initiated SSE streams on `LoopbackHttpServer` once external clients require HTTP reverse-RPCs.

---

## Research Evidence Base

| Paper | Authors / Year / Title | Relation | Domain | Application in This RFC |
| :--- | :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | Cutler et al. (2024) — *Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization* | `adopt` | [security](../research/security.md) | Supports strict `Cedar` schema checks for `inv-3e`, `inv-sched-1..5`, and `McpSampling`. |
| [`10.1145/3796519`](https://doi.org/10.1145/3796519) | Hou et al. (2026) — *Model Context Protocol (MCP): Landscape, Security Threats, and Future Research Directions* | `threat` | [security](../research/security.md) | Catalogs MCP transport, OAuth token, and reverse-RPC attack paths. |
| [`10.3390/jcp6030084`](https://doi.org/10.3390/jcp6030084) | Huang et al. (2026) — *Model Context Protocol Threat Modeling and Analysis of Vulnerabilities* | `baseline` | [security](../research/security.md) | Models tool poisoning and prompt injection on inbound MCP payloads. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | Debenedetti et al. (2025) — *Defeating Prompt Injections by Design* | `adopt` | [security](../research/security.md) | Supports `CaMeL` isolation and `UntrustedExternal` webhook quarantine. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | Bouras et al. (2026) — *Authority Is Not a String: A Capability-Scoped Harness* | `adopt` | [security](../research/security.md) | Supports binary-signed `ScheduledGrantV1` tokens instead of string prompts. |
| [`2606.04425v2`](https://arxiv.org/abs/2606.04425v2) | Xie et al. (2026) — *What If Prompt Injection Never Left? Cross-Session Stored Prompt Injection* | `threat` | [security](../research/security.md) | Supports `K-INV-12` scrubs and taint persistence against stored injection. |
| [`2612.36688v1`](https://arxiv.org/abs/2612.36688v1) | Bouchekir et al. (2026) — *AGENTGUARD: Authenticated Delegation and Just-in-Time Policy Synthesis* | `baseline` | [security](../research/security.md) | Supports authenticated delegation and bounded grant verification. |

*Drafted and refined with EGM*
