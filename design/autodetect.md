# Zero-Config Host Auto-Discovery

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Date:** `2026-12-31`
* **Status:** Implemented
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Review Report](./critique.md) | [Settings Matrix](./settings.md) | [Quota Design](./quota.md) | [ADR-0030](../adr/0030-quota.md) | [Auth Spec](../features/auth.md) | [Defaults Spec](../features/defaults.md) | [Orca Dossier](../dossiers/orca/README.md) | [Protocol Spec](../specs/proto.md) | [Kernel Spec](../specs/kernel.md) | [Sandbox Spec](../specs/sandbox.md) | [Surfaces Spec](../specs/surfaces.md)

## Glossary and Process Topology

| Term | Meaning |
| :--- | :--- |
| `ADE` | Agentic Development Environment. |
| `ADC` / `STS` | Application Default Credentials (Google Cloud) and Security Token Service (AWS). |
| `BYO` / `ACP` | Bring-Your-Own external tool and Agent Client Protocol. |
| `ZDR` / `TrustRing` | Zero Data Retention and trust boundary (`Local`, `OrgZdr`, `Personal`, `Mesh`) per [ADR-0030](../adr/0030-quota.md). |
| `AirgapLocal` | Default egress tier that blocks outbound network traffic. |
| `OrgMdm` | Signed enterprise policy file (`ConfigLayer::OrgMdm = 4`) that clamps config limits. |
| `ReadOnlyKiosk` | Display-only TV or wallboard client blocked from mutations (`403` on relay, `DaemonError::Policy` on UDS). |
| `EUID` / `PII` | Effective user ID and personally identifiable information. |
| `N-4` | Older clients up to four minor versions behind `srxd`. |
| `srxd` | Control-plane daemon. Forbids `srx-llm`, `rustls`, and `iroh` to stay under `50 MiB` idle RSS. |
| `srx` | User CLI binary that shares the user's interactive shell environment. |
| `srx-proxy` | Host egress proxy that owns OS Keychain reads and injects secrets into upstream HTTP headers. |

## Overview

This document specifies zero-config offline host discovery for Sharbh (`v1` core: `6` core crates, `0` new Cargo dependencies, `2` additive opcodes).
Phase 5 extends read, rescan, and explain bindings across `srx-relay`, `srx-web`, `srx-mobile`, and native Apple (`SrxMobileKit`) and Android (`GatewayClient.kt`) companions.
Frozen 8-symbol `srx_mobile.h` stays at `SRX_MOBILE_ABI_VERSION = 1`.
Solo developers, multi-seat engineers, and security teams need active account detection and core host defaults without manual setup.
Clean-room concepts come from Orca ([dossiers/orca/README.md](../dossiers/orca/README.md)) without Electron, Node, or online startup probes.

Sharbh probes local sources offline with zero outbound packets and zero macOS Keychain prompts.
It never extracts OAuth tokens from third-party CLIs or browser cookies.
Shadow defaults stay strictly below `~/.config/srx/config.toml` (`UserGlobal`) and above `BuiltIn`.
Explicit user-override env vars (`NO_COLOR`, `EDITOR`, `VISUAL`, `XDG_*`) keep their higher precedence per [design/settings.md](./settings.md).

## The Problem

* `srx auth login` demands manual `--provider`, `--label`, and `--keyring-ref` flags before turn one.
* Window-manager launches of `srx-ui` on macOS and Linux receive stripped `PATH` values without Git identity or proxy awareness.
* Rival orchestrators run online `gh` or `glab auth status` calls or read third-party auth files directly, which breaks `AirgapLocal` and raises Keychain prompts.
* `LocalEndpointProbe` (`crates/srx-llm/src/probe.rs`) accepts bare `{"status":"ok"}` on `:8080/health` and empty `{"data":[]}` on ports `8000`, `1234`, and `30000`, with zero peer-UID checks.
* `LocalRpcClient::connect()` (`crates/srx-proto/src/ipc.rs`) sends `client_caps: 0`; callers must switch to `connect_with_ext_caps` (`origin/main`) to negotiate `EXT_CAP_HOST_DISCOVERY_V1`.

## Goals

* Complete Phase 0 sync probes in `< 1 ms` and overall cold start in `< 150 ms` with zero outbound packets.
* Trigger zero macOS Keychain prompts, write zero external files, add `0` Cargo dependencies, and keep `srx-kernel.db` at `user_version = 26`.
* Auto-activate same-UID loopback LLM servers under `TrustRing::Local` after hardened `/v1/models` checks and post-connect peer-UID verification.
* Keep raw host observations (`ObservedState`) separate from query-time policy verdicts (`PolicyVerdict`) inside an ephemeral in-memory `ShadowAccountInventory`.
* Seal shell-local API keys locally inside `srx auth activate` using 2-segment `keychain://srx/<provider>-<fp>`, then register via current `0x0094` and `0x032E`.
* Keep `ConfigLayer` (`0..=4`), `0x0012`, `0x006D`, `0x0094`, `WorkbenchLayoutV1`, `DoctorReport`, and 8-symbol `srx_mobile.h` unchanged.
* Gate `0x0381` and `0x0382` behind `EXT_CAP_HOST_DISCOVERY_V1` (`"host_discovery_v1"` over `EXT_TAG_CAP_EXT_V2`) on `Lane::Quota`, with `3` tighten-only `OrgMdm` clamps.

## Non-Goals

* Terminal themes, palettes, or fonts from Ghostty, Kitty, Alacritty, or Warp.
* Editor keymaps, tabs, or themes from VS Code, Zed, Sublime, or Neovim.
* Auto-import of third-party MCP servers, hooks, rules, or skills.
* Online startup auth probes (`gh auth status`, `glab auth status`) or AWS SSO internal cache JSON parsing.
* Extraction of third-party CLI OAuth tokens, browser cookies, or cross-app Keychain items.
* Changes to `srx-sandbox`, `srx-vcs`, `srx-store`, frozen 8-symbol `srx_mobile.h`, or `TrustRing::allows_auto_rotation` ([ADR-0030](../adr/0030-quota.md) amendment deferred).
* Eager boot-time LSP binary scans, `session-env` (`BrokerSecretRef::HostEnvVar`) custody, or outbound ACP client bridges.

## Open Questions

None. Decisions `D1` through `D6` align with [critique.md](./critique.md) and the Stage 8 minimal `v1` boundary.

## Critical User Journeys (CUJs)

### CUJ 1: Local LLM Activation and False-Positive Guard

* **Given:** Zero config files exist. Host A runs a same-UID Ollama or `llama-server`. Host B runs a web app on `:8080` that returns `{"status":"ok"}` or on `:8000` that returns `{"data":[]}`. Host C runs another UID's listener on `127.0.0.1:11434`.
* **When:** The user launches `srx` or `srx-ui`.
* **Then:** Host A finishes cold start in `< 150 ms` and activates under `TrustRing::Local`. Host B fails the hardened `/v1/models` check and stays inactive. Host C fails `listener_uid_for_addr` after TCP connect (before any HTTP GET) and records `RejectedUnowned`.

### CUJ 2: Shell-Local API Key Promotion Under `AirgapLocal`

* **Given:** The user shell exports `ANTHROPIC_API_KEY`, no local LLM runs, and Sharbh defaults to `AirgapLocal`. A `launchd` or `systemd` daemon runs without that shell export.
* **When:** The user launches `srx`, sees the turn-one recovery card, and runs `srx auth activate <fp> --ring personal`.
* **Then:** Startup makes zero outbound packets. `srx` compares local shell env names with `srxd` without any IPC upload. `srx auth activate` reads the key locally, seals it into OS Keychain at `keychain://srx/anthropic-<fp>`, and registers the opaque handle with `srxd` via `0x0094` and `0x032E`. If headless Linux lacks Secret Service, `srx` fails closed with an explicit error and zero plaintext fallback.

### CUJ 3: External CLI and IDE Presence Without Token Reads

* **Given:** The host has any of the 13 audited external CLI or IDE tools (`claude`, `codex`, `gemini`, `copilot`, `cursor`, `antigravity`, `opencode`, `grok`, `kimi`, `zcode`, `muse`, `gh`, `glab`) and local metadata files.
* **When:** Phase 0 finishes offline discovery.
* **Then:** Sharbh checks regular files with `O_NOFOLLOW | O_NONBLOCK` and `fstat().is_file()` without secret reads, `state.vscdb` reads, or Keychain prompts. `srx auth list` shows `BinaryOnly` or `SessionMetadataPresent` (never logged in) and honest `usage_source`. Invocations run through `ByoExecutionTier::ByoOAuthEscrow` (`srx wrap`).

### CUJ 4: Stripped GUI `PATH`, Git Identity, and Redacted Proxy Hints

* **Given:** macOS launches `srx-ui` from the Dock with minimal `PATH`, `~/.gitconfig`, and `HTTPS_PROXY=http://alice:hunter2@proxy.corp:8080`.
* **When:** `srxd` runs Phase 0 and Phase 1B.
* **Then:** Phase 0 merges Tier 0 static paths and Tier 0.5 shim directories (`mise`, `asdf`, `nix`, `volta`, `go`) in `< 1 ms`. If GUI `PATH` still matches the stripped predicate and the login shell is in the POSIX `/etc/shells` allowlist, Phase 1B runs non-interactive `$SHELL -l -c` (`<= 1500 ms`). The bounded INI reader parses Git and SSH identity without a `git` subprocess. The RFC 3986 authority parser strips `alice:hunter2@` and sets `credentials_stripped = true`. Any key in `~/.config/srx/config.toml` overrides `HostDetected`.

### CUJ 5: `OrgMdm` Clamp and Local Kiosk Protection

* **Given:** Signed `OrgMdm` sets `[host_discovery].allow_account_probes = false`. A TV kiosk client sends `0x0381` with `force_refresh: true` and `surface_kind: "tv_kiosk"`.
* **When:** The user runs `srx doctor --json`, and the kiosk client calls `0x0381`.
* **Then:** `srx doctor --json` reports suppressed probes with `PolicyVerdict::BlockedByMdm`. `srxd` rejects `force_refresh: true` from `tv_kiosk` with `DaemonError::Policy`. Remote `srx-relay` denies `ReadOnlyKiosk` with `403` on discovery routes and drops `host_discovery.updated` SSE v2 frames. `srx-web` strips `host_discovery` in `DaemonSnapshot::for_kiosk()`, and mobile companions deny discovery sync in `TvKiosk` mode.

## Technical Plan (Architecture)

```mermaid
flowchart LR
    Boot["Cold Start (srxd)"] --> Mdm["OrgMdm 3-Knob Clamp"]
    Mdm --> P0["Phase 0 Sync (under 1 ms)"]
    Mdm --> P1A["Phase 1A Async (up to 100 ms)"]
    Mdm --> P1B["Phase 1B Async (up to 1500 ms)"]
    P0 -->|"Tier 0 + 0.5 PATH, INI Git, env names, CLI stat, RFC 3986 proxy"| Snap["Arc RwLock HostDiscoverySnapshot"]
    P1A -->|"TCP connect, UID check, /v1/models"| Snap
    P1B -->|"POSIX shell PATH only"| Snap
    Snap -->|"0x0381 (force_refresh)"| Status["CMD_HOST_DISCOVERY_STATUS"]
    Snap -->|"0x0382"| Explain["CMD_CONFIG_EXPLAIN"]
    Snap -->|"DaemonEventFrame"| UI["srx / srx-tui / srx-ui"]
    Snap -->|"Relay HTTP / SSE v2"| Remote["srx-relay / srx-web / srx-mobile"]
    Remote -->|"Swift / Kotlin"| Native["app/apple and app/android"]
    UI -->|"Local Keychain seal + 0x0094 / 0x032E"| Auth["llm_accounts (v26)"]
```

### 1. Minimal `v1` Crate Boundaries (Zero New Cargo Dependencies)

| Crate | `v1` Responsibility | Boundary |
| :--- | :--- | :--- |
| `srx-proto` | `EXT_CAP_HOST_DISCOVERY_V1 = "host_discovery_v1"`, `0x0381`, `0x0382`, `#![no_std]` DTOs, reuse `LocalRpcClient::connect_with_ext_caps` and `has_ext_cap()`. | Keep `CapFlags` bits `52..=63` free, `ConfigLayer` (`0..=4`), `0x0012`, `0x006D`, `0x0094`, and `srx_mobile.h` frozen. |
| `srx-sandbox-sys` | Add `listener_uid_for_addr(addr: SocketAddr) -> PortOwnerVerdict` in `memory.rs`. | Stay a zero-workspace-dep leaf crate (`unsafe_code = "deny"` only where needed). |
| `srx-kernel` | Canonical provider env table (with default `BillingClass`), 3-knob `[host_discovery]` clamps in `config.rs`, `HostProbeEnv`, bounded INI Git reader, RFC 3986 proxy stripper, Tier 0/0.5/1 `PATH` builder, `ShadowAccountInventory`. | Zero `gix-config` dep; zero SQLite migration (`user_version = 26`). |
| `srx-llm` | Harden `probe.rs` across all `DEFAULT_PROBE_PORTS` (`11434`, `8080`, `1234`, `8000`, `30000`, `12434`, `10002`). | No new `srx-sandbox-sys` edge. |
| `srxd` | Phase 0/1A/1B engine, post-connect UID check, `std::sync::RwLock<Arc<HostDiscoverySnapshot>>`, `Lane::Quota`, parity test vs `is_blocked_env_key`. | Zero `srx-llm`, `rustls`, or `iroh` linkage. |
| `srx`, `srx-tui`, `srx-ui` | Reuse `srx-kernel` env table in `scan.rs`, local Keychain seal (`keychain://srx/<provider>-<fp>`) + `0x0094`/`0x032E`, compose diagnostics in `main.rs`/`diag.rs`, two-section views. | No edits to `srx-sandbox`, `srx-vcs`, or `srx-store`. |
| `srx-relay`, `srx-web`, `srx-mobile`, `app/apple`, `app/android` | Gateway routes (`/api/v1/host-discovery/*`, `/api/v1/config/explain`), zero-JS SSR card, tail postcard tags (`39`, `40`, `29`, `30`, `14`), and native Swift/Kotlin clients with kiosk guards. | Zero new Cargo deps; frozen 8-symbol `srx_mobile.h` (`SRX_MOBILE_ABI_VERSION = 1`). |

### 2. Wire Contract (`0x0381..=0x0382`, `serde_json`, `Lane::Quota`)

* **Capability token:** Add `pub const EXT_CAP_HOST_DISCOVERY_V1: &str = "host_discovery_v1";` in `crates/srx-proto/src/version.rs` for `EXT_TAG_CAP_EXT_V2` (`0x0009`). Keep `CapFlags` bits `52..=63` free per `ADR-0040`.
* **Opcodes:** Define `pub const CMD_HOST_DISCOVERY_STATUS: u16 = 0x0381;` and `pub const CMD_CONFIG_EXPLAIN: u16 = 0x0382;` in `crates/srx-proto/src/discovery.rs` (avoiding `0x0360..=0x0362` `CMD_PROTOCOL_SURFACE_*` inside `ACP_RANGE` `0x0355..=0x036F`, `0x0370..=0x037F` DAP, and `0x0380` `CMD_LLM_SPEND`). Re-export in `crates/srx-proto/src/lib.rs` and mirror in `version.rs::rpc_kind`. Route both to `Lane::Quota` (4 permits, never `Lane::Serial`).
* **Codec and event frame:** Use `serde_json` matching `0x00D0..=0x00D4`. On Phase 1A or Phase 1B completion, call `DaemonRuntime::publish_daemon_event("host_discovery.updated", payload_json)` with `{ "discovery_epoch": u64, "probe_stage": "LocalReady" | "FullReady" }`.
* **Core `#![no_std]` (`alloc`) types in `crates/srx-proto/src/discovery.rs` (`#[serde(deny_unknown_fields)]`):**
  * `EffectiveConfigSource` (`#[repr(u8)]`): `BuiltIn = 0`, `HostDetected = 1`, `UserGlobal = 2`, `TrustedRepoHead = 3`, `Cli = 4`, `OrgMdm = 5` (used only in `0x0382`, separate from frozen `ConfigLayer` `0..=4`).
  * `ProbeStage`: `Pending`, `LocalReady`, `FullReady`, `Degraded`.
  * `ObservedState`: `ActiveLocal`, `DetectedUnconfirmed`, `Promoted`, `BinaryOnly`, `SessionMetadataPresent`, `RejectedUnowned`.
  * `PolicyVerdict`: `Allowed`, `BlockedByAirgap`, `BlockedByMdm`, `NeedsConfirmation`.
  * `PathHydrationMode`: `StaticOnly`, `LoginShell`, `TimedOut`, `SkippedNonPosix`, `DisabledByMdm`.
  * `HostDiscoveryStatusReq`: `{ force_refresh: bool, wait_budget_ms: Option<u16>, surface_kind: Option<String> }` (`wait_budget_ms` clamped to `<= 150`; `force_refresh: true` from `tv` or `tv_kiosk` returns `DaemonError::Policy`).
  * `HostDiscoveryStatusResp`: `{ discovery_epoch: u64, probe_stage: ProbeStage, debounced: bool, retry_after_ms: u32, defaults: HostDetectedDefaultsDto, accounts: Vec<ShadowAccountDto>, diagnostics: HostDiscoveryDiagnostics }` (caps: `<= 64` accounts, `<= 128` path entries, `<= 16` proxy hints).
  * `ShadowAccountDto`: `{ account_fp: String, provider: String, handle_label: String, default_billing_class: String, trust_ring_hint: String, observed: ObservedState, verdict: PolicyVerdict, source_kind: String, usage_source: String }` (string tags match `0x032C..=0x032F`, avoiding any `srx-llm` dependency in `srx-proto`; `usage_source` is `"official_header"`, `"local_ledger"`, or `"none"`).
  * `HostDetectedDefaultsDto`: `{ path_entries: Vec<String>, git_user_name: Option<String>, git_user_email: Option<String>, git_signing_key: Option<String>, gpg_format: Option<String>, ssh_pub_keys: Vec<String>, proxy_hints: Vec<ProxyHintDto> }`.
  * `ProxyHintDto`: `{ env_key: String, redacted_url: String, credentials_stripped: bool, verdict: PolicyVerdict }`.
  * `HostDiscoveryDiagnostics`: `{ discovery_epoch: u64, phase0_ms: u32, phase1a_ms: u32, phase1b_ms: u32, path_hydration_mode: PathHydrationMode, local_engines_accepted: u16, local_engines_rejected_unowned_uid: u16, symlink_skips: u16, mdm_suppressed_probes: u16, counts_by_state: BTreeMap<String, u16> }`.
  * `ConfigExplainReq`: `{ keys: Vec<String> }` (`<= 64` keys); `ConfigExplainResp`: `{ entries: Vec<ConfigExplainEntry> }` where each entry holds `{ key: String, value_redacted: String, source: EffectiveConfigSource }`.

### 3. Three-Stage Offline Probe Pipeline and Safety Bounds

Store state in `std::sync::RwLock<Arc<HostDiscoverySnapshot>>`.
Build each new snapshot outside the lock and swap the `Arc` pointer inside a short critical section (zero `await_holding_lock`).
Inject host reads through `HostProbeEnv` (`env_var_present`, `stat_metadata`, `read_bounded_file`, `listener_uid_for_addr`, `tcp_probe`, `current_euid`) for hermetic empty-`HOME` tests.

**File-Safety Invariant:** Open every file with `O_NOFOLLOW | O_NONBLOCK` and verify `fstat().is_file()` on Unix (or `FILE_FLAG_OPEN_REPARSE_POINT` on Windows).
Walk parent directories with `symlink_metadata` before read.
Apply hard caps: `MAX_PROBE_FILE_BYTES = 64 KiB`, `MAX_INCLUDE_DEPTH = 2`, `MAX_DIR_ENTRIES = 128`, `MAX_SHELL_STDOUT_BYTES = 64 KiB`.
Reuse `srx-sys::libexec` (`is_safe_path_executable`, `is_safe_path_dir`) and `srx-sys::fs` (`ConfinedDir`, `NativeFs::open_read_nofollow_under`).

* **Phase 0 (synchronous, `< 1 ms`, zero subprocesses):**
  1. Load signed `OrgMdm` `[host_discovery]` clamps (`crates/srx-kernel/src/config.rs`).
  2. Build Tier 0 static `PATH` (`/etc/paths`, `/etc/paths.d/*`, `/opt/homebrew/bin`, `/usr/local/bin`, `~/.cargo/bin`, `~/.local/bin`, Windows User `PATH`).
  3. Build Tier 0.5 shim directories (`~/.local/share/mise/shims`, `~/.asdf/shims`, `~/.nix-profile/bin`, `/nix/var/nix/profiles/default/bin`, `~/.volta/bin`, `~/.pyenv/shims`, `~/.rbenv/shims`, `~/go/bin`).
  4. Check canonical provider env var names for presence only (never copy secret values into `HostDiscoverySnapshot`).
  5. Parse `~/.gitconfig` and `$XDG_CONFIG_HOME/git/config` with a bounded pure-Rust INI reader (`user.name`, `user.email`, `user.signingkey`, `gpg.format`, `include.path` depth `<= 2`). Ignore `core.fsmonitor` and `credential.helper`.
  6. Check `~/.ssh/*.pub` presence and key paths without secret reads.
  7. Check the 13 external CLI and IDE binaries (`claude`, `codex`, `gemini`, `copilot`, `cursor`, `antigravity`, `opencode`, `grok`, `kimi`, `zcode`, `muse`, `gh`, `glab`) and cloud/CLI metadata paths (table below) with `O_NOFOLLOW | O_NONBLOCK` and `fstat().is_file()`.
  8. Read `AMBIENT_EGRESS_KEYS` proxy vars (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, and lowercase variants per `crates/srx/src/airgap.rs`).
     Strip `userinfo@` via RFC 3986 authority parse (record `credentials_stripped: bool`, run `LinearSecretMatcher` as defense-in-depth).
     Append `localhost,127.0.0.1,::1` to the hint `NO_PROXY` list.
     Keep proxy hints read-only; actual proxy dialing stays under `[sandbox.network]`.
* **Phase 1A (asynchronous, `<= 100 ms` budget, zero outbound packets):**
  1. Connect to loopback ports (`11434`, `8080`, `1234`, `8000`, `30000`, `12434`, `10002`) on `127.0.0.1` and `[::1]`.
  2. Immediately after TCP connect succeeds and **before any HTTP GET**, call `srx_sandbox_sys::listener_uid_for_addr(addr) -> PortOwnerVerdict`.
     On macOS, match exact `(ip, port)` and compare `PROC_PIDTBSDINFO.pbi_uid` against `current_euid()`.
     On Linux, match exact `(ip, port)` in `/proc/net/tcp` and `/proc/net/tcp6` (`LISTEN` `0A`) and read column 7 `uid`.
     On other OSes or `EPERM`, return `Unknown`.
  3. On `OtherUid`, close the socket immediately with zero bytes sent and record `RejectedUnowned`.
     On `SameUid`, send hardened HTTP GET (`/api/tags` on `11434` filtering `:cloud`/`remote_host`; on `8080` accept `/health` only if `slots_idle` or `slots_processing` is a JSON integer, else fall through to `/v1/models`; on all OpenAI-compatible ports require non-empty `data` array with non-empty string `id` and `object == "model"`).
     On `Unknown`, skip auto-activation and record `DetectedUnconfirmed`.
  4. Re-verify listener UID on each new loopback TCP connection before prompt send to close port-reuse TOCTOU.
  5. Publish `discovery_epoch += 1` with `ProbeStage::LocalReady` and emit `host_discovery.updated`.
* **Phase 1B (asynchronous, `<= 1500 ms` budget, stripped GUI only):**
  1. Trigger only when `PATH` has `<= 3` directories or lacks both `/opt/homebrew/bin` and `/usr/local/bin`, AND `$SHELL` exists in `/etc/shells` and matches the POSIX allowlist (`sh`, `bash`, `zsh`, `dash`, `ksh`), AND `OrgMdm` sets `enabled = true`.
  2. Non-POSIX shells (`fish`, `nu`, `tcsh`) record `PathHydrationMode::SkippedNonPosix` and keep Tier 0 plus Tier 0.5.
  3. Run non-interactive `$SHELL -l -c 'printenv PATH'` (never `-i`) with `Stdio::null()`, `TERM=dumb`, scrubbed loader env vars (`BASH_ENV`, `ENV`, `LD_*`, `DYLD_*`), `64 KiB` stdout cap, and `terminate_process_group` on the `1500 ms` timeout.
  4. Publish `discovery_epoch += 1` with `ProbeStage::FullReady` only if valid directory entries changed.
* **On-demand refresh:** Run zero background poll loops. Trigger single-flight coalesced refresh (`>= 2 s` debounce) on `0x0381` with `force_refresh: true` (non-blocking response returning `debounced` and `retry_after_ms`) or automatically on `NoActiveEngine` and `ECONNREFUSED`.

### 4. Metadata Path Table, `handle_label` Rules, and Custody

| Target | Class | Metadata Path Checked (`O_NOFOLLOW \| O_NONBLOCK`) | `handle_label` Scheme | Observed State |
| :--- | :--- | :--- | :--- | :--- |
| API env var | Env | Var name only (canonical table in `srx-kernel`, includes `DEEPSEEK_API_KEY`, `MINIMAX_API_KEY`, `KIMI_API_KEY`, `MOONSHOT_API_KEY`; matches `srx-sandbox-sys::BLOCKED_EXACT` subset of `88` keys) | `host-env:<VAR>` | `DetectedUnconfirmed` |
| Loopback LLM | Local | `127.0.0.1` / `[::1]` on `11434`, `8080`, `1234`, `8000`, `30000`, `12434`, `10002` | `host-local:<engine>:<port>` | `ActiveLocal` / `RejectedUnowned` / `DetectedUnconfirmed` |
| AWS profile | Cloud | `~/.aws/config`, `~/.aws/credentials` (reused from `HOME_CREDENTIAL_FILES`) | `host-adc:aws-<profile>` | `DetectedUnconfirmed` |
| GCP ADC | Cloud | `~/.config/gcloud/application_default_credentials.json` | `host-adc:gcp-default` | `DetectedUnconfirmed` |
| `claude` CLI | CLI | `~/.claude.json` or `~/.claude/` | `host-cli:claude` | `BinaryOnly` / `SessionMetadataPresent` |
| `codex` CLI | CLI | `~/.codex/auth.json` or `~/.codex/config.toml` | `host-cli:codex` | `BinaryOnly` / `SessionMetadataPresent` |
| `gemini` CLI | CLI | `~/.gemini/oauth_creds.json` or `~/.gemini/settings.json` | `host-cli:gemini` | `BinaryOnly` / `SessionMetadataPresent` |
| `copilot` CLI | CLI | `~/.copilot/config.json`, `$XDG_CONFIG_HOME/copilot/config.json`, or `~/Library/Caches/copilot/copilot-user-cache.json` | `host-cli:copilot` | `BinaryOnly` / `SessionMetadataPresent` |
| `cursor` IDE/CLI | CLI | `~/.cursor/auth.json`, `~/.cursor/cli-config.json`, or `~/Library/Application Support/Cursor/User/globalStorage/state.vscdb` (presence `stat` only) | `host-cli:cursor` | `BinaryOnly` / `SessionMetadataPresent` |
| `antigravity` CLI | CLI | `agy` binary and `~/.gemini/` config presence (never spawn `agy -p /usage`) | `host-cli:antigravity` | `BinaryOnly` / `SessionMetadataPresent` |
| `opencode` CLI | CLI | `$XDG_DATA_HOME/opencode/auth.json`, `~/.local/share/opencode/auth.json`, `~/Library/Application Support/opencode/auth.json`, or `opencode.db` | `host-cli:opencode` | `BinaryOnly` / `SessionMetadataPresent` |
| `grok` CLI | CLI | `~/.grok/auth.json` | `host-cli:grok` | `BinaryOnly` / `SessionMetadataPresent` |
| `kimi` CLI | CLI | `~/.kimi/config.toml` or `~/.kimi/credentials/` | `host-cli:kimi` | `BinaryOnly` / `SessionMetadataPresent` |
| `zcode` CLI | CLI | `~/.zcode/cli/config.json` | `host-cli:zcode` | `BinaryOnly` / `SessionMetadataPresent` |
| `muse` CLI | CLI | `~/.muse/` or `.muse-version` | `host-cli:muse` | `BinaryOnly` / `SessionMetadataPresent` |
| `gh` CLI | CLI | `~/.config/gh/hosts.yml` | `host-cli:gh` | `BinaryOnly` / `SessionMetadataPresent` |
| `glab` CLI | CLI | `~/.config/glab-cli/config.yml` | `host-cli:glab` | `BinaryOnly` / `SessionMetadataPresent` |

* **Collision-free IDs:** Derive `account_fp` via `srx-proto::llm::canonical_account_id(provider, handle_label)` so multi-var providers (`HF_TOKEN`, `HUGGINGFACE_HUB_TOKEN`, `HUGGING_FACE_HUB_TOKEN`) and user `"default"` accounts never collide.
* **Local promotion custody (`srx auth activate`):**
  1. User runs `srx auth activate <fp> --ring <local|org_zdr|personal> [--billing <class>]` (default `BillingClass` comes from the canonical provider table, typically `ByokDirect`).
  2. `srx` reads the env var locally inside the user shell (never sends raw secret bytes over IPC).
  3. `srx` seals the secret into OS Keychain under 2-segment `keychain://srx/<provider>-<fp>` (matching `crates/srx-sandbox/src/broker.rs`).
     If headless Linux lacks Secret Service, `srx` exits with a clear error and never writes plaintext to disk.
  4. `srx` registers the opaque handle with `srxd` through current `CMD_AUTH_PROVIDER` (`0x0094`) and assigns the `TrustRing` through `CMD_POOL_ACTION` (`0x032E`).
* **External CLI routing:** Route external CLIs through `ByoExecutionTier::ByoOAuthEscrow` (`srx wrap`).
* **Separated policy verdict:** Compute `PolicyVerdict` (`Allowed`, `BlockedByAirgap`, `BlockedByMdm`, `NeedsConfirmation`) at query time against live `EgressTier` and `OrgMdm` so toggling `EgressTier` never serves stale snapshot states.

### 4a. Orca Usage Parity and ToS Boundary

Clean-room review of Orca (`./orca/src/main/rate-limits/providers/` and `./orca/src/main/usage/`) maps into three strict tiers under [ADR-0030](../adr/0030-quota.md):

* **Adopted in `v1`:** Offline `stat`-only presence across all 13 external CLI and IDE footprints, canonical API env vars (including `DEEPSEEK_API_KEY`, `MINIMAX_API_KEY`, `KIMI_API_KEY`, and `MOONSHOT_API_KEY`), cloud ADC/STS metadata, same-UID loopback LLMs, and live quota from official `2xx`/`429` headers plus the local token ledger (`usage_source`).
* **Implemented (`v1.1` opt-in):** Read-only incremental byte-offset scan of local session JSONL files (`~/.claude/projects`, `~/.codex/sessions`) produces `Estimated` offline usage rollups (`EXT_CAP_HOST_USAGE_ROLLUP_V1`, `0x0383`).
  The default setting is `[host_discovery].allow_session_usage_scan = false`.
  It reads zero tokens and sends zero network traffic.
  CLI, TUI (`/auth`), Desktop (`Providers`), Web (`/workspace`), and Apple and Android (`QuotaScreen`) render rollups with kiosk guards and keep `srx_mobile.h` unchanged.
  `srx-relay` serves `/api/v1/host-discovery/usage` and `/api/v1/host-discovery/usage/rescan`; `srx-web` serves `/api/v1/daemon/host-discovery/usage` and Operator-only `/api/v1/daemon/host-discovery/usage/rescan`.
* **Implemented (`v1.2` opt-in):** Bounded `2 MiB` whole-JSON adapters read Gemini CLI (`~/.gemini/tmp/*/chats/session-*.json`, `gemini_json`) and OpenCode (`storage/message/*.json`, `opencode_json`) offline.
  `srxd` publishes `HOST_USAGE_ROLLUP_EVENT_TOPIC` (`"host_usage_rollup.updated"`) when `rollup_epoch` advances, and `srx-relay` drops it on `ReadOnlyKiosk` SSE v2 streams.
  `srx auth usage [--rescan] [--models] [--json]` prints rollups, and `srx doctor --json` adds `"host_usage_rollup"` diagnostics with `DoctorReport` and `srx_mobile.h` unchanged.
* **Rejected (`ADR-0030` hard wall):** Private consumer rate-limit endpoint polling, `state.vscdb` or Keychain OAuth extraction, browser cookie scraping, and startup CLI probes (`agy -p /usage`, `gh auth status`).

### 5. `OrgMdm` 4-Knob Clamp and Surface Integration

```toml
[host_discovery]
enabled = true
allow_account_probes = true
allow_local_llm_probe = true
allow_session_usage_scan = false
```

* Flatten keys in `crates/srx-kernel/src/config.rs` as `"host_discovery.enabled"`, `"host_discovery.allow_account_probes"`, `"host_discovery.allow_local_llm_probe"`, and `"host_discovery.allow_session_usage_scan"`.
  Repository `.srx/config.toml` may only tighten; any attempt to relax fails closed with `ConfigWeakenDenied`.
* **Precedence split vs. [design/settings.md](./settings.md):** Explicit user-override env vars (`NO_COLOR`, `EDITOR`, `VISUAL`, `TERM`, `XDG_*`, `SSH_CONNECTION`) stay above `UserGlobal`. Ambient shadow defaults (`HostDetected`) sit strictly below `UserGlobal` and above `BuiltIn`.
* **Two-section view:** `srx config show`, `srx auth list`, `srx-tui` (`/auth`, `/config`), `srx-ui` (`OpenCodeSettingsPage::Providers`), `srx-web` (`/workspace`), and native Apple and Android companions render:
  1. **Shadow Defaults (`HostDetected`)** — `PATH`, Git and SSH identity, and redacted proxy hints.
  2. **Detected Accounts (Live Inventory)** — loopback engines, env key names, cloud profiles, and external CLIs with `ObservedState` and `PolicyVerdict`.
* **Shell-delta hint:** `srx` compares local shell env var names with `srxd`'s snapshot locally (zero IPC upload of env maps) and prints the exact `srx auth activate` command for any shell-only key.
* **Diagnostics:** Compose `host_discovery: Option<HostDiscoveryDiagnostics>` inside `crates/srx/src/main.rs` (`srx doctor --json`) without edits to `srx-sandbox::DoctorReport` or `DiagBundleV1` (`crates/srx/src/diag.rs`).

## Alternatives Considered

### Alternative A: Direct Third-Party OAuth or Keychain Token Extraction
* **Pros:** Shows live cloud quota without extra login commands.
* **Cons:** Violates provider Terms of Service, risks cookie theft, and triggers macOS Keychain prompts at startup.
* **Reason for Rejection:** Direct token extraction breaks [features/auth.md](../features/auth.md), [ADR-0030](../adr/0030-quota.md), and the zero-prompt startup invariant.

### Alternative B: Online Startup Auth Probes (`gh` or `glab auth status`)
* **Pros:** Confirms token validity before first use.
* **Cons:** Sends outbound packets on startup, stalls offline launches, and requires rate-limit breakers.
* **Reason for Rejection:** Online startup probes violate Sharbh's `AirgapLocal` default.

### Alternative C: Auto-Import External Terminal, Editor, and MCP Configs
* **Pros:** Mirrors fonts, themes, keymaps, and MCP servers automatically.
* **Cons:** Expands tool and network exposure and imports untrusted hooks.
* **Reason for Rejection:** Scope stays on core host defaults and accounts to preserve fail-closed behavior.

### Alternative D: Mutate `ConfigLayer` `0..=4` or Frozen `v1` RPCs
* **Pros:** Places `HostDetected` inside the existing `ConfigLayer` enum.
* **Cons:** Shifts break `N-4` clients; appending `5` flips derived `Ord` (`HostDetected > OrgMdm`); changing `0x0012` breaks `deny_unknown_fields`.
* **Reason for Rejection:** Frozen `ConfigLayer` (`0..=4`) and `EffectiveConfigSource` on `0x0382` protect `N-4` compatibility.

### Alternative E: Allocate `CapFlags` Bits `52..=63` or Reuse Opcodes `0x0350..=0x0380`
* **Pros:** Uses raw `CapFlags` bit positions or lower opcode slots.
* **Cons:** `ADR-0040` and `havo_wire.rs` reserve `CapFlags` bits `52..=63` free. Opcodes collide with `0x0350..=0x0353` chat worker RPCs, `0x0355..=0x036F` ACP/protocol-surface RPCs (`0x0360..=0x0362`), `0x0370..=0x037F` DAP, and `0x0380` `CMD_LLM_SPEND` on `origin/main` ([design/workbench.md](./workbench.md), [design/hardening.md](./hardening.md), [design/assurance.md](./assurance.md)).
* **Reason for Rejection:** `EXT_CAP_HOST_DISCOVERY_V1` over `EXT_TAG_CAP_EXT_V2` and opcodes `0x0381..=0x0382` stay collision-free on `origin/main`.

### Alternative F: `srxd`-Side Keychain Seal via `0x0362` and `session-env`
* **Pros:** Centralizes promotion inside one daemon RPC.
* **Cons:** `launchd` and `systemd` daemons miss shell-local env vars; 3-segment `keychain://srx/<provider>/<fp>` breaks `parse_broker_secret_ref`; `session-env` forces `srx-sandbox` broker changes.
* **Reason for Rejection:** Local `srx auth activate` seals `keychain://srx/<provider>-<fp>` directly and reuses `0x0094` and `0x032E`, with zero `srx-sandbox` edits.

### Alternative G: Add `gix-config` to `srx-kernel` or Link `srx-llm` Into `srxd`
* **Pros:** Reuses full upstream parsers and `LocalEndpointProbe`.
* **Cons:** Violates `srxd`'s zero-LLM boundary, breaks `srx-sandbox-sys` leaf isolation, and pulls `gix` and `zlib-rs` into `srx-kernel`.
* **Reason for Rejection:** A bounded pure-Rust INI reader and a small TCP probe inside `srxd::discovery` add zero Cargo dependencies.

### Alternative H: Unify `listener_uid_for_addr` Inside `srx-sys` or Pre-Filter Socket Tables
* **Pros:** Shares one crate for `srx-sys` helpers and avoids TCP dials on closed ports.
* **Cons:** `srx-sys` enforces `#![forbid(unsafe_code)]`, blocking Darwin `libproc` FFI; scanning `PROC_ALL_PIDS` on macOS costs more than `ECONNREFUSED`.
* **Reason for Rejection:** `srx-sandbox-sys/src/memory.rs` already owns Darwin FFI, and post-connect UID checks send zero HTTP bytes to foreign UIDs.

### Alternative I: Interactive Login Shell (`$SHELL -l -i -c`) or Non-POSIX Shells
* **Pros:** Loads interactive shell aliases and non-POSIX `fish`/`nu` paths.
* **Cons:** Arbitrary rc hooks hang, raise Keychain prompts, and break POSIX `$PATH` printing.
* **Reason for Rejection:** Tier 0 plus Tier 0.5 cover common shims in `< 1 ms`, and Tier 1 accepts only `/etc/shells` POSIX shells with `1500 ms` timeout and process-group kill.

### Alternative J: Auto-Connect to `HostDetected` Proxy or Strip With `LinearSecretMatcher`
* **Pros:** Avoids manual proxy config on corporate networks.
* **Cons:** `LinearSecretMatcher` misses arbitrary `alice:hunter2@proxy` secrets, dialing redacted URLs triggers HTTP `407`, and ambient proxies widen MITM exposure.
* **Reason for Rejection:** RFC 3986 authority stripping keeps proxy hints read-only; actual proxy connections remain under `[sandbox.network]`.

## Strategic Analytical Frameworks

### SWOT Analysis

| Axis | Assessment |
| :--- | :--- |
| **Strengths** | Zero Cargo deps, zero SQLite migration, `< 1 ms` Phase 0, zero Keychain prompts, and full `v1` wire compatibility. |
| **Weaknesses** | Shell-local env keys need one `srx auth activate` step when `srxd` runs under `launchd` or `systemd`. |
| **Opportunities** | Lowers day-zero setup friction while keeping `AirgapLocal` and `TrustRing` walls intact. |
| **Threats** | Shared Linux hosts risk port reuse; noisy login profiles can time out; headless Linux may lack Secret Service. |

### STRIDE Threat Model

| Threat | Vector | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Cross-UID process binds `127.0.0.1:11434` or `:8080` | `listener_uid_for_addr` checks UID after TCP connect before HTTP GET and re-checks on new connections. |
| **Tampering** | Symlink or FIFO at `~/.gitconfig` or CLI metadata | `O_NOFOLLOW \| O_NONBLOCK`, `fstat().is_file()`, ancestor `symlink_metadata`, and hard byte/depth caps. |
| **Repudiation** | Unaudited account promotion or refresh abuse | Promotion reuses `0x0094`/`0x032E` audit path; `force_refresh` debounces `>= 2 s` and blocks `tv_kiosk`. |
| **Information Disclosure** | Proxy `user:pass@` or API key leaked to logs/IPC | Env presence only; RFC 3986 authority parse strips `userinfo@`; zero secret bytes cross IPC. |
| **Denial of Service** | Slow `$SHELL -l -c` or `Lane::Quota` starvation | `1500 ms` timeout with `terminate_process_group`, `64 KiB` stdout cap, `Arc` pointer swap outside lock. |
| **Elevation of Privilege** | Repo `.srx/config.toml` relaxes `[host_discovery]` | Tighten-only `OrgMdm` 3-knob clamp; repo relaxations fail closed with `ConfigWeakenDenied`. |

### Competitive Positioning and TCO

| Capability | Typical Wrapper ADE (e.g., Orca) | Sharbh `v1` Minimal Boundary |
| :--- | :--- | :--- |
| Startup probes | Online `gh`/`glab auth status` calls | Offline only, zero outbound packets |
| Keychain behavior | Direct credential reads or OS prompts | Zero startup prompts; explicit local seal on activate |
| Footprints | Electron + Node + `32` npm patches | `6` touched Rust crates, `0` new Cargo deps |
| Wire compatibility | Frequent protocol bumps | `2` additive opcodes; `v1` contracts frozen |

### Jobs-to-be-Done, Personas, and Switching Costs

* **Solo Local-First Developer:** Wants Ollama or `llama-server` to work on turn one without config files.
* **Multi-Seat Engineer:** Wants shell-exported API keys detected honestly and promoted safely into OS Keychain.
* **Enterprise Operator:** Wants one signed `OrgMdm` switch to clamp discovery without repo overrides.
* **Switching Cost:** Low. Users keep existing `~/.config/srx/config.toml`, `llm_accounts`, and `v1` clients unchanged.

### Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Effect | Severity | Mitigation |
| :--- | :--- | :--- | :--- |
| Non-LLM server on `:8080` or `:8000` | False local LLM activation | High | Require integer `slots_idle`/`slots_processing` on `:8080 /health` or non-empty `data[].id` + `object == "model"` on `/v1/models`. |
| Same-UID engine exits; other UID rebinds | Prompt sent to foreign UID | High | Re-verify `listener_uid_for_addr` on every new loopback TCP connection. |
| Hanging login profile in Phase 1B | Delayed `PATH` update | Medium | Decouple Phase 1A (`<= 100 ms`) from Phase 1B (`<= 1500 ms`); kill process group on timeout. |
| Headless Linux lacks Secret Service | `srx auth activate` fails | Medium | Fail closed with clear error message; never write plaintext keys to disk. |
| `EgressTier` changes after boot | Stale `BlockedByAirgap` tag | Low | Compute `PolicyVerdict` at query time, separate from `ObservedState`. |

### Go-to-Market (GTM) Strategy

Lead day-zero onboarding with instant local-LLM detection and honest, zero-prompt account discovery across CLI, TUI, Desktop, Web, Mobile, and TV kiosk guards.
Pair `OrgMdm` 3-knob clamps and `srx doctor --json` diagnostics for enterprise security reviews.

## Non-Functional Requirements

* **Security and Privacy:** Never store secret values, raw emails, or proxy `userinfo@` in snapshots, logs, or SQLite. Enforce `O_NOFOLLOW | O_NONBLOCK`, `fstat().is_file()`, and post-connect peer-UID verification. Reject `tv`/`tv_kiosk` `force_refresh` with `DaemonError::Policy`.
* **Performance and Latency:** Complete Phase 0 in `< 1 ms` (zero subprocesses), Phase 1A in `<= 100 ms`, overall cold start in `< 150 ms`, and Phase 1B in `<= 1500 ms`. Route `0x0381` and `0x0382` on `Lane::Quota` with zero background poll loops.
* **Rollout and Rollback:** Keep `srx-kernel.db` at `user_version = 26`, `ConfigLayer` at `0..=4`, and all `v1` RPCs frozen. Disable at runtime with `[host_discovery].enabled = false` or downgrade the binary with zero data migration.

## Key Decisions and Rollout Staging

* **D1 (`ConfigLayer` compatibility):** Keep `ConfigLayer` (`0..=4`) frozen. Expose `EffectiveConfigSource` on `0x0382` behind `EXT_CAP_HOST_DISCOVERY_V1` (`"host_discovery_v1"` over `EXT_TAG_CAP_EXT_V2`).
* **D2 (Custody and promotion):** Seal shell-local keys inside `srx auth activate` using 2-segment `keychain://srx/<provider>-<fp>`, then register via `0x0094` and `0x032E`. Defer `session-env` custody.
* **D3 (Proxy hints):** Parse `userinfo@` with RFC 3986 authority stripping and keep detected proxies read-only. Actual proxy dialing stays under `[sandbox.network]`.
* **D4 (`PATH` hydration):** Run Tier 0 plus Tier 0.5 shims synchronously (`< 1 ms`). Run Phase 1B only on stripped GUI launches with `/etc/shells` POSIX shells (`<= 1500 ms`).
* **D5 (Loopback UID guard):** Check `listener_uid_for_addr` after TCP connect and before HTTP GET. Map `SameUid -> ActiveLocal`, `OtherUid -> RejectedUnowned`, `Unknown -> DetectedUnconfirmed`.
* **D6 (External CLI scope):** Report `BinaryOnly` or `SessionMetadataPresent` offline and invoke via `srx wrap`. Defer outbound ACP client bridges.
* **Rollout Staging:** Ship in 5 incremental, buildable phases listed below (`srx-proto` -> `srx-sandbox-sys` and `srx-kernel` -> `srx-llm` and `srxd` -> `srx`, `srx-tui`, `srx-ui`, and specs -> `srx-relay`, `srx-web`, `srx-mobile`, and native companions).

## Detailed Implementation Plan

All paths below are exact repository-relative paths. Zero new Cargo dependencies enter any manifest. `srx-sandbox`, `srx-vcs`, `srx-store`, and frozen 8-symbol `srx_mobile.h` remain untouched.

### Phase 1: Wire Contracts and Capability Negotiation (`srx-proto`)

1. **`crates/srx-proto/src/version.rs` (Modify):**
   Add `pub const EXT_CAP_HOST_DISCOVERY_V1: &str = "host_discovery_v1";` for `EXT_TAG_CAP_EXT_V2` (`0x0009`) and keep `CapFlags` bits `52..=63` free.
   Mirror `CMD_HOST_DISCOVERY_STATUS` (`0x0381`) and `CMD_CONFIG_EXPLAIN` (`0x0382`) inside `rpc_kind` as `crate::discovery::CMD_*`.
   Add a unit test that asserts zero overlap with assigned bits `0..=51`.

2. **`crates/srx-proto/src/discovery.rs` (Create) and `crates/srx-proto/src/lib.rs` (Modify):**
   Define `CMD_HOST_DISCOVERY_STATUS` (`0x0381`), `CMD_CONFIG_EXPLAIN` (`0x0382`), `EffectiveConfigSource`, `ProbeStage`, `ObservedState`, `PolicyVerdict`, `PathHydrationMode`, `HostDiscoveryStatusReq/Resp`, `ShadowAccountDto`, `HostDetectedDefaultsDto`, `ProxyHintDto`, `HostDiscoveryDiagnostics`, and `ConfigExplainReq/Resp` (`#[serde(deny_unknown_fields)]`, `serde_json` codec, caps `<= 64` accounts, `<= 128` path entries, `<= 16` proxy hints, `<= 64` explain keys).
   Keep `ConfigLayer` (`0..=4`) in `crates/srx-proto/src/policy.rs` unchanged.
   Re-export via `pub use discovery::*;` in `crates/srx-proto/src/lib.rs`.

3. **`crates/srx-proto/src/ipc.rs` (Verify / Reuse):**
   Reuse existing `LocalRpcClient::connect_with_ext_caps`, `LocalRpcClient::session_ext_caps()`, and `LocalRpcClient::has_ext_cap(EXT_CAP_HOST_DISCOVERY_V1)` (`origin/main`) to negotiate `EXT_CAP_HOST_DISCOVERY_V1`.

* **Phase 1 Gate:** `cargo test -p srx-proto` passes.

### Phase 2: OS Peer-UID Probe and Discovery Core (`srx-sandbox-sys`, `srx-kernel`)

4. **`crates/srx-sandbox-sys/src/memory.rs` and `crates/srx-sandbox-sys/src/lib.rs` (Modify):**
   Define `PortOwnerVerdict` (`SameUid { pid: u32, uid: u32 }`, `OtherUid { uid: u32 }`, `Unknown`) and `listener_uid_for_addr(addr: SocketAddr) -> PortOwnerVerdict`.
   On macOS, match exact `(ip, port)` and compare `PROC_PIDTBSDINFO.pbi_uid` against `current_euid()`.
   On Linux, match exact `(ip, port)` in `/proc/net/tcp` and `/proc/net/tcp6` (`LISTEN` `0A`) and read column 7 `uid`.
   Return `Unknown` on other OSes or `EPERM`.
   Re-export both symbols from `crates/srx-sandbox-sys/src/lib.rs`.

5. **`crates/srx-kernel/src/discovery.rs` (Create) and `crates/srx-kernel/src/lib.rs` (Modify):**
   Define one canonical provider env-key table (mapping env vars to `STATIC_PROVIDERS` IDs and default `BillingClass`, with `HUGGINGFACE_HUB_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `DEEPSEEK_API_KEY`, `MINIMAX_API_KEY`, `KIMI_API_KEY`, and `MOONSHOT_API_KEY`).
   Define `HostProbeEnv` (`env_var_present`, `stat_metadata`, `read_bounded_file`, `listener_uid_for_addr`, `tcp_probe`, `current_euid`), `ShadowAccountInventory`, `HostDetectedDefaults`, and collision-free `handle_label` builders (`host-env:<VAR>`, `host-local:<engine>:<port>`, `host-adc:<profile>`, `host-cli:<bin>`).
   Implement Tier 0 plus Tier 0.5 `PATH` builders, the stripped-GUI predicate, the `/etc/shells` POSIX-only Tier 1 parser (`printenv PATH`, `64 KiB` cap, scrubbed loader env vars, `1500 ms` timeout), the bounded pure-Rust INI reader for Git and SSH identity (`O_NOFOLLOW | O_NONBLOCK`, `fstat().is_file()`, `<= 64 KiB`, `include.path` depth `<= 2`), the RFC 3986 proxy `userinfo@` stripper (`credentials_stripped: bool`, `LinearSecretMatcher` defense-in-depth, `localhost,127.0.0.1,::1` hint bypass), and the 13-provider CLI/IDE plus cloud metadata table.
   Reuse `srx-sys::libexec` and `srx-sys::fs` helpers instead of custom symlink wrappers.

6. **`crates/srx-kernel/src/config.rs` (Modify):**
   Add `[host_discovery]` with 3 tighten-only keys (`enabled`, `allow_account_probes`, `allow_local_llm_probe`) flattened as `"host_discovery.*"` for `OrgMdm` clamps.
   Reject any repository `.srx/config.toml` relaxation with `ConfigWeakenDenied`.
   Keep `crates/srx-kernel/src/mdm.rs` unchanged.

* **Phase 2 Gate:** `cargo test -p srx-sandbox-sys -p srx-kernel` passes.

### Phase 3: Loopback Hardening and Daemon Engine (`srx-llm`, `srxd`)

7. **`crates/srx-llm/src/probe.rs` (Modify):**
   Harden `:8080` so `/health` succeeds only if `slots_idle` or `slots_processing` is a JSON integer; otherwise fall through to `/v1/models`.
   Across all OpenAI-compatible `DEFAULT_PROBE_PORTS` (`8080`, `1234`, `8000`, `30000`, `12434`, `10002`), require a non-empty `data` array with at least one object holding a non-empty string `id` and `object == "model"`.

8. **`crates/srxd/src/discovery.rs` (Create), `crates/srxd/src/lib.rs`, `crates/srxd/src/rpc_lanes.rs`, and `crates/srxd/src/server.rs` (Modify):**
   Advertise `EXT_CAP_HOST_DISCOVERY_V1` inside `srxd`'s `EXT_TAG_CAP_EXT_V2` handshake response.
   Store `std::sync::RwLock<Arc<HostDiscoverySnapshot>>` and swap `Arc` pointers outside async probes.
   Run Phase 0 synchronously on boot (`< 1 ms`), spawn Phase 1A (`<= 100 ms` TCP connect, post-connect `listener_uid_for_addr`, hardened `/v1/models` check, zero `srx-llm` linkage), and spawn Phase 1B (`<= 1500 ms` POSIX shell `PATH` with `terminate_process_group`).
   Publish `DaemonRuntime::publish_daemon_event("host_discovery.updated", ...)` on Phase 1A and Phase 1B completion.
   Route `0x0381` and `0x0382` on `Lane::Quota`.
   Reject `force_refresh: true` from `tv` or `tv_kiosk` with `DaemonError::Policy`.
   Return non-blocking refresh state with single-flight coalescing (`>= 2 s` debounce), and trigger debounced rescan on `NoActiveEngine` or `ECONNREFUSED`.
   Re-verify `listener_uid_for_addr` on new loopback TCP connections before prompt dispatch.
   Add a parity test asserting `srx_sandbox_sys::is_blocked_env_key(k)` returns `true` for every key in the `srx-kernel` canonical provider table.

* **Phase 3 Gate:** `cargo test -p srx-llm -p srxd` and `cargo tree -p srxd` (zero `srx-llm`, `rustls`, or `iroh` dependencies) pass.

### Phase 4: CLI, TUI, Desktop UI, and Specifications (`srx`, `srx-tui`, `srx-ui`, docs)

9. **`crates/srx/src/client.rs` (Modify):**
   Negotiate `EXT_CAP_HOST_DISCOVERY_V1` via `LocalRpcClient::connect_with_ext_caps` and expose `session_ext_caps()` and `has_ext_cap()` to CLI subcommands.

10. **`crates/srx/src/scan.rs` (Modify):**
    Reuse the canonical provider env-key table from `srx-kernel` (merging `PROVIDER_ENV_KEYS` and `AMBIENT_EGRESS_KEYS` from `crates/srx/src/airgap.rs`).
    Keep `srx scan` read-only and offline.

11. **`crates/srx/src/opencode_cli.rs` and `crates/srx/src/main.rs` (Modify):**
    Add `srx auth activate <fp> --ring <local|org_zdr|personal> [--billing <class>]` which reads the shell key locally, seals it into OS Keychain at 2-segment `keychain://srx/<provider>-<fp>` (failing closed on headless Linux without Secret Service), and registers the opaque handle via `0x0094` and `0x032E`.
    Add `--rescan` on `srx auth list` and `srx doctor`.
    Compose `host_discovery: Option<HostDiscoveryDiagnostics>` in `srx doctor --json` inside `crates/srx/src/main.rs` without edits to `srx-sandbox::DoctorReport` or `DiagBundleV1` (`crates/srx/src/diag.rs`).
    Update `srx config show` and `srx auth list` to display the two-section view, local shell-delta hint (zero IPC upload), and turn-one recovery card when `EXT_CAP_HOST_DISCOVERY_V1` is negotiated.

12. **`crates/srx-tui/src/daemon.rs`, `crates/srx-tui/src/app.rs`, `crates/srx-ui/src/daemon.rs`, `crates/srx-ui/src/shell.rs`, and `crates/srx-ui/src/opencode_desk.rs` (Modify):**
    Decode `0x0381` and `0x0382` when `EXT_CAP_HOST_DISCOVERY_V1` is negotiated; fall back to `v1` RPCs on older daemons.
    Subscribe to `"host_discovery.updated"` and refresh idempotently on monotonic `discovery_epoch`.
    In `srx-ui`, render the two-section view and rescan button inside `OpenCodeSettingsPage::Providers` and the recovery card inside `shell.rs`.
    In `srx-tui`, wire `/auth` and `/config` views plus the recovery card inside `app.rs`.

13. **`specs/proto.md`, `specs/kernel.md`, `specs/sandbox.md`, `specs/surfaces.md`, `design/settings.md`, `features/defaults.md`, and `design/README.md` (Modify):**
    Document `EXT_CAP_HOST_DISCOVERY_V1` (`"host_discovery_v1"` over `EXT_TAG_CAP_EXT_V2`), opcodes `0x0381..=0x0382`, `EffectiveConfigSource`, 3-knob `[host_discovery]` clamps, `HostDetected` precedence split vs. explicit env overrides, and promote `design/autodetect.md` status in `design/README.md` after verification passes.

* **Phase 4 Gate:** Full workspace check, clippy, coverage, and doc checks below pass.

### Phase 5: Remote Relay, Web SSR, Mobile Bridge, and Native Companions (`srx-relay`, `srx-web`, `srx-mobile`, `app/apple`, `app/android`)

14. **`srx-relay` (Modify):**
    Expose `GET /api/v1/host-discovery/status`, `POST /api/v1/host-discovery/rescan`, and `POST /api/v1/config/explain` (`<= 16 KiB`, `EXT_CAP_HOST_DISCOVERY_V1`).
    Deny `ReadOnlyKiosk` with `403` and drop `host_discovery.updated` SSE v2 frames.

15. **`srx-web` (Modify):**
    Expose `GET /api/v1/daemon/host-discovery`, Operator-only `POST /api/v1/daemon/host-discovery/rescan`, and `POST /api/v1/daemon/config/explain` (`<= 16 KiB`, kiosk `403`).
    Strip `host_discovery` in `DaemonSnapshot::for_kiosk()` and render a zero-JS, zero-`style=` SSR card on `/workspace` with Operator-only `/workspace/daemon/host-discovery/rescan`.

16. **`srx-mobile` (Modify):**
    Append tail-only `postcard` frames (`SyncHostDiscovery` tag `39`, `GetHostDiscovery` tag `40`, `HostDiscoveryUpdated` tag `29`, `HostDiscoveryState` tag `30`, `HostDiscoveryEpochChanged` tag `14`).
    Enforce monotonic `discovery_epoch`, secret scrubbing, `64`-account cap, and `TvKiosk` denial inside frozen 8-symbol `srx_mobile.h` (`SRX_MOBILE_ABI_VERSION = 1`).

17. **`app/apple`, `app/android`, and `crates/srx-mobile/tests/abi_parity.rs` (Modify):**
    Bind `/api/v1/host-discovery/status`, `/api/v1/host-discovery/rescan`, `/api/v1/config/explain`, and tail `postcard` tags `39`, `40`, `29`, `30`, and `14` in `SrxMobileKit` and `GatewayClient.kt`.
    Enforce `!tvKiosk` guards, clear discovery state in kiosk mode, and lock parity in `abi_parity.rs`.

* **Phase 5 Gate:** `srx-relay`, `srx-web`, `srx-mobile`, and `abi_parity` tests pass with zero `srx_mobile.h` edits.

### Verification Plan

* **Build and Static Checks:**
  Run `cargo check --workspace`.
  Run `cargo clippy --workspace --all-targets -- -D warnings`.
  Run `cargo tree -p srxd` and confirm zero `srx-llm`, `rustls`, or `iroh` dependencies.
* **Hermetic Unit Tests (`HostProbeEnv`):**
  * Empty-`HOME` cold start completes Phase 0 in `< 1 ms` with zero errors and zero outbound sockets.
  * `LocalEndpointProbe` and `srxd::discovery` reject `:8080/health` `{"status":"ok"}` and `:8000/v1/models` `{"data":[]}`.
  * `listener_uid_for_addr` distinguishes `SameUid`, `OtherUid` (`RejectedUnowned`, zero HTTP bytes sent), and `Unknown` (`DetectedUnconfirmed`).
  * Bounded INI reader parses Git and SSH identity with zero `git` subprocess, ignores `core.fsmonitor`, skips symlinks and FIFOs (`O_NOFOLLOW | O_NONBLOCK`), and enforces `<= 64 KiB` and depth `<= 2`.
  * RFC 3986 authority parse strips `http://alice:hunter2@proxy.corp:8080` completely, sets `credentials_stripped = true`, and adds `localhost,127.0.0.1,::1` to `NO_PROXY`.
  * Tier 1 rejects `-i`, skips non-POSIX shells (`SkippedNonPosix`), scrubs loader env vars, caps stdout at `64 KiB`, and kills the process group at `1500 ms`.
  * Canonical env table includes `HUGGINGFACE_HUB_TOKEN` and `HUGGING_FACE_HUB_TOKEN` and passes parity check against `srx_sandbox_sys::is_blocked_env_key`.
  * `OrgMdm` 3-knob clamp produces `PolicyVerdict::BlockedByMdm` and rejects repo relaxations with `ConfigWeakenDenied`.
  * External CLI metadata scan checks `O_NOFOLLOW | O_NONBLOCK` with zero token reads and reports `BinaryOnly` vs. `SessionMetadataPresent`.
* **Integration and Wire Tests:**
  * `EXT_CAP_HOST_DISCOVERY_V1` equals `"host_discovery_v1"`, round-trips through `EXT_TAG_CAP_EXT_V2`, and keeps `CapFlags` bits `52..=63` free.
  * `LocalRpcClient::connect_with_ext_caps` negotiates `EXT_CAP_HOST_DISCOVERY_V1` and exposes `session_ext_caps()` and `has_ext_cap()`.
  * `CMD_CONFIG_EXPLAIN` (`0x0382`) enforces `BuiltIn < HostDetected < UserGlobal < TrustedRepoHead < Cli < OrgMdm`.
  * `0x0381` and `0x0382` route to `Lane::Quota`; `force_refresh: true` from `tv`/`tv_kiosk` returns `DaemonError::Policy` and debounces concurrent calls (`>= 2 s`).
  * `srx auth activate` seals locally into 2-segment `keychain://srx/<provider>-<fp>`, registers via `0x0094` and `0x032E`, fails closed without Secret Service on headless Linux, and uploads zero shell env maps over IPC.
  * `N-4` clients decode `0x0012`, `0x006D`, and `0x0094` unchanged; `srx-kernel.db` stays at `user_version = 26`; `srx-sandbox::DoctorReport` stays unchanged.
* **Coverage and Docs:**
  Run `cargo llvm-cov --package srx-kernel --package srxd --summary-only` and confirm `>= 80%` line coverage on `discovery.rs` modules.
  Run `cargo xtask docs check` and verify zero errors on modified documents.

### Additional Resources

* [design/critique.md](./critique.md) — Consolidated 5-stage Goldfish review report and traceability matrix.
* [design/settings.md](./settings.md) — Cross-ADE configuration precedence and explicit env override rules.
* [design/quota.md](./quota.md) and [ADR-0030](../adr/0030-quota.md) — `TrustRing` isolation, non-PII `account_fp`, and frozen `v1` boundaries.
* [features/auth.md](../features/auth.md) and [features/defaults.md](../features/defaults.md) — Auth rotation and sensible defaults specifications.
* [dossiers/orca/README.md](../dossiers/orca/README.md) — Clean-room reference analysis of Orca.

*Drafted with EGM*

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | *Cedar* grounds tighten-only `OrgMdm` clamps, `TrustRing` isolation, and `ReadOnlyKiosk` denials. |
| [`2609.00006v1`](https://arxiv.org/abs/2609.00006v1) | `adopt` | [agents](../research/agents.md) | *Harness Engineering* grounds zero-config defaults and explicit offline state reporting. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Explicit `ObservedState` and `PolicyVerdict` tags keep control boundaries clear. |
| [`2612.26127v1`](https://arxiv.org/abs/2612.26127v1) | `threat` | [agents](../research/agents.md) | Prompt-injection risk grounds `ConfigWeakenDenied` checks on untrusted repositories. |
