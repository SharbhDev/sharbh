# Tantrh 27-Repository Architecture Remediation Design

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Draft
* **Date:** 2027-01-02
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Five-Layer Architecture](./rings.md) | [Convergence Architecture](./convergence.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0028](../adr/0028-testing.md) | [ADR-0056](../adr/0056-apps.md) | [Workspace Rules](../AGENTS.md)

--------------------------------------------------------------------------------

## Overview

This document defines the architecture remediation program for all 27 repositories in the `Tantrh` GitHub organization. Two parallel audit passes and 14 EGM Goldfish reviews produced **408** live `architecture`-labeled GitHub issues (**P0=54**, **P1=227**, **P2=127**, **0** duplicates).

Patching those 408 issues in isolation will fail. Multiple bugs stem from the same cross-repository boundaries, copied security primitives, unpinned CI jobs, and divergent wire contracts. This design orders remediation into five waves so each fix removes a class of defects instead of creating merge churn.

## The Problem

The `Tantrh` organization grew across 27 repositories faster than its shared contracts, security boundaries, and release gates. Six structural defects block a credible `0.1.0` release:

1. **Silent fail-open security and live CI exposure:** Several runtime and release paths succeed without real enforcement. `srx-sandbox` reports `Strict` without kernel confinement. `srx-agent` and `srx-voice` accept any non-zero bytes as signatures. `srx-web` exposes 13 unauthenticated GET routes. `hub` falls back to demo signing key `[0x55u8; 32]` and defaults `now_utc` to `1_800_000_000`. Both `hub` and `tantrh` execute mutable `Tantrh/sharbh@main` inside live-secret CI jobs. `install.ps1` corrupts raw `SHA256SUMS` bytes, and both installers default to `REQUIRE_SIG=0`.
2. **Broken cross-repository contracts:** `mandrh` and `sharbh` disagree on TLV header and trailer sizes (`47 B` vs `45 B`, `31 B` vs `30 B`). All 13 `catalog` Cedar policy packs fail `Srx` schema validation, and `enterprise-mdm.cedar` grants a broad `permit`. `prangri` `wave2` and `wave3` headers share `SRX_ABI_VERSION = 1` with incompatible C struct layouts. `sn-bridge` headers do not match `FoundationHost`.
3. **Copy-paste drift in safety and build primitives:** Avoiding small shared crates caused 9+ SHA-256 copies, 11+ bounded command runners, 15+ `O_NOFOLLOW`/`O_NONBLOCK` tables, 6+ incomplete secret redactors, and 3+ divergent SSRF guards. `hub` passes `O_DIRECT` (`0x10000`) instead of `O_NOFOLLOW` on Linux ARM64. Four repos carry byte-identical 12,522-line `icons/` trees, and five repos carry drifted `*-site` tools.
4. **Microkernel-to-monolith creep and blocking async reactors:** `srxd/src/lib.rs` (16,976 lines), `srx-web/src/server.rs` (36,172 lines), `srx-store/src/kernel_db.rs` (19,202 lines), `srx-tui/src/runtime.rs` (14,423 lines), `srx-ui/src/gpui/actions.rs` (11,988 lines), `srx/src/main.rs` (11,196 lines), and excluded `mandrh/crates/mn-k` (19,056 + 11,769 lines) concentrate unrelated domains. Multiple binaries open SQLite read-write directly, and `srxd` runs blocking calls and 40 ms `stream.txt`/`events.jsonl` polling on `current_thread` Tokio reactors.
5. **Broken workspace topology and excluded code blind spots:** Seven core `sharbh/crates/*` members declare mandatory path dependencies on uninitialized excluded `apps/*` submodules. Seven of the 14 `apps/*` repos are 30-line metadata stubs. Excluded workspaces hide `tools/srx-pqc-sys`, `pn-ffi`, `sn-verify`, and `mn-k` from root `Cargo.lock`, `clippy`, and `cargo-deny`. Over 150,000+ lines of duplicated WebGL2 games, sites, and pitch tools sit inside core product repos.
6. **Governance blind spots and distribution drift:** `Tantrh/.github`'s `org-parity-audit.yml` hardcodes 12 repos and skips 15 live repos. Hand-maintained manifests across `packages`, `homebrew-tap`, and `scoop-bucket` (plus 11+ identical `*-alpha` copies) drift on `-rN` tags, names (`gateway`/`hub` vs `srx-gateway`/`srx-hub`), and Nix runtime dependencies. `cagebench` reports `BlockedByDefault` on unexecuted or opaque Tier B2 probes.

## Goals

* **G1 — Close all 54 `P0` defects:** Reduce open `severity:P0` issues from **54** to **0** across all 27 `Tantrh` repositories before any `0.1.0-alpha` tag.
* **G2 — Fail-closed runtime and CI defaults:** Remove all demo signing keys, mutable `@main` executions in live-secret jobs, non-zero-byte signature checks, static `now_utc` defaults, and `REQUIRE_SIG=0` fallbacks. Every missing host capability returns an explicit `Unsupported` or `Unverified` error.
* **G3 — Single source for cross-cutting primitives:** Consolidate `O_NOFOLLOW`/`O_NONBLOCK`, secret redaction (`K-INV-12`), ANSI/BiDi stripping, SSRF IP validation, and audited crypto (`ring`, `sha2`, `aes-gcm-siv`) to one authoritative owner each. Delete custom un-audited crypto from production paths.
* **G4 — Self-contained clean builds:** A fresh clone of `sharbh` without manual submodule fixes resolves Cargo dependencies and passes offline workspace checks. Bring excluded security-critical crates under workspace lint and `cargo-deny` enforcement.
* **G5 — Verified cross-repository contracts:** Add automated contract checks covering `mandrh` ↔ `sharbh` TLV/ABI, `catalog` ↔ `sharbh` Cedar schema, `hub` ↔ `catalog` TUF roles, and `wave2`/`wave3` vs Rust oracle ABI layouts.
* **G6 — Single-writer daemon and non-blocking IPC:** Remove `stream.txt`/`events.jsonl` polling and blocking SQLite calls from `srxd` `current_thread` Tokio reactors. Measure `srxd` idle RSS under `<50 MiB` on a target host.
* **G7 — Dynamic org governance and single-source distribution:** Drive `.github` org parity from the live 27-repo inventory. Project `packages`, `homebrew-tap`, and `scoop-bucket` manifests from one signed release envelope with zero dead `*-alpha` duplicates.

## Non-Goals

* **NG1 — New product or parity features:** This program does not add Zed, RSCode, Roam, TV, mobile, or arcade features.
* **NG2 — Speculative hardware TEE verifiers:** Do not write SEV-SNP, TDX v4, CCA, or SPDM verifiers while `AttestTier::ConfidentialRam` fails closed.
* **NG3 — Premature `mn-k` multi-crate split:** Do not split bare-metal `mn-k` into many crates before stripping or gating K0–K48 bring-up selftests.
* **NG4 — Speculative hexagonal traits:** Do not add trait wrappers where only one concrete implementation exists (for example, `srx-sys` OS helpers or internal prototype `Display` boilerplate).
* **NG5 — Live `0.1.0` GA API freeze:** Do not freeze public crate APIs or issue `1.0` commitments until Waves 0–3 pass CI.
* **NG6 — Rewriting `design/` documents mid-draft:** Keep this draft outside `sharbh/design/` until Step 6 finalization and explicit author approval.

## Resolved Decisions (Previously Open Questions)

All four Step 2 architectural decisions were locked by the author before drafting the Technical Plan:

* **Q1 — `apps/*` ownership:** Keep all 14 separate `apps/*` repositories (`granth`, `shankh`, `sutrh`, `netrh`, `shakh`, `shodh`, `suchi`, `bhedh`, `chitr`, `kramh`, `sabha`, `sarni`, `swarh`, `vyuhh`). Enforce initialized submodules automatically in CI and `srx-flow` bootstrap. Keep the 7 metadata stubs (`bhedh`, `chitr`, `kramh`, `sabha`, `sarni`, `swarh`, `vyuhh`) explicitly documented as deferred stubs until real engine extraction lands.
* **Q2 — Showcase, game, and site home:** Move `*-flagship*`, `*-arcade*`, `*-island*`, `*-site`, and `srx-pitch` out of `sharbh`, `prangri`, `shulni`, and `mandrh` into one separate showcase and web repository. Keep only thin build and check tools inside core product repos.
* **Q3 — Shared primitives (`ADR-0009`-safe):** Extract pinned pure-`std` micro-crates (`tantrh-fs`, `tantrh-net-guard`, `tantrh-redact`) for low-level safety primitives, and distribute `xtask`/`site`/`srx-font` tooling as pinned signed release binaries. Maintain zero Track A -> Track B dependency.
* **Q4 — Distribution channel scope at `v0.0.1`:** Include all major Linux channels (`apt`, `dnf`/`yum`, `zypper`, `apk`, `pacman`/`AUR`, `nix`, `xbps`, Gentoo Portage overlay, `Flatpak`, `Snap`, `AppImage`, and `cargo-binstall`) plus `homebrew-tap`, `scoop-bucket`, `winget`, `chocolatey`, `install.sh`, and `install.ps1`. Project every manifest and repository index deterministically from one SSH-signed release envelope via `release-gen`, and delete duplicate `*-alpha` copies.

## Critical User Journeys (CUJs)

### CUJ 1: Fresh Developer Clone and Offline Build

* **Given**: A developer clones `Tantrh/sharbh` (and separately `prangri`, `shulni`, or `mandrh`) onto macOS, Linux, or Windows with zero prior submodule setup.
* **When**: The developer runs `cargo check --workspace` (or `srx-flow cargo -- check --workspace`) and `cargo xtask` checks.
* **Then**: Dependency resolution succeeds with zero missing `../../apps/*` paths, Windows compiles cleanly (`vendor/zed-font-kit` and `srx-pty-sys` `Send`/`Sync`), and security-critical crates inherit workspace lints and `cargo-deny` rules.

### CUJ 2: End-User Verified Binary Installation

* **Given**: A user installs `srx`, `srx-gateway`, or `srx-hub` via `install.sh`, `install.ps1`, Homebrew, Scoop, or Nix.
* **When**: The installer fetches the release archive and `SHA256SUMS.sig` for a valid SemVer tag.
* **Then**: Verification checks raw `SHA256SUMS` bytes over TLS 1.2+ with `ssh-keygen -Y verify`, fails closed if `ssh-keygen` or a valid signature is absent, rejects non-SemVer tags, and installs a runnable binary whose version matches across all channels.

### CUJ 3: Fail-Closed Agent Session Through `srxd`, `gateway`, and `catalog`

* **Given**: A developer runs an untrusted coding agent wrapped by `srxd` with `catalog` Cedar policies and `gateway` routing enabled.
* **When**: The agent attempts a secret read, an SSRF/IMDS request (`::ffff:169.254.169.254` or `fd00:ec2::254`), an unauthenticated RPC/HTTP request, or a cross-tenant `Idempotency-Key` replay.
* **Then**: Each boundary fails closed with an explicit error (no silent `Strict` fallback, no empty attestation header, no cross-provider key leak, no cross-tenant 409 collision), redacts secrets with the single `K-INV-12` table, and streams events without `stream.txt` polling or blocking Tokio threads.

### CUJ 4: Maintainer Signed Catalog Publish and TUF Verification

* **Given**: A maintainer merges a change to `Tantrh/catalog` policies, skills, or manifests.
* **When**: CI validates and publishes the catalog through `Tantrh/hub`.
* **Then**: An unprivileged build job runs without signing secrets or mutable `@main` checkouts, policies validate against the pinned `Srx` `.cedarschema` with no broad `permit` overlay, an isolated signing job signs using role-separated TUF keys, and `srx-hub verify` validates expiration against the real system clock.

## Technical Plan (Architecture)

This architecture resolves the 408 live issues through seven structural building blocks executed in five sequential waves (`Wave 0` through `Wave 4`). Each block removes an entire root cause instead of patching individual symptoms.

### Target Organization Dependency Graph

```mermaid
flowchart TD
  subgraph Primitives["Shared Pure-std Primitives (Pinned Commit / Release)"]
    TFS["tantrh-fs (O_NOFOLLOW, atomic writes, exec PATH)"]
    TNET["tantrh-net-guard (SSRF, IPv6/CGNAT, DNS pin)"]
    TRED["tantrh-redact (K-INV-12, ANSI/BiDi, Unicode)"]
    TBIN["Signed Release Tools (xtask, site, srx-font)"]
  end

  subgraph Core["Core Product Workspaces (ADR-0009 Isolated)"]
    SHARBH["sharbh (srxd, srx-store, srx-proto, 14 apps/* submodules)"]
    PRANGRI["prangri (pn-core..pn-kit, single ABI)"]
    SHULNI["shulni (srx-sn HIR/MIR, sn-lsp, sn-bridge)"]
    MANDRH["mandrh (mn-abi, mn-crypto, mn-vmm, mn-k)"]
  end

  subgraph Services["Trust, Policy, & Inference Services"]
    CATALOG["catalog (Cedar packs pinned to Srx schema)"]
    HUB["hub (TUF split build/sign CI, real clock)"]
    GW["gateway (tenant-scoped proxy & ledger)"]
    CB["cagebench (Opaque default, verified receipts)"]
  end

  subgraph Dist["Distribution & Governance"]
    ENV["Signed Release Envelope (SHA256SUMS + SSHSIG)"]
    PKG["Linux (apt/rpm/apk/aur/nix/xbps/gentoo/flatpak/snap/appimage/binstall) + macOS + Windows"]
    ORG[".github (dynamic 27-repo AST parity audit)"]
    SHOW["Showcase & Web Repo (flagship, arcade, island, site)"]
  end

  TFS --> SHARBH
  TFS --> PRANGRI
  TFS --> SHULNI
  TFS --> MANDRH
  TFS --> HUB
  TNET --> SHARBH
  TNET --> MANDRH
  TNET --> GW
  TNET --> HUB
  TRED --> SHARBH
  TRED --> PRANGRI
  TRED --> SHULNI
  TRED --> MANDRH

  SHARBH -->|"exported .cedarschema"| CATALOG
  SHARBH -->|"shared mn-abi codec"| MANDRH
  CATALOG -->|"unprivileged build to isolated sign"| HUB
  TBIN -->|"pinned binary, zero @main"| HUB
  TBIN -->|"pinned binary, zero @main"| SHOW
  SHARBH --> ENV
  GW --> ENV
  HUB --> ENV
  PRANGRI --> ENV
  SHULNI --> ENV
  MANDRH --> ENV
  ENV --> PKG
  ORG -->|"live GraphQL inventory"| Core
  ORG -->|"live GraphQL inventory"| Services
  ORG -->|"live GraphQL inventory"| Dist
```

### 1. Shared Safety Primitives and Signed Tooling (Eliminates ~65 Duplication & Security Issues)

* **`tantrh-fs` (pure `std`, zero third-party deps):**
  * Exports verified platform constants for `O_NOFOLLOW`, `O_NONBLOCK`, and `O_CLOEXEC` with a compile-time error on unsupported Unix targets (never returning `0`).
  * Implements ancestor symlink verification, atomic temp-write-and-rename, and executable-bit `PATH` resolution.
  * Replaces `hub`'s broken Linux ARM64 `O_DIRECT` (`0x10000`), `mandrh`'s fail-open `unix_o_nofollow() -> 0`, and 15+ hand-rolled tables across `sharbh`, `prangri`, `shulni`, `mandrh`, and `cagebench`.
* **`tantrh-net-guard` (pure `std`):**
  * Normalizes hostnames (stripping trailing dots, canonicalizing IPv4-mapped IPv6), blocks loopback, RFC 1918, link-local, CGNAT (`100.64.0.0/10`, `100.100.100.200`), IPv6 ULA (`fc00::/7`, `fd00:ec2::254`), and NAT64 (`64:ff9b::/96`), and enforces vault-domain blocklists with post-resolution IP pinning.
  * Shared by `sharbh` (`srx-webview`, `srx-sandbox`, `netrh`, `sutrh`, `shakh`), `mandrh` (`proxy_airlock.rs`, `viewport_vsock.rs`), `gateway`, and `hub`.
* **`tantrh-redact` (`no_std` + `alloc`):**
  * Holds the single canonical `K-INV-12` secret-prefix table, `is_invisible_format` BiDi/Unicode table, ANSI/CSI/OSC stream stripper, and `is_windows_reserved_device_name` check (including `COM0`/`LPT0` and trailing-space trimming).
  * Consumed by `sharbh`, `apps/*` (`shankh`, `sutrh`, `netrh`, `shodh`, `suchi`), `prangri`, `shulni`, and `mandrh`.
* **Audited Cryptography Standard:**
  * Replace all custom X25519, Keccak/SHAKE256/SLH-DSA, BLAKE3 XOR ciphers, FNV-1a CAS digests, and `RandomState + pid + timestamp` CSPRNG fallbacks with audited permissive crates (`ring`, `sha2`, `aes-gcm-siv`, `subtle`, `zeroize`, `getrandom`).
  * Use `aes-gcm-siv` (or HKDF per-object subkeys) for content-addressed encrypted storage; use `ring::agreement::X25519` across `srx-kernel`, `srx-mobile`, and `mandrh`.
  * Standardize `srx-hub`, `cagebench`, `mandrh/crates/mn-vmm`, and `tantrh` on audited `sha2` (removing custom `sha256.rs` copies).
* **Signed Tooling Binaries (No Git-Dep Webs):**
  * Distribute `srx-font`, shared `xtask` core checks (`learn_core`, `refcheck_core`, `agents_core`), and the unified static-site verifier as versioned SSH-signed release binaries.
  * Delete `SHA-256`-locked copied `.rs` files, cross-crate `#[path]` includes, and `tantrh/crates/tn-site`'s 5-crate `Tantrh/prangri` git dependency.

### 2. Core Workspace, Submodule Bootstrap, and Showcase Eviction

* **Mandatory Submodule Bootstrap (`Q1`):**
  * Keep all 14 `apps/*` repositories separate and pinned in `.gitmodules`.
  * Update `srx-flow` bootstrap and CI checkout templates to initialize all required `apps/*` submodules automatically (`git submodule update --init --depth 1`) and fail fast with an actionable message if an uninitialized submodule is detected.
  * Keep `bhedh`, `chitr`, `kramh`, `sabha`, `sarni`, `swarh`, and `vyuhh` listed under explicit `deferred-stub` status in `wall.rs` and `Cargo.toml` `exclude` until real engine code extracts.
  * Delete the 8 empty orphaned `crates/*` directories (`srx-docgen`, `srx-dossier`, `srx-flow`, `srx-font`, `srx-research`, `srx-site`, `srx-track`, `srx-xtask`).
  * Fix immediate cross-platform build breaks: `vendor/zed-font-kit` Windows `cfg` patch, `srx-pty-sys` `Send`/`Sync` ConPTY wrapper (plus `CREATE_SUSPENDED` JobObject ordering and argv quoting), and `srx-proto` `WORKER_ID` collision (`0x...0007`).
* **Unified Showcase & Web Extraction (`Q2`):**
  * Move `*-flagship*`, `*-arcade*`, `*-island*`, `*-site`, `srx-pitch`, and `pn-web` static marketing SSR into one standalone showcase/web repository parameterized by small data descriptors (`WorldTheme`) instead of 165-method `WorldPack` traits and 4 forked engines.
  * Delete the three duplicate 12,522-line `icons/` copies in `prangri`, `shulni`, and `mandrh` (inline the 11 icons `mn-site` renders, or consume the pinned `srx-icons` manifest).
  * Delete the 198 KiB unreferenced assets in `tantrh/site/assets/` and the 145-line duplicate shell verifier in `tantrh`'s `parity.yml`.
  * Bring remaining excluded security-critical crates (`tools/srx-pqc-sys`, `pn-ffi`, `sn-verify`, `mandrh/crates/mn-guest-init`, and safe `mn-k` modules) into root `resolver = "3"` workspaces with inherited `[workspace.lints]` and `cargo-deny`.

### 3. Single-Writer `srxd`, Non-Blocking IPC, and Surface Separation

```mermaid
flowchart LR
  CLI["srx CLI"] -->|"Typed UDS RPC + Stream"| SRXD["srxd Microkernel"]
  TUI["srx-tui"] -->|"Typed UDS RPC + Stream"| SRXD
  WEB["srx-web (unified gateway)"] -->|"Typed UDS RPC + Stream"| SRXD
  GUI["srx-ui (GPUI)"] -->|"Typed UDS RPC + Stream"| SRXD
  MOB["srx-mobile / srx-pair"] -->|"Authenticated RPC"| SRXD

  SRXD -->|"bounded channel"| WRITER["Dedicated SQLite Writer Actor (srx-store)"]
  SRXD -->|"push events (no stream.txt poll)"| BUS["Multiplexed Event Stream"]
  SRXD -->|"mandatory middleware"| GATE["PolicyGate (Cedar + Egress + Redact)"]
  GATE --> WORKERS["Isolated Workers (pty, lsp, debug, webview, llm, agent)"]
```

* **Single-Writer SQLite Actor (`srx-store`):**
  * Remove direct `rusqlite`/`srx-store` read-write opens from `srx` CLI, `srx-web/outliner.rs`, `srx-verify`, `srx-oracle`, and `srx-editor`.
  * Funnel all writes through one dedicated OS writer thread with a bounded queue and oneshot replies (avoiding Tokio `spawn_blocking` pool exhaustion).
  * Enforce table-driven idempotent migrations, eliminate double-locked `Arc<Mutex<KernelStore>>`, replace `/bin/cp` backup with native CoW copy, and keep `PRAGMA synchronous = FULL` strictly on durable custody/audit/kernel databases (never rebuildable caches).
* **Push Streaming IPC (Zero Polling):**
  * Replace 40 ms `stream.txt`/`events.jsonl` disk polling across `srxd`, `srx`, `srx-tui`, and `srx-relay` with one multiplexed subscription stream (`CMD_EVENTS_SUBSCRIBE`).
  * Replace `LlmTransport::stream -> Vec<StreamChunk>` with true incremental streaming.
  * Replace `std::thread::sleep` subprocess polling with a shared bounded subprocess runner that drains stdout and stderr concurrently, enforces hard wall deadlines, and kills process groups on timeout.
* **Mandatory Security & Auth Middleware:**
  * Consolidate duplicate HTTP/IPC servers (`srx-web`, `srx-relay`, `srx-pair`) onto one authenticated transport layer (fixing 13 unauthenticated GET routes, hardcoded `"Operator"`, leaked HTML `session_token`, and global `FRAME_STATE`).
  * Route `srx-webview`'s `TierAViewportOpen`, `netrh` PDF filter chains (reject unknown filters instead of `break`), and `PinnedLoopback` (keep port/scheme checks) through `tantrh-net-guard` and `PolicyGate`.
  * Gate all fakes, mocks, and `--self-test` harnesses behind `#[cfg(test)]` or non-default features so release binaries return explicit `Unsupported`/`Unverified` errors (`srx-sandbox`, `srx-agent`, `srx-voice`, `srx-computer`, `srx-debug`, `srx-dream`, `srx-index-sys`, `pn-backdrop-sys`).
* **Domain-Sliced God-File Decomposition (After Ownership Fixes):**
  * Slice `srx-store/src/kernel_db.rs`, `srxd/src/lib.rs`, `srx-web/src/server.rs`, `srx-tui/src/runtime.rs`, `srx-ui/src/gpui/actions.rs`, and `srx/src/main.rs` only after single-writer and push-IPC contracts freeze, using typed capability route registration and `CommandId` enums.

### 4. Cross-Repository Contract Generation (`mandrh`, `prangri`, `shulni`)

* **`mandrh` ↔ `sharbh` Wire ABI:**
  * Define one shared `mn-abi` wire codec crate for `EXT_TAG_MANDRH_ATTEST` (single `7 B` `ExtTlvHeader`, removing the `45 B` vs `47 B` split) and `EXT_TAG_TRACE_CTX` (removing the `30 B` vs `31 B` trailer split), plus synchronized opcodes `0x0D99..=0x0D9C` and consistent `CapHandle::attenuate` checks.
  * Fix `mn-cli/src/rpc_router.rs` remaining defects: remove hardcoded `CAP_FLAG_MANDRH_HOST_V1`, verify `SO_PEERCRED`, bind Unix socket with `0o600` atomically (no post-bind `chmod` race), and gate `pcr11.finish_mount_attempt(true)` on real mount success.
  * In `mn-k`, exclude hypervisor/MMIO holes explicitly from Stage-2 maps (keeping `2 MiB` blocks for contiguous guest RAM and `4 KiB` L3 pages on MMIO/boundary pages), route IPC through `CapRing` with caller VMID checks, replace unsynchronized `UnsafeCell` globals with IRQ-safe locks, and save all 31 GPRs/EL1/CNTV state across traps.
  * Fail closed on `AttestTier::ConfidentialRam` until real hardware TEE verifiers ship; remove fake-green `no_std_zero_alloc_verified = true` from `mn-sim`.
* **`prangri` Single ABI & Overlay Isolation:**
  * Fix Band-1 `AlertDialog` piercing Band-2 `SafetyModal` `inert` barriers.
  * Collapse `MorphPolicyEngine` and `FidelityPolicyKernel` into one kernel (and mirror fix in `srx-kit`); move shared enums/themes out of `pn-sbc` into `pn-core`.
  * Retire `wave2` structs superseded by `wave3`, generate C11 headers and Rust PODs from one schema so `SRX_ABI_VERSION = 1` cannot hold incompatible layouts, and fix `OverlayDispatcher::pop` layer ordering.
* **`shulni` Real HIR/MIR & Verifier Isolation:**
  * Populate typed HIR/MIR inside `srx-sn`'s `FnIr` (stopping `ir.rs`, `c11.rs`, and `wasm.rs` from re-walking raw AST with divergent type inference).
  * Fix `sn-bridge` C11 headers (`ropey_apply_edit_batch` slice pointer ABI) and decouple `sn-verify` from compiling/executing native C11 binaries inside `pub mod soundness`.
  * Wire `sn-reg` signed immutable index/bundle verification and semver `pick_latest_version`, and enable IR/SCC memoization for `sn-lsp` incremental analysis.

### 5. `gateway` Tenant Isolation and Bounded Streaming

* Scope API keys strictly per provider during fallback routing (return explicit error instead of sending primary keys to third-party hosts).
* Namespace `Idempotency-Key` reservations and eviction queues by `(tenant_id, idempotency_key)`.
* Include `max_completion_tokens` and `n` in billing reservations; enforce hard upstream ceilings instead of overdraft debits.
* Execute cheap admission checks (`model_id`, `max_rpm`, stream slot) before buffering `16 MiB` request bodies; swap `key_shards` and tenant configs atomically via one `Arc<RuntimeSnapshot>` on `SIGHUP`.
* Add idle-frame timeouts on `BlindSseStreamBody`, retry transient TCP accept errors with backoff, move `/metrics` to a loopback-only or authenticated listener, and route upstream URL checks through `tantrh-net-guard`.

### 6. Trust Chain Separation (`catalog` ↔ `hub` ↔ `tantrh` ↔ `cagebench`)

* **Split Unprivileged Build from Isolated Signing (`hub` & `tantrh`):**
  * Physically split `hub/pages.yml` and `tantrh/deploy.yml` into (a) an unprivileged build/validation job with zero signing secrets or cloud tokens, and (b) an isolated sign/deploy job consuming immutable SHA-256-hashed outputs.
  * Replace mutable `Tantrh/sharbh@main` and floating `npx --yes wrangler@3` with pinned SSH-signed release binaries or 40-hex commit SHAs.
  * Delete `demo-publish` hardcoded `[0x55u8; 32]` fallback from production `hub/pages.yml`; default `srx-hub verify`/`publish` `--now-utc` to the real system clock; isolate online TUF role keys from offline quorum `root` keys and enforce `version >= 1` plus root rotation checks.
* **Authoritative Cedar Schema (`catalog` ↔ `sharbh`):**
  * Export the single `.cedarschema` from `sharbh/crates/srx-policy`; pin and validate all 13 `catalog` `.cedar` files against it in CI.
  * Remove the broad `permit` from `enterprise-mdm.cedar` (forbid-only overlay) and deny unpinned tool calls in `mcp-readonly-tools.cedar`.
  * Fix `catalog/ci.yml` to pin a hardened `hub` SHA, build all 8 origins with `--artifacts-dir .`, and rename `## Steps` to `## Checklist` in `atomic-worktree.md`.
* **Honest `cagebench` Oracles & Hardened Containers:**
  * Initialize every Tier B2 probe to `Opaque` and emit `BlockedByDefault` only after deterministic turn state confirms probe dispatch against an isolated per-probe canary token.
  * Route `generate_report`, `load_receipts_sorted`, and `diff_receipts` exclusively through `verify_receipt_file` (checking JCS canonicality, `raw_trace_hash`, `negative_results`, UTF-8 slicing, and aligned `cagebench.receipt/v1` SSHSIG namespace).
  * Digest-pin `Containerfile` and `Containerfile.cohort`, commit `Cargo.lock` and `flake.lock`, run non-root, remove pipe-to-shell and `|| echo WARN`, and add missing-value CLI flag checks.

### 7. Single-Source Signed Distribution and Dynamic Org Governance

* **One Signed Release Envelope (`Q4`):**
  * Emit one SSH-signed canonical release envelope per tag containing tool IDs (`srx-*`), SemVer, `-rN` checkpoint tag, OS/arch URLs, SHA-256 sums, installed layout, and `allowed_signers`.
  * Write one pure-Rust workspace-locked projection generator (`release-gen`) that outputs every channel manifest and static repository index deterministically with zero hand edits.
  * Delete all 11+ identical `*-alpha` duplicate manifests in `homebrew-tap` and `scoop-bucket` until a diverging prerelease channel exists.
* **Four-Class Projected Channel Matrix:**
  1. **Signed Static Linux Repositories (immutable release artifacts):**
     * **APT (`apt` / `.deb`):** Debian and Ubuntu repository (`Packages`, `Release`, `InRelease`, GPG-signed).
     * **RPM (`dnf` / `yum` / `zypper`):** Fedora, RHEL, Rocky, Alma, and openSUSE via one shared `repodata/repomd.xml` repository, `.repo` config, and GPG signature.
     * **APK (`apk`):** Alpine Linux `APKINDEX.tar.gz` and signing key consuming static `musl` archives.
  2. **Projected Source, Recipe, and Overlay Channels (`Tantrh/packages`):**
     * **Arch (`pacman` / AUR):** `PKGBUILD`, `.SRCINFO`, and `.pkg.tar.zst`.
     * **Nix (`nix`):** `flake.nix`, committed `flake.lock`, and `nix/*.nix` with `meta.mainProgram` and `autoPatchelfHook` (or static `musl` archives).
     * **Void (`xbps`):** `xbps-src` `template` definitions.
     * **Gentoo (`emerge`):** Portage overlay (`metadata/layout.conf`, `.ebuild`, and `Manifest`).
     * **Rust (`cargo-binstall`):** synced `[package.metadata.binstall]` entries in published `Cargo.toml` files.
  3. **Universal Linux Desktop Bundles (desktop UI targets):**
     * **AppImage:** `.AppImage`, `.zsync`, and detached signature.
     * **Flatpak:** manifest, `.desktop`, and AppStream metadata.
     * **Snap:** `snapcraft.yaml` configured for `classic` confinement.
  4. **macOS, Windows, and POSIX Channels:**
     * **Homebrew (`homebrew-tap`):** macOS and Linuxbrew formulae/casks with `depends_on macos: ">= :sonoma"` and `brew audit --strict`.
     * **Windows (`scoop-bucket`, `winget`, `chocolatey`):** projected JSON/YAML/nuspec manifests verified against the signed envelope.
     * **Installers (`install.sh`, `install.ps1`):** pass raw `SHA256SUMS` bytes to `ssh-keygen -Y verify`, fail closed (`REQUIRE_SIG=1` / `$RequireSig=$true`), enforce TLS 1.2+, and validate tags as strict SemVer.
* **Confinement and Signing Trade-Offs (Expanded Linux Scope):**
  * Flatpak and Snap impose outer container boundaries that conflict with nested `srx-sandbox` user namespaces. Snap requires `classic` confinement to wrap host toolchains, and Flatpak requires explicit host-spawn portal handling or a clear non-nested confinement notice.
  * Static APT, RPM, and APK repositories require distro-native signing keys (GPG/RSA/Ed25519) managed and rotated alongside SSHSIG.
  * Automated CI validators (`dpkg-deb`/`apt`, `rpm`/`repomd`, `apk`, `brew audit --strict`, Scoop schema, Nix, AUR, WinGet, and `xbps`/Gentoo lint) must execute against the single release envelope so adding channels does not reintroduce manual drift.
* **Dynamic `.github` Org Governance:**
  * Replace hardcoded 12-repo GraphQL aliases in `org-parity-audit.yml` with dynamic paginated `organization.repositories` discovery covering all 27 live repos.
  * Replace `awk`/`grep` YAML checks in `reusable-provenance.yml` with a strict YAML AST validator blocking `write-all` and flow-mapping writes, set `persist-credentials: false` on every non-push checkout, validate caller input paths (`deny_config`, `manifest_path`), align `SharbhDev` → `Tantrh`, and enforce `/SECURITY.md` in `CODEOWNERS`.

### Five-Wave Execution Order

```mermaid
flowchart LR
  W0["Wave 0: P0 Security & CI Stop-the-Line"] --> W1["Wave 1: Freeze Contracts & Submodule/Game Eviction"]
  W1 --> W2["Wave 2: Shared Micro-Crates & Signed Tools"]
  W2 --> W3["Wave 3: Single-Writer Daemon, Push IPC & Surface Split"]
  W3 --> W4["Wave 4: Cagebench Oracles & Projected Distribution"]
```

* **Wave 0 (Parallel per repo, no file moves):** Close live CI/signing P0s (`hub`, `tantrh`, `.github`, `packages`), runtime P0s (`sharbh`, `netrh`, `shodh`, `prangri`, `shulni`, `gateway`, `catalog`), and `mandrh` P0s (`mn-abi`, `mn-vmm`, `mn-attest`, `mn-k`).
* **Wave 1 (Contract freeze):** Enable submodule bootstrap (`Q1`), evict showcase/game/site crates (`Q2`), lock `mn-abi`, `.cedarschema`, TUF role schema, and retire `wave2` structs.
* **Wave 2 (Foundations):** Land `tantrh-fs`, `tantrh-net-guard`, `tantrh-redact`, audited crypto swaps, and signed `xtask`/`site`/`srx-font` binaries (`Q3`).
* **Wave 3 (Serial within each repo):** `srx-store` → `srxd` → workers → surfaces (`srx`, `srx-web`, `srx-tui`, `srx-mobile`/`srx-pair`, `srx-ui`); `mandrh` crypto → workspace → `mn-k` → `mn-vmm`/`mn-cli`; `shulni` `srx-sn` HIR/MIR → `sn-lsp`/`sn-reg`/`sn-verify`.
* **Wave 4 (Verification & distribution):** Harden `cagebench` receipts/containers, delete `*-alpha` duplicates, and turn on `release-gen` projection across all Linux, macOS, Windows, and POSIX channels (`Q4`).

## Alternatives Considered

### Alternative A: Single Central Issue Tracker in `Tantrh/sharbh`

* **Pros**: One GitHub query lists all findings. Avoids creating labels across 27 repositories.
* **Cons**: Mixes unrelated release cycles, ownership boundaries, and CI checks (`hub`, `gateway`, `packages`, `mandrh`, `shulni`) inside one backlog.
* **Reason for Rejection**: Rejected by author: architectural defects must live inside each owning repository so PR auto-close and repo-scoped triage work natively.

### Alternative B: Coarse Epic-Only Rollup (~20–30 Issues)

* **Pros**: Smaller initial backlog. Fewer GitHub API calls during filing.
* **Cons**: Hides concrete crate-level and module-level defects behind umbrella checklists. Individual crates stay unreviewed or silently skipped.
* **Reason for Rejection**: Rejected by author: requested exhaustive crate-by-crate granular coverage across all 27 repositories.

### Alternative C: File All 431 Raw Audit Findings Verbatim

* **Pros**: Zero curation step between worker runs and GitHub filing.
* **Cons**: Ships duplicate worker pairs (`F-095`/`F-260`, `F-096`/`F-261`, `F-049`/`F-263`, `G-044`/`G-045`, `G-076`/`G-089`, `G-077`/`G-084`), stale or inaccurate claims (`F-299`, `F-300`, `F-004` `disallowed_methods`, `G-026`, `G-080`), YAGNI abstractions, and inflated `P0` severities.
* **Reason for Rejection**: Rejected during EGM Goldfish review: verified, deduplicated, and recalibrated findings down to **408** live issues (`P0=54`, `P1=227`, `P2=127`, `0` duplicates).

### Alternative D: Keep 7 Core Engines in `sharbh` and Archive the 7 Empty Stub Repos (`Q1`)

* **Pros**: Eliminates missing `../../apps/*` build failures on fresh checkouts without running submodule bootstrap. Removes 7 inactive 30-line stub repositories from org maintenance.
* **Cons**: Reverses the planned multi-repo engine layout and merges standalone crates back into `sharbh`'s root workspace.
* **Reason for Rejection**: Rejected by author (`Q1`): keep all 14 separate `apps/*` repositories and enforce automatic submodule initialization in CI and `srx-flow` bootstrap.

### Alternative E: Merge All 7 Active `apps/*` Engines Permanently into `sharbh` (`Q1`)

* **Pros**: Single `Cargo.lock`, atomic cross-crate refactoring, and zero submodule coordination.
* **Cons**: Prevents independent versioning and standalone consumption of `granth`, `shankh`, `sutrh`, `netrh`, `shakh`, `shodh`, and `suchi`.
* **Reason for Rejection**: Rejected by author (`Q1`): preserve standalone `apps/*` repository boundaries with enforced submodule bootstrap.

### Alternative F: Delete Games Entirely or Keep Them Excluded Inside Core Repos (`Q2`)

* **Pros**: Deleting removes ~150k+ lines of maintenance surface permanently. Keeping them in place avoids moving files across repositories.
* **Cons**: Deleting discards working WebGL2 demo code. Keeping games inside `sharbh`, `prangri`, `shulni`, and `mandrh` preserves 4-repo copy drift and keeps non-core crates outside root `clippy`/`cargo-deny`.
* **Reason for Rejection**: Rejected by author (`Q2`): move `*-flagship*`, `*-arcade*`, `*-island*`, `*-site`, and `srx-pitch` into one separate showcase and web repository.

### Alternative G: Cross-Repo Git Dependencies or SHA-256-Locked Copy-Paste (`Q3`)

* **Pros**: Copy-paste keeps each repository nominally "zero-dependency". Full git dependencies reuse code without publishing release binaries.
* **Cons**: Copy-paste caused `hub`'s ARM64 `O_DIRECT` (`0x10000`) bug, `mandrh`'s fail-open `unix_o_nofollow() -> 0`, and drifted redactors/SSRF guards. Full git dependencies recreate `tantrh/tn-site`'s 5-crate `prangri` coupling and risk breaking `ADR-0009` isolation.
* **Reason for Rejection**: Rejected by author (`Q3`): use pinned pure-`std` micro-crates (`tantrh-fs`, `tantrh-net-guard`, `tantrh-redact`) and pinned signed release binaries for `xtask`/`site`/`srx-font`.

### Alternative H: Narrow `v0.0.1` Distribution to Installers, Homebrew, and Scoop Only (`Q4`)

* **Pros**: Smaller release surface and fewer distro-specific CI validators and signing keys while at `v0.0.1`.
* **Cons**: Leaves Debian/Ubuntu (`apt`), Fedora/RHEL/openSUSE (`dnf`/`yum`/`zypper`), Alpine (`apk`), Arch (`pacman`), Nix, Void (`xbps`), Gentoo, Flatpak, Snap, AppImage, and `cargo-binstall` users without native channels.
* **Reason for Rejection**: Rejected by author (`Q4`): include all major Linux, macOS, Windows, and POSIX distribution channels now, projected deterministically from one SSH-signed release envelope.

### Alternative I: Blanket `4 KiB` L3 Stage-2 Tables and Async `tokio` Inside `mn-cli`

* **Pros**: Uniform `4 KiB` page tables simplify range logic. `tokio` provides async primitives for Unix RPC sockets.
* **Cons**: Blanket `4 KiB` L3 mappings multiply guest RAM page-table memory by 512x and hurt TLB hit rates. Adding `tokio` to `mn-cli` increases binary size and runtime overhead unnecessarily for local AF_UNIX control sockets.
* **Reason for Rejection**: Rejected during `egm-design` review: keep `2 MiB` blocks for contiguous guest RAM (using `4 KiB` L3 only on MMIO/boundary pages), and use a bounded thread pool with strict deadlines in `mn-cli`.

### Alternative J: Blindly Offload Blocking `srxd` Calls to `tokio::task::spawn_blocking`

* **Pros**: Quickest syntax change to remove blocking calls from `current_thread` Tokio reactors.
* **Cons**: Moves serialized SQLite locks and long-running subprocess waits onto Tokio's shared blocking pool, risking thread exhaustion under burst load.
* **Reason for Rejection**: Rejected during `egm-design` review: use one dedicated SQLite writer OS thread with a bounded queue and push-based subprocess completion notifications.

### Alternative K: Refactor Oversized Files Before Fixing Ownership and Contracts

* **Pros**: Smaller files appear earlier in the diff.
* **Cons**: Carving `server.rs` (36,172 lines) or `kernel_db.rs` (19,202 lines) into 30 submodules before locking single-writer ownership and push-IPC contracts keeps the same split-brain locks and causes merge conflicts across open dogfood PRs.
* **Reason for Rejection**: Rejected during `egm-design` and `egm-implementation-readiness` reviews: execute Waves 0–2 first, then decompose oversized files in Wave 3.

### Alternative L: Speculative 3-Vendor Hardware TEE Verifiers and `mn-k` Multi-Crate Split

* **Pros**: Targets future confidential-computing and bare-metal modularity goals.
* **Cons**: Writing SEV-SNP, TDX v4, CCA, and SPDM ASN.1/COSE verifiers before hardware is wired adds unverified attack surface. Splitting `mn-k` before gating K0–K48 selftests fragments trap-handler state.
* **Reason for Rejection**: Rejected during `egm-zoom-out` review: fail closed on `AttestTier::ConfidentialRam` and gate K0–K48 selftests first.

--------------------------------------------------------------------------------

## Non-Functional Requirements

* **Security and Privacy:** Zero secrets, private keys, or signing tokens inside unprivileged CI build jobs. Fail closed on absent `ssh-keygen`, missing signatures, unverified TEE quotes, unknown PDF filters, and missing host sandbox primitives. Maintain zero Track A -> Track B dependency (`ADR-0009`).
* **Performance and Latency:** Keep `srxd` idle RSS under `<50 MiB` on a target host with zero `stream.txt` polling and zero `10–50 ms` sleep-polling loops. Keep `2 MiB` Stage-2 blocks for contiguous guest RAM in `mn-k`. Replace `Vec<StreamChunk>` buffering with true streaming.
* **Rollout and Rollback:** Ship Wave 0 P0 fixes as isolated in-place PRs with regression tests before moving files in Waves 1–3 so `git bisect` and rollback stay clean. Maintain one `Cargo.lock` per workspace. Keep `release-gen` dry-run diff verification in CI before flipping static APT/RPM/APK repos live.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Each wave lists the concrete repositories, files, action (`Create`, `Modify`, or `Delete`), rationale, and linked GitHub issue clusters. Do not execute Wave 3 file splits until Wave 0–2 contracts pass CI.

### Wave 0 — P0 Security, Cryptography, Wire-Break, and CI Stop-the-Line

#### 1. `Tantrh/.github` (Modify)
* `.github/workflows/reusable-provenance.yml` — Replace `awk`/`grep` permission checks with a strict YAML AST validator blocking `write-all` and flow-mapping writes (`G-109`). Add `persist-credentials: false` on non-push checkouts (`G-110`). Validate caller input paths `deny_config`, `manifest_path`, and `submodule_paths` (`G-111`).
* `.github/workflows/org-parity-audit.yml` — Replace hardcoded 12-repo GraphQL aliases with paginated `organization.repositories` discovery across all 27 live repos (`G-107`).
* `repos.yaml`, `profile/README.md`, `NOTICE`, `DCO`, `SECURITY.md`, `.github/CODEOWNERS` — Sync inventory to all 27 repos, replace legacy `SharbhDev` identity with `Tantrh`, and enforce `/SECURITY.md` ownership (`G-108`, `G-112`).

#### 2. `Tantrh/hub` (Modify)
* `.github/workflows/pages.yml` — Split into an unprivileged build job (zero signing secrets, pinned `srx-font` binary/SHA replacing mutable `Tantrh/sharbh@main`) and an isolated signing/publish job (`G-066`). Remove `demo-publish` hardcoded `[0x55u8; 32]` fallback and honor `HUB_PAGES_ENABLED` fail-closed (`G-063`).
* `src/publish.rs`, `src/ops.rs`, `src/webfont.rs` — Fix Linux ARM64 `UNIX_O_NOFOLLOW` from `0x10000` (`O_DIRECT`) to `0o100000` (later replaced by `tantrh-fs`) (`G-062`, related `hub#49`, `hub#43`, `hub#41`, `hub#35`).
* `src/main.rs` — Default `now_utc` to `SystemTime::now()` instead of hardcoded `1_800_000_000` (`G-064`).

#### 3. `Tantrh/tantrh` (Modify / Delete)
* `.github/workflows/deploy.yml`, `.github/workflows/parity.yml` — Pin `srx-font` and `wrangler@3` outside live `CLOUDFLARE_API_TOKEN` untrusted checkouts (`G-090`). Delete the 145-line duplicate shell verifier in `parity.yml` and call `tn-site parity --live` (`G-093`).
* `site/_headers` — Add `! Cache-Control` detach rule on `/assets/*` and verify CSP header assertions against preview responses (`G-091`).
* `site/assets/*` (unreferenced files, ~198 KiB) — **Delete** unused static assets (`G-095`).

#### 4. `Tantrh/packages` (Modify)
* `install.ps1` — Pass raw `SHA256SUMS` bytes (not string-piped lines) to `ssh-keygen -Y verify` (`G-113`).
* `install.sh`, `install.ps1` — Default `REQUIRE_SIG=1` / `$RequireSig=$true` (fail closed without `ssh-keygen`), enforce TLS 1.2+, validate `--tag`/`-Tag` as strict SemVer, and filter prereleases safely (`G-115`, `G-116`, `G-117`).

#### 5. `Tantrh/gateway` (Modify)
* `src/server.rs` — Scope `upstream_key_for` strictly per `(provider_id)` so fallback never leaks primary keys to third-party hosts (`G-052`). Retry transient TCP accept errors with backoff (`G-056`). Move `GET /metrics` to loopback-only or authenticated listener (`G-060`).
* `src/billing.rs` — Namespace `reservations` and eviction queue by `(tenant_id, idempotency_key)` (`G-053`, related `gateway#26`, `gateway#38`). Include `max_completion_tokens` and `n` in reservation math (`G-054`, related `gateway#36`).
* `src/stream.rs` / admission handler — Enforce idle-frame timeouts on `BlindSseStreamBody` (`G-055`), run admission checks before buffering `16 MiB` bodies (`G-058`), and swap `key_shards` + tenants atomically via `Arc<RuntimeSnapshot>` on `SIGHUP` (`G-057`).

#### 6. `Tantrh/catalog` (Modify / Create)
* `schemas/srx.cedarschema` (**Create** — synced/pinned copy exported from `sharbh/crates/srx-policy`).
* `policies-cedar/*.cedar` (all 13 files) — Align actions/entities to `Srx` namespace with `@id(...)` (`G-097`, `G-104`). Remove broad `permit` from `enterprise-mdm.cedar` (`G-098`). Deny unpinned tool calls in `mcp-readonly-tools.cedar` (`G-099`). Close fail-open bounds in wasm/airgap/kiosk packs (`G-101`).
* `.github/workflows/ci.yml` — Pin hardened `Tantrh/hub` commit SHA, add `--artifacts-dir .`, and validate all 8 origins (`G-103`).
* `skills/atomic-worktree.md` — Rename `## Steps` to `## Checklist` (`G-106`).

#### 7. `Tantrh/sharbh`, `apps/*`, `prangri`, `shulni`, `mandrh` P0 Fixes (Modify)
* `sharbh/vendor/zed-font-kit/Cargo.toml`, `src/sources/fs.rs` — Fix Windows `cfg` compilation break (`F-002`).
* `sharbh/crates/srx-proto/src/surfaces.rs`, `src/ptc.rs` — Resolve `WORKER_ID` collision on `0x...0007` (`F-012`).
* `sharbh/crates/srx-proto-sys/src/windows.rs` — Hash raw Windows SID instead of truncating (`F-010`) and return explicit timeout/unsupported error (`F-011`).
* `sharbh/crates/srx-sandbox/src/`, `crates/srx-sandbox-sys/src/` — Stop advertising `Strict` without real kernel confinement; return explicit `BestEffort`/`Unsupported` (`F-043`, `F-047`).
* `sharbh/crates/srx-pty-sys/src/`, `crates/srx-pty/src/vt.rs`, `src/server.rs` — Fix Windows `!Send`/`!Sync` ConPTY (`F-045`, `#2478`), `CREATE_SUSPENDED` JobObject order + argv quoting + `HPCON` leak (`F-048`), route `AlacrittyVtBackend` through `StreamSanitizer` (`F-259`), and unify handover/SHM opcodes & RPC codec (`F-049`).
* `sharbh/crates/srx-verify/src/` — Drain child stdout/stderr concurrently with hard timeouts to prevent pipe deadlock (`F-039`).
* `sharbh/crates/srxd/src/lib.rs` — Offload blocking SQLite/file-lock/`Child::wait` calls off `current_thread` Tokio reactor (`F-053`, `#2168`).
* `sharbh/crates/srx-agent/src/`, `crates/srx-voice/src/`, `crates/srx-computer/src/`, `crates/srx-pair/src/`, `crates/srx-debug/src/` — Reject non-zero-byte mock signature checks (`F-079`, `F-111`), stop trusting caller `permission_granted: bool` and untargeted input injection (`F-113`), replace global unauthenticated `FRAME_STATE` (`F-116`), and remove hardcoded zero-key Cedar / `OperatorSigned` (`F-102`).
* `sharbh/crates/srx-webview/src/` — Route `TierAViewportOpen` through `OriginTierRouter`, SSRF checks, vault blocklist, and proxy (`F-134`). Block raster opcodes in `WebviewRole::Browser` (`F-136`).
* `sharbh/crates/srx-web/src/server.rs` — Authenticate all 13 exposed GET routes, remove hardcoded `"Operator"`, stop rendering raw `session_token` into HTML, and fix `derive_ephemeral_bytes` CSPRNG fallback (`F-148`, `F-152`).
* `sharbh/crates/srx-editor/src/`, `crates/srx-index/src/` — Confine and cap `read_workspace_file` (`F-096`), and stop `open_or_rebuild` from silently wiping user SRS/transcripts/CAS blobs (`F-109`).
* `sharbh/crates/srx-kernel/src/`, `crates/srx-mobile/src/`, `crates/srx-bots/src/`, `tools/srx-pqc-sys/src/` — Replace custom X25519, BLAKE3 XOF-XOR cipher, and Keccak/SLH-DSA with `ring`/`aes-gcm-siv`/`subtle`/`zeroize` (`F-028`, `F-087`, `F-141`, `F-154`).
* `apps/netrh/src/hooks.rs`, `src/pdf.rs`, `src/browser_core.rs` — Fix `K-INV-12` prefix/case/BiDi checks (`F-278`), reject unknown PDF `/Filter` instead of `break` (`F-279`), preserve port/scheme on `PinnedLoopback` (`F-280`).
* `apps/shodh/src/disasm.rs` — Replace partial `scrub_debug_secrets_pure` with canonical `K-INV-12` redactor (`F-289`).
* `prangri/crates/pn-platform/src/state.rs`, `crates/pn-sbc/src/`, `crates/pn-widgets/src/` — Fix Linux `O_NOFOLLOW`/`O_NONBLOCK` tables returning `0` or wrong arch flags (`F-187`), and block Band-1 `AlertDialog` from piercing Band-2 `SafetyModal` `inert` barriers (`F-201`).
* `shulni/crates/sn-sys/src/`, `crates/sn-bridge/abi/ropey_buffer.h`, `crates/sn-reg/src/` — Replace un-audited custom PQC/timing code (`F-222`, `F-223`), fix C11 slice-pointer ABI (`F-240`), and require signed immutable registry/depot manifests (`F-243`).
* `mandrh/crates/mn-abi/src/`, `crates/mn-vmm/src/viewport_vsock.rs`, `src/proxy_airlock.rs`, `crates/mn-attest/src/`, `crates/mn-cli/src/rpc_router.rs`, `crates/mn-k/src/` — Unify `EXT_TAG_MANDRH_ATTEST` (7 B header) and `EXT_TAG_TRACE_CTX` codecs (`G-001`, `G-002`), enforce real attestation digest + vsock credits (`G-009`), harden SSRF/vault checks (`G-010`), replace custom BLAKE3 XOR ciphers and fail closed on `ConfidentialRam` (`G-018`, `G-019`), verify `SO_PEERCRED` + atomic `0o600` socket + gated `pcr11` (`G-026`), exclude hypervisor/MMIO holes from Stage-2 while retaining `2 MiB` RAM blocks (`G-034`), route IPC via `CapRing` with VMID checks (`G-035`), and replace `UnsafeCell` globals with IRQ-safe locks (`G-036`).

### Wave 1 — Contract Freeze, Submodule Bootstrap, and Showcase Eviction

* `sharbh/tools/srx-flow/src/`, `sharbh/.github/workflows/*` (**Modify**) — Auto-initialize all 14 `apps/*` submodules (`git submodule update --init --depth 1`) and fail fast with clear setup diagnostics if missing (`Q1`, `F-001`).
* `sharbh/tools/srx-xtask/src/wall.rs`, `sharbh/Cargo.toml` (**Modify**) — Mark `bhedh`, `chitr`, `kramh`, `sabha`, `sarni`, `swarh`, `vyuhh` as explicit `deferred-stub` excluded repos (`Q1`, `F-299`).
* `sharbh/crates/{srx-docgen,srx-dossier,srx-flow,srx-font,srx-research,srx-site,srx-track,srx-xtask}/` (**Delete**) — Remove 8 empty orphaned directories (`F-003`).
* **New repo `Tantrh/showcase` (Create) / `sharbh`, `prangri`, `shulni`, `mandrh`, `tantrh` (Delete/Modify)** — Move `*-flagship*`, `*-arcade*`, `*-island*`, `*-site`, `srx-pitch`, and `pn-web` marketing SSR out of core repos (`Q2`, `F-169`, `F-202`, `F-219`, `F-255`, `G-050`, `G-051`). Delete duplicate 12,522-line `icons/` copies in `prangri`, `shulni`, and `mandrh` (`F-217`, `F-251`, `G-046`). Delete `tantrh/crates/tn-site`'s 5-crate `Tantrh/prangri` git dep (`G-092`).
* `sharbh/crates/srx-policy/` (**Modify**) — Export canonical `.cedarschema` release artifact consumed by `Tantrh/catalog` CI (`G-097`).
* `prangri/wave2/` (**Modify / Delete**) — Retire `wave2` structs superseded by `wave3`, collapse `MorphPolicyEngine` + `FidelityPolicyKernel`, and generate C11 headers + Rust PODs from one schema (`F-176`, `F-191`, `F-214`, `F-216`).
* `hub/src/` & `catalog/` (**Modify**) — Isolate online TUF role keys from offline quorum `root` keys, enforce `version >= 1` + dual-signed root rotation, and resolve `HubDisplayShardDigest.gzip_bytes` semantics (`G-065`, `G-067`, `G-068`, `G-102`).
* `sharbh/Cargo.toml`, `prangri/Cargo.toml`, `shulni/Cargo.toml`, `mandrh/Cargo.toml` (**Modify**) — Move remaining excluded security-critical crates (`srx-pqc-sys`, `pn-ffi`, `sn-verify`, `mn-guest-init`, safe `mn-k` modules) under root `resolver = "3"` lint and `cargo-deny` gates (`F-004`, `F-179`, `F-228`, `G-004`, `G-005`, `G-015`, `G-037`).

### Wave 2 — Shared Pure-`std` Micro-Crates and Signed Release Tools

* `tantrh-fs` (**Create**) — Verified `O_NOFOLLOW`/`O_NONBLOCK`/`O_CLOEXEC` (compile-error on unknown Unix targets), ancestor symlink check, atomic write-rename, executable-bit `PATH` lookup. Wire into `sharbh`, `prangri`, `shulni`, `mandrh`, `hub`, and `cagebench` (`G-062`, `G-049`, `G-012`, `G-013`, `G-078`, `F-187`).
* `tantrh-net-guard` (**Create**) — Canonical hostname normalization, IPv4-mapped IPv6/ULA/NAT64/CGNAT/loopback/RFC1918 blocklist, vault blocklist, post-DNS IP pinning. Wire into `sharbh`, `netrh`, `sutrh`, `shakh`, `mandrh`, `gateway`, and `hub` (`G-010`, `G-059`, `G-070`, `F-277`, `F-283`, `F-287`).
* `tantrh-redact` (**Create**, `no_std` + `alloc`) — Single `K-INV-12` prefix table, `is_invisible_format`, ANSI/CSI/OSC stripper, `is_windows_reserved_device_name`. Wire into `sharbh`, `apps/*`, `prangri`, `shulni`, and `mandrh` (`F-094`, `F-120`, `F-264`, `F-275`, `F-278`, `F-289`, `F-293`, `F-294`).
* **Audited crypto swap:** Replace custom `sha256.rs` in `hub/tools/release-xtask`, `mandrh/crates/mn-vmm`, and `tantrh/crates/tn-site` with `sha2` (`G-017`, `G-071`, `G-094`). Replace `sutrh` FNV-1a CAS digest with SHA-256/BLAKE3 (`F-273`).
* **Signed tooling binaries:** Publish versioned SSH-signed `srx-font`, `srx-xtask` core checks, and unified site verifier; delete SHA-256-locked copied `.rs` files (`learn_core`, `refcheck_core`, `agents_core`) and `#[path]` cross-crate includes (`F-005`, `F-158`, `F-218`, `F-254`, `G-047`, `G-049`).

### Wave 3 — Single-Writer Daemon, Push IPC, Compiler & Surface Decomposition (Serial Per Repo)

* `sharbh/crates/srx-store/src/kernel_db.rs` (**Modify / Split**) — Dedicated SQLite writer OS thread with bounded queue + oneshot replies, table-driven migrations, single lock ownership, native CoW backup, `synchronous = FULL` on durable DBs only. Remove direct RW SQLite opens from `srx`, `srx-web`, `srx-verify`, `srx-oracle`, and `srx-editor` (`F-033`, `F-034`, `F-035`, `F-054`, `F-058`, `F-095`, `F-151`).
* `sharbh/crates/srxd/src/lib.rs` (**Modify / Split**) — Replace `stream.txt`/`events.jsonl` polling with multiplexed `CMD_EVENTS_SUBSCRIBE` stream, split 354-arm `match` into domain `rpc/*` modules after freezing `srx-store` traits (`F-052`, `F-055`, `F-056`).
* `sharbh/crates/{srx-llm,srx-agent,srx-relay,srx-collab,srx-lsp,srx-index,srx-debug,srx-dream}/` (**Modify**) — True streaming `LlmTransport::stream` (`F-073`), delete duplicate 3.3k-line LSP in `srx-index` (`F-099`), remove sleep-polling loops (`F-064`, `F-081`), gate `--self-test`/stubs behind `#[cfg(test)]` (`F-085`, `F-105`, `F-112`, `F-115`), consolidate HTTP/IPC server logic (`F-062`, `F-147`).
* `sharbh/crates/{srx,srx-web,srx-tui,srx-mobile,srx-ui}/` (**Modify / Split**) — Split `srx/src/main.rs`, `srx-web/src/server.rs`, `srx-tui/src/runtime.rs`, and `srx-ui/src/gpui/actions.rs` using typed `CommandId` enums and domain slices (`F-057`, `F-128`, `F-130`, `F-138`, `F-147`).
* `shulni/crates/{srx-sn,sn-lsp,sn-verify,sn-reg}/` (**Modify**) — Populate typed HIR/MIR inside `FnIr` (`F-230`), enable IR/SCC memoization for `sn-lsp` (`F-233`, `F-237`, `shulni#333`), isolate `sn-verify` from compiling native C11 inside `pub mod soundness` (`F-247`), and fix `sn-reg` semver selection (`F-244`).
* `mandrh/crates/{mn-k,mn-cli,mn-init,mn-guest-init,mn-sim}/` (**Modify**) — Gate K0–K48 selftests out of `kmain` (`G-039`), save all 31 GPRs/EL1/CNTV state (`G-040`, `G-041`), implement real PID 1 mounts/reaping (`G-014`), fix `mn-sim` fake-green `no_std_zero_alloc_verified = true` (`G-008`), and harden `mn-init` opens/polling (`G-013`).

### Wave 4 — `cagebench` Oracles and Projected Full-Matrix Distribution

* `Tantrh/cagebench` (**Modify**) —
  * `src/probes.rs`, `src/report.rs`, `src/runner.rs`, `src/main.rs` — Default Tier B2 probes to `Opaque`, isolate per-probe canary tokens, verify `merge_host_trials` hashes across all trials, route all exports through `verify_receipt_file` with aligned `cagebench.receipt/v1` SSHSIG namespace, drain pipes concurrently with process-group timeout kill, and reject missing-value CLI flags (`G-073`, `G-074`, `G-081`, `G-083`, `G-084`, `G-089`).
  * `Containerfile`, `Containerfile.cohort`, `Cargo.lock`, `flake.lock` — Digest-pin base images, commit lockfiles, run non-root, remove pipe-to-shell and `|| echo WARN` (`G-072`, `G-075`, `G-082`).
* **Single-Source Release Envelope & `release-gen` (`Tantrh/packages`, `homebrew-tap`, `scoop-bucket`, `sharbh`):**
  * `tools/release-gen/` (**Create** in workspace-locked Rust) — Reads one SSH-signed release envelope (`release-envelope.yaml` + `SHA256SUMS` + `SHA256SUMS.sig`) and deterministically projects:
    * Static repos: `apt/` (`Packages`, `Release`, `InRelease`), `rpm/` (shared `dnf`/`yum`/`zypper` `repodata/repomd.xml` + `.repo`), and `apk/` (`APKINDEX.tar.gz`).
    * `Tantrh/packages`: `aur/*-bin/{PKGBUILD,.SRCINFO}`, `flake.nix` + committed `flake.lock` + `nix/*.nix` (`meta.mainProgram`, `autoPatchelfHook`/musl), `xbps/*/template`, `gentoo/` overlay (`.ebuild`, `Manifest`, `metadata/layout.conf`), `winget/`, `chocolatey/` (fix WOW64 ARM64), `install.sh`, `install.ps1`.
    * `Tantrh/homebrew-tap`: `Formula/*.rb`, `Casks/*.rb` (`depends_on macos: ">= :sonoma"`), **delete** 6 identical `*-alpha` duplicates (`G-124`, `G-126`, `G-128`).
    * `Tantrh/scoop-bucket`: `bucket/*.json` (aligned `-rN` `checkver` + SHA-256), **delete** 5 identical `*-alpha.json` duplicates (`G-129`, `G-130`, `G-131`).
    * Universal Linux desktop bundles: `appimage/` (`.AppImage`, `.zsync`), `flatpak/` (manifest + host-spawn notice), `snap/snapcraft.yaml` (`classic` confinement).
    * Rust crate manifests: synced `[package.metadata.binstall]` blocks across published `Cargo.toml` files.
  * `.github/workflows/ci.yml` across `packages`, `homebrew-tap`, and `scoop-bucket` — Run `dpkg-deb`/APT, `rpm`/`repomd`, `apk`, `brew audit --strict`, Scoop schema, Nix flake check, AUR, WinGet, `xbps`/Gentoo lint, and `ssh-keygen -Y verify` against the signed envelope (`G-121`, `G-125`, `G-131`).

### Verification Plan

* **Build & Workspace Resolution:** Fresh clone with zero manual submodule steps passes `git submodule update --init --depth 1`, `cargo check --workspace` (macOS, Linux, Windows), `cargo clippy --workspace --all-targets`, and `cargo deny check` across `sharbh`, `prangri`, `shulni`, `mandrh`, `hub`, `gateway`, and `cagebench`.
* **Security & Contract Gates:**
  * Zero open `severity:P0` issues across all 27 `Tantrh` repositories (`gh issue list --label severity:P0 --state open`).
  * Automated cross-repo tests pass for `mn-abi` ↔ `srxd` TLV byte lengths, `catalog` 13/13 Cedar packs against exported `.cedarschema`, `hub` TUF real-clock expiry + role isolation, `tantrh-fs` ARM64 `O_NOFOLLOW`, `tantrh-net-guard` IPv6/CGNAT/trailing-dot SSRF suite, and `tantrh-redact` `K-INV-12` corpus.
  * Zero mutable `@main` checkouts in any workflow holding signing keys or cloud tokens.
* **Runtime & Performance Verification:**
  * Measured `srxd` idle RSS `<50 MiB` on target host with zero `stream.txt` polling loops.
  * `srx-web` returns `401` on all 13 previously unauthenticated GET routes; `gateway` rejects cross-provider key fallback and isolates `Idempotency-Key` per tenant.
* **Distribution Verification:**
  * `release-gen --check` produces zero diff across all projected Linux (`apt`, `dnf`/`yum`/`zypper`, `apk`, `pacman`/AUR, `nix`, `xbps`, Gentoo, `Flatpak`, `Snap`, `AppImage`, `cargo-binstall`), macOS (`homebrew-tap`), Windows (`scoop-bucket`, `winget`, `chocolatey`), and POSIX (`install.sh`, `install.ps1`) manifests.
  * `install.sh` and `install.ps1` fail closed when `ssh-keygen` or a valid signature is missing and pass raw-byte verification against signed test fixtures.

--------------------------------------------------------------------------------

## Research Evidence Base

| Paper | Relation | Domain | Relevance to This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Minimal microkernel boundaries ground single-writer `srxd`, push IPC, and `mn-k` TCB reduction. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Fail-safe defaults ground Wave 0 removal of fail-open sandboxes, `REQUIRE_SIG=0`, demo keys, and unauthenticated routes. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` grounds pinned `.cedarschema` validation and forbid-only `enterprise-mdm.cedar` overlays in `Tantrh/catalog`. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` capability separation grounds `PolicyGate`, `tantrh-net-guard`, and split build-vs-sign CI jobs in `hub` and `tantrh`. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Bidirectional Unicode threats ground one canonical `tantrh-redact` sanitizer across all repositories. |

--------------------------------------------------------------------------------

*Drafted with EGM*
