# Changelog

All notable changes to Sharbh appear in this file.

The format follows Keep a Changelog (`https://keepachangelog.com/en/1.1.0/`).
This project follows SemVer (`MAJOR.MINOR.BUGFIX`). It starts at `0.0.1` in `VERSION`.

## [Unreleased]

### Added

* Added `cargo xtask version {show,check,sync}`, root/workspace/lockfile/backlog drift checks, `VERSION_INVALID` validation in `srx-docgen`, and the hard Usable ADE Readiness Gate blocking `>= 0.1.0-alpha.1` until core Desktop/TUI ADE crates and backlog tasks complete.
* Added `crates/srx-icons` (`53` semantic glyphs, WCAG AA/AAA palette tokens, BMP/ASCII fallbacks, and reduced-motion mapping) and `crates/srx-editor` (`ropey 1.6` buffer, `ADR-0004` offsets, `FenwickHeightIndex`, modal engine, line diff, `HashAnchoredAnnotation`, `TokenStore`, and search). Extended the CI dependency wall across `srx-icons` and `srx-editor`.
* Added `dossiers/kaku/README.md` (`tw93/Kaku`, `MIT`, `Supersede`). The catalog now holds `450` dossiers (`185 Supersede`, `60 Foundation`, `158 Interop`, `47 Disqualified`).
* Added bounded `OSC` parsing (`133`, `7501`, `7577`, `8`) and `DEF-001` wire/OSC fuzz tests in `srx-proto`. Extended the POSIX-portable `K-INV-15` CI wall across `srx-proto`, `srx-kernel`, and `srx-store`, and closed `DEF-001`.
* Added standalone zero-dependency `crates/srx-flow` (`scripts/flow.sh`) for persistent worktrees, single-writer bisecting Refinery queues, `CHANGELOG.d/` fragment folding, isolated Refinery build targets with optional `sccache`, Gate 1 dependency checks, SHA-256 wave promotion manifests, `AdeSpanEvent` JSONL with secret redaction, and `.githooks/{pre-commit,pre-push,reference-transaction}`.
* Added dynamic `.srx/ste-glossary.toml` banned-term loading and the `DEFERRED.md` non-increasing open-row gate (`srx-docgen deferred-check`), and wired `srx-flow` checks and `cargo-deny` into `.github/workflows/docs.yml`.
* Added pre-kickoff supply-chain and meta-tooling baseline (`deny.toml`, `.srx/ste-glossary.toml`, `rust-toolchain.toml`, `DEFERRED.md`), synced `srx-track` across all `449` dossiers, and added `srx-track`, TOML/SVG, and `cargo-deny` CI checks.
* Completed live GitHub GraphQL enrichment of `272` tail repos from `andyrewlee/awesome-agent-orchestrators`. All three Tier-1 sources now reach `100.0%` verified accounting (`449` total: `184 Supersede`, `60 Foundation`, `158 Interop`, `47 Disqualified`). Added `16` standalone dossiers, routed `249` repos into verdict-homogeneous clusters, and logged `6` `GONE` plus `8` alias rows.
* Added 22-source, `2,114`-repo index-first research rerun (`dossiers/sources.md`) and `50` standalone dossiers (`Canario`, `OpenChamber`, `OpenDesign`, `DESIGN.md`, `nvx`, `Herdr`, `OrcaReplay`, `Crit`, `Plannotator`). Added `19` verdict-homogeneous clusters and `12` stale refreshes (`433` total: `171 Supersede`, `60 Foundation`, `155 Interop`, `47 Disqualified`).
* Added `adr/microvm.md` (`ADR-0008`: out-of-process `microsoft/nvx` `Interop` for Windows `WHP` `Tier1MicroVm`, zero `GPL-2.0` kernel bundling).
* Added `design/renderer.md` detailing the two-stage `StranglerSeam`, 10-primitive `SrxDisplayList`, two-module `srx-web` split, and `W1`–`W5` GUI benchmark plan.
* Folded `12` Goldfish-verified contracts into `specs/` and `features/`. Covers `Invariant 3c` instruction-file protection, `INV-SURF-24` Punycode/`OSC 8` anti-spoof, Composer-State Guard, orphan MCP reap, `DESIGN.md` loader, and `V-INV-21` proof bundle. Adds replay tape, `LoopThrashGuard`, `file_edit_intents`, delta symbol index, `PolicyMode::Observe`, and `VER-SURF-57..59`. `VERSION` remains `0.0.1`.

* Added `dossiers/opentunnel/README.md` (`anomalyco/opentunnel`, `MIT`, `Supersede`). The catalog now holds `347` dossiers (`109 Supersede`, `57 Foundation`, `137 Interop`, `44 Disqualified`).
* Added blind-TLS port-443 SNI fallback specifications to `features/surfaces.md`, `features/collaboration.md`, and `features/matrix.md`.
* Added TV 10-foot interface (`srx-tv` and `scripts/tv.sh` for tvOS, Android TV, and Linux/Web kiosk), completing all six first-party surfaces.
* Added `features/frontier.md` and Section `1.18` in `features/matrix.md` (`101` rows total) covering 30 multi-surface tool families and 10 frontier capabilities.
* Added `features/defaults.md` codifying the principle of sensible defaults (zero-config startup, fail-closed precedence, progressive disclosure) and expanded `features/matrix.md` to `102` rows across `14` subsystem specs.
* Added clean-room pure-Rust routed remote compute (`srx compute` and `srx-remote`) to `features/compute.md`, `features/defaults.md`, `features/workloads.md`, and `features/matrix.md` (`106` rows total).
* Added nine normative Rust crate specifications and index in `specs/README.md` (`/egm-draft`), covering `proto`, `kernel`, `sandbox`, `pty`, `compute`, `agent`, `collab`, `surfaces`, and `verify`.
* Added `features/wishlist.md` with `84` sourced 2025–2026 internet ADE feature demands (`18` net-new, `16` partial) and `12` rejected anti-features.
* Folded all `14` wishlist gaps (`W-01`–`W-14`) and `12` upgrades (`U-01`–`U-12`) into `features/matrix.md` Section `1.19` and eight normative `specs/*.md` files.
* Published and approved master architecture document in `design/architecture.md` after 2-wave `/egm-review` (8 Wave-1 + 2 Wave-2 Goldfish audits) and cross-spec reconciliation. `VERSION` remains `0.0.1`.
* Added `16` Track 6 AppSec, code-quality, and CNAPP dossiers (`sonarqube`, `wiz`, and `14` peers). Refreshed `coderabbit` (`363` total: `114 Supersede`, `59 Foundation`, `145 Interop`, `45 Disqualified`).
* Folded 7-lens `/egm-brainstorm` AppSec contracts into `features/{matrix,security,verification}.md`, `specs/{verify,sandbox,agent}.md`, and `design/architecture.md` (`V-TEST-31..38`, `V-IDX-06`, shared secret matcher, 3-state reachability, `srx-advisory.db`, `CodeGraph`, package/build confinement).
* Added `design/roadmap.md` (`v0.1.0`–`v1.0.0`, `15 + 11 + 8 + 5 = 39` crates) and closed `Q5` (`Unicode-3.0` transitive data-table crates only, with `NOTICE` attribution). Fixed `WriteFile` Invariant 3c, `V-TEST-38`, and `V-IDX-06`. `VERSION` remains `0.0.1`.
* Folded 7-lens `/egm-brainstorm` Desktop GUI stack across specs, ADRs, design, iconography, features, and packaging (`41` crates: `15 + 13 + 8 + 5`). Added `wasm32`-clean `srx-kit`, dev/CI UDS `srx-drive`, `gpui_platform_apple` `cbindgen` patch, and throttled built-in `AccessKit`. Removed `v0.2.0` in-process OS WebViews (`srx-webview` in `v0.3.0`). Added `PackedViewportFrameV1` (`PTY-17`), 3-tier `ChangeId` provenance (`ReadProvenance`), `INV-GUI-01..12`, `VER-SURF-26..36`, and WCAG/IME/keybinding fixes. `VERSION` remains `0.0.1`.
* Added `scripts/sharbh.wxs` (WiX v4 per-user MSI definition for the `13` `v0.2.0` desktop runtime binaries, excluding `srx-drive.exe` and `srx-wasm.exe`).
* Added `features/voice.md` and `scripts/relay.sh`. Folded all 4 `/egm-brainstorm` subsystem waves plus Desktop GUI UX/DX contracts (`A1`–`A4`, historical `41`-crate slice: `16 + 12 + 5 + 8`). `VERSION` remains `0.0.1`.
* Re-sliced Sharbh after 7-lens ORCA-core + Mobile `/egm-brainstorm` (`44` crates: `25 + 9 + 2 + 8`). `v0.1.0` (`0A`–`0E`) ships a 3-OS Desktop + TUI + Mobile/Relay ADE (`srx-ui`, `srx-editor`, `srx-kit`, `srx-vcs`, `srx-mcp`, `srx-relay`, `srx-mobile`). Added `srx-webview` (`v0.2.0`), `srx-bots` (`v0.2.0`), and `srx-computer` (`v0.4.0`); moved `srx-voice` to `v0.4.0`. `VERSION` remains `0.0.1`.
* Added unified `ByoExecutionTier` (`NativeCedar`, `ByoProxyInjected`, opt-in `ByoOAuthEscrow`), `FencedSessionPivot`, `WorkspaceKind`, `WorkerLifecycle`, `HashAnchoredAnnotation`, `OwnedIpcHandle`, `SocketOwnershipProbe`, and `srx-kernel.db` ORCA/bot tables (`50` tables total across `user_version = 1..4`).
* Added standalone zero-dependency documentation tool `crates/srx-docgen`, `scripts/docs.sh`, `.githooks/pre-commit`, and `.github/workflows/docs.yml`. Auto-syncs guarded `<!-- srx:sync:* -->` blocks and checks headers, links, anchors, Mermaid, arXiv links, verdicts, and ASD-STE100 style.
* Added `features/freeze.md` locking the pre-code feature freeze (`FF-001`–`FF-120` plus `26` refused anti-features) across `ORCA`, `RSCode`, and `OpenCode v2.6.4`. Expanded `specs/{surfaces,agent,kernel,collab,compute,pty}.md` with `srx-webview`, `srx-design`, `srx-computer`, `srx-bots`, `srx-relay`, `srx-remote`, `ForgeProvider`, and RSCode perf gates. Added `4` `STRICT` `srx-kernel.db` tables (`54` tables across `user_version = 1..4`, plus `7` frozen `srx-audit.db` tables). `VERSION` remains `0.0.1`.
* Added `features/plan.md` defining Git-native Markdown + Mermaid project management (`plan/tasks/<key>.md`, `plan/epics/<key>.md`, `<!-- srx:plan:meta -->` fenced `toml` block, disjoint `<!-- srx:plan:start:* -->` markers, `Refinery` merge-boundary `plan/README.md` sync, `srx plan` CLI, `v0.1.0` lean wedge, `v0.2.0` interactive Kanban + off-thread Sugiyama DAG + one-way tracker import, and `v0.3.0` sharded `loro` CRDT subsuming `refs/sharbh/{issues,boards}/*`). Folded `FF-126`–`FF-131`, `plan_exec_links` (`54` `srx-kernel.db` tables: `46 + 3 + 1 + 4`), `PlanEngine`, `CAP_PLAN_V1`, `0x0130..=0x013F`, `Cedar` Invariant 3c `plan/**`, `DispatchPlanTask`, `ICONOGRAPHY.md` task glyphs, and `srx-docgen` fence/header guards. `VERSION` remains `0.0.1`.
* Marked `e-v02-bots-dream` as `done` after `t-crate-srx-bots` and `t-crate-srx-dream` merged onto `main`.
* Added four epics: `e-v03-collab-web`, `e-v04-remote-cluster`, `e-v04-voice-computer`, and `e-v04-debug-wasm`.
* Added ten tasks covering all remaining roadmap crates (`srx-collab`, `srx-web`, `srx-remote`, `srx-cluster`, `srx-telemetry`, `srx-voice`, `srx-computer`, `srx-debug`, `srx-wasm`, `srx-wit`) and all `22` `v0.3.0` and `v0.4.0` freeze IDs.
* Kept `VERSION` at `0.0.1` and left `v0.2.0` `p1` tasks as the highest-priority ready work.
* Wired `srx plan check` with cycle, unresolved-edge, duplicate, kind-mismatch, oversized-document, and `PLAN_CONFIG_WEAKEN_DENIED` diagnostics (`t-cli-plan-sync`).
* Added edge-complete `srx plan graph` and atomic `srx plan sync [--dry-run|--check]` with `build_plan_edges` and `sync_readme_guarded_blocks`.
* Implement audited `AgentMode` transitions and read-only tool allowlists in `Plan` and `Explore` modes (`FF-019`).
* Implement the `/goal` autonomous loop with explicit opt-in, clamped caps, `BreakerLedger` checks, and edit-revert checks (`FF-023`). Add integrity-checked atomic snapshots.
* Implement read-only `/btw` side queries with `CacheRetention::None`, zero tool calls, and zero transcript mutation (`FF-024`).
* Implement proportional compaction with pinned Zone 0 entries, three-lane taint isolation, and four shrink retries on overflow (`FF-026`).
* Harden `BuiltinWorkspaceTools` against dangling symlinks, unsandboxed commands, secret leaks, and non-atomic writes.
* Add `compaction-budget` and `mode-check` subcommands to `srx-agent`.
* Shipped `24` read-only declarative bot templates and Ed25519-signed `@mention` group rooms with monotonic taint propagation (`FF-099`).
* Added `SOUL.md` and `MEMORY.md` trust-rank loading, read-only `Look Around`, and zero-tool `Memory Upkeep` with hard token caps (`FF-100`).
* Added OpenClaw, Hermes, and OpenBot importers that refuse databases, `chat.db`, private keys, and cookie stores before scrubbing secrets (`FF-101`).
* Added constant-time `subtle` HMAC-SHA256 webhooks with replay windows and offline `bot-eval` fixtures (`FF-104`).
* Added `srx-proxy --broker` token indirection, opt-in iMessage `Interop` guards, `local_automations` rate-limit gates, and `srx-relay` `BotDeliver`/`BotPoll` bridge queues (`FF-034`, `FF-102`, `FF-103`).
* Added `LocalCrdtStore` with deterministic `(lamport, peer_id, op_id)` merge, `srx:pins:v1`, compensating undo barriers, and anti-bomb guards (`COL-01`, `CLB-01`, `CLB-10`).
* Added `PlanShardIndex` with pinned genesis commits, `<= 8` hot prose shards, DFS-order-independent Tarjan SCC cycle quarantine, and `export_materialize` (`FF-131`, `CLB-03`).
* Added `SignedCobStore` and `PeerRegistry` enforcing `SSHSIG` signatures, causal peer revocation, and review badge attachment (`CLB-02`, `CLB-03`).
* Added `LocalBlobSwarm` enforcing `<= 2048 B` `BEP 52` Merkle pointers, `BEP 27` private locks, and `AirgapLocal` disabling of `BEP 5` and `BEP 14` (`COL-02`, `CLB-04`).
* Added 12-byte WAN framing, blind mailboxes, `/teleport` manifests, SDP glare resolution, `CollabDb`, and `KernelOfflineSyncReplay` over `sync_queue` (`CLB-07`, `CLB-08`, `W-13`).
* Switch workspace `ropey` to LF-only mode (`default-features = false, features = ["simd"]`) to match `tree-sitter` rows.
* Add `byte_to_line`, `byte_to_line_byte_col`, and `line_byte_range` to `TextBuffer` with `O(log N)` `RopeBuffer` overrides.
* Fix CRLF and LF serialization across chunk boundaries, prevent double BOMs, and normalize multi-cursor state (`FF-041`, `FF-124`).
* Add bounded inline word diff on UAX #29 boundaries, deduplicate moved blocks, and re-anchor annotations with outward BLAKE3 hashes.
* Update `TokenStore` to reject stale revisions and keep blocked spans intact. Add `tokens_in_range`, atomic `apply_batch`, and `TokenizeCursor` (`FF-042`).
* Gate `std::time::Instant` off `wasm32` and add `extract_syntax_tokens`. Update `native_ts::to_input_edit` to call `byte_to_line_byte_col` (`O(log N)` on `RopeBuffer`).
* Add pre-compiled `GlobPattern`, `GlobFilterSet`, `GitIgnoreRules`, binary detection, bounded previews, and `search_workspace_source` (`FF-043`).
* Mark epic `e-cp0c-selfhost` (`8/8`) as `done` and set epic `e-cp0d-desktop` to `todo`.
* Split `crates/srx-lint/src/` into `dict.rs`, `mask.rs`, `rules.rs`, `selftest.rs`, `sarif.rs`, `lib.rs`, and `main.rs` (`FF-057`).
* Add rules `STE-006` (noun clusters), `STE-007` (passive voice), and `STE-008` (style) plus multi-word glossary matching.
* Add `srx-sys` confined reads (Unix `O_NOFOLLOW | O_NONBLOCK`), XOR-loop SHA-256 comparison, and strict rejection of dictionary paths from repository configuration (`V-TEST-05`, `V-TEST-06`).
* Replace Markdown link masking so it stops backward scans at `]` and keeps exact UTF-8 byte offsets.
* Add paired `two-halves` self-test fixtures for `STE-001` through `STE-008` (`V-INV-04`).
* Add `SARIF 2.1.0` output with `columnKind`, `--self-test`, `--sarif`, and strict checks for CLI flags.
* Added `srx-llm` quota tracker with header parsers, bounded eviction, and SHA-256 hashes of account keys (`FF-031`, `t-crate-srx-llm`).
* Added fallback ladder router in `srx-llm` with airgap gates, distinct-family `Verify`, cache-miss attribution, and integer switch cost math (`FF-038`, `V-AGT-25`).
* Fixed pool quarantine races, JSON Schema allowlist checks, HTTP framing guards, and added `srx-llm route` and `srx-llm status --json`.
* Added `McpManager` with pool partitions, explicit per-tool grants, tool-drift quarantine, and `started_ns` reap checks (`FF-035`, `V-AGT-08`, `V-AGT-11`, `V-AGT-14`, `K-INV-18`, `t-crate-srx-mcp`).
* Added unforgeable `McpLinearPermit` capabilities, bounded NDJSON frames, SSRF and `AirgapLocal` checks, anti-spoof remote headers, and redaction of encoded secrets (`V-21`, `P0-1..P0-5`).
* Added a transactional `SkillInstaller`, a passive frontmatter parser for `SKILL.md`, immutable CAS storage without execute bits, and stub caps in Zone 0 `SkillRegistry` (`FF-036`, `V-AGT-26`, `V-INV-14`, `V-29`).
* Added canonical `v1` and `v2` push-box AAD, signing-byte, and TTL constants (`MAX_PAIRING_TTL_NS`, `MAX_PUSH_BOX_TTL_NS`, `MAX_APPROVAL_TTL_NS`, `clear_event_signing_bytes_v2`) in `crates/srx-proto/src/surfaces.rs`.
* Hardened `crates/srx-proto/src/codec.rs` (`MAX_EXT_TLV_ENTRIES = 64`, unknown flag rejection, duplicate tag rejection) and re-exported helpers across `srx-relay` and `srx-mobile`.
* Added pure-Rust constant-time RFC 7748 X25519 key agreement (`DeviceX25519Key`, `StaticX25519Key`) with `#![forbid(unsafe_code)]`, stack zeroization, and low-order point rejection in `crates/srx-mobile/src/x25519.rs`.
* Added `seal_push_box_x25519` (`v2` ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305), strict Ed25519 signature checks (`verify_strict`), stateful single-use challenges (`issue_challenge`, `verify_and_consume_challenge`), and `broadcast_clear_v2` with monotonic tombstone TTL and caps in `crates/srx-relay/src/push.rs`.
* Hardened `BlindMailbox` with expiry-pruned `seen_ids` and global caps (`MAX_MAILBOX_ENVELOPES`, `MAX_MAILBOX_SEEN_IDS`).
* Hardened `BridgeSession` with optional host pinning, zero-nonce rejection, TV kiosk role ceiling, and pairing hint validation (size cap, percent-encoded delimiters, secret prefixes, full `host_sig` hex check).
* Hardened `crates/srx-relay/src/sni.rs` with case-sensitive `AKIA`/`ASIA` checks (allowing `*.asia`), TLS minor version bounds, and semaphore-gated task spawning.
* Hardened `crates/srx-relay/src/gateway.rs` with write/RPC timeouts, query-token auth limited to SSE/WS, fragmented WS frame rejection, duplicate header rejection, `AuthPrincipal::ReadOnlyKiosk` enforcement, and `ticket_code` redaction in `GET /api/v1/pairs`.
* Hardened `crates/srx-mobile/src/companion.rs` with `decrypt_x25519`, `apply_signed_clear`, monotonic tombstone expiry, partial-prefix predictive echo with `echo_suppressed`, obfuscation-stripped secret scans (CSI/OSC/DCS/SOS/PM/APC and invisible codepoints), and atomic `SRXD` encrypted draft persistence.
* Hardened `crates/srx-mobile/src/security.rs` with expiry-indexed nonce/receipt maps, card field caps, and context-bound `ApprovalVerifier::authorize_receipt_verified`.
* Hardened `crates/srx-mobile/src/ffi.rs` with `postcard::take_from_bytes` trailing-byte rejection, zeroized `last_error` updates, and `Box::from_raw` zeroization in `srx_mobile_free_buf` while keeping the frozen 8-symbol C-ABI intact.
* Updated doc comments across `srx-mobile` and `srx-relay` for ASD-STE100 Issue 9 compliance.
* Added WSL 2 `vsock` launch verification refusing login profiles, TCP binds, and tampered digests with mutual Ed25519/HMAC auth (`FF-110`, `TC-32`).
* Added `TransactionalSshActivator` enforcing protocol floor, monotonic `release_epoch_ns`, and atomic health-probe rollback (`FF-111`, `TC-33`).
* Added `TrustedRepoHead` `environment_recipes` parsing and `CloudLeaseManager` persistence with auto-reap in `cloud_leases` (`FF-112`).
* Added declarative remote layout sanitization rejecting commands, env maps, and secrets (`FF-113`, `TC-34`).
* Added loopback-only `HostOAuthBroker` (`PKCE S256`) and `FederatedDispatchRouter` (`--on <server>`) (`FF-118`, `FF-122`).
* Added a `ThemeId::is_high_contrast()` verification test for all 22 themes in `crates/srx-icons/tests/theme.rs`.
* Added `PartRegion`, `PartViewHost`, `PartFlushReport`, `FocusRegionRing`, and `RovingTabIndex` in `crates/srx-kit/src/part.rs` (`FF-058`).
* Added `PART_PANE_ID_BASE` so workbench region IDs stay disjoint from `LayoutTree` pane IDs.
* Added sanitized live-region announcements (`LiveRegionPoliteness`, `LiveRegionAnnouncement`, `ThrottledA11yAdapter::announce_live_region`) in `crates/srx-kit/src/overlay.rs` (`FF-068`).
* Added `F6` and `Shift+F6` keybindings, `OverlayDispatcher::has_focus_trap`, and `UiIntent::CycleFocusLandmark`.
* Wired private `PartViewHost`, `FocusRegionRing`, and `ThrottledA11yAdapter` into headless `DesktopShell` with read-only accessors, `sync_layout_mode`, `high_contrast_border`, and TV kiosk guards.
* Updated `srx-ui/src/main.rs` to call `sync_layout_mode` and `srx-ui/src/gpui_app.rs` to route `toggle_workspace_mode` through `DesktopShell::morph_workspace`.
* Added `DiffBoundingBox`, `PixelDiffVisual`, `diff_images_visual`, and pre-allocation input guards in `crates/srx-drive/src/pixeldiff.rs` (`FF-053`).
* Added `VerSurf55Report` and `DriveRunner::run_ver_surf_55` with a zero-allocation ASCII pre-filter in `crates/srx-drive/src/workloads.rs` (`FF-067`).
* Wired `ver-surf-55` in `crates/srx-drive/src/main.rs`, routed `DriveOpcode::MorphWorkspace` through `dispatch_intent`, and increased `IO_TIMEOUT` to 30 seconds.
* Scope note: headless `srx-kit`, `DesktopShell`, and `srx-drive` manage workbench parts, focus order, and live-region delivery.
* Added `HardenedGitRunner`, static `ConfigAudit`, and `SHA-256`/`reftable` reads to `srx-vcs` (`VCS-01`, `VCS-02`, `VCS-10`, `VCS-12`, `t-crate-srx-vcs`).
* Added isolated `0700` `ghost-odb` commits, guarded `expected_tree_oid` rollback, startup crash garbage collection, and CoW `.staging/` fallback (`FF-004`, `FF-015`, `VCS-03`, `VCS-04`, `VCS-08`, `VCS-11`, `VCS-13`).
* Added `HEAD`-only `.worktreeinclude` copy, rebase-stable `AiBlameSpan` lookups, idempotent `RefineryQueue` bisection, bounded `TasteDiffFeed`, and canonical OID checks (`W-01`, `VCS-05`, `VCS-06`, `VCS-07`, `VCS-09`, `VCS-14`).
* Added `GitignoreMatcher`, `is_excluded_index_path`, and overlay caps (`MAX_ACTIVE_WORKTREES`, `MAX_OVERLAY_FILES_PER_WORKTREE`, `MAX_GITIGNORE_BYTES`, `MAX_GITIGNORE_RULES`) in `crates/srx-index/src/overlay.rs`.
* Re-exported the exclusion and overlay limit items from `crates/srx-index/src/lib.rs`.
* Blocked excluded credential and build paths inside `SqliteSearchIndex::index_blob` in `crates/srx-index/src/store.rs` while `retire_key` still removes legacy entries.
* Updated `walk_workspace` and `run_map` in `crates/srx-index/src/main.rs` to skip `.gitignore` matches, excluded paths, and secret-bearing files detected by `LinearSecretMatcher`.
* Bounded `SqliteVerifyCache` in `crates/srx-verify/src/lanes.rs` with `MAX_VERIFY_CACHE_JSON_BYTES` (`1 MiB`) and LRU eviction at `MAX_VERIFY_CACHE_ENTRIES`.
* Updated `find_assert_eq_tautology` and `compute_file_assertion_delta` in `crates/srx-verify/src/lanes.rs` to detect `assert_ne!(false, true)`, `assert_ne!(true, false)`, and widened timeouts (`>= 300s`).
* Rewrote `strip_sql_comments` and `strip_lean4_comments` in `crates/srx-verify/src/lanes.rs` with UTF-8 `char_indices` iteration, nested Lean 4 block comments, and string-literal skipping.
* Enforced `read_only_verified` and `pre_tree_sha384 == post_tree_sha384` on `base_report` inside `evaluate_bug_refutation`.
* Added `MAX_BUNDLE_JSON_BYTES` (`2 MiB`) and `LinearSecretMatcher` scanning to `crates/srx-verify/src/dsse.rs`, and re-exported the new caps from `crates/srx-verify/src/lib.rs`.
* Added regression tests in `crates/srx-index/tests/ga.rs`, `crates/srx-verify/tests/lanes.rs`, and `crates/srx-verify/tests/dsse.rs`.
* Exposed `CEDAR_SCHEMA_SRC`, `CEDAR_BASELINE_POLICIES_SRC`, `ParsedCedarPolicyMeta`, and `inspect_cedar_policies` in `crates/srx-policy/src/engine.rs` and `crates/srx-policy/src/lib.rs`.
* Added `crates/srx-verify/src/cedar_smt.rs` with deterministic `QF_LIA` SMT-LIB2 emission (`21` baseline `forbid` checks plus `1` global non-weakening check), `23` live `CedarPolicyEngine` witnesses, and a `Q4` SHA-256-pinned external `cvc5` `Interop` runner.
* Failed closed to `UnknownReason::AvailabilityHold` (`Disposition::Hold`) when `cvc5` is absent, mismatched, symlinked, world-writable, truncated, inconclusive, or timed out.
* Failed closed to `Violated` (`Disposition::Block`) for invalid `Cedar` syntax or missing baseline invariants, and to `CounterexampleFound` (`Disposition::Block`) on `sat`.
* Re-exported `cedar_smt` items from `crates/srx-verify/src/lib.rs`, added `srx-verify cedar-proof` CLI and `cedar_smt=pass` self-test checks in `crates/srx-verify/src/main.rs`.
* Added unit, process-runner, and CLI integration tests in `crates/srx-verify/tests/cedar_smt.rs`.
* Closed `DEF-004` in `DEFERRED.md` (`open=1 closed=5 total=6`).
* Extended `KERNEL_V2_DDL` in `crates/srx-store/src/ddl.rs` with six `v0.2.0` `STRICT` tables (`taste_diff_events`, `bot_triggers`, `bot_memory_index`, `file_edit_intents`, `unified_loop_runs`, `local_usage_events`) and exported `KERNEL_V2_TABLE_COUNT = 52`.
* Added `VACUUM INTO` backup creation (`0600` on Unix, canonicalized parent path for `SQLITE_OPEN_NOFOLLOW`), automatic rollback restore on migration failure, and a `10 s` boot-gate hold (`MIGRATION_BACKUP_HOLD_NS`, `pending_migration_backup`, `finalize_migration_backup`) in `crates/srx-store/src/kernel_db.rs`.
* Added bounded CRUD methods on `KernelStore` for `file_edit_intents`, `local_automations`, `unified_loop_runs`, and idempotent `local_usage_events` totals.
* Exported `V02_LOOP_MAX_GENERATIONS` (`50`) and `GoalLoopGuard::from_snapshot_with_cap` in `crates/srx-agent/src/runtime.rs`, letting `UnifiedLoopDriver` run up to `50` generations while keeping legacy `/goal` capped at `10`.
* Added bounded, symlink-safe local usage NDJSON parsers for `claude`, `codex`, `opencode`, and `muse` with `LinearSecretMatcher` redaction in `crates/srx-agent/src/usage.rs`.
* Added integration tests in `crates/srx-store/tests/v2_migration.rs` and `crates/srx-agent/tests/v2_loop_usage.rs`, and updated `srx-store/tests/store.rs` to assert `KERNEL_V2_TABLE_COUNT` (`52`) while keeping `srx-audit.db` frozen at `7`.
* Added excluded `fuzz/` `cargo-fuzz` package with `frame_codec`, `osc_parser`, `policy_eval`, and `cas_ref` targets for the `10M`-run GA gate.
* Added deterministic seed-corpus replay tests in `crates/srx-proto/tests/fuzz_wire.rs`.
* Added deterministic corpus and `proptest` suites in `crates/srx-policy/tests/fuzz_policy.rs` and `crates/srx-store/tests/fuzz_cas.rs`.
* Expanded `.github/workflows/miri.yml` to run Miri on pure-logic crates `srx-proto`, `srx-index-sys`, and `srx-icons`.
* Kept `fuzz/` excluded from the default Cargo workspace so offline builds never fetch `libfuzzer-sys`.
* Added wire protocol `1.0` golden frame, header-layout, `N-1`/`N-4` skew-window, and TLV forward-compatibility freeze tests in `crates/srx-proto/tests/wire_freeze.rs`.
* Added primary SQLite schema freeze and future-version refusal tests for `srx-kernel.db` and `srx-audit.db` (`crates/srx-store/tests/schema_freeze.rs`).
* Added primary SQLite schema freeze tests for `srx-index.db`, `srx-oracle.db`, and `srx-collab.db`.
* Added drop-and-rebuild safety tests for rebuildable caches `srx-verify.db` and `srx-advisory.db` (`crates/srx-verify/tests/cache_rebuild.rs`).

### Changed

* Unified `srx-tui` into the single `srx` binary. Bare `srx` opens the interactive `Ratatui` UI on a TTY, while subcommands and piped I/O stay scriptable with zero alternate-screen escape codes. Updated CI walls, `srx-xtask` (`8` CLI / `13` desktop binaries), WiX, and core docs while keeping `srx-tui` as a library crate.
* Reset `VERSION`, root `Cargo.toml`, standalone crates (including `srx-pqc-sys` and `srx-sn`), lockfiles, `plan/README.md`, `brand/DESIGN.md`, and governed docs from premature `0.1.0-alpha.2` back to `0.0.1`. Codified pre-ADE (`0.0.x`) versus usable-ADE (`0.1.0`) SemVer policy across `.agents/rules/sharbh.md`, `.agents/doors/ship.md`, `design/roadmap.md`, and `plan/`.
* Reconciled all seven cold-context EGM Goldfish audits across `specs/`, `adr/README.md`, and `adr/sandbox.md`. Removed `MPL-2.0` `UniFFI`, unified `VerificationEnvelope` and `Sha384Digest`, fixed `Cedar` schema holes, fixed `PR_SET_PDEATHSIG`, and aligned `PtcRuntime` in `srx-wasm`.
* Changed default `EgressProxy` to `ProxyMode::ScopedReverseProxy` with explicit `ProxyMode::OptInLocalCaMitm` (`V-21`). Changed `Cedar` Invariants 3, 3b, and 3c to action-scoped `actionConsumesTaintedInput` gates.
* Aligned `scripts/cli.sh` (`9` `v0.1.0` bins) and desktop packagers (`13` `v0.2.0` bins, inside-out macOS signing, Linux `ldd`/`GLIBC`, `winget` v1.6.0). Merged `scripts/tablet.sh` into Universal `scripts/mobile.sh`, hardened `scripts/web.sh` (`<8 MB`) and `scripts/tv.sh` (`wasm32`, `rustc >= 1.95.0`).
* Reconciled `srx-proto` (`serde_repr` on unit `#[repr(u8)]` enums, canonical `PackedCell`/`PackedViewportFrameV1`), `srx-pty` (ConPTY/Job Objects/CVE-2024-24576), and `srx-sandbox`. Updated `srx-agent` (removed stale `fastembed-rs`/`rc.12`), `srx-collab` (`gix 0.90/0.91`, ReFS CoW), and `srx-surfaces` (removed stale `srx-tablet`/`srx-tv` rows).
* Updated desktop packagers (`macos.sh`, `linux.sh`, `windows.sh`, `windows.ps1`, `sharbh.wxs`, `scripts/README.md`) to bundle the `11` `v0.1.0` desktop runtime binaries (adds `srx-ui` and `srx-relay`; `v0.2.0` expands to `16`). Updated `NOTICE` with selective `Apache-2.0` RSCode, `MIT` Orca, and transitive `Unicode-3.0` attribution.
* Reconciled `srx-onnx` (`ort = "=2.0.0-rc.15"`), `srx-kernel.db` (`user_version = 1..4`), `srx-audit.db` freeze, `srx-pty-sys`, `srx-index-sys`, `srx-jail`, `loro 1.20` (`MIT`), `loqui-g2p 0.4`, `VER-SURF-37..52`, and `MAINTAINERS.md` (`TV`). Removed private reference submodules from `.gitmodules` while keeping local folders ignored. `VERSION` remains `0.0.1`.
* Rewrote `README.md` as a developer-first ASD-STE100 landing page. Removed internal workflow mentions and placed the `v0.1.0` CLI/TUI wedge and `0.0.1` status above `hero.jpg`. Synced `cvc5`, `gpui`, `loro` (`MIT`), `srx-collab.db`, `17` feature docs, and all-tier taint gates. `VERSION` remains `0.0.1`.
* Standardized metadata headers (`Author`, `Version`, `Status`, `Standard`) across `design/*.md`, `specs/*.md`, `adr/*.md`, `features/*.md`, `research/*.md`, and `scripts/README.md`. Reconciled live counts (`364` dossiers: `115/59/145/45`; `44` crates: `25 + 9 + 2 + 8`) and packager guards. Removed stale `Full Vision Induction` / `EGM` strings from public community docs.
* Promoted `srx-index`, `srx-index-sys`, `srx-onnx`, `srx-verify`, and `srx-oracle` into `v0.1.0` Checkpoint `0F` (`30 + 4 + 2 + 8 = 44`; `14` desktop binaries in `v0.1.0`, `16` in `v0.2.0`). Fixed `Q4` (`cvc5`), `v1.0.0` SQLite freeze list, removed dead `ptc_checkpoints` (`srx-kernel.db` `53` tables: `45/3/1/4`), aligned `crates/srx-track/Cargo.toml` to `0.0.1`, and added `CRATE_VERSION_DRIFT` checking in `srx-docgen`.
* Switched the three-letter binary, crate, and config prefix from `srb`/`srbd`/`srb-*`/`.srb/` to `srx`/`srxd`/`srx-*`/`.srx/`.
* Refreshed 32 dossiers across all official and unofficial CLI, TUI, Desktop GUI, IDE, Web, Mobile, and hidden-flag variations (plus `opencode-mobile` and `opencode-desktop`).
* Updated technology baseline to Rust Edition `2024`, Cargo resolver `3`, latest stable `1.100.x`, rolling MSRV `1.92.0+`, `WASI 0.3`, `MCP Apps`, `ACP v2`, and `Git 3.0`.
* Fixed one residual `ade` label inside the `features/surfaces.md` Mermaid diagram.

### Fixed

* Fix a deadlock in `srx-llm-local`. Request tasks wait for the model slot with an async lock. This wait does not block a runtime worker, so the chunk channel drains. Advisory lease revoke does not wait for the model slot. Hard lease revoke cancels active streams and then waits for the slot until the generator sees the cancel.
* Fix a race between hard lease revoke and model load in `srx-llm-local`. A load that finished during a revoke could leave a mapped weight file without a model and report it as loaded. Revoke now clears the mapping and the model together, and a load that a revoke overtakes reports `load_superseded`.
* A slow MCP server, `git status`, `git diff`, or swarm run no longer blocks unrelated `srxd` requests. `srx daemon status`, shutdown, and LLM relay frames no longer wait for stateful requests. Worktree, plan, PTY, and other stateful requests still run one at a time. Shutdown stops waiting for a hung handler after 5 seconds, and a child process of that handler can continue after `srxd` exits.
* Hardened `AuditStore::append_idempotent` and `KernelStore::enqueue_audit_outbox` with `BEGIN IMMEDIATE` transactions, `SQLITE_OPEN_NOFOLLOW`, and conflict checks (`t-cli-report-flow`).
* Added `INV-GUI-09` metadata validation in `ReportEngine::build_audit_entry`, `write_atomic_batch_under` symlink/prefix pre-checks, deterministic UUIDv8 event IDs, Unix private state-dir and DB permission checks, and segment-boundary path redaction.

## [0.0.1] - 2026-12-19

### Added

* Completed Full Vision Induction across 16 tracks with 346 dossiers (`108 Supersede`, `57 Foundation`, `137 Interop`, `44 Disqualified`).
* Froze 7 Architecture Decision Records in top-level `adr/` with trait boundaries, fork paths, trade-offs, and future enhancements.
* Indexed 63 verified arXiv papers in `research/` with BibTeX, metadata, Mermaid map, and 8 topic briefs.
* Added `features/` with an 89-row cross-ADE feature matrix, token-saving matrix, auth-rotation matrix, and 12 single-word subsystem specs (including `features/workloads.md` to host large polyglot software factories).
* Added analysis of `Headroom`, `RTK`, `Context Mode`, `LLMLingua-2`, `Repomix`, `Code2Prompt`, `OpenCode` auth rotation, `Bifrost`, and `CLIProxyAPI`.
* Added editor dossiers for `Sublime Text`, `Neovim`, `LazyVim`, and `Doom Emacs`.
* Added zero-subscription Git and BitTorrent v2 (`BEP 52` / `BEP 27`) collaboration specs for `Radicle`, `librqbit`/`mtorrent`, `git-bug`, and `git-appraise`.
* Defined all five first-party interfaces (`CLI`, `GUI`, `Web`, `Mobile`, `Tablet`) in `features/surfaces.md`.
* Added `VERSION` (`0.0.1`) and `scripts/` cross-platform packagers for CLI, macOS, Windows, Linux, Web, Mobile, and Tablet.
* Added Sharabheshwara brand artwork, sculpted app icon suite (`icon.jpg`, `mark.svg`, `mono.svg`), and `design/ICONOGRAPHY.md`.
* Added a single `MIT` `LICENSE` and standard open-source files (`SECURITY.md`, `CONDUCT.md`, `CONTRIBUTING.md`, `SUPPORT.md`, `GOVERNANCE.md`, `MAINTAINERS.md`, `NOTICE`, and `.github/` templates).

### Changed

* Adopted single-word filenames across Sharbh-authored files in `design/`, `design/assets/`, `adr/`, `features/`, and `research/`.
* Renamed first-party binaries, crates, and config paths from `ade-*` / `.ade/` to `srb`, `srbd`, `srb-*`, and `.srb/` (optional `sharbh` alias on Ruby/Sorbet hosts).
* Set repo-local project contact and commit email to `sarvex.jatasra@gmail.com`.
