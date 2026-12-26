<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a293f0-1002-7000-8000-000000000499"
key = "t-zed-security-collab"
kind = "task"
title = "Harden Zed security boundaries, PDF action scan, and Multiplayer Threads"
status = "done"
priority = "p0"
epic = "e-cp0h-zed-parity"
labels = ["v0.1.0", "zed", "security", "collab"]

[ext]
checkpoint = "0H"
crates = ["srx-policy", "srx-kit", "srx-proto", "srx-collab", "srx-webview", "srx-ui", "srxd", "srx-tui", "srx-web", "srx-mobile", "srx-relay", "srx", "srx-site", "srx-xtask"]
freeze = ["FF-105", "FF-155", "FF-156", "FF-157", "FF-158", "FF-159", "FF-160", "FF-161", "FF-162", "FF-163", "FF-164", "FF-165", "FF-166", "FF-204", "FF-205", "FF-206", "FF-207"]
milestone = "v0.1.0"
spec = "design/zed.md"
```

# Harden Zed security boundaries, PDF action scan, and Multiplayer Threads

## Scope

Close the Phase 1 and Phase 2 security, PDF, and collaboration work defined in [design/zed.md](../../design/zed.md).

* Share one RFC-3986 relay-authority and SSRF validator in `srx-policy` across `srx-ui`, `srxd`, and `srx-collab`.
* Enforce fail-closed `workspace_trusted` (`false`), committed-`HEAD` `.zed/` clamping, `LinearSecretMatcher` Bearer redaction, and BiDi `Cf` rejection.
* Scan PDF streams with `miniz_oxide` inside bounded limits for hidden forbidden actions and hex escapes.
* Allocate `CapFlags::COLLAB_LIVE_V1 = 1 << 31` and disjoint `CMD_COLLAB_*` opcodes (`0x00D0..=0x00D4`).
* Ship clean-room `Apache-2.0` `srx-collab-worker` behind `collab-live = ["blob-iroh"]` without `loro` or `str0m` license violations.
* Update Multiplayer Thread labels, the hidden-by-default compact titlebar pill, and the bounded LRU line-decoration cache.
* Extend `cargo xtask gui wall` to forbid `iroh`, `loro`, `str0m`, and `webview2-com` in surfaces and check `srxd`.

## Acceptance Criteria

* Refuse `delta.dev`, `zed.dev`, `zed.industries`, subdomains, loopback, RFC1918, CGNAT, link-local, and `::ffff:*` relay URLs.
* Reject PDF zip bombs, chained filters, `/ObjStm` hidden `/JS`, and `/URI` actions within `2 MiB`/`8 MiB` limits.
* Block `AirgapLocal` joins, suppress ICE local-IP candidates, deny `RemotePeer` local execution, and exit after idle TTL.
* Keep `srx-collab --features collab-live` free of `aws-lc-rs`, `imbl` (`MPL-2.0+`), and `xxhash-rust` (`BSL-1.0`).
* Keep `cargo xtask gui wall`, `cargo xtask docs check`, `cargo xtask backlog check`, and `cargo xtask version check` green.

## Verification

* Phase 1 (`f853a985b`): passed `rustfmt --check`, `docs check`, `gui wall`, `srx-webview --test pdf_security` (`4/4`), `srxd --test zed_delta_rpc` (`3/3`), `srx-ui --features gpui-native --test hardening` (`11/11`), and `--test zed_delta_workbench` (`1/1`).
* Phase 2 (`7fc212bf5`): passed `srx-proto` tests, `srx-collab --features collab-live --test lazy_collab_worker` (`3/3`), `zed_live_collab` (`3/3`), `srx-ui --features gpui-native --lib` (`126/126`), clippy across all touched crates, and `cargo xtask gui wall` including `srxd`.
* Phase 4 (`bcb0bdb5f`): wired resident `srxd` `CMD_COLLAB_*` RPCs (`0x00D0..=0x00D4`); passed `srxd --test collab_live_rpc` (`3/3`), `srx-ui --features gpui-native --lib` (`134/134`), and `srx-drive --release --test drive` (`22/22`).
* Phase 5 (`95e9225aa`): added confined `srx-collab-worker` supervision and `60 s` idle reap in `srxd/src/collab.rs`; passed `srxd --test collab_live_rpc` (`5/5`) and `srx-ui --features gpui-native --lib` (`140/140`).
* Phase 6 (`e6a714eff`): finished compact Multiplayer Thread pill, `PendingThreadJoin` `500 ms` dwell API, searchable `Cmd+K` entries, and `srx collab` CLI; passed `srx-ui --features gpui-native --lib` (`146/146`).
* Phase 7 (`49a4a52d3`): added Zone-0 `render_thread_join_capsule`, `srx-tui` shared policy hardening and `DaemonBridge::collab_*`, read-only `srx-web` `GET /api/v1/daemon/collab/cursors`, and `srx-site` `schema/delta-rpc.json` + `/zed/` updates; passed `srx-tui --test zed_delta_tui` (`3/3`), `srx-web --test delta_view` (`2/2`), `srx-ui --features gpui-native --lib` (`152/152`), and `srx-site` unit/hardening tests.
* Phase 8 (`3f92f8bb5`): added GPUI `PendingThreadJoin` keyboard trapping, `srx-tui` `/collab` slash command, `srx-mobile` shared policy relay validation, `srx-relay` read-only `/api/v1/daemon/collab/cursors`, zero-DNS SSRF checks, and `Multiplayer Thread` labels in Apple/Android clients; passed `srx-tui --lib` (`32/32`), `zed_delta_tui` (`4/4`), `srx-mobile --lib` (`36/36`), `abi_parity` (`17/17`), `srx-relay` route test (`1/1`), and `srx-ui --features gpui-native --lib` (`156/156`).
* Phase 9 (`9bc6ba3f9`): aligned `crates/srx/src/zed_dx.rs` to `srx_policy` relay/SSRF checks and rendered escaped zero-JS `Multiplayer Thread Peer Cursors` on `srx-web` `/delta`; passed `srx --bin srx zed_dx` (`3/3`), `srx-web --test delta_view` (`2/2`), and `srx-web --test journeys_web` (`19/19`).
