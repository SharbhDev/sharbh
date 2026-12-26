# Feature Spec: Security, Sandboxing, and Policy Gate

* **Author:** Sarvex
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Owners:** `srx-sandbox`, `srx-wasm`
* **ADRs:** [ADR-0007](../adr/0007-sandbox.md)
* **References:** [Feature Matrix](./matrix.md) | [Auth Rotation](./auth.md) | [Sharbh Brief](../design/sharbh.md)

Sharbh enforces fail-closed isolation and policy governance over every agent tool call, plugin, script, and HTTP request.

---

## 1. Single-Hop Policy and Credential Pipeline

```mermaid
flowchart LR
    Agent["Agent or Plugin Call"] --> Axes["3 Axes: Autonomy x Sandbox x Egress"]
    Axes --> Gate["AgentPolicyGate (Cedar + Z3 + Deny-Wins OPA)"]
    Gate -->|"Allowed or Pinned LLM Read"| Cred["Host Scoped Credential Proxy (Opt-In Local-CA)"]
    Gate -->|"Approval Advice"| User["Human Approval Prompt"]
    Gate -->|"Denied or Tainted High-Risk Sink"| Block["Fail-Closed Block + Audit Log"]
    Cred --> Out["Pinned Upstream (IPv4/IPv6 SSRF Guard)"]
```

---

## 2. Three Orthogonal Control Axes

* **Autonomy Mode:** `Manual`, `Pair/XP`, `Supervised Wave`, or `Dark Factory`. `Dark Factory` paired with `Tier 3` blocks without an explicit per-session override.
* **Sandbox Tier:** `Tier 1` (microVM), `Tier 2` (Linux Landlock/seccomp or macOS Seatbelt), or `Tier 3` (worktree-only). `Tier 3` inherits zero sockets or tokens.
* **Egress Tier:** `Airgap-Local`, `LAN/VPN-Mesh`, or `Internet-Relay`. Untrusted external reads tag data spans. Actions that consume tainted input toward unpinned destinations or high-risk sinks require human approval or an action-scoped `DeclassificationReceipt`. Pinned LLM `NetworkRead` calls proceed.

---

## 3. Core Security Mechanisms

* **`Cedar` + `OPA` composition:** Evaluate `effective_allow = cedar_allow && !cedar_forbid && opa_allow`. Read `@advice("require_approval")` via `diagnostics.reason()` so approval checks always override bare `permit`.
* **Scoped credential proxy (opt-in local-CA mode):** `ProxyMode::ScopedReverseProxy` is the default. It routes `srx-llm`, `srx-mcp`, and `srx-agent` through a host loopback/UDS reverse proxy (`srx-proxy`) and attaches auth headers only on pinned `(scheme, host, path_prefix)` allowlists. Child dev toolchains (`cargo`, `git`, `npm`, `brew`, `go`, `uv`, `gh`) keep native OS TLS roots and zero bearer secrets. Operators may explicitly enable `ProxyMode::OptInLocalCaMitm` (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `rustls` roots).
* **Strict hop order:** Move remote HTTP MCP traffic strictly from `AgentPolicyGate` (`agentgateway` or `kgateway`) to `Credential Injector` to upstream. Never log bearer tokens in gateway traces.
* **SSRF and rebinding blocks:** Block `169.254.169.254`, `127.0.0.0/8`, `100.64.0.0/10`, `fe80::/10`, `fc00::/7`, `::1`, and `::ffff:169.254.169.254` (plus RFC1918 outside `LAN/VPN-Mesh`). Pin resolved IPs at connect time and re-validate every HTTP `30x` redirect.
* **Isolated KDF helper:** Run `64 MiB+` `Argon2id` inside a short-lived zeroized helper so `srxd` stays under `50 MB`.
* **Package and build confinement:** Run `npm`/`pip` install hooks, `build.rs`, and proc-macros inside `OUT_DIR`-only, zero-net, zero-secret sandboxes under single-hop `AgentPolicyGate`. Emit a 3-line `PackageBlockReport` footer on block and require a pinned `DeclassificationReceipt` for build downloads.
* **Tainted webhook quarantine:** Tag `Wiz`, `Falco`, and `SARIF` webhook payloads as `TrustRank::UntrustedExternal`. Quarantine raw alert prose in `CAS` and guard `ExecCommand`, `InstallPlugin`, and protected `WriteFile` paths in `Cedar`.
* **Three-tier BYO CLI execution (`ByoExecutionTier`):** Native `srx-agent` leads under `NativeCedar`. API-key external CLIs run under `ByoProxyInjected` (ephemeral nonce + loopback `*_BASE_URL` -> `ScopedReverseProxy`, badged `ToolGate: OsSandboxOnly`). OAuth CLIs require explicit per-session `ByoOAuthEscrow`. Turn-boundary `FencedSessionPivot` switches between `stream-json`/`ACP v2` and `srx-pty --resume <id>`.
* **Pure-Rust `srx-ptc` `Code Mode` (`v0.1.0` `0G`, [ADR-0029](../adr/0029-ptc.md)):** Execute read-only `ptc-js/v1` scripts and lowered `CodemodePlan` JSON inside disposable 3-OS `srx-jail` workers (`JailPlan::inherit_handles`, zero filesystem, network, env, or keychain access). Enforce `srxd`-owned `Origin = Clean | Single(u32) | Multi` taint (`Forbid { rule_id: "ptc-multi-origin-taint" }`), `Promise.all` all-or-nothing preflight, `srx_sys::workspace_ro` `.env`/`.git/`/keychain denial, full-payload secret redaction before `CAS` spill, and `<= 1 s` cancel / CRL revoke teardown.
* **Code Mode `v0.2.0` custody and controls ([ADR-0032](../adr/0032-codemode.md)):** Seal suspended VM checkpoints (`15 MiB` cap) with `HKDF-SHA256` and `AES-256-GCM` under `0600` key custody and `24 h` TTL. Strip ANSI, OSC, control, and bidi characters before secret redaction. Keep `CMD_PTC_RUN` (`0x0330`) on `Worker | Admin`. Expose `0x033D`/`0x033E` on `Client | Worker | Admin`, `srx ptc`, TUI `/ptc`, and Operator-only Web routes. Keep `srx mcp serve-ptc` fail-closed (`TrustRank::UntrustedExternal`, `ptc.inbound_mcp_enabled = false`).
* **Extension boundary (`v0.4.0`):** Execute durable plugins inside `WASI 0.3` (`wasmtime >= 48.0.12` LTS, install-time AOT `.cwasm`) per [ADR-0007](../adr/0007-sandbox.md). Cut `psychoscript` and remove `OPA`/`Z3` from `srx-policy` (`cedar-policy-symcc` + `cvc5` live in `srx-verify`).

---

## 4. Trade-offs and Mitigations

* **Cert-pinned binaries (`OptInLocalCaMitm` only):** Default `ScopedReverseProxy` keeps cert-pinned developer tools intact. Under `OptInLocalCaMitm`, binaries that reject the session CA fail closed instead of opening blind `CONNECT` tunnels.
* **Same-UID residual risk:** On hosts without same-UID `ptrace` isolation, Sharbh records explicit `Tier 3` residual compromise risk inside `srx-audit.db`.
* **Supply-chain hygiene:** Ban unpinned `npx` and `uvx` auto-installs. Keep LLM and MCP URLs inside user-global config only.

---

## 5. Verification Targets

* Verify Z3-checked `Cedar` invariants including `ForcePush` hard-deny and taint egress blocking.
* Verify SSRF redirect and DNS-rebinding test suites block all reserved IPv4 and IPv6 ranges.

---

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar supplies formally analyzable authorization rules and deny-wins evaluation. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Capability isolation defeats prompt-injection control-flow attacks by design. |
| [`2605.18991`](https://arxiv.org/abs/2605.18991) | `adopt` | [security](../research/security.md) | OS-level containment outperforms prompt-only guardrails for tool safety. |
| [`2503.17332v4`](https://arxiv.org/abs/2503.17332v4) | `threat` | [security](../research/security.md) | `CVE-Bench` confirms autonomous web exploitation risk behind weak egress walls. |
