# purple

* **Category:** Section 1. Agentic Terminals, Multiplexers & Persistent Session Daemons
* **Source / Distribution:** [erickochen/purple](https://github.com/erickochen/purple) | [getpurple.sh](https://getpurple.sh) | crates.io `purple-ssh` | Homebrew `purple`
* **Access & License:** Open-source, **MIT** (zero telemetry, no account required)
* **Language / Stack:** Rust (`Edition 2024`, MSRV `1.88`), `ratatui 0.30`, `crossterm 0.29`, `clap 4`, `ureq 3`, `nucleo-matcher 0.3`, `zeroize 1.8`, Linux `netlink-packet-sock-diag 0.5`; spawns system OpenSSH `ssh` and `scp`
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **purple** (Homebrew Core new formula audit, `2027-01-02`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `erickochen/purple` | release `v4.8.1` | SPDX `MIT` | stars `856` | forks `47` | open_issues `1` | pushed `2027-01-02` | verified `2027-01-02` (`github-api`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Runs `purple <alias>`, `--connect`, `--list`, `add`, `import`, `sync`, `provider`, `tunnel`, `password`, `snippet`, `mcp`, `vault`, `theme`, `logs`, `update`, and `whats-new`. |
| **TUI** | Full | Six-page `ratatui 0.30` cockpit (`Hosts`, `Tunnels`, `Containers`, `Snippets`, `Keys`, `AI`) with reorderable tabs (`1`–`6`, `<`, `>`). |
| **Desktop GUI** | Partial | Ships a Claude Desktop `.mcpb` MCP bundle under `mcpb/`; no standalone desktop GUI window. Runs inside a terminal on macOS, Linux, and Windows WSL. |
| **IDE** | Partial | Connects over stdio MCP to Claude Code, Codex CLI, Cursor, and VS Code through `purple mcp`. |
| **Web** | Partial | Offers a static interactive browser demo at [getpurple.sh](https://getpurple.sh); no live web SSH client runtime. |
| **Mobile** | None | No iOS or Android client. |
| **Tablet** | None | No iPadOS or Android tablet layout. |
| **TV** | None | No TV wallboard surface. |

### Hidden Flags, Environment Variables, and Wrappers

* **Hidden asset generator:** `purple gen-assets` (`#[command(hide = true)]` in `src/cli_args.rs`) renders marketing SVG screens, animated hero SVGs, and landing-page demo data (`--out-dir`, `--font-dir`, `--hero-out`, `--demo-out`, `--demo-pages`, `--docs`).
* **Environment overrides:** `PURPLE_SSH_CONFIG` overrides the target SSH config path; `PURPLE_LOG` (`trace`, `debug`, `info`, `warn`, `error`) overrides `--verbose`; `PURPLE_VERSION` pins the shell installer version; `VAULT_ADDR` and `VAULT_TOKEN` feed HashiCorp Vault SSH certificate signing.
* **MCP hardening flags:** `purple mcp` accepts `--read-only` (removes `run_command` and `container_action` from `tools/list`), `--no-audit`, `--audit-log <PATH>`, and `--approval-wait <SECONDS>`.
* **Demo mode:** `purple --demo` launches with synthetic hosts, tunnels, containers, and certificates and suppresses preference writes on disk.
* **Packaging wrappers:** Ships via `curl -fsSL getpurple.sh | sh`, Homebrew Core (`brew install purple`), crates.io (`cargo install purple-ssh`), Nix (`flake.nix`), and AUR (`purple-bin`).

---

## Core Concepts and Technical Mechanisms

`purple` treats `~/.ssh/config` as the single source of truth instead of duplicating host state in an opaque database. All terminal workflows, cloud syncs, container actions, and MCP tool calls layer directly over native OpenSSH files and child processes.

* **In-place SSH config editor (`src/ssh_config/`):** Parses and updates `~/.ssh/config` while preserving user comments, indentation, quoted host aliases, and `ProxyJump` chains; stores extra metadata in structured comments.
* **18-provider cloud sync (`src/providers/`):** Syncs host inventory from AWS EC2, Azure, DigitalOcean, Google Cloud, Hetzner, i3D.net, Leaseweb, Linode, NetBox, Oracle Cloud, OVHcloud, Proxmox VE, Scaleway, Tailscale, Teleport, TransIP, UpCloud, and Vultr with `--dry-run` preview and `--remove` pruning.
* **Live tunnel throughput (`src/tcp_diag.rs`, `src/tunnel_live.rs`):** On Linux, queries `NETLINK_SOCK_DIAG` byte counters directly via `netlink-packet-sock-diag`, `netlink-packet-core`, and `netlink-sys` without spawning `ss`.
* **Agentless container control (`src/containers.rs`):** Lists and controls Docker and Podman containers across hosts over SSH without installing remote agents; keeps fixed container ordering and state markers across screens.
* **Dual-pane file browser (`src/file_browser.rs`):** Copies files side by side between local storage and remote hosts over SCP.
* **Snippets and key inventory (`src/snippet.rs`, `src/snippet_runs.rs`, `src/ssh_keys.rs`, `src/key_push.rs`):** Runs parameterized commands (`--param`) across multiple hosts (exit `1` on failed host), audits key strength in `~/.ssh`, and pushes public keys.
* **Secret and certificate plumbing (`src/askpass.rs`, `src/secret.rs`, `src/vault_ssh.rs`):** Reads passwords from the OS keychain, 1Password, Bitwarden, `pass`, Proton Pass, or Vault KV (`vault:` prefix). Signs short-lived OpenSSH certificates via HashiCorp Vault into `~/.purple/certs/<alias>-cert.pub` and wires `CertificateFile` automatically.
* **Guarded stdio MCP server (`src/mcp.rs`, `src/mcp_protocol.rs`, `src/mcp_policy.rs`, `src/mcp_approvals.rs`, `src/mcp_fleet.rs`, `src/mcp_mask.rs`):** Exposes `list_hosts`, `inspect`, `inspect_hosts` (up to `100` hosts grouped by matching output), `run_command`, and `container_action` with per-tag policy limits, one-shot approval tokens, cancel-kills-SSH propagation (including `ProxyCommand`), and secret-file `grep`/`jq` approval prompts.
* **Prompt-injection boundary (`src/mcp_protocol.rs`):** Embeds an explicit `ABOUT_OUTPUT` instruction telling models to treat remote stdout, file contents, logs, and container names as untrusted data rather than commands.
* **Audit log and memory hygiene (`src/logging.rs`, `zeroize`):** Appends MCP calls as JSON Lines to `~/.purple/mcp-audit.log` (rotates at `5 MB`), restricts `purple.log` permissions to the owning user, wipes session passwords from memory on drop with `zeroize 1.8`, and uses bundled TLS instead of system OpenSSL.
* **Fast fuzzy filtering (`src/fuzzy.rs`):** Uses `nucleo-matcher 0.3` for keyboard search over aliases, addresses, tags, and provider metadata.

```mermaid
flowchart LR
  User["Operator TUI (ratatui 0.30)"] --> Config["~/.ssh/config Editor"]
  Cloud["18 Cloud Providers"] --> Config
  AI["MCP Client (Claude / Codex / Cursor)"] --> Gate["mcp_policy + One-Shot Approvals"]
  Gate --> Audit["mcp-audit.log (5 MB Rotating JSONL)"]
  Gate --> SSH["System OpenSSH (ssh / scp)"]
  Config --> SSH
  Vault["Keychain / 1Password / Vault SSH"] --> SSH
  SSH --> Fleet["Remote Hosts + Docker / Podman"]
  LinuxNet["NETLINK_SOCK_DIAG"] --> User
```

---

## Release Notes and Feature Evolution

* **`v4.8.1` (`2027-01-02`):** Enforced single-use AI approvals, propagated stop signals to `ProxyCommand`, stopped remote commands when the AI client disconnects, hardened multi-window approval safety, and exited MCP cleanly when the client stops reading.
* **`v4.8.0` (`2027-01-01`):** Added cancel-kills-SSH propagation, ensured deny rules override earlier allow rules, disabled terminals on AI calls, skipped port forwards and local commands for AI calls, and reported lost connections with partial output.
* **`v4.7.0` (`2026-12-31`):** Added fleet-wide `inspect_hosts` grouping up to `100` hosts by matching output, per-host rows in the activity feed, and thread-exhaustion resilience for the MCP server.
* **`v4.6.1` (`2026-12-30`):** Entered Homebrew Core (`brew install purple`) for macOS and Linux; migrated users off the prior tap (`erickochen/purple/purple`).
* **`v4.6.0` (`2026-12-29`):** Added persisted custom tab ordering (`1`–`6` jump, `<`/`>` reorder).
* **`v4.5.2` (`2026-12-29`):** Exposed provider tags in `list_hosts` (fixing issue `#206`), merged multi-block hosts into one row, and resolved quoted host aliases.
* **`v4.5.0` (`2026-12-28`):** Added snippet `--param` values with exit `1` on host failure, preserved existing hosts during partial Azure syncs, and gated `grep`/`jq` reads on secret files for AI clients.
* **`v4.4.1` (`2026-12-28`):** Stripped provider tokens from all log levels and locked `purple.log` permissions to the owner.
* **`v4.3.3` (`2026-12-27`):** Switched to bundled TLS to remove the system OpenSSL dependency.
* **`v4.3.0` (`2026-12-27`):** Added the AI activity tab showing exit codes, durations, command copy, and blocked/failed filtering.
* **`v4.1.2` (`2026-12-27`):** Cleared session-only passwords on drop using `zeroize` (fixing issue `#199`).

---

## Application Settings, Keybindings, and Configuration Schema

| Control / File / Key | Scope | Default / Behavior | Sharbh Mapping |
| :--- | :--- | :--- | :--- |
| `~/.ssh/config` | Host inventory | Primary store edited in place; keeps comments | Read/import into `srx-relay` inventory |
| `~/.purple/preferences` | TUI prefs | Key-value file; keeps unknown keys and comments | Typed `.srx/config.toml` |
| `PURPLE_SSH_CONFIG` | Env var | Overrides `ssh_config` pref and `~/.ssh/config` | Explicit host profile flag |
| `PURPLE_LOG` | Env var | `trace`/`debug`/`info`/`warn`/`error`; overrides `--verbose` | `RUST_LOG` + OTLP sink |
| `~/.purple/purple.log` | Audit/debug | Owner-only permissions; rotates at `5 MB` | Structured `srxd` journal |
| `~/.purple/mcp-audit.log` | MCP audit | JSONL per tool call; rotates at `5 MB` | Signed `ADEMark` receipt log |
| `purple mcp --read-only` | CLI flag | Removes write tools from `tools/list` | `Cedar` read-only role policy |
| `1`–`6`, `<`, `>`, `?` | Navigation | Jump tabs, reorder tabs, open contextual help | `srx-ui` pane keymap |
| `g`, `b`, `e`, `y` | Actions | Group by provider, filter blocked AI calls, edit tag limits, copy command | `srx-ui` fleet and audit views |

* **Precedence order:** `--config` CLI flag > `PURPLE_SSH_CONFIG` env var > `ssh_config` in `~/.purple/preferences` > `~/.ssh/config`.
* **Trust scope:** Untrusted remote output is marked as data in `ABOUT_OUTPUT`; local config files (`~/.ssh/config`, `~/.purple/`) remain trusted host state.

---

## Developer Workflow Analysis

1. **Onboard and sync fleet:** Run `purple sync --dry-run` against configured cloud accounts, then write clean blocks into `~/.ssh/config` with comments intact.
2. **Navigate and inspect:** Launch `purple`, fuzzy-search hosts with `nucleo-matcher`, verify jump chains and live `NETLINK_SOCK_DIAG` tunnel counters, and press `Enter` to open OpenSSH.
3. **Operate containers and files:** Switch to `Containers` to inspect or restart Docker/Podman workloads over SSH, or launch the dual-pane SCP browser to move artifacts.
4. **Broadcast snippets:** Execute parameterized commands (`purple snippet run ... --param`) across tagged hosts and catch partial failures via exit code `1`.
5. **Delegate safely to AI:** Point Claude Code, Codex CLI, or Cursor at `purple mcp`, constrain hosts by tag or `--read-only`, approve one-shot mutations on the AI tab, and audit calls in `~/.purple/mcp-audit.log`.

---

## Empirical Metrics and Benchmarks

* **Repository snapshot (`2027-01-02`):** `856` GitHub stars, `47` forks, `1` open issue, latest release `v4.8.1`, license `MIT`.
* **Homebrew Core adoption (`2027-01-02`):** `136` installs (`30d` / `90d` / `365d`), `0` build errors.
* **Operational bounds:** `inspect_hosts` caps batch queries at `100` hosts per call; `purple.log` and `mcp-audit.log` each rotate at `5 MB`.
* **Release build profile:** `Cargo.toml` sets `opt-level = "z"`, `lto = true`, and `strip = true` for compact single-binary distribution.
* **Runtime measurements (`Unmeasured`):** Idle RSS, binary size in bytes per platform, TUI frame time, and SSH connect overhead are `Unmeasured` against Sharbh targets.

---

## Security Posture, CVEs, and User Pain Points

* **Published advisories:** `0` GitHub Security Advisories published for `erickochen/purple` as of `2027-01-02`; `SECURITY.md` specifies a 90-day coordinated disclosure window and marks only the latest release as supported.
* **Session password swap risk (closed `#199`):** Session-only passwords risked remaining in memory or reaching swap; fixed in `v4.1.2` by wiping buffers on drop with `zeroize 1.8`.
* **MCP tag visibility gap (closed `#206`):** `list_hosts` previously filtered on provider tags without returning them, confusing AI policy checks; fixed in `v4.5.2`.
* **Hardware-key friction (closed `#196`):** Users reported Yubico PIV failures when opening the dual-pane SCP file browser.
* **Explicit security boundary (`SECURITY.md`):** Host command execution via `ssh`, snippet execution on chosen hosts, and local read access to `~/.ssh/config` or `~/.purple/` are out of scope; credential leaks, config injection, path traversal, container-ID shell injection, TLS bypass, and self-update tampering are in scope.
* **Privacy posture (`PRIVACY.md`):** Zero backend, zero telemetry, zero analytics, and zero third-party data processors.

---

## Architectural Trade-offs and Limitations

* **System OpenSSH dependency:** Spawning host `ssh` and `scp` preserves full `~/.ssh/config` compatibility (including `ProxyCommand` and hardware keys) yet prevents persistent multiplexed P2P sessions, structured session replay, or fine-grained capability isolation inside the child process.
* **Command-level MCP guardrails:** Per-tag limits, secret-file `grep`/`jq` checks, and one-shot approvals raise safety over raw SSH access, yet shell-string policies remain weaker than formal `Cedar` policy evaluation inside an OS sandbox.
* **No native Windows runtime:** Native builds target macOS and Linux only; Windows users rely on WSL.
* **Single-maintainer velocity:** Rapid daily releases (`v4.1.1` through `v4.8.1` in `7` days) show strong responsiveness yet carry bus-factor risk.
* **Local-only collaboration:** Zero P2P NAT traversal (`iroh`) or E2EE multi-device session sharing beyond SSH/Tailscale.

---

## SWOT Analysis

| Quadrant | Evidence-Backed Assessment |
| :--- | :--- |
| **Strengths** | Zero-database `~/.ssh/config` fidelity; `18` cloud providers; Docker/Podman over SSH; live Linux `NETLINK_SOCK_DIAG` tunnel telemetry; zero-telemetry `MIT` single Rust binary; thoughtful MCP approval UX with one-shot tokens and cancel-kills-SSH. |
| **Weaknesses** | Relies on external OpenSSH subprocesses; no native Windows binary outside WSL; no formal OS sandbox or `Cedar` policy engine; single-maintainer governance; no session replay or P2P relay. |
| **Opportunities** | Adopt `purple`'s comment-preserving SSH config UX, `inspect_hosts` output-grouping pattern, and one-shot approval flow inside Sharbh's `srx-relay` and `srx-agent` runtime (`ADR-0004`, `ADR-0006`). |
| **Threats** | Prompt injection through remote host logs; shell-escaping bypasses in AI `run_command` strings; competing commercial suites (Termius) bundling mobile and team sync. |

### Strategic Takeaways

* **SO:** Match `purple`'s zero-config `~/.ssh/config` intake and grouped multi-host inspection while replacing subprocess SSH with typed `srx-relay` sessions.
* **WO:** Provide cross-platform macOS, Linux, and native Windows support inside Sharbh's `Apache-2.0` Rust workspace without requiring WSL.
* **ST:** Upgrade string-level MCP tag limits and `grep`/`jq` checks to fail-closed `Cedar` policies (`srx-policy`) and sandboxed workers (`srx-sandbox`).
* **WT:** Require signed append-only `ADEMark` receipts rather than mutable local JSONL files when AI agents touch production fleets.

---

## Competitive Positioning and TCO

| Dimension | `purple` (`v4.8.1`) | `Termius` | `lazyssh` / `sshs` | Sharbh Target |
| :--- | :--- | :--- | :--- | :--- |
| **Pricing / License** | Free, `MIT` (`$0`) | Proprietary freemium / paid teams | Free OSS (`$0`) | `Apache-2.0` core (`$0`) |
| **Idle Footprint** | Single Rust TUI (`Unmeasured` RSS) | Electron desktop app | Small terminal binary | `<50 MiB` idle `srxd` |
| **Offline / Air-Gap** | Full local SSH/TUI | Account optional / cloud sync focus | Full local SSH | Local-first + E2EE `iroh` |
| **Cloud & Containers** | `18` providers + Docker/Podman | Limited provider sync | None | Plugin/MCP fleet adapters |
| **AI / Policy Gate** | Stdio MCP + per-tag approvals | None native | None | `Cedar` + `srx-sandbox` + `ADEMark` |

---

## Jobs-to-be-Done, Personas, and Switching Costs

| Persona | Primary Job (JTBD) | Current Friction | Switching Cost / Lock-In | Sharbh Wedge |
| :--- | :--- | :--- | :--- | :--- |
| **Infra / SRE Engineer** | Sync cloud hosts and jump cleanly without manual config edits. | Switching between cloud consoles, `ssh`, `scp`, and `docker ps`. | Low; `~/.ssh/config` stays standard. | Native SSH import + unified `srx-relay` sessions. |
| **Homelab Operator** | Monitor tunnels, containers, and keys in one terminal. | Remembering ports, jump chains, and key expiry. | Zero; single binary and text files. | Persistent tabs, key audit, and P2P access. |
| **AI-Assisted DevOps Lead** | Let coding agents diagnose remote hosts without reckless mutations. | Unconfined `ssh` tool access risks destructive edits. | Low; policy config lives in files. | `Cedar`-gated `srx-agent` + signed audit receipts. |

---

## STRIDE Threat Model

| Category | Threat Scenario | Current Mitigation | Residual Gap |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Malicious host or rogue MCP client impersonates endpoint. | Standard OpenSSH host verification and local stdio transport. | No signed multi-device peer attestation (`iroh`). |
| **Tampering** | AI command or malformed cloud sync corrupts `~/.ssh/config` or remote state. | `--dry-run`, partial-sync guard, and one-shot approvals. | No immutable workspace snapshot before remote mutation. |
| **Repudiation** | Disputed AI-executed command on production host. | Rotating `5 MB` JSONL `mcp-audit.log`. | Local JSONL file lacks cryptographic signatures. |
| **Information Disclosure** | Provider token, password, or secret file leaks via logs or AI stdout. | `zeroize`, token redaction, owner-only `purple.log`, `grep`/`jq` prompt. | Indirect leakage via arbitrary remote commands or pipes. |
| **Denial of Service** | Stuck SSH or thread exhaustion wedges MCP server. | Cancel-kills-SSH (`ProxyCommand` included) and thread-limit guard. | No per-tenant CPU/memory cgroup quota around remote jobs. |
| **Elevation of Privilege** | Prompt injection in container logs steers `run_command` to mutate prod. | `ABOUT_OUTPUT` warning, `--read-only`, deny-overrides-allow rules. | Natural-language warning is non-deterministic vs hard `Cedar` caps. |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Prompt injection executes destructive command** | Critical | Medium | Production host state | One-shot human prompt + audit log | Enforce `--read-only` or revoke session token. |
| **Credential leak via alternate remote CLI** | High | Medium | Host secrets exposed to LLM | `grep`/`jq` pattern check | Move secrets behind proxy injection (`srx-relay`). |
| **Partial cloud sync wipes valid hosts** | Medium | Low | Deleted `~/.ssh/config` entries | Azure partial-sync guard + `--dry-run` | Restore config backup and rerun sync. |
| **Orphaned SSH process after AI cancel** | Medium | Low | Lingering remote load/lock | Client-disconnect watcher (`v4.8.1`) | Kill child process group including `ProxyCommand`. |
| **Hardware key (PIV) breaks SCP browser** | Low | Medium | File transfers fail (`#196`) | SCP error message | Fallback to CLI `scp` or update `ssh-agent`. |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | SREs, homelab operators, backend engineers, and DevOps leads managing multi-cloud SSH fleets with `OpenSSH`, `Docker`, `Podman`, and AI coding agents. |
| **Positioning & Messaging** | Zero-account, `MIT`, single-binary replacement for `Termius` and scattered `ssh`/`scp`/`docker` workflows that keeps `~/.ssh/config` clean. |
| **Distribution & Acquisition Channels** | Homebrew Core (`brew install purple`), `getpurple.sh`, crates.io (`purple-ssh`), Nix flake, AUR (`purple-bin`), Reddit launches, and interactive browser demo. |
| **Pricing, Packaging & Monetization** | Free open-source `MIT` binary (`$0`) with optional GitHub Sponsors funding. |
| **Sales Motion & Adoption Loop** | Bottom-up terminal install reading existing `~/.ssh/config` immediately, expanding into cloud sync, container control, and `purple mcp` agent workflows. |
| **Ecosystem, Partnerships & Moats** | `18` cloud providers, `6` secret backends, HashiCorp Vault SSH cert signing, `.mcpb` Claude Desktop bundle, and rapid daily release cadence. |
| **Retention, Expansion & Risks** | Native Windows users hit the WSL barrier; single-maintainer bus factor and shell-string MCP policy limits create enterprise governance friction. |

### Sharbh Counter-GTM Playbook

* **Zero-friction import:** Import `~/.ssh/config` natively into Sharbh's terminal and `srx-relay` layer with zero database migration (`ADR-0006`, `FF-TER-001`).
* **Formal policy wedge:** Convert `purple`'s tag-level MCP approvals into deterministic `Cedar` policies (`srx-policy`), OS-sandboxed workers (`srx-sandbox`), and signed `ADEMark` receipts (`ADR-0004`, `ADR-0005`, `ADR-0007`, `FF-POL-001`).
* **Full-surface parity:** Deliver native macOS, Linux, and Windows builds plus persistent E2EE P2P sessions without requiring WSL or external `ssh` subprocess hacks (`ADR-0001`).

---

## How Sharbh Surpasses or Uses This

### What Makes It Effective Today

* Preserves `~/.ssh/config` formatting, comments, and `ProxyJump` topology while adding `18`-provider cloud sync and agentless Docker/Podman control.
* Ships thoughtful MCP ergonomics: output-grouped `inspect_hosts` (up to `100` hosts), one-shot approvals, cancel-kills-SSH propagation, and explicit `ABOUT_OUTPUT` prompt-injection framing.

### How Sharbh Outperforms or Uses It

* **First-party pure-Rust `Supersede`:** Replaces subprocess-driven SSH TUI management inside `srxd`, `srx-pty`, `srx-relay`, and `srx-ui` with persistent, native cross-platform sessions and zero external `ssh` requirement (`ADR-0001`, `ADR-0006`, `FF-TER-001`).
* **Deterministic policy and audit:** Upgrades string-level MCP tag limits and mutable JSONL logs to fail-closed `Cedar` policies in `srx-policy`, isolated `srx-sandbox` execution, and signed `ADEMark` receipts in `srx-agent` (`ADR-0004`, `ADR-0005`, `ADR-0007`, `FF-POL-001`).
* **Clean-room license posture:** Reimplements observable fleet-grouping and comment-preserving config patterns inside Sharbh's `Apache-2.0` core without bundling `purple-ssh` as a runtime dependency.

### Structural Weaknesses Sharbh Refuses to Inherit

* No reliance on child `ssh` and `scp` subprocesses for core session lifecycle or tunneling.
* No WSL-only story on Windows.
* No unsigned local JSONL files as the sole audit record for AI-initiated infrastructure changes.
* No heuristic `grep`/`jq` command string matching as the primary secret-protection boundary.

---

## Primary Sources

* [erickochen/purple GitHub repository](https://github.com/erickochen/purple)
* [purple website and interactive browser demo](https://getpurple.sh)
* [purple CHANGELOG.md](https://github.com/erickochen/purple/blob/master/CHANGELOG.md)
* [purple SECURITY.md](https://github.com/erickochen/purple/blob/master/SECURITY.md)
* [purple PRIVACY.md](https://github.com/erickochen/purple/blob/master/PRIVACY.md)
* [Homebrew Core purple formula](https://formulae.brew.sh/formula/purple)

---

## Cross-References

* [ADE Landscape Matrix](../../design/landscape.md) (Section 1)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
* [WaveTerm Dossier](../waveterm/README.md)
* [VelaTerm Dossier](../velaterm/README.md)
* [Rex Dossier](../rex/README.md)
