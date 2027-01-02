# tmux

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Terminal Multiplexer (`apps/shankh`)
* **Source / Distribution:** [tmux/tmux](https://github.com/tmux/tmux)
* **Access & License:** Open-source permissive, **`ISC`** (`COPYING`)
* **Language / Stack:** **C** terminal multiplexer (`server-acl.c`, `control.c`, `control-notify.c`, `image-kitty.c`, `image-sixel.c`, `hyperlinks.c`, `json.c`, `events-payload.c`, `fuzz/`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **tmux** (`tmux/tmux`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `tmux/tmux` | SPDX `ISC` | release `3.8b` | stars `51200` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Full client-server control via `tmux` commands, socket flags, and `control.c` control mode. |
| **TUI** | Yes | Multiplexes panes, windows, sessions, copy mode, and status lines inside terminal grids. |
| **Desktop GUI** | Partial | Integrated externally via terminal emulators consuming `control.c` / `control-notify.c` protocol. |
| **IDE** | None | No native IDE shell; embedded inside IDE terminals. |
| **Web** | None | No first-party web UI. |
| **Mobile** | None | No mobile client; accessed indirectly via SSH. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `51,200` stars, `3,150` forks, and `45` open issues on `tmux/tmux` (pushed `2027-01-02`).
* **Verified releases:** `3.8b` (`2026-12-30`), `3.9-rc` (`2026-12-30`), `3.8a` (`2026-12-09`), `3.8` (`2026-09-09`), and `3.7c` (`2026-08-17`).
* **Root security and fuzzing:** Includes `SECURITY.md` and dedicated `fuzz/` directory alongside `server-acl.c`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Low open-issue count (`45`) with active late-2026 maintenance.

---

## Core Concepts and Technical Mechanisms

* **Client-server multiplexer:** Persistent `tmux` server owns PTYs, screen grids, and session trees across detached SSH clients.
* **Graphics protocol handlers:** Root files `image-kitty.c` and `image-sixel.c` decode and relay Kitty and Sixel terminal images.
* **OSC 8 hyperlinks:** `hyperlinks.c` tracks hyperlink identifiers and URLs inside cell metadata across panes.
* **Server access control:** `server-acl.c` manages multi-user socket access permissions for shared sessions.
* **Control mode protocol:** `control.c` and `control-notify.c` expose a line-oriented command and notification stream for GUI wrappers.
* **Structured JSON payloads:** `json.c` and `events-payload.c` emit structured JSON event payloads on modern `3.8x` / `3.9-rc` branches.
* **Fuzzing infrastructure:** Root `fuzz/` tests escape-sequence and input parsing paths against memory errors.
* **Synchronized update loss (`#6136`):** Open bug (`2027-01-02`) reports `CSI ?2026l` closing marker gets lost when buffered output is discarded.
* **macOS width bug (`#6135`):** Open bug (`2027-01-02`) reports `#{C/r:}` handling error for `U+00A0` on macOS.
* **C memory-safety baseline:** Core server executes in C with manual buffer management despite `SECURITY.md` and `fuzz/` coverage.
* **Why Sharbh supersedes it:** Sharbh ships a pure-Rust headless VT and multiplexer engine in **`apps/shankh`** (`srx-pty::vt_core`) with `ReconnectSecret` auth and unconditional escape sanitization.

```mermaid
flowchart LR
    Cli["tmux Client / SSH"] --> Sock["server-acl.c (Unix Socket)"]
    Sock --> Srv["tmux 3.8b Server (C)"]
    Srv --> Img["image-kitty.c, image-sixel.c, hyperlinks.c"]
    Srv --> Ctl["control.c, control-notify.c, json.c"]
    Ctl --> Ev["events-payload.c (Structured Events)"]
    Bug["#6136 CSI ?2026l drop"] -. "Hardening lesson" .-> Shankh["Sharbh apps/shankh (srx-pty)"]
```

---

## Release Notes and Feature Evolution

* **`3.9-rc` (`2026-12-30`):** Release candidate introducing next-cycle enhancements alongside structured `events-payload.c` / `json.c` surfaces.
* **`3.8b` (`2026-12-30`):** Latest stable patch release in the `3.8` series.
* **`3.8a` (`2026-12-09`) and `3.8` (`2026-09-09`):** Major 2026 release line powering active image, hyperlink, and ACL capabilities.
* **`3.7c` (`2026-08-17`):** Final maintenance patch for the `3.7` branch.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Standard `~/.tmux.conf` and XDG config paths loaded at server start or reload.
* **Access control:** `server-acl.c` rules restrict which local OS users attach to a shared server socket.
* **Control protocol:** Clients invoke control mode (`-C` / `-CC`) backed by `control.c`, `control-notify.c`, and `json.c`.
* **Trust scope:** Untrusted program output enters PTY parsing directly; escape sanitization and `CSI ?2026` state tracking (`#6136`) remain critical.
* **Keybindings:** Prefix-key command table (`C-b` default) remappable through user configuration files.

---

## Developer Workflow Analysis

1. **Attach and detach persistent sessions:** Keep builds, editors, and agent CLIs alive across SSH drops and shell restarts.
2. **Coordinate multi-pane layouts:** Split terminals into panes and windows for parallel logs, tests, and interactive shells.
3. **Bridge desktop terminals via control mode:** External apps consume `control.c` and `events-payload.c` streams for native tabs.
4. **Replace C server risk in Sharbh:** Move persistent session state to `apps/shankh` (`srx-pty`) with typed IPC and `ReconnectSecret` tokens.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `51,200` stars, `3,150` forks, and only `45` open issues on `tmux/tmux` (`ISC`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Idle RSS, throughput, and latency:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Strong track record backed by `SECURITY.md`, `server-acl.c`, and `fuzz/`.
* **Open issue `#6136` (`2027-01-02`):** Synchronized update end sequence `CSI ?2026l` can be lost when output is discarded, leaving terminals frozen.
* **Open issue `#6135` (`2027-01-02`):** macOS `#{C/r:}` format handling misbehaves on non-breaking space `U+00A0`.
* **Terminal injection class:** Untrusted tool output can inject escape sequences unless callers sanitize control codes ([arXiv:2412.06090v1](https://arxiv.org/abs/2412.06090v1)).

---

## Architectural Trade-offs and Limitations

* **C implementation surface:** Mature and compact C code still carries inherent memory-safety risk compared with pure Rust.
* **Text-oriented control protocol:** Legacy line-oriented `control.c` streams lack typed binary framing and cryptographic client tokens.
* **External emulator coupling:** `tmux` must pass through Kitty (`image-kitty.c`), Sixel (`image-sixel.c`), and `CSI ?2026` sequences across two parsers.
* **No native ADE semantics:** `tmux` has no concept of worktrees, `HolisticCheckpoint` rewinds, or `DropPasteGuard` safety checks.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`ISC`** license, `51,200` stars, `45` open issues. | Written in C; lacks Rust memory guarantees. |
| `0` GitHub GHSAs; `server-acl.c`, `fuzz/` active. | Double-parser glitches (`#6136` `CSI ?2026l`). |

| Opportunities | Threats |
| :--- | :--- |
| `json.c` / `events-payload.c` aid automation. | Pure-Rust multiplexers (`zellij`, `shankh`). |
| Kitty + Sixel + OSC 8 modernize UX. | Native ADE panes reduce need for nested tmux. |

* **Strategic takeaway:** Treat **`tmux`** as the canonical **`ISC`** multiplexer benchmark, and **`Supersede`** it cleanly with **`apps/shankh`** (`srx-pty`).

---

## Competitive Positioning and TCO

| Dimension | tmux (`3.8b`) | iTerm2 (`3.7` nightly) | Sharbh `apps/shankh` (`srx-pty`) |
| --- | --- | --- | --- |
| Primary license | **`ISC`** | **`GPL-2.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Disqualified`** | First-party engine (`ADR-0056`) |
| Primary language | C | Swift and Objective-C | Pure Rust (`Track A` + `wasm32`) |
| OS scope | Cross-OS POSIX | macOS only | Cross-OS + `wasm32` `vte 0.15` |
| Security posture | `server-acl.c`, `fuzz/`, `0` GHSAs | `deps.sb`, `0` GitHub GHSAs | `ReconnectSecret`, `DropPasteGuard`, sanitize |
| Pricing / cost | `$0` OSS | `$0` OSS (`GPL-2.0`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` license fee and minimal issue churn, yet nested terminal debugging and missing agent guards add developer friction.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Standardizes persistent SSH sessions and ACL-protected shared debugging terminals.
* **Security engineer:** Reviews socket ACLs (`server-acl.c`) and prompt-injection exposure across multiplexed panes.
* **SRE / operator:** Recovers long-running incident sessions after network drops and terminal disconnects.
* **Developer:** Splits shell, test, and editor panes with keyboard-driven speed.
* **Switching costs and lock-in:** Moderate — deep muscle memory around `C-b` bindings and `~/.tmux.conf` scripts slows migration.

---

## STRIDE Threat Model

| Category | Risk in tmux (`3.8b`) | Mitigation in Sharbh (`srx-pty` / `apps/shankh`) |
| :--- | :--- | :--- |
| **Spoofing** | Local socket impersonation without strict ACLs | Authenticate reattach via `ReconnectSecret` token |
| **Tampering** | Malicious paste injects newlines or escapes | Gate input through `DropPasteGuard` |
| **Repudiation** | Unlogged commands across shared `server-acl.c` panes | Emit typed IPC audit events from `srxd` |
| **Information Disclosure** | Shared-session output leaks secrets across users | Scrub secrets via `K-INV-12` `LinearSecretMatcher` |
| **Denial of Service** | Dropped `CSI ?2026l` leaves client frozen (`#6136`) | Bound sync-update timers inside `vt_core` |
| **Elevation of Privilege** | Escape-sequence injection attacks ([arXiv:2412.06090v1](https://arxiv.org/abs/2412.06090v1)) | Unconditionally sanitize escapes in `vt_core` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Lost `CSI ?2026l` sync marker (`#6136`) | Medium | Medium | Frozen pane redraw | Timeout watchdog | Reset sync state after bounded frame deadline |
| `U+00A0` width glitch on macOS (`#6135`) | Low | Medium | Misaligned status/pane text | Unicode width tests | Use single-source width tables |
| Unsafe paste injection | High | High | Unintended command execution | `DropPasteGuard` scan | Prompt user before sending multiline paste |
| C parser crash in image decoder | High | Low | Server disconnects all sessions | `fuzz/` corpus CI | Isolate PTY parser in pure-Rust `srx-pty` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | POSIX developers, SREs, SSH-heavy engineers, and remote server operators. |
| **Positioning & Messaging** | Minimal, rock-solid `ISC` terminal multiplexer that survives disconnects everywhere. |
| **Distribution & Acquisition Channels** | OS package managers, GitHub releases (`3.8b`), and universal dotfiles ecosystems. |
| **Pricing, Packaging & Monetization** | Free `ISC` open source; `$0` per seat with zero commercial upsell. |
| **Sales Motion & Adoption Loop** | Ubiquitous word-of-mouth default on Linux/macOS servers and developer workstations. |
| **Ecosystem, Partnerships & Moats** | `51,200` stars, `45` open issues, decades of muscle memory, and emulator control-mode support. |
| **Retention, Expansion & Risks** | Native ADE panes and pure-Rust multiplexers erode nested-`tmux` workflows. |

### Sharbh Counter-GTM Playbook

* **Eliminate double-parser glitches:** Replace nested `tmux` plus emulator stacks with single-engine `apps/shankh` (`srx-pty::vt_core`).
* **Support `wasm32` natively:** Pair `alacritty_terminal` on native targets with pure `vte 0.15` cell grids on `wasm32` per `ADR-0056`.
* **Ship built-in agent safety:** Bundle `ReconnectSecret`, `DropPasteGuard`, and unconditional escape sanitization by default.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes tmux Effective Today

* Lean, ubiquitous `ISC` multiplexer (`51,200` stars, `45` open issues, `0` GitHub GHSAs) adding Kitty, Sixel, OSC 8, `server-acl.c`, and JSON event payloads in `3.8b` / `3.9-rc`.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/shankh`** (`libshankh_*` paired with `srx-pty`) under `Apache-2.0`, [ADR-0005](../../adr/0005-vt.md), and [ADR-0056](../../adr/0056-apps.md).
* **Cryptographic session custody:** `srx-pty` authenticates client reattachment with `ReconnectSecret` and inspects pastes through `DropPasteGuard`.
* **Dual native and `wasm32` grid:** `vt_core` gates `alacritty_terminal` off `wasm32` and serves a pure `vte 0.15` grid in browsers.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Manual C memory management across image and escape-sequence decoders.
* Dropped synchronized-update markers (`#6136`, `CSI ?2026l`) across double-parsed output streams.
* Missing built-in prompt-injection sanitization ([arXiv:2412.06090v1](https://arxiv.org/abs/2412.06090v1)) and `K-INV-12` secret scrubbing.

---

## Primary Sources

* [tmux/tmux Repository (`ISC`)](https://github.com/tmux/tmux)
* [Issue `#6136`: `CSI ?2026l` lost when output discarded](https://github.com/tmux/tmux/issues/6136)
* [Issue `#6135`: macOS `#{C/r:}` `U+00A0` handling](https://github.com/tmux/tmux/issues/6135)
* [Terminal Prompt-Injection Research (`arXiv:2412.06090v1`)](https://arxiv.org/abs/2412.06090v1)

---

## Cross-References

* [iterm2 Dossier](../iterm2/README.md)
* [ghostty Dossier](../ghostty/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0005: VT and PTY Architecture](../../adr/0005-vt.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
