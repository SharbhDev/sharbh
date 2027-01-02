# iterm2

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Terminal Emulator (`apps/shankh`)
* **Source / Distribution:** [gnachman/iTerm2](https://github.com/gnachman/iTerm2) | [iterm2.com](https://iterm2.com)
* **Access & License:** Strong copyleft, **`GPL-2.0`** (`LICENSE`)
* **Language / Stack:** **Swift and Objective-C** macOS terminal emulator (`version.txt` `3.7.%(extra)s`, `iTermAI`, `iTermBrowserPlugin`, `WebExtensionsFramework`, `ClaudeCodeHookEvent.swift`, `iTerm2SandboxedWorker`, `it2cli`, `deps.sb`, `SwiftyMarkdown`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **iterm2** (`gnachman/iTerm2`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `gnachman/iTerm2` | SPDX `GPL-2.0` | release `v20270101-nightly` | stars `18417` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Ships `it2cli` command-line integration alongside shell utilities. |
| **TUI** | Partial | Hosts terminal grids and `tmux` control-mode integration on macOS. |
| **Desktop GUI** | Yes | Full native macOS AppKit / Swift terminal (`iTerm2`, `3.7.%(extra)s`). |
| **IDE** | None | No standalone code editor; integrates with agent hooks (`ClaudeCodeHookEvent.swift`). |
| **Web** | Partial | Embeds browser functionality via `iTermBrowserPlugin` and `WebExtensionsFramework`. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `18,417` stars, `1,626` forks, and `118` open GitHub items on `gnachman/iTerm2` (pushed `2027-01-02`).
* **Primary issue tracker:** Main bug backlog resides on GitLab (`gitlab.com/gnachman/iterm2`) rather than GitHub issues.
* **Verified version and nightly cadence:** `version.txt` reports `3.7.%(extra)s`; nightly tag reaches `v20270101-nightly`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Ships `iTerm2SandboxedWorker` and macOS Seatbelt profile `deps.sb`.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `GPL-2.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **macOS-native stack:** Built in Swift and Objective-C for AppKit, trading cross-platform reach for macOS depth.
* **Integrated AI subsystem:** `iTermAI` embeds AI assistant features directly inside the terminal repository.
* **Embedded browser plugin:** `iTermBrowserPlugin` and `WebExtensionsFramework` pull web rendering and extension APIs into the terminal shell.
* **Agent hook integration:** Repository contains `ClaudeCodeHookEvent.swift` and `claude-code-integration-research.md` for coding-agent lifecycle events.
* **Worker sandboxing:** `iTerm2SandboxedWorker` and `deps.sb` isolate selected helper dependencies under macOS sandbox profiles.
* **Scriptable CLI:** `it2cli` exposes terminal session control from command-line automation scripts.
* **Markdown rendering component:** `SwiftyMarkdown` renders formatted Markdown text inside terminal-hosted views.
* **Version line:** `version.txt` tracks `3.7.%(extra)s` with continuous nightly tags (`v20270101-nightly`).
* **Tracker split:** GitHub hosts `18,417` stars and mirror issues (`118` open), while primary triage stays on GitLab.
* **Why Sharbh disqualifies it:** Beyond `GPL-2.0`, embedding browser, AI, and Markdown layers directly inside a single macOS GUI violates Sharbh's headless Layer 0 modularity (`ADR-0056`).

```mermaid
flowchart LR
    GUI["iTerm2 Desktop GUI (Swift / Obj-C)"] --> AI["iTermAI + ClaudeCodeHookEvent.swift"]
    GUI --> Web["iTermBrowserPlugin + WebExtensionsFramework"]
    GUI --> MD["SwiftyMarkdown + it2cli"]
    GUI --> Sbx["iTerm2SandboxedWorker + deps.sb"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (GPL-2.0)" .-> GUI
```

---

## Release Notes and Feature Evolution

* **`v20270101-nightly` (`2027-01-01`):** Continuous nightly tag tracking the `3.7.%(extra)s` development line (`pushed_at: 2027-01-02`).
* **Agent-era additions:** Root tree reflects active `iTermAI`, `ClaudeCodeHookEvent.swift`, `iTermBrowserPlugin`, and `WebExtensionsFramework` modules.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** macOS preferences plist and dynamic profiles managed inside the GUI application.
* **Sandbox profile:** `deps.sb` defines macOS Seatbelt restrictions for helper execution.
* **CLI bridge:** `it2cli` drives running sessions without editing plist files directly.
* **Trust scope:** Coupling `iTermBrowserPlugin`, `WebExtensionsFramework`, and `iTermAI` expands the privilege surface around terminal PTYs.
* **Keybindings:** Rich macOS hotkey window, pane, and profile shortcuts configured inside the GUI preferences pane.

---

## Developer Workflow Analysis

1. **Do not adopt `iTerm2` code or profiles:** `GPL-2.0` prohibits linking, copying, or adapting source files into `Apache-2.0` Sharbh.
2. **Study agent-hook UX concepts:** Observe how `ClaudeCodeHookEvent.swift` surfaces coding-agent state transitions inside a terminal.
3. **Separate browser, chat, and terminal engines:** Keep `apps/netrh`, `apps/sutrh`, and `apps/shankh` strictly decoupled rather than bundled inside one macOS app.
4. **Ship cross-platform defaults:** Target Linux, macOS, Windows, and `wasm32` from one pure-Rust `srx-pty` engine.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `18,417` stars, `1,626` forks, and `118` open GitHub items (`gnachman/iTerm2`, pushed `2027-01-02`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02` (GitLab hosts primary issue tracking).
* **Idle RSS, input latency, and memory footprint:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Primary advisory and bug discussion occurs on GitLab (`gitlab.com/gnachman/iterm2`).
* **Sandboxing posture:** Ships `iTerm2SandboxedWorker` and `deps.sb` to contain auxiliary worker operations.
* **Expanded attack surface:** Adding `iTermBrowserPlugin`, `WebExtensionsFramework`, and `iTermAI` increases exposure around shell credentials and PTY output.
* **Terminal prompt injection:** All terminal emulators face escape-sequence injection risks from untrusted output ([arXiv:2412.06090v1](https://arxiv.org/abs/2412.06090v1)).

---

## Architectural Trade-offs and Limitations

* **macOS-only lock-in:** Swift and Objective-C prevent sharing the terminal core across Linux, Windows, or `wasm32` web surfaces.
* **Monolithic feature creep:** Bundling browser plugins, WebExtensions, Markdown, and AI hooks inside the GUI expands complexity and RSS.
* **Copyleft license:** `GPL-2.0` blocks clean reuse inside Sharbh's `Apache-2.0` workspace.
* **Split tracker visibility:** GitHub mirror (`118` open) does not reflect the full GitLab issue volume.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Deep macOS UX (`18,417` stars); `it2cli` + `deps.sb`. | **`GPL-2.0`** excluded from Sharbh allowlist. |
| Early `ClaudeCodeHookEvent.swift` & `iTermAI`. | macOS-only; monolithic GUI + browser plugin. |

| Opportunities | Threats |
| :--- | :--- |
| `WebExtensionsFramework` unifies web + shell. | Cross-OS Rust terminals (`ghostty`, `shankh`). |
| Mature nightly cadence (`v20270101-nightly`). | Rising complexity of browser + AI attack surface. |

* **Strategic takeaway:** Keep **`iterm2`** strictly **`Disqualified`** under `GPL-2.0`, and build decoupled cross-OS **`apps/shankh`** (`srx-pty`).

---

## Competitive Positioning and TCO

| Dimension | iterm2 (`3.7` nightly) | tmux (`3.8b`) | Sharbh `apps/shankh` (`srx-pty`) |
| --- | --- | --- | --- |
| Primary license | **`GPL-2.0`** | **`ISC`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Supersede`** | First-party engine (`ADR-0056`) |
| Primary language | Swift and Objective-C | C | Pure Rust (`Track A` + `wasm32`) |
| OS scope | macOS only | Cross-OS POSIX | Cross-OS + `wasm32` `vte 0.15` |
| Bundled AI / web | `iTermAI` + `iTermBrowserPlugin` | None | Decoupled `apps/sutrh` + `apps/netrh` |
| Pricing / cost | `$0` OSS (`GPL-2.0`) | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` per macOS seat, yet teams incur heterogeneous tooling costs across Linux/Windows CI and desktop environments.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Rejects macOS-only `GPL-2.0` terminals when standardizing cross-OS developer fleets.
* **Security engineer:** Audits browser-in-terminal risk (`iTermBrowserPlugin`, `WebExtensionsFramework`) alongside `deps.sb`.
* **SRE / operator:** Uses `tmux` integration and `it2cli` scripting for multi-host macOS workflows.
* **Developer:** Values rich macOS rendering, Markdown views (`SwiftyMarkdown`), and coding-agent hooks (`ClaudeCodeHookEvent.swift`).
* **Switching costs and lock-in:** High for macOS users relying on custom plist profiles, triggers, and `it2cli` scripts.

---

## STRIDE Threat Model

| Category | Risk in iterm2 (`3.7` nightly) | Mitigation in Sharbh (`srx-pty` / `apps/shankh`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged agent-hook events or terminal titles | Authenticate IPC sessions with `ReconnectSecret` |
| **Tampering** | Untrusted WebExtension accesses terminal context | Separate `apps/netrh` from `apps/shankh` processes |
| **Repudiation** | Unaudited `iTermAI` or `it2cli` shell actions | Record structured events in `srxd` |
| **Information Disclosure** | Embedded browser shares process with PTY host | Keep `TrustedChromeVault` in `srxd`; scrub secrets |
| **Denial of Service** | Heavy GUI/browser plugin stalls terminal rendering | Isolate headless `vt_core` from UI and web workers |
| **Elevation of Privilege** | Escape-sequence injection ([arXiv:2412.06090v1](https://arxiv.org/abs/2412.06090v1)) | Sanitize escapes and enforce `DropPasteGuard` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `GPL-2.0` contamination | Critical | Low | Repository compliance breach | `deny.toml` / `ratchet check` | Block import; clean-room rewrite |
| Browser plugin bug crashes terminal | High | Medium | Loss of active shell panes | Process crash logs | Isolate `srx-webview` worker from `srx-pty` |
| Cross-OS config drift | Medium | High | Broken Linux/Windows onboarding | Team setup checks | Ship unified `.srx/` config across OSes |
| Prompt injection via ANSI escapes | High | Medium | Unintended shell execution | `vt_core` sanitizer tests | Strip dangerous sequences unconditionally |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Individual macOS software engineers and power users seeking a full-featured native terminal. |
| **Positioning & Messaging** | The veteran macOS terminal replacement adding AI (`iTermAI`), browser plugins, and agent hooks. |
| **Distribution & Acquisition Channels** | `iterm2.com`, Homebrew cask, GitHub (`18,417` stars), and nightly releases (`v20270101-nightly`). |
| **Pricing, Packaging & Monetization** | Free `GPL-2.0` open source with optional donations; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Decades of macOS developer habit, deep configuration breadth, and fast nightly updates. |
| **Ecosystem, Partnerships & Moats** | Native AppKit feel, `tmux -CC` control-mode integration, and early `ClaudeCodeHookEvent.swift` work. |
| **Retention, Expansion & Risks** | macOS-only boundary, rising cross-OS Rust competition, and `iTermBrowserPlugin` bloat risk. |

### Sharbh Counter-GTM Playbook

* **One engine across every OS:** Ship `apps/shankh` (`srx-pty`) on macOS, Linux, Windows, and `wasm32` from one `Apache-2.0` core.
* **Keep modules isolated:** Pair `apps/shankh` with separate `apps/netrh` and `apps/sutrh` engines instead of embedding a browser plugin inside the terminal.
* **Enforce safe agent hooks:** Route coding-agent events through `srxd` with `K-INV-12` secret scrubbing and `DropPasteGuard`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes iterm2 Effective Today

* Mature macOS terminal (`18,417` stars, `3.7.%(extra)s` line) with `it2cli`, `deps.sb`, `iTerm2SandboxedWorker`, `iTermAI`, and `ClaudeCodeHookEvent.swift`.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `iterm2` due to `GPL-2.0` copyleft; it uses zero `iterm2` code or scripts.
* **Dedicated Core 4 engine:** Sharbh builds **`apps/shankh`** (`libshankh_*` with `srx-pty`) under `Apache-2.0`, [ADR-0005](../../adr/0005-vt.md), and [ADR-0056](../../adr/0056-apps.md).
* **Cross-surface portability:** `srx-pty::vt_core` delivers a native `alacritty_terminal` backend plus a pure `vte 0.15` grid for `wasm32`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `GPL-2.0` copyleft and macOS-only Swift/Objective-C lock-in.
* Bundling `iTermBrowserPlugin`, `WebExtensionsFramework`, and `iTermAI` inside one GUI shell.
* Split issue tracking across GitHub mirrors (`118` open) and external GitLab queues.

---

## Primary Sources

* [gnachman/iTerm2 Repository (`GPL-2.0`)](https://github.com/gnachman/iTerm2)
* [iTerm2 Official Website](https://iterm2.com)
* [iTerm2 GitLab Issue Tracker](https://gitlab.com/gnachman/iterm2)
* [Terminal Prompt-Injection Research (`arXiv:2412.06090v1`)](https://arxiv.org/abs/2412.06090v1)

---

## Cross-References

* [tmux Dossier](../tmux/README.md)
* [ghostty Dossier](../ghostty/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0005: VT and PTY Architecture](../../adr/0005-vt.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
