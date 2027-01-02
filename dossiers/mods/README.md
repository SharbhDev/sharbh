# mods

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Chat CLI (`apps/sutrh`)
* **Source / Distribution:** [charmbracelet/mods](https://github.com/charmbracelet/mods)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`, **archived `2026-03-09`**)
* **Language / Stack:** **Go `1.25.0`** CLI AI chat tool (`mods.go`, `config.go`, `db.go`, `mcp.go`, `messages.go`, `stream.go`, `sha.go`, `styles.go`, `term.go`, `anim.go`, `bubbletea`, `glamour`, `huh`, `lipgloss`, `modernc.org/sqlite`, `mark3labs/mcp-go`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **mods** (`charmbracelet/mods`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `charmbracelet/mods` | SPDX `MIT` | release `v1.8.1` | stars `4518` | pushed `2026-03-09` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Unix-pipe AI chat CLI built with `cobra` and `pflag` (`mods.go`, `flag.go`). |
| **TUI** | Partial | Renders styled Markdown output and forms via `bubbletea`, `glamour`, `huh`, and `lipgloss`. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | No web UI. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `4,518` stars, `237` forks, and `85` open issues on `charmbracelet/mods` (**archived `2026-03-09`**).
* **Sunset notice:** Root `README.md` directs users to `crush run` in `charmbracelet/crush` after the `2026-03-09` archive.
* **Verified releases:** `v1.8.1` (`2025-07-10`), `v1.8.0` (`2025-07-03`), `v1.7.0` (`2025-01-16`), `v1.6.0` (`2024-09-12`), and `v1.5.0` (`2024-07-30`).
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Archived status mandates **`Disqualified`** per `AGENTS.md` Section 2.

---

## Core Concepts and Technical Mechanisms

* **Archive exclusion gate:** Charmbracelet archived `mods` on `2026-03-09` in favor of `crush run`, which triggers **`Disqualified`** under `AGENTS.md`.
* **Pipe-first CLI design:** `main.go`, `flag.go`, and `load.go` read stdin pipes, files, and CLI prompts cleanly using `cobra` and `pflag`.
* **Local SQLite history:** `db.go` and `sha.go` persist conversations via pure-Go `modernc.org/sqlite` and `jmoiron/sqlx`.
* **Streaming Markdown output:** `stream.go`, `styles.go`, `term.go`, and `anim.go` render live responses with `bubbletea`, `glamour`, `huh`, and `lipgloss`.
* **Model Context Protocol client:** `mcp.go` integrates `mark3labs/mcp-go` (`v0.45.0`) to invoke external MCP tools.
* **Multi-provider Go SDKs:** `go.mod` wires `openai-go`, `anthropic-sdk-go`, `ollama`, and `cohere-go` alongside `aws-sdk-go-v2` and `azcore` indirect deps.
* **YAML config schema:** `config.go` and `config_template.yml` drive provider keys, model aliases, and roles via `adrg/xdg` and `yaml.v3`.
* **Message data model:** `messages.go` manages turn history sent across providers during continued conversations.
* **Unpatched Google Provider crash (`#662`):** Open issue (`2026-01-23`) reports a runtime crash with the Google provider.
* **Unshipped clipboard flag (`#659`):** Open feature request (`2026-01-13`) seeks a flag to attach clipboard contents.
* **Why Sharbh disqualifies it:** Archived upstream receives zero security patches for `go.mod` dependencies (`v1.8.1` stalled since `2025-07-10`); **`apps/sutrh`** (`srx-kit`) replaces pipe-chat workflows actively.

```mermaid
flowchart LR
    Pipe["stdin / flags (cobra + pflag)"] --> Mods["mods.go (Go 1.25.0, MIT)"]
    Mods --> DB["db.go + sha.go (modernc.org/sqlite)"]
    Mods --> MCP["mcp.go (mark3labs/mcp-go)"]
    Mods --> Prov["openai-go, anthropic-sdk-go, ollama, cohere-go"]
    Mods --> Out["stream.go + glamour + bubbletea"]
    Arch["Archived 2026-03-09 -> crush run"] -. "Disqualified" .-> Mods
```

---

## Release Notes and Feature Evolution

* **`v1.8.1` (`2025-07-10`):** Final published release before the `2026-03-09` archive announcement.
* **`v1.8.0` (`2025-07-03`):** Final minor release in the `v1.8.x` line.
* **`v1.7.0` (`2025-01-16`), `v1.6.0` (`2024-09-12`), `v1.5.0` (`2024-07-30`):** Earlier milestones building CLI piping, roles, and SQLite conversation storage.
* **Sunset (`2026-03-09`):** Maintainers archived `charmbracelet/mods` and migrated non-interactive AI work to `crush run`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `config.go` loads XDG YAML configuration (`adrg/xdg`, `yaml.v3`) patterned after `config_template.yml`.
* **Local storage:** `db.go` stores hashed conversation IDs (`sha.go`) inside SQLite (`modernc.org/sqlite`).
* **Environment overrides:** `caarlos0/env/v9` maps environment variables into CLI configuration fields.
* **Trust scope:** `mcp.go` invokes external MCP servers declared in user config; no policy engine gates tool calls.
* **Keybindings:** Non-interactive pipe CLI with `huh` interactive prompts; no persistent multi-pane keymap.

---

## Developer Workflow Analysis

1. **Avoid adopting archived binaries:** Do not ship or wrap `mods` (`2026-03-09` archive, last release `v1.8.1` on `2025-07-10`).
2. **Preserve Unix-pipe ergonomics:** Support clean stdin-to-stdout streaming in `apps/sutrh` (`srx-kit`) alongside desktop/TUI panes.
3. **Keep SQLite history unified:** Store conversation DAGs inside Sharbh's daemon-owned `srx-store` rather than a separate CLI SQLite file.
4. **Gate MCP calls with policy:** Pair MCP clients with Sharbh `Cedar` authorization instead of unguarded `mcp.go` execution.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `4,518` stars, `237` forks, and `85` open issues on `charmbracelet/mods` (`MIT`, archived).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Startup latency and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Archived maintenance halt (`2026-03-09`):** Zero ongoing patches for `openai-go`, `anthropic-sdk-go`, `ollama`, `mcp-go`, or `modernc.org/sqlite`.
* **Open issue `#662` (`2026-01-23`):** Runtime crash when selecting the Google provider.
* **Open issue `#659` (`2026-01-13`):** Users request clipboard attachment via a CLI flag.
* **Unguarded MCP invocation:** `mcp.go` connects configured MCP servers without Cedar-style fail-closed policy enforcement.

---

## Architectural Trade-offs and Limitations

* **Frozen codebase:** `v1.8.1` (`2025-07-10`) predates newer provider APIs and MCP spec revisions.
* **No active owner:** Charmbracelet shifted roadmap effort to `crush run`.
* **Standalone store:** `db.go` creates an isolated conversation database disconnected from editor, PTY, and Git checkpoints.
* **Go SDK dependency weight:** `go.mod` pulls `aws-sdk-go-v2`, `azcore`, `openai-go`, `anthropic-sdk-go`, `cohere-go`, and `ollama` into a small CLI.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Clean **`MIT`** pipe UX (`4,518` stars). | **Archived `2026-03-09`** (`Disqualified`). |
| `modernc.org/sqlite` + `mcp-go` + `glamour`. | Last tag `v1.8.1` (`2025-07-10`); `#662` crash. |

| Opportunities | Threats |
| :--- | :--- |
| Concept informs `srx` non-interactive mode. | Superseded upstream by `charmbracelet/crush`. |
| Pure-Rust `apps/sutrh` inherits pipe UX. | Unpatched SDK drift in `go.mod` over time. |

* **Strategic takeaway:** Keep **`mods`** strictly **`Disqualified`** as an archived repo, and carry its pipe-first simplicity into **`apps/sutrh`** (`srx-kit`).

---

## Competitive Positioning and TCO

| Dimension | mods (`v1.8.1`, archived) | chatbox (`v1.25.3`) | Sharbh `apps/sutrh` (`srx-kit`) |
| --- | --- | --- | --- |
| Primary license | **`MIT`** (archived) | **`GPL-3.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | First-party engine (`ADR-0056`) |
| Maintenance status | Archived `2026-03-09` | Active (`v1.25.3`) | Active pure-Rust core |
| Runtime stack | Go `1.25.0` CLI | TypeScript / Electron | Pure Rust (`no_std` core + `wasm32`) |
| MCP security | `mark3labs/mcp-go` (no Cedar) | Remote MCP (`#4270` bug) | `Cedar` fail-closed policy + `srxd` |
| Pricing / cost | `$0` OSS (archived) | `$0` OSS (`GPL-3.0`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` license fee, yet supporting an archived Go binary requires maintaining a private fork for every provider and CVE fix.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Retires archived tools (`mods`) from developer dotfiles and CI helper containers.
* **Security engineer:** Flags unmaintained dependency trees (`go.mod` frozen at `2026-03-09`) for removal.
* **SRE / operator:** Pipes logs and alerts into a fast CLI assistant without starting a GUI.
* **Developer:** Runs quick non-interactive prompts (`stdin | tool`) with saved Markdown history.
* **Switching costs and lock-in:** Low — simple YAML config (`config_template.yml`) and SQLite conversation history ease migration.

---

## STRIDE Threat Model

| Category | Risk in mods (`v1.8.1`, archived) | Mitigation in Sharbh (`srx-kit` / `apps/sutrh`) |
| :--- | :--- | :--- |
| **Spoofing** | Stale provider SDK auth handling after archive | Actively maintained pure-Rust provider adapters |
| **Tampering** | Unguarded MCP tool calls via `mcp.go` | Fail-closed `Cedar` policy + `TrustLevel` tags |
| **Repudiation** | Separate SQLite file lacks workspace checkpoint links | Unify history inside `srxd` / `srx-store` |
| **Information Disclosure** | Piped logs leak secrets to cloud APIs | Scrub with `K-INV-12` `LinearSecretMatcher` |
| **Denial of Service** | Unfixed Google Provider crash (`#662`) | Maintained error recovery + `64 KiB` tail cap |
| **Elevation of Privilege** | Unpatched transitive Go module CVEs | Active `deny.toml` + `cargo audit` CI |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unpatched transitive Go CVE | High | High | Compromised CLI host | SBOM / vuln scanner | Replace with `apps/sutrh` or `crush run` |
| Google provider crash (`#662`) | Medium | High | Failed pipeline run | Non-zero exit code | Switch provider or retire binary |
| Secret leaked via stdin pipe | High | Medium | External API exposure | `K-INV-12` scanner | Enforce `LinearSecretMatcher` before send |
| Broken API schema after archive | Medium | High | Permanent feature loss | HTTP 4xx errors | Migrate to active `srx-kit` client |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Terminal-centric developers who pipe command output straight into LLMs. |
| **Positioning & Messaging** | Minimalist Charmbracelet CLI bringing formatted Markdown AI replies to Unix pipes. |
| **Distribution & Acquisition Channels** | Homebrew, Go install, `goreleaser`, and GitHub (`4,518` stars). |
| **Pricing, Packaging & Monetization** | Free `MIT` open source (`$0`); retired to focus on `charmbracelet/crush`. |
| **Sales Motion & Adoption Loop** | Strong Charmbracelet brand trust drove fast adoption among `bubbletea` / `glamour` fans. |
| **Ecosystem, Partnerships & Moats** | Polished terminal aesthetics (`lipgloss`, `glamour`, `huh`); now folded into `crush`. |
| **Retention, Expansion & Risks** | Complete upstream sunset on `2026-03-09`; zero future maintenance. |

### Sharbh Counter-GTM Playbook

* **Deliver pipe-first + ADE continuity:** Let `srx` consume stdin streams via **`apps/sutrh`** (`srx-kit`) and inspect the same `chat_dag` in GUI/TUI.
* **Scrub piped secrets automatically:** Run `K-INV-12` `LinearSecretMatcher` before sending terminal output to any model.
* **Avoid tool fragmentation:** Replace separate `mods` SQLite stores with `srx-store` and `HolisticCheckpoint` history.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes mods Effective Today

* Clean **`MIT`** pipe-first design (`4,518` stars), local `modernc.org/sqlite` storage (`db.go`), `glamour` Markdown streaming (`stream.go`), and `mark3labs/mcp-go` support.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh disqualifies `mods` under `AGENTS.md` Section 2 due to its `2026-03-09` archive status.
* **Dedicated Core 4 engine:** Sharbh builds **`apps/sutrh`** (`libsutrh_*` paired with `srx-kit`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Active security & IR:** `srx-kit` delivers `pulldown-cmark` sealed-and-tail IR (`64 KiB` cap), per-node `TrustLevel`, `seq: u64`, and `K-INV-12` redaction parity.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Archived `2026-03-09` maintenance freeze and stale `v1.8.1` release (`2025-07-10`).
* Unpatched Google provider crash (`#662`) and unguarded `mcp.go` tool execution.
* Isolated CLI SQLite database separated from ADE checkpoints and policy rules.

---

## Primary Sources

* [charmbracelet/mods Repository (`MIT`, archived)](https://github.com/charmbracelet/mods)
* [Issue `#662`: Crash with Google Provider](https://github.com/charmbracelet/mods/issues/662)
* [Issue `#659`: Attach clipboard as a flag](https://github.com/charmbracelet/mods/issues/659)
* [Harness Engineering (`arXiv:2609.00006v1`)](https://arxiv.org/abs/2609.00006v1)

---

## Cross-References

* [chatbox Dossier](../chatbox/README.md)
* [crush Dossier](../crush/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
