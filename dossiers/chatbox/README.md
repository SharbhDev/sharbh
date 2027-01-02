# chatbox

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Chat Client (`apps/sutrh`)
* **Source / Distribution:** [chatboxai/chatbox](https://github.com/chatboxai/chatbox) | [chatboxai.app](https://chatboxai.app)
* **Access & License:** Strong copyleft, **`GPL-3.0`** (`LICENSE`)
* **Language / Stack:** **TypeScript / Electron** (`xyz.chatboxapp.ce`, Node `>=22.13.0 <23.0.0`, `pnpm >=10.17.0`, `electron-builder.yml`, `electron.vite.config.ts`, `vite.config.web.ts`, `packages/@chatbox/core`, `packages/@chatbox/react`, `packages/@chatbox/i18n`, `team-sharing/`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **chatbox** (`chatboxai/chatbox`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `chatboxai/chatbox` | SPDX `GPL-3.0` | release `v1.25.3` | stars `42931` | pushed `2026-12-30` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Development scripts run via `pnpm`, `electron-vite`, `vitest`, and `eval:session-rag`. |
| **TUI** | None | No terminal chat UI. |
| **Desktop GUI** | Yes | Primary Electron client packaged via `electron-builder.yml` for macOS, Linux, and Windows. |
| **IDE** | None | No IDE extension. |
| **Web** | Yes | Builds web target via `vite.config.web.ts` and `pnpm run build:web`. |
| **Mobile** | Partial | Tracks iOS builds and mobile worker script (`build-mobile-work-worker.cjs`, issue `#4270`). |
| **Tablet** | None | No dedicated tablet workspace. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `42,931` stars, `4,474` forks, and `1,479` open issues on `chatboxai/chatbox` (pushed `2026-12-30`).
* **Verified releases:** `v1.25.3` (`2026-12-30`), `v1.25.2` (`2026-12-25`), `v1.25.1` (`2026-12-18`), `v1.25.0` (`2026-12-11`), and `v1.24.4` (`2026-11-12`).
* **Debug and CDP scripts:** `package.json` includes `start:cdp` (`--remote-debugging-port=9333`) and `dev:debug` (`--inspect=5858`).
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Copyleft `GPL-3.0` blocks Sharbh inclusion independently of advisory count.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `GPL-3.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **Electron plus Vite shell:** `electron-builder.yml`, `electron.vite.config.ts`, and `vite.config.web.ts` package desktop and web bundles from TypeScript.
* **Monorepo packages:** Workspace splits logic into `@chatbox/core`, `@chatbox/react`, and `@chatbox/i18n` under `packages/`.
* **Node and package pins:** `package.json` declares `xyz.chatboxapp.ce`, Node `>=22.13.0 <23.0.0`, and `pnpm >=10.17.0`.
* **Local sandbox manager:** Tests cover `src/main/sandbox/manager.windows.test.ts` and `src/main/skills/user-exec-runner.windows.test.ts`.
* **Session RAG evaluation:** Scripts expose `eval:session-rag` and `eval:session-rag:chatbox` for retrieval testing.
* **Team sharing directory:** Root includes `team-sharing/` alongside `features/` and `tasks/`.
* **Lint and test stack:** Root uses `biome.json`, `vitest.config.ts`, and `check:shared-boundaries` guards.
* **Legacy conversation edit bug (`#4273`):** Open issue (`2027-01-02`) reports older conversations fail edit and regenerate actions while continuation works.
* **iOS remote MCP drop bug (`#4270`):** Open issue (`2027-01-01`) reports remote MCP stays unusable after disconnect until MCP Settings re-opens.
* **Why Sharbh disqualifies it:** Beyond `GPL-3.0`, shipping Electron and Node `22` violates Sharbh's low-RSS pure-Rust goal; **`apps/sutrh`** (`srx-kit`) provides the clean `chat_dag` engine.

```mermaid
flowchart LR
    UI["Renderer (@chatbox/react + web)"] --> Main["Electron Main (src/main/sandbox/manager)"]
    Main --> Core["@chatbox/core + @chatbox/i18n"]
    Main --> MCP["Remote MCP (iOS #4270)"]
    Main --> RAG["eval:session-rag + team-sharing/"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (GPL-3.0)" .-> Main
```

---

## Release Notes and Feature Evolution

* **`v1.25.3` (`2026-12-30`):** Latest patch release in the active weekly `v1.25.x` cycle.
* **`v1.25.2` (`2026-12-25`) and `v1.25.1` (`2026-12-18`):** Late-December bugfix releases.
* **`v1.25.0` (`2026-12-11`):** Minor feature release ahead of year-end stabilization.
* **`v1.24.4` (`2026-11-12`):** Prior maintenance tag before `v1.25.x`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Package runtime pins:** `package.json` requires Node `>=22.13.0 <23.0.0` and `pnpm >=10.17.0` with Biome formatting rules (`biome.json`).
* **Debug endpoints:** `start:cdp` binds Chrome DevTools port `9333`; `dev:debug` binds Node inspector port `5858`.
* **MCP settings flow:** Issue `#4270` indicates iOS remote MCP state recovers only when opening MCP Settings after disconnect.
* **Trust scope:** `user-exec-runner` and `sandbox/manager` execute skill-related actions inside the Electron main process.
* **Keybindings:** Managed in React renderer UI; exact default shortcut table is `Undisclosed` in root summary.

---

## Developer Workflow Analysis

1. **Do not fork or embed `chatbox`:** `GPL-3.0` prohibits copying TypeScript code, prompts, or UI bundles into `Apache-2.0` Sharbh.
2. **Design append-safe conversation DAGs:** Prevent legacy edit/regenerate breakage (`#4273`) via versioned `chat_dag` nodes and `seq: u64`.
3. **Reconnect MCP automatically:** Recover closed remote MCP links without forcing users into a settings pane (`#4270`).
4. **Cap streaming tail memory:** Enforce `pulldown-cmark` sealed-and-tail IR with a `64 KiB` tail cap inside `apps/sutrh` (`srx-kit`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `42,931` stars, `4,474` forks, and `1,479` open issues on `chatboxai/chatbox` (`GPL-3.0`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Idle RSS, token render rate, and bundle size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Copyleft `GPL-3.0` still mandates **`Disqualified`** status.
* **Open issue `#4273` (`2027-01-02`):** Older conversations cannot be edited or regenerated, though appending new turns succeeds.
* **Open issue `#4270` (`2027-01-01`):** iOS remote MCP stays broken after connection drop until the user re-opens MCP Settings.
* **Large open backlog:** `1,479` open issues signal regression pressure across desktop, web, and mobile targets.
* **Local exec exposure:** `src/main/sandbox/manager` and `user-exec-runner` run inside a privileged Electron main runtime rather than an isolated Rust daemon.

---

## Architectural Trade-offs and Limitations

* **Electron footprint:** Bundling Chromium plus Node `22` inflates memory consumption compared with pure-Rust `srx-kit`.
* **Copyleft license:** `GPL-3.0` bars clean incorporation into `Apache-2.0` Sharbh core crates.
* **Cross-target drift:** Maintaining Electron desktop, web (`vite.config.web.ts`), and mobile workers creates platform-specific bugs (`#4270`).
* **State migration fragility:** Editing older threads fails (`#4273`) when schema evolution outpaces history mutation logic.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `42,931` stars; desktop, web, and iOS reach. | **`GPL-3.0`** excluded from Sharbh allowlist. |
| Fast releases (`v1.25.3`); `eval:session-rag`. | Electron overhead; `1,479` open issues (`#4273`). |

| Opportunities | Threats |
| :--- | :--- |
| Multi-provider chat plus `team-sharing/`. | Lightweight Rust chat cores (`apps/sutrh`). |
| Reusable `@chatbox/core` monorepo split. | Native ADEs bundle chat with editor + PTY. |

* **Strategic takeaway:** Keep **`chatbox`** strictly **`Disqualified`** under `GPL-3.0`, and build **`apps/sutrh`** (`srx-kit`) with versioned `chat_dag` state.

---

## Competitive Positioning and TCO

| Dimension | chatbox (`v1.25.3`) | mods (`v1.8.1`, archived) | Sharbh `apps/sutrh` (`srx-kit`) |
| --- | --- | --- | --- |
| Primary license | **`GPL-3.0`** | **`MIT`** (archived) | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | First-party engine (`ADR-0056`) |
| Runtime stack | TypeScript / Electron / Node `22` | Go `1.25.0` CLI | Pure Rust (`no_std` core + `wasm32`) |
| Streaming IR | React renderer | `glamour` Markdown CLI | `pulldown-cmark` sealed-and-tail (`64 KiB`) |
| Secret scrubbing | `Undisclosed` | `Undisclosed` | `K-INV-12` `LinearSecretMatcher` parity |
| Pricing / cost | `$0` OSS (`GPL-3.0`) + SaaS | `$0` OSS (archived) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS client, yet Electron RAM costs and `1,479`-issue regression triage raise enterprise maintenance overhead.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates multi-provider AI clients while rejecting `GPL-3.0` and Electron sprawl.
* **Security engineer:** Reviews `src/main/sandbox/manager`, `user-exec-runner`, and remote MCP reconnect handling (`#4270`).
* **SRE / operator:** Tracks `1,479` open issues and weekly `v1.25.x` patch stability.
* **Developer:** Chats across OpenAI, Anthropic, Gemini, DeepSeek, and Ollama models from one UI.
* **Switching costs and lock-in:** Moderate — chat histories and `team-sharing/` conventions tie users to `chatbox` schemas.

---

## STRIDE Threat Model

| Category | Risk in chatbox (`v1.25.3`) | Mitigation in Sharbh (`srx-kit` / `apps/sutrh`) |
| :--- | :--- | :--- |
| **Spoofing** | Stale remote MCP session state (`#4270`) | Re-authenticate MCP links on reconnect |
| **Tampering** | Untrusted model output triggers `user-exec-runner` | Tag every `chat_dag` node with `TrustLevel` |
| **Repudiation** | Legacy edits break or disappear (`#4273`) | Track `seq: u64` and `SnapshotReplace` cleanly |
| **Information Disclosure** | Debug ports `9333`/`5858` or secret leakage | Enforce `K-INV-12` `LinearSecretMatcher` parity |
| **Denial of Service** | Unbounded Markdown re-rendering in Electron | Cap streaming tail at `64 KiB` in `srx-kit` |
| **Elevation of Privilege** | Electron main-process skill execution risk | Keep execution in sandboxed `srx-agent` workers |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Legacy edit/regenerate failure (`#4273`) | Medium | High | Broken history rewrite UX | DAG replay tests | Preserve immutable `seq: u64` nodes |
| iOS remote MCP disconnect lock (`#4270`) | Medium | High | Lost tool access on mobile | Connection state machine tests | Auto-reconnect with backoff |
| `GPL-3.0` code contamination | Critical | Low | Compliance failure | `ratchet check` / license audit | Keep clean-room `Apache-2.0` core |
| Unbounded chat stream memory | Medium | Medium | Slow UI / OOM in Electron | Memory budget tests | `64 KiB` sealed-and-tail IR cap |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Individual knowledge workers and developers wanting a polished cross-provider AI chat client. |
| **Positioning & Messaging** | Powerful, multi-model desktop and web AI client covering GPT, Claude, Gemini, DeepSeek, and Ollama. |
| **Distribution & Acquisition Channels** | `chatboxai.app`, GitHub releases (`v1.25.3`, `42,931` stars), app stores, and SEO topics. |
| **Pricing, Packaging & Monetization** | `GPL-3.0` Community Edition (`$0`) paired with commercial hosted/team offerings (`chatboxai.app`). |
| **Sales Motion & Adoption Loop** | Low-friction desktop installer driving conversion into paid model credits and `team-sharing/`. |
| **Ecosystem, Partnerships & Moats** | `42,931` stars, rapid weekly releases, and broad provider support including local Ollama. |
| **Retention, Expansion & Risks** | `1,479` open issues, Electron bloat, and integrated ADEs capturing developer chat time. |

### Sharbh Counter-GTM Playbook

* **Unify chat with code:** Embed headless **`apps/sutrh`** (`srx-kit`) directly inside the ADE rather than running a standalone Electron chat window.
* **Keep `chat_dag` deterministic:** Enforce per-node `TrustLevel`, `seq: u64`, `SnapshotReplace`, and a `64 KiB` streaming tail cap per `ADR-0056`.
* **Enforce `K-INV-12` everywhere:** Guarantee Layer 0 redactor parity with `srx-policy::LinearSecretMatcher`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes chatbox Effective Today

* High adoption (`42,931` stars), frequent releases (`v1.25.3`), clean `@chatbox/core` / `@chatbox/react` split, `eval:session-rag`, and multi-provider desktop/web reach.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `chatbox` due to `GPL-3.0` copyleft; it ships zero `chatbox` code or prompts.
* **Dedicated Core 4 engine:** Sharbh builds **`apps/sutrh`** (`libsutrh_*` paired with `srx-kit`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Hardened streaming DAG:** `srx-kit` uses the `pulldown-cmark` sealed-and-tail IR (`64 KiB` tail cap), `TrustLevel`, `seq: u64`, and `K-INV-12` redaction parity.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `GPL-3.0` copyleft and Electron plus Node `22` memory overhead.
* Broken edit/regenerate transitions on older conversations (`#4273`).
* Manual recovery required when remote MCP connections drop (`#4270`).

---

## Primary Sources

* [chatboxai/chatbox Repository (`GPL-3.0`)](https://github.com/chatboxai/chatbox)
* [Chatbox Official Website](https://chatboxai.app)
* [Issue `#4273`: Older conversations fail edit and regenerate](https://github.com/chatboxai/chatbox/issues/4273)
* [Issue `#4270`: iOS remote MCP disconnect bug](https://github.com/chatboxai/chatbox/issues/4270)
* [Harness Engineering (`arXiv:2609.00006v1`)](https://arxiv.org/abs/2609.00006v1)

---

## Cross-References

* [mods Dossier](../mods/README.md)
* [lobehub Dossier](../lobehub/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
