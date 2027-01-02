# silverbullet

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — Outliner & Notes (`apps/kramh`)
* **Source / Distribution:** [silverbulletmd/silverbullet](https://github.com/silverbulletmd/silverbullet) | [silverbullet.md](https://silverbullet.md)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE.md`)
* **Language / Stack:** **TypeScript and Rust** (`Cargo.toml` workspace `edition = "2021"`, `server-common`, `server`, `server-mcp`, `server-space-tools`, `server-search`, `server-runtime-chrome`, `server-merge`, `bin/silverbullet`, `bin/sb`, Lua `plugs/`, `plug-api/`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **silverbullet** (`silverbulletmd/silverbullet`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `silverbulletmd/silverbullet` | SPDX `MIT` | release `3.0.1` | stars `6954` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Ships `bin/silverbullet` server and `bin/sb` companion CLI in the Rust workspace. |
| **TUI** | None | No native terminal UI. |
| **Desktop GUI** | Partial | Runs primarily as a local/self-hosted browser web app plus `server-runtime-chrome`. |
| **IDE** | None | No IDE extension; malleable PKM environment via Markdown and Lua. |
| **Web** | Yes | Primary browser client under `client/` backed by Rust `server`. |
| **Mobile** | Partial | Accessible through responsive mobile web browsers; no native app crate. |
| **Tablet** | Partial | Browser-based editing works on tablet viewports. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `6,954` stars, `614` forks, and `344` open issues on `silverbulletmd/silverbullet` (pushed `2027-01-02`).
* **Verified releases:** `3.0.1` (`2026-11-26`), `3.0.0` (`2026-11-24`), `2.12.1` (`2026-10-12`), `2.12.0` (`2026-10-06`), and `2.11.1` (`2026-09-22`).
* **Security and test hygiene:** Root includes `SECURITY.md`, `biome.json`, `vitest.config.ts`, `playwright.config.ts`, `playwright.browser.config.ts`, and `playwright.oidc.config.ts`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Clean advisory record with active v3 maintenance.

---

## Core Concepts and Technical Mechanisms

* **Hybrid Rust and TypeScript v3 stack:** `Cargo.toml` (`edition = "2021"`, `resolver = "2"`, `MIT`) pairs a Rust server workspace with a TypeScript `client/`.
* **Modular server crates:** Workspace defines `server-common`, `server`, `server-mcp`, `server-space-tools`, `server-search`, `server-runtime-chrome`, and `server-merge`.
* **Dual binaries:** Root workspace emits `bin/silverbullet` and `bin/sb` with `default-members = ["bin/silverbullet"]`.
* **Static-musl TLS choice:** Pins `reqwest = "0.12"` intentionally for `ring` compatibility across static `musl` targets (avoiding `aws-lc-rs` C/CMake fragility).
* **Authentication and filesystem crates:** Workspace includes `argon2 = "0.6"`, `walkdir = "2"`, `ignore = "0.4"`, `serde_json` (`preserve_order`), and `thiserror = "2"`.
* **Built-in MCP server:** `server-mcp` exposes knowledge-base spaces over Model Context Protocol.
* **Lua malleability model:** Supports user scripting and extensions via `plugs/`, `plug-api/`, `libraries/`, and `starter-kits/`.
* **Strict Clippy lints:** Root `[workspace.lints.clippy]` sets `all = "warn"`, and CI enforces `-D warnings`.
* **Tag schema clash bug (`#2483`):** Open issue (`2027-01-02`) reports users can add clashing attributes to a tag schema.
* **Custom View reload bug (`#2482`):** Open issue (`2027-01-02`) reports Custom View hides page decorations on links after page reload.
* **Space Tree navigation gaps (`#2481`, `#2480`):** Open issues ask to make Space Tree items real links and add filtering for `Library/Space Tree Outline`.
* **Why Sharbh supersedes it:** SilverBullet is a web-first Markdown/Lua PKM server; **`apps/kramh`** (`srx-editor`) adds dual `Markdown`/`Org-mode` parsing, `WASI 0.3` safety, and native ADE integration across six surfaces.

```mermaid
flowchart LR
    Web["client/ (TypeScript Web + Playwright)"] --> Srv["bin/silverbullet + server (Rust MIT)"]
    Srv --> Crates["server-mcp, server-search, server-merge, server-space-tools"]
    Srv --> Plugs["plugs/ + plug-api/ (Lua)"]
    Srv --> Space["Plain Markdown Space (walkdir + ignore)"]
    Issues["#2483 tag clash, #2482 reload"] -. "Hardening lesson" .-> Kramh["Sharbh apps/kramh (srx-editor)"]
```

---

## Release Notes and Feature Evolution

* **`3.0.1` (`2026-11-26`) and `3.0.0` (`2026-11-24`):** Major v3 launch introducing the modular Rust `server-*` workspace (`bin/silverbullet`, `bin/sb`, `server-mcp`).
* **`2.12.1` (`2026-10-12`), `2.12.0` (`2026-10-06`), `2.11.1` (`2026-09-22`):** Late v2 stabilization releases ahead of the v3 cutover.

---

## Application Settings, Keybindings, and Configuration Schema

* **Space-as-config model:** Configuration, Lua scripts, and templates live inside the Markdown space (`libraries/`, `starter-kits/`).
* **Auth and OIDC testing:** Root includes `argon2 = "0.6"` password hashing and `playwright.oidc.config.ts` end-to-end checks.
* **Build configuration:** `Cargo.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `Makefile`, `biome.json`, and `Dockerfile` govern packaging.
* **Trust scope:** Embedded Lua scripts and `server-mcp` execute against the knowledge base; `tag` schemas allow clashing attributes (`#2483`).
* **Keybindings:** Browser editor shortcuts and Space Tree navigation configured within the web client.

---

## Developer Workflow Analysis

1. **Study static-musl Rust lessons:** Note SilverBullet's rationale for `reqwest 0.12` + `ring` to simplify cross-compilation without CMake.
2. **Validate tag schemas strictly:** Reject clashing attributes at write time to avoid `#2483`-style corruption.
3. **Preserve decorations across reload:** Persist link metadata deterministically in `srx-index` (`#2482`).
4. **Embed dual-grammar notes in Sharbh:** Pair `apps/kramh` (`Markdown` + `Org-mode` inside `srx-editor`) with `srx-index` and `Cedar`-gated MCP.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `6,954` stars, `614` forks, and `344` open issues on `silverbulletmd/silverbullet` (`MIT`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`.
* **Indexing latency and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GitHub GHSAs (`2027-01-02`):** Backed by root `SECURITY.md`, `argon2 = "0.6"`, and OIDC Playwright tests.
* **Open issue `#2483` (`2027-01-02`):** Tag schemas permit clashing attributes without validation.
* **Open issue `#2482` (`2027-01-02`):** Custom View drops page decorations on links after page reload.
* **Open issues `#2481` and `#2480` (`2027-01-02`):** Space Tree items are not real links, and filtering unlisted pages requires a new option.

---

## Architectural Trade-offs and Limitations

* **Browser-centric UX:** Requires running a server and web UI (`client/`) rather than sharing a headless native rope with desktop/TUI panes.
* **Lua scripting trust boundary:** Malleable Lua plugs increase flexibility while exposing spaces to script bugs without `WASI 0.3` sandboxing.
* **Markdown-only grammar:** Does not natively support dual `Markdown` and `Org-mode` outlining like Sharbh's `design/outliner.md`.
* **v3 transition churn:** Rapid `3.0.0`/`3.0.1` migration leaves open Space Tree and Custom View regressions (`#2480`–`#2483`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `6,954` stars, `0` GHSAs, `SECURITY.md`. | Web-first; lacks native TUI / desktop rope. |
| Modular Rust `server-*` + `server-mcp` (`v3.0.1`). | Lua lacks `WASI 0.3`; Markdown-only grammar. |

| Opportunities | Threats |
| :--- | :--- |
| `reqwest 0.12` / `ring` musl note validates builds. | Full ADEs integrate notes, search, and MCP. |
| Strong `bin/sb` + `server-merge` inspiration. | `344` open issues and v3 UI edge cases (`#2482`). |

* **Strategic takeaway:** Respect **`silverbullet`** as a clean **`MIT`** Rust/TS peer, yet **`Supersede`** it inside Sharbh with **`apps/kramh`** (`srx-editor` + `srx-index`).

---

## Competitive Positioning and TCO

| Dimension | silverbullet (`3.0.1`) | appflowy (`0.16.0`) | Sharbh `apps/kramh` (`srx-editor`) |
| --- | --- | --- | --- |
| Primary license | **`MIT`** | **`AGPL-3.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Disqualified`** | First-party engine (`ADR-0056`) |
| Primary stack | TypeScript + Rust (`server-*`) | Dart / Flutter + Rust | Pure Rust (`Track A` + `wasm32`) |
| Outliner grammars | Markdown + Lua plugs | Block DB + wiki | Dual `Markdown` + `Org-mode` |
| MCP integration | `server-mcp` built in | None in core root | `Cedar`-gated `srx-mcp` |
| Pricing / cost | `$0` OSS | `$0` OSS + paid tiers | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` license cost and clean static-musl packaging, though running a separate PKM server duplicates ADE indexing and auth.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Runs self-hosted Markdown spaces with `bin/silverbullet`, `argon2`, and OIDC authentication.
* **Security engineer:** Reviews `SECURITY.md`, Lua plug boundaries, and `server-mcp` access controls.
* **SRE / operator:** Packages static musl binaries (`reqwest 0.12` + `ring`) inside small containers.
* **Developer:** Maintains programmable Markdown notes, tags, and search queries alongside code.
* **Switching costs and lock-in:** Low for plain Markdown files; moderate for custom Lua `plugs/` and Custom View definitions.

---

## STRIDE Threat Model

| Category | Risk in silverbullet (`3.0.1`) | Mitigation in Sharbh (`apps/kramh` / `srx-editor`) |
| :--- | :--- | :--- |
| **Spoofing** | Exposed `server-mcp` or weak OIDC setup | Fail-closed `Cedar` policy + `AirgapLocal` |
| **Tampering** | Clashing tag schema attributes (`#2483`) | Typed Rust schema validation at parse time |
| **Repudiation** | Separate space edits decoupled from repo history | Git-tracked files + `HolisticCheckpoint` |
| **Information Disclosure** | Unscoped `server-search` or MCP tool reads | Scrub output with `K-INV-12` `LinearSecretMatcher` |
| **Denial of Service** | Unbounded Lua plug execution | Sandbox extensions under `WASI 0.3` |
| **Elevation of Privilege** | Scriptable `plug-api/` runs inside PKM runtime | Separate Layer 0 parser from privileged daemon |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Tag schema clash (`#2483`) | Low | Medium | Ambiguous query metadata | Schema validation tests | Reject duplicate attribute keys |
| Lost Custom View decorations (`#2482`) | Low | High | Broken UI navigation state | Playwright reload tests | Rebuild index deterministically |
| Static cross-compile breakage | Medium | Low | Failed musl release build | Cross-target CI | Pin `ring`-backed TLS stack |
| Unsandboxed Lua plug bug | Medium | Medium | Broken space UI or data edit | Plug smoke tests | Use `WASI 0.3` capability limits |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | End-user-programming fans, homelab operators, and developers building personal Markdown wikis. |
| **Positioning & Messaging** | Malleable Markdown and Lua knowledge base for individuals and teams with a fast Rust v3 server. |
| **Distribution & Acquisition Channels** | `silverbullet.md`, Docker (`Dockerfile.publish`), GitHub releases (`3.0.1`, `6,954` stars). |
| **Pricing, Packaging & Monetization** | Free `MIT` open source (`$0`); self-hosted community model. |
| **Sales Motion & Adoption Loop** | Organic PKM/homelab word-of-mouth accelerated by the `3.0.0` Rust rewrite and `server-mcp`. |
| **Ecosystem, Partnerships & Moats** | Plain Markdown portability, Lua malleability, `bin/sb` CLI, and `SECURITY.md` discipline. |
| **Retention, Expansion & Risks** | Smaller star base (`6,954`) than Obsidian/AppFlowy and ongoing v3 stabilization (`344` issues). |

### Sharbh Counter-GTM Playbook

* **Unify code and notes:** Keep **`apps/kramh`** (`srx-editor`) inside the same repository, graph index (`srx-index`), and `srx-mcp` surface as source code.
* **Dual grammar out of the box:** Support both `Markdown` and `Org-mode` per [design/outliner.md](../../design/outliner.md).
* **Replace Lua plugs with `WASI 0.3`:** Deliver programmable extensions without breaking capability walls.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes silverbullet Effective Today

* Clean **`MIT`** Rust + TypeScript v3 architecture (`6,954` stars, `0` GHSAs, `SECURITY.md`), built-in `server-mcp`, `server-merge`, static-musl `ring` discipline, and plain Markdown files.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh plans **`apps/kramh`** (`libkramh_*` hosted inside `srx-editor` with `srx-index` graph) under `Apache-2.0`, [design/outliner.md](../../design/outliner.md), and [ADR-0056](../../adr/0056-apps.md).
* **Multi-surface native parsing:** One pure-Rust dual `Markdown`/`Org-mode` parser serves `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`, and `TV` without requiring a web server.
* **Stronger security boundary:** `Cedar`-gated `srx-mcp` and `WASI 0.3` plugins replace unsandboxed Lua spaces.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Web-server-first coupling that separates notes from native terminal/editor ropes.
* Clashing tag schema attributes (`#2483`) and reload decoration loss (`#2482`).
* Markdown-only grammar lacking first-class `Org-mode` support.

---

## Primary Sources

* [silverbulletmd/silverbullet Repository (`MIT`)](https://github.com/silverbulletmd/silverbullet)
* [SilverBullet Official Website](https://silverbullet.md)
* [Issue `#2483`: Clashing tag schema attributes](https://github.com/silverbulletmd/silverbullet/issues/2483)
* [Issue `#2482`: Custom View page decorations lost on reload](https://github.com/silverbulletmd/silverbullet/issues/2482)
* [Issue `#2481`: Space Tree items as real links](https://github.com/silverbulletmd/silverbullet/issues/2481)

---

## Cross-References

* [appflowy Dossier](../appflowy/README.md)
* [Outliner Draft Design (`design/outliner.md`)](../../design/outliner.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
