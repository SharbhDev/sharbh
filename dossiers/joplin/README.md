# joplin

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — Outliner & Notes (`apps/kramh`)
* **Source / Distribution:** [laurent22/joplin](https://github.com/laurent22/joplin) | [joplinapp.org](https://joplinapp.org)
* **Access & License:** Strong copyleft default, **`AGPL-3.0-or-later`** (`LICENSE`; sub-directory `LICENSE.md` overrides such as `packages/server`, trademarks/logos all rights reserved)
* **Language / Stack:** **TypeScript / Electron / React Native** note-taking and sync suite (`packages/`, `Dockerfile.server`, `Dockerfile.transcribe`, `Dockerfile.transcribe.gpu`, `SECURITY.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `yarn.lock`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **joplin** (`laurent22/joplin`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `laurent22/joplin` | SPDX `AGPL-3.0-or-later` | release `v3.7.28` | stars `57927` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Ships `packages/app-cli` under default `AGPL-3.0-or-later` license. |
| **TUI** | Partial | Terminal note editor mode inside `app-cli`. |
| **Desktop GUI** | Yes | Electron desktop app for Windows, macOS, and Linux. |
| **IDE** | None | No code IDE; integrates Web Clipper and VS Code-style workspace files (`joplin.code-workspace`). |
| **Web** | Partial | Self-hosted `packages/server` (Joplin Server) and Web Clipper. |
| **Mobile** | Yes | React Native Android and iOS apps (`fastlane/`). |
| **Tablet** | Partial | Responsive React Native builds on tablets. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `57,927` stars, `6,635` forks, and `689` open issues on `laurent22/joplin` (pushed `2027-01-02`).
* **Verified releases:** `v3.7.28` (`2027-01-01`), `v3.7.27` (`2026-12-20`), `v3.8.6` pre (`2026-12-18`), `v3.8.4` pre (`2026-11-26`), and `v3.7.24` (`2026-11-19`).
* **License nuance:** Root `LICENSE` sets `AGPL-3.0-or-later` unless a sub-directory ships its own `LICENSE`/`LICENSE.md`; logos and icons are all-rights-reserved.
* **Live Security Advisories (`35` published GHSAs, verified `2027-01-02`):** Clusters across account takeover, session revocation, MFA recovery codes, and `shell.openExternal()`.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `AGPL-3.0-or-later` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **Multi-surface JS monorepo:** `packages/` coordinates Electron desktop, React Native mobile, `app-cli`, Web Clipper, and `packages/server`.
* **Sync protocol breadth:** Topics cover `nextcloud`, `webdav`, `dropbox`, `onedrive`, `enex-files`, and custom Joplin Server.
* **Transcription containers:** Ships `Dockerfile.transcribe`, `Dockerfile.transcribe.gpu`, and `docker-compose.transcribe.yml`.
* **Agent guidance files:** Root includes `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SECURITY.md`, and `.coderabbit.yaml`.
* **Account takeover (`CVE-2026-105786`):** `GHSA-435m-gr6q-2fg6` (HIGH, `2026-09-09`) reports unauthenticated account takeover via an attacker-chosen application-authorization ID.
* **Shared-note leak (`CVE-2026-128768`):** `GHSA-4wqf-rvqx-fgxc` (MEDIUM, `2026-11-30`) keeps a published note publicly accessible after removing the publisher from the shared notebook.
* **Session revocation gap (`GHSA-2j3q-h77f-c3pp`):** Medium advisory (`2026-11-16`) notes Joplin Server `3.7.3` API password change fails to revoke pre-change sessions (`CWE-613`).
* **MFA recovery bug (`GHSA-hh9f-h7x6-m8m3`):** Medium advisory (`2026-11-16`) lets Joplin Server `3.7.2` regenerate MFA recovery codes without re-authentication.
* **External URL scheme bug (`GHSA-v9jp-q5hw-w3p3`):** Medium advisory (`2026-09-09`) passes unvalidated `x-success`/`x-error` callbacks to `shell.openExternal()`.
* **Mermaid import freeze (`#17526`):** Open issue (`2027-01-02`) reports Joplin freezes when importing Mermaid `.md` files.
* **Why Sharbh disqualifies it:** `AGPL-3.0-or-later`, Electron/Node bloat, and `35` published GHSAs rule out adoption; **`apps/kramh`** delivers clean pure-Rust dual-grammar notes.

```mermaid
flowchart LR
    Clients["Electron + React Native + app-cli"] --> Sync["packages/server (WebDAV / Nextcloud)"]
    Sync --> Auth["Auth / MFA / Sessions (35 GHSAs)"]
    Clients --> Ext["shell.openExternal() (GHSA-v9jp-q5hw-w3p3)"]
    Clients --> MD["Mermaid Import (#17526 freeze)"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (AGPL-3.0-or-later)" .-> Sync
```

---

## Release Notes and Feature Evolution

* **`v3.7.28` (`2027-01-01`) and `v3.7.27` (`2026-12-20`):** Rapid stable maintenance releases following late-2026 security advisories.
* **`v3.8.6` pre (`2026-12-18`) and `v3.8.4` pre (`2026-11-26`):** Next-minor prerelease track.
* **`v3.7.24` (`2026-11-19`):** Maintenance tag just after the `2026-11-16` server security advisories.

---

## Application Settings, Keybindings, and Configuration Schema

* **Workspace configs:** `package.json`, `yarn.lock`, `devbox.json`, `eslint.config.js`, `tsconfig.json`, `crowdin.yml`, and `cspell.json`.
* **Docker deployment:** `Dockerfile.server`, `docker-compose.server.yml`, `docker-compose.db-dev.yml`, and `.env-sample`.
* **Trust scope:** Callback URL handlers (`x-success`, `x-error`) reached `shell.openExternal()` (`GHSA-v9jp-q5hw-w3p3`), requiring strict scheme allowlists.
* **Keybindings:** Configurable across desktop Electron and `app-cli` TUI modes.

---

## Developer Workflow Analysis

1. **Reject `AGPL-3.0-or-later` and mixed sub-licenses:** Do not copy code, icons, or logos (all-rights-reserved) into Sharbh.
2. **Revoke sessions on credential change:** Rotate and expire active tokens on password reset (`GHSA-2j3q-h77f-c3pp`) and require re-auth for MFA recovery codes (`GHSA-hh9f-h7x6-m8m3`).
3. **Validate external callback URIs:** Block unvalidated URL schemes before handing them to OS openers (`GHSA-v9jp-q5hw-w3p3`).
4. **Bound Mermaid import parsing:** Prevent `#17526`-style UI freezes inside **`apps/kramh`** (`srx-editor`) and **`apps/chitr`**.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `57,927` stars, `6,635` forks, and `689` open issues on `laurent22/joplin`.
* **Advisory volume:** `35` published GitHub GHSAs verified `2027-01-02`.
* **Electron idle RSS and sync throughput:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-435m-gr6q-2fg6` / `CVE-2026-105786` (HIGH, `2026-09-09`):** Unauthenticated account takeover via attacker-chosen app-auth identifier.
* **`GHSA-4wqf-rvqx-fgxc` / `CVE-2026-128768` (MEDIUM, `2026-11-30`):** Published note stays public after removing publisher from shared notebook.
* **`GHSA-2j3q-h77f-c3pp` (MEDIUM, `2026-11-16`):** API password change fails to revoke pre-change sessions (`CWE-613`).
* **`GHSA-hh9f-h7x6-m8m3` (MEDIUM, `2026-11-16`):** Regenerates MFA recovery codes without re-authentication.
* **`GHSA-v9jp-q5hw-w3p3` (MEDIUM, `2026-09-09`):** Unvalidated `x-success`/`x-error` reaches `shell.openExternal()`.
* **Open issues (`#17526`, `#17522`, `#17520`):** Mermaid `.md` import freeze, RTL/LTR and notebook icon requests, and missing Ubuntu trash folder.

---

## Architectural Trade-offs and Limitations

* **Copyleft + mixed-license overhead:** Root `AGPL-3.0-or-later` plus per-package `LICENSE.md` overrides complicate compliance reviews.
* **Heavy Electron + Node + React Native stack:** High memory footprint across desktop and mobile vs. pure-Rust `srx-editor`.
* **Recurring auth/session flaws:** `35` published GHSAs span server auth, MFA, callbacks, and sharing revocation.
* **Mermaid freeze edge cases:** Complex Markdown imports can hang the desktop UI (`#17526`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `57,927` stars; full desktop/CLI/mobile sync. | **`AGPL-3.0-or-later`** excluded by allowlist. |
| Broad WebDAV/Nextcloud/S3 sync; `v3.7.28`. | `35` GHSAs (incl. `CVE-2026-105786` ATO). |

| Opportunities | Threats |
| :--- | :--- |
| Local encryption & multi-OS sync demand. | Plain-file tools (`silverbullet`, `apps/kramh`). |
| `AGENTS.md`/`GEMINI.md` agent awareness. | Electron weight + recurring server CVEs. |

* **Strategic takeaway:** Keep **`joplin`** strictly **`Disqualified`** under `AGPL-3.0-or-later`, and apply its auth/revocation lessons to **`apps/kramh`** and **`apps/sabha`**.

---

## Competitive Positioning and TCO

| Dimension | joplin (`v3.7.28`) | trilium (`v0.109.1`) | Sharbh `apps/kramh` (`srx-editor`) |
| --- | --- | --- | --- |
| Primary license | **`AGPL-3.0-or-later`** | **`AGPL-3.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | Secondary engine (`ADR-0056`) |
| Runtime stack | Electron / RN / Node | Electron / TypeScript | Pure Rust (`Markdown` + `Org-mode`) |
| Published GHSAs | `35` (incl. HIGH ATO) | `42` (incl. ETAPI/TOTP) | Local-first Git + `apps/sabha` P2P |
| Pricing / cost | `$0` OSS + Joplin Cloud | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS client, yet running self-hosted `packages/server` and tracking `35` auth/sync advisories adds significant ops burden.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Rejects `AGPL-3.0-or-later` mixed-license repositories from commercial toolchains.
* **Security engineer:** Reviews `CVE-2026-105786`, session revocation (`CWE-613`), and `shell.openExternal()` callback validation.
* **SRE / operator:** Operates Dockerized `packages/server` and monitors `35` published advisories.
* **Developer:** Wants durable encrypted notes synced across desktop, mobile, and CLI (`#17526` Mermaid import reliability).
* **Switching costs and lock-in:** Moderate — internal sync metadata and notebooks need Markdown/ENEX export to migrate.

---

## STRIDE Threat Model

| Category | Risk in joplin (`v3.7.28`) | Mitigation in Sharbh (`apps/kramh` / `apps/sabha`) |
| :--- | :--- | :--- |
| **Spoofing** | Attacker-chosen auth ID ATO (`CVE-2026-105786`) | Server-generated CSPRNG nonces; key-based P2P |
| **Tampering** | Unvalidated `x-success` to `shell.openExternal()` | Allowlist URL schemes; block OS exec links |
| **Repudiation** | Stale shared-note access (`CVE-2026-128768`) | Atomic revocation receipts in `srxd` |
| **Information Disclosure** | MFA recovery reset without re-auth | Step-up auth; encrypted P2P (`iroh` + `loro`) |
| **Denial of Service** | Freeze importing Mermaid `.md` (`#17526`) | Bounded off-thread parsing in `apps/chitr` |
| **Elevation of Privilege** | Stale session survives password change (`CWE-613`) | Invalidate all sessions on credential rotation |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unauthenticated ATO (`CVE-2026-105786`) | Critical | Low | Full account takeover | Auth fuzz/security tests | Server-minted nonces + immediate patch |
| `shell.openExternal()` callback bypass | High | Medium | Arbitrary protocol launch | URL scheme tests | Strict `https:` allowlist |
| Mermaid `.md` import freeze (`#17526`) | Medium | Medium | Hung desktop editor | Parser timeout tests | Cancelable async layout worker |
| Unrevoked session after password reset | High | Medium | Persistent attacker session | Session-invalidation CI | Purge session table on secret change |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Privacy-conscious individuals and small teams wanting cross-OS notes with self-hosted sync. |
| **Positioning & Messaging** | Open-source Evernote replacement with sync across Windows, macOS, Linux, Android, and iOS. |
| **Distribution & Acquisition Channels** | `joplinapp.org`, app stores, `Joplin_install_and_update.sh`, and GitHub (`57,927` stars). |
| **Pricing, Packaging & Monetization** | `AGPL-3.0-or-later` OSS (`$0`) paired with hosted Joplin Cloud subscriptions. |
| **Sales Motion & Adoption Loop** | Privacy/Evernote migration search traffic funneling into Joplin Cloud plans. |
| **Ecosystem, Partnerships & Moats** | `57,927` stars, Web Clipper, React Native parity, and WebDAV/Nextcloud compatibility. |
| **Retention, Expansion & Risks** | Electron overhead, `35` published GHSAs, and rising plain-file competition. |

### Sharbh Counter-GTM Playbook

* **Keep notes local-first and plain:** Store dual `Markdown` + `Org-mode` outlines in Git via **`apps/kramh`** (`srx-editor`, [design/outliner.md](../../design/outliner.md)).
* **Replace centralized servers with P2P:** Sync through encrypted **`apps/sabha`** (`iroh` + `loro`) with zero `CWE-613` cookie/session drift.
* **Isolate Mermaid rendering:** Render diagrams off-thread inside **`apps/chitr`** with strict timeouts (`#17526`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes joplin Effective Today

* Wide cross-platform reach (`57,927` stars, `v3.7.28`), desktop/CLI/mobile parity, WebDAV/Nextcloud sync, and active `SECURITY.md` disclosure (`35` GHSAs).

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `joplin` due to `AGPL-3.0-or-later` copyleft and all-rights-reserved logo restrictions; it ships zero `joplin` code.
* **Dedicated Secondary engine:** Sharbh builds **`apps/kramh`** (`libkramh_*` in `srx-editor` + `srx-index`) under `Apache-2.0`, [design/outliner.md](../../design/outliner.md), and [ADR-0056](../../adr/0056-apps.md).
* **Eliminates auth-server class flaws:** Plain Git files plus `apps/sabha` P2P avoid centralized `packages/server` session/MFA bugs.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `AGPL-3.0-or-later` mixed sub-directory licensing and Electron/Node overhead.
* `35` GHSAs including `CVE-2026-105786` ATO, `CWE-613` session retention, and `shell.openExternal()` callback leaks.
* Desktop UI freezes on Mermaid Markdown imports (`#17526`).

---

## Primary Sources

* [laurent22/joplin Repository (`AGPL-3.0-or-later`)](https://github.com/laurent22/joplin)
* [Joplin Official Website](https://joplinapp.org)
* [GHSA-435m-gr6q-2fg6 (`CVE-2026-105786`): Account takeover](https://github.com/laurent22/joplin/security/advisories/GHSA-435m-gr6q-2fg6)
* [GHSA-v9jp-q5hw-w3p3: `shell.openExternal()` callback](https://github.com/laurent22/joplin/security/advisories/GHSA-v9jp-q5hw-w3p3)
* [Issue `#17526`: Freeze when importing Mermaid `.md`](https://github.com/laurent22/joplin/issues/17526)

---

## Cross-References

* [trilium Dossier](../trilium/README.md)
* [silverbullet Dossier](../silverbullet/README.md)
* [Outliner Draft Design (`design/outliner.md`)](../../design/outliner.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
