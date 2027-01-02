# excalidraw

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Host Apps — Doc & Diagram Preview (`apps/chitr`)
* **Source / Distribution:** [excalidraw/excalidraw](https://github.com/excalidraw/excalidraw) | [excalidraw.com](https://excalidraw.com)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **TypeScript** virtual whiteboard and diagram library (`pnpm-workspace.yaml`, `excalidraw-app/`, `packages/`, `firebase-project/`, `vitest.config.mts`, `AGENTS.md`, `CLAUDE.md`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **excalidraw** (`excalidraw/excalidraw`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `excalidraw/excalidraw` | SPDX `MIT` | release `v0.18.1` | stars `138485` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | None | Package build scripts only (`pnpm`, `vitest`). |
| **TUI** | None | No terminal rendering surface. |
| **Desktop GUI** | Partial | Distributed as PWA / web wrapper; no native Rust desktop binary. |
| **IDE** | Partial | Widely embedded externally via `@excalidraw/excalidraw` React package. |
| **Web** | Yes | Primary canvas web app (`excalidraw-app/`) and embeddable React library (`packages/`). |
| **Mobile** | Partial | Responsive touch canvas via mobile web browser. |
| **Tablet** | Yes | Strong stylus/touch sketching ergonomics on tablet browsers. |
| **TV** | None | No dedicated wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `138,485` stars, `16,841` forks, and `3,996` open issues on `excalidraw/excalidraw` (pushed `2027-01-02`).
* **Verified releases:** `v0.18.1` (`2026-04-21`), `v0.18.0` (`2025-03-11`), `v0.17.3` (`2024-02-09`), `v0.17.0` (`2023-11-14`), and `v0.16.1` (`2023-09-21`).
* **Root layout:** Includes `AGENTS.md`, `CLAUDE.md`, `pnpm-workspace.yaml`, `packages/`, `excalidraw-app/`, `firebase-project/`, `examples/`, `dev-docs/`, `Dockerfile`, `vercel.json`, and `vitest.config.mts`.
* **Live Security Advisories (`3` published MEDIUM XSS GHSAs, verified `2027-01-02`):** Clusters across Mermaid conversion, web embeds, and canvas links.

---

## Core Concepts and Technical Mechanisms

* **Hand-drawn vector canvas:** Renders sketches in TypeScript/React with collaborative whiteboard editing and export support.
* **Embeddable React monorepo:** `pnpm-workspace.yaml` separates reusable `packages/` (`@excalidraw/excalidraw`) from hosted `excalidraw-app/`.
* **Collaboration backend:** Root includes `firebase-project/` alongside `Dockerfile`, `docker-compose.yml`, and `vercel.json`.
* **Localization and docs:** Uses `crowdin.yml` for translations and `dev-docs/` for contributor references.
* **Agent guidance files:** Root ships `AGENTS.md` and `CLAUDE.md` alongside `CONTRIBUTING.md` and `vitest.config.mts`.
* **Permissive license baseline:** Ships under `MIT` (`LICENSE`) with `138,485` stars and `16,841` forks.
* **Mermaid XSS (`CVE-2025-54881`):** `GHSA-39h7-pwv7-rc3x` (MEDIUM, `2026-04-21`) reports XSS during Mermaid-to-Excalidraw conversion.
* **Web embed XSS (`CVE-2024-32472`):** `GHSA-m64q-4jqh-f72f` (MEDIUM, `2024-04-17`) reports stored XSS inside the web embed component.
* **Canvas link XSS (`CVE-2023-26140`):** `GHSA-v7v8-gjv7-ffmr` (MEDIUM, `2023-08-16`) reports improper neutralization of canvas element links.
* **Open UX issues (`#13222`, `#13217`):** Recent reports track missing Chinese localization pain (`#13222`) and AI Frame scrolling (`#13217`).
* **Why Sharbh supersedes it:** Repeated XSS across HTML/SVG/Mermaid paths (`CVE-2025-54881`, `CVE-2024-32472`, `CVE-2023-26140`) and JS/React weight do not match Sharbh; **`apps/chitr`** renders safe, sandboxed plates in pure Rust.

```mermaid
flowchart LR
    Web["excalidraw-app/ (TypeScript / React)"] --> Pkg["packages/@excalidraw/excalidraw (MIT)"]
    Pkg --> Conv["Mermaid Converter (CVE-2025-54881 XSS)"]
    Pkg --> Emb["Web Embed + Links (CVE-2024-32472, -26140)"]
    Pkg --> Collab["firebase-project/"]
    Emb -. "Hardening lesson" .-> Chitr["Sharbh apps/chitr (srx-editor::markdown)"]
```

---

## Release Notes and Feature Evolution

* **`v0.18.1` (`2026-04-21`):** Patch release coinciding with publication of `GHSA-39h7-pwv7-rc3x` (`CVE-2025-54881`).
* **`v0.18.0` (`2025-03-11`), `v0.17.3` (`2024-02-09`), `v0.17.0` (`2023-11-14`), `v0.16.1` (`2023-09-21`):** Annual-pace tagged releases while `master` continues daily commits (`pushed_at: 2027-01-02`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Workspace configs:** `pnpm-workspace.yaml`, `.eslintrc.json`, `.prettierignore`, `tsconfig.json`, and `vitest.config.mts`.
* **Deployment env files:** Root includes `.env.development`, `.env.production`, `.env.test`, `vercel.json`, and `docker-compose.yml`.
* **Trust scope:** Canvas files, embedded links, and Mermaid inputs are untrusted content; three XSS CVEs demonstrate the risk of unsanitized HTML/URL injection.
* **Keybindings:** Rich browser drawing shortcuts (selection, shapes, pan/zoom) inside `excalidraw-app/`.

---

## Developer Workflow Analysis

1. **Sanitize all diagram links and embeds:** Block `javascript:` URIs and HTML injection in diagram converters (`CVE-2025-54881`, `CVE-2023-26140`).
2. **Isolate untrusted previews:** Render complex web diagrams exclusively inside `apps/netrh` (`srx-webview`, `AirgapLocal`) with zero chrome vault access.
3. **Avoid annual release lag:** Keep diagram parsers inside Sharbh's continuous Track A workspace instead of waiting on `v0.18.x` npm tags.
4. **Integrate preview with docs:** Pair **`apps/chitr`** (`srx-editor::markdown` + `srx-webview`) with `apps/kramh` and `srx-collab`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `138,485` stars, `16,841` forks, and `3,996` open issues on `excalidraw/excalidraw` (`MIT`).
* **Advisory count:** `3` published MEDIUM XSS GHSAs (`CVE-2025-54881`, `CVE-2024-32472`, `CVE-2023-26140`).
* **Canvas FPS and idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-39h7-pwv7-rc3x` / `CVE-2025-54881` (MEDIUM, `2026-04-21`):** XSS in Mermaid-to-Excalidraw conversion step.
* **`GHSA-m64q-4jqh-f72f` / `CVE-2024-32472` (MEDIUM, `2024-04-17`):** Stored XSS inside the web embed component.
* **`GHSA-v7v8-gjv7-ffmr` / `CVE-2023-26140` (MEDIUM, `2023-08-16`):** XSS via improper input neutralization in canvas element links.
* **Open issues (`#13222`, `#13217`):** Chinese localization gaps and AI Frame scrolling issues inside a `3,996`-issue backlog.

---

## Architectural Trade-offs and Limitations

* **Recurring XSS surface:** Rendering rich text, links, embeds, and Mermaid inside a browser DOM produced three CVEs in three years.
* **Slow npm release tags:** Roughly one tagged release per year (`v0.17.3` -> `v0.18.0` -> `v0.18.1`) lags daily `master` work.
* **JavaScript/React runtime:** Cannot run natively inside pure-Rust `srx-ui` or `CLI`/`TUI` surfaces without a browser shell.
* **Firebase coupling:** Collaboration example infrastructure (`firebase-project/`) contrasts with Sharbh's encrypted P2P `apps/sabha` (`iroh` + `loro`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `138,485` stars, dominant sketch brand. | `3` XSS CVEs (`-54881`, `-32472`, `-26140`). |
| Reusable `@excalidraw/excalidraw` + tablet UX. | Annual tags; `3,996` issues; JS/React-only. |

| Opportunities | Threats |
| :--- | :--- |
| Mermaid conversion bridges text and canvas. | Native ADE previews (`apps/chitr`, `d2`). |
| `AGENTS.md` opens AI-diagram workflows. | Repeated XSS erodes embed trust in IDEs. |

* **Strategic takeaway:** Respect **`excalidraw`** as the dominant **`MIT`** whiteboard benchmark, and **`Supersede`** its JS/XSS-prone stack with **`apps/chitr`** (`srx-editor::markdown` + `srx-webview`).

---

## Competitive Positioning and TCO

| Dimension | excalidraw (`v0.18.1`) | d2 (`v0.12.2`) | Sharbh `apps/chitr` (`srx-editor` + `srx-webview`) |
| --- | --- | --- | --- |
| Primary license | **`MIT`** | **`MPL-2.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Disqualified`** | Host engine (`ADR-0056`) |
| Primary stack | TypeScript / React | Go `1.27.5` CLI/LSP | Pure Rust (`Track A` + `wasm32`) |
| Diagram paradigm | Interactive whiteboard | Text-to-diagram language | Unified doc + diagram plate preview |
| Recent security | `3` XSS CVEs (2023–2026) | `0` GitHub GHSAs | `AirgapLocal` sandboxed preview |
| Pricing / cost | `$0` OSS + Excalidraw+ | `$0` OSS (`MPL-2.0`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS component, yet embedding React whiteboards into desktop ADEs brings Chromium/XSS security maintenance cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Sketches system architectures rapidly and exports vector diagrams into design docs.
* **Security engineer:** Audits XSS vectors in Mermaid conversion (`CVE-2025-54881`), embeds (`CVE-2024-32472`), and element links (`CVE-2023-26140`).
* **SRE / operator:** Visualizes incident topologies and runbook diagrams cleanly inside docs.
* **Developer:** Embeds lightweight diagrams directly inside Markdown design RFCs.
* **Switching costs and lock-in:** Moderate — JSON scene files and custom libraries bind teams to Excalidraw renderers.

---

## STRIDE Threat Model

| Category | Risk in excalidraw (`v0.18.1`) | Mitigation in Sharbh (`apps/chitr` / `srx-webview`) |
| :--- | :--- | :--- |
| **Spoofing** | Malicious link inside canvas (`CVE-2023-26140`) | Strip unsafe URL schemes; show explicit target |
| **Tampering** | Stored XSS in web embed (`CVE-2024-32472`) | Render untrusted previews in `AirgapLocal` worker |
| **Repudiation** | Unversioned cloud whiteboard edits | Keep diagrams as text/plates in Git |
| **Information Disclosure** | XSS exfiltrates host IDE tokens (`CVE-2025-54881`) | Keep `TrustedChromeVault` strictly in `srxd` |
| **Denial of Service** | Giant scenes degrade browser canvas | Enforce frame/node budgets in `apps/chitr` |
| **Elevation of Privilege** | Script exec via Mermaid converter in host app | Disable script execution inside diagram plates |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Mermaid-to-canvas XSS (`CVE-2025-54881`) | High | Medium | Script exec in host DOM | XSS regression suite | Sanitize AST; isolate in `srx-webview` |
| Stored embed XSS (`CVE-2024-32472`) | High | Medium | Persistent viewer exploit | CSP + sanitizer CI | Block inline scripts unconditionally |
| Canvas link XSS (`CVE-2023-26140`) | Medium | Medium | Click-triggered script exec | URL scheme allowlist | Permit `https:` / relative links only |
| Slow annual tag cadence | Low | High | Delayed upstream fixes | Release tracker | Maintain pure-Rust `apps/chitr` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Engineers, architects, and product teams sketching architecture diagrams collaboratively. |
| **Positioning & Messaging** | Instant, zero-signup virtual whiteboard with approachable hand-drawn diagram aesthetics. |
| **Distribution & Acquisition Channels** | `excalidraw.com`, npm `@excalidraw/excalidraw`, GitHub (`138,485` stars), and IDE plugins. |
| **Pricing, Packaging & Monetization** | Free `MIT` core (`$0`) driving paid Excalidraw+ team workspace subscriptions. |
| **Sales Motion & Adoption Loop** | Massive viral sharing loop via browser links and ubiquitous documentation screenshots. |
| **Ecosystem, Partnerships & Moats** | `138,485` stars, `16,841` forks, broad embed adoption across Notion/Obsidian/GitHub ecosystems. |
| **Retention, Expansion & Risks** | `3,996` open issues, annual npm release cadence, and recurring XSS CVEs. |

### Sharbh Counter-GTM Playbook

* **Keep diagrams safe by construction:** Render Markdown and diagram plates in **`apps/chitr`** (`srx-editor::markdown` + isolated `srx-webview`) with zero script execution.
* **Use encrypted P2P collab:** Pair collaborative views with **`apps/sabha`** (`iroh` + `loro`) instead of centralized Firebase backends.
* **Keep docs text-first:** Prefer Git-diffable diagram sources over opaque browser-only scenes.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes excalidraw Effective Today

* Iconic **`MIT`** virtual whiteboard (`138,485` stars, `16,841` forks) with zero-friction web sketching, tablet support, and broad `@excalidraw/excalidraw` embedding.

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/chitr`** (`libchitr_*` across `srx-editor::markdown` and `srx-webview`) under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **XSS-resistant preview wall:** Isolates rendered plates inside `AirgapLocal` `srx-webview::worker` with `TrustedChromeVault` held outside in `srxd`.
* **No Firebase dependency:** Collaborative diagram editing uses Sharbh's native encrypted P2P **`apps/sabha`** substrate.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Three recurring XSS CVEs (`CVE-2025-54881`, `CVE-2024-32472`, `CVE-2023-26140`).
* JavaScript/React DOM coupling that excludes native `CLI`/`TUI` rendering.
* Slow annual tagged releases alongside a `3,996`-issue backlog.

---

## Primary Sources

* [excalidraw/excalidraw Repository (`MIT`)](https://github.com/excalidraw/excalidraw)
* [Excalidraw Official Website](https://excalidraw.com)
* [GHSA-39h7-pwv7-rc3x (`CVE-2025-54881`): Mermaid XSS](https://github.com/excalidraw/excalidraw/security/advisories/GHSA-39h7-pwv7-rc3x)
* [GHSA-m64q-4jqh-f72f (`CVE-2024-32472`): Stored embed XSS](https://github.com/excalidraw/excalidraw/security/advisories/GHSA-m64q-4jqh-f72f)
* [GHSA-v7v8-gjv7-ffmr (`CVE-2023-26140`): Canvas link XSS](https://github.com/excalidraw/excalidraw/security/advisories/GHSA-v7v8-gjv7-ffmr)

---

## Cross-References

* [d2 Dossier](../d2/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
