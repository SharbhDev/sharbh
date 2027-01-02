# trilium

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — Outliner & Notes (`apps/kramh`)
* **Source / Distribution:** [TriliumNext/Trilium](https://github.com/TriliumNext/Trilium) | [triliumnotes.org](https://triliumnotes.org)
* **Access & License:** Strong copyleft, **`AGPL-3.0`** (`LICENSE`)
* **Language / Stack:** **TypeScript / Electron** hierarchical knowledge base (`pnpm-workspace.yaml`, `apps/`, `packages/`, `plugins/`, `.mcp.json`, `SECURITY.md`, `CLAUDE.md`, `flake.nix`, `docker-compose.yml`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **trilium** (`TriliumNext/Trilium`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `TriliumNext/Trilium` | SPDX `AGPL-3.0` | release `v0.109.1` | stars `39813` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Workspace scripts and self-hosted server launch tooling via `pnpm` / Docker. |
| **TUI** | None | No terminal note UI. |
| **Desktop GUI** | Yes | Electron desktop knowledge-base app built from `apps/` and `packages/`. |
| **IDE** | None | No code IDE extension; scriptable internal JS notes. |
| **Web** | Yes | Self-hosted web server mode (`docker-compose.yml`, `ETAPI`). |
| **Mobile** | Partial | Companion Android support tracked in issues (`#13450` requests `share_target`). |
| **Tablet** | Partial | Accessible via responsive web UI on tablets. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `39,813` stars, `2,728` forks, and `592` open issues on `TriliumNext/Trilium` (pushed `2027-01-02`).
* **Verified releases:** `v0.109.1` (`2026-12-31`), `v0.109.0` (`2026-12-25`), `v0.108.1` (`2026-12-11`), `v0.108.0` (`2026-11-29`), and `v0.108.0-rc.1` (`2026-11-21`).
* **Root layout:** Ships `SECURITY.md`, `CLAUDE.md`, `.mcp.json`, `pnpm-workspace.yaml`, `apps/`, `packages/`, `plugins/`, `patches/`, `flake.nix`, `docker-compose.yml`, and `vitest.config.ts`.
* **Live Security Advisories (`42` published GHSAs, verified `2027-01-02`):** Clusters across ETAPI TOTP bypass, protected-note export bypass, session cookies, and rate limiting.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `AGPL-3.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **Hierarchical note graph:** Organizes scriptable notes, attributes, relations, and cloned subtrees in a self-hosted workspace.
* **TypeScript monorepo:** `pnpm-workspace.yaml` manages `apps/`, `packages/`, `plugins/`, and `patches/` under `vitest.config.ts`.
* **MCP configuration:** Root ships `.mcp.json` alongside `CLAUDE.md` and `SECURITY.md`.
* **Nix and container packaging:** Provides `flake.nix`, `flake.lock`, `.envrc`, and `docker-compose.yml`.
* **ETAPI TOTP bypass (`GHSA-fwwh-23g6-28fh`):** Medium advisory (`2026-12-01`) reports ETAPI login issues tokens without checking the TOTP second factor.
* **Protected-note bypass (`GHSA-pxgg-f9rc-mxw9`):** Medium advisory (`2026-12-01`) reports ETAPI note export bypasses protected-note content restrictions.
* **Stale session cookie (`GHSA-5p37-9mc3-6pr2`):** Medium advisory (`2026-12-01`) notes password changes fail to invalidate existing stolen session cookies.
* **Share search leak (`GHSA-4v9j-mxhw-v99g`):** Low advisory (`2026-10-25`) discloses existence/match status of protected notes during unlocked owner sessions.
* **Setup rate-limit bypass (`GHSA-fq4c-jvch-7jr8`):** Low advisory (`2026-10-25`) skips login rate limiting on failed setup-wizard auth.
* **Open UX issues (`#13456`, `#13449`, `#13446`):** Mermaid inline text wrapping fails, API keys lack root/role scoping, and side pane stalls after switching from collection notes.
* **Why Sharbh disqualifies it:** `AGPL-3.0`, Electron overhead, and `42` GHSAs across auth/ETAPI/protected notes rule out reuse; **`apps/kramh`** uses plain Git-tracked text files.

```mermaid
flowchart LR
    UI["Electron / Web UI (apps/, packages/)"] --> ETAPI["ETAPI + Auth (42 GHSAs)"]
    ETAPI --> TOTP["GHSA-fwwh-23g6-28fh (no TOTP)"]
    ETAPI --> Prot["GHSA-pxgg-f9rc-mxw9 (protected bypass)"]
    UI --> MD["Mermaid Inline (#13456 wrap bug)"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (AGPL-3.0)" .-> UI
```

---

## Release Notes and Feature Evolution

* **`v0.109.1` (`2026-12-31`) and `v0.109.0` (`2026-12-25`):** Active late-December releases on the `TriliumNext` fork (`pushed_at: 2027-01-02`).
* **`v0.108.1` (`2026-12-11`), `v0.108.0` (`2026-11-29`), `v0.108.0-rc.1` (`2026-11-21`):** Cluster surrounding the `2026-12-01` ETAPI/session advisories.

---

## Application Settings, Keybindings, and Configuration Schema

* **Workspace tooling:** `pnpm-workspace.yaml`, `tsconfig.base.json`, `eslint.config.mjs`, `renovate.json`, `edit-docs-config.yaml`, and `.mcp.json`.
* **Packaging files:** `flake.nix`, `docker-compose.yml`, and `scripts/`.
* **Trust scope:** `ETAPI` exposes programmatic note read/export; scoped API key roles remain an open feature request (`#13449`).
* **Keybindings:** Rich Electron hierarchical tree and note editor shortcuts.

---

## Developer Workflow Analysis

1. **Block `AGPL-3.0` adoption:** Keep `TriliumNext` code, scripts, and schemas outside `Apache-2.0` Sharbh.
2. **Enforce single auth policy across all endpoints:** Never let an alternate API (`ETAPI`) skip TOTP (`GHSA-fwwh-23g6-28fh`) or protected-note checks (`GHSA-pxgg-f9rc-mxw9`).
3. **Scope API tokens narrowly:** Support least-privilege root/role boundaries from day one (`#13449`) using `Cedar`.
4. **Store notes as plain dual-grammar text:** Build **`apps/kramh`** (`Markdown` + `Org-mode` in `srx-editor`) with zero opaque server DB.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `39,813` stars, `2,728` forks, and `592` open issues on `TriliumNext/Trilium` (`AGPL-3.0`).
* **Advisory volume:** `42` published GitHub GHSAs verified `2027-01-02`.
* **Electron idle RSS and graph query speed:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-fwwh-23g6-28fh` (MEDIUM, `2026-12-01`):** `ETAPI` login issues tokens without enforcing TOTP second factor.
* **`GHSA-pxgg-f9rc-mxw9` (MEDIUM, `2026-12-01`):** `ETAPI` note export bypasses protected-note content restrictions.
* **`GHSA-5p37-9mc3-6pr2` (MEDIUM, `2026-12-01`):** Password change does not invalidate existing stolen session cookies.
* **`GHSA-4v9j-mxhw-v99g` (LOW, `2026-10-25`):** Public share search leaks existence and match status of protected notes.
* **`GHSA-fq4c-jvch-7jr8` (LOW, `2026-10-25`):** Setup-wizard authentication bypasses login rate limiter.
* **Open issues (`#13456`, `#13450`, `#13449`, `#13446`):** Mermaid wrapping bugs, Android `share_target`, missing scoped API keys, and stale side-pane refreshes.

---

## Architectural Trade-offs and Limitations

* **Copyleft license:** `AGPL-3.0` blocks clean inclusion in Sharbh's `Apache-2.0` workspace.
* **Alternate-API bypass surface:** `42` GHSAs show how hard it is to keep web UI, public share search, and `ETAPI` authorization consistent.
* **Heavy Electron stack:** Higher memory footprint than pure-Rust `srx-editor` panes.
* **Unscoped API keys:** Still missing root/role restrictions (`#13449`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `39,813` stars; active `TriliumNext` (`v0.109.1`). | **`AGPL-3.0`** excluded from Sharbh allowlist. |
| Knowledge graph + scriptable notes + MCP. | `42` GHSAs (ETAPI/TOTP/session cookies). |

| Opportunities | Threats |
| :--- | :--- |
| Hierarchical tree + clone UX inspires `kramh`. | Plain-file tools (`silverbullet`, `apps/kramh`). |
| Strong transparent `SECURITY.md` reporting. | Auth/export drift erodes self-hosted trust. |

* **Strategic takeaway:** Keep **`trilium`** strictly **`Disqualified`** under `AGPL-3.0`, and enforce single-point `Cedar` auth inside **`apps/kramh`** and `srx-mcp`.

---

## Competitive Positioning and TCO

| Dimension | trilium (`v0.109.1`) | joplin (`v3.7.28`) | Sharbh `apps/kramh` (`srx-editor`) |
| --- | --- | --- | --- |
| Primary license | **`AGPL-3.0`** | **`AGPL-3.0-or-later`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | Secondary engine (`ADR-0056`) |
| Runtime stack | Electron / TypeScript | Electron / RN / Node | Pure Rust (`Markdown` + `Org-mode`) |
| Published GHSAs | `42` (incl. ETAPI/TOTP) | `35` (incl. HIGH ATO) | Local-first Git + `Cedar` policy |
| Pricing / cost | `$0` OSS (`AGPL-3.0`) | `$0` OSS + Joplin Cloud | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS, yet maintaining exposed self-hosted auth/ETAPI endpoints across `42` advisories carries high security ops cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates self-hosted knowledge graphs while excluding `AGPL-3.0` servers.
* **Security engineer:** Audits alternate API bypasses (`ETAPI` TOTP, protected export, stale cookies, rate limiters).
* **SRE / operator:** Deploys Docker/Nix instances (`docker-compose.yml`, `flake.nix`) and applies biweekly security patches.
* **Developer:** Organizes deep technical outlines, code notes, and Mermaid diagrams (`#13456`).
* **Switching costs and lock-in:** High — proprietary database attributes, clones, and internal JS scripts lock data inside Trilium.

---

## STRIDE Threat Model

| Category | Risk in trilium (`v0.109.1`) | Mitigation in Sharbh (`apps/kramh` / `srx-mcp`) |
| :--- | :--- | :--- |
| **Spoofing** | `ETAPI` skips TOTP (`GHSA-fwwh-23g6-28fh`) | Single fail-closed auth path via `Cedar` |
| **Tampering** | Unscoped API keys (`#13449`) | Scope every token to explicit root/role |
| **Repudiation** | Password reset keeps stolen cookies | Rotate/revoke all sessions on secret change |
| **Information Disclosure** | Protected-note export/search leaks | Keep private files outside public shares |
| **Denial of Service** | Setup wizard bypasses rate limiter | Rate-limit every auth boundary uniformly |
| **Elevation of Privilege** | In-app JS scripts access workspace | Replace JS note scripts with `WASI 0.3` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ETAPI` TOTP bypass (`GHSA-fwwh-23g6-28fh`) | High | Medium | Bypassed 2FA on API login | Unified auth contract CI | Route all endpoints through one verifier |
| Protected-note export leak (`GHSA-pxgg-f9rc-mxw9`) | High | Medium | Disclosed encrypted/private notes | AuthZ negative tests | Single policy engine (`Cedar`) on exports |
| Stale session after password change | High | Medium | Hijacked session persists | Session revocation tests | Invalidate all active tokens on change |
| Inline Mermaid wrap failure (`#13456`) | Low | High | Clipped diagrams in notes | Visual regression suite | Responsive plate layout in `apps/chitr` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Power users, researchers, and homelabbers building deep personal wikis and note graphs. |
| **Positioning & Messaging** | Hierarchical, scriptable local-first and self-hosted personal knowledge base (`TriliumNext`). |
| **Distribution & Acquisition Channels** | `triliumnotes.org`, Docker, Nix flake, and GitHub (`39,813` stars). |
| **Pricing, Packaging & Monetization** | Free `AGPL-3.0` community fork; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Community continuation momentum from original Trilium Notes user base. |
| **Ecosystem, Partnerships & Moats** | `39,813` stars, cloning/attributes graph model, and rapid biweekly releases (`v0.109.1`). |
| **Retention, Expansion & Risks** | `42` GHSAs across auth/ETAPI, Electron footprint, and high lock-in vs. plain Markdown. |

### Sharbh Counter-GTM Playbook

* **Keep outlines plain and diffable:** Build **`apps/kramh`** (`libkramh_*`, `srx-editor`, `srx-index`) on Git-tracked `Markdown` and `Org-mode` files.
* **Single authorization choke point:** Avoid duplicate UI/API auth stacks by gating all access via `Cedar` in `srxd`.
* **No opaque DB lock-in:** Every note remains readable outside Sharbh with standard text tools.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes trilium Effective Today

* Strong **`AGPL-3.0`** hierarchical knowledge-graph community (`39,813` stars, `v0.109.1`), rapid `TriliumNext` maintenance, `.mcp.json`, Nix flake, and transparent `SECURITY.md` (`42` GHSAs).

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `trilium` due to `AGPL-3.0` copyleft; it ships zero `trilium` code or schemas.
* **Dedicated Secondary engine:** Sharbh builds **`apps/kramh`** (`libkramh_*` inside `srx-editor` + `srx-index`) under `Apache-2.0`, [design/outliner.md](../../design/outliner.md), and [ADR-0056](../../adr/0056-apps.md).
* **Unified auth & plain files:** Eliminates `ETAPI` TOTP/export drift by combining plain Git files with one `Cedar` policy boundary.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `AGPL-3.0` copyleft and Electron memory overhead.
* `42` published GHSAs spanning `ETAPI` TOTP bypass, protected-note export leaks, and stale session cookies.
* Unscoped API keys (`#13449`) and broken inline Mermaid text wrapping (`#13456`).

---

## Primary Sources

* [TriliumNext/Trilium Repository (`AGPL-3.0`)](https://github.com/TriliumNext/Trilium)
* [Trilium Notes Official Website](https://triliumnotes.org)
* [GHSA-fwwh-23g6-28fh: `ETAPI` login skips TOTP](https://github.com/TriliumNext/Trilium/security/advisories/GHSA-fwwh-23g6-28fh)
* [GHSA-pxgg-f9rc-mxw9: `ETAPI` export bypasses protected notes](https://github.com/TriliumNext/Trilium/security/advisories/GHSA-pxgg-f9rc-mxw9)
* [Issue `#13456`: Inline Mermaid text wrapping](https://github.com/TriliumNext/Trilium/issues/13456)

---

## Cross-References

* [joplin Dossier](../joplin/README.md)
* [silverbullet Dossier](../silverbullet/README.md)
* [Outliner Draft Design (`design/outliner.md`)](../../design/outliner.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
