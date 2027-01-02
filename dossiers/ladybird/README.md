# ladybird

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Browser Engine (`apps/netrh`)
* **Source / Distribution:** [LadybirdBrowser/ladybird](https://github.com/LadybirdBrowser/ladybird) | [ladybird.org](https://ladybird.org)
* **Access & License:** Open-source permissive, **`BSD-2-Clause`** (`LICENSE`)
* **Language / Stack:** **Rust and C++** (`Cargo.toml` workspace covering `AK/Rust`, `LibWeb`, `LibJS/JIT/Rust`, `LibJS/Parser/Rust`, `LibIPC/Rust`, `LibGC/Rust`, `LibCrypto/Rust`, `LibDNS/Rust`, `LibHTTP/Rust`, `LibCompositing/Rust`, `LibDevTools/Rust`)
* **Sharbh Verdict:** **Supersede**
* **Source Entry:** **ladybird** (`LadybirdBrowser/ladybird`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `LadybirdBrowser/ladybird` | SPDX `BSD-2-Clause` | release `2026.53.2` | stars `73875` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Builds and runs headless/test targets via `CMakeLists.txt` and `Cargo.toml` workspace. |
| **TUI** | None | No terminal browser interface. |
| **Desktop GUI** | Yes | Ships desktop shells under `UI/` including a Qt frontend (issue `#21823`). |
| **IDE** | None | No IDE extension. |
| **Web** | Partial | Independent web engine (`LibWeb`); ships internal WebUI pages such as `about:settings`. |
| **Mobile** | None | No mobile workspace target verified in root summary. |
| **Tablet** | None | No tablet workspace target. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `73,875` stars, `3,569` forks, and `1,008` open issues on `LadybirdBrowser/ladybird` (pushed `2027-01-02`).
* **Verified releases:** `2026.53.2` alpha (`2027-01-02`), `2026.53.1` (`2026-12-31`), `2026.53.0` (`2026-12-30`), `2026.52.1` (`2026-12-28`), and `2026.52.0` (`2026-12-22`).
* **Root layout:** Includes `SECURITY.md`, `Cargo.toml`, `CMakeLists.txt`, `Libraries/`, `Services/`, and `UI/`.
* **Live Security Advisories (`62` published GHSAs, verified `2027-01-02`):** Active disclosure volume across IPC, `LibJS` JIT, `LibWeb` SMIL, Qt UI, and HTTPS proxy handling.

---

## Core Concepts and Technical Mechanisms

* **Hybrid Rust and C++ architecture:** GitHub reports Rust as primary language alongside `CMakeLists.txt` and legacy C++ subsystems.
* **Rust core libraries in workspace:** `Cargo.toml` integrates `AK/Rust`, `LibGC/Rust`, `LibIPC/Rust`, and `LibCrypto/Rust` crates.
* **Rust networking stack:** Dedicated crates implement `LibDNS/Rust`, `LibHTTP/Rust`, and `LibDevTools/Rust` inside the workspace.
* **Rust JavaScript and rendering crates:** Workspace includes `LibJS/JIT/Rust`, `LibJS/Parser/Rust`, `LibCompositing/Rust`, and `LibWeb`.
* **Multi-process service split:** Root `Services/` separates networked processes from renderer logic and `UI/` host windows.
* **Permissive license baseline:** `BSD-2-Clause` allows clean study of public design docs and advisory patterns without copyleft.
* **IPC origin confusion advisories:** `GHSA-xqmg-2vfm-qfxr` exposes cross-origin `BlobURLStore` IPC, and `GHSA-98qq-mvmh-f56c` enables renderer origin spoofing.
* **WebUI privilege jump (`GHSA-799w-3xrx-xg9p`):** Script navigation reaches `about:settings`, exposing a live internal WebUI channel.
* **Memory corruption advisories:** `GHSA-m3w3-3cc2-6gg5` reports a `LibJS` JIT typed-array UAF, `GHSA-6x2w-743m-36xr` hits Qt UI UAF, and `GHSA-w6fq-2gf9-jp37` corrupts `LibWeb` SMIL animations.
* **TLS and DoS advisories:** `GHSA-8q37-89x9-7q2v` reports HTTPS proxy certificates as site certificates, and `GHSA-rjx3-x487-9928` triggers compositor CPU DoS.
* **Open UI and DOM defects:** Issues track Qt extension popup corner clipping (`#21823`), template-cloned button form bugs (`#21822`), Windows Jump Lists (`#21820`), and floating URL bar options (`#21817`).
* **Why Sharbh supersedes it:** Consumer browser scope drives `62` GHSAs and `1,008` open issues; Sharbh builds focused **`apps/netrh`** (`srx-webview`) for isolated agent browsing.

```mermaid
flowchart LR
    UI["UI/ (Qt Shell + about:settings)"] --> Svc["Services/ (IPC Boundary)"]
    Svc --> Rust["Cargo.toml: AK/Rust, LibIPC/Rust, LibHTTP/Rust"]
    Svc --> Web["LibWeb + LibJS/JIT/Rust + LibGC/Rust"]
    Adv["62 GHSAs: IPC, JIT UAF, SMIL, TLS"] -. "Hardening lessons" .-> Netrh["Sharbh apps/netrh (srx-webview)"]
```

---

## Release Notes and Feature Evolution

* **`2026.53.2` alpha (`2027-01-02`):** Rapid rolling alpha release continuing multi-times-per-week shipping velocity.
* **`2026.53.1` (`2026-12-31`) and `2026.53.0` (`2026-12-30`):** Year-end alpha tags closing week 53 builds.
* **`2026.52.1` (`2026-12-28`) and `2026.52.0` (`2026-12-22`):** Late-December alpha milestones reflecting rapid Rust migration across `Libraries/`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Internal WebUI settings:** Browser preferences live behind `about:settings`, which connects to privileged IPC handlers (`GHSA-799w-3xrx-xg9p`).
* **Build configuration:** Dual `CMakeLists.txt` and `Cargo.toml` manifests control platform targets, Rust crates, and `UI/` frontends.
* **Trust scope:** Renderer processes are untrusted peers; `GHSA-98qq-mvmh-f56c` demonstrates why host processes must not trust renderer-supplied URL origin metadata.
* **Keybindings:** `UI/` frontends define standard browser shortcuts; CLI flags for agent automation are `Undisclosed` in root summary.

---

## Developer Workflow Analysis

1. **Do not embed a consumer browser in `srxd`:** Keep web rendering isolated inside `apps/netrh` (`srx-webview::worker`).
2. **Validate IPC origins in the host:** Never accept renderer-asserted origin metadata (`GHSA-98qq-mvmh-f56c`) or cross-origin `BlobURLStore` handles (`GHSA-xqmg-2vfm-qfxr`).
3. **Block script navigation to internal chrome:** Prevent page scripts from loading privileged `about:settings` routes (`GHSA-799w-3xrx-xg9p`).
4. **Verify proxy TLS identity distinctly:** Separate proxy certificates from target origin certificates (`GHSA-8q37-89x9-7q2v`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `73,875` stars, `3,569` forks, and `1,008` open issues on `LadybirdBrowser/ladybird`.
* **Advisory volume:** `62` published GitHub security advisories as of `2027-01-02`.
* **Idle RSS, page-load latency, and JIT throughput:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-xqmg-2vfm-qfxr`:** Cross-origin `BlobURLStore` IPC exposure across renderer boundaries.
* **`GHSA-799w-3xrx-xg9p`:** Script navigation reaches `about:settings` and accesses its live WebUI channel.
* **`GHSA-98qq-mvmh-f56c` (HIGH):** Renderer spoofs origin via URL IPC metadata supplied to the host.
* **`GHSA-m3w3-3cc2-6gg5` (HIGH):** Use-after-free defect in `LibJS` JIT typed-array handling.
* **`GHSA-8q37-89x9-7q2v`:** Reports HTTPS proxy certificate as the remote site certificate.
* **`GHSA-6x2w-743m-36xr`:** Use-after-free defect inside the Qt UI layer.
* **`GHSA-w6fq-2gf9-jp37`:** Memory corruption inside `LibWeb` CSS/SMIL animation logic.
* **`GHSA-rjx3-x487-9928`:** Compositor CPU denial-of-service vector.
* **Open issues:** Qt extension popup corner clipping (`#21823`), template-cloned button form association (`#21822`), Windows Jump Lists (`#21820`), and floating URL bar option (`#21817`).

---

## Architectural Trade-offs and Limitations

* **Alpha velocity vs. attack surface:** Frequent alpha builds (`2026.52.0` to `2026.53.2` in eleven days) drive rapid progress alongside `62` published GHSAs.
* **Dual-language transition:** Co-maintaining `CMakeLists.txt` C++ code and `Cargo.toml` Rust crates splits build ergonomics and memory-safety guarantees.
* **Consumer desktop focus:** `UI/` targets general-purpose browsing (extensions, Jump Lists, floating URL bar) rather than deterministic agent snapshots.
* **IPC complexity:** Cross-process browser architecture multiplies origin validation pitfalls (`BlobURLStore`, WebUI channels, URL metadata).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `73,875` stars and permissive **`BSD-2-Clause`**. | `62` published GHSAs across IPC, JIT, and UI. |
| Active Rust rewrite (`LibWeb`, `LibJS/JIT/Rust`). | Still alpha (`2026.53.2`); dual Rust/C++ build. |

| Opportunities | Threats |
| :--- | :--- |
| Strong transparent security disclosure culture. | Chromium ecosystem dominance and spec churn. |
| `LibIPC/Rust` informs clean process boundaries. | High ongoing cost of JIT and SMIL memory safety. |

* **Strategic takeaway:** Respect **`ladybird`** as a high-velocity **`BSD-2-Clause`** peer, yet **`Supersede`** it for Sharbh with purpose-built **`apps/netrh`** (`srx-webview`).

---

## Competitive Positioning and TCO

| Dimension | ladybird (`2026.53.2`) | servo (`v0.9.0`) | Sharbh `apps/netrh` (`srx-webview`) |
| --- | --- | --- | --- |
| Primary license | **`BSD-2-Clause`** | **`MPL-2.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Supersede`** | **`Disqualified`** | First-party engine (`ADR-0056`) |
| Primary language | Rust + C++ | Rust (`edition = "2024"`) + `mozjs_sys` | Pure Rust (`Track A`) |
| Published GHSAs | `62` (active alpha) | `5` HIGH (`2026-11-04`) | `AirgapLocal` fail-closed design |
| Offline / air-gap | General web browsing | Host-configured | `AirgapLocal` default (`ssrf.rs`) |
| Pricing / cost | `$0` OSS | `$0` OSS (`MPL-2.0`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` license cost under `BSD-2-Clause`, yet high security-audit TCO while `62` advisories and alpha churn continue.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates independent `BSD-2-Clause` browser engines without Chromium build weight.
* **Security engineer:** Studies real-world browser IPC spoofing (`GHSA-98qq-mvmh-f56c`) and JIT UAF advisories (`GHSA-m3w3-3cc2-6gg5`).
* **SRE / operator:** Avoids deploying alpha-channel browsers (`2026.53.2`) inside production agent sandboxes.
* **Developer:** Tests web standards rendering and developer tools (`LibDevTools/Rust`).
* **Switching costs and lock-in:** Low for standard web pages; moderate if embedding `LibWeb` or `Services/` IPC directly.

---

## STRIDE Threat Model

| Category | Risk in ladybird (`2026.53.2`) | Mitigation in Sharbh (`srx-webview` / `apps/netrh`) |
| :--- | :--- | :--- |
| **Spoofing** | Renderer spoofs origin (`GHSA-98qq-mvmh-f56c`) or proxy cert (`GHSA-8q37-89x9-7q2v`) | Derive origins and TLS identity solely in host |
| **Tampering** | Script jumps to `about:settings` (`GHSA-799w-3xrx-xg9p`) | Hard-wall internal chrome from page navigation |
| **Repudiation** | Unaudited renderer-initiated IPC actions | Record typed host-mediated IPC receipts in `srxd` |
| **Information Disclosure** | Cross-origin `BlobURLStore` IPC (`GHSA-xqmg-2vfm-qfxr`) | Partition storage per origin; vault in `srxd` |
| **Denial of Service** | Compositor CPU DoS (`GHSA-rjx3-x487-9928`) | Enforce worker resource limits in `srx-webview` |
| **Elevation of Privilege** | `LibJS` JIT UAF (`GHSA-m3w3-3cc2-6gg5`) or Qt UI UAF | Default to `AirgapLocal` and out-of-process worker |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Renderer origin spoofing (`GHSA-98qq-mvmh-f56c`) | Critical | Medium | Same-origin policy bypass | IPC contract tests | Ignore untrusted origin metadata |
| `about:settings` WebUI nav (`GHSA-799w-3xrx-xg9p`) | Critical | Medium | Privilege escalation to browser UI | Navigation policy tests | Block internal scheme loads from web |
| `LibJS` JIT UAF (`GHSA-m3w3-3cc2-6gg5`) | Critical | Medium | Memory corruption in renderer | Fuzzing / sanitizers | Kill and restart renderer worker |
| Compositor CPU DoS (`GHSA-rjx3-x487-9928`) | Medium | High | UI freeze or hang | Watchdog timer | Terminate runaway compositor task |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Privacy-focused desktop users, web-standards enthusiasts, and independent-browser sponsors. |
| **Positioning & Messaging** | Independent, from-scratch browser with no legacy engine baggage, now migrating core libs to Rust. |
| **Distribution & Acquisition Channels** | GitHub (`73,875` stars), `ladybird.org`, rolling alpha tags (`2026.53.2`), and community updates. |
| **Pricing, Packaging & Monetization** | Free `BSD-2-Clause` open source funded by sponsorships and non-profit initiative backing. |
| **Sales Motion & Adoption Loop** | High developer interest around Rust migration (`LibWeb`, `LibJS/JIT/Rust`) and clean architecture. |
| **Ecosystem, Partnerships & Moats** | Rapid release rhythm, strong brand awareness, and transparent advisory tracking (`62` GHSAs). |
| **Retention, Expansion & Risks** | Alpha readiness gap, `1,008` open issues, and high security hardening burden before GA. |

### Sharbh Counter-GTM Playbook

* **Target ADE agents, not consumers:** Position `apps/netrh` (`srx-webview`) as a headless, deterministic accessibility-snapshot engine for coding agents.
* **Ship zero-trust IPC defaults:** Combine `AirgapLocal` (`ssrf.rs`) with `srxd` custody (`TrustedChromeVault`) per `ADR-0037` and `ADR-0056`.
* **Stay pure Rust end to end:** Avoid dual `CMakeLists.txt` plus `Cargo.toml` build graphs inside Track A.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes ladybird Effective Today

* Massive developer reach (`73,875` stars), permissive `BSD-2-Clause` license, transparent `SECURITY.md` disclosure (`62` GHSAs), and rapid Rust migration (`LibIPC/Rust`, `LibHTTP/Rust`, `LibJS/JIT/Rust`).

### 2. How Sharbh Outperforms or Uses It

* **Clean-room `Supersede`:** Sharbh builds **`apps/netrh`** (`libnetrh_*` and `srx-webview`) under `Apache-2.0`, [ADR-0037](../../adr/0037-browser.md), and [ADR-0056](../../adr/0056-apps.md).
* **Host-verified boundaries:** `srx-webview` keeps `TrustedChromeVault` inside `srxd`, enforces `AirgapLocal` egress by default, and rejects renderer-supplied origin claims.
* **Smaller scope, stronger guarantees:** Focusing on isolated agent inspection cuts attack surface compared with a general-purpose consumer browser.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Trusting renderer-asserted origin metadata (`GHSA-98qq-mvmh-f56c`) or cross-origin `BlobURLStore` IPC (`GHSA-xqmg-2vfm-qfxr`).
* Exposing live `about:settings` WebUI channels to script-triggered navigation (`GHSA-799w-3xrx-xg9p`).
* Alpha-stage C++ memory corruption vectors across `LibWeb` SMIL and Qt UI layers.

---

## Primary Sources

* [LadybirdBrowser/ladybird Repository (`BSD-2-Clause`)](https://github.com/LadybirdBrowser/ladybird)
* [Ladybird Official Website](https://ladybird.org)
* [GHSA-98qq-mvmh-f56c: Renderer origin spoofing](https://github.com/LadybirdBrowser/ladybird/security/advisories/GHSA-98qq-mvmh-f56c)
* [GHSA-m3w3-3cc2-6gg5: LibJS JIT typed-array UAF](https://github.com/LadybirdBrowser/ladybird/security/advisories/GHSA-m3w3-3cc2-6gg5)
* [Issue `#21823`: UI/Qt extension popup clipping](https://github.com/LadybirdBrowser/ladybird/issues/21823)
* [Systems Security Foundations (`arXiv:2512.01295`)](https://arxiv.org/abs/2512.01295)

---

## Cross-References

* [servo Dossier](../servo/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0037: Browser Architecture](../../adr/0037-browser.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
