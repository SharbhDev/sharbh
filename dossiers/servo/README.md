# servo

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Browser Engine (`apps/netrh`)
* **Source / Distribution:** [servo/servo](https://github.com/servo/servo) | [servo.org](https://servo.org)
* **Access & License:** Weak copyleft, **`MPL-2.0`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2024"`, workspace `version = "0.10.0"`) parallel web rendering engine (`ffi/capi`, `ports/servoshell`, `components/svg`, `components/xpath`, `components/vedro`, `mach`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **servo** (`servo/servo`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `servo/servo` | SPDX `MPL-2.0` | release `v0.9.0` | stars `39352` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Builds and tests via `./mach` driver and `ports/servoshell` launch flags. |
| **TUI** | None | No terminal interface. |
| **Desktop GUI** | Yes | Ships `ports/servoshell` reference browser shell across desktop operating systems. |
| **IDE** | None | No IDE extension. |
| **Web** | Partial | Targets web standards rendering; does not host a browser IDE shell. |
| **Mobile** | Partial | Includes Android build targets cleaned via `./mach clean` (issue `#51248`). |
| **Tablet** | None | No dedicated tablet workspace UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `39,352` stars, `4,035` forks, and `3,148` open issues on `servo/servo` (pushed `2027-01-02`).
* **Verified releases:** `v0.9.0` (`2026-12-11`), `v0.8.0` (`2026-11-09`), `v0.7.0` (`2026-10-05`), `v0.6.0` LTS (`2026-09-29`), and `v0.1.3` (`2026-08-22`).
* **Workspace manifests:** Root ships `SECURITY.md`, `deny.toml`, `about.toml`, and `Cargo.toml` at `edition = "2024"` and `version = "0.10.0"`.
* **Live Security Advisories (`5` HIGH 2026 GHSAs, verified `2027-01-02`):** Advisories cluster on `2026-11-04` across iframe sandboxing, `mozjs_sys`, and `Cell<isize>::get`.

---

## Core Concepts and Technical Mechanisms

* **License exclusion gate:** `MPL-2.0` fails the Sharbh Cargo license allowlist in `AGENTS.md`, which mandates **`Disqualified`**.
* **Modern Rust workspace:** Root `Cargo.toml` declares `edition = "2024"` and workspace `version = "0.10.0"` on `servo/servo`.
* **Embedder C ABI surface:** `ffi/capi` exposes a C embedding layer for external host shells outside Rust.
* **Reference desktop shell:** `ports/servoshell` drives window creation, input routing, and rendering frames for end users.
* **Componentized web crates:** Repository separates `components/svg`, `components/xpath`, and `components/vedro` across modular crates.
* **Build orchestrator:** `./mach` coordinates desktop builds, Android builds, packaging, and test suites across targets.
* **Dependency policy files:** Root tracks third-party compliance using `deny.toml` and `about.toml` alongside `SECURITY.md`.
* **Iframe sandbox bypass (`GHSA-g642-f7qj-wgxp`):** High advisory reports `navigator.servo` preference API exposure inside `about:srcdoc` iframes.
* **Refresh navigation bypasses:** `GHSA-mg7q-9x8x-p5p8` (`CVE-2026-61715`) and `GHSA-pxh3-4qqv-58mg` (`CVE-2026-61713`) bypass sandboxes via `meta refresh` and `javascript:` URIs.
* **Native memory safety defects:** `GHSA-vvch-3239-m2r8` triggers `mozjs_sys` ASan SEGV, and `GHSA-cf7w-84p6-grm7` exposes a `Cell<isize>::get` heap UAF.
* **Multiprocess worker crash (`#51258`):** Service workers crash in multiprocess mode when unregistering the memory reporter.
* **Realm and parser debt:** Open issues track active-realm microtask leaks (`#51254`) and `ParserContext` storing Trusted values (`#51251`).

```mermaid
flowchart LR
    Host["ports/servoshell or ffi/capi"] --> Engine["servo 0.10.0 (MPL-2.0)"]
    Engine --> Mods["components/svg, xpath, vedro"]
    Engine --> JS["mozjs_sys (ASan SEGV advisory)"]
    Mach["mach Build Driver"] --> Engine
    Gate["AGENTS.md Allowlist"] -. "Disqualified (MPL-2.0)" .-> Engine
```

---

## Release Notes and Feature Evolution

* **`v0.9.0` (`2026-12-11`):** Latest stable monthly release on `servo/servo`.
* **`v0.8.0` (`2026-11-09`):** Followed the `2026-11-04` batch of five HIGH security advisories (`GHSA-g642-f7qj-wgxp` through `GHSA-cf7w-84p6-grm7`).
* **`v0.7.0` (`2026-10-05`):** Monthly minor release after the September LTS baseline.
* **`v0.6.0` LTS (`2026-09-29`):** First long-term support release line cited in GitHub releases.
* **`v0.1.3` (`2026-08-22`):** Earlier maintenance release before the `0.6.x`–`0.9.x` cadence.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Runtime preferences and shell options pass through `ports/servoshell` flags and `ffi/capi` host hooks.
* **Compliance manifests:** `deny.toml` and `about.toml` govern dependency licenses and attribution inside the repository.
* **Trust scope:** Embedded `navigator.servo` API exposure (`GHSA-g642-f7qj-wgxp`) requires strict origin isolation between chrome and untrusted frames.
* **Precedence order:** `Undisclosed` in root summary; host embedders override defaults through `ffi/capi` configuration structs.
* **Keybindings:** `ports/servoshell` defines desktop navigation bindings; no standardized IDE keymap applies.

---

## Developer Workflow Analysis

1. **Check license boundary first:** Reject `servo` from Track A dependency trees because `MPL-2.0` violates the Sharbh allowlist.
2. **Study multiprocess isolation patterns:** Review `#51258` and the `2026-11-04` GHSAs as failure cases for `apps/netrh`.
3. **Design strict iframe and refresh policy:** Verify `about:srcdoc` isolation and block `javascript:` meta-refresh bypasses in `srx-webview`.
4. **Keep chrome custody external:** Hold credentials in `srxd` (`TrustedChromeVault`) rather than inside renderer workers.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `39,352` stars, `4,035` forks, and `3,148` open issues on `servo/servo`.
* **Advisory count:** `5` HIGH published GHSAs on `2026-11-04` (`CVE-2026-61715`, `CVE-2026-61713`, plus three additional advisories).
* **Idle RSS, startup latency, and frame time:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-g642-f7qj-wgxp` (HIGH, `2026-11-04`):** Exposes `navigator.servo` preferences API inside `about:srcdoc` iframes.
* **`GHSA-mg7q-9x8x-p5p8` / `CVE-2026-61715` (HIGH, `2026-11-04`):** Bypasses iframe sandboxing via `meta refresh` `javascript:` navigation.
* **`GHSA-pxh3-4qqv-58mg` / `CVE-2026-61713` (HIGH, `2026-11-04`):** Bypasses sandbox constraints through declarative refresh auto-navigation.
* **`GHSA-vvch-3239-m2r8` (HIGH, `2026-11-04`):** Triggers ASan SEGV inside `mozjs_sys` JavaScript engine bindings.
* **`GHSA-cf7w-84p6-grm7` (HIGH, `2026-11-04`):** Causes heap use-after-free via `Cell<isize>::get`.
* **Open issue `#51258` (`2026-12-31`):** Service workers crash in multiprocess mode when unregistering the memory reporter.
* **Open issue `#51254` (`2026-12-31`):** Microtasks inherit the active realm instead of their target realm.
* **Open issues `#51251` and `#51248`:** `ParserContext` stores Trusted values, and `./mach clean` misses Android build outputs.

---

## Architectural Trade-offs and Limitations

* **Copyleft license friction:** `MPL-2.0` blocks static embedding inside Sharbh's `Apache-2.0` core workspace.
* **FFI engine surface:** Binding C++ SpiderMonkey (`mozjs_sys`) reintroduces memory-safety crashes despite Rust layout and style crates.
* **Large backlog:** `3,148` open issues reflect full web-platform complexity and ongoing multiprocess stabilization (`#51258`).
* **Build tool indirection:** `./mach` adds Python-oriented workflow overhead compared with pure Cargo workspace builds.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Rust `edition = "2024"` engine with `39,352` stars. | **`MPL-2.0`** excluded from Sharbh allowlist. |
| Active monthly cadence (`v0.6.0` LTS to `v0.9.0`). | `5` HIGH `2026-11-04` advisories incl. `mozjs_sys`. |

| Opportunities | Threats |
| :--- | :--- |
| `ffi/capi` guides embedder API design for `netrh`. | `ladybird` draws `73,875` stars under `BSD-2-Clause`. |
| Strong public reference for CSS and SVG specs. | High web-spec cost and `3,148` open issues. |

* **Strategic takeaway:** Keep **`servo`** strictly **`Disqualified`** under `MPL-2.0`, and apply its `2026-11-04` advisory lessons to `apps/netrh` (`srx-webview`).

---

## Competitive Positioning and TCO

| Dimension | servo (`v0.9.0`) | ladybird (`2026.53.2`) | Sharbh `apps/netrh` (`srx-webview`) |
| --- | --- | --- | --- |
| Primary license | **`MPL-2.0`** | **`BSD-2-Clause`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Supersede`** | First-party engine (`ADR-0056`) |
| Primary language | Rust (`edition = "2024"`) + `mozjs_sys` | Rust + C++ | Pure Rust (`Track A`) |
| Offline / air-gap | Host-configured | Host-configured | `AirgapLocal` default (`ssrf.rs`) |
| Extensibility | `ffi/capi` embedder API | `LibWeb` / `LibDevTools` | Isolated IPC worker + `srxd` vault |
| Pricing / cost | `$0` OSS (`MPL-2.0` obligations) | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** Zero license fee, yet file-level copyleft review (`MPL-2.0`) and `mozjs_sys` security patching create high maintenance cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates embeddable browser engines while honoring `Apache-2.0` compliance walls (`deny.toml`).
* **Security engineer:** Audits sandbox escape advisories (`CVE-2026-61715`, `CVE-2026-61713`) and `mozjs_sys` crash vectors.
* **SRE / operator:** Tracks multiprocess service-worker crashes (`#51258`) and LTS patch cadence (`v0.6.0` LTS).
* **Developer:** Renders HTML, SVG, and XPath test documents inside an isolated desktop shell.
* **Switching costs and lock-in:** High if a host app couples directly to `ffi/capi` or `navigator.servo` embedder extensions.

---

## STRIDE Threat Model

| Category | Risk in servo (`v0.9.0`) | Mitigation in Sharbh (`srx-webview` / `apps/netrh`) |
| :--- | :--- | :--- |
| **Spoofing** | `navigator.servo` leaks in `about:srcdoc` (`GHSA-g642-f7qj-wgxp`) | Keep privileged APIs outside untrusted frames |
| **Tampering** | `meta refresh` `javascript:` bypass (`CVE-2026-61715`) | Enforce strict navigation policy in `srx-webview` |
| **Repudiation** | Missing audit link between worker actions and host | Log IPC calls through `srxd` with typed origins |
| **Information Disclosure** | Active-realm microtask bleed (`#51254`) | Isolate origins and keep `TrustedChromeVault` in `srxd` |
| **Denial of Service** | Service worker crash (`#51258`) or `mozjs_sys` SEGV | Run `srx-webview::worker` out of process |
| **Elevation of Privilege** | Heap UAF via `Cell<isize>::get` (`GHSA-cf7w-84p6-grm7`) | Fail closed with `AirgapLocal` egress defaults |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Sandbox bypass (`CVE-2026-61715`, `-61713`) | Critical | Medium | Arbitrary script origin escape | Security regression tests | Block `javascript:` refresh in `srx-webview` |
| `mozjs_sys` ASan SEGV (`GHSA-vvch-3239-m2r8`) | High | Medium | Renderer process crash | ASan / fuzzing CI | Restart isolated worker process |
| `Cell<isize>::get` heap UAF | Critical | Low | Memory corruption in engine | Fuzzing / Miri audits | Isolate process; patch upstream |
| Service worker crash (`#51258`) | Medium | Medium | Tab or worker loss | Crash telemetry | Respawn worker from `srxd` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Embedded device vendors, desktop app teams, and independent web-engine researchers. |
| **Positioning & Messaging** | Independent, memory-safe Rust web rendering engine free of Chromium and WebKit bloat. |
| **Distribution & Acquisition Channels** | GitHub releases (`v0.9.0`), `servo.org`, `ports/servoshell`, and `ffi/capi` integration docs. |
| **Pricing, Packaging & Monetization** | Free `MPL-2.0` open source under Linux Foundation Europe stewardship; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Embedder adoption through `v0.6.0` LTS stability promises and monthly releases. |
| **Ecosystem, Partnerships & Moats** | Rust `edition = "2024"` codebase, `39,352` stars, and standards participation. |
| **Retention, Expansion & Risks** | Full web-spec parity gap, `3,148` open issues, and `2026-11-04` security advisory burst. |

### Sharbh Counter-GTM Playbook

* **Lead with `Apache-2.0` clarity:** Offer `apps/netrh` (`srx-webview`) without `MPL-2.0` file-level copyleft obligations.
* **Default to `AirgapLocal`:** Ship fail-closed egress and `TrustedChromeVault` custody in `srxd` per `ADR-0037` and `ADR-0056`.
* **Build for agent snapshots:** Optimize `apps/netrh` for isolated accessibility snapshots and headless verification rather than full consumer browsing.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes servo Effective Today

* Modular Rust `edition = "2024"` web engine (`39,352` stars) with `v0.6.0` LTS, `v0.9.0` monthly cadence, `ffi/capi`, and `deny.toml` hygiene.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `servo` due to `MPL-2.0` copyleft; it ships no `servo` code, prompts, or bindings.
* **Dedicated Core 4 engine:** Sharbh develops **`apps/netrh`** (`libnetrh_*` paired with `srx-webview`) under `Apache-2.0`, [ADR-0037](../../adr/0037-browser.md), and [ADR-0056](../../adr/0056-apps.md).
* **Fail-closed security defaults:** `srx-webview` applies `AirgapLocal` egress rules (`ssrf.rs`) and stores credentials exclusively in `srxd` (`TrustedChromeVault`).

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `MPL-2.0` copyleft obligations that block clean `Apache-2.0` core bundling.
* Unisolated embedder preference APIs inside `about:srcdoc` iframes (`GHSA-g642-f7qj-wgxp`).
* Refresh-based sandbox bypasses (`CVE-2026-61715`, `CVE-2026-61713`) and `mozjs_sys` crash exposure.

---

## Primary Sources

* [servo/servo Repository (`MPL-2.0`)](https://github.com/servo/servo)
* [Servo Official Website](https://servo.org)
* [GHSA-g642-f7qj-wgxp: `navigator.servo` in `about:srcdoc`](https://github.com/servo/servo/security/advisories/GHSA-g642-f7qj-wgxp)
* [GHSA-mg7q-9x8x-p5p8 (`CVE-2026-61715`): `meta refresh` sandbox bypass](https://github.com/servo/servo/security/advisories/GHSA-mg7q-9x8x-p5p8)
* [Issue `#51258`: Service worker multiprocess crash](https://github.com/servo/servo/issues/51258)
* [Systems Security Foundations (`arXiv:2512.01295`)](https://arxiv.org/abs/2512.01295)

---

## Cross-References

* [ladybird Dossier](../ladybird/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0037: Browser Architecture](../../adr/0037-browser.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
