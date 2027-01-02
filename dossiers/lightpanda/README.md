# lightpanda

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Core 4 Apps — Headless AI Browser (`apps/netrh`)
* **Source / Distribution:** [lightpanda-io/browser](https://github.com/lightpanda-io/browser) | [lightpanda.io](https://lightpanda.io)
* **Access & License:** Strong copyleft + CLA, **`AGPL-3.0`** (`LICENSE`, `LICENSING.md`, `CLA.md`)
* **Language / Stack:** **Zig** headless browser designed for AI and CDP automation (`build.zig`, `build.zig.zon`, `flake.nix`, `SECURITY.md`, `AGENTS.md`, `CLAUDE.md`, `orderfile`, `src/`, `tests/`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **lightpanda** (`lightpanda-io/browser`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `lightpanda-io/browser` | SPDX `AGPL-3.0` | release `1.0.12` | stars `44207` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Headless CLI (`fetch` flags such as `--wait-selector`, `--wait-script`) and CDP server. |
| **TUI** | None | No terminal browsing UI. |
| **Desktop GUI** | None | Purpose-built headless automation engine without graphical windowing. |
| **IDE** | None | No IDE extension; driven over `CDP` by Playwright, Puppeteer, and `chromedp`. |
| **Web** | Partial | Executes web pages headlessly via custom Zig DOM/JS/CSS engine. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `44,207` stars, `2,282` forks, and `103` open issues on `lightpanda-io/browser` (pushed `2027-01-02`).
* **Verified releases:** `1.0.12` (`2027-01-01`), `1.0.12-rc1` (`2026-12-30`), `1.0.11` (`2026-12-25`), `1.0.11-rc1` (`2026-12-23`), and `1.0.10` (`2026-12-18`).
* **Root layout:** Ships `LICENSE`, `LICENSING.md`, `CLA.md`, `SECURITY.md`, `AGENTS.md`, `CLAUDE.md`, `build.zig`, `build.zig.zon`, `flake.nix`, `orderfile`, `Dockerfile`, `src/`, and `tests/`.
* **Live Security Advisories (`16` published GHSAs, verified `2027-01-02`):** **Includes same-day `2027-01-02` CRITICAL SOP bypass and HIGH UAF-to-RCE advisories.**

---

## Core Concepts and Technical Mechanisms

* **License and CLA exclusion gate:** `AGPL-3.0` (`LICENSE`, `LICENSING.md`) and `CLA.md` fail Sharbh's `Apache-2.0` DCO-only rules, mandating **`Disqualified`**.
* **Zig headless AI browser:** Built in Zig (`build.zig`, `build.zig.zon`) with `orderfile` layout tuning for fast startup and low RAM.
* **CDP automation interface:** Exposes Chrome DevTools Protocol (`cdp`) compatible with `playwright`, `puppeteer`, and `chromedp`.
* **Nix and container packaging:** Provides `flake.nix`, `flake.lock`, `nix/`, `Dockerfile`, and `Makefile`.
* **Agent guidance files:** Root ships `AGENTS.md`, `CLAUDE.md`, `.plumber.yaml`, and `SECURITY.md`.
* **CRITICAL SOP bypass (`GHSA-x3j6-53mg-jwg2`):** Published `2027-01-02` — same-origin policy bypass allows running a `javascript:` URL in a cross-origin window.
* **HIGH UAF-to-RCE (`GHSA-crxp-9hr5-37jg`):** Published `2027-01-02` — use-after-free in `AbortSignal` dependent dispatch leads to remote code execution.
* **CSS parser DoS (`GHSA-j6wq-x637-jv22`):** Published `2026-12-27` (MEDIUM) — uncontrolled recursion in the CSS selector parser triggers remote DoS.
* **WebCodecs OOB read (`GHSA-32q7-cjxf-c462`):** Published `2026-12-18` (MEDIUM) — integer overflow in `AudioData` causes OOB read DoS.
* **Cross-origin cookie leak (`GHSA-656q-q495-92hx`):** Published `2026-11-25` (HIGH) — `history.pushState`/`replaceState` cross-origin URL change leaks cookies of other origins.
* **Open CDP & CLI bugs (`#5620`, `#5618`, `#5617`):** `--wait-selector`/`--wait-script` timeout masks `BotChallenge`, `DOM.setChildNodes` routes to primary instead of auxiliary CDP session, and `#5617` asks to enable private vulnerability reporting.
* **Why Sharbh disqualifies it:** `AGPL-3.0` + `CLA.md`, Zig memory-corruption RCE (`GHSA-crxp-9hr5-37jg`), and same-origin bypasses (`GHSA-x3j6-53mg-jwg2`) mandate **`Disqualified`**; **`apps/netrh`** targets safe Rust isolation.

```mermaid
flowchart LR
    AI["AI Agent / Playwright / Puppeteer"] --> CDP["CDP Server (#5618 session routing)"]
    CDP --> Zig["lightpanda 1.0.12 (Zig, AGPL-3.0 + CLA)"]
    Zig --> Sec["16 GHSAs: SOP bypass, AbortSignal UAF, cookie leak"]
    Gate["AGENTS.md Allowlist"] -. "Disqualified (AGPL-3.0 + CLA)" .-> Zig
```

---

## Release Notes and Feature Evolution

* **`1.0.12` (`2027-01-01`) and `1.0.12-rc1` (`2026-12-30`):** Rapid release cadence directly preceding the `2027-01-02` CRITICAL/HIGH advisory pair.
* **`1.0.11` (`2026-12-25`), `1.0.11-rc1` (`2026-12-23`), `1.0.10` (`2026-12-18`):** Weekly December patch line addressing compatibility and parser bugs.

---

## Application Settings, Keybindings, and Configuration Schema

* **CLI fetch flags:** Includes `--wait-selector` and `--wait-script` (`#5620` flags timeout masking `BotChallenge`).
* **Build configuration:** `build.zig`, `build.zig.zon`, `flake.nix`, `orderfile`, and `Dockerfile`.
* **Trust scope:** Headless agent browser executes arbitrary untrusted page JS; `GHSA-x3j6-53mg-jwg2`, `GHSA-crxp-9hr5-37jg`, and `GHSA-656q-q495-92hx` prove why host vaults and origin boundaries cannot live inside the renderer.
* **Keybindings:** None (headless CDP server only).

---

## Developer Workflow Analysis

1. **Reject `AGPL-3.0` + `CLA.md`:** Keep `lightpanda` outside Sharbh's `Apache-2.0` DCO-only workspace.
2. **Study headless AI browser threat models:** Use `GHSA-x3j6-53mg-jwg2` (`javascript:` cross-origin) and `GHSA-656q-q495-92hx` (`pushState` cookie leak) as mandatory tests for **`apps/netrh`**.
3. **Bound CSS recursion and numeric math:** Protect parsers against `#j6wq`-style stack exhaustion and integer overflows (`GHSA-32q7-cjxf-c462`).
4. **Never mask bot/challenge errors:** Report target page errors clearly instead of timing out silently (`#5620`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `44,207` stars, `2,282` forks, and `103` open issues on `lightpanda-io/browser` (`AGPL-3.0`).
* **Advisory volume:** `16` published GitHub GHSAs verified `2027-01-02`, including `1` CRITICAL and `2` HIGH advisories cited above.
* **Headless memory footprint and page-load latency:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-x3j6-53mg-jwg2` (CRITICAL, `2027-01-02`):** Same-origin policy bypass allows running a `javascript:` URL in a cross-origin window.
* **`GHSA-crxp-9hr5-37jg` (HIGH, `2027-01-02`):** Use-after-free in `AbortSignal` dependent dispatch leads to remote code execution.
* **`GHSA-656q-q495-92hx` (HIGH, `2026-11-25`):** Cross-origin URL change via `history.pushState`/`replaceState` leaks cookies of other origins.
* **`GHSA-j6wq-x637-jv22` (MEDIUM, `2026-12-27`):** Uncontrolled recursion in CSS selector parser causes remote DoS.
* **`GHSA-32q7-cjxf-c462` (MEDIUM, `2026-12-18`):** Integer overflow in WebCodecs `AudioData` causes OOB read DoS.
* **Open issues (`#5620`, `#5618`, `#5617`, `#5595`):** Timeout masks `BotChallenge`, CDP auxiliary session routing bug, private vulnerability reporting request, and fork-upstream coordination.

---

## Architectural Trade-offs and Limitations

* **Copyleft + CLA barrier:** `AGPL-3.0` (`LICENSING.md`) plus `CLA.md` directly contradict Sharbh's `Apache-2.0` DCO-only posture.
* **Manual-memory Zig surface:** Writing DOM, JS bindings, and CSS parsers in Zig reintroduces UAF RCE (`GHSA-crxp-9hr5-37jg`) and integer overflow OOB reads (`GHSA-32q7-cjxf-c462`).
* **Immature origin isolation:** Same-origin `javascript:` execution (`GHSA-x3j6-53mg-jwg2`) and `history.pushState` cookie leaks (`GHSA-656q-q495-92hx`) jeopardize multi-origin agent tasks.
* **CDP routing edge cases:** Auxiliary session bugs (`#5618`) break `chromedp.WithTargetID` automation.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `44,207` stars; fast headless AI focus. | **`AGPL-3.0` + `CLA.md`** excluded. |
| CDP compatibility (`playwright`/`puppeteer`). | **CRITICAL SOP + HIGH UAF-RCE (`2027-01-02`)!** |

| Opportunities | Threats |
| :--- | :--- |
| Huge market for low-RAM AI browsers. | Pure-Rust **`apps/netrh`** (`srx-webview`). |
| Weekly releases (`1.0.12`) + Nix flake. | `16` GHSAs expose custom-engine risk. |

* **Strategic takeaway:** Keep **`lightpanda`** strictly **`Disqualified`** under `AGPL-3.0` + `CLA.md`, and harden **`apps/netrh`** (`srx-webview`) against its exact `2027-01-02` SOP/cookie/UAF failure classes.

---

## Competitive Positioning and TCO

| Dimension | lightpanda (`1.0.12`) | qutebrowser (`v3.7.0`) | Sharbh `apps/netrh` (`srx-webview`) |
| --- | --- | --- | --- |
| Primary license | **`AGPL-3.0`** + `CLA.md` | **`GPL-3.0`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | Core 4 engine (`ADR-0056`) |
| Primary stack | Zig custom headless | Python + Qt/`QtWebEngine` | Pure Rust (`Track A`) |
| Security posture | `16` GHSAs (CRITICAL SOP, UAF-RCE) | `2` GHSAs (older URL/TLS) | `AirgapLocal` + `TrustedChromeVault` |
| Pricing / cost | `$0` OSS (`AGPL-3.0`) | `$0` OSS (`GPL-3.0`) | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS, yet `AGPL-3.0` compliance, `CLA.md`, and patching critical UAF/SOP exploits make embedding unsafe.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates low-RSS headless browsers for AI workflows while blocking `AGPL-3.0` and `CLA.md`.
* **Security engineer:** Studies real-world `2027-01-02` headless browser exploits (`GHSA-x3j6-53mg-jwg2`, `GHSA-crxp-9hr5-37jg`, `GHSA-656q-q495-92hx`).
* **SRE / operator:** Runs Playwright/Puppeteer checks and watches `#5620` challenge-masking timeouts.
* **Developer:** Automates DOM extraction over `CDP` (`#5618` auxiliary session routing).
* **Switching costs and lock-in:** Low — standard `CDP` wire protocol lets teams move cleanly between headless engines.

---

## STRIDE Threat Model

| Category | Risk in lightpanda (`1.0.12`) | Mitigation in Sharbh (`apps/netrh` / `srx-webview`) |
| :--- | :--- | :--- |
| **Spoofing** | Cross-origin `pushState` leaks cookies (`GHSA-656q-q495-92hx`) | Validate origin in host before cookie attach |
| **Tampering** | Cross-origin `javascript:` URL exec (`GHSA-x3j6-53mg-jwg2`) | Hard origin wall + block `javascript:` nav |
| **Repudiation** | Timeout hides `BotChallenge` (`#5620`) | Emit typed challenge/block receipts in `srxd` |
| **Information Disclosure** | Multi-origin cookie leakage & `AudioData` OOB | Keep `TrustedChromeVault` in `srxd`; `AirgapLocal` |
| **Denial of Service** | Uncontrolled CSS recursion (`GHSA-j6wq-x637-jv22`) | Strict recursion depth caps in pure Rust |
| **Elevation of Privilege** | `AbortSignal` UAF to RCE (`GHSA-crxp-9hr5-37jg`) | Pure-Rust worker + out-of-process sandbox |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Same-origin bypass (`GHSA-x3j6-53mg-jwg2`) | Critical | Medium | Cross-origin script exec | SOP test suite | Enforce strict origin check in host |
| `AbortSignal` UAF RCE (`GHSA-crxp-9hr5-37jg`) | Critical | Medium | Remote code execution | Sanitizers / fuzzing | Pure-Rust memory safety + sandbox |
| Cross-origin cookie leak (`GHSA-656q-q495-92hx`) | High | Medium | Session hijacking | History/cookie tests | Partition cookies strictly per origin |
| CSS recursion DoS (`GHSA-j6wq-x637-jv22`) | Medium | High | Worker hang / stack overflow | Depth-limit unit tests | Bounded parser stack + restart worker |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | AI agent builders, scraping engineers, and test automation teams paying high Chromium RAM bills. |
| **Positioning & Messaging** | Ultra-lightweight headless browser written in Zig specifically for AI agents and CDP automation. |
| **Distribution & Acquisition Channels** | `lightpanda.io`, Docker, Nix flake, and GitHub (`44,207` stars). |
| **Pricing, Packaging & Monetization** | `AGPL-3.0` + `CLA.md` core (`$0`) enabling commercial dual-licensing/cloud offers. |
| **Sales Motion & Adoption Loop** | Rapid AI-agent hype around low-memory Playwright/Puppeteer drop-in compatibility. |
| **Ecosystem, Partnerships & Moats** | `44,207` stars, weekly releases (`1.0.12`), and Zig performance benchmarks. |
| **Retention, Expansion & Risks** | `16` GHSAs including `2027-01-02` CRITICAL SOP and HIGH UAF-RCE exploits. |

### Sharbh Counter-GTM Playbook

* **Deliver safe Rust isolation for AI browsing:** Build **`apps/netrh`** (`libnetrh_*` + `srx-webview`) in pure Rust under `Apache-2.0` (DCO-only, zero CLA).
* **Fail closed by default:** Combine `AirgapLocal` (`ssrf.rs`) with `TrustedChromeVault` held inside `srxd` per `ADR-0037` and `ADR-0056`.
* **Surface errors honestly:** Report challenge gates cleanly without masking timeouts (`#5620`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes lightpanda Effective Today

* High momentum (`44,207` stars, `1.0.12` weekly cadence) targeting low-RAM headless AI browsing over `CDP` with Nix/Docker packaging and `AGENTS.md`.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `lightpanda` due to `AGPL-3.0` copyleft and `CLA.md`; it ships zero `lightpanda` code or Zig builds.
* **Dedicated Core 4 engine:** Sharbh builds **`apps/netrh`** (`libnetrh_*` paired with `srx-webview`) under `Apache-2.0`, [ADR-0037](../../adr/0037-browser.md), and [ADR-0056](../../adr/0056-apps.md).
* **Memory-safe & vault-isolated:** Prevents Zig UAF-RCE (`GHSA-crxp-9hr5-37jg`) and cross-origin cookie leaks (`GHSA-656q-q495-92hx`) via pure-Rust workers and `srxd` custody.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `AGPL-3.0` + `CLA.md` licensing incompatibility.
* `2027-01-02` CRITICAL same-origin bypass (`GHSA-x3j6-53mg-jwg2`) and HIGH `AbortSignal` UAF-RCE (`GHSA-crxp-9hr5-37jg`).
* Cross-origin `history.pushState` cookie leaks (`GHSA-656q-q495-92hx`) and silent timeout masking (`#5620`).

---

## Primary Sources

* [lightpanda-io/browser Repository (`AGPL-3.0` + `CLA.md`)](https://github.com/lightpanda-io/browser)
* [Lightpanda Official Website](https://lightpanda.io)
* [GHSA-x3j6-53mg-jwg2: CRITICAL Same-origin policy bypass](https://github.com/lightpanda-io/browser/security/advisories/GHSA-x3j6-53mg-jwg2)
* [GHSA-crxp-9hr5-37jg: HIGH `AbortSignal` UAF to RCE](https://github.com/lightpanda-io/browser/security/advisories/GHSA-crxp-9hr5-37jg)
* [GHSA-656q-q495-92hx: HIGH `history.pushState` cookie leak](https://github.com/lightpanda-io/browser/security/advisories/GHSA-656q-q495-92hx)
* [Issue `#5618`: CDP auxiliary session routing bug](https://github.com/lightpanda-io/browser/issues/5618)

---

## Cross-References

* [qutebrowser Dossier](../qutebrowser/README.md)
* [ladybird Dossier](../ladybird/README.md)
* [servo Dossier](../servo/README.md)
* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0037: Browser Architecture](../../adr/0037-browser.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
