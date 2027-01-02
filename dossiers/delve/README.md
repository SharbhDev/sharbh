# delve

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Category:** Secondary Apps — Debugger & Profiler (`apps/shodh`)
* **Source / Distribution:** [go-delve/delve](https://github.com/go-delve/delve)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Go** debugger and DAP server (`cmd/`, `pkg/`, `service/`, `vendor/`, `Documentation/`, `AGENTS.md`, `CLAUDE.md`, `.goreleaser.yaml`, `.plumber.yaml`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **delve** (`go-delve/delve`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `go-delve/delve` | SPDX `MIT` | release `v1.28.0` | stars `24998` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Yes | Primary `dlv` debugger CLI supporting `debug`, `attach`, `exec`, `test`, and `trace`. |
| **TUI** | Partial | Interactive text prompt inside terminals; no rich multi-pane TUI shell. |
| **Desktop GUI** | None | Relies on external IDEs connecting over Debug Adapter Protocol (`DAP`) or JSON-RPC. |
| **IDE** | Yes | First-class Go DAP backend consumed by VS Code, GoLand, Neovim, and ADE debuggers. |
| **Web** | None | No web client. |
| **Mobile** | None | No mobile client. |
| **Tablet** | None | No tablet client. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `24,998` stars, `2,226` forks, and `79` open issues on `go-delve/delve` (pushed `2027-01-02`).
* **Verified releases:** `v1.28.0` (`2026-12-18`), `v1.27.2` (`2026-09-09`), `v1.27.1` (`2026-08-03`), `v1.27.0` (`2026-06-24`), and `v1.26.3` (`2026-04-27`).
* **Root layout:** Includes `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `Documentation/`, `Makefile`, `.goreleaser.yaml`, `.plumber.yaml`, `.teamcity/`, `cmd/`, `pkg/`, `service/`, `vendor/`, `_fixtures/`, and `_scripts/`.
* **Live Security Advisories (`0` published GitHub GHSAs, verified `2027-01-02`):** Open issue `#4069` tracks DAP arbitrary command execution risk.

---

## Core Concepts and Technical Mechanisms

* **Canonical Go debugger:** Implements Go-aware goroutine, stack frame, DWARF, and runtime inspection under `pkg/` and `cmd/`.
* **Open DAP server:** `service/` exposes Debug Adapter Protocol (`DAP`) endpoints so external clients debug Go binaries cleanly.
* **Permissive license:** Ships under `MIT` (`LICENSE`), allowing clean `Interop` invocation via open DAP wire protocol.
* **Vendored dependency hygiene:** Commits `vendor/` alongside `go.mod` and `go.sum` for reproducible builds.
* **Release and CI tooling:** Uses `.goreleaser.yaml`, `.plumber.yaml`, `.teamcity/`, and `Makefile`.
* **Agent guidance files:** Root ships `AGENTS.md` and `CLAUDE.md` alongside `Documentation/` and `_fixtures/`.
* **Call-injection bug (`#4363`):** Open issue (`2026-06-06`) logs `pkg/proc: evalCallInjectionSetTarget missing an argument`.
* **Fuzz flag omission (`#4236`):** Open issue (`2026-01-17`) notes `dlv test` does not forward `-test.fuzzcachedir=`.
* **Index panic in `fncallPeek` (`#4085`):** Open issue (`2025-08-09`) reports an index error while resuming a call injection.
* **DAP command-exec report (`#4069`):** Open issue (`2025-07-29`) flags `(DAP) Arbitrary command execution` concerns.
* **Why Sharbh uses it as `Interop`:** Sharbh does not rewrite language-specific Go DWARF debuggers; **`apps/shodh`** (`srx-debug`) speaks open DAP to external `dlv` inside `srx-sandbox`.

```mermaid
flowchart LR
    ADE["Sharbh apps/shodh (srx-debug DAP Codec)"] --> Sbx["srx-sandbox + Cedar Gate"]
    Sbx --> DAP["DAP Wire Protocol (service/)"]
    DAP --> Dlv["go-delve/delve v1.28.0 (MIT, Interop)"]
    Dlv --> Proc["pkg/proc (#4363, #4085) + Go Runtime"]
    Warn["#4069 DAP command exec"] -. "Fail-closed guard" .-> Sbx
```

---

## Release Notes and Feature Evolution

* **`v1.28.0` (`2026-12-18`):** Latest minor release tracking newer Go runtime internals (`pushed_at: 2027-01-02`).
* **`v1.27.2` (`2026-09-09`), `v1.27.1` (`2026-08-03`), `v1.27.0` (`2026-06-24`):** Regular quarterly/monthly Go compatibility cycle.
* **`v1.26.3` (`2026-04-27`):** Earlier 2026 maintenance release.

---

## Application Settings, Keybindings, and Configuration Schema

* **CLI modes and flags:** Configured via `dlv` flags, headless server bind addresses, and DAP launch/attach payloads (`#4236` notes missing `-test.fuzzcachedir=`).
* **Build and release config:** `go.mod`, `vendor/`, `.goreleaser.yaml`, and `Makefile`.
* **Trust scope:** A debugger controls target process memory and executes expressions; `#4069` highlights DAP arbitrary command execution risk if exposed to untrusted clients.
* **Keybindings:** Managed by the connecting IDE or ADE (`apps/shodh`).

---

## Developer Workflow Analysis

1. **Invoke `dlv` strictly over DAP:** Connect from **`apps/shodh`** (`srx-debug`) as an optional `Interop` backend for Go repositories.
2. **Never bind DAP unauthenticated:** Gate every `launch` / `attach` request behind `srxd`, `Cedar` policies, and loopback-only sockets (`#4069`).
3. **Contain call-injection crashes:** Isolate `dlv` processes so `pkg/proc` errors (`#4363`, `#4085`) cannot destabilize Sharbh.
4. **Keep the DAP codec pure Rust:** Maintain Sharbh's internal DAP codec separate from `rusqlite` and `libc` per `design/apps.md`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `24,998` stars, `2,226` forks, and `79` open issues on `go-delve/delve` (`MIT`).
* **Advisory history:** `0` published GitHub GHSAs verified `2027-01-02`; `#4069` remains open for DAP command execution review.
* **Attach latency and breakpoint overhead:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Open issue `#4069` (`2025-07-29`):** Reports `(DAP) Arbitrary command execution` risk on the Debug Adapter Protocol boundary.
* **Open issue `#4363` (`2026-06-06`):** `pkg/proc: evalCallInjectionSetTarget` missing argument telemetry report.
* **Open issue `#4085` (`2025-08-09`):** Index error in `fncallPeek` during call-injection resume.
* **Open issue `#4236` (`2026-01-17`):** `dlv test` drops `-test.fuzzcachedir=` argument forwarding.

---

## Architectural Trade-offs and Limitations

* **Go-only scope:** Deep Go runtime specialization means separate debuggers remain mandatory for Rust, C++, Python, or JS.
* **Call-injection fragility:** Injecting Go function calls into a live inferior causes occasional crashes (`#4363`, `#4085`).
* **Privileged DAP surface:** Exposing DAP over TCP without strict auth enables arbitrary code execution (`#4069`).
* **No embedded ADE state:** Lacks workspace checkpointing, secret scrubbing (`K-INV-12`), or policy auditing.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `24,998` stars, `79` open issues. | Go-only; call-injection bugs (`#4363`, `#4085`). |
| Standard Go DAP server (`v1.28.0`). | Open `#4069` DAP command-exec report. |

| Opportunities | Threats |
| :--- | :--- |
| Clean `Interop` target for **`apps/shodh`**. | Exposed TCP DAP sockets enable misuse. |
| `AGENTS.md` + `CLAUDE.md` aid agent use. | Requires per-Go-version runtime updates. |

* **Strategic takeaway:** Integrate **`delve`** strictly as an optional **`Interop`** Go DAP backend under **`apps/shodh`** (`srx-debug`) wrapped in `srx-sandbox`.

---

## Competitive Positioning and TCO

| Dimension | delve (`v1.28.0`) | Sharbh `apps/shodh` (`srx-debug`) |
| --- | --- | --- |
| Primary license | **`MIT`** | Clean-room **`Apache-2.0`** core |
| Verdict in Sharbh | **`Interop`** (Go DAP target) | Secondary engine (`ADR-0056`) |
| Language scope | Go runtime only | Multi-lang pure-Rust DAP host |
| Sandboxing | Host OS user | `srx-sandbox` + `Cedar` + `srxd` audit |
| Known defects | `#4069`, `#4363`, `#4085`, `#4236` | Isolated codec + supervised subprocess |
| Pricing / cost | `$0` OSS | `$0` core (`Apache-2.0`) |

* **Operational TCO:** `$0` OSS and zero reason to reimplement Go runtime debugging; wrapping `dlv` over DAP minimizes maintenance cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Standardizes Go debugging via `dlv` DAP inside isolated dev containers and ADEs.
* **Security engineer:** Locks down DAP ports and validates `#4069` arbitrary-command boundaries.
* **SRE / operator:** Inspects Go core dumps and goroutine stacks during post-mortem analysis.
* **Developer:** Sets breakpoints, steps goroutines, and evaluates expressions interactively.
* **Switching costs and lock-in:** Low — standard open DAP wire protocol decouples `apps/shodh` from any single adapter.

---

## STRIDE Threat Model

| Category | Risk in delve (`v1.28.0`) | Mitigation in Sharbh (`apps/shodh` / `srx-debug`) |
| :--- | :--- | :--- |
| **Spoofing** | Unauthenticated TCP DAP listener | Bind stdio / local socket only; token auth |
| **Tampering** | Untrusted `launch` payload executes binary (`#4069`) | Gate launch targets with `Cedar` policies |
| **Repudiation** | Ad-hoc debug commands leave no receipt | Audit DAP actions inside `srxd` / `srx-store` |
| **Information Disclosure** | Heap dumps expose runtime secrets | Scrub variables via `K-INV-12` `LinearSecretMatcher` |
| **Denial of Service** | `fncallPeek` / call-injection crash (`#4085`) | Supervise `dlv` in isolated worker process |
| **Elevation of Privilege** | Arbitrary command exec via DAP (`#4069`) | Run inside `srx-sandbox` with least privilege |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| DAP arbitrary command exec (`#4069`) | Critical | Medium | Host user command execution | Policy gate + auth tests | Require `Cedar` approval + sandbox |
| Call-injection error (`#4363`, `#4085`) | Medium | Medium | Crashed debug session | Debugger exit telemetry | Restart `dlv` subprocess cleanly |
| Missing fuzz cache dir (`#4236`) | Low | Low | Slow fuzz test debugging | CLI arg tests | Pass flag explicitly in launch config |
| Go version mismatch | Medium | Medium | Failed attach / DWARF read | Startup version check | Prompt user to update `dlv` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Go engineering teams, IDE authors, and backend SREs. |
| **Positioning & Messaging** | The de facto, open-source debugger built specifically for Go's runtime and goroutines. |
| **Distribution & Acquisition Channels** | `go install`, Homebrew, `.goreleaser.yaml`, IDEs, and GitHub (`24,998` stars). |
| **Pricing, Packaging & Monetization** | Free `MIT` open source; `$0` per seat. |
| **Sales Motion & Adoption Loop** | Bundled as the standard Go VS Code / Neovim DAP adapter worldwide. |
| **Ecosystem, Partnerships & Moats** | `24,998` stars, `79` open issues, deep Go team ecosystem alignment. |
| **Retention, Expansion & Risks** | Go-only scope and open DAP command-execution hardening (`#4069`). |

### Sharbh Counter-GTM Playbook

* **Consume `dlv`, do not fork it:** Invoke `delve` strictly as an optional **`Interop`** DAP adapter from **`apps/shodh`** (`srx-debug`).
* **Wrap every debug launch:** Require `srx-sandbox` isolation, `Cedar` launch policies, and `srxd` audit receipts (`#4069`).
* **Scrub inspected secrets:** Pass variable watches through `K-INV-12` `LinearSecretMatcher` before displaying or sending to agents.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes delve Effective Today

* Industry-standard **`MIT`** Go debugger (`24,998` stars, `79` open issues, `v1.28.0`) speaking open `DAP` with `AGENTS.md` and `CLAUDE.md` support.

### 2. How Sharbh Outperforms or Uses It

* **Optional `Interop` backend:** **`apps/shodh`** (`libshodh_*`, `srx-debug`) isolates a pure-Rust DAP codec internally and invokes external `dlv` strictly for Go targets under `Apache-2.0` and [ADR-0056](../../adr/0056-apps.md).
* **Policy-wrapped DAP:** Closes `#4069`-class arbitrary command exposure using `Cedar` checks, `srx-sandbox`, and loopback/stdio transport.
* **Unified telemetry & scrubbing:** Connects debug sessions to `srx-store` receipts and `K-INV-12` secret redaction.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Unauthenticated TCP DAP command execution risk (`#4069`).
* Unsandboxed inferior process execution with raw secret exposure in watch panes.
* Call-injection panics (`#4363`, `#4085`) leaking into the host ADE process.

---

## Primary Sources

* [go-delve/delve Repository (`MIT`)](https://github.com/go-delve/delve)
* [Issue `#4069`: `(DAP) Arbitrary command execution`](https://github.com/go-delve/delve/issues/4069)
* [Issue `#4363`: `evalCallInjectionSetTarget` missing argument](https://github.com/go-delve/delve/issues/4363)
* [Issue `#4085`: Index error in `fncallPeek`](https://github.com/go-delve/delve/issues/4085)
* [Issue `#4236`: `dlv test` `-test.fuzzcachedir=`](https://github.com/go-delve/delve/issues/4236)

---

## Cross-References

* [Modular Headless Apps Design (`design/apps.md`)](../../design/apps.md)
* [ADR-0056: Modular Headless App Submodules](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
