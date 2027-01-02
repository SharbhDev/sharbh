# safer-ffi

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [getditto/safer_ffi](https://github.com/getditto/safer_ffi) | [getditto.github.io/safer_ffi](http://getditto.github.io/safer_ffi)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2024"`, MSRV `1.85.0`) safe-facade FFI framework emitting C headers and JS/Node bindings (`safer-ffi-proc_macros`, `safer-ffi-build`, `napi-dispatcher`, `stabby`, `futures`, `serde`, `headers`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **safer-ffi** (`getditto/safer_ffi`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `getditto/safer_ffi` | SPDX `MIT` | release `v0.1.12` | stars `1060` | pushed `2026-11-13` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Ships `safer-ffi-build`, test runners, and Rust proc-macro library API rather than a standalone user CLI. |
| **TUI** | None | No terminal UI. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Guide hosted at `getditto.github.io/safer_ffi` only. |
| **Mobile** | None | Targetable via generated C headers; no mobile app itself. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,060` stars, `54` forks, and `50` open issues on `getditto/safer_ffi` (`master` branch, pushed `2026-11-13`).
* **Verified releases:** Latest stable tag **`v0.1.12`** (`2024-08-01`), after **`v0.1.11`** (`2024-07-31`), **`v0.1.10`** (`2024-07-30`), **`v0.1.9`** (`2024-07-15`), and **`v0.1.8`** (`2024-05-16`); `master` `Cargo.toml` tracks **`0.2.0-alpha.1`**.
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present; **open soundness issue `#279` (`2026-12-31`) reports Miri UB via safe API**.

---

## Core Concepts and Technical Mechanisms

* **Safe-facade Rust FFI framework:** Replaces hand-written `unsafe extern "C"` blocks with `#[ffi_export]` macros and `#[derive_ReprC]` types.
* **C header generation (`headers`):** Emits `.h` declarations straight from annotated Rust signatures without needing `libclang` or `MPL-2.0` `cbindgen`.
* **Optional Node.js bridge (`napi-dispatcher`):** Includes `napi-dispatcher/`, `js_tests/`, and `nodejs_tests/` for calling Rust FFI libraries from JavaScript/Node.
* **`no_std` and `alloc` support:** Separates `alloc` and `std` features (`default = ["std"]`) so embedded Rust callers avoid mandatory `std` linkage.
* **Async and dynamic trait features:** Offers `async-fn`, `dyn-traits`, `futures`, `serde`, and optional `stabby` ABI stability integration.
* **Modern Rust baseline on `master`:** `Cargo.toml` targets `edition = "2024"` and `rust-version = "1.85.0"` at `0.2.0-alpha.1`.
* **Release tag gap:** Stable crates.io/GitHub tag stalled at `v0.1.12` (`2024-08-01`) while `master` progressed toward `0.2.0-alpha.1`.
* **CRITICAL Miri soundness bug (`#279`):** Open issue (`2026-12-31`) reports **Undefined Behavior under Miri via safe API `safer_ffi::bytes::Bytes::shrink_to`**.
* **Additional soundness & macro issues:** Tracks **`#267`** (`safer_ffi::Vec` safety concerns), `#271` (`default` values in `derive_ReprC`), and `#268` (`derive_ReprC` unit struct failure).
* **Why Sharbh uses it as Interop:** Sharbh prefers memory-isolated `WASI 0.3` / `WIT` (`wit-bindgen`) plugins; **`safer-ffi`** is documented strictly as an optional **`Interop`** reference until `#279` and `#267` soundness issues close.

```mermaid
flowchart LR
    Rs["Rust Crate (derive_ReprC + ffi_export)"] --> Mac["safer-ffi-proc_macros"]
    Mac --> Core["safer-ffi 0.2.0-alpha.1 (MIT)"]
    Core --> H["Generated C Headers (headers feature)"]
    Core --> Node["napi-dispatcher (JS / Node)"]
    Bug["Open Soundness: #279 Miri UB + #267 Vec"] -. "Caution" .-> Core
```

---

## Release Notes and Feature Evolution

* **`v0.1.12` (`2024-08-01`, `MIT`):** Latest stable release after a rapid `2024-07` patch cluster (`v0.1.9`–`v0.1.11`).
* **`0.2.0-alpha.1` on `master` (`pushed_at: 2026-11-13`):** Migrated manifest to `edition = "2024"` and `rust-version = "1.85.0"` without cutting a new stable release for over `28` months.
* **Late-2026 soundness report (`#279`):** Filed `2026-12-31` showing UB under Miri via safe `Bytes::shrink_to`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Cargo features:** `default = ["std"]`, `alloc`, `std`, `async-fn`, `dyn-traits`, `futures`, `serde`, `stabby`, `headers`, `debug_proc_macros`, and `nightly`.
* **Trust scope:** Generates unsafe FFI shims under a safe-looking Rust API; soundness defects (`#279`, `#267`) break Rust's safety guarantee directly.
* **Keybindings:** Library and build-script crates only.

---

## Developer Workflow Analysis

1. **Do not embed in Sharbh core:** Use `wit-bindgen` + `wasmtime` (`WASI 0.3`) instead of in-process unsafe FFI wrappers.
2. **Audit safe wrappers under Miri:** If evaluating `safer-ffi` externally, avoid `Bytes::shrink_to` (`#279`) and run Miri across `safer_ffi::Vec` (`#267`).
3. **Compare against `diplomat`:** Prefer `diplomat` (`Apache-2.0` and `MIT`, `v0.18.0`) for actively released permissive multi-language FFI.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,060` stars, `54` forks, and `50` open issues on `getditto/safer_ffi` (`MIT`).
* **Advisory history:** `0` published GHSAs, **though open `#279` (`2026-12-31`) demonstrates safe-API Miri UB**.
* **FFI call overhead & header size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Soundness UB under Miri (`#279`, open `2026-12-31`):** Safe method `safer_ffi::bytes::Bytes::shrink_to` triggers undefined behavior under Miri.
* **Collection safety question (`#267`, open `2025-11-03`):** Open report warns `safer_ffi::Vec` appears unsafe across FFI boundaries.
* **Macro rough edges (`#271`, `#268`):** `derive_ReprC` lacks field-level `default` values and fails on unit structs.
* **Long stable tag drought:** Zero stable releases since `v0.1.12` (`2024-08-01`) despite `1,060` stars.

---

## Architectural Trade-offs and Limitations

* **"Zero `unsafe`" ergonomics vs. hidden soundness bugs:** Wrapping raw C ABI mechanics inside macros hides `unsafe` from callers, increasing blast radius when safe APIs contain UB (`#279`).
* **Stalled stable release cycle:** `28+` months on `v0.1.12` leaves `0.2.0` fixes trapped on `master`.
* **No root `SECURITY.md`:** Surprising gap for a widely starred (`1,060`) memory-safety FFI crate.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `1,060` stars, `no_std`/`alloc` support. | **Open safe-API Miri UB (`#279`) + `#267`!** |
| Replaces `MPL-2.0` `cbindgen` C headers. | No stable tag since `v0.1.12` (`2024-08`). |

| Opportunities | Threats |
| :--- | :--- |
| Optional `stabby` ABI + `napi-dispatcher`. | `diplomat` (`v0.18.0`) ships active releases. |
| Teaches Rust FFI safety testing lessons. | `WASI 0.3` / `WIT` isolates plugins cleanly. |

* **Strategic takeaway:** Keep **`safer-ffi`** strictly as a cautious **`Interop`** reference; do not depend on `Bytes::shrink_to` (`#279`) or `safer_ffi::Vec` (`#267`) without Miri verification.

---

## Competitive Positioning and TCO

| Dimension | safer-ffi (`v0.1.12` / `0.2-alpha`) | diplomat (`v0.18.0`) | cbindgen (`0.29.4`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`MPL-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Disqualified`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Safe-facade Rust FFI | Multi-lang Rust FFI | Rust -> C headers | Local-first ADE |
| Known safety state | **Open `#279` Miri UB** | Open `#1392`/`#1370` (`nanobind`) | Open `#1206` `const` bug | WASI-sandboxed |

* **Operational TCO:** `$0` permissive license, **yet** significant audit risk from `28`-month tag stall and open soundness defects (`#279`, `#267`).

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Evaluates permissive C/Node FFI options without `MPL-2.0` copyleft constraints.
* **Security engineer:** Runs Miri across every "safe" FFI wrapper crate (`#279`, `#267`) before trusting safety claims.
* **SRE / operator:** Tracks stale `v0.1.12` stable tags vs. unreleased `0.2.0-alpha.1` fixes.
* **Developer:** Consumes `#[ffi_export]` ergonomics to minimize hand-written `unsafe` boilerplate.
* **Switching costs and lock-in:** Moderate — `#[derive_ReprC]` annotations tie exported facade crates to `safer-ffi` types.

---

## STRIDE Threat Model

| Category | Risk in safer-ffi (`v0.1.12`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | "Safe" API claim masks internal UB | Always run Miri on FFI wrapper crates |
| **Tampering** | `Bytes::shrink_to` UB corrupts memory (`#279`) | Ban in Track A; isolate via `WASI 0.3` |
| **Repudiation** | Missing `SECURITY.md` / GHSA for `#279` | Track GitHub soundness issues directly |
| **Information Disclosure** | Out-of-bounds read via `Vec` bug (`#267`) | Zero in-process foreign runtime sharing |
| **Denial of Service** | Crash/abort from UB in safe Rust facade | Use IPC or `wasmtime` sandbox isolation |
| **Elevation of Privilege** | Memory corruption exploitable in host | Keep Sharbh extensions out-of-process |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Bytes::shrink_to` Miri UB (`#279`) | Critical | Medium | Memory corruption / RCE | Miri CI suite | Remove call; use `diplomat` / WASI |
| `safer_ffi::Vec` FFI UB (`#267`) | High | Medium | Heap corruption | ASan / Miri | Pin alternative ABI or copy slices |
| Unreleased `0.2` fixes on `master` | Medium | High | Stuck on buggy `v0.1.12` | Release tracker | Migrate to actively released `diplomat` |
| Macro lacks `unit` / `default` (`#268`, `#271`) | Low | Medium | Wrapper compile error | `cargo check` | Use explicit C-repr wrapper structs |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Embedded and commercial Rust SDK teams (Ditto Sync) writing C/Node FFI safely. |
| **Positioning & Messaging** | Write safe FFI code in Rust without scattering `unsafe` across application logic. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `getditto/safer_ffi` (`1,060` stars), and docs guide. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); originally sponsored by Ditto. |
| **Sales Motion & Adoption Loop** | Popular among teams avoiding `MPL-2.0` `cbindgen` and raw `extern "C"` blocks. |
| **Ecosystem, Partnerships & Moats** | Early `no_std`, `stabby`, and `napi-dispatcher` integration; `1,060` stars. |
| **Retention, Expansion & Risks** | Eroding momentum from `28`-month tag drought and open `#279` Miri UB report. |

### Sharbh Counter-GTM Playbook

* **Zero "trust the macro" assumptions:** Require Miri verification on any FFI wrapper claiming memory safety (`#279`, `#267`).
* **WASI-first boundary:** Use `wit-bindgen` + `wasmtime` for extensions; prefer `diplomat` (`v0.18.0`) over stalled `safer-ffi` if direct FFI is mandatory.
* **No hidden `unsafe` in core:** Keep Track A Sharbh free of third-party FFI macro crates.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes safer-ffi Effective Today

* Widely starred **`MIT`** Rust FFI framework (`1,060` stars, `no_std`/`alloc`, `edition = "2024"` on `master`) emitting C headers and Node bindings without `MPL-2.0`.

### 2. How Sharbh Outperforms or Uses It

* **Cautious `Interop` reference:** Documents safe-facade FFI tradeoffs without embedding `safer-ffi` inside Sharbh.
* **Stronger isolation:** Replaces in-process FFI facades with memory-sandboxed `WASI 0.3` / `wasmtime` components.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Safe-API undefined behavior under Miri (`#279`, `Bytes::shrink_to`) and `Vec` safety gaps (`#267`).
* `28+`-month gap without a tagged stable release after `v0.1.12` (`2024-08-01`).
* Missing root `SECURITY.md` disclosure policy.

---

## Primary Sources

* [getditto/safer_ffi Repository (MIT)](https://github.com/getditto/safer_ffi)
* [safer-ffi Guide](http://getditto.github.io/safer_ffi)
* [Issue `#279`: Soundness UB under Miri (`Bytes::shrink_to`)](https://github.com/getditto/safer_ffi/issues/279)
* [Issue `#267`: `safer_ffi::Vec` safety report](https://github.com/getditto/safer_ffi/issues/267)

---

## Cross-References

* [diplomat Dossier](../diplomat/README.md)
* [cbindgen Dossier](../cbindgen/README.md)
* [wit-bindgen Dossier](../wit-bindgen/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
