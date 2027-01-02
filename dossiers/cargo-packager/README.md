# cargo-packager

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [crabnebula-dev/cargo-packager](https://github.com/crabnebula-dev/cargo-packager) | [docs.crabnebula.dev/packager](https://docs.crabnebula.dev/packager/)
* **Access & License:** Open-source permissive, dual **`Apache-2.0`** (`LICENSE_APACHE-2.0`) and **`MIT`** (`LICENSE_MIT`), ships `LICENSE.spdx` and `deny.toml`
* **Language / Stack:** **Rust** (`edition = "2021"`, `resolver = "2"`) multi-OS bundler/updater plus optional Node.js N-API bindings (`@crabnebula/packager`, `napi 2.16`, `schemars 1`, `clap 4.5`, `dirs 7.0`, `dunce 1`, `tar 0.4`, `tracing 0.1`, `time 0.3`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-packager** (`crabnebula-dev/cargo-packager`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `crabnebula-dev/cargo-packager` | SPDX `Apache-2.0` | release `cargo-packager-v0.11.8` | stars `532` | pushed `2027-01-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo packager` bundling Linux, macOS, and Windows executables from one manifest. |
| **TUI** | None | Non-interactive CLI, Rust crates, and optional Node.js bindings only. |
| **Desktop GUI** | Partial | Packages desktop apps (`dmg`, `appbundle`, `appimage`, `deb`, `rpm`, `msi`, `nsis`, `wix`); no builder GUI itself. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Documentation hosted at `docs.crabnebula.dev/packager/` only. |
| **Mobile** | None | Desktop/CLI bundler focus only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `532` stars, `57` forks, and `45` open issues on `crabnebula-dev/cargo-packager` (`main` branch, pushed **`2027-01-02`**).
* **Verified releases:** Latest **`cargo-packager-v0.11.8`** and **`@crabnebula/packager-v0.11.8`** (`2025-11-27`), after **`v0.11.7`** (`2025-08-06`) and **`v0.11.6`** (`2025-07-21`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** Ships root **`SECURITY.md`**, `deny.toml`, and `LICENSE.spdx`.

---

## Core Concepts and Technical Mechanisms

* **Eight-format cross-OS bundler:** Produces `deb`, `rpm`, `appimage`, `dmg`, `appbundle`, `msi`, `nsis`, and `wix` installers from a single declarative config.
* **Built-in updater crate (`crates/updater`):** Includes an updater subsystem with dedicated integration tests (`crates/updater/tests/app`).
* **Schema-backed configuration:** Uses `schemars 1` (`url2`, `preserve_order`, `derive`) to emit JSON Schema definitions validating packager configs.
* **Strong governance and hygiene:** Ships root `SECURITY.md`, `deny.toml`, `LICENSE.spdx`, `LICENSE_APACHE-2.0`, `LICENSE_MIT`, and `renovate.json`.
* **Size-optimized release profile:** Declares `[profile.release-size-optimized]` with `codegen-units = 1`, `lto = true`, `incremental = false`, and `opt-level = "s"`.
* **Windows path safety:** Uses `dunce 1` alongside `dirs 7.0` and `tar 0.4` to avoid UNC extended-length path breakage across Windows installers.
* **Optional Node.js N-API layer:** Ships `bindings/*/nodejs` (`napi 2.16`, `pnpm-workspace.yaml`) publishing `@crabnebula/packager` alongside Rust crates.
* **Core Rust crate stack:** Depends on `thiserror 2`, `serde`, `serde_json`, `clap 4.5`, `semver 1`, `base64 0.23`, `tracing 0.1`, and `time 0.3`.
* **NSIS uninstaller bug (`#563`):** Open issue (`2026-12-27`) notes NSIS uninstallers never remove deep-link registry keys because templates use `!if` instead of `${If}`.
* **Why Sharbh uses it as Interop:** Sharbh builds pure-Rust apps with `cargo xtask` packaging; **`cargo-packager`** serves as an optional **`Interop`** multi-OS desktop bundler (evaluated strictly without its Node.js bindings).

```mermaid
flowchart LR
    Cfg["Packager Config (schemars 1)"] --> Cli["cargo-packager v0.11.8 (Apache-2.0 / MIT)"]
    Cli --> Lin["Linux: deb / rpm / appimage"]
    Cli --> Mac["macOS: dmg / appbundle"]
    Cli --> Win["Windows: msi / nsis / wix"]
    Cli -. "Optional" .-> Upd["crates/updater"]
    Sharbh["Sharbh / cargo xtask (Interop)"] --> Cli
```

---

## Release Notes and Feature Evolution

* **`cargo-packager-v0.11.8` (`2025-11-27`, `Apache-2.0` and `MIT`):** Latest tagged release alongside `@crabnebula/packager-v0.11.8`, after `v0.11.7` (`2025-08-06`) and `v0.11.6` (`2025-07-21`).
* **Active `main` commits (`2027-01-02`):** Continues active development across `crates/` and `bindings/` even while tag `v0.11.8` waits for `v0.12`.
* **NSIS deep-link defect (`#563`):** Reported `2026-12-27` on the NSIS uninstaller template.

---

## Application Settings, Keybindings, and Configuration Schema

* **Schema-driven config:** Validated with `schemars 1` JSON Schema covering targets (`deb`, `rpm`, `appimage`, `dmg`, `appbundle`, `msi`, `nsis`, `wix`), icons, deep links, and updater endpoints.
* **Trust scope:** Drives platform-native packaging and signing tools; never place code-signing keys inside untrusted workspace configs.
* **Keybindings:** Non-interactive CLI and library workspace only.

---

## Developer Workflow Analysis

1. **Validate config schema:** Check packager config against `schemars` schema before running CI release jobs.
2. **Exclude Node.js bindings:** Invoke the pure-Rust `cargo-packager` CLI directly without `pnpm` / `@crabnebula/packager`.
3. **Test uninstall paths:** Run clean install, deep-link, and uninstall checks on Windows NSIS (`#563`), macOS `.dmg`, and Linux `.deb`/`.rpm`.
4. **Sign externally:** Verify signatures and checksums on every emitted platform artifact.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `532` stars, `57` forks, and `45` open issues on `crabnebula-dev/cargo-packager`.
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Bundle latency & output size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02` with root **`SECURITY.md`** and `deny.toml`.
* **NSIS registry-key leak (`#563`, open `2026-12-27`):** Uninstaller uses compile-time `!if` instead of runtime `${If}`, leaving stale deep-link URL handlers behind.
* **Mixed Rust + Node.js monorepo:** `package.json`, `pnpm-lock.yaml`, and `napi 2.16` widen repo maintenance surface relative to pure-Rust single-format packagers.
* **Tag gap since `2025-11-27`:** Over `13` months without a tagged release despite commits landing `2027-01-02`.

---

## Architectural Trade-offs and Limitations

* **Single config for 8 formats vs. per-OS edge cases:** Simplifies cross-OS delivery while inheriting subtle template bugs like NSIS `#563`.
* **Included `crates/updater` vs. Sharbh security boundary:** Sharbh owns its own signed update verification rather than adopting third-party updaters blindly.
* **Node.js bindings overhead:** Irrelevant to pure-Rust Sharbh workflows; skip `bindings/*/nodejs`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Dual **`Apache-2.0`**/`MIT`; `SECURITY.md` + `deny.toml`. | NSIS deep-link uninstall bug (`#563`). |
| 8 installer formats; active (`2027-01-02`). | No tagged release since `v0.11.8` (`2025-11`). |

| Opportunities | Threats |
| :--- | :--- |
| Unifies desktop packaging across 3 OSes. | Single-format tools (`cargo-deb`, `rpm`) are leaner. |
| `schemars 1` enables clean CI validation. | Node.js `napi` workspace complicates audits. |

* **Strategic takeaway:** Keep **`cargo-packager`** as an optional **`Interop`** multi-OS bundler candidate for desktop surfaces, auditing NSIS uninstall templates (`#563`) before shipping Windows deep links.

---

## Competitive Positioning and TCO

| Dimension | cargo-packager (`v0.11.8`) | cargo-deb (`v3.8.0`) | cargo-generate-rpm (`v0.21.1`) | cargo-wix (`0.3.9`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`MIT`** | **`MIT`** | **`Apache-2.0`** and **`MIT`** |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | **`Interop`** |
| Implementation lang | Rust + Node N-API | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) |
| Formats covered | 8 (Linux/macOS/Win) | `.deb` only | `.rpm` only | `.msi` only |
| Root `SECURITY.md` | **Yes** | No | No | No |

* **Operational TCO:** `$0` permissive license; one config lowers multi-OS glue cost, offset slightly by template edge cases and tag lag.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Ships `.deb`, `.rpm`, `.appimage`, `.dmg`, `.msi`, and NSIS installers from one manifest.
* **Security engineer:** Audits root `SECURITY.md`, `deny.toml`, signing key handling, and NSIS registry cleanup (`#563`).
* **SRE / operator:** Automates cross-platform desktop release pipelines with schema-validated configs.
* **Developer:** Replaces three separate packaging tools with one unified Rust CLI.
* **Switching costs and lock-in:** Low — emitted artifacts are native OS installer formats; core Rust binaries stay untouched.

---

## STRIDE Threat Model

| Category | Risk in cargo-packager (`v0.11.8`) | Mitigation in Sharbh (`srx` Release) |
| :--- | :--- | :--- |
| **Spoofing** | Stale deep-link handler after uninstall (`#563`) | Test NSIS uninstall registry cleanup on VM |
| **Tampering** | Unsigned installer modified in transit | Sign all 8 formats externally + SHA-256 |
| **Repudiation** | Missing SBOM/build receipt per OS bundle | Attach `cargo-cyclonedx` + signed receipt |
| **Information Disclosure** | Signing secrets exposed to packager env | Keep signing keys outside child processes |
| **Denial of Service** | Broken AppImage/DMG/NSIS template | Smoke-test install/uninstall per OS matrix |
| **Elevation of Privilege** | Admin installer runs unsafe scripts | Prefer per-user install; audit templates |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| NSIS leaves stale deep-link key (`#563`) | Medium | High | Broken URL handler state | Windows uninstall test | Override NSIS template with `${If}` |
| Tag lag delays bugfix release | Low | Medium | Must wait or pin commit | Upstream watcher | Pin audited commit hash if needed |
| Node.js `napi` audit noise | Low | Medium | Extra non-Rust files | Policy filter | Consume pure-Rust CLI binary only |
| Updater endpoint misconfiguration | High | Low | Failed or unsafe updates | Updater policy test | Disable `crates/updater`; use Sharbh core |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust desktop application teams (Tauri ecosystem, CrabNebula customers) shipping across 3 OSes. |
| **Positioning & Messaging** | All-in-one Rust executable packager, bundler, and updater inspired by Tauri's bundler. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, npm (`@crabnebula/packager`), and `crabnebula-dev/cargo-packager` (`532` stars). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); backed by CrabNebula Ltd. |
| **Sales Motion & Adoption Loop** | Bridges Tauri-style bundling into standalone non-Tauri Rust desktop apps. |
| **Ecosystem, Partnerships & Moats** | Strong `SECURITY.md`, `deny.toml`, `schemars`, and CrabNebula Cloud ecosystem ties. |
| **Retention, Expansion & Risks** | Good commercial backing; single-format tools remain simpler for CLI-only apps. |

### Sharbh Counter-GTM Playbook

* **Pure-Rust CLI only:** Consume `cargo-packager` strictly as optional **`Interop`** without pulling `napi` or CrabNebula Cloud updaters.
* **Verify every uninstall:** Gate Windows NSIS builds on registry-cleanup verification to catch `#563`.
* **Independent signed updates:** Keep Sharbh update verification first-party and decoupled from packager vendor services.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-packager Effective Today

* Strong dual-permissive (**`Apache-2.0`** and **`MIT`**) multi-OS Rust bundler (`532` stars, `0` GHSAs, `SECURITY.md`, `deny.toml`) covering 8 installer formats from one schema-validated config.

### 2. How Sharbh Outperforms or Uses It

* **Optional desktop `Interop`:** Consolidates cross-OS installer builds when Sharbh desktop surfaces ship, keeping zero Node.js runtime or vendor updater lock-in.
* **Hardened verification:** Adds uninstall registry audits (`#563`), external code signing, and signed release receipts.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* NSIS template compile-time `!if` bugs leaking Windows deep-link registry keys (`#563`).
* Coupling bundler tooling with Node.js `napi` packages and vendor updater crates.
* Long gaps between tagged releases despite active `main` commits.

---

## Primary Sources

* [crabnebula-dev/cargo-packager Repository (Apache-2.0 / MIT)](https://github.com/crabnebula-dev/cargo-packager)
* [CrabNebula Packager Documentation](https://docs.crabnebula.dev/packager/)
* [`cargo-packager-v0.11.8` Release Notes](https://github.com/crabnebula-dev/cargo-packager/releases/tag/cargo-packager-v0.11.8)
* [Issue `#563`: NSIS uninstaller deep-link registry key leak](https://github.com/crabnebula-dev/cargo-packager/issues/563)

---

## Cross-References

* [cargo-deb Dossier](../cargo-deb/README.md)
* [cargo-generate-rpm Dossier](../cargo-generate-rpm/README.md)
* [cargo-wix Dossier](../cargo-wix/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
