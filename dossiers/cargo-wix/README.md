# cargo-wix

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [volks73/cargo-wix](https://github.com/volks73/cargo-wix) | [volks73.github.io/cargo-wix](https://volks73.github.io/cargo-wix)
* **Access & License:** Open-source permissive, dual **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, MSRV `1.88.0`) Windows `.msi` installer builder wrapping WiX Toolset (`wix` lib + `cargo-wix` CLI, `cargo_metadata 0.23`, `mustache 0.9`, `sxd-document 0.3`, `sxd-xpath 0.4`, `uuid 1`, `clap 4`, `camino 1`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-wix** (`volks73/cargo-wix`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `volks73/cargo-wix` | SPDX `Apache-2.0` | release `0.3.9` | stars `386` | pushed `2026-07-20` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo wix` (`init`, `create`, `sign`, `print`) generating Windows `.msi` installers via WiX Toolset. |
| **TUI** | None | Non-interactive CLI and `wix` library crate only. |
| **Desktop GUI** | None | Builds GUI-capable Windows installers; no builder GUI itself. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Documentation site at `volks73.github.io/cargo-wix` only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `386` stars, `27` forks, and `36` open issues on `volks73/cargo-wix` (`main` branch, pushed `2026-07-20`).
* **Verified releases:** Latest **`0.3.9`** (`2025-03-13`), after **`0.3.8`** (`2023-11-18`), **`0.3.7`** (`2023-09-25`), **`0.3.6`** (`2023-09-07`), and **`0.3.5`** (`2023-09-05`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present; dual license verified in root files and `Cargo.toml`.

---

## Core Concepts and Technical Mechanisms

* **WiX Toolset Cargo wrapper:** Automates Windows Installer (`.msi`) generation from `Cargo.toml` metadata by driving external WiX Toolset binaries.
* **Dual library and binary crate:** Exports `wix` (`[lib]`) alongside the `cargo-wix` CLI binary (`[[bin]]`) plus an internal `xtask` workspace helper.
* **Mustache `.wxs` templating:** Generates customizable WiX XML source files via `mustache 0.9` with stable product/component GUIDs (`uuid 1`, `v4`).
* **XML inspection and XPath:** Uses `sxd-document 0.3` and `sxd-xpath 0.4` to parse and transform WiX object and manifest XML files.
* **Modern Rust baseline:** Targets `edition = "2024"` and `rust-version = "1.88.0"` with `cargo_metadata 0.23` and `itertools 0.14`.
* **Path and encoding helpers:** Relies on `camino 1`, `encoding_rs_io 0.1`, `chrono 0.4`, `rustc-cfg 0.5`, and `clap 4` (`derive`).
* **Heavy regex/legacy deps:** Still retains `lazy_static 1` and `regex 1` alongside modern `edition = "2024"` crates.
* **Dual permissive license:** Ships `LICENSE-APACHE` and `LICENSE-MIT` (with `Cargo.toml` declaring `MIT/Apache-2.0`).
* **Slow release cadence:** Over `21` months since `0.3.9` (`2025-03-13`), with `#299` (empty tag in `wixobj`), `#298` (`BalExtension`), and `#294` (`--profile` docs) still open.
* **Why Sharbh uses it as Interop:** Sharbh uses `cargo-xwin` for Windows compilation; **`cargo-wix`** serves strictly as an optional **`Interop`** Windows `.msi` packager invoked only on Windows build runners.

```mermaid
flowchart LR
    Toml["Cargo.toml + Binaries"] --> Wix["cargo-wix 0.3.9 (mustache + sxd-xpath)"]
    Wix --> Wxs["Generated .wxs XML Manifest"]
    Wxs --> Tool["External WiX Toolset (Windows)"]
    Tool --> Msi["Signed Windows Installer (.msi)"]
    Sharbh["Sharbh / Windows Release Runner (Interop)"] --> Msi
```

---

## Release Notes and Feature Evolution

* **`0.3.9` (`2025-03-13`, `Apache-2.0` and `MIT`):** Latest release (`Beta-3.9`) after `0.3.8` (`2023-11-18`), upgrading Rust edition/dependencies (`pushed_at: 2026-07-20`).
* **Annual-to-biennial pace:** `0.3.5`–`0.3.8` shipped in late `2023`, followed by `0.3.9` in `2025-03`.
* **Open WiX edge cases:** Issues `#299` (`wixobj` empty tag error), `#298` (`BalExtension`), and `#294` (`--profile` documentation) remain open.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration surface:** `[package.metadata.wix]` table inside `Cargo.toml`, generated `wix/main.wxs` template, and CLI flags (`--profile`, `--no-build`, `--install-version`).
* **Trust scope:** Spawns external Windows WiX Toolset binaries and optional code-signing tools; keep Authenticode signing keys isolated in HSM/cloud signers.
* **Keybindings:** Non-interactive CLI and library only.

---

## Developer Workflow Analysis

1. **Scaffold WiX template:** Run `cargo wix init` once to generate `wix/main.wxs` and inspect upgrade/component GUIDs.
2. **Build Windows installer:** Execute `cargo wix` on a Windows runner with WiX Toolset installed.
3. **Sign externally:** Apply Authenticode signatures via isolated signing tooling after verifying the `.msi`.
4. **Verify install/uninstall:** Run silent install, upgrade, and uninstall smoke tests on a clean Windows VM.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `386` stars, `27` forks, and `36` open issues on `volks73/cargo-wix`.
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **MSI build latency & size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02`.
* **Windows/WiX external dependency:** Security posture depends equally on the installed WiX Toolset version on the build host.
* **`wixobj` XML parser failure (`#299`, open `2024-11-09`):** Errors on unknown empty tag names emitted inside WiX object files.
* **Outdated `lazy_static 1` dep:** Minor hygiene lag compared to modern `std::sync::OnceLock`.

---

## Architectural Trade-offs and Limitations

* **Windows-only toolchain coupling:** Cannot build `.msi` archives natively on Linux or macOS without external tooling.
* **Slow release cadence:** `16`-month gap between `0.3.8` and `0.3.9`, and `21`-month gap since `0.3.9`.
* **MSI-only output:** Unlike `cargo-packager`, does not produce NSIS, `.deb`, `.rpm`, or `.dmg` bundles.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Dual **`Apache-2.0`**/`MIT`, `edition = "2024"`. | Requires external WiX Toolset on Windows. |
| Mature `.msi` standard (`386` stars, `0` GHSAs). | Slow release cadence (`0.3.9` in `2025-03`). |

| Opportunities | Threats |
| :--- | :--- |
| Enterprise Windows MSI deployment for `srx`. | `cargo-packager` bundles WiX + NSIS together. |
| Clean `mustache` + `wix` library reuse. | `wixobj` parsing gaps (`#299`). |

* **Strategic takeaway:** Keep **`cargo-wix`** as an optional Windows-only **`Interop`** `.msi` builder, comparing it against `cargo-packager` (`v0.11.8`) when unifying multi-OS installers.

---

## Competitive Positioning and TCO

| Dimension | cargo-wix (`0.3.9`) | cargo-packager (`v0.11.8`) | cargo-deb (`v3.8.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust + Node N-API | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Windows `.msi` packager | Multi-OS bundler | Debian `.deb` packager | Local-first ADE |
| Published GHSAs | `0` | `0` | `0` | N/A |

* **Operational TCO:** `$0` permissive license; Windows runner + WiX Toolset + Authenticode cert account for real delivery cost.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Ships enterprise-friendly Windows `.msi` installers supporting silent GPO deployment.
* **Security engineer:** Keeps Authenticode signing certificates isolated and audits generated `.wxs` custom actions.
* **SRE / operator:** Automates silent install, upgrade, and rollback tests on Windows runners.
* **Developer:** Scaffolds WiX XML cleanly without hand-authoring GUID tables from scratch.
* **Switching costs and lock-in:** Low — generated `.wxs` files are plain WiX XML portable outside `cargo-wix`.

---

## STRIDE Threat Model

| Category | Risk in cargo-wix (`0.3.9`) | Mitigation in Sharbh (`srx` Release) |
| :--- | :--- | :--- |
| **Spoofing** | Unsigned `.msi` triggers SmartScreen warning | Sign with Authenticode outside child CLI |
| **Tampering** | Malicious custom action inside `.wxs` | Review `wix/main.wxs` strictly in PRs |
| **Repudiation** | Missing link between `.msi` and build commit | Emit signed SHA-256 + SBOM receipt |
| **Information Disclosure** | Signing password leaked via CLI args | Use hardware/cloud signer token proxy |
| **Denial of Service** | `wixobj` XML failure (`#299`) halts release | Pin tested WiX Toolset version |
| **Elevation of Privilege** | Per-machine MSI runs elevated actions | Prefer per-user install when viable |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| WiX `wixobj` empty tag error (`#299`) | Medium | Medium | Windows release blocked | Windows CI check | Pin compatible WiX Toolset version |
| Broken upgrade GUID creates duplicate apps | High | Low | Messy user uninstall | Upgrade VM test | Pin persistent `UpgradeCode` GUID |
| Authenticode key exposure | Critical | Low | Forged signed installer | Secret scan | Keep certs in HSM/cloud signer |
| Stale upstream pace misses WiX v5+ | Low | High | Manual `.wxs` edits | Release tracker | Evaluate `cargo-packager` / direct WiX |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust desktop/CLI maintainers distributing Windows `.msi` installers to enterprise IT. |
| **Positioning & Messaging** | Cargo subcommand generating Windows Installer (`.msi`) packages via the WiX Toolset. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `volks73/cargo-wix` (`386` stars), and docs site. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community maintained. |
| **Sales Motion & Adoption Loop** | Adopted when Rust teams need GPO-friendly `.msi` output beyond plain `.zip` archives. |
| **Ecosystem, Partnerships & Moats** | Stable `wix` template model (`0.3.9`); single-OS focus narrows reach. |
| **Retention, Expansion & Risks** | Solid `.msi` incumbent; `cargo-packager` and Tauri bundlers draw cross-OS teams. |

### Sharbh Counter-GTM Playbook

* **Optional Windows runner `Interop`:** Invoke `cargo-wix` only on isolated Windows release builders with external Authenticode signing.
* **Per-user minimal privilege:** Prefer non-admin user-scope installs unless enterprise policy explicitly requires per-machine deployment.
* **Compare with `cargo-packager`:** Revisit unified bundling once Sharbh desktop releases expand across Windows, macOS, and Linux.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-wix Effective Today

* Proven dual-permissive (**`Apache-2.0`** and **`MIT`**) `edition = "2024"` Rust wrapper (`386` stars, `0.3.9`, `0` GHSAs) generating `.msi` installers with customizable Mustache `.wxs` templates.

### 2. How Sharbh Outperforms or Uses It

* **Optional Windows `Interop`:** Produces enterprise `.msi` artifacts cleanly with zero Sharbh runtime dependency.
* **Externalized signing:** Keeps Authenticode credentials strictly outside child packaging processes.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* External Windows-only WiX Toolset binary coupling.
* Slow multi-year release gaps (`0.3.8` -> `0.3.9`).
* `wixobj` XML parsing errors (`#299`) and legacy `lazy_static 1` usage.

---

## Primary Sources

* [volks73/cargo-wix Repository (Apache-2.0 / MIT)](https://github.com/volks73/cargo-wix)
* [cargo-wix Documentation](https://volks73.github.io/cargo-wix)
* [cargo-wix `0.3.9` Release Notes](https://github.com/volks73/cargo-wix/releases/tag/0.3.9)
* [Issue `#299`: Unknown empty tag name in `wixobj`](https://github.com/volks73/cargo-wix/issues/299)

---

## Cross-References

* [cargo-packager Dossier](../cargo-packager/README.md)
* [cargo-deb Dossier](../cargo-deb/README.md)
* [cargo-generate-rpm Dossier](../cargo-generate-rpm/README.md)
* [cargo-xwin Dossier](../cargo-xwin/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
