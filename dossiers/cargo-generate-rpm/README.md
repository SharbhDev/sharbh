# cargo-generate-rpm

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [cat-in-136/cargo-generate-rpm](https://github.com/cat-in-136/cargo-generate-rpm)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2024"`) pure-Rust binary `.rpm` packager (`rpm 0.23`, `elf 0.8`, `toml 0.9`, `cargo_toml 0.22`, `clap ~4.6`, `thiserror 2`, `glob 0.3`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-generate-rpm** (`cat-in-136/cargo-generate-rpm`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `cat-in-136/cargo-generate-rpm` | SPDX `MIT` | release `v0.21.1` | stars `127` | pushed `2026-10-17` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo generate-rpm` building binary `.rpm` archives directly from Cargo metadata without `rpmbuild`. |
| **TUI** | None | Non-interactive CLI binary only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `127` stars, `28` forks, and `14` open issues on `cat-in-136/cargo-generate-rpm` (`master` branch, pushed `2026-10-17`).
* **Verified releases:** Latest **`v0.21.1`** (`2026-10-17`), after **`v0.21.0`** (`2026-05-04`), **`v0.20.0`** (`2025-12-06`), **`v0.19.0`** (`2025-09-27`), and **`v0.18.1`** (`2025-08-04`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present.

---

## Core Concepts and Technical Mechanisms

* **Pure-Rust `.rpm` generation:** Builds Fedora/RHEL/openSUSE binary `.rpm` packages natively using `rpm 0.23` (`default-features = false`) without invoking host `rpmbuild`.
* **Four compression payloads:** Enables `payload`, `zstd-compression`, `gzip-compression`, `xz-compression`, and `bzip2-compression` features on `rpm 0.23`.
* **Built-in PGP signing:** Enables `signature-pgp` on `rpm 0.23` for signing emitted RPM headers inside release pipelines.
* **ELF dependency inspection:** Uses `elf 0.8` to inspect compiled Linux binaries and derive shared-library `Requires:` metadata automatically.
* **Declarative Cargo table:** Reads `[package.metadata.generate-rpm]` `assets` entries (`source`, `dest`, `doc`, `mode`) directly from `Cargo.toml`.
* **Modern Rust baseline:** Targets `edition = "2024"` with `toml 0.9`, `cargo_toml 0.22`, `clap ~4.6`, `thiserror 2`, `glob 0.3`, and `color-print 0.3`.
* **Cross-platform packaging:** Because `rpm 0.23` runs in pure Rust, teams can build Linux `.rpm` packages from macOS or Debian CI hosts.
* **Prerelease version snag (`#154`):** Open issue (`2026-08-01`) reports rejecting `-` characters inside version strings (relevant to `-alpha.N` / `-rc.N` tags).
* **Asset edge cases (`#155`, `#146`, `#143`):** Tracks source directories (`#155`), UTF-8 errors on gzipped assets (`#146`), and RPM changelog generation (`#143`).
* **Why Sharbh uses it as Interop:** Sibling to `cargo-deb` for Fedora/RHEL packaging; **`cargo-generate-rpm`** serves strictly as an optional **`Interop`** Linux packager called from `cargo xtask`.

```mermaid
flowchart LR
    Toml["Cargo.toml ([package.metadata.generate-rpm])"] --> Gen["cargo-generate-rpm v0.21.1 (edition 2024)"]
    Bin["ELF Binary (elf 0.8)"] --> Gen
    Gen --> Rpm["rpm 0.23 (zstd/gzip/xz/bzip2 + PGP)"]
    Rpm --> Out["Signed Binary .rpm Package"]
    Sharbh["Sharbh / cargo xtask (Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v0.21.1` (`2026-10-17`, `MIT`):** Latest patch release after `v0.21.0` (`2026-05-04`) and `v0.20.0` (`2025-12-06`).
* **Steady 2025–2026 cadence:** Shipped `v0.18.1` (`2025-08-04`), `v0.19.0` (`2025-09-27`), `v0.20.0` (`2025-12-06`), `v0.21.0` (`2026-05-04`), and `v0.21.1` (`2026-10-17`).
* **Edition 2024 adoption:** Upgraded to `edition = "2024"`, `rpm 0.23`, and `clap ~4.6` with zero copyleft crates.

---

## Application Settings, Keybindings, and Configuration Schema

* **Metadata table:** `[package.metadata.generate-rpm]` declares `assets` (`source`, `dest`, `doc`, `mode`), compression settings, and RPM requirements.
* **Trust scope:** Reads local compiled binaries and static assets; signs packages with supplied PGP keys — keep private signing keys outside untrusted CI jobs.
* **Keybindings:** Non-interactive CLI binary only.

---

## Developer Workflow Analysis

1. **Build release binary:** Compile stripped target binary for `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`.
2. **Declare RPM metadata:** Configure `[package.metadata.generate-rpm]` with explicit `mode` (`0755`/`0644`) and `doc = true` flags.
3. **Generate and verify `.rpm`:** Run `cargo generate-rpm` and validate install/remove inside a clean Fedora/RHEL container.
4. **Watch SemVer prereleases:** Map `-alpha.N` / `-rc.N` tags cleanly to RPM `~` notation to avoid `#154`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `127` stars, `28` forks, and `14` open issues on `cat-in-136/cargo-generate-rpm` (`MIT`).
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Build speed & compression ratio:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02`.
* **Gzipped asset UTF-8 bug (`#146`, open `2025-12-04`):** Fails with `stream did not contain valid UTF-8` when bundling pre-gzipped assets.
* **Prerelease `-` version error (`#154`, open `2026-08-01`):** Rejects `-` characters in SemVer prerelease strings.
* **PGP key handling surface:** `signature-pgp` requires careful secret isolation so signing keys never leak into build logs.

---

## Architectural Trade-offs and Limitations

* **Binary RPM only:** Does not generate SRPMs, `.deb` files, or Windows/macOS installers.
* **Four compression backends:** Linking `zstd`, `gzip`, `xz`, and `bzip2` simultaneously adds compile weight.
* **Missing root `SECURITY.md`:** Relies on GitHub issues and upstream `rpm` crate advisories.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, pure Rust, `edition = "2024"`. | Rejects `-` in versions (`#154`); `.rpm` only. |
| No host `rpmbuild`; PGP signing built in. | UTF-8 bug on gzipped assets (`#146`). |

| Opportunities | Threats |
| :--- | :--- |
| Pairs with `cargo-deb` for full Linux coverage. | Multi-format bundlers (`cargo-packager`). |
| Pure-Rust cross-OS `.rpm` generation. | `rpm` crate pre-1.0 churn (`0.23`). |

* **Strategic takeaway:** Run **`cargo-generate-rpm`** as an optional **`Interop`** Fedora/RHEL packager beside `cargo-deb`, keeping PGP signing keys isolated outside child processes.

---

## Competitive Positioning and TCO

| Dimension | cargo-generate-rpm (`v0.21.1`) | cargo-deb (`v3.8.0`) | cargo-packager (`v0.11.8`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Rust + Node N-API | Pure Rust |
| Primary role | Binary `.rpm` packager | Debian `.deb` packager | Multi-OS bundler | Local-first ADE |
| Published GHSAs | `0` | `0` | `0` | N/A |

* **Operational TCO:** `$0` permissive license; tiny `14`-issue backlog and zero external `rpmbuild` infrastructure needed.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Ships binary `.rpm` packages for Fedora, RHEL, and Rocky Linux directly from Cargo workspaces.
* **Security engineer:** Audits file permissions (`0755`/`0644`), PGP signatures, and ELF shared-library dependencies.
* **SRE / operator:** Installs signed `.rpm` artifacts across enterprise Linux fleets via `dnf` / `rpm`.
* **Developer:** Avoids hand-authoring brittle `.spec` files and `rpmbuild` macros.
* **Switching costs and lock-in:** Low — metadata lives in `[package.metadata.generate-rpm]` with standard `.rpm` outputs.

---

## STRIDE Threat Model

| Category | Risk in cargo-generate-rpm (`v0.21.1`) | Mitigation in Sharbh (`srx` Release) |
| :--- | :--- | :--- |
| **Spoofing** | Unsigned `.rpm` altered on mirror | Sign via isolated `signature-pgp` + checksums |
| **Tampering** | Permissive file `mode` in `assets` | Assert exact `0755`/`0644` modes post-build |
| **Repudiation** | Missing SBOM/build receipt | Pair `.rpm` with `cargo-cyclonedx` SBOM |
| **Information Disclosure** | PGP key passed in CLI env/args | Sign externally outside untrusted CI steps |
| **Denial of Service** | Gzipped asset crash (`#146`) or `-` error (`#154`) | Normalize RPM version strings; test assets |
| **Elevation of Privilege** | Unsafe RPM scriptlets run as root | Keep scripts minimal; unprivileged daemon |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `-` prerelease tag breaks build (`#154`) | Low | High | Release job failure | Prerelease CI test | Translate `-rc.1` to RPM `~rc.1` |
| Gzipped asset triggers UTF-8 error (`#146`) | Low | Medium | Packaging failure | Asset test | Compress post-install or avoid `.gz` |
| Missing shared lib on target distro | Medium | Medium | Runtime launch failure | Clean Fedora test | Verify `elf` `Requires:` entries |
| PGP signing key exposed in CI | Critical | Low | Fake release signature | Secret scan | Keep signing key outside child process |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust CLI and daemon maintainers shipping to Fedora, RHEL, CentOS, and openSUSE. |
| **Positioning & Messaging** | Pure-Rust, zero-`rpmbuild` Cargo helper producing binary RPM packages. |
| **Distribution & Acquisition Channels** | Distributed via crates.io and `cat-in-136/cargo-generate-rpm` (`127` stars, `28` forks). |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); solo/community maintained. |
| **Sales Motion & Adoption Loop** | Natural companion to `cargo-deb` for cross-distro Linux releases. |
| **Ecosystem, Partnerships & Moats** | Pure-Rust `rpm 0.23` + `elf 0.8` stack works from non-RPM build hosts. |
| **Retention, Expansion & Risks** | Focused niche utility; `cargo-packager` competes for all-in-one bundling. |

### Sharbh Counter-GTM Playbook

* **Dual Linux packaging:** Pair `cargo-deb` and `cargo-generate-rpm` behind optional `cargo xtask` release steps.
* **External signing boundary:** Sign produced `.rpm` files outside child packager processes with audited receipts.
* **Normalize SemVer prereleases:** Handle `-alpha.N`/`-beta.N`/`-rc.N` -> RPM `~` mapping cleanly to bypass `#154`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-generate-rpm Effective Today

* Clean **`MIT`** `edition = "2024"` pure-Rust `.rpm` generator (`127` stars, `v0.21.1`, `0` GHSAs) supporting four compression payloads, `elf 0.8` inspection, and PGP signing without `rpmbuild`.

### 2. How Sharbh Outperforms or Uses It

* **Optional RHEL/Fedora `Interop`:** Builds `.rpm` release artifacts from any host OS without coupling Sharbh's runtime to `rpm` crates.
* **Hardened release pipeline:** Adds prerelease version mapping, mode checks, and clean-container install verification.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Rejecting `-` characters inside SemVer prerelease strings (`#154`).
* Crashing on binary gzipped assets with UTF-8 decode errors (`#146`).
* Single-distro `.rpm`-only output scope.

---

## Primary Sources

* [cat-in-136/cargo-generate-rpm Repository (MIT)](https://github.com/cat-in-136/cargo-generate-rpm)
* [cargo-generate-rpm `v0.21.1` Release Notes](https://github.com/cat-in-136/cargo-generate-rpm/releases/tag/v0.21.1)
* [Issue `#154`: Rejects `-` character in version numbers](https://github.com/cat-in-136/cargo-generate-rpm/issues/154)
* [Issue `#146`: UTF-8 error on gzipped assets](https://github.com/cat-in-136/cargo-generate-rpm/issues/146)

---

## Cross-References

* [cargo-deb Dossier](../cargo-deb/README.md)
* [cargo-packager Dossier](../cargo-packager/README.md)
* [cargo-wix Dossier](../cargo-wix/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
