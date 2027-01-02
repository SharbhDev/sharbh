# wkg

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [bytecodealliance/wasm-pkg-tools](https://github.com/bytecodealliance/wasm-pkg-tools)
* **Access & License:** Open-source permissive, **`Apache-2.0 WITH LLVM-exception`** verified in `Cargo.toml` (GitHub API reports `Apache-2.0`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `resolver = "3"`) WebAssembly package manager CLI (`wkg`) and crates (`wasm-pkg-client`, `wasm-pkg-common`, `wasm-pkg-core`, `oci-client 0.17`, `oci-wasm 0.6`, `docker_credential 1.4.0`, `secrecy 0.10`, `reqwest 0.13.5`, `petgraph 0.8.3`, `rcgen 0.14.10`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **wkg** (`bytecodealliance/wasm-pkg-tools`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `bytecodealliance/wasm-pkg-tools` | SPDX `Apache-2.0` | release `v0.16.4` | stars `164` | pushed `2026-12-29` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `wkg` CLI for fetching, publishing, and managing WebAssembly packages over OCI and HTTP registries. |
| **TUI** | None | Non-interactive CLI and Rust libraries (`wasm-pkg-*`) only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Markdown documentation under `docs/` inside repository only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `164` stars, `48` forks, and `49` open issues on `bytecodealliance/wasm-pkg-tools` (`main` branch, pushed `2026-12-29`).
* **Verified releases:** Latest **`v0.16.4`** (`2026-12-28`), after **`v0.16.3`** (`2026-11-26`), **`v0.16.2`** (`2026-11-14`), **`v0.16.1`** (`2026-08-19`), and **`v0.16.0`** (`2026-07-27`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** Ships root **`SECURITY.md`**, `CONTRIBUTING.md`, and `ORG_CODE_OF_CONDUCT.md`.

---

## Core Concepts and Technical Mechanisms

* **Bytecode Alliance Wasm package CLI (`wkg`):** Publishes, pulls, and resolves WebAssembly Component Model and WIT packages across OCI and Warg-like registries.
* **Three-crate library architecture:** Splits `wasm-pkg-client`, `wasm-pkg-common`, and `wasm-pkg-core` under `crates/` alongside the `wkg` binary (`#259` tracks exposing `wkg` as a library).
* **Latest Rust workspace baseline:** Declares `edition = "2024"` and `resolver = "3"` with `version = "0.16.4"` and **`Apache-2.0 WITH LLVM-exception`**.
* **OCI transport integration:** Uses `oci-wasm 0.6` (`default-features = false, features = ["rustls-tls"]`), `reqwest 0.13.5`, and `http 1.5.0`.
* **CRITICAL transitive `oci-client = "0.17"` pin:** Workspace pins `oci-client = "0.17"`, which predates **`rust-oci-client` 2026 credential-leak advisories `GHSA-64r3-4m74-j6r5` (high) and `GHSA-wxwj-qhpm-8xw3` (medium)** fixed in `0.18`–`0.20`!
* **Credential helper support:** Integrates `docker_credential 1.4.0` and `secrecy 0.10` to load registry tokens and reduce accidental log printing.
* **Graph and crypto dependencies:** Uses `petgraph 0.8.3`, `rcgen 0.14.10`, `base16ct 1.0`, `digest-io 0.1`, `semver 1.0.28`, and `indexmap 2.14`.
* **Referrer attestation gap (`#271`):** Open issue (`2026-12-24`) requests attaching OCI referrer artifacts (attestations, SBOMs, signatures) to published packages.
* **Upload and annotation backlog:** Tracks `#270` (`org.opencontainers.image.revision` custom annotations) and `#265` (intentional chunked OCI uploads).
* **Why Sharbh uses it as Interop:** Sharbh uses `rust-oci-client >= v0.20.0` (`Foundation`) directly for hardened OCI transport; **`wkg`** serves strictly as an optional **`Interop`** Wasm package CLI until it bumps past `oci-client 0.17`.

```mermaid
flowchart LR
    Cli["wkg CLI v0.16.4 (edition 2024, resolver 3)"] --> Core["wasm-pkg-core + wasm-pkg-client"]
    Core --> OciW["oci-wasm 0.6"]
    OciW --> Pin["oci-client 0.17 (PRE-FIX PIN!)"]
    Pin --> Reg["OCI Registry (Wasm / WIT Packages)"]
    Sharbh["Sharbh / rust-oci-client >= v0.20.0 (Interop)"] -. "Upgrades past 0.17" .-> Pin
```

---

## Release Notes and Feature Evolution

* **`v0.16.4` (`2026-12-28`, `Apache-2.0 WITH LLVM-exception`):** Latest patch release after `v0.16.3` (`2026-11-26`), `v0.16.2` (`2026-11-14`), `v0.16.1` (`2026-08-19`), and `v0.16.0` (`2026-07-27`).
* **Monthly 2026 cadence:** Five releases shipped between July and December `2026` on `edition = "2024"` / `resolver = "3"`.
* **Pending security bump:** Needs `oci-client` bumped from `0.17` to `>= 0.20.0` to inherit fixes for both `2026` credential-leak GHSAs.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration surface:** `wkg.toml` / CLI flags (`clap 4.6`) configuring registry mappings, namespaces, and `docker_credential` lookup.
* **Trust scope:** Connects to remote OCI registries using stored credentials; **do not pass sensitive registry passwords to `wkg v0.16.4` against untrusted registries** because of transitive `oci-client 0.17`.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Resolve local WIT/Wasm deps:** Run `wkg` strictly against trusted, allowlisted registries or local caches.
2. **Avoid untrusted token redirects:** Block plain-HTTP endpoints and untrusted registries until `wkg` bumps `oci-client >= 0.20.0`.
3. **Verify signatures externally:** Because `#271` (referrer attestations/SBOMs) remains open, verify downloaded `.wasm` digests with `sigstore-rs`.
4. **Track library refactor (`#259`):** Monitor upstream if Sharbh ever evaluates embedding `wasm-pkg-client`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `164` stars, `48` forks, and `49` open issues on `bytecodealliance/wasm-pkg-tools`.
* **Advisory history:** `0` direct GHSAs, **but inherits `2` transitive `rust-oci-client` 2026 GHSAs** via `oci-client = "0.17"` pin.
* **Publish/pull latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **CRITICAL transitive `oci-client 0.17` exposure:** Pins pre-patch `oci-client = "0.17"`, inheriting **`GHSA-64r3-4m74-j6r5`** (high, blob upload `Location` credential forwarding) and **`GHSA-wxwj-qhpm-8xw3`** (medium, plain-HTTP token-server password leak) fixed in `0.18`–`0.20`.
* **No built-in referrer attestations (`#271`, open `2026-12-24`):** Cannot yet attach SBOMs, signatures, or provenance referrers natively on publish.
* **Root `SECURITY.md` present:** Good Bytecode Alliance governance and disclosure routing.
* **Chunked upload gap (`#265`):** Large Wasm packages lack intentional chunked OCI upload support.

---

## Architectural Trade-offs and Limitations

* **Modern Rust baseline vs. lagging transitive pin:** Adopts `edition = "2024"` and `resolver = "3"` while leaving security-critical `oci-client` pinned at `0.17`.
* **No native attestation publishing (`#271`):** Forces external `cosign` / `oras` / `sigstore-rs` steps for supply-chain provenance.
* **CLI-first crate layout (`#259`):** Still refactoring `wkg` internals for clean library reuse.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0 WITH LLVM-exception`**, `resolver = "3"`. | **Pins vulnerable `oci-client = "0.17"`!** |
| Bytecode Alliance org; root `SECURITY.md`. | No referrer attestations (`#271`) yet. |

| Opportunities | Threats |
| :--- | :--- |
| Canonical WIT/Wasm OCI package manager. | Credential leak via untrusted registry redirect. |
| `#271` + `#259` add attestations and lib API. | Pre-1.0 churn (`v0.16.x`); `0` direct GHSAs masks dep risk. |

* **Strategic takeaway:** Keep **`wkg`** strictly as an isolated **`Interop`** CLI against trusted HTTPS registries; use Sharbh's wrapped **`rust-oci-client >= v0.20.0`** (`Foundation`) for hardened OCI pulls.

---

## Competitive Positioning and TCO

| Dimension | wkg (`v0.16.4`) | rust-oci-client (`v0.20.0`) | wac (`v0.12.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0 WITH LLVM-exception`** | **`Apache-2.0`** | **`Apache-2.0 WITH LLVM-exception`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Foundation`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Wasm/WIT pkg manager | Hardened OCI client | Wasm composer | Local-first ADE |
| `oci-client` pin | **`0.17` (pre-fix!)** | **`v0.20.0` (patched)** | N/A | Hardened `>= v0.20.0` |

* **Operational TCO:** `$0` permissive license, **plus** immediate transitive dependency risk requiring strict registry allowlisting until `oci-client >= 0.20.0` lands.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Publishes and fetches versioned WIT and Wasm Component Model packages over OCI registries.
* **Security engineer:** Catches transitive `oci-client = "0.17"` pins missed by zero-direct-GHSA scans.
* **SRE / operator:** Restricts `wkg` egress strictly to trusted HTTPS registries until patched.
* **Developer:** Imports reusable WIT interfaces without manually copying `.wit` files between repositories.
* **Switching costs and lock-in:** Low — packages conform to open OCI image/artifact specifications readable by `rust-oci-client` and `oras`.

---

## STRIDE Threat Model

| Category | Risk in wkg (`v0.16.4`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Plain-HTTP token server (`oci-client 0.17`) | Allowlist HTTPS registries; block HTTP |
| **Tampering** | Missing referrer signatures (`#271`) | Verify digests externally via `sigstore-rs` |
| **Repudiation** | Missing `org.opencontainers.image.revision` (`#270`) | Record build digest inside release receipts |
| **Information Disclosure** | `Location` header leaks token (`GHSA-64r3-4m74-j6r5`) | Keep creds outside child CLI; wait for `0.20` |
| **Denial of Service** | Unchunked large uploads fail (`#265`) | Use bounded local/OCI artifact sizes |
| **Elevation of Privilege** | Poisoned WIT/Wasm dependency pulled | Pin SHA-256 hashes + sandbox in `wasmtime` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Transitive `oci-client 0.17` token leak | Critical | Medium | Registry credential theft | `cargo audit` / manifest audit | Restrict to trusted HTTPS; bump to `0.20` |
| Missing attestation allows poisoned Wasm | High | Low | Malicious plugin loaded | Digest + `sigstore-rs` gate | Reject unsigned `.wasm` artifacts |
| Large Wasm upload stalls (`#265`) | Low | Medium | Publish failure | CI timeout | Use `rust-oci-client` / `oras` |
| `wkg` API refactor breaks embedders (`#259`) | Low | High | Build error | CI check | Invoke CLI as `Interop` instead of linking |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Bytecode Alliance / WASI Component Model authors publishing reusable WIT/Wasm packages. |
| **Positioning & Messaging** | Official Rust CLI and client crates for managing WebAssembly packages on OCI registries. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `bytecodealliance/wasm-pkg-tools` (`164` stars), and docs. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0 WITH LLVM-exception`** OSS (`$0`); Bytecode Alliance backed. |
| **Sales Motion & Adoption Loop** | Pairs directly with `wit-bindgen`, `wac`, and `wasmtime` across WASI workflows. |
| **Ecosystem, Partnerships & Moats** | Standards alignment with OCI Wasm (`oci-wasm 0.6`) and Bytecode Alliance governance. |
| **Retention, Expansion & Risks** | Growing WASI standard; lagging `oci-client = "0.17"` pin needs urgent security update. |

### Sharbh Counter-GTM Playbook

* **Expose transitive pins:** Highlight that zero direct GHSAs on `wkg` hides **`oci-client = "0.17"`** exposure to two 2026 credential-leak advisories.
* **Prefer `rust-oci-client >= v0.20.0`:** Run Sharbh's own wrapped `Foundation` client for authenticated OCI transfers.
* **Require external signatures:** Verify every Wasm package with `sigstore-rs` until `#271` ships native referrer attestations.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes wkg Effective Today

* Clean Bytecode Alliance **`Apache-2.0 WITH LLVM-exception`** `edition = "2024"` / `resolver = "3"` CLI (`164` stars, `v0.16.4`, root `SECURITY.md`) bringing package management to WIT and Wasm components.

### 2. How Sharbh Outperforms or Uses It

* **Optional Wasm `Interop`:** Fetches public WIT packages strictly over allowlisted HTTPS registries without embedding `oci-client 0.17`.
* **Patched OCI core:** Sharbh's own registry layer wraps **`rust-oci-client >= v0.20.0`** (`Foundation`) with redirect and HTTP-token-server protections active.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Pinning pre-patch **`oci-client = "0.17"`** vulnerable to `GHSA-64r3-4m74-j6r5` and `GHSA-wxwj-qhpm-8xw3`.
* Missing native OCI referrer attestation/SBOM publishing (`#271`).
* Missing chunked upload support (`#265`) and custom OCI revision annotations (`#270`).

---

## Primary Sources

* [bytecodealliance/wasm-pkg-tools Repository (Apache-2.0 WITH LLVM-exception)](https://github.com/bytecodealliance/wasm-pkg-tools)
* [wkg `v0.16.4` Release Notes](https://github.com/bytecodealliance/wasm-pkg-tools/releases/tag/v0.16.4)
* [Root `Cargo.toml` (`oci-client = "0.17"` pin)](https://github.com/bytecodealliance/wasm-pkg-tools/blob/main/Cargo.toml)
* [Issue `#271`: Referrer artifacts (attestations, SBOMs, signatures)](https://github.com/bytecodealliance/wasm-pkg-tools/issues/271)

---

## Cross-References

* [rust-oci-client Dossier](../rust-oci-client/README.md)
* [wac Dossier](../wac/README.md)
* [wit-bindgen Dossier](../wit-bindgen/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
