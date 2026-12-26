# OWASP Coraza WAF

* **Category:** Section 16B. CNCF, Kubernetes & Open-Source Cloud-Native Infrastructure Continuum
* **Source / Distribution:** [corazawaf/coraza](https://github.com/corazawaf/coraza) *(`www.coraza.io`; formerly `jptosso/coraza-waf`)*
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified)
* **Language / Stack:** **Go** ModSecurity-compatible Web Application Firewall library (`waf.go`, `config.go`, `coraza.conf-recommended`, `collection/`, `debuglog/`, `http/`, `internal/`, `types/`, `experimental/`, `testing/`, `examples/`, `docs/`, `.oss-scanner/`, `THREAT_MODEL.md`, `SECURITY.md`, `RATIONALE.md`, `CHANGELOG.md`, `AGENTS.md`, `CLAUDE.md`, `magefile.go`, `magefile_adr.go`, `sonar-project.properties`, `go.work`, `go.mod`, `go.sum`, `LICENSE`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Coraza** (`corazawaf/coraza`, alias `jptosso/coraza-waf`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `corazawaf/coraza` | SPDX `Apache-2.0` | release `v3.9.0` | stars `4,146` | pushed `2026-12-25` | verified `2026-12-26` (`github-graphql`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Library-first Go engine paired with Mage build targets (`magefile.go`), `examples/`, and external Envoy/Caddy/Traefik connectors. |
| **TUI** | None | Embeddable Go WAF library and proxy middleware only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | Partial | Ships `AGENTS.md` and `CLAUDE.md` contributor metadata. |
| **Web** | None | Documentation hosted at `www.coraza.io`; inspects HTTP traffic inline. |
| **Mobile** | None | Edge/server HTTP security library only. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `4,146` stars, `414` forks, and `69` open issues on `corazawaf/coraza` (`main` branch).
* **Verified redirect alias:** `jptosso/coraza-waf` redirects to `corazawaf/coraza`.
* **Verified release cadence:** `v3.9.0` (`2026-12-21`), `v3.8.2` (`2026-12-16`), `v3.8.1` (`2026-10-02`), and `v3.8.0` (`2026-09-30`), pushed `2026-12-25`.
* **Exemplary security & ADR files:** Root tracks `THREAT_MODEL.md`, `SECURITY.md`, `RATIONALE.md`, `.oss-scanner/`, `sonar-project.properties`, and `magefile_adr.go`.

---

## Core Concepts and Technical Mechanisms

* **Pure-Go WAF engine (`waf.go`, `config.go`, `internal/`):** Replaces legacy C `libmodsecurity` dependencies with memory-safe Go request/response inspection.
* **OWASP CRS & SecLang compatibility (`coraza.conf-recommended`, `recommended_config_test.go`):** Evaluates OWASP Core Rule Set signatures declaratively inside modern proxies.
* **HTTP middleware layer (`http/`):** Integrates cleanly into Go reverse proxies, ingress controllers, and custom API gateways.
* **Typed rule interfaces (`types/`, `collection/`):** Separates variable collections, transactions, and match outcomes deterministically.
* **Structured debug logging (`debuglog/`):** Controls rule-trace verbosity while helping operators diagnose false positives safely.
* **Published threat model & rationale (`THREAT_MODEL.md`, `SECURITY.md`, `RATIONALE.md`):** Records design trade-offs and parser/DoS risk boundaries transparently.
* **Bounded body-limit verification (`waf_ctl_body_limit_test.go`, `waf_cleanup_test.go`, `waf_test.go`):** Tests memory cleanup and request-body limits explicitly against exhaustion attacks.
* **Continuous scanning (`.oss-scanner/`, `sonar-project.properties`, `renovate.json`):** Monitors vulnerabilities, code quality, and Go dependency bumps continuously.
* **Cross-proxy experimental hooks (`experimental/`):** Explores emerging WASM/proxy-wasm deployment paths for Envoy and Istio.
* **Mage & workspace automation (`magefile.go`, `magefile_adr.go`, `go.work`):** Standardizes ADRs, conformance tests, and multi-module workflows.
* **Why Sharbh uses it as Interop:** Sharbh enforces local policy inside pure-Rust `srx-policy`, and treats **`Apache-2.0`** `Coraza` strictly as an optional external edge-proxy WAF target (`ADR-0008`).

```mermaid
flowchart LR
    Client["External HTTP Client"] --> Proxy["Edge Proxy (Envoy / Caddy / Traefik)"]
    Proxy --> WAF["Coraza WAF (v3.9.0, Apache-2.0)"]
    CRS["OWASP CRS + coraza.conf-recommended"] --> WAF
    WAF --> App["Upstream API / Service"]
    Sharbh["Sharbh / srx-verify (Rule Audit)"] --> CRS
```

---

## Release Notes and Feature Evolution

* **`v3.9.0` (`2026-12-21`, pushed `2026-12-25`, `4,146` stars, `Apache-2.0`):** Latest minor release closely following `v3.8.2` (`2026-12-16`), `v3.8.1` (`2026-10-02`), and `v3.8.0` (`2026-09-30`).
* **Strong quality & security posture (`69` open issues):** Dedicated `THREAT_MODEL.md`, `SECURITY.md`, `RATIONALE.md`, and `.oss-scanner/`.
* **Active community momentum:** `4,146` stars and `414` forks under OWASP umbrella governance.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `coraza.conf-recommended`, OWASP CRS rule files, Go `config.go` builders, and host proxy configs (Caddy/Envoy/Traefik).
* **Security scope:** Enforce strict request-body size limits (`SecRequestBodyLimit`), start in detection-only mode before blocking to catch false positives, audit rule exclusions in Git, and scrub sensitive headers/bodies from debug logs.
* **Keybindings:** None; embeddable HTTP WAF engine.

---

## Developer Workflow Analysis

1. **Baseline recommended config:** Start from `coraza.conf-recommended` with strict body and argument limits.
2. **Test rules in detection mode:** Replay realistic API payloads via `testing/` to identify false positives before flipping blocking on.
3. **Audit rule exclusions:** Track every CRS rule bypass explicitly inside Git PR review.
4. **Verify edge logs:** Redact PII/tokens from `debuglog/` output and record rule digests inside `srx-verify`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `4,146` stars, `414` forks, and `69` open issues on `corazawaf/coraza` (`Apache-2.0`).
* **Per-request latency & memory overhead:** `Unmeasured` inside the Sharbh benchmark harness.
* **Wasm connector overhead:** `Unmeasured` by Sharbh.

---

## Security Posture, CVEs, and User Pain Points

* **Advisory verification note:** GitHub REST `security-advisories` returned HTTP 403 secondary rate limits on `2026-12-26`; inspect GitHub Security Advisories, `THREAT_MODEL.md`, `SECURITY.md`, and NVD for current CVEs (no CVEs invented).
* **Parser differential bypass risk:** Subtle HTTP/multipart/encoding differences between the front proxy and backend server can let attackers evade WAF rules.
* **Regex / body exhaustion (DoS):** Oversized bodies or expensive custom SecLang rules risk CPU/memory spikes (`waf_ctl_body_limit_test.go` tracks limits).
* **Debug log secret leakage:** Enabling verbose `debuglog/` traces in production risks dumping cookies, Authorization headers, or request payloads into disk logs.

---

## Architectural Trade-offs and Limitations

* **Memory-safe Go WAF vs. legacy C `ModSecurity`:** Eliminates C buffer-overflow risks and simplifies Go/Wasm embedding, though Go GC adds tail latency under extreme throughput.
* **Rule-based CRS defense vs. application fixes:** Adds strong defense-in-depth at the edge, yet never replaces parameterized queries or proper app-layer authz.
* **External `Interop` vs. embedded Rust:** Sharbh avoids linking Go WAF libraries into pure-Rust `srxd` (`ADR-0008`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| OWASP **`Apache-2.0`** Go WAF (`4,146` stars, `THREAT_MODEL.md`). | SecLang tuning causes false positives on complex APIs. |
| Replaces C `libmodsecurity`; `.oss-scanner/`, `RATIONALE.md`. | Parser differentials and verbose `debuglog/` need care. |

| Opportunities | Threats |
| :--- | :--- |
| Natural edge WAF across Caddy, Envoy, and Traefik fleets. | Cloud CDN/WAF suites bundle managed rules effortlessly. |
| Pure-Go + Wasm hooks simplify self-hosted zero-trust ingress. | High-throughput edges may favor native C/Rust parsers. |

* **Strategic takeaway:** Keep **`Apache-2.0`** `Coraza` as a strong optional edge-WAF **`Interop`** target while auditing CRS exclusions and body limits (`ADR-0008`).

---

## Competitive Positioning and TCO

| Dimension | Coraza (`v3.9.0`) | CrowdSec (`v1.8.3`) | Kubeshark (`v53.6.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`MIT`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (WAF library) | Go (IDS/IPS + WAF) | Go (eBPF + MCP) | Pure Rust (`srx-policy`) |
| Primary focus | OWASP CRS HTTP WAF | Collaborative IPS/bot | L4/L7 traffic view | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** OSS cost; teams invest modest tuning time for OWASP CRS false positives.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wants memory-safe OWASP CRS protection embedded directly inside Envoy, Caddy, or Traefik ingress.
* **SRE / operator:** Wants bounded request-body limits, clear `THREAT_MODEL.md` guarantees, and clean false-positive debugging.
* **Developer:** Wants local test parity with production WAF rules so API changes do not trigger surprise `403` blocks.
* **Switching costs and lock-in:** Low — standard ModSecurity SecLang and OWASP CRS rules move cleanly across WAF engines.

---

## STRIDE Threat Model

| Category | Risk in Coraza (`v3.9.0`) | Mitigation in Sharbh (`srx` / `ADR-0008`) |
| :--- | :--- | :--- |
| **Spoofing** | Forged `X-Forwarded-For` masks attacker IP | Trust forwarding headers only from verified proxies |
| **Tampering** | Broad CRS exclusion disables protection | Require Git PR review for rule bypasses |
| **Repudiation** | Blocked request lacks correlation ID | Log request IDs without raw secret headers |
| **Information Disclosure** | `debuglog/` captures bearer tokens or PII | Disable verbose debug logs in prod; redact output |
| **Denial of Service** | Unbounded body or regex stalls edge CPU | Enforce `SecRequestBodyLimit` and rule timeouts |
| **Elevation of Privilege** | WAF bypass exposes backend admin route | Keep authz/input validation strict inside backend |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| False positive blocks valid API | High | High | User request `403`s | `403` spike alert | Add scoped rule exclusion in Git and redeploy |
| Parser differential bypasses CRS | High | Low | Exploit reaches app | Security test / audit | Align proxy/app normalization and patch app |
| Verbose `debuglog/` leaks secrets | High | Medium | Token/PII exposure | Log scan (`srx-verify`) | Disable debug level and rotate exposed tokens |
| Oversized request exhausts proxy RAM | High | Low | Proxy OOM/restart | Memory/latency alert | Enforce strict body limit and streaming cap |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Security, platform, and self-hosted ingress teams replacing C `ModSecurity` with memory-safe Go WAFs. |
| **Positioning & Messaging** | Markets "OWASP Coraza WAF is a golang modsecurity compatible web application firewall library" (`www.coraza.io`). |
| **Distribution & Acquisition Channels** | Distributed via `corazawaf/coraza` (`4,146` stars), Go modules, and Envoy/Caddy/Traefik plugins. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); no proprietary paywall inside the repository. |
| **Sales Motion & Adoption Loop** | Drop-in `SecLang` and OWASP CRS parity drives painless migration off legacy `ModSecurity`. |
| **Ecosystem, Partnerships & Moats** | OWASP governance, `THREAT_MODEL.md`, `414` forks, and wide proxy connector ecosystem. |
| **Retention, Expansion & Risks** | Managed CDN WAFs compete heavily for teams willing to pay for zero rule tuning. |

### Sharbh Counter-GTM Playbook

* **App-layer policy first:** Enforce fail-closed capability checks directly inside pure-Rust `srx-policy`.
* **Edge defense-in-depth:** Pair optional **`Apache-2.0`** `Coraza` **`Interop`** strictly at external HTTP boundaries (`ADR-0008`).
* **Zero secret logging:** Audit `debuglog/` configurations and exclude sensitive headers from traces.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Coraza Effective Today

* Delivers an exemplary **`Apache-2.0`** OWASP Go WAF (`4,146` stars, `69` issues) with `THREAT_MODEL.md`, `SECURITY.md`, `RATIONALE.md`, and `.oss-scanner/`.

### 2. How Sharbh Outperforms or Uses It

* **Scoped external `Interop`:** Keeps `srxd` pure Rust while recommending `Coraza` for edge HTTP gateways (`ADR-0008`).
* **Rule-change governance:** Audits CRS exclusions and request-body limits cleanly through `srx-verify`.
* **Defense-in-depth posture:** Combines edge WAF checks with strict local `srx-policy` and `srx-sandbox` boundaries.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Treating WAF signatures as a substitute for safe input parsing and authz.
* Leaving verbose `debuglog/` traces active where credentials traverse headers.
* Allowing unreviewed global rule exclusions to persist silently.

---

## Primary Sources

* [corazawaf/coraza Repository (Apache-2.0)](https://github.com/corazawaf/coraza)
* [Coraza Official Site](https://www.coraza.io)
* [Coraza `v3.9.0` Release Notes](https://github.com/corazawaf/coraza/releases/tag/v3.9.0)
* [Coraza `THREAT_MODEL.md`](https://github.com/corazawaf/coraza/blob/main/THREAT_MODEL.md)
* [Coraza `LICENSE` (Apache-2.0)](https://github.com/corazawaf/coraza/blob/main/LICENSE)

---

## Cross-References

* [CrowdSec Dossier](../crowdsec/README.md)
* [Kubeshark Dossier](../kubeshark/README.md)
* [Pinniped Dossier](../pinniped/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 16B)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
