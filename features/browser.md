# Feature Spec: Browser Takeover, Media, and Design Mode

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Active Specification
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Features Index](./README.md) | [Feature Freeze](./freeze.md) | [design/browser.md](../design/browser.md) | [design/html.md](../design/html.md) | [specs/surfaces.md](../specs/surfaces.md) | [specs/proto.md](../specs/proto.md) | [ADR-0037](../adr/0037-browser.md) | [ADR-0057](../adr/0057-html.md)

This document summarizes out-of-process webviews, pure-Rust media previews, design overlays, and split-tier browser takeover.

## Scope and Canonical Sources

<!-- srx:sync:start:feature_spec_browser -->
| Capability | Maturity | Target | Primary Crates |
| :--- | :--- | :--- | :--- |
| Out-of-Process Browser, Media, and Design Mode | In Source (v0.0.1) | `v0.1.0` | `srx-webview`, `srx-design`, `srxd`, `srx-policy`, `srx-proto` |
<!-- srx:sync:end:feature_spec_browser -->

* **Out-of-process webviews and media (`v0.1.0`):** Pure-Rust `hayro` PDF and `resvg` SVG previews, fail-closed `.svgz` reject, viewport RPCs, and password vault boundaries ([design/browser.md](../design/browser.md)).
* **Design Mode (`v0.1.0`–`v0.2.0`):** `A`/`G`/`D` overlays and workspace-confined source-map lookup in `srx-design`.
* **Split-tier takeover (`v0.4.0`):** `Static` default, opt-in `Tier A` Chromium CDP allowlist, and `Tier B` `Mandrh` viewport streaming with persistent nonce custody ([ADR-0037](../adr/0037-browser.md)).
* **First-party `Html` class (accepted, [ADR-0057](../adr/0057-html.md)):** Allowlisted origins can use a license-clean HTML engine inside `srx-webview`. The CSS-only slice parses HTML, lays out boxes, and emits extracts plus PNG screenshots. Fetch uses pinned IPs and `PreviewProxy`. Sessions cap at `2` with `120 s` idle reap. `srxd` routes Html-allowlisted origins to the Html viewport path. JavaScript stays off. Optional Kitesurf `Interop` stays loopback-only.
* **Primary crates:** `srx-webview`, `srx-design`, `srxd`, `srx-policy`, `srx-proto`, `srx-ui`, `srx-web`, `srx-mobile`, and `srx`.
* **Detailed contracts:** Read [design/browser.md](../design/browser.md) and rows `FF-095`–`FF-098`, `FF-255`–`FF-257`, and `FF-266` in [freeze.md](./freeze.md).

## Research Evidence Base

| Paper | Relation | Domain | Feature Grounding |
| :--- | :--- | :--- | :--- |
| [`2503.17332v4`](https://arxiv.org/abs/2503.17332v4) | `threat` | [security](../research/security.md) | `CVE-Bench` confirms web exploitation risks that motivate split-tier browser isolation. |
| [`2605.18991`](https://arxiv.org/abs/2605.18991) | `adopt` | [security](../research/security.md) | Out-of-process confinement separates renderer faults from desktop chrome and credentials. |
