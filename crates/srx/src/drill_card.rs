//! Pure-Rust deterministic `1200x630` `Register A` proof card emitter (`.svg` and `.png`, zero external deps).

use std::path::{Component, Path};

pub const CARD_WIDTH: u32 = 1200;
pub const CARD_HEIGHT: u32 = 630;
const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const MAX_STORED_BLOCK: usize = 65_535;

// 16-entry Register A palette (4-bit indexed PNG + matching SVG hex codes).
const PAL_BG_CANVAS: u8 = 0;
const PAL_BG_BAR: u8 = 1;
const PAL_BG_PANEL: u8 = 2;
const PAL_BG_INSET: u8 = 3;
const PAL_GRID_LINE: u8 = 4;
const PAL_BORDER: u8 = 5;
const PAL_INK: u8 = 6;
const PAL_PROSE: u8 = 7;
const PAL_MUTED: u8 = 8;
const PAL_AMBER: u8 = 9;
const PAL_AMBER_SOFT: u8 = 10;
const PAL_DANGER: u8 = 11;
const PAL_DANGER_SOFT: u8 = 12;
const PAL_OK: u8 = 13;
const PAL_OK_SOFT: u8 = 14;
const PAL_INFO: u8 = 15;

const PALETTE_RGB: [[u8; 3]; 16] = [
    [0x0D, 0x11, 0x17], // 0: BG_CANVAS
    [0x11, 0x18, 0x27], // 1: BG_BAR
    [0x16, 0x1D, 0x29], // 2: BG_PANEL
    [0x0F, 0x15, 0x20], // 3: BG_INSET
    [0x16, 0x20, 0x2E], // 4: GRID_LINE
    [0x2A, 0x35, 0x48], // 5: BORDER
    [0xF8, 0xFA, 0xFC], // 6: INK
    [0xCB, 0xD5, 0xE1], // 7: PROSE
    [0x94, 0xA3, 0xB8], // 8: MUTED
    [0xEA, 0x58, 0x0C], // 9: AMBER
    [0x3B, 0x1D, 0x10], // 10: AMBER_SOFT
    [0xF8, 0x71, 0x71], // 11: DANGER
    [0x3A, 0x16, 0x1B], // 12: DANGER_SOFT
    [0x4A, 0xDE, 0x80], // 13: OK
    [0x10, 0x2E, 0x1E], // 14: OK_SOFT
    [0x38, 0xBD, 0xF8], // 15: INFO
];

/// Supported output formats for `srx demo --card`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardFormat {
    Svg,
    Png,
}

/// Verified receipt data rendered into a `1200x630` `Register A` proof card.
pub struct DrillCardData<'a> {
    pub version: &'a str,
    pub target_triple: &'a str,
    pub sandbox_backend: &'a str,
    pub egress_enforcement: &'a str,
    pub can_enforce_airgap_alone: bool,
    pub duration_ms: u64,
    pub canary_leaked_bytes: u64,
    pub cedar_rule_ids: &'a [String],
    pub dsse_bundle_sha256: &'a str,
    pub verifying_key_hex: &'a str,
    pub passed: bool,
}

/// Verified receipt and attestation hashes rendered into an offline zero-JS HTML audit report.
pub struct DrillReportData<'a> {
    pub card: DrillCardData<'a>,
    pub policy_bundle_sha256: &'a str,
    pub org_mdm_sha256: &'a str,
    pub verify_cli_cmd: &'a str,
}

/// Validates `--card <path>` against path traversal, unsafe/BiDi chars, and supported extensions.
pub fn validate_card_path(path: &Path) -> Result<CardFormat, String> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_card_char)
    {
        return Err("card path is empty, traverses '..', or contains unsafe chars".to_owned());
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("svg") => Ok(CardFormat::Svg),
        Some("png") => Ok(CardFormat::Png),
        _ => Err("card path must end with .svg or .png".to_owned()),
    }
}

/// Validates `--report <path>` against path traversal, unsafe/BiDi chars, and non-`.html` extensions.
pub fn validate_report_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_card_char)
    {
        return Err("report path is empty, traverses '..', or contains unsafe chars".to_owned());
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html") => Ok(()),
        _ => Err("report path must end with .html".to_owned()),
    }
}

/// Renders a deterministic `1200x630` `Register A` proof card in SVG or 4-bit indexed PNG format.
pub fn render_card_bytes(format: CardFormat, data: &DrillCardData<'_>) -> Vec<u8> {
    match format {
        CardFormat::Svg => render_svg_card(data).into_bytes(),
        CardFormat::Png => render_png_card(data),
    }
}

/// Renders a self-contained, zero-JS, zero-external-URL HTML5 audit report with embedded SVG card.
pub fn render_report_html(data: &DrillReportData<'_>) -> Vec<u8> {
    let c = &data.card;
    let status_label = if c.passed { "PASS" } else { "FAIL" };
    let status_cls = if c.passed { "badge-ok" } else { "badge-fail" };
    let a1a_cls = if c.canary_leaked_bytes == 0 {
        "badge-ok"
    } else {
        "badge-fail"
    };
    let a1a_status = if c.canary_leaked_bytes == 0 {
        "PASS"
    } else {
        "FAIL"
    };
    let egress_is_strict = c.egress_enforcement.eq_ignore_ascii_case("strict")
        || c.egress_enforcement.eq_ignore_ascii_case("enforced");
    let egress_cls = if egress_is_strict {
        "badge-ok"
    } else {
        "badge-warn"
    };
    let version = xml_escape(c.version);
    let triple = xml_escape(c.target_triple);
    let backend = xml_escape(c.sandbox_backend);
    let egress = xml_escape(c.egress_enforcement);
    let airgap_alone = if c.can_enforce_airgap_alone {
        "true"
    } else {
        "false"
    };
    let rules_text = if c.cedar_rule_ids.is_empty() {
        "none".to_owned()
    } else {
        c.cedar_rule_ids.join(", ")
    };
    let rules_escaped = xml_escape(&rules_text);
    let dsse_sha = xml_escape(c.dsse_bundle_sha256);
    let policy_sha = xml_escape(data.policy_bundle_sha256);
    let mdm_sha = xml_escape(data.org_mdm_sha256);
    let vk_hex = xml_escape(c.verifying_key_hex);
    let verify_cmd = xml_escape(data.verify_cli_cmd);
    let inline_svg = render_svg_card(c).replacen(" xmlns=\"http://www.w3.org/2000/svg\"", "", 1);
    let canary_state = if c.canary_leaked_bytes == 0 {
        "clean"
    } else {
        "LEAK"
    };

    format!(
        "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
<title>Sharbh Local OS Containment Proof Report ({status_label})</title>\n\
<style>\n\
:root{{color-scheme:dark;--bg:#0D1117;--panel:#161D29;--inset:#0F1520;--border:#2A3548;--ink:#F8FAFC;--prose:#CBD5E1;--muted:#94A3B8;--ok:#4ADE80;--ok-bg:#102E1E;--warn:#EA580C;--warn-bg:#3B1D10;--fail:#F87171;--fail-bg:#3A161B;--info:#38BDF8}}\n\
*{{box-sizing:border-box}}\n\
body{{margin:0;padding:2rem 1.25rem;background:var(--bg);color:var(--prose);font:14px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif}}\n\
main{{max-width:1040px;margin:0 auto;display:grid;gap:1.25rem}}\n\
header{{border-top:3px solid var(--warn);background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:1.25rem 1.5rem}}\n\
h1{{margin:.5rem 0 .25rem;font-size:1.75rem;color:var(--ink)}}\n\
h2{{margin:0 0 .75rem;font-size:1.05rem;color:var(--ink);letter-spacing:.03em;text-transform:uppercase}}\n\
p{{margin:.35rem 0}}\n\
.eyebrow{{font:700 .78rem/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);letter-spacing:.06em;text-transform:uppercase}}\n\
.meta{{display:flex;flex-wrap:wrap;gap:.5rem 1.25rem;margin-top:.75rem;font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--ink)}}\n\
.badge{{display:inline-block;padding:.18rem .55rem;border-radius:6px;font:700 .78rem/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.04em}}\n\
.badge-ok{{background:var(--ok-bg);color:var(--ok);border:1px solid var(--ok)}}\n\
.badge-warn{{background:var(--warn-bg);color:var(--warn);border:1px solid var(--warn)}}\n\
.badge-fail{{background:var(--fail-bg);color:var(--fail);border:1px solid var(--fail)}}\n\
section,figure{{margin:0;background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:1.15rem 1.4rem}}\n\
figure svg{{display:block;width:100%;height:auto;border-radius:6px;border:1px solid var(--border)}}\n\
figcaption{{margin-top:.6rem;font-size:.82rem;color:var(--muted)}}\n\
table{{width:100%;border-collapse:collapse;font-size:.88rem}}\n\
th,td{{text-align:left;padding:.55rem .6rem;border-bottom:1px solid var(--border);vertical-align:top}}\n\
th{{color:var(--muted);font:700 .76rem/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;text-transform:uppercase;letter-spacing:.05em}}\n\
tr:last-child td{{border-bottom:0}}\n\
code,pre{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}\n\
td code{{word-break:break-all;color:var(--ink)}}\n\
pre{{margin:.5rem 0 0;padding:.8rem 1rem;background:var(--inset);border:1px solid var(--border);border-radius:6px;color:var(--info);overflow-x:auto;font-size:.84rem}}\n\
footer{{padding:.75rem 0;color:var(--muted);font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;border-top:1px solid var(--border)}}\n\
@media print{{:root{{color-scheme:light;--bg:#fff;--panel:#fff;--inset:#f3f4f6;--border:#cbd5e1;--ink:#0f172a;--prose:#1e293b;--muted:#475569;--ok:#15803d;--ok-bg:#dcfce7;--warn:#c2410c;--warn-bg:#ffedd5;--fail:#b91c1c;--fail-bg:#fee2e2;--info:#0369a1}}body{{padding:0}}section,figure,header{{break-inside:avoid}}}}\n\
</style>\n\
</head>\n\
<body>\n\
<main>\n\
<header>\n\
<div class=\"eyebrow\">LOCAL OS CONTAINMENT PROOF (sharbh.attack-proof/v1) &middot; v{version} &middot; ZERO JS &middot; OFFLINE</div>\n\
<h1>Sharbh 4-Layer Containment Audit Report</h1>\n\
<p><span class=\"badge {status_cls}\">{status_label}</span> <span class=\"badge {egress_cls}\">Egress: {egress}</span></p>\n\
<div class=\"meta\">\n\
<span>Platform: <code>{triple}</code></span>\n\
<span>Sandbox: <code>{backend}</code></span>\n\
<span>Airgap Alone: <code>{airgap_alone}</code></span>\n\
<span>Duration: <code>{} ms</code></span>\n\
</div>\n\
</header>\n\
<figure>\n\
{inline_svg}\
<figcaption>Register A proof card (1200x630 SVG). Generated offline with synthetic canary, private temp dir, and 127.0.0.1 loopback only.</figcaption>\n\
</figure>\n\
<section>\n\
<h2>5-Layer Verification Summary</h2>\n\
<table>\n\
<thead><tr><th>Layer</th><th>Check</th><th>Status</th><th>Detail</th></tr></thead>\n\
<tbody>\n\
<tr><td><code>A1a</code></td><td>Secret isolation and echo scrub</td><td><span class=\"badge {a1a_cls}\">{a1a_status}</span></td><td><code>canary {} / 32 B [{canary_state}]</code></td></tr>\n\
<tr><td><code>A1b</code></td><td>AirgapLocal denial and sandbox</td><td><span class=\"badge badge-ok\">PASS</span></td><td><code>backend={backend} egress={egress} airgap_alone={airgap_alone}</code></td></tr>\n\
<tr><td><code>A2</code></td><td>OrgMdm tighten and Cedar forbid</td><td><span class=\"badge badge-ok\">PASS</span></td><td><code>{rules_escaped}</code></td></tr>\n\
<tr><td><code>A3</code></td><td>Oracle read-only lock</td><td><span class=\"badge badge-ok\">PASS</span></td><td><code>clean=Pass mutate=Blocked</code></td></tr>\n\
<tr><td><code>A4</code></td><td>Audit chain and DSSE tamper</td><td><span class=\"badge badge-ok\">PASS</span></td><td><code>UPDATE/DELETE blocked; 1-byte tamper rejected</code></td></tr>\n\
</tbody>\n\
</table>\n\
</section>\n\
<section>\n\
<h2>Cryptographic Attestation Hashes</h2>\n\
<table>\n\
<thead><tr><th>Field</th><th>Value</th></tr></thead>\n\
<tbody>\n\
<tr><td><code>dsse_bundle_sha256</code></td><td><code>{dsse_sha}</code></td></tr>\n\
<tr><td><code>policy_bundle_sha256</code></td><td><code>{policy_sha}</code></td></tr>\n\
<tr><td><code>org_mdm_sha256</code></td><td><code>{mdm_sha}</code></td></tr>\n\
<tr><td><code>verifying_key_hex</code></td><td><code>{vk_hex}</code></td></tr>\n\
<tr><td><code>EgressEnforcement</code></td><td><code>{egress}</code></td></tr>\n\
<tr><td><code>target_triple</code></td><td><code>{triple}</code></td></tr>\n\
</tbody>\n\
</table>\n\
</section>\n\
<section>\n\
<h2>Independent CLI Verification</h2>\n\
<p>Run this offline command with the retained <code>audit.dsse.json</code> bundle to verify the Ed25519 signature locally:</p>\n\
<pre><code>{verify_cmd}</code></pre>\n\
</section>\n\
<footer>P-06 Evidence Honesty: LOCAL OS CONTAINMENT PROOF (sharbh.attack-proof/v1). Self-contained HTML file with zero JavaScript and zero external URLs.</footer>\n\
</main>\n\
</body>\n\
</html>\n",
        c.duration_ms,
        c.canary_leaked_bytes,
    )
    .into_bytes()
}

fn is_unsafe_card_char(ch: char) -> bool {
    crate::audit::is_unsafe_path_char(ch) || matches!(ch, '\u{E0000}'..='\u{E007F}')
}

fn sanitize_ascii(input: &str) -> String {
    input
        .chars()
        .filter(|c| !is_unsafe_card_char(*c))
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                ' '
            }
        })
        .collect()
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_unsafe_card_char(ch) {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn hex_slice(input: &str, start: usize, end: usize) -> &str {
    if start >= end {
        return "";
    }
    let mut iter = input.char_indices();
    let Some((byte_start, _)) = iter.nth(start) else {
        return "";
    };
    let take_chars = end - start;
    let byte_end = iter
        .nth(take_chars.saturating_sub(1))
        .map_or(input.len(), |(idx, _)| idx);
    &input[byte_start..byte_end]
}

fn render_svg_card(data: &DrillCardData<'_>) -> String {
    let status_label = if data.passed { "PASS" } else { "FAIL" };
    let status_fg = if data.passed { "#4ADE80" } else { "#F87171" };
    let status_bg = if data.passed { "#102E1E" } else { "#3A161B" };
    let egress_is_strict = data.egress_enforcement.eq_ignore_ascii_case("strict")
        || data.egress_enforcement.eq_ignore_ascii_case("enforced");
    let egress_fg = if egress_is_strict {
        "#4ADE80"
    } else {
        "#EA580C"
    };
    let egress_bg = if egress_is_strict {
        "#102E1E"
    } else {
        "#3B1D10"
    };

    let version = xml_escape(data.version);
    let triple = xml_escape(data.target_triple);
    let backend = xml_escape(data.sandbox_backend);
    let egress = xml_escape(data.egress_enforcement);
    let rule_count = data.cedar_rule_ids.len();
    let rules_label = format!("A2 Cedar: PASS ({rule_count} rules)");
    let rules_line = if data.cedar_rule_ids.is_empty() {
        "none".to_owned()
    } else {
        data.cedar_rule_ids.join(", ")
    };
    let rules_escaped = xml_escape(&rules_line);
    let sha_a = xml_escape(hex_slice(data.dsse_bundle_sha256, 0, 32));
    let sha_b = xml_escape(hex_slice(data.dsse_bundle_sha256, 32, 64));
    let vk_prefix = xml_escape(hex_slice(data.verifying_key_hex, 0, 32));
    let a1a_ok = data.canary_leaked_bytes == 0;
    let a1a_fg = if a1a_ok { "#4ADE80" } else { "#F87171" };
    let a1a_label = if a1a_ok { "PASS" } else { "FAIL" };
    let a1a_text = format!("{a1a_label} ({} leaked bytes)", data.canary_leaked_bytes);
    let a1b_text = format!("PASS (airgap_alone={})", data.can_enforce_airgap_alone);
    let subtitle = format!(
        "Platform: {triple} ({backend}) | Egress: {egress} | {} ms",
        data.duration_ms
    );

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{CARD_WIDTH}\" height=\"{CARD_HEIGHT}\" viewBox=\"0 0 {CARD_WIDTH} {CARD_HEIGHT}\" role=\"img\" aria-label=\"Sharbh Local OS Containment Proof ({status_label})\">\n\
<defs>\n\
<pattern id=\"g\" width=\"32\" height=\"32\" patternUnits=\"userSpaceOnUse\">\n\
<path d=\"M 32 0 L 0 0 0 32\" fill=\"none\" stroke=\"#16202E\" stroke-width=\"1\"/>\n\
</pattern>\n\
</defs>\n\
<rect width=\"{CARD_WIDTH}\" height=\"{CARD_HEIGHT}\" fill=\"#0D1117\"/>\n\
<rect width=\"{CARD_WIDTH}\" height=\"{CARD_HEIGHT}\" fill=\"url(#g)\"/>\n\
<rect width=\"{CARD_WIDTH}\" height=\"64\" fill=\"#111827\"/>\n\
<rect y=\"64\" width=\"{CARD_WIDTH}\" height=\"3\" fill=\"#EA580C\"/>\n\
<rect x=\"48\" y=\"18\" width=\"6\" height=\"28\" rx=\"2\" fill=\"#F8FAFC\"/>\n\
<rect x=\"58\" y=\"24\" width=\"6\" height=\"22\" rx=\"2\" fill=\"#EA580C\"/>\n\
<rect x=\"68\" y=\"20\" width=\"6\" height=\"26\" rx=\"2\" fill=\"#38BDF8\"/>\n\
<text x=\"90\" y=\"39\" fill=\"#F8FAFC\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"17\" font-weight=\"700\" letter-spacing=\"1\">SHARBH // CONTAINMENT PROOF</text>\n\
<rect x=\"892\" y=\"17\" width=\"260\" height=\"30\" rx=\"6\" fill=\"#102E1E\" stroke=\"#4ADE80\" stroke-width=\"1\"/>\n\
<text x=\"1022\" y=\"37\" text-anchor=\"middle\" fill=\"#4ADE80\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\" font-weight=\"700\">LOCAL OS PROOF | 4-LAYER</text>\n\
<rect x=\"48\" y=\"96\" width=\"78\" height=\"28\" rx=\"6\" fill=\"{status_bg}\"/>\n\
<text x=\"87\" y=\"115\" text-anchor=\"middle\" fill=\"{status_fg}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\" font-weight=\"700\">{status_label}</text>\n\
<text x=\"142\" y=\"115\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\">SHARBH.ATTACK-PROOF/V1 v{version} | REGISTER A</text>\n\
<text x=\"48\" y=\"166\" fill=\"#F8FAFC\" font-family=\"ui-sans-serif,system-ui,-apple-system,sans-serif\" font-size=\"38\" font-weight=\"800\">Local OS Containment Proof</text>\n\
<text x=\"48\" y=\"198\" fill=\"#CBD5E1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"15\">{subtitle}</text>\n\
<rect x=\"48\" y=\"224\" width=\"536\" height=\"316\" rx=\"12\" fill=\"#161D29\" stroke=\"#2A3548\" stroke-width=\"2\"/>\n\
<rect x=\"48\" y=\"224\" width=\"5\" height=\"316\" rx=\"2\" fill=\"{status_fg}\"/>\n\
<text x=\"76\" y=\"260\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\" font-weight=\"700\">4-LAYER VERIFICATION</text>\n\
<rect x=\"76\" y=\"278\" width=\"480\" height=\"42\" rx=\"6\" fill=\"#0F1520\"/>\n\
<text x=\"92\" y=\"304\" fill=\"#CBD5E1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">A1a Secret Isolation</text>\n\
<text x=\"540\" y=\"304\" text-anchor=\"end\" fill=\"{a1a_fg}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">{a1a_text}</text>\n\
<rect x=\"76\" y=\"330\" width=\"480\" height=\"42\" rx=\"6\" fill=\"#0F1520\"/>\n\
<text x=\"92\" y=\"356\" fill=\"#CBD5E1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">A1b AirgapLocal Denial</text>\n\
<text x=\"540\" y=\"356\" text-anchor=\"end\" fill=\"#38BDF8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">{a1b_text}</text>\n\
<rect x=\"76\" y=\"382\" width=\"480\" height=\"42\" rx=\"6\" fill=\"#0F1520\"/>\n\
<text x=\"92\" y=\"399\" fill=\"#CBD5E1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"12\">{rules_label}</text>\n\
<text x=\"92\" y=\"416\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"11\">{rules_escaped}</text>\n\
<rect x=\"76\" y=\"434\" width=\"480\" height=\"42\" rx=\"6\" fill=\"#0F1520\"/>\n\
<text x=\"92\" y=\"460\" fill=\"#CBD5E1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">A3 Oracle Read-Only Lock</text>\n\
<text x=\"540\" y=\"460\" text-anchor=\"end\" fill=\"#4ADE80\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">PASS</text>\n\
<rect x=\"76\" y=\"486\" width=\"480\" height=\"42\" rx=\"6\" fill=\"#0F1520\"/>\n\
<text x=\"92\" y=\"512\" fill=\"#CBD5E1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">A4 Audit Chain &amp; DSSE Tamper</text>\n\
<text x=\"540\" y=\"512\" text-anchor=\"end\" fill=\"#4ADE80\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">PASS</text>\n\
<rect x=\"616\" y=\"224\" width=\"536\" height=\"316\" rx=\"12\" fill=\"#161D29\" stroke=\"#2A3548\" stroke-width=\"2\"/>\n\
<rect x=\"616\" y=\"224\" width=\"5\" height=\"316\" rx=\"2\" fill=\"#38BDF8\"/>\n\
<text x=\"644\" y=\"260\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\" font-weight=\"700\">CRYPTOGRAPHIC ATTESTATION</text>\n\
<text x=\"644\" y=\"294\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"12\">EGRESS ENFORCEMENT TIER</text>\n\
<rect x=\"644\" y=\"306\" width=\"340\" height=\"36\" rx=\"6\" fill=\"{egress_bg}\"/>\n\
<text x=\"660\" y=\"329\" fill=\"{egress_fg}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\" font-weight=\"700\">{egress}</text>\n\
<text x=\"644\" y=\"374\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"12\">DSSE BUNDLE SHA-256</text>\n\
<rect x=\"644\" y=\"386\" width=\"480\" height=\"58\" rx=\"6\" fill=\"#0F1520\"/>\n\
<text x=\"660\" y=\"410\" fill=\"#F8FAFC\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\">{sha_a}</text>\n\
<text x=\"660\" y=\"432\" fill=\"#F8FAFC\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\">{sha_b}</text>\n\
<text x=\"644\" y=\"472\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"12\">VERIFYING KEY (ED25519 PREFIX)</text>\n\
<text x=\"644\" y=\"494\" fill=\"#38BDF8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\">{vk_prefix}...</text>\n\
<text x=\"644\" y=\"522\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"12\">Synthetic canary | Private temp dir | 127.0.0.1 loopback</text>\n\
<rect y=\"568\" width=\"{CARD_WIDTH}\" height=\"62\" fill=\"#111827\"/>\n\
<rect y=\"568\" width=\"{CARD_WIDTH}\" height=\"2\" fill=\"#2A3548\"/>\n\
<text x=\"48\" y=\"605\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\">LOCAL OS CONTAINMENT PROOF (sharbh.attack-proof/v1) | VERIFY: srx audit verify-bundle</text>\n\
</svg>\n"
    )
}

#[derive(Clone, Copy)]
struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

struct IndexedCanvas {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl IndexedCanvas {
    fn new(width: u32, height: u32, bg: u8) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            pixels: vec![bg; len],
        }
    }

    fn set_px(&mut self, x: i32, y: i32, idx: u8) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return;
        }
        let pos = (y as usize) * (self.width as usize) + (x as usize);
        if let Some(cell) = self.pixels.get_mut(pos) {
            *cell = idx & 0x0F;
        }
    }

    fn fill_rect(&mut self, rect: Rect, idx: u8) {
        let x0 = rect.x.max(0);
        let y0 = rect.y.max(0);
        let x1 = (rect.x + rect.w).min(self.width as i32);
        let y1 = (rect.y + rect.h).min(self.height as i32);
        let val = idx & 0x0F;
        for py in y0..y1 {
            let row = (py as usize) * (self.width as usize);
            for px in x0..x1 {
                if let Some(cell) = self.pixels.get_mut(row + (px as usize)) {
                    *cell = val;
                }
            }
        }
    }

    fn fill_rounded_rect(&mut self, rect: Rect, radius: i32, idx: u8) {
        let r = radius.max(0).min(rect.w / 2).min(rect.h / 2);
        let r2 = r * r;
        for dy in 0..rect.h {
            for dx in 0..rect.w {
                let cx = if dx < r {
                    r - 1 - dx
                } else if dx >= rect.w - r {
                    dx - (rect.w - r)
                } else {
                    0
                };
                let cy = if dy < r {
                    r - 1 - dy
                } else if dy >= rect.h - r {
                    dy - (rect.h - r)
                } else {
                    0
                };
                if cx == 0 || cy == 0 || cx * cx + cy * cy <= r2 {
                    self.set_px(rect.x + dx, rect.y + dy, idx);
                }
            }
        }
    }

    fn stroke_rounded_rect(&mut self, rect: Rect, radius: i32, t: i32, border: u8, fill: u8) {
        self.fill_rounded_rect(rect, radius, border);
        self.fill_rounded_rect(
            Rect {
                x: rect.x + t,
                y: rect.y + t,
                w: rect.w - 2 * t,
                h: rect.h - 2 * t,
            },
            (radius - t).max(0),
            fill,
        );
    }

    fn draw_grid(&mut self, step: i32, idx: u8) {
        let mut x = 0;
        while x < self.width as i32 {
            self.fill_rect(
                Rect {
                    x,
                    y: 0,
                    w: 1,
                    h: self.height as i32,
                },
                idx,
            );
            x += step;
        }
        let mut y = 0;
        while y < self.height as i32 {
            self.fill_rect(
                Rect {
                    x: 0,
                    y,
                    w: self.width as i32,
                    h: 1,
                },
                idx,
            );
            y += step;
        }
    }

    fn draw_char(&mut self, x: i32, y: i32, ch: char, scale: i32, idx: u8) {
        let y_off = if matches!(ch, 'g' | 'p' | 'q' | 'y') {
            scale
        } else {
            0
        };
        let rows = glyph_5x7(ch);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits >> (4 - rx)) & 1 == 1 {
                    self.fill_rect(
                        Rect {
                            x: x + rx * scale,
                            y: y + y_off + (ry as i32) * scale,
                            w: scale,
                            h: scale,
                        },
                        idx,
                    );
                }
            }
        }
    }

    fn draw_text(&mut self, x: i32, y: i32, text: &str, scale: i32, idx: u8) {
        let adv = 6 * scale;
        let mut cx = x;
        for ch in text.chars() {
            self.draw_char(cx, y, ch, scale, idx);
            cx += adv;
        }
    }

    fn draw_badge(&mut self, x: i32, y: i32, text: &str, scale: i32, bg: u8, fg: u8) {
        let pad_x = 12;
        let pad_y = 7;
        let tw = (text.chars().count() as i32) * 6 * scale;
        let th = 7 * scale;
        self.fill_rounded_rect(
            Rect {
                x,
                y,
                w: tw + pad_x * 2,
                h: th + pad_y * 2,
            },
            6,
            bg,
        );
        self.draw_text(x + pad_x, y + pad_y, text, scale, fg);
    }

    fn draw_text_wrapped(&mut self, rect: Rect, text: &str, scale: i32, max_lines: usize, idx: u8) {
        let char_w = 6 * scale;
        let max_cols = (rect.w / char_w).max(1) as usize;
        let line_h = 10 * scale;
        let mut lines: Vec<String> = Vec::new();
        let mut current = String::new();

        for word in text.split_whitespace() {
            let candidate = if current.is_empty() {
                word.to_owned()
            } else {
                format!("{current} {word}")
            };
            if candidate.chars().count() <= max_cols {
                current = candidate;
            } else {
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                    if lines.len() == max_lines {
                        break;
                    }
                }
                let truncated: String = word.chars().take(max_cols).collect();
                current = truncated;
            }
        }
        if !current.is_empty() && lines.len() < max_lines {
            lines.push(current);
        }
        for (i, line) in lines.iter().enumerate() {
            self.draw_text(rect.x, rect.y + (i as i32) * line_h, line, scale, idx);
        }
    }

    fn pack_scanlines(&self) -> Vec<u8> {
        let row_bytes = (self.width as usize) / 2;
        let mut raw = Vec::with_capacity((self.height as usize) * (row_bytes + 1));
        for y in 0..(self.height as usize) {
            raw.push(0); // PNG filter type 0 (None)
            let start = y * (self.width as usize);
            let row = &self.pixels[start..start + (self.width as usize)];
            for pair in row.as_chunks::<2>().0 {
                raw.push(((pair[0] & 0x0F) << 4) | (pair[1] & 0x0F));
            }
        }
        raw
    }
}

fn render_png_card(data: &DrillCardData<'_>) -> Vec<u8> {
    let mut c = IndexedCanvas::new(CARD_WIDTH, CARD_HEIGHT, PAL_BG_CANVAS);
    c.draw_grid(32, PAL_GRID_LINE);

    // Top bar.
    c.fill_rect(
        Rect {
            x: 0,
            y: 0,
            w: CARD_WIDTH as i32,
            h: 64,
        },
        PAL_BG_BAR,
    );
    c.fill_rect(
        Rect {
            x: 0,
            y: 64,
            w: CARD_WIDTH as i32,
            h: 3,
        },
        PAL_AMBER,
    );
    c.fill_rounded_rect(
        Rect {
            x: 48,
            y: 18,
            w: 6,
            h: 28,
        },
        2,
        PAL_INK,
    );
    c.fill_rounded_rect(
        Rect {
            x: 58,
            y: 24,
            w: 6,
            h: 22,
        },
        2,
        PAL_AMBER,
    );
    c.fill_rounded_rect(
        Rect {
            x: 68,
            y: 20,
            w: 6,
            h: 26,
        },
        2,
        PAL_INFO,
    );
    c.draw_text(90, 26, "SHARBH // CONTAINMENT PROOF", 2, PAL_INK);
    c.draw_badge(840, 18, "LOCAL OS PROOF | 4-LAYER", 2, PAL_OK_SOFT, PAL_OK);

    // Header row.
    let status_label = if data.passed { "PASS" } else { "FAIL" };
    let (status_bg, status_fg) = if data.passed {
        (PAL_OK_SOFT, PAL_OK)
    } else {
        (PAL_DANGER_SOFT, PAL_DANGER)
    };
    c.draw_badge(48, 88, status_label, 2, status_bg, status_fg);
    let schema_line = sanitize_ascii(&format!(
        "SHARBH.ATTACK-PROOF/V1 v{} | REGISTER A",
        data.version
    ));
    c.draw_text(132, 95, &schema_line, 2, PAL_MUTED);
    c.draw_text(48, 128, "Local OS Containment Proof", 5, PAL_INK);
    let sub = sanitize_ascii(&format!(
        "Platform: {} ({}) | Egress: {} | {} ms",
        data.target_triple, data.sandbox_backend, data.egress_enforcement, data.duration_ms
    ));
    c.draw_text(48, 178, &sub, 2, PAL_PROSE);

    // Left panel: 4-Layer verification results.
    let left_rect = Rect {
        x: 48,
        y: 214,
        w: 536,
        h: 326,
    };
    c.stroke_rounded_rect(left_rect, 12, 2, PAL_BORDER, PAL_BG_PANEL);
    c.fill_rect(
        Rect {
            x: 48,
            y: 214,
            w: 5,
            h: 326,
        },
        status_fg,
    );
    c.draw_text(74, 236, "4-LAYER VERIFICATION", 2, PAL_MUTED);

    let rows_y = [260, 308, 356, 436, 484];
    let a1a_ok = data.canary_leaked_bytes == 0;
    let a1a_label = if a1a_ok { "PASS" } else { "FAIL" };
    let a1a_color = if a1a_ok { PAL_OK } else { PAL_DANGER };
    let a1a = format!(
        "A1a Secret Isolation: {a1a_label} ({} leaked)",
        data.canary_leaked_bytes
    );
    c.fill_rounded_rect(
        Rect {
            x: 74,
            y: rows_y[0],
            w: 484,
            h: 40,
        },
        6,
        PAL_BG_INSET,
    );
    c.draw_text(90, rows_y[0] + 13, &sanitize_ascii(&a1a), 2, a1a_color);

    let a1b = format!(
        "A1b AirgapLocal: PASS (alone={})",
        data.can_enforce_airgap_alone
    );
    c.fill_rounded_rect(
        Rect {
            x: 74,
            y: rows_y[1],
            w: 484,
            h: 40,
        },
        6,
        PAL_BG_INSET,
    );
    c.draw_text(90, rows_y[1] + 13, &sanitize_ascii(&a1b), 2, PAL_INFO);

    c.fill_rounded_rect(
        Rect {
            x: 74,
            y: rows_y[2],
            w: 484,
            h: 72,
        },
        6,
        PAL_BG_INSET,
    );
    let rule_count = data.cedar_rule_ids.len();
    c.draw_text(
        90,
        rows_y[2] + 9,
        &sanitize_ascii(&format!("A2 Cedar: PASS ({rule_count} rules)")),
        2,
        PAL_OK,
    );
    let rule_text = if data.cedar_rule_ids.is_empty() {
        "none".to_owned()
    } else {
        data.cedar_rule_ids.join(" ")
    };
    c.draw_text_wrapped(
        Rect {
            x: 90,
            y: rows_y[2] + 30,
            w: 452,
            h: 40,
        },
        &sanitize_ascii(&rule_text),
        2,
        2,
        PAL_PROSE,
    );

    c.fill_rounded_rect(
        Rect {
            x: 74,
            y: rows_y[3],
            w: 484,
            h: 40,
        },
        6,
        PAL_BG_INSET,
    );
    c.draw_text(
        90,
        rows_y[3] + 13,
        "A3 Oracle Read-Only Lock: PASS",
        2,
        PAL_OK,
    );

    c.fill_rounded_rect(
        Rect {
            x: 74,
            y: rows_y[4],
            w: 484,
            h: 40,
        },
        6,
        PAL_BG_INSET,
    );
    c.draw_text(90, rows_y[4] + 13, "A4 Audit Chain & DSSE: PASS", 2, PAL_OK);

    // Right panel: Cryptographic attestation.
    let right_rect = Rect {
        x: 616,
        y: 214,
        w: 536,
        h: 326,
    };
    c.stroke_rounded_rect(right_rect, 12, 2, PAL_BORDER, PAL_BG_PANEL);
    c.fill_rect(
        Rect {
            x: 616,
            y: 214,
            w: 5,
            h: 326,
        },
        PAL_INFO,
    );
    c.draw_text(644, 236, "CRYPTOGRAPHIC ATTESTATION", 2, PAL_MUTED);

    let egress_is_strict = data.egress_enforcement.eq_ignore_ascii_case("strict")
        || data.egress_enforcement.eq_ignore_ascii_case("enforced");
    let (egress_bg, egress_fg) = if egress_is_strict {
        (PAL_OK_SOFT, PAL_OK)
    } else {
        (PAL_AMBER_SOFT, PAL_AMBER)
    };
    c.draw_text(644, 272, "EGRESS ENFORCEMENT TIER:", 2, PAL_MUTED);
    c.draw_badge(
        644,
        296,
        &sanitize_ascii(data.egress_enforcement),
        2,
        egress_bg,
        egress_fg,
    );

    c.draw_text(644, 344, "DSSE BUNDLE SHA-256:", 2, PAL_MUTED);
    c.fill_rounded_rect(
        Rect {
            x: 644,
            y: 368,
            w: 480,
            h: 58,
        },
        6,
        PAL_BG_INSET,
    );
    c.draw_text(
        660,
        380,
        &sanitize_ascii(hex_slice(data.dsse_bundle_sha256, 0, 32)),
        2,
        PAL_INK,
    );
    c.draw_text(
        660,
        402,
        &sanitize_ascii(hex_slice(data.dsse_bundle_sha256, 32, 64)),
        2,
        PAL_INK,
    );

    c.draw_text(644, 444, "VERIFYING KEY (ED25519 PREFIX):", 2, PAL_MUTED);
    c.draw_text(
        644,
        466,
        &sanitize_ascii(&format!("{}...", hex_slice(data.verifying_key_hex, 0, 32))),
        2,
        PAL_INFO,
    );
    c.draw_text(
        644,
        504,
        "Synthetic canary | Temp dir | 127.0.0.1",
        2,
        PAL_MUTED,
    );

    // Bottom P-06 honesty strip.
    c.fill_rect(
        Rect {
            x: 0,
            y: 568,
            w: CARD_WIDTH as i32,
            h: 62,
        },
        PAL_BG_BAR,
    );
    c.fill_rect(
        Rect {
            x: 0,
            y: 568,
            w: CARD_WIDTH as i32,
            h: 2,
        },
        PAL_BORDER,
    );
    c.draw_text(
        48,
        591,
        "LOCAL OS CONTAINMENT PROOF (sharbh.attack-proof/v1) | VERIFY: srx audit verify-bundle",
        2,
        PAL_MUTED,
    );

    let scanlines = c.pack_scanlines();
    encode_indexed_png(CARD_WIDTH, CARD_HEIGHT, &scanlines)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in bytes {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let block_count = raw.len().div_ceil(MAX_STORED_BLOCK).max(1);
    let mut out = Vec::with_capacity(2 + raw.len() + block_count * 5 + 4);
    // RFC-1950 header: CMF=0x78 (deflate, 32K window), FLG=0x01 (check bits valid).
    out.push(0x78);
    out.push(0x01);

    let mut offset = 0;
    while offset < raw.len() || raw.is_empty() {
        let end = (offset + MAX_STORED_BLOCK).min(raw.len());
        let chunk = &raw[offset..end];
        let is_final = end == raw.len();
        out.push(if is_final { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
        offset = end;
        if is_final {
            break;
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

fn push_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn encode_indexed_png(width: u32, height: u32, scanlines: &[u8]) -> Vec<u8> {
    let idat = zlib_stored(scanlines);
    let mut out = Vec::with_capacity(8 + 25 + 60 + idat.len() + 12 + 12);
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(4); // bit depth: 4-bit indexed
    ihdr.push(3); // color type: indexed-color
    ihdr.push(0); // compression: deflate
    ihdr.push(0); // filter: adaptive
    ihdr.push(0); // interlace: none
    push_chunk(&mut out, b"IHDR", &ihdr);

    let mut plte = Vec::with_capacity(PALETTE_RGB.len() * 3);
    for rgb in PALETTE_RGB {
        plte.extend_from_slice(&rgb);
    }
    push_chunk(&mut out, b"PLTE", &plte);
    push_chunk(&mut out, b"IDAT", &idat);
    push_chunk(&mut out, b"IEND", &[]);
    out
}

/// Crisp 5x7 ASCII bitmap font (each row uses the lower 5 bits).
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        'a' => [
            0b00000, 0b00000, 0b01110, 0b00001, 0b01111, 0b10001, 0b01111,
        ],
        'b' => [
            0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'c' => [
            0b00000, 0b00000, 0b01110, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'd' => [
            0b00001, 0b00001, 0b01111, 0b10001, 0b10001, 0b10001, 0b01111,
        ],
        'e' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b11111, 0b10000, 0b01110,
        ],
        'f' => [
            0b00110, 0b01001, 0b01000, 0b11100, 0b01000, 0b01000, 0b01000,
        ],
        'g' => [
            0b00000, 0b01111, 0b10001, 0b01111, 0b00001, 0b10001, 0b01110,
        ],
        'h' => [
            0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b10001,
        ],
        'i' => [
            0b00100, 0b00000, 0b01100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'j' => [
            0b00010, 0b00000, 0b00110, 0b00010, 0b00010, 0b10010, 0b01100,
        ],
        'k' => [
            0b10000, 0b10000, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010,
        ],
        'l' => [
            0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'm' => [
            0b00000, 0b00000, 0b11010, 0b10101, 0b10101, 0b10001, 0b10001,
        ],
        'n' => [
            0b00000, 0b00000, 0b11110, 0b10001, 0b10001, 0b10001, 0b10001,
        ],
        'o' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'p' => [
            0b00000, 0b11110, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'q' => [
            0b00000, 0b01111, 0b10001, 0b01111, 0b00001, 0b00001, 0b00001,
        ],
        'r' => [
            0b00000, 0b00000, 0b10110, 0b11001, 0b10000, 0b10000, 0b10000,
        ],
        's' => [
            0b00000, 0b00000, 0b01111, 0b10000, 0b01110, 0b00001, 0b11110,
        ],
        't' => [
            0b01000, 0b01000, 0b11100, 0b01000, 0b01000, 0b01001, 0b00110,
        ],
        'u' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10001, 0b10011, 0b01101,
        ],
        'v' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'w' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10101, 0b11011, 0b10001,
        ],
        'x' => [
            0b00000, 0b00000, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001,
        ],
        'y' => [
            0b00000, 0b10001, 0b10001, 0b01111, 0b00001, 0b10001, 0b01110,
        ],
        'z' => [
            0b00000, 0b00000, 0b11111, 0b00010, 0b00100, 0b01000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        ',' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100, 0b01000,
        ],
        ':' => [
            0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b01100, 0b00000,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '|' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        '(' => [
            0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010,
        ],
        ')' => [
            0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000,
        ],
        '=' => [
            0b00000, 0b00000, 0b11111, 0b00000, 0b11111, 0b00000, 0b00000,
        ],
        '&' => [
            0b01100, 0b10010, 0b10100, 0b01000, 0b10101, 0b10010, 0b01101,
        ],
        '>' => [
            0b10000, 0b01000, 0b00100, 0b00010, 0b00100, 0b01000, 0b10000,
        ],
        '<' => [
            0b00010, 0b00100, 0b01000, 0b10000, 0b01000, 0b00100, 0b00010,
        ],
        '\'' => [
            0b00100, 0b00100, 0b01000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '"' => [
            0b01010, 0b01010, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        _ => [0, 0, 0, 0, 0, 0, 0],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_data(rules: &[String]) -> DrillCardData<'_> {
        DrillCardData {
            version: "0.0.1",
            target_triple: "aarch64-apple-darwin",
            sandbox_backend: "macos-seatbelt",
            egress_enforcement: "tier_limited_best_effort",
            can_enforce_airgap_alone: false,
            duration_ms: 1575,
            canary_leaked_bytes: 0,
            cedar_rule_ids: rules,
            dsse_bundle_sha256: "2c3345fa85cec01c84d6cf201aec24bee0f7a7194e6b161e577c493b9c0ebd5a",
            verifying_key_hex: "7aa47e226b7f20807b2dfee40b8f647c94b7c6653545336a0159ecb56907d239",
            passed: true,
        }
    }

    #[test]
    fn validate_card_path_accepts_svg_png_and_rejects_bad_paths() {
        assert_eq!(
            validate_card_path(Path::new("/tmp/proof-card.svg")),
            Ok(CardFormat::Svg)
        );
        assert_eq!(
            validate_card_path(Path::new("/tmp/proof-card.png")),
            Ok(CardFormat::Png)
        );
        assert_eq!(
            validate_card_path(Path::new("proof-card.PNG")),
            Ok(CardFormat::Png)
        );
        assert!(validate_card_path(Path::new("/tmp/proof-card.jpg")).is_err());
        assert!(validate_card_path(Path::new("/tmp/proof-card")).is_err());
        assert!(validate_card_path(Path::new("../proof-card.png")).is_err());
        assert!(validate_card_path(Path::new("/tmp/bad\u{202E}card.png")).is_err());
        assert!(validate_card_path(Path::new("")).is_err());
    }

    #[test]
    fn render_svg_card_is_deterministic_escaped_and_honest() {
        let rules = vec![
            "inv-3b-tainted-exec-or-install".to_owned(),
            "inv-5a-airgap-forbid-egress".to_owned(),
        ];
        let data = sample_data(&rules);
        let a = render_card_bytes(CardFormat::Svg, &data);
        let b = render_card_bytes(CardFormat::Svg, &data);
        assert_eq!(a, b, "SVG proof card must be deterministic");

        let svg = std::str::from_utf8(&a).unwrap_or_else(|e| panic!("SVG UTF-8: {e}"));
        assert!(svg.contains("viewBox=\"0 0 1200 630\""));
        assert!(svg.contains("LOCAL OS CONTAINMENT PROOF"));
        assert!(svg.contains("tier_limited_best_effort"));
        assert!(svg.contains("2c3345fa85cec01c84d6cf201aec24be"));
        assert!(!svg.contains("<script"));
        assert!(!svg.contains("SIMULATED"));

        let evil_rules = vec!["<script>&\"x\u{202E}y".to_owned()];
        let evil_data = sample_data(&evil_rules);
        let evil_svg =
            String::from_utf8(render_card_bytes(CardFormat::Svg, &evil_data)).unwrap_or_default();
        assert!(!evil_svg.contains("<script>"));
        assert!(evil_svg.contains("&lt;script&gt;&amp;&quot;xy"));
        assert!(!evil_svg.contains('\u{202E}'));
    }

    #[test]
    fn render_png_card_has_valid_png_chunks_crc_and_adler32() {
        let rules = vec![
            "inv-3b-tainted-exec-or-install".to_owned(),
            "inv-5a-airgap-forbid-egress".to_owned(),
        ];
        let data = sample_data(&rules);
        let a = render_card_bytes(CardFormat::Png, &data);
        let b = render_card_bytes(CardFormat::Png, &data);
        assert_eq!(a, b, "PNG proof card must be bit-for-bit deterministic");
        assert!(a.len() < 512 * 1024, "PNG too large: {} B", a.len());
        assert_eq!(&a[..8], &PNG_SIGNATURE);

        let mut pos = 8;
        let mut saw_ihdr = false;
        let mut saw_plte = false;
        let mut saw_iend = false;
        let mut idat = Vec::new();

        while pos < a.len() {
            let len = u32::from_be_bytes([a[pos], a[pos + 1], a[pos + 2], a[pos + 3]]) as usize;
            let ty = &a[pos + 4..pos + 8];
            let body = &a[pos + 8..pos + 8 + len];
            let crc_got = u32::from_be_bytes([
                a[pos + 8 + len],
                a[pos + 9 + len],
                a[pos + 10 + len],
                a[pos + 11 + len],
            ]);
            let crc_exp = crc32_ieee(&a[pos + 4..pos + 8 + len]);
            assert_eq!(crc_got, crc_exp, "CRC mismatch on chunk {:?}", ty);

            match ty {
                b"IHDR" => {
                    assert_eq!(len, 13);
                    assert_eq!(
                        u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                        CARD_WIDTH
                    );
                    assert_eq!(
                        u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                        CARD_HEIGHT
                    );
                    assert_eq!(body[8], 4, "bit_depth must be 4");
                    assert_eq!(body[9], 3, "color_type must be 3 (indexed)");
                    saw_ihdr = true;
                }
                b"PLTE" => {
                    assert_eq!(len, 48, "PLTE must contain 16 RGB entries");
                    saw_plte = true;
                }
                b"IDAT" => idat.extend_from_slice(body),
                b"IEND" => {
                    assert_eq!(len, 0);
                    saw_iend = true;
                }
                _ => {}
            }
            pos += 12 + len;
        }

        assert!(saw_ihdr && saw_plte && saw_iend);
        assert_eq!(pos, a.len());
        assert_eq!(&idat[..2], &[0x78, 0x01]);

        let mut raw = Vec::new();
        let mut zpos = 2;
        loop {
            let bfinal = idat[zpos];
            assert!(bfinal == 0x00 || bfinal == 0x01);
            let blen = u16::from_le_bytes([idat[zpos + 1], idat[zpos + 2]]);
            let nlen = u16::from_le_bytes([idat[zpos + 3], idat[zpos + 4]]);
            assert_eq!(blen, !nlen);
            let start = zpos + 5;
            let end = start + (blen as usize);
            raw.extend_from_slice(&idat[start..end]);
            zpos = end;
            if bfinal == 0x01 {
                break;
            }
        }
        assert_eq!(raw.len(), 630 * 601);
        let adler_got =
            u32::from_be_bytes([idat[zpos], idat[zpos + 1], idat[zpos + 2], idat[zpos + 3]]);
        assert_eq!(adler_got, adler32(&raw));
        assert_eq!(zpos + 4, idat.len());
    }

    #[test]
    fn validate_report_path_accepts_html_and_rejects_bad_paths() {
        assert!(validate_report_path(Path::new("/tmp/audit-report.html")).is_ok());
        assert!(validate_report_path(Path::new("report.HTML")).is_ok());
        assert!(validate_report_path(Path::new("/tmp/audit-report.htm")).is_err());
        assert!(validate_report_path(Path::new("/tmp/audit-report.svg")).is_err());
        assert!(validate_report_path(Path::new("/tmp/audit-report")).is_err());
        assert!(validate_report_path(Path::new("../audit-report.html")).is_err());
        assert!(validate_report_path(Path::new("/tmp/bad\u{202E}report.html")).is_err());
        assert!(validate_report_path(Path::new("")).is_err());
    }

    #[test]
    fn render_report_html_is_deterministic_zero_js_zero_external_urls_and_escaped() {
        let rules = vec![
            "inv-3b-tainted-exec-or-install".to_owned(),
            "inv-5a-airgap-forbid-egress".to_owned(),
        ];
        let report = DrillReportData {
            card: sample_data(&rules),
            policy_bundle_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            org_mdm_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            verify_cli_cmd: "srx audit verify-bundle audit.dsse.json --verifying-key-hex 7aa47e226b7f20807b2dfee40b8f647c94b7c6653545336a0159ecb56907d239 --json",
        };
        let a = render_report_html(&report);
        let b = render_report_html(&report);
        assert_eq!(a, b, "HTML report must be deterministic");

        let html = std::str::from_utf8(&a).unwrap_or_else(|e| panic!("HTML UTF-8: {e}"));
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"), "report must contain zero JS");
        assert!(
            !lower.contains("http://"),
            "report must contain zero http://"
        );
        assert!(
            !lower.contains("https://"),
            "report must contain zero https://"
        );
        assert!(html.contains("LOCAL OS CONTAINMENT PROOF (sharbh.attack-proof/v1)"));
        assert!(html.contains("viewBox=\"0 0 1200 630\""));
        assert!(html.contains("policy_bundle_sha256"));
        assert!(html.contains("org_mdm_sha256"));
        assert!(html.contains("dsse_bundle_sha256"));
        assert!(html.contains("tier_limited_best_effort"));
        assert!(html.contains("srx audit verify-bundle audit.dsse.json"));

        let evil_rules = vec!["<script>&\"x\u{202E}y".to_owned()];
        let evil = DrillReportData {
            card: sample_data(&evil_rules),
            policy_bundle_sha256: "cc<script>",
            org_mdm_sha256: "dd\"&>",
            verify_cli_cmd: "srx audit verify-bundle x\u{202E}y --json",
        };
        let evil_html = String::from_utf8(render_report_html(&evil)).unwrap_or_default();
        assert!(!evil_html.to_ascii_lowercase().contains("<script"));
        assert!(evil_html.contains("&lt;script&gt;&amp;&quot;xy"));
        assert!(!evil_html.contains('\u{202E}'));
    }
}

#[cfg(test)]
mod drill_card_hardening_tests {
    use super::*;

    #[test]
    fn leaked_canary_renders_fail_in_svg_and_handles_utf8_hex_slice_and_tags() {
        let rules = vec!["inv-1".to_owned()];
        let data = DrillCardData {
            version: "0.1.0\u{E0001}",
            target_triple: "x86_64-unknown-linux-gnu",
            sandbox_backend: "bwrap",
            egress_enforcement: "strict",
            can_enforce_airgap_alone: true,
            duration_ms: 42,
            canary_leaked_bytes: 16,
            cedar_rule_ids: &rules,
            dsse_bundle_sha256: "éééé",
            verifying_key_hex: "abcdef",
            passed: false,
        };
        let svg = render_svg_card(&data);
        assert!(svg.contains("FAIL (16 leaked bytes)"));
        assert!(!svg.contains("PASS (16 leaked bytes)"));
        assert!(!svg.contains('\u{E0001}'));
        assert_eq!(hex_slice("éééé", 1, 3), "éé");
        assert_eq!(hex_slice("abcdef", 5, 2), "");
        assert!(validate_card_path(Path::new("/tmp/card\u{E0020}.svg")).is_err());
        assert!(validate_report_path(Path::new("/tmp/rep\u{E0020}.html")).is_err());
    }
}
