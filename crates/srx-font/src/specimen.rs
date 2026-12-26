//! Self-contained HTML specimen page generator for Sharbh Apache-2.0 Nerd Fonts.

use crate::nerd::SHARBH_PUA_SPECS;
use crate::variants::BuiltVariant;
use std::fmt::Write as _;

/// Generates an interactive, offline HTML specimen showcasing Normal, Mono, Strict Mono,
/// Italic/BoldItalic, kerning, GSUB ligatures, Box Drawing, Powerline, and all 55 Sharbh PUA glyphs.
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_css_single_quoted(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\5C "),
            '\'' => out.push_str("\\27 "),
            '"' => out.push_str("\\22 "),
            '<' => out.push_str("\\3C "),
            '>' => out.push_str("\\3E "),
            '(' => out.push_str("\\28 "),
            ')' => out.push_str("\\29 "),
            '\n' | '\r' | '\0' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[must_use]
pub fn render_specimen_html(variants: &[BuiltVariant]) -> String {
    let mut out = String::from(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sharbh Apache-2.0 Nerd Font Suite — Specimen</title>
<style>
"#,
    );
    for v in variants {
        let weight = v.spec.weight.os2_weight_class();
        let style = if v.spec.style.is_italic() {
            "italic"
        } else {
            "normal"
        };
        let css_family = escape_css_single_quoted(v.spec.family);
        let css_filename = escape_css_single_quoted(v.spec.filename);
        let _ = writeln!(
            out,
            "@font-face {{ font-family: '{css_family}'; src: url('./{css_filename}') format('truetype'); font-weight: {weight}; font-style: {style}; }}",
        );
    }
    out.push_str(
        r#":root { color-scheme: dark; }
body { background: #0D1117; color: #F8FAFC; margin: 0; padding: 32px; font-family: 'Sharbh Nerd Font', system-ui, sans-serif; font-synthesis: none; line-height: 1.5; }
h1, h2 { margin: 0 0 12px; color: #FDE68A; }
section { background: #161D29; border: 1px solid #30363D; border-radius: 10px; padding: 20px; margin-bottom: 24px; }
.mono { font-family: 'Sharbh Mono Nerd Font', monospace; font-feature-settings: "calt" 1, "liga" 1; }
.strict { font-family: 'Sharbh Mono Nerd Font Mono', monospace; font-feature-settings: "calt" 1, "liga" 1; }
.sym { font-family: 'Sharbh Symbols Nerd Font', monospace; font-size: 24px; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 10px; }
.tile { background: #070A0F; border: 1px solid #30363D; border-radius: 6px; padding: 8px 10px; display: flex; align-items: center; gap: 10px; }
.glyph { font-family: 'Sharbh Symbols Nerd Font', sans-serif; font-size: 22px; color: #38BDF8; min-width: 28px; text-align: center; }
.meta { font-size: 12px; color: #94A3B8; }
.row { font-size: 20px; margin: 6px 0; }
.row.mono, .row.strict { font-size: 17px; white-space: nowrap; overflow-x: auto; }
.cmp-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-top: 12px; }
.cmp-card { border-radius: 8px; padding: 14px; border: 1px solid #30363D; overflow-x: auto; }
.cmp-dark { background: #0D1117; color: #E6EDF3; }
.cmp-light { background: #FFFFFF; color: #1F2328; border-color: #D0D7DE; }
.cmp-label { font-family: system-ui, sans-serif; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; opacity: 0.72; margin-bottom: 8px; }
.cmp-ref { font-family: 'JetBrains Mono', 'Geist Mono', 'SF Mono', ui-monospace, monospace; font-feature-settings: "calt" 1, "liga" 1; }
.cmp-sans-ref { font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; }
.cmp-sample { margin: 4px 0; line-height: 1.45; white-space: nowrap; }
.cmp-sample strong { font-weight: 700; }
.cmp-sample em { font-style: italic; }
@media (max-width: 960px) { .cmp-grid { grid-template-columns: 1fr; } }
.box { margin: 8px 0 0; line-height: 1.15; font-size: 20px; }
.pl { font-family: 'Sharbh Mono Nerd Font Mono', monospace; font-size: 20px; padding: 8px 0; display: inline-flex; align-items: stretch; line-height: 1.172; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { border-bottom: 1px solid #30363D; padding: 6px 8px; text-align: left; }
</style>
</head>
<body>
<h1>Sharbh Clean-Room Apache-2.0 Nerd Font Suite</h1>
<p class="meta">Zero-dependency pure-Rust generator (crates/srx-font). All 14 deterministic TTF binaries carry Apache-2.0 License metadata and zero OFL text. Wave 9 Phase 2: declarative zero-overlap Mono, 19 coding ligatures, and Proportional UI-Sans masters (xh 1096, tabular 1140 digits, kern), font-synthesis: none, unhinted gasp 0x000A.</p>

<section>
<h2>0. Side-by-Side Readability Stress Test (12 / 13 / 14 / 16 px &mdash; Dark &amp; Light)</h2>
<p class="meta">Left: <strong>Sharbh Mono Nerd Font</strong> &middot; Right: <strong>JetBrains Mono / Geist Mono / SF Mono</strong> fallback. Inspect confusables (<code>0O 1lI rn m w t r f === != -&gt; =&gt; &lt;= &gt;= &amp;&amp; ;:,.</code>), 4 styles, and Devanagari conjuncts at actual UI sizes.</p>
<div class="cmp-grid">
<div class="cmp-card cmp-dark">
<div class="cmp-label">Sharbh Mono &mdash; Dark (#0D1117)</div>
<div class="mono cmp-sample" style="font-size:12px;">12px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="mono cmp-sample" style="font-size:13px;">13px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="mono cmp-sample" style="font-size:14px;">14px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="mono cmp-sample" style="font-size:16px;">16px: fn gate(x: u32) -&gt; bool { x != 0 }</div>
<div class="mono cmp-sample" style="font-size:13px;">0O 1lI rn m w t r f === != -&gt; =&gt; &lt;= &gt;= &amp;&amp; ;:,.</div>
<div class="mono cmp-sample" style="font-size:13px;"><strong>Bold:</strong> pub struct Arena { len: usize } <em>It:</em> a =&gt; b</div>
<div class="mono cmp-sample" style="font-size:13px;"><strong><em>BI:</em></strong> === != -&gt; =&gt; 0O 1lI @#$%&amp;*</div>
<div class="mono cmp-sample" style="font-size:14px;">शरभ शूलिनी प्रत्यङ्गिरा धर्में आशीर्वाद · &#x250C;&#x2500;&#x2510; &#x2502;OK&#x2502; &#x2514;&#x2500;&#x2518;</div>
</div>
<div class="cmp-card cmp-dark">
<div class="cmp-label">Benchmark (JetBrains/Geist/SF Mono) &mdash; Dark (#0D1117)</div>
<div class="cmp-ref cmp-sample" style="font-size:12px;">12px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;">13px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="cmp-ref cmp-sample" style="font-size:14px;">14px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="cmp-ref cmp-sample" style="font-size:16px;">16px: fn gate(x: u32) -&gt; bool { x != 0 }</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;">0O 1lI rn m w t r f === != -&gt; =&gt; &lt;= &gt;= &amp;&amp; ;:,.</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;"><strong>Bold:</strong> pub struct Arena { len: usize } <em>It:</em> a =&gt; b</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;"><strong><em>BI:</em></strong> === != -&gt; =&gt; 0O 1lI @#$%&amp;*</div>
<div class="cmp-ref cmp-sample" style="font-size:14px;">शरभ शूलिनी प्रत्यङ्गिरा धर्में आशीर्वाद · &#x250C;&#x2500;&#x2510; &#x2502;OK&#x2502; &#x2514;&#x2500;&#x2518;</div>
</div>
<div class="cmp-card cmp-light">
<div class="cmp-label">Sharbh Mono &mdash; Light (#FFFFFF)</div>
<div class="mono cmp-sample" style="font-size:12px;">12px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="mono cmp-sample" style="font-size:13px;">13px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="mono cmp-sample" style="font-size:14px;">14px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="mono cmp-sample" style="font-size:16px;">16px: fn gate(x: u32) -&gt; bool { x != 0 }</div>
<div class="mono cmp-sample" style="font-size:13px;">0O 1lI rn m w t r f === != -&gt; =&gt; &lt;= &gt;= &amp;&amp; ;:,.</div>
<div class="mono cmp-sample" style="font-size:13px;"><strong>Bold:</strong> pub struct Arena { len: usize } <em>It:</em> a =&gt; b</div>
<div class="mono cmp-sample" style="font-size:13px;"><strong><em>BI:</em></strong> === != -&gt; =&gt; 0O 1lI @#$%&amp;*</div>
<div class="mono cmp-sample" style="font-size:14px;">शरभ शूलिनी प्रत्यङ्गिरा धर्में आशीर्वाद · &#x250C;&#x2500;&#x2510; &#x2502;OK&#x2502; &#x2514;&#x2500;&#x2518;</div>
</div>
<div class="cmp-card cmp-light">
<div class="cmp-label">Benchmark (JetBrains/Geist/SF Mono) &mdash; Light (#FFFFFF)</div>
<div class="cmp-ref cmp-sample" style="font-size:12px;">12px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;">13px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="cmp-ref cmp-sample" style="font-size:14px;">14px: fn gate(x: u32) -&gt; bool { x != 0 &amp;&amp; x &lt;= 9 }</div>
<div class="cmp-ref cmp-sample" style="font-size:16px;">16px: fn gate(x: u32) -&gt; bool { x != 0 }</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;">0O 1lI rn m w t r f === != -&gt; =&gt; &lt;= &gt;= &amp;&amp; ;:,.</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;"><strong>Bold:</strong> pub struct Arena { len: usize } <em>It:</em> a =&gt; b</div>
<div class="cmp-ref cmp-sample" style="font-size:13px;"><strong><em>BI:</em></strong> === != -&gt; =&gt; 0O 1lI @#$%&amp;*</div>
<div class="cmp-ref cmp-sample" style="font-size:14px;">शरभ शूलिनी प्रत्यङ्गिरा धर्में आशीर्वाद · &#x250C;&#x2500;&#x2510; &#x2502;OK&#x2502; &#x2514;&#x2500;&#x2518;</div>
</div>
</div>
</section>

<section>
<h2>1. Sharbh Nerd Font (Proportional UI Sans + kern)</h2>
<div class="row" style="font-weight:400;">Regular: AVATAR WAVE To Ty Va We Yo — 0123456789 (slashed zero)</div>
<div class="row" style="font-weight:700;">Bold: AVATAR WAVE To Ty Va We Yo — 0123456789</div>
<div class="row" style="font-weight:400;font-style:italic;">Italic: Clean-room Apache-2.0 typography for Sharbh ADE.</div>
<div class="row" style="font-weight:700;font-style:italic;">Bold Italic: Deterministic SFNT checksums and zero OFL.</div>
<div class="row" style="font-size:16px;font-weight:400;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789</div>
<div class="row" style="font-size:16px;font-weight:700;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789</div>
<div class="row" style="font-size:16px;font-weight:400;font-style:italic;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789</div>
<div class="row" style="font-size:16px;font-weight:700;font-style:italic;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789</div>
<div class="row" style="font-size:15px;font-weight:400;">!@#$%^&amp;*()_+-=[]{}|;:'&quot;,.&lt;&gt;/?~ &middot; Tabular: 1111111111 / 8888888888</div>
<div class="cmp-grid">
<div class="cmp-card cmp-dark">
<div class="cmp-label">Sharbh UI-Sans &mdash; Dark (#0D1117)</div>
<div class="cmp-sample" style="font-size:12px;">12px: AVATAR WAVE To Ty Va We Yo &middot; il1I0O &middot; 0123456789</div>
<div class="cmp-sample" style="font-size:13px;">13px: Clean-room typography for Sharbh ADE documentation.</div>
<div class="cmp-sample" style="font-size:14px;">14px: <strong>Bold heading:</strong> deterministic builds, <em>italic note</em></div>
<div class="cmp-sample" style="font-size:16px;">16px: <strong><em>Bold Italic:</em></strong> @#$%&amp;*() &middot; 1140 tabular digits</div>
</div>
<div class="cmp-card cmp-dark">
<div class="cmp-label">Benchmark (Inter / system-ui) &mdash; Dark (#0D1117)</div>
<div class="cmp-sans-ref cmp-sample" style="font-size:12px;">12px: AVATAR WAVE To Ty Va We Yo &middot; il1I0O &middot; 0123456789</div>
<div class="cmp-sans-ref cmp-sample" style="font-size:13px;">13px: Clean-room typography for Sharbh ADE documentation.</div>
<div class="cmp-sans-ref cmp-sample" style="font-size:14px;">14px: <strong>Bold heading:</strong> deterministic builds, <em>italic note</em></div>
<div class="cmp-sans-ref cmp-sample" style="font-size:16px;">16px: <strong><em>Bold Italic:</em></strong> @#$%&amp;*() &middot; tabular digits</div>
</div>
<div class="cmp-card cmp-light">
<div class="cmp-label">Sharbh UI-Sans &mdash; Light (#FFFFFF)</div>
<div class="cmp-sample" style="font-size:12px;">12px: AVATAR WAVE To Ty Va We Yo &middot; il1I0O &middot; 0123456789</div>
<div class="cmp-sample" style="font-size:13px;">13px: Clean-room typography for Sharbh ADE documentation.</div>
<div class="cmp-sample" style="font-size:14px;">14px: <strong>Bold heading:</strong> deterministic builds, <em>italic note</em></div>
<div class="cmp-sample" style="font-size:16px;">16px: <strong><em>Bold Italic:</em></strong> @#$%&amp;*() &middot; 1140 tabular digits</div>
</div>
<div class="cmp-card cmp-light">
<div class="cmp-label">Benchmark (Inter / system-ui) &mdash; Light (#FFFFFF)</div>
<div class="cmp-sans-ref cmp-sample" style="font-size:12px;">12px: AVATAR WAVE To Ty Va We Yo &middot; il1I0O &middot; 0123456789</div>
<div class="cmp-sans-ref cmp-sample" style="font-size:13px;">13px: Clean-room typography for Sharbh ADE documentation.</div>
<div class="cmp-sans-ref cmp-sample" style="font-size:14px;">14px: <strong>Bold heading:</strong> deterministic builds, <em>italic note</em></div>
<div class="cmp-sans-ref cmp-sample" style="font-size:16px;">16px: <strong><em>Bold Italic:</em></strong> @#$%&amp;*() &middot; tabular digits</div>
</div>
</div>
</section>

<section>
<h2>2. Sharbh Mono Nerd Font &amp; GSUB Ligatures</h2>
<div class="row mono">fn route(x: u32) -&gt; bool { x === 0 || x != 1 &amp;&amp; x &lt;= 9 &amp;&amp; x &gt;= 2 }</div>
<div class="row mono">match state { Ok(v) =&gt; v |&gt; verify &lt;| gate, _ =&gt; 0..=10, /* docs */ // note }</div>
<div class="row mono" style="font-style:italic;">Italic Mono: let path = srxd::kernel &lt;-&gt; policy;</div>
<div class="row mono" style="font-style:italic;">Italic Lowercase: AVATAR WAVE  MWmw HNhn  0123456789  a e f g k l r y</div>
<div class="row mono" style="font-weight:700;">Bold Mono: fn audit(ok: bool) -&gt; usize { if ok { 1 } else { 0 } }  &#x2190;&#x2191;&#x2192;&#x2193;&#x2194;&#x2195; &#x2713; &#x27F3; &#x00A7;</div>
<div class="row mono" style="font-weight:700;font-style:italic;">Bold Italic Mono: let gate = a &amp;&amp; b || c === d;  0123456789  i j l ; , :</div>
<div class="row mono" style="font-size:14px;font-weight:400;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789 !@#$%^&amp;*()_+-=[]{}|;:'&quot;,.&lt;&gt;/?~</div>
<div class="row mono" style="font-size:14px;font-weight:700;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789 !@#$%^&amp;*()_+-=[]{}|;:'&quot;,.&lt;&gt;/?~</div>
<div class="row mono" style="font-size:14px;font-weight:400;font-style:italic;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789 !@#$%^&amp;*()_+-=[]{}|;:'&quot;,.&lt;&gt;/?~</div>
<div class="row mono" style="font-size:14px;font-weight:700;font-style:italic;">ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789 !@#$%^&amp;*()_+-=[]{}|;:'&quot;,.&lt;&gt;/?~</div>
<div class="row strict">Strict 1-Cell Mono: &#xE900; &#xE935; &#xE936; &#xF1617; &#xE702; &#xE0A0; main  &#x250C;&#x2500;&#x2500;&#x2500;&#x2510; &#x2502; OK &#x2502; &#x2514;&#x2500;&#x2500;&#x2500;&#x2518;</div>
<pre class="strict box">&#x250C;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2510;  &#x2554;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x2557;  &#x256D;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x256E;
&#x2502;  OK  &#x2502;  &#x2551; PASS &#x2551;  &#x2502; LIVE &#x2502;
&#x2514;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2518;  &#x255A;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x255D;  &#x2570;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x256F;</pre>
<pre class="strict box" style="font-weight:700;font-style:italic;">&#x2554;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x2557;  &#x256D;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x256E;
&#x2551; PASS &#x2551;  &#x2502; BOLD &#x2502;
&#x255A;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x2550;&#x255D;  &#x2570;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x2500;&#x256F;</pre>
<div class="pl"><span style="background:#EA580C;color:#0D1117;padding:0 8px;">&#xE900; sharbh</span><span style="color:#EA580C;background:#1E293B;margin-left:-1px;">&#xE0B0;</span><span style="background:#1E293B;color:#38BDF8;padding:0 8px;">&#xE0A0; main</span><span style="color:#1E293B;margin-left:-1px;">&#xE0B0;</span></div>
</section>

<section>
<h2>3. Sharbh Trika PUA Block (U+E900..=U+E936, 55 glyphs)</h2>
<div class="grid">
"#,
    );
    for &(cp, name, _) in SHARBH_PUA_SPECS {
        let _ = writeln!(
            out,
            "<div class=\"tile\"><span class=\"glyph\">&#x{cp:X};</span><div><div>{name}</div><div class=\"meta\">U+{cp:04X}</div></div></div>"
        );
    }
    out.push_str(
        r#"</div>
</section>

<section>
<h2>4. Extended Latin, Sanskrit IAST, Greek, Math &amp; Devanagari</h2>
<div class="row">Latin-1 &amp; Ext-A: ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖØÙÚÛÜÝÞß · ĀāĂăĄąĆćČčŁłŒœŚśŠšŽž · € © ® £ ¥</div>
<div class="row">Sanskrit IAST: Śarabheśvara · Śūlinī · Pratyaṅgirā · Ṛgveda · Ḍḍ Ḥḥ Ḷḷ Ṃṃ Ṇṇ Ṣṣ Ṭṭ</div>
<div class="row mono">Greek &amp; Math: ΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩ · αβγδεζηθικλμνξοπρςστυφχψω · ∀∂∃∅∇∈∉∑∏√∞∧∨∩∪∫≈≠≡≤≥⊂⊆⊕⊢⊥⊨ · ℂℕℚℝℤ</div>
<div class="row mono" style="font-weight:700;">Greek &amp; Math Bold: ΑΓΔΘΛΞΠΣΦΨΩ · αβγδεζηθλμξπρςστυφχψω · ℂℕℚℝℤ · ¢£¤¥§©®µ¶«»¿ÆæŒœÐð€</div>
<div class="row mono" style="font-style:italic;">Greek &amp; Math Italic: ΑΓΔΘΛΞΠΣΦΨΩ · αβγδεζηθλμξπρςστυφχψω · ℂℕℚℝℤ · æœíj́ı €</div>
<div class="row mono" style="font-weight:700;font-style:italic;">Greek &amp; Math Bold Italic: ΑΓΔΘΛΞΠΣΦΨΩ · αβγδεζηθλμξπρςστυφχψω · ℂℕℚℝℤ · æœðþß €</div>
<div class="row">Devanagari: शरभ · शूलिनी · प्रत्यङ्गिरा · ॐ · नमः शिवाय · अ आ इ ई उ ऊ ए ऐ ओ औ · ०१२३४५६७८९ । ॥</div>
<div class="row" style="font-weight:700;">Devanagari Bold: शरभ · शूलिनी · प्रत्यङ्गिरा · अग्नि · स्वागत · धर्म · आशीर्वाद</div>
<div class="row" style="font-style:italic;">Devanagari Italic: शरभ · शूलिनी · प्रत्यङ्गिरा · अग्नि · स्वागत · धर्म · आशीर्वाद</div>
<div class="row">Devanagari Conjuncts (GSUB akhn/cjct): क्ष त्र ज्ञ श्र द्व क्त प्र क्र स्त द्र द्य न्त</div>
<div class="row">Devanagari Repha, Rakar &amp; Marks (GDEF + rphf/blwf/vatu/half): शर्भ · धर्म · कर्म · ग्रह · ब्रह्म · भ्रम · म्र · स्वागत · सत्य · प्रत्यङ्गिरा · शूलिनी</div>
<div class="row">Devanagari pres Matra-i &amp; mkmk Stacking: कि · शि · स्वि · अग्नि · त्वि · श्वि · में · हैं · केँ · कॅं · कर्मं · धर्में · आशीर्वाद · सूर्य · शरभेश्वर</div>
<div class="row mono">Mono Devanagari (pres + mkmk): शर्भ · धर्म · धर्में · स्वि · अग्नि · प्रत्यङ्गिरा · केँ · कर्मं · आशीर्वाद</div>
</section>

<section>
<h2>5. Compiled Variants Matrix</h2>
<table>
<thead><tr><th>File</th><th>Weight</th><th>Italic</th><th>Fixed</th><th>Hinted</th><th>GDEF</th><th>GSUB</th><th>GPOS</th><th>Kern</th><th>ExtLat</th><th>Grk/Math</th><th>Deva</th><th>PUA</th><th>Bytes</th></tr></thead>
<tbody>
"#,
    );
    for v in variants {
        let html_filename = escape_html(v.spec.filename);
        let _ = writeln!(
            out,
            "<tr><td class=\"mono\">{html_filename}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            v.audit.weight_class,
            v.audit.is_italic,
            v.audit.is_fixed_pitch,
            v.audit.hinted_glyph_count,
            v.audit.has_gdef,
            v.audit.gsub_lookup_count,
            v.audit.gpos_lookup_count,
            v.audit.kern_pair_count,
            v.audit.latin_ext_present,
            v.audit.greek_math_present,
            v.audit.devanagari_present,
            v.audit.pua_total_present,
            v.audit.byte_len
        );
    }
    out.push_str("</tbody></table>\n</section>\n</body>\n</html>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variants::{FONT_VARIANTS, build_variant};

    #[test]
    fn specimen_html_escapes_css_and_html_in_variant_metadata() -> Result<(), String> {
        let mut variant = build_variant(FONT_VARIANTS[0])?;
        variant.spec.family = "Bad'</style><script>alert(1)</script>";
        variant.spec.filename = r#"evil')"><img src=x>.ttf"#;

        let html = render_specimen_html(&[variant]);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x>"));
        assert!(html.contains("&lt;img src=x&gt;.ttf"));
        assert!(html.contains(r"Bad\27 \3C /style\3E "));
        Ok(())
    }
}
