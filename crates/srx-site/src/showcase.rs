//! Zero-JS interactive `/showcase/` Morph Fidelity playground and Three-Zone Optical Graph demo.

use crate::markdown::html_escape;
use crate::routes::UrlResolver;

fn is_safe_href(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('#')
    {
        return true;
    }
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    let first_delim = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    !trimmed[..first_delim].contains(':')
}

fn sanitize_href(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if is_safe_href(trimmed) {
        html_escape(trimmed)
    } else {
        html_escape(fallback)
    }
}

/// Renders the `/showcase/` page demonstrating `F0`–`F5`, Three-Zone contrast locks, and VRR pacing.
#[allow(clippy::too_many_arguments)]
pub fn render_showcase_page(
    _resolver: &UrlResolver,
    morph_doc_href: &str,
    adr_href: &str,
    surfaces_href: &str,
    contain_href: &str,
    replay_href: Option<&str>,
    studio_href: Option<&str>,
    play_href: &str,
) -> String {
    let morph_doc = sanitize_href(morph_doc_href, "/docs/");
    let adr = sanitize_href(adr_href, "/docs/");
    let surfaces = sanitize_href(surfaces_href, "/docs/");
    let contain = sanitize_href(contain_href, "/contain/");
    let play = sanitize_href(play_href, "/play/");
    let replay_btn = replay_href
        .map(str::trim)
        .filter(|u| is_safe_href(u))
        .map(|u| {
            format!(
                "<a class=\"btn\" href=\"{}\">Offline Receipt Verifier</a>\n",
                html_escape(u)
            )
        })
        .unwrap_or_default();
    let studio_btn = studio_href
        .map(str::trim)
        .filter(|u| is_safe_href(u))
        .map(|u| {
            format!(
                "<a class=\"btn\" href=\"{}\">Developer Proof Studio</a>\n",
                html_escape(u)
            )
        })
        .unwrap_or_default();
    format!(
        "<section class=\"section\">\n\
<span class=\"status-pill status-pill--accent\">0 B JS &middot; 0 B WASM &middot; Layer A CSS</span>\n\
<h1>Morph Fidelity Showcase</h1>\n\
<p class=\"lead\">Select a tier below to transform this page live from <code>F0</code> Plain wireframe to <code>F5</code> Optical frosted glass with specular rim highlights. No script runs.</p>\n\
<div class=\"morph-auto-row showcase-auto-row\">\n\
<label class=\"morph-auto-pill\" for=\"morph-auto\" title=\"Auto adaptive fidelity\">Auto</label>\n\
<span class=\"morph-auto-meta\">Active: <strong class=\"morph-trigger-val\"></strong></span>\n\
</div>\n\
<div class=\"showcase-bar\" role=\"group\" aria-label=\"Showcase morph fidelity level\">\n\
<span class=\"morph-thumb\" aria-hidden=\"true\"></span>\n\
<label class=\"morph-opt\" for=\"morph-f0\" title=\"F0 Plain\">F0</label>\n\
<label class=\"morph-opt\" for=\"morph-f1\" title=\"F1 Solid\">F1</label>\n\
<label class=\"morph-opt\" for=\"morph-f2\" title=\"F2 Flat\">F2</label>\n\
<label class=\"morph-opt\" for=\"morph-f3\" title=\"F3 Balanced\">F3</label>\n\
<label class=\"morph-opt\" for=\"morph-f4\" title=\"F4 Layered\">F4</label>\n\
<label class=\"morph-opt\" for=\"morph-f5\" title=\"F5 Optical\">F5</label>\n\
</div>\n\
<p class=\"morph-caption\">\n\
<span class=\"morph-cap morph-cap--auto\">Auto (default) adapts to system motion, contrast, color gamut, and display capabilities.</span>\n\
<span class=\"morph-cap morph-cap--f0\">F0 Plain uses monospace wireframe with 0 px corners, dashed borders, and zero motion.</span>\n\
<span class=\"morph-cap morph-cap--f1\">F1 Solid uses static flat recessed panels with zero backdrop blur.</span>\n\
<span class=\"morph-cap morph-cap--f2\">F2 Flat disables shadows and glass blur for sharp contrast.</span>\n\
<span class=\"morph-cap morph-cap--f3\">F3 Balanced adds subtle depth and light header frosting with static borders.</span>\n\
<span class=\"morph-cap morph-cap--f4\">F4 Layered enables Display-P3 border tint, frosted glass cards, and layered elevation.</span>\n\
<span class=\"morph-cap morph-cap--f5\">F5 Optical unlocks deep frosted glass, specular rim highlights, radiant auras, and a finite 280 ms settle pass.</span>\n\
</p>\n\
</section>\n\
<section class=\"section\">\n\
<h2>Three-Zone Optical Graph</h2>\n\
<p class=\"muted\">Sharbh splits every frame into three optical zones so effects never lower safety legibility or obscure approval controls.</p>\n\
<div class=\"forge-beam showcase-stage\">\n\
<div class=\"showcase-zones\">\n\
<article class=\"card zone-card zone-2-demo\">\n\
<span class=\"status-pill status-pill--info\">Zone 2 &middot; Ambient</span>\n\
<h3>Adaptive Backdrop</h3>\n\
<p>Scales from dashed <code>0 px</code> wireframe in <code>F0</code> to frosted Display-P3 glass in <code>F4</code> and specular optics with a finite <code>280 ms</code> settle pass in <code>F5</code>.</p>\n\
</article>\n\
<article class=\"card zone-card zone-1-demo\">\n\
<span class=\"status-pill status-pill--warn\">Zone 1 &middot; Scrim</span>\n\
<h3>Linear-Light Contrast Floor</h3>\n\
<p>Computes <code>zone1_scrim_alpha_min</code> in linear sRGB. Any required alpha at or above <code>0.92</code> snaps to <code>1.0</code>. <code>hc-*</code> and <code>shunya-dark</code> force <code>1.0</code>.</p>\n\
</article>\n\
<article class=\"card zone-card zone-0-demo\">\n\
<span class=\"status-pill status-pill--danger\">Zone 0 &middot; Sealed</span>\n\
<h3>SafetyCapsule Approval</h3>\n\
<p>Always opaque (<code>alpha = 1.0</code>), zero blur, zero readback. Worst-case contrast stays locked even under <code>F5</code>.</p>\n\
<div class=\"zone-swatches\">\n\
<span class=\"zone-swatch zone-swatch--white\">#FFFFFF</span>\n\
<span class=\"zone-swatch zone-swatch--magenta\">#FF00FF</span>\n\
</div>\n\
</article>\n\
</div>\n\
</div>\n\
</section>\n\
<section class=\"section\">\n\
<h2>Uncapped Display-Native VRR Pacing</h2>\n\
<p class=\"muted\"><code>PacingTier::InteractiveNative</code> paces active frames from the monitor refresh rate with zero <code>120 Hz</code> ceiling, then pauses at <code>Dormant0Hz</code> when idle. <code>AccessKit</code> streams at <code>10–15 Hz</code>.</p>\n\
<div class=\"table-scroll\"><table>\n\
<thead><tr><th>Refresh</th><th>Frame Budget</th><th><code>BackdropMode::Auto</code></th><th>Idle Policy</th></tr></thead>\n\
<tbody>\n\
<tr><td><code>60 Hz</code></td><td><code>16.67 ms</code></td><td>Vibrancy (<code>F4</code>) / Optical (<code>F5</code>)</td><td><code>Dormant0Hz</code></td></tr>\n\
<tr><td><code>120 Hz</code></td><td><code>8.33 ms</code></td><td>Vibrancy (<code>F4</code>) / Optical (<code>F5</code>)</td><td><code>Dormant0Hz</code></td></tr>\n\
<tr><td><code>144 Hz</code></td><td><code>6.94 ms</code></td><td>Vibrancy (<code>F4</code>) / Optical (<code>F5</code>)</td><td><code>Dormant0Hz</code></td></tr>\n\
<tr><td><code>240 Hz</code></td><td><code>4.17 ms</code></td><td>Opaque Direct-to-Display</td><td><code>Dormant0Hz</code></td></tr>\n\
<tr><td><code>360 Hz</code></td><td><code>2.78 ms</code></td><td>Opaque Direct-to-Display</td><td><code>Dormant0Hz</code></td></tr>\n\
<tr><td><code>480 Hz</code></td><td><code>2.08 ms</code></td><td>Opaque Direct-to-Display</td><td><code>Dormant0Hz</code></td></tr>\n\
<tr><td><code>540 Hz</code></td><td><code>1.85 ms</code></td><td>Opaque Direct-to-Display</td><td><code>Dormant0Hz</code></td></tr>\n\
</tbody></table></div>\n\
</section>\n\
<section class=\"section\">\n\
<h2>Containment &amp; Interactive Proof Funnel</h2>\n\
<p class=\"muted\">Visual fidelity adapts across <code>F0</code>&ndash;<code>F5</code> while policy and sandbox invariants stay enforced. Test containment scenarios and interactive labs below.</p>\n\
<div class=\"btn-row\">\n\
<a class=\"btn btn-primary\" href=\"{contain}\">Attack vs. Contain</a>\n\
{replay_btn}\
{studio_btn}\
<a class=\"btn\" href=\"{play}\">Interactive Arcade Labs</a>\n\
</div>\n\
</section>\n\
<section class=\"section\">\n\
<h2>Trika Portal Parity &amp; References</h2>\n\
<div class=\"btn-row\">\n\
<a class=\"btn\" href=\"{morph_doc}\">Adaptive Fidelity Design</a>\n\
<a class=\"btn\" href=\"{adr}\">ADR-0021</a>\n\
<a class=\"btn\" href=\"{surfaces}\">Surfaces Spec</a>\n\
</div>\n\
<p class=\"muted\">Same zero-JS Layer A morph engine across <a href=\"https://sharbh.dev/\">sharbh.dev</a>, <a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">shulni.dev</a>, and <a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">prangri.dev</a>.</p>\n\
</section>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::render_showcase_page;
    use crate::routes::UrlResolver;

    #[test]
    fn showcase_blocks_unsafe_href_schemes_and_protocol_relative_urls() {
        let resolver = UrlResolver::new("https://sharbh.dev", "");
        let html = render_showcase_page(
            &resolver,
            "javascript:alert(1)",
            "data:text/html,<script>",
            "//evil.example/surfaces",
            "vbscript:msgbox(1)",
            Some("javascript:alert(2)"),
            Some("javascript:alert(3)"),
            "file:///etc/passwd",
        );
        assert!(!html.contains("javascript:"));
        assert!(!html.contains("data:text/html"));
        assert!(!html.contains("evil.example"));
        assert!(!html.contains("vbscript:"));
        assert!(!html.contains("file://"));
        assert!(!html.contains("Offline Receipt Verifier"));
        assert!(!html.contains("Developer Proof Studio"));

        let safe = render_showcase_page(
            &resolver,
            "/docs/morph/",
            "/docs/adr-0021/",
            "/docs/surfaces/",
            "/contain/",
            Some("/replay/"),
            Some("/studio/"),
            "/play/",
        );
        assert!(safe.contains("href=\"/docs/morph/\""));
        assert!(safe.contains("href=\"/replay/\""));
        assert!(safe.contains("href=\"/studio/\""));
    }
}
