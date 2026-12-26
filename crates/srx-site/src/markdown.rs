use crate::diagrams::render_mermaid_flowchart_svg;
use crate::highlight::{highlight_code, parse_info_string};
use crate::ingest::strip_front_matter;
use crate::theme::icon;
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use srx_docgen::check::slugify;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone)]
pub struct TocItem {
    pub level: u8,
    pub slug: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct RenderedDoc {
    pub html: String,
    pub toc: Vec<TocItem>,
    pub read_minutes: usize,
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_markdown(md: &str, base_path: &str) -> String {
    render_markdown_for_doc(md, base_path, None)
}

pub fn render_markdown_for_doc(md: &str, base_path: &str, source_dir: Option<&str>) -> String {
    let empty = BTreeMap::new();
    render_markdown_doc(md, base_path, source_dir, &empty).html
}

pub fn render_markdown_doc(
    md: &str,
    base_path: &str,
    source_dir: Option<&str>,
    route_map: &BTreeMap<String, String>,
) -> RenderedDoc {
    let empty_versions = BTreeMap::new();
    render_markdown_doc_with_assets(md, base_path, source_dir, route_map, &empty_versions)
}

pub fn render_markdown_doc_with_assets(
    md: &str,
    base_path: &str,
    source_dir: Option<&str>,
    route_map: &BTreeMap<String, String>,
    asset_versions: &BTreeMap<String, String>,
) -> RenderedDoc {
    let clean_md = strip_front_matter(md);
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);

    let parser = Parser::new_ext(clean_md, opts);
    let mut out = String::with_capacity(clean_md.len().saturating_mul(2));
    let mut slug_counts: HashMap<String, usize> = HashMap::new();
    let mut toc: Vec<TocItem> = Vec::new();
    let mut word_count = 0usize;

    let mut in_heading: Option<HeadingLevel> = None;
    let mut heading_text = String::new();
    let mut heading_html = String::new();
    let mut in_table_head = false;
    let mut in_image = false;
    let mut img_url = String::new();
    let mut img_alt = String::new();
    let mut pending_blockquote = false;
    let mut blockquote_open = false;
    let mut in_link = false;
    let mut in_code_block = false;
    let mut code_info = String::new();
    let mut code_buf = String::new();

    for event in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                in_heading = Some(level);
                heading_text.clear();
                heading_html.clear();
            }
            Event::End(TagEnd::Heading(level)) => {
                let tag = heading_tag(level);
                let base_slug = slugify(&heading_text);
                let count = slug_counts.entry(base_slug.clone()).or_insert(0);
                let final_slug = if *count == 0 {
                    base_slug
                } else {
                    format!("{base_slug}-{}", *count)
                };
                *count += 1;
                if matches!(level, HeadingLevel::H2 | HeadingLevel::H3) && !heading_text.is_empty()
                {
                    toc.push(TocItem {
                        level: if level == HeadingLevel::H2 { 2 } else { 3 },
                        slug: final_slug.clone(),
                        text: heading_text.trim().to_owned(),
                    });
                }
                let anchor_link = if matches!(
                    level,
                    HeadingLevel::H2 | HeadingLevel::H3 | HeadingLevel::H4
                ) {
                    format!(
                        " <a class=\"h-anchor\" href=\"#{}\" aria-label=\"Permalink\">#</a>",
                        html_escape(&final_slug)
                    )
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "<{tag} id=\"{}\">{}{anchor_link}</{tag}>\n",
                    html_escape(&final_slug),
                    heading_html
                ));
                in_heading = None;
            }
            Event::Start(Tag::Table(_)) => {
                out.push_str("<div class=\"table-scroll\" tabindex=\"0\"><table>\n");
            }
            Event::End(TagEnd::Table) => {
                out.push_str("</table></div>\n");
            }
            Event::Start(Tag::TableHead) => {
                in_table_head = true;
                out.push_str("<thead><tr>");
            }
            Event::End(TagEnd::TableHead) => {
                in_table_head = false;
                out.push_str("</tr></thead>\n");
            }
            Event::Start(Tag::TableRow) => out.push_str("<tr>"),
            Event::End(TagEnd::TableRow) => out.push_str("</tr>\n"),
            Event::Start(Tag::TableCell) => {
                if in_table_head {
                    out.push_str("<th>");
                } else {
                    out.push_str("<td>");
                }
            }
            Event::End(TagEnd::TableCell) => {
                if in_table_head {
                    out.push_str("</th>");
                } else {
                    out.push_str("</td>");
                }
            }
            Event::Start(Tag::BlockQuote(_)) => {
                pending_blockquote = true;
                blockquote_open = false;
            }
            Event::End(TagEnd::BlockQuote(_)) => {
                if pending_blockquote {
                    out.push_str("<blockquote></blockquote>\n");
                    pending_blockquote = false;
                } else if blockquote_open {
                    out.push_str("</div>\n");
                    blockquote_open = false;
                } else {
                    out.push_str("</blockquote>\n");
                }
            }
            Event::Start(Tag::Paragraph) => {
                if pending_blockquote {
                    // Defer opening until first text check catches GFM alerts.
                } else {
                    out.push_str("<p>");
                }
            }
            Event::End(TagEnd::Paragraph) => {
                if pending_blockquote {
                    pending_blockquote = false;
                    out.push_str("<blockquote><p></p>");
                } else {
                    out.push_str("</p>\n");
                }
            }
            Event::Start(Tag::List(Some(start))) => {
                out.push_str(&format!("<ol start=\"{start}\">\n"));
            }
            Event::Start(Tag::List(None)) => out.push_str("<ul>\n"),
            Event::End(TagEnd::List(true)) => out.push_str("</ol>\n"),
            Event::End(TagEnd::List(false)) => out.push_str("</ul>\n"),
            Event::Start(Tag::Item) => out.push_str("<li>"),
            Event::End(TagEnd::Item) => out.push_str("</li>\n"),
            Event::Start(Tag::Strong) => {
                push_target(&mut out, &mut heading_html, in_heading, "<strong>")
            }
            Event::End(TagEnd::Strong) => {
                push_target(&mut out, &mut heading_html, in_heading, "</strong>")
            }
            Event::Start(Tag::Emphasis) => {
                push_target(&mut out, &mut heading_html, in_heading, "<em>")
            }
            Event::End(TagEnd::Emphasis) => {
                push_target(&mut out, &mut heading_html, in_heading, "</em>")
            }
            Event::Start(Tag::Strikethrough) => {
                push_target(&mut out, &mut heading_html, in_heading, "<del>")
            }
            Event::End(TagEnd::Strikethrough) => {
                push_target(&mut out, &mut heading_html, in_heading, "</del>")
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                in_code_block = true;
                code_buf.clear();
                code_info = match kind {
                    CodeBlockKind::Fenced(info) => info.to_string(),
                    CodeBlockKind::Indented => String::new(),
                };
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
                let (lang, _) = parse_info_string(&code_info);
                if lang.eq_ignore_ascii_case("mermaid") {
                    if let Some(svg) = render_mermaid_flowchart_svg(&code_buf) {
                        out.push_str(&format!(
                            "<div class=\"diagram-wrap mermaid-svg\">{svg}</div>\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "<details class=\"mermaid-block\"><summary>{} Mermaid Diagram Source</summary><pre><code>{}</code></pre></details>\n",
                            icon("layers"),
                            html_escape(&code_buf)
                        ));
                    }
                } else {
                    out.push_str(&highlight_code(&code_info, &code_buf));
                }
                code_info.clear();
                code_buf.clear();
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                in_link = true;
                let safe = sanitize_href(&dest_url, source_dir, base_path, route_map);
                let rel_attr = if safe.starts_with("http://") || safe.starts_with("https://") {
                    " rel=\"noopener noreferrer\""
                } else {
                    ""
                };
                let chunk = format!("<a href=\"{}\"{rel_attr}>", html_escape(&safe));
                push_target(&mut out, &mut heading_html, in_heading, &chunk);
            }
            Event::End(TagEnd::Link) => {
                in_link = false;
                push_target(&mut out, &mut heading_html, in_heading, "</a>")
            }
            Event::Start(Tag::Image { dest_url, .. }) => {
                in_image = true;
                img_url = dest_url.to_string();
                img_alt.clear();
            }
            Event::End(TagEnd::Image) => {
                in_image = false;
                let rendered = render_image(&img_url, &img_alt, base_path, asset_versions);
                push_target(&mut out, &mut heading_html, in_heading, &rendered);
            }
            Event::Code(code) => {
                if in_image {
                    img_alt.push_str(&code);
                } else {
                    if in_heading.is_some() {
                        heading_text.push_str(&code);
                    }
                    let chunk = if in_heading.is_none() && !in_link {
                        render_inline_code_or_chip(&code, base_path, route_map)
                    } else {
                        format!("<code>{}</code>", protect_emails(&html_escape(&code)))
                    };
                    push_target(&mut out, &mut heading_html, in_heading, &chunk);
                }
            }
            Event::Text(text) => {
                if in_code_block {
                    code_buf.push_str(&text);
                    continue;
                }
                if in_image {
                    img_alt.push_str(&text);
                    continue;
                }
                if pending_blockquote {
                    pending_blockquote = false;
                    if let Some((cls, label, ic_name, rest)) = parse_gfm_alert(&text) {
                        blockquote_open = true;
                        out.push_str(&format!(
                            "<div class=\"alert alert-{cls}\"><span class=\"alert-head\">{} <strong>{label}:</strong></span> {}",
                            icon(ic_name),
                            protect_emails(&html_escape(rest))
                        ));
                        continue;
                    }
                    out.push_str("<blockquote><p>");
                }
                if in_heading.is_some() {
                    heading_text.push_str(&text);
                }
                word_count += text.split_whitespace().count();
                let esc = protect_emails(&html_escape(&text));
                push_target(&mut out, &mut heading_html, in_heading, &esc);
            }
            Event::Html(raw) | Event::InlineHtml(raw) => {
                let sanitized = sanitize_raw_html(&raw, base_path, asset_versions);
                push_target(&mut out, &mut heading_html, in_heading, &sanitized);
            }
            Event::SoftBreak => push_target(&mut out, &mut heading_html, in_heading, "\n"),
            Event::HardBreak => push_target(&mut out, &mut heading_html, in_heading, "<br>"),
            Event::Rule => out.push_str("<hr>\n"),
            Event::TaskListMarker(checked) => {
                if checked {
                    out.push_str("[x] ");
                } else {
                    out.push_str("[ ] ");
                }
            }
            _ => {}
        }
    }

    let read_minutes = (word_count / 220).max(1);
    RenderedDoc {
        html: out,
        toc,
        read_minutes,
    }
}

fn push_target(
    out: &mut String,
    heading_html: &mut String,
    in_heading: Option<HeadingLevel>,
    s: &str,
) {
    if in_heading.is_some() {
        heading_html.push_str(s);
    } else {
        out.push_str(s);
    }
}

fn heading_tag(level: HeadingLevel) -> &'static str {
    match level {
        HeadingLevel::H1 => "h1",
        HeadingLevel::H2 => "h2",
        HeadingLevel::H3 => "h3",
        HeadingLevel::H4 => "h4",
        HeadingLevel::H5 => "h5",
        HeadingLevel::H6 => "h6",
    }
}

fn render_inline_code_or_chip(
    code: &str,
    base_path: &str,
    route_map: &BTreeMap<String, String>,
) -> String {
    let trimmed = code.trim();
    let bp = base_path.trim_end_matches('/');
    let join_local = |route: &str| {
        if bp.is_empty() {
            route.to_owned()
        } else {
            format!("{bp}{route}")
        }
    };
    if let Some(rest) = trimmed.strip_prefix("ADR-")
        && rest.len() == 4
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        let needle = format!("adr/{rest}-");
        if let Some((_, local_route)) = route_map.iter().find(|(k, _)| k.starts_with(&needle)) {
            return format!(
                "<a class=\"sem-chip chip--adr\" href=\"{}\">{}</a>",
                html_escape(&join_local(local_route)),
                html_escape(trimmed)
            );
        }
        return format!(
            "<span class=\"sem-chip chip--adr\">{}</span>",
            html_escape(trimmed)
        );
    }
    if trimmed.starts_with("INV-")
        && trimmed.len() >= 8
        && trimmed.len() <= 20
        && trimmed
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
    {
        return format!(
            "<span class=\"sem-chip chip--inv\">{}</span>",
            html_escape(trimmed)
        );
    }
    if trimmed.starts_with("VER-")
        && trimmed.len() >= 8
        && trimmed.len() <= 20
        && trimmed
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
    {
        return format!(
            "<span class=\"sem-chip chip--ver\">{}</span>",
            html_escape(trimmed)
        );
    }
    if let Some(num) = trimmed.strip_prefix("FF-")
        && num.len() == 3
        && num.chars().all(|c| c.is_ascii_digit())
    {
        if let Some(local_route) = route_map.get("features/freeze.md") {
            return format!(
                "<a class=\"sem-chip chip--ff\" href=\"{}\">{}</a>",
                html_escape(&join_local(local_route)),
                html_escape(trimmed)
            );
        }
        return format!(
            "<span class=\"sem-chip chip--ff\">{}</span>",
            html_escape(trimmed)
        );
    }
    format!("<code>{}</code>", protect_emails(&html_escape(code)))
}

/// Wraps email-like tokens (`@` between host/user chars) in Cloudflare `<!--email_off-->` guards
/// so Scrape Shield never rewrites them to `/cdn-cgi/l/email-protection` under `script-src 'none'`.
pub fn protect_emails(escaped: &str) -> String {
    if !escaped.contains('@') {
        return escaped.to_owned();
    }
    format!("<!--email_off-->{escaped}<!--/email_off-->")
}

fn parse_gfm_alert(text: &str) -> Option<(&'static str, &'static str, &'static str, &str)> {
    let trimmed = text.trim_start();
    for (marker, cls, label, ic) in [
        ("[!NOTE]", "note", "Note", "sparkles"),
        ("[!TIP]", "tip", "Tip", "check"),
        ("[!IMPORTANT]", "important", "Important", "zap"),
        ("[!WARNING]", "warning", "Warning", "shield-alert"),
        ("[!CAUTION]", "caution", "Caution", "shield-alert"),
    ] {
        if let Some(rest) = trimmed.strip_prefix(marker) {
            return Some((cls, label, ic, rest.trim_start()));
        }
    }
    None
}

fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn is_url_ignorable(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || is_bidi_override(c)
        || matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}')
}

fn has_non_empty_http_host(url_lower: &str) -> bool {
    let rest = url_lower
        .strip_prefix("https://")
        .or_else(|| url_lower.strip_prefix("http://"));
    let Some(after_scheme) = rest else {
        return false;
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty()
}

pub fn sanitize_external_url(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|&c| !is_url_ignorable(c)).collect();
    if cleaned.contains('\\') {
        return "#".to_owned();
    }
    let lower = cleaned.to_ascii_lowercase();
    if has_non_empty_http_host(&lower) {
        cleaned
    } else {
        "#".to_owned()
    }
}

pub fn sanitize_href(
    raw: &str,
    source_dir: Option<&str>,
    base_path: &str,
    route_map: &BTreeMap<String, String>,
) -> String {
    // Reject ASCII/C1 control chars, whitespace, zero-width, and BiDi overrides inside URLs.
    let stripped: String = raw.chars().filter(|&c| !is_url_ignorable(c)).collect();
    let lower = stripped.to_ascii_lowercase();
    if stripped.contains('\\')
        || stripped.starts_with("//")
        || lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("file:")
        || lower.starts_with("blob:")
        || lower.starts_with("about:")
    {
        return "#".to_owned();
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return if has_non_empty_http_host(&lower) {
            stripped
        } else {
            "#".to_owned()
        };
    }
    if lower.starts_with("mailto:") || stripped.starts_with('#') {
        return stripped;
    }
    let before_delim = stripped.split(['/', '?', '#']).next().unwrap_or("");
    if before_delim.contains(':') {
        return "#".to_owned();
    }
    if let Some(dir) = source_dir {
        let (path_part, frag) = match stripped.split_once('#') {
            Some((p, f)) => (p, Some(f)),
            None => (stripped.as_str(), None),
        };
        let mut segments: Vec<&str> = dir
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        for seg in path_part.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    segments.pop();
                }
                other => segments.push(other),
            }
        }
        let resolved = segments.join("/");
        if let Some(local_route) = route_map.get(&resolved) {
            let bp = base_path.trim_end_matches('/');
            let mut url = if bp.is_empty() {
                local_route.clone()
            } else {
                format!("{bp}{local_route}")
            };
            if let Some(f) = frag {
                url.push('#');
                url.push_str(f);
            }
            return url;
        }
        let mut url = format!("https://github.com/SharbhDev/sharbh/blob/main/{resolved}");
        if let Some(f) = frag {
            url.push('#');
            url.push_str(f);
        }
        return url;
    }
    if stripped.contains(':') {
        return "#".to_owned();
    }
    stripped
}

pub fn brand_asset_dimensions(file: &str) -> (u32, u32) {
    let file = file.strip_prefix("brand/").unwrap_or(file);
    match file {
        "face.jpg" => (864, 1152),
        "trinity-banner.jpg" | "social-banner.jpg" | "hero.jpg" | "foundry-hero.jpg"
        | "prangri-hero.jpg" | "shulni-hero.jpg" => (1344, 756),
        "lockup-dark.svg" | "lockup-light.svg" => (520, 128),
        "trinity-lockup-dark.svg" | "trinity-lockup-light.svg" => (960, 220),
        "social-preview.png" => (1280, 640),
        "demo.gif" => (1280, 720),
        "emblem.jpg" | "icon.jpg" | "prangri-emblem.jpg" | "prangri-icon.jpg"
        | "shulni-emblem.jpg" | "shulni-icon.jpg" => (1024, 1024),
        "topology-dark.svg" | "topology-light.svg" => (880, 410),
        "typography-dark.svg" | "typography-light.svg" => (880, 410),
        "budgets-dark.svg" | "budgets-light.svg" => (880, 356),
        "terminal-dark.svg" | "terminal-light.svg" => (880, 360),
        "mark.svg" | "mono.svg" | "prangri-mark.svg" | "prangri-mono.svg" | "shulni-mark.svg"
        | "shulni-mono.svg" => (256, 256),
        _ => (1280, 720),
    }
}

fn rewrite_brand_asset(
    raw: &str,
    base_path: &str,
    asset_versions: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let mut clean = raw.trim();
    loop {
        if let Some(rest) = clean.strip_prefix("./") {
            clean = rest;
        } else if let Some(rest) = clean.strip_prefix("../") {
            clean = rest;
        } else {
            break;
        }
    }
    let file = clean
        .strip_prefix("brand/assets/")
        .or_else(|| clean.strip_prefix("assets/"))?;
    if file.is_empty()
        || file.starts_with('/')
        || file.contains("..")
        || file.contains(['/', '\\', '?', '#'])
        || file
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_override(c))
    {
        return None;
    }
    let ext_ok = [".svg", ".png", ".jpg", ".jpeg", ".webp", ".gif"]
        .iter()
        .any(|ext| file.to_ascii_lowercase().ends_with(ext));
    if !ext_ok {
        return None;
    }
    let bp = base_path.trim_end_matches('/');
    let mut url = if bp.is_empty() {
        format!("/assets/brand/{file}")
    } else {
        format!("{bp}/assets/brand/{file}")
    };
    let key = format!("brand/{file}");
    if let Some(ver) = asset_versions.get(&key) {
        url.push_str("?v=");
        url.push_str(ver);
    }
    Some((file.to_owned(), url))
}

fn render_image(
    url: &str,
    alt: &str,
    base_path: &str,
    asset_versions: &BTreeMap<String, String>,
) -> String {
    let lower = url.to_ascii_lowercase();
    if lower.contains("shields.io") {
        return format!("<span class=\"badge-pill\">{}</span>", html_escape(alt));
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return format!("<span class=\"badge-pill\">{}</span>", html_escape(alt));
    }
    if let Some((file, local)) = rewrite_brand_asset(url, base_path, asset_versions) {
        let (w, h) = brand_asset_dimensions(&file);
        return format!(
            "<img src=\"{}\" alt=\"{}\" width=\"{w}\" height=\"{h}\" loading=\"lazy\">",
            html_escape(&local),
            html_escape(alt)
        );
    }
    format!("<span class=\"muted\">{}</span>", html_escape(alt))
}

fn sanitize_raw_html(
    raw: &str,
    base_path: &str,
    asset_versions: &BTreeMap<String, String>,
) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("<!--") && trimmed.ends_with("-->") {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    // Strict allowlist of structural tags only; everything else is escaped.
    match lower.as_str() {
        "<picture>" | "</picture>" | "<details>" | "</details>" | "<summary>" | "</summary>"
        | "<sub>" | "</sub>" => return lower,
        _ => {}
    }
    let single_tag = trimmed.starts_with('<')
        && trimmed.ends_with('>')
        && trimmed.len() >= 2
        && !trimmed[1..].contains('<')
        && !trimmed[..trimmed.len() - 1].contains('>');
    if single_tag && lower.starts_with("<source ") && lower.ends_with('>') {
        if let Some(srcset) = extract_attr(trimmed, "srcset")
            && let Some((_, local)) = rewrite_brand_asset(&srcset, base_path, asset_versions)
        {
            let media = match extract_attr(trimmed, "media") {
                Some(m) => {
                    if m.len() > 128
                        || m.chars().any(|c| c.is_control() || is_bidi_override(c))
                        || m.to_ascii_lowercase().contains("url(")
                    {
                        return String::new();
                    }
                    format!(" media=\"{}\"", html_escape(&m))
                }
                None => String::new(),
            };
            return format!("<source{media} srcset=\"{}\">", html_escape(&local));
        }
        return String::new();
    }
    if single_tag && lower.starts_with("<img ") && lower.ends_with('>') {
        if let Some(src) = extract_attr(trimmed, "src") {
            let alt = extract_attr(trimmed, "alt").unwrap_or_default();
            return render_image(&src, &alt, base_path, asset_versions);
        }
        return String::new();
    }
    html_escape(raw)
}

fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let lower = tag.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&needle) {
        let idx = search_from + rel;
        let preceded_by_ws = idx > 0 && lower.as_bytes()[idx - 1].is_ascii_whitespace();
        if preceded_by_ws {
            let start = idx + needle.len();
            let rest = &tag[start..];
            let end = rest.find('"')?;
            return Some(rest[..end].to_owned());
        }
        search_from = idx + needle.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_raw_html_handles_multibyte_utf8_without_panicking() {
        let versions = BTreeMap::new();
        assert_eq!(sanitize_raw_html("é", "/", &versions), "é");
        assert_eq!(sanitize_raw_html("éx", "/", &versions), "éx");
        assert_eq!(sanitize_raw_html("xé", "/", &versions), "xé");
        assert_eq!(sanitize_raw_html("😀", "/", &versions), "😀");
        assert_eq!(
            sanitize_raw_html("é<script>x</script>é", "/", &versions),
            "é&lt;script&gt;x&lt;/script&gt;é"
        );
    }
}
