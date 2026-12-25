//! Canonical `pitch/deck.yaml` and `pitch/script.yaml` loader and compliance validator.

use crate::error::PitchError;
use crate::{hardened_git_cmd, read_regular_utf8_capped};
use srx_docgen::check::check_public_jargon_text;
use srx_docgen::scan::{RepoFacts, scan_repo};
use srx_research::sha256::sha256_hex;
use srx_track::json::JsonValue;
use srx_track::yaml::parse_yaml;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};

pub const MAX_TEXT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SVG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DiligenceRef {
    pub label: String,
    pub href: String,
}

#[derive(Debug, Clone)]
pub struct PitchSlide {
    pub id: String,
    pub layout: String,
    pub title: String,
    pub lead: String,
    pub epistemic_tier: String,
    pub hero_visual: String,
    pub hero_alt: String,
    pub telemetry_refs: Vec<String>,
    pub bullets: Vec<String>,
    pub diligence_refs: Vec<DiligenceRef>,
    pub svg_path: PathBuf,
    pub svg_content: String,
}

#[derive(Debug, Clone)]
pub struct PitchDeck {
    pub disclaimer: String,
    pub legal_scope_note: String,
    pub contact_email: String,
    pub slides: Vec<PitchSlide>,
}

#[derive(Debug, Clone)]
pub struct CaptionCue {
    pub start_sec: u32,
    pub end_sec: u32,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct SlideScript {
    pub slide_id: String,
    pub duration_sec: u32,
    pub narration: String,
    pub script_sha256: String,
    pub captions: Vec<CaptionCue>,
}

#[derive(Debug, Clone)]
pub struct PitchScript {
    pub slides: Vec<SlideScript>,
}

#[derive(Debug, Clone)]
pub struct LoadedPitch {
    pub deck: PitchDeck,
    pub script: PitchScript,
    pub facts: RepoFacts,
    pub git_sha: String,
}

impl LoadedPitch {
    #[must_use]
    pub fn resolve_fact(&self, key: &str) -> (&'static str, String) {
        match key {
            "facts.version" => ("Version", self.facts.version.clone()),
            "facts.dossier_count" => ("Tool Audits", self.facts.dossiers.total.to_string()),
            "facts.adr_count" => ("ADRs", self.facts.adrs.len().to_string()),
            "facts.paper_count" => ("Papers", self.facts.paper_count.to_string()),
            "facts.crate_total" => ("Planned Crates", self.facts.roadmap.total.to_string()),
            "facts.git_sha" => ("Snapshot", self.git_sha.chars().take(7).collect()),
            _ => ("Metric", "N/A".to_owned()),
        }
    }

    #[must_use]
    pub fn script_for(&self, slide_id: &str) -> Option<&SlideScript> {
        self.script.slides.iter().find(|s| s.slide_id == slide_id)
    }

    /// Returns all unique characters that appear in deck copy and narration (for font glyph coverage checks).
    #[must_use]
    pub fn used_chars(&self) -> BTreeSet<char> {
        let mut chars = BTreeSet::new();
        for s in [
            self.deck.disclaimer.as_str(),
            self.deck.legal_scope_note.as_str(),
            self.deck.contact_email.as_str(),
        ] {
            chars.extend(s.chars());
        }
        for slide in &self.deck.slides {
            for s in [
                slide.title.as_str(),
                slide.lead.as_str(),
                slide.hero_alt.as_str(),
            ] {
                chars.extend(s.chars());
            }
            for b in &slide.bullets {
                chars.extend(b.chars());
            }
            for r in &slide.diligence_refs {
                chars.extend(r.label.chars());
            }
        }
        for sc in &self.script.slides {
            chars.extend(sc.narration.chars());
            for c in &sc.captions {
                chars.extend(c.text.chars());
            }
        }
        chars
    }
}

#[must_use]
pub fn format_epistemic_label(tier: &str) -> &'static str {
    match tier {
        "shipped_001" => "Shipped 0.0.1",
        "target_budget" => "Target Budget",
        "target_model_pre_revenue" => "Target Model - Pre-Revenue",
        "product_concept" => "Product Concept",
        "gated_rd" => "Gated R&D",
        _ => "Target Model",
    }
}

pub fn load_pitch(repo_root: &Path) -> Result<LoadedPitch, PitchError> {
    let deck_path = repo_root.join("pitch/deck.yaml");
    let script_path = repo_root.join("pitch/script.yaml");
    let deck_raw = read_regular_utf8_capped(&deck_path, MAX_TEXT_BYTES)?;
    let script_raw = read_regular_utf8_capped(&script_path, MAX_TEXT_BYTES)?;

    // Run Reg D solicitation and public-jargon lint across both YAML sources.
    check_compliance("pitch/deck.yaml", &deck_raw)?;
    check_compliance("pitch/script.yaml", &script_raw)?;

    let deck = parse_deck(repo_root, &deck_raw)?;
    let script = parse_script(&script_raw)?;
    verify_deck_script_alignment(&deck, &script)?;

    let facts = scan_repo(repo_root)?;
    let git_sha = resolve_git_sha(repo_root);
    Ok(LoadedPitch {
        deck,
        script,
        facts,
        git_sha,
    })
}

pub fn check_compliance(rel: &str, text: &str) -> Result<(), PitchError> {
    let violations = check_public_jargon_text(rel, text);
    if let Some(first) = violations.first() {
        return Err(PitchError::ComplianceViolation(format!(
            "{}:{} [{}] {}",
            first.file, first.line, first.code, first.message
        )));
    }
    Ok(())
}

pub fn parse_deck(repo_root: &Path, raw: &str) -> Result<PitchDeck, PitchError> {
    let val =
        parse_yaml(raw).map_err(|e| PitchError::InvalidSpec(format!("pitch/deck.yaml: {e}")))?;
    let schema_version = val.get_i64("schema_version").unwrap_or(0);
    if schema_version != 1 {
        return Err(PitchError::InvalidSpec(format!(
            "pitch/deck.yaml: expected schema_version 1, got {schema_version}."
        )));
    }
    let disclaimer = req_str(&val, "disclaimer", "pitch/deck.yaml")?;
    let legal_scope_note = req_str(&val, "legal_scope_note", "pitch/deck.yaml")?;
    let contact_email = req_str(&val, "contact_email", "pitch/deck.yaml")?;
    let slides_val = val.get_array("slides").ok_or_else(|| {
        PitchError::InvalidSpec("pitch/deck.yaml: missing slides array.".to_owned())
    })?;
    if slides_val.is_empty() {
        return Err(PitchError::InvalidSpec(
            "pitch/deck.yaml: slides array must not be empty.".to_owned(),
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut slides = Vec::with_capacity(slides_val.len());
    for (idx, item) in slides_val.iter().enumerate() {
        let ctx = format!("pitch/deck.yaml slides[{idx}]");
        let id = req_str(item, "id", &ctx)?;
        if !is_safe_slug(&id) {
            return Err(PitchError::InvalidSpec(format!(
                "{ctx}: invalid slide id '{id}'."
            )));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(PitchError::InvalidSpec(format!(
                "{ctx}: duplicate slide id '{id}'."
            )));
        }
        let layout = req_str(item, "layout", &ctx)?;
        if !matches!(
            layout.as_str(),
            "hero_split"
                | "problem_grid"
                | "architecture_flow"
                | "traction_honest"
                | "business_model"
                | "labs_trinity"
        ) {
            return Err(PitchError::InvalidSpec(format!(
                "{ctx}: unsupported layout '{layout}'."
            )));
        }
        let epistemic_tier = req_str(item, "epistemic_tier", &ctx)?;
        if !matches!(
            epistemic_tier.as_str(),
            "shipped_001"
                | "target_budget"
                | "target_model_pre_revenue"
                | "product_concept"
                | "gated_rd"
        ) {
            return Err(PitchError::InvalidSpec(format!(
                "{ctx}: unsupported epistemic_tier '{epistemic_tier}'."
            )));
        }
        let title = req_str(item, "title", &ctx)?;
        let lead = req_str(item, "lead", &ctx)?;
        let hero_visual = req_str(item, "hero_visual", &ctx)?;
        let hero_alt = req_str(item, "hero_alt", &ctx)?;

        let svg_rel = hero_visual.strip_prefix("assets/pitch/").ok_or_else(|| {
            PitchError::InvalidSpec(format!(
                "{ctx}: hero_visual '{hero_visual}' must live under assets/pitch/."
            ))
        })?;
        if svg_rel.is_empty()
            || !svg_rel.ends_with(".svg")
            || svg_rel.contains('/')
            || svg_rel.contains('\\')
            || svg_rel.contains("..")
            || svg_rel.contains(':')
            || svg_rel.chars().any(char::is_control)
        {
            return Err(PitchError::InvalidSpec(format!(
                "{ctx}: unsafe hero_visual filename '{hero_visual}'."
            )));
        }
        let svg_path = repo_root.join("pitch/assets").join(svg_rel);
        let svg_content = read_regular_utf8_capped(&svg_path, MAX_SVG_BYTES)?;
        sanitize_svg(&svg_path, &svg_content)?;
        if let Some(stem) = svg_rel.strip_suffix(".svg")
            && !stem.ends_with("-light")
        {
            let light_rel = format!("{stem}-light.svg");
            let light_svg_path = repo_root.join("pitch/assets").join(&light_rel);
            match std::fs::symlink_metadata(&light_svg_path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(PitchError::InvalidSpec(format!(
                        "{ctx}: missing paired light SVG 'pitch/assets/{light_rel}' for '{hero_visual}'."
                    )));
                }
                Err(err) => return Err(PitchError::Io(err)),
                Ok(_) => {}
            }
            let light_svg_content = read_regular_utf8_capped(&light_svg_path, MAX_SVG_BYTES)?;
            sanitize_svg(&light_svg_path, &light_svg_content)?;
        }

        let mut telemetry_refs = Vec::new();
        if let Some(arr) = item.get_array("telemetry_refs") {
            for tv in arr {
                let key = tv.as_str().ok_or_else(|| {
                    PitchError::InvalidSpec(format!(
                        "{ctx}: telemetry_refs entry must be a string."
                    ))
                })?;
                if !matches!(
                    key,
                    "facts.version"
                        | "facts.dossier_count"
                        | "facts.adr_count"
                        | "facts.paper_count"
                        | "facts.crate_total"
                        | "facts.git_sha"
                ) {
                    return Err(PitchError::InvalidSpec(format!(
                        "{ctx}: unsupported telemetry_refs key '{key}'."
                    )));
                }
                telemetry_refs.push(key.to_owned());
            }
        }

        let mut bullets = Vec::new();
        if let Some(arr) = item.get_array("bullets") {
            for bv in arr {
                let text = bv.as_str().ok_or_else(|| {
                    PitchError::InvalidSpec(format!("{ctx}: bullet must be a string."))
                })?;
                bullets.push(text.to_owned());
            }
        }

        let mut diligence_refs = Vec::new();
        if let Some(arr) = item.get_array("diligence_refs") {
            for (ridx, rv) in arr.iter().enumerate() {
                let rctx = format!("{ctx}.diligence_refs[{ridx}]");
                let href = req_str(rv, "href", &rctx)?;
                validate_diligence_href(&href, &rctx)?;
                diligence_refs.push(DiligenceRef {
                    label: req_str(rv, "label", &rctx)?,
                    href,
                });
            }
        }

        slides.push(PitchSlide {
            id,
            layout,
            title,
            lead,
            epistemic_tier,
            hero_visual,
            hero_alt,
            telemetry_refs,
            bullets,
            diligence_refs,
            svg_path,
            svg_content,
        });
    }

    Ok(PitchDeck {
        disclaimer,
        legal_scope_note,
        contact_email,
        slides,
    })
}

pub fn parse_script(raw: &str) -> Result<PitchScript, PitchError> {
    let val =
        parse_yaml(raw).map_err(|e| PitchError::InvalidSpec(format!("pitch/script.yaml: {e}")))?;
    let schema_version = val.get_i64("schema_version").unwrap_or(0);
    if schema_version != 1 {
        return Err(PitchError::InvalidSpec(format!(
            "pitch/script.yaml: expected schema_version 1, got {schema_version}."
        )));
    }
    let slides_val = val.get_array("slides").ok_or_else(|| {
        PitchError::InvalidSpec("pitch/script.yaml: missing slides array.".to_owned())
    })?;
    let mut slides = Vec::with_capacity(slides_val.len());
    let mut seen = BTreeSet::new();

    for (idx, item) in slides_val.iter().enumerate() {
        let ctx = format!("pitch/script.yaml slides[{idx}]");
        let slide_id = req_str(item, "slide_id", &ctx)?;
        if !is_safe_slug(&slide_id) || !seen.insert(slide_id.clone()) {
            return Err(PitchError::InvalidSpec(format!(
                "{ctx}: invalid or duplicate slide_id '{slide_id}'."
            )));
        }
        let duration_i64 = item.get_i64("duration_sec").unwrap_or(0);
        let duration_sec = u32::try_from(duration_i64)
            .ok()
            .filter(|&d| d > 0 && d <= 600)
            .ok_or_else(|| {
                PitchError::InvalidSpec(format!(
                    "{ctx}: duration_sec must be in 1..=600, got {duration_i64}."
                ))
            })?;
        let narration = req_str(item, "narration", &ctx)?;
        let norm_narration = narration.split_whitespace().collect::<Vec<_>>().join(" ");
        let script_sha256 = sha256_hex(norm_narration.as_bytes());

        let cues_val = item
            .get_array("captions")
            .ok_or_else(|| PitchError::InvalidSpec(format!("{ctx}: missing captions array.")))?;
        if cues_val.is_empty() {
            return Err(PitchError::InvalidSpec(format!(
                "{ctx}: captions array must not be empty."
            )));
        }
        let mut captions = Vec::with_capacity(cues_val.len());
        let mut prev_end = 0u32;
        for (cidx, cv) in cues_val.iter().enumerate() {
            let cctx = format!("{ctx}.captions[{cidx}]");
            let start_i64 = cv.get_i64("start_sec").unwrap_or(-1);
            let end_i64 = cv.get_i64("end_sec").unwrap_or(-1);
            let start_sec = u32::try_from(start_i64).map_err(|_| {
                PitchError::InvalidSpec(format!("{cctx}: invalid start_sec {start_i64}."))
            })?;
            let end_sec = u32::try_from(end_i64).map_err(|_| {
                PitchError::InvalidSpec(format!("{cctx}: invalid end_sec {end_i64}."))
            })?;
            if start_sec < prev_end || end_sec <= start_sec || end_sec > duration_sec {
                return Err(PitchError::InvalidSpec(format!(
                    "{cctx}: cue range {start_sec}..{end_sec} must be ordered and within 0..={duration_sec}."
                )));
            }
            prev_end = end_sec;
            let text = req_str(cv, "text", &cctx)?;
            captions.push(CaptionCue {
                start_sec,
                end_sec,
                text,
            });
        }
        slides.push(SlideScript {
            slide_id,
            duration_sec,
            narration,
            script_sha256,
            captions,
        });
    }

    Ok(PitchScript { slides })
}

fn verify_deck_script_alignment(deck: &PitchDeck, script: &PitchScript) -> Result<(), PitchError> {
    if deck.slides.len() != script.slides.len() {
        return Err(PitchError::InvalidSpec(format!(
            "Slide count mismatch: deck.yaml has {} slides, script.yaml has {}.",
            deck.slides.len(),
            script.slides.len()
        )));
    }
    let script_map: BTreeMap<&str, &SlideScript> = script
        .slides
        .iter()
        .map(|s| (s.slide_id.as_str(), s))
        .collect();
    for (idx, slide) in deck.slides.iter().enumerate() {
        if !script_map.contains_key(slide.id.as_str()) {
            return Err(PitchError::InvalidSpec(format!(
                "pitch/script.yaml missing entry for slide '{}'.",
                slide.id
            )));
        }
        if script.slides[idx].slide_id != slide.id {
            return Err(PitchError::InvalidSpec(format!(
                "Slide order mismatch at index {idx}: deck has '{}', script has '{}'.",
                slide.id, script.slides[idx].slide_id
            )));
        }
    }
    Ok(())
}

pub fn sanitize_svg(path: &Path, content: &str) -> Result<(), PitchError> {
    let trimmed = content.trim();
    let has_open =
        trimmed.starts_with("<svg") || (trimmed.starts_with("<?xml") && trimmed.contains("<svg"));
    let has_close = trimmed.ends_with("</svg>");
    if !has_open || !has_close {
        return Err(PitchError::InvalidSpec(format!(
            "{}: missing <svg> root element.",
            path.display()
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    let cleaned_ns = lower
        .replace(r#"xmlns="http://www.w3.org/2000/svg""#, "")
        .replace("xmlns='http://www.w3.org/2000/svg'", "");
    for banned in [
        "<script",
        "<!doctype",
        "<!entity",
        "<!element",
        "<![cdata[",
        "<iframe",
        "<object",
        "<embed",
        "<animate",
        "<set",
        "foreignobject",
        "xlink:href",
        "<?xml-stylesheet",
        "http://",
        "https://",
        "file://",
        "data:",
        "javascript:",
        "vbscript:",
    ] {
        if cleaned_ns.contains(banned) {
            return Err(PitchError::ComplianceViolation(format!(
                "{}: forbidden token '{banned}' in SVG.",
                path.display()
            )));
        }
    }
    if has_inline_svg_event_handler(&lower) {
        return Err(PitchError::ComplianceViolation(format!(
            "{}: forbidden inline SVG event handler in SVG.",
            path.display()
        )));
    }
    Ok(())
}

fn has_inline_svg_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if (bytes[i].is_ascii_whitespace() || matches!(bytes[i], b'/' | b'"' | b'\''))
            && bytes[i + 1] == b'o'
            && bytes[i + 2] == b'n'
        {
            let mut j = i + 3;
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let after_ident = j;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if after_ident > start && bytes.get(j) == Some(&b'=') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn resolve_git_sha(repo_root: &Path) -> String {
    if let Ok(env_sha) = env::var("SRX_GIT_SHA") {
        let trimmed = env_sha.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return trimmed.chars().take(7).collect();
        }
    }
    let mut cmd = hardened_git_cmd(repo_root);
    cmd.args(["rev-parse", "--short=7", "HEAD"]);
    if let Ok(out) = crate::run_command_bounded(
        &mut cmd,
        None,
        crate::GIT_CMD_TIMEOUT,
        4_096,
        crate::MAX_CMD_STDERR_BYTES,
    ) && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return text;
        }
    }
    "unknown".to_owned()
}

fn req_str(val: &JsonValue, key: &str, ctx: &str) -> Result<String, PitchError> {
    let raw = val
        .get_str(key)
        .ok_or_else(|| PitchError::InvalidSpec(format!("{ctx}: missing string field '{key}'.")))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PitchError::InvalidSpec(format!(
            "{ctx}: field '{key}' must not be empty."
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_diligence_href(href: &str, ctx: &str) -> Result<(), PitchError> {
    if href.len() > 512
        || href.chars().any(char::is_control)
        || href.contains('\\')
        || href.contains("..")
    {
        return Err(PitchError::InvalidSpec(format!(
            "{ctx}: unsafe diligence href '{href}'."
        )));
    }
    let valid_relative = href.starts_with('/') && !href.starts_with("//");
    let valid_https = href
        .strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
    if !valid_relative && !valid_https {
        return Err(PitchError::InvalidSpec(format!(
            "{ctx}: diligence href '{href}' must be site-relative or https://."
        )));
    }
    Ok(())
}

pub fn is_safe_slug(slug: &str) -> bool {
    !slug.is_empty()
        && !slug.contains("..")
        && !slug.contains('/')
        && !slug.contains('\\')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_svg_blocks_xxe_event_handlers_ns_spoof_and_active_tags() {
        let p = Path::new("slide.svg");
        assert!(sanitize_svg(p, r#"<svg xmlns="http://www.w3.org/2000/svg"></svg>"#).is_ok());
        for bad in [
            r#"<svg xmlns="http://www.w3.org/2000/svg" onmouseover="alert(1)"></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" onload = "x"></svg>"#,
            r#"<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg.evil.com"></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><animate onbegin="x"/></svg>"#,
            r##"<svg xmlns="http://www.w3.org/2000/svg"><use xlink:href="#x"/></svg>"##,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><iframe src="a"/></svg>"#,
        ] {
            assert!(
                sanitize_svg(p, bad).is_err(),
                "expected SVG rejection for {bad}"
            );
        }
    }

    #[test]
    fn diligence_href_allows_site_relative_and_https_and_rejects_unsafe_schemes() {
        assert!(validate_diligence_href("/docs/guides/proof/", "ctx").is_ok());
        assert!(validate_diligence_href("https://sharbh.dev/proof", "ctx").is_ok());
        for bad in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "//evil.example/x",
            "/docs/../secret",
            "/docs/foo\nbar",
        ] {
            assert!(
                validate_diligence_href(bad, "ctx").is_err(),
                "expected href rejection for {bad:?}"
            );
        }
    }
}
