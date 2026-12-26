//! Pure-Rust bounded YAML subset codecs for Whiteboards and PDF ink sidecars (`FF-235`).
//!
//! Unconditional `wasm32`-clean, zero external YAML crates, zero anchors/aliases, zero `std::fs`.

use serde::{Deserialize, Serialize};

/// Hard byte ceiling for one whiteboard YAML file (`2 MiB`).
pub const MAX_WHITEBOARD_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling on shapes inside one whiteboard document.
pub const MAX_WHITEBOARD_SHAPES: usize = 2_000;
/// Hard byte ceiling for one PDF annotation sidecar YAML file (`1 MiB`).
pub const MAX_PDF_ANNOT_BYTES: usize = 1024 * 1024;
/// Hard ceiling on annotations inside one PDF sidecar document.
pub const MAX_PDF_ANNOTATIONS: usize = 1_000;

/// Supported whiteboard shape variants stored in `whiteboards/<slug>.srx-board.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhiteboardShapeKind {
    Rect,
    Text,
    Connector,
    PageEmbed,
    BlockEmbed,
}

impl WhiteboardShapeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rect => "rect",
            Self::Text => "text",
            Self::Connector => "connector",
            Self::PageEmbed => "page_embed",
            Self::BlockEmbed => "block_embed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "rect" => Ok(Self::Rect),
            "text" => Ok(Self::Text),
            "connector" => Ok(Self::Connector),
            "page_embed" => Ok(Self::PageEmbed),
            "block_embed" => Ok(Self::BlockEmbed),
            other => Err(format!("unknown whiteboard shape kind '{other}'")),
        }
    }
}

/// One vector shape inside a [`WhiteboardDocument`], using integer basis points (`0..=10_000`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhiteboardShape {
    pub id: String,
    pub kind: WhiteboardShapeKind,
    pub x_bp: u16,
    pub y_bp: u16,
    pub w_bp: u16,
    pub h_bp: u16,
    pub label: String,
    pub target: String,
}

/// Canonical pure-Rust whiteboard document persisted under `whiteboards/<slug>.srx-board.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhiteboardDocument {
    pub version: u32,
    pub title: String,
    pub shapes: Vec<WhiteboardShape>,
}

/// Supported PDF sidecar annotation kinds stored in `assets/<stem>.pdf.annot.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfAnnotKind {
    Highlight,
    InkStroke,
    StickyNote,
}

impl PdfAnnotKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Highlight => "highlight",
            Self::InkStroke => "ink_stroke",
            Self::StickyNote => "sticky_note",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "highlight" => Ok(Self::Highlight),
            "ink_stroke" => Ok(Self::InkStroke),
            "sticky_note" => Ok(Self::StickyNote),
            other => Err(format!("unknown pdf annotation kind '{other}'")),
        }
    }
}

/// One immutable-PDF sidecar annotation record using integer basis points (`0..=10_000`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfAnnotation {
    pub id: String,
    pub page: u32,
    pub kind: PdfAnnotKind,
    pub x_bp: u16,
    pub y_bp: u16,
    pub w_bp: u16,
    pub h_bp: u16,
    pub color: String,
    pub note_redacted: String,
}

/// Sidecar annotation file stored beside a read-only PDF under `assets/<stem>.pdf.annot.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfAnnotationSidecar {
    pub version: u32,
    pub pdf_stem: String,
    pub annotations: Vec<PdfAnnotation>,
}

const fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_windows_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_safe_slug(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.trim() != raw
        || raw == "."
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.ends_with(' ')
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.to_ascii_lowercase().ends_with(".svg")
        || is_windows_reserved(raw)
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(format!("invalid {label} '{raw}'"));
    }
    Ok(())
}

/// Validates `slug` and returns `whiteboards/<slug>.srx-board.yaml`.
pub fn whiteboard_rel_path(slug: &str) -> Result<String, String> {
    validate_safe_slug(slug, "whiteboard slug")?;
    Ok(format!("whiteboards/{slug}.srx-board.yaml"))
}

/// Validates `stem` and returns `assets/<stem>.pdf.annot.yaml`.
pub fn pdf_annot_rel_path(stem: &str) -> Result<String, String> {
    validate_safe_slug(stem, "pdf stem")?;
    Ok(format!("assets/{stem}.pdf.annot.yaml"))
}

fn quote_yaml(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch.is_control() && ch != '\t' && ch != '\n' {
            continue;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn unquote_yaml(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('&') || trimmed.starts_with('*') || trimmed.starts_with('!') {
        return Err("YAML anchors, aliases, and custom tags are forbidden".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err("unterminated double-quoted YAML string".to_owned());
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => return Err(format!("unsupported YAML escape '\\{other}'")),
                    None => return Err("dangling escape in YAML string".to_owned()),
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else {
        Ok(trimmed.to_owned())
    }
}

fn parse_kv(line: &str) -> Result<(&str, &str), String> {
    let Some((k, v)) = line.split_once(':') else {
        return Err(format!("expected key: value YAML line, got '{line}'"));
    };
    Ok((k.trim(), v.trim()))
}

fn reject_svg_or_script_payload(text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("<svg") || lower.contains("<script") || lower.contains("javascript:") {
        return Err("SVG or executable script payloads are forbidden".to_owned());
    }
    Ok(())
}

/// Renders a [`WhiteboardDocument`] into canonical bounded YAML.
pub fn render_whiteboard_yaml(doc: &WhiteboardDocument) -> Result<String, String> {
    use std::fmt::Write;
    if doc.shapes.len() > MAX_WHITEBOARD_SHAPES {
        return Err(format!(
            "whiteboard shapes {} exceed cap {MAX_WHITEBOARD_SHAPES}",
            doc.shapes.len()
        ));
    }
    reject_svg_or_script_payload(&doc.title)?;
    let mut out = String::new();
    let _ = writeln!(out, "version: {}", doc.version);
    let _ = writeln!(out, "title: {}", quote_yaml(&doc.title));
    if doc.shapes.is_empty() {
        out.push_str("shapes: []\n");
    } else {
        out.push_str("shapes:\n");
        for s in &doc.shapes {
            reject_svg_or_script_payload(&s.label)?;
            reject_svg_or_script_payload(&s.target)?;
            let _ = writeln!(out, "  - id: {}", quote_yaml(&s.id));
            let _ = writeln!(out, "    kind: {}", s.kind.as_str());
            let _ = writeln!(out, "    x_bp: {}", s.x_bp.min(10_000));
            let _ = writeln!(out, "    y_bp: {}", s.y_bp.min(10_000));
            let _ = writeln!(out, "    w_bp: {}", s.w_bp.min(10_000));
            let _ = writeln!(out, "    h_bp: {}", s.h_bp.min(10_000));
            let _ = writeln!(out, "    label: {}", quote_yaml(&s.label));
            let _ = writeln!(out, "    target: {}", quote_yaml(&s.target));
        }
    }
    if out.len() > MAX_WHITEBOARD_BYTES {
        return Err(format!(
            "whiteboard YAML {} bytes exceeds cap {MAX_WHITEBOARD_BYTES}",
            out.len()
        ));
    }
    Ok(out)
}

/// Parses and validates a canonical whiteboard YAML document.
pub fn parse_whiteboard_yaml(raw: &str) -> Result<WhiteboardDocument, String> {
    if raw.len() > MAX_WHITEBOARD_BYTES {
        return Err(format!(
            "whiteboard YAML {} bytes exceeds cap {MAX_WHITEBOARD_BYTES}",
            raw.len()
        ));
    }
    let mut version: Option<u32> = None;
    let mut title = String::new();
    let mut shapes: Vec<WhiteboardShape> = Vec::new();
    let mut current: Option<WhiteboardShape> = None;
    let mut in_shapes = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("<<:") || trimmed.starts_with('&') || trimmed.starts_with('*') {
            return Err("YAML anchors, aliases, and merge keys are forbidden".to_owned());
        }
        if !line.starts_with(' ') {
            if let Some(shape) = current.take() {
                shapes.push(shape);
            }
            let (k, v) = parse_kv(trimmed)?;
            match k {
                "version" => {
                    version = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("invalid version integer '{v}'"))?,
                    );
                    in_shapes = false;
                }
                "title" => {
                    let parsed = unquote_yaml(v)?;
                    reject_svg_or_script_payload(&parsed)?;
                    title = parsed;
                    in_shapes = false;
                }
                "shapes" => {
                    if v == "[]" {
                        in_shapes = false;
                    } else if v.is_empty() {
                        in_shapes = true;
                    } else {
                        return Err(format!("invalid shapes header '{v}'"));
                    }
                }
                other => return Err(format!("unknown whiteboard key '{other}'")),
            }
        } else if in_shapes {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                if let Some(shape) = current.take() {
                    shapes.push(shape);
                }
                if shapes.len() >= MAX_WHITEBOARD_SHAPES {
                    return Err(format!(
                        "whiteboard shapes exceed cap {MAX_WHITEBOARD_SHAPES}"
                    ));
                }
                let mut shape = WhiteboardShape {
                    id: String::new(),
                    kind: WhiteboardShapeKind::Rect,
                    x_bp: 0,
                    y_bp: 0,
                    w_bp: 1_000,
                    h_bp: 600,
                    label: String::new(),
                    target: String::new(),
                };
                let (k, v) = parse_kv(rest)?;
                apply_shape_field(&mut shape, k, v)?;
                current = Some(shape);
            } else if let Some(shape) = current.as_mut() {
                let (k, v) = parse_kv(trimmed)?;
                apply_shape_field(shape, k, v)?;
            } else {
                return Err(format!("unexpected indented whiteboard line '{trimmed}'"));
            }
        } else {
            return Err(format!(
                "unexpected indented line outside shapes: '{trimmed}'"
            ));
        }
    }
    if let Some(shape) = current.take() {
        shapes.push(shape);
    }
    if shapes.len() > MAX_WHITEBOARD_SHAPES {
        return Err(format!(
            "whiteboard shapes exceed cap {MAX_WHITEBOARD_SHAPES}"
        ));
    }
    Ok(WhiteboardDocument {
        version: version.unwrap_or(1),
        title,
        shapes,
    })
}

fn apply_shape_field(shape: &mut WhiteboardShape, key: &str, val: &str) -> Result<(), String> {
    match key {
        "id" => shape.id = unquote_yaml(val)?,
        "kind" => shape.kind = WhiteboardShapeKind::parse(&unquote_yaml(val)?)?,
        "x_bp" => shape.x_bp = parse_bp(val, "x_bp")?,
        "y_bp" => shape.y_bp = parse_bp(val, "y_bp")?,
        "w_bp" => shape.w_bp = parse_bp(val, "w_bp")?,
        "h_bp" => shape.h_bp = parse_bp(val, "h_bp")?,
        "label" => {
            let s = unquote_yaml(val)?;
            reject_svg_or_script_payload(&s)?;
            shape.label = s;
        }
        "target" => {
            let s = unquote_yaml(val)?;
            reject_svg_or_script_payload(&s)?;
            shape.target = s;
        }
        other => return Err(format!("unknown whiteboard shape key '{other}'")),
    }
    Ok(())
}

fn parse_bp(val: &str, field: &str) -> Result<u16, String> {
    let parsed = val
        .parse::<u16>()
        .map_err(|_| format!("invalid integer for {field}: '{val}'"))?;
    if parsed > 10_000 {
        return Err(format!("{field} {parsed} exceeds 10000 bp"));
    }
    Ok(parsed)
}

/// Passively imports a Logseq `.edn` whiteboard file into a [`WhiteboardDocument`].
///
/// Strips executable `:script`, `:custom-js`, `:html`, and SVG nodes and reports warnings.
pub fn import_logseq_edn_whiteboard(
    title: &str,
    edn_raw: &str,
) -> Result<(WhiteboardDocument, Vec<String>), String> {
    if edn_raw.len() > MAX_WHITEBOARD_BYTES {
        return Err(format!(
            "EDN whiteboard {} bytes exceeds cap {MAX_WHITEBOARD_BYTES}",
            edn_raw.len()
        ));
    }
    let mut warnings = Vec::new();
    let mut shapes = Vec::new();
    let mut shape_seq = 0usize;

    for raw_line in edn_raw.lines() {
        let trimmed = raw_line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(":script")
            || lower.contains(":custom-js")
            || lower.contains(":custom.js")
            || lower.contains(":html")
            || lower.contains("<script")
            || lower.contains("<svg")
            || lower.contains("javascript:")
        {
            warnings.push(format!(
                "stripped unsafe EDN whiteboard entry: {}",
                trimmed.chars().take(64).collect::<String>()
            ));
            continue;
        }
        if let Some(idx) = trimmed.find(":text \"") {
            if shapes.len() >= MAX_WHITEBOARD_SHAPES {
                warnings.push("truncated EDN whiteboard at shape cap".to_owned());
                break;
            }
            let after = &trimmed[idx + 7..];
            let label: String = after.chars().take_while(|c| *c != '"').collect();
            shape_seq = shape_seq.saturating_add(1);
            let y = u16::try_from((shape_seq.saturating_mul(600)) % 9_000).unwrap_or(0);
            shapes.push(WhiteboardShape {
                id: format!("edn-{shape_seq}"),
                kind: WhiteboardShapeKind::Text,
                x_bp: 500,
                y_bp: y,
                w_bp: 2_500,
                h_bp: 600,
                label,
                target: String::new(),
            });
        } else if let Some(idx) = trimmed.find(":page-name \"") {
            if shapes.len() >= MAX_WHITEBOARD_SHAPES {
                warnings.push("truncated EDN whiteboard at shape cap".to_owned());
                break;
            }
            let after = &trimmed[idx + 12..];
            let target: String = after.chars().take_while(|c| *c != '"').collect();
            shape_seq = shape_seq.saturating_add(1);
            let y = u16::try_from((shape_seq.saturating_mul(600)) % 9_000).unwrap_or(0);
            shapes.push(WhiteboardShape {
                id: format!("edn-{shape_seq}"),
                kind: WhiteboardShapeKind::PageEmbed,
                x_bp: 3_500,
                y_bp: y,
                w_bp: 3_000,
                h_bp: 800,
                label: target.clone(),
                target,
            });
        }
    }

    Ok((
        WhiteboardDocument {
            version: 1,
            title: title.to_owned(),
            shapes,
        },
        warnings,
    ))
}

/// Renders a [`PdfAnnotationSidecar`] into canonical bounded YAML.
pub fn render_pdf_annot_yaml(sidecar: &PdfAnnotationSidecar) -> Result<String, String> {
    use std::fmt::Write;
    validate_safe_slug(&sidecar.pdf_stem, "pdf stem")?;
    if sidecar.annotations.len() > MAX_PDF_ANNOTATIONS {
        return Err(format!(
            "pdf annotations {} exceed cap {MAX_PDF_ANNOTATIONS}",
            sidecar.annotations.len()
        ));
    }
    let mut out = String::new();
    let _ = writeln!(out, "version: {}", sidecar.version);
    let _ = writeln!(out, "pdf_stem: {}", quote_yaml(&sidecar.pdf_stem));
    if sidecar.annotations.is_empty() {
        out.push_str("annotations: []\n");
    } else {
        out.push_str("annotations:\n");
        for a in &sidecar.annotations {
            reject_svg_or_script_payload(&a.note_redacted)?;
            let _ = writeln!(out, "  - id: {}", quote_yaml(&a.id));
            let _ = writeln!(out, "    page: {}", a.page);
            let _ = writeln!(out, "    kind: {}", a.kind.as_str());
            let _ = writeln!(out, "    x_bp: {}", a.x_bp.min(10_000));
            let _ = writeln!(out, "    y_bp: {}", a.y_bp.min(10_000));
            let _ = writeln!(out, "    w_bp: {}", a.w_bp.min(10_000));
            let _ = writeln!(out, "    h_bp: {}", a.h_bp.min(10_000));
            let _ = writeln!(out, "    color: {}", quote_yaml(&a.color));
            let _ = writeln!(out, "    note_redacted: {}", quote_yaml(&a.note_redacted));
        }
    }
    if out.len() > MAX_PDF_ANNOT_BYTES {
        return Err(format!(
            "pdf annotation YAML {} bytes exceeds cap {MAX_PDF_ANNOT_BYTES}",
            out.len()
        ));
    }
    Ok(out)
}

/// Parses and validates a canonical PDF sidecar annotation YAML document.
pub fn parse_pdf_annot_yaml(raw: &str) -> Result<PdfAnnotationSidecar, String> {
    if raw.len() > MAX_PDF_ANNOT_BYTES {
        return Err(format!(
            "pdf annotation YAML {} bytes exceeds cap {MAX_PDF_ANNOT_BYTES}",
            raw.len()
        ));
    }
    let mut version: Option<u32> = None;
    let mut pdf_stem = String::new();
    let mut annotations: Vec<PdfAnnotation> = Vec::new();
    let mut current: Option<PdfAnnotation> = None;
    let mut in_annots = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("<<:") || trimmed.starts_with('&') || trimmed.starts_with('*') {
            return Err("YAML anchors, aliases, and merge keys are forbidden".to_owned());
        }
        if !line.starts_with(' ') {
            if let Some(a) = current.take() {
                annotations.push(a);
            }
            let (k, v) = parse_kv(trimmed)?;
            match k {
                "version" => {
                    version = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("invalid version integer '{v}'"))?,
                    );
                    in_annots = false;
                }
                "pdf_stem" => {
                    let parsed = unquote_yaml(v)?;
                    validate_safe_slug(&parsed, "pdf stem")?;
                    pdf_stem = parsed;
                    in_annots = false;
                }
                "annotations" => {
                    if v == "[]" {
                        in_annots = false;
                    } else if v.is_empty() {
                        in_annots = true;
                    } else {
                        return Err(format!("invalid annotations header '{v}'"));
                    }
                }
                other => return Err(format!("unknown pdf sidecar key '{other}'")),
            }
        } else if in_annots {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                if let Some(a) = current.take() {
                    annotations.push(a);
                }
                if annotations.len() >= MAX_PDF_ANNOTATIONS {
                    return Err(format!("pdf annotations exceed cap {MAX_PDF_ANNOTATIONS}"));
                }
                let mut a = PdfAnnotation {
                    id: String::new(),
                    page: 1,
                    kind: PdfAnnotKind::Highlight,
                    x_bp: 0,
                    y_bp: 0,
                    w_bp: 0,
                    h_bp: 0,
                    color: "#fde047".to_owned(),
                    note_redacted: String::new(),
                };
                let (k, v) = parse_kv(rest)?;
                apply_annot_field(&mut a, k, v)?;
                current = Some(a);
            } else if let Some(a) = current.as_mut() {
                let (k, v) = parse_kv(trimmed)?;
                apply_annot_field(a, k, v)?;
            } else {
                return Err(format!("unexpected indented pdf sidecar line '{trimmed}'"));
            }
        } else {
            return Err(format!(
                "unexpected indented line outside annotations: '{trimmed}'"
            ));
        }
    }
    if let Some(a) = current.take() {
        annotations.push(a);
    }
    if annotations.len() > MAX_PDF_ANNOTATIONS {
        return Err(format!("pdf annotations exceed cap {MAX_PDF_ANNOTATIONS}"));
    }
    Ok(PdfAnnotationSidecar {
        version: version.unwrap_or(1),
        pdf_stem,
        annotations,
    })
}

fn apply_annot_field(annot: &mut PdfAnnotation, key: &str, val: &str) -> Result<(), String> {
    match key {
        "id" => annot.id = unquote_yaml(val)?,
        "page" => {
            annot.page = val
                .parse::<u32>()
                .map_err(|_| format!("invalid page number '{val}'"))?;
        }
        "kind" => annot.kind = PdfAnnotKind::parse(&unquote_yaml(val)?)?,
        "x_bp" => annot.x_bp = parse_bp(val, "x_bp")?,
        "y_bp" => annot.y_bp = parse_bp(val, "y_bp")?,
        "w_bp" => annot.w_bp = parse_bp(val, "w_bp")?,
        "h_bp" => annot.h_bp = parse_bp(val, "h_bp")?,
        "color" => annot.color = unquote_yaml(val)?,
        "note_redacted" => {
            let s = unquote_yaml(val)?;
            reject_svg_or_script_payload(&s)?;
            annot.note_redacted = s;
        }
        other => return Err(format!("unknown pdf annotation key '{other}'")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whiteboard_yaml_roundtrips_and_enforces_caps_and_safety() {
        let doc = WhiteboardDocument {
            version: 1,
            title: "Architecture \"v4\"".to_owned(),
            shapes: vec![WhiteboardShape {
                id: "s1".to_owned(),
                kind: WhiteboardShapeKind::PageEmbed,
                x_bp: 1_000,
                y_bp: 2_000,
                w_bp: 3_000,
                h_bp: 1_500,
                label: "Core\nLine".to_owned(),
                target: "pages/core.md".to_owned(),
            }],
        };
        let yaml = render_whiteboard_yaml(&doc).unwrap_or_else(|e| panic!("render: {e}"));
        let parsed = parse_whiteboard_yaml(&yaml).unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(parsed, doc);

        assert!(parse_whiteboard_yaml("version: 1\ntitle: &a \"x\"\nshapes: []\n").is_err());
        assert!(parse_whiteboard_yaml("version: 1\ntitle: \"<svg/>\"\nshapes: []\n").is_err());

        let mut too_many = doc.clone();
        too_many.shapes = (0..=MAX_WHITEBOARD_SHAPES)
            .map(|i| WhiteboardShape {
                id: format!("s{i}"),
                kind: WhiteboardShapeKind::Rect,
                x_bp: 0,
                y_bp: 0,
                w_bp: 100,
                h_bp: 100,
                label: String::new(),
                target: String::new(),
            })
            .collect();
        assert!(render_whiteboard_yaml(&too_many).is_err());
    }

    #[test]
    fn passive_edn_import_strips_script_and_svg_nodes() {
        let edn = r#"
{:shapes [
  {:text "Safe box"}
  {:script "alert(1)"}
  {:custom-js "evil()"}
  {:html "<svg onload=x>"}
  {:page-name "Architecture"}
]}
"#;
        let (doc, warnings) =
            import_logseq_edn_whiteboard("Board", edn).unwrap_or_else(|e| panic!("import: {e}"));
        assert_eq!(doc.shapes.len(), 2);
        assert_eq!(warnings.len(), 3);
        assert_eq!(doc.shapes[0].label, "Safe box");
        assert_eq!(doc.shapes[1].target, "Architecture");
    }

    #[test]
    fn pdf_annot_yaml_roundtrips_and_validates_paths() {
        let sidecar = PdfAnnotationSidecar {
            version: 1,
            pdf_stem: "paper-2026".to_owned(),
            annotations: vec![PdfAnnotation {
                id: "a1".to_owned(),
                page: 3,
                kind: PdfAnnotKind::Highlight,
                x_bp: 500,
                y_bp: 1_200,
                w_bp: 4_000,
                h_bp: 300,
                color: "#fde047".to_owned(),
                note_redacted: "Key bound".to_owned(),
            }],
        };
        let yaml = render_pdf_annot_yaml(&sidecar).unwrap_or_else(|e| panic!("render: {e}"));
        let parsed = parse_pdf_annot_yaml(&yaml).unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(parsed, sidecar);

        assert_eq!(
            whiteboard_rel_path("arch-1").ok(),
            Some("whiteboards/arch-1.srx-board.yaml".to_owned())
        );
        assert_eq!(
            pdf_annot_rel_path("paper-2026").ok(),
            Some("assets/paper-2026.pdf.annot.yaml".to_owned())
        );
        for bad in ["../evil", "a/b", "CON", "bad.svg", "", "a\u{202E}b", "a\\b"] {
            assert!(
                whiteboard_rel_path(bad).is_err(),
                "expected reject: {bad:?}"
            );
            assert!(pdf_annot_rel_path(bad).is_err(), "expected reject: {bad:?}");
        }
    }
}
