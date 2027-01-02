//! Zero-dependency parser and coverage ratchet for `features/catalog.yaml`.
//!
//! Enforces a strict 2-space block YAML subset (spaces only, no tabs, no anchors,
//! no flow syntax, no multiline scalars, no invisible/BiDi characters) so both
//! `srx-docgen` and `srx-site` share one typed capability catalog with zero
//! external crate dependencies.

use crate::check::Severity;
use crate::scan::RepoFacts;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path};

pub const CATALOG_REL_PATH: &str = "features/catalog.yaml";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogError {
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

impl CatalogError {
    fn error(line: usize, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            file: CATALOG_REL_PATH.to_owned(),
            line,
            severity: Severity::Error,
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapabilityMaturity {
    BuiltToday,
    V010,
    Staged,
    DraftRfc,
}

impl CapabilityMaturity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "built_today" => Some(Self::BuiltToday),
            "v0_1_0" => Some(Self::V010),
            "staged" => Some(Self::Staged),
            "draft_rfc" => Some(Self::DraftRfc),
            _ => None,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::BuiltToday => "built_today",
            Self::V010 => "v0_1_0",
            Self::Staged => "staged",
            Self::DraftRfc => "draft_rfc",
        }
    }

    pub fn css_slug(self) -> &'static str {
        match self {
            Self::BuiltToday => "built-today",
            Self::V010 => "v0-1-0",
            Self::Staged => "staged",
            Self::DraftRfc => "draft-rfc",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::BuiltToday => "In Source (v0.0.1)",
            Self::V010 => "Target: v0.1.0",
            Self::Staged => "Planned: v0.2–v0.4",
            Self::DraftRfc => "Proposal: Draft RFC",
        }
    }

    pub const ALL: [Self; 4] = [Self::BuiltToday, Self::V010, Self::Staged, Self::DraftRfc];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogDomain {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub parity_page: String,
    pub band5_order: Option<u8>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCapability {
    pub id: String,
    pub domain: String,
    pub title: String,
    pub summary: String,
    pub maturity: CapabilityMaturity,
    pub target_release: String,
    pub surfaces: Vec<String>,
    pub parity_pages: Vec<String>,
    pub adrs: Vec<String>,
    pub design_docs: Vec<String>,
    pub specs: Vec<String>,
    pub freeze_ids: Vec<String>,
    pub crates: Vec<String>,
    pub evidence: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonProductDesignDoc {
    pub path: String,
    pub category: String,
    pub reason: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonProductAdr {
    pub id: String,
    pub category: String,
    pub reason: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureCatalog {
    pub schema_version: u32,
    pub domains: Vec<CatalogDomain>,
    pub capabilities: Vec<CatalogCapability>,
    pub non_product_design_docs: Vec<NonProductDesignDoc>,
    pub non_product_adrs: Vec<NonProductAdr>,
}

const VALID_DESIGN_CATEGORIES: &[&str] =
    &["meta", "gtm", "brand_web", "ops", "governance", "pointer"];
const VALID_ADR_CATEGORIES: &[&str] = &["governance", "dev_workflow", "external_track"];
const VALID_TARGETS: &[&str] = &["v0.0.1", "v0.1.0", "v0.2.0", "v0.3.0", "v0.4.0", "draft"];
const VALID_SURFACES: &[&str] = &["cli", "tui", "desktop", "web", "mobile", "tablet", "tv"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopSection {
    None,
    Domains,
    Capabilities,
    NonProductDesignDocs,
    NonProductAdrs,
}

fn unquote_scalar(raw: &str, line_no: usize, errs: &mut Vec<CatalogError>) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some(other) => {
                        errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_ESCAPE",
                            format!("Unsupported escape '\\{other}' in quoted scalar."),
                        ));
                        out.push(other);
                    }
                    None => errs.push(CatalogError::error(
                        line_no,
                        "CATALOG_ESCAPE",
                        "Trailing backslash in quoted scalar.",
                    )),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else {
        s.to_owned()
    }
}

fn split_kv(trimmed: &str) -> Option<(&str, &str)> {
    let (k, v) = trimmed.split_once(':')?;
    let key = k.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, v.trim()))
}

fn has_bad_char(line: &str) -> bool {
    line.chars()
        .any(|c| (c.is_control() && c != '\r') || crate::is_invisible_format(c))
}

fn is_disallowed_value_syntax(val: &str) -> Option<&'static str> {
    let trimmed = val.trim();
    if trimmed == "|" || trimmed == ">" || trimmed == "|-" || trimmed == ">-" {
        return Some("multiline block scalars ('|' / '>') are forbidden");
    }
    if trimmed.starts_with('&') || trimmed.starts_with('*') {
        return Some("YAML anchors and aliases ('&' / '*') are forbidden");
    }
    let is_quoted = (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''));
    if !is_quoted
        && (trimmed.starts_with('[')
            || trimmed.starts_with('{')
            || trimmed.ends_with(']')
            || trimmed.ends_with('}'))
    {
        return Some("flow YAML collections ('[]' / '{}') are forbidden");
    }
    None
}

fn is_valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Returns the matched internal identifier token if `text` leaks Zone-2 jargon on front doors.
pub fn find_front_door_internal_id(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        for (prefix, min_digits) in [
            ("FF-", 1usize),
            ("ADR-", 1usize),
            ("SEAM-", 1usize),
            ("SRX-ASSURE-", 1usize),
            ("KERNEL_V", 1usize),
        ] {
            if bytes[i..].starts_with(prefix.as_bytes()) {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let after = i + prefix.len();
                let mut j = after;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if prev_ok && (j - after) >= min_digits {
                    return Some(text[i..j].to_owned());
                }
            }
        }
        i += 1;
    }
    for term in ["Act-1", "Act-2", "Track A", "Track B"] {
        if contains_word_phrase(text, term) {
            return Some(term.to_owned());
        }
    }
    None
}

fn contains_word_phrase(haystack: &str, needle: &str) -> bool {
    for (idx, _) in haystack.match_indices(needle) {
        let before = haystack[..idx].chars().next_back();
        let after = haystack[idx + needle.len()..].chars().next();
        let before_ok = before.is_none_or(|c| !c.is_ascii_alphanumeric());
        let after_ok = after.is_none_or(|c| !c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn strip_inline_comment(val: &str) -> &str {
    let bytes = val.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        match b {
            b'\\' if in_double => escape = true,
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_single && !in_double && idx > 0 && bytes[idx - 1].is_ascii_whitespace() => {
                return val[..idx].trim_end();
            }
            _ => {}
        }
    }
    val.trim_end()
}

pub fn parse_catalog_yaml(raw: &str) -> Result<FeatureCatalog, Vec<CatalogError>> {
    let mut errs = Vec::new();
    let mut schema_version: Option<u32> = None;
    let mut domains: Vec<CatalogDomain> = Vec::new();
    let mut capabilities: Vec<CatalogCapability> = Vec::new();
    let mut non_product_design_docs: Vec<NonProductDesignDoc> = Vec::new();
    let mut non_product_adrs: Vec<NonProductAdr> = Vec::new();

    let mut section = TopSection::None;
    let mut active_list_field: Option<String> = None;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.contains('\t') {
            errs.push(CatalogError::error(
                line_no,
                "CATALOG_TAB",
                "Tabs are forbidden in features/catalog.yaml; use 2-space indentation.",
            ));
            continue;
        }
        if has_bad_char(line) {
            errs.push(CatalogError::error(
                line_no,
                "CATALOG_CONTROL_CHAR",
                "Invisible format or control character forbidden in features/catalog.yaml.",
            ));
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            errs.push(CatalogError::error(
                line_no,
                "CATALOG_MULTIDOC",
                "Multi-document YAML markers ('---' / '...') are forbidden.",
            ));
            continue;
        }

        let indent = line.bytes().take_while(|&b| b == b' ').count();
        if indent % 2 != 0 {
            errs.push(CatalogError::error(
                line_no,
                "CATALOG_INDENT",
                format!("Indentation must be a multiple of 2 spaces (found {indent})."),
            ));
            continue;
        }

        if indent == 0 {
            active_list_field = None;
            match trimmed {
                "domains:" => section = TopSection::Domains,
                "capabilities:" => section = TopSection::Capabilities,
                "non_product_design_docs:" => section = TopSection::NonProductDesignDocs,
                "non_product_adrs:" => section = TopSection::NonProductAdrs,
                _ => {
                    if let Some(("schema_version", v)) = split_kv(trimmed) {
                        let clean = strip_inline_comment(v);
                        match clean.parse::<u32>() {
                            Ok(n) => schema_version = Some(n),
                            Err(_) => errs.push(CatalogError::error(
                                line_no,
                                "CATALOG_INT",
                                format!("Expected integer for schema_version, got '{clean}'."),
                            )),
                        }
                        section = TopSection::None;
                    } else {
                        errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_UNKNOWN_KEY",
                            format!("Unknown top-level key or line: '{trimmed}'."),
                        ));
                    }
                }
            }
            continue;
        }

        if indent == 2 {
            active_list_field = None;
            let Some(rest) = trimmed.strip_prefix("- ") else {
                errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_SYNTAX",
                    format!("Expected list item '- key: value' at indent 2, got '{trimmed}'."),
                ));
                continue;
            };
            let Some((key, val_raw)) = split_kv(rest) else {
                errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_SYNTAX",
                    format!("Expected 'key: value' after '- ', got '{rest}'."),
                ));
                continue;
            };
            let clean_val = strip_inline_comment(val_raw);
            if let Some(why) = is_disallowed_value_syntax(clean_val) {
                errs.push(CatalogError::error(line_no, "CATALOG_SYNTAX", why));
                continue;
            }
            let val = unquote_scalar(clean_val, line_no, &mut errs);
            match section {
                TopSection::Domains => {
                    if key != "id" {
                        errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_ITEM_START",
                            format!("Domain item must start with 'id:', got '{key}:'."),
                        ));
                        continue;
                    }
                    domains.push(CatalogDomain {
                        id: val,
                        title: String::new(),
                        summary: String::new(),
                        parity_page: String::new(),
                        band5_order: None,
                        line: line_no,
                    });
                }
                TopSection::Capabilities => {
                    if key != "id" {
                        errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_ITEM_START",
                            format!("Capability item must start with 'id:', got '{key}:'."),
                        ));
                        continue;
                    }
                    capabilities.push(CatalogCapability {
                        id: val,
                        domain: String::new(),
                        title: String::new(),
                        summary: String::new(),
                        maturity: CapabilityMaturity::DraftRfc,
                        target_release: String::new(),
                        surfaces: Vec::new(),
                        parity_pages: Vec::new(),
                        adrs: Vec::new(),
                        design_docs: Vec::new(),
                        specs: Vec::new(),
                        freeze_ids: Vec::new(),
                        crates: Vec::new(),
                        evidence: Vec::new(),
                        line: line_no,
                    });
                }
                TopSection::NonProductDesignDocs => {
                    if key != "path" {
                        errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_ITEM_START",
                            format!(
                                "non_product_design_docs item must start with 'path:', got '{key}:'."
                            ),
                        ));
                        continue;
                    }
                    non_product_design_docs.push(NonProductDesignDoc {
                        path: val,
                        category: String::new(),
                        reason: String::new(),
                        line: line_no,
                    });
                }
                TopSection::NonProductAdrs => {
                    if key != "id" {
                        errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_ITEM_START",
                            format!("non_product_adrs item must start with 'id:', got '{key}:'."),
                        ));
                        continue;
                    }
                    non_product_adrs.push(NonProductAdr {
                        id: val,
                        category: String::new(),
                        reason: String::new(),
                        line: line_no,
                    });
                }
                TopSection::None => errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_SYNTAX",
                    "Unexpected indented item before any section heading.",
                )),
            }
            continue;
        }

        if indent == 4 {
            active_list_field = None;
            let Some((key, val_raw)) = split_kv(trimmed) else {
                errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_SYNTAX",
                    format!("Expected 'key: value' at indent 4, got '{trimmed}'."),
                ));
                continue;
            };
            let clean_val = strip_inline_comment(val_raw);
            if let Some(why) = is_disallowed_value_syntax(clean_val) {
                errs.push(CatalogError::error(line_no, "CATALOG_SYNTAX", why));
                continue;
            }
            if clean_val.is_empty() {
                if section == TopSection::Capabilities
                    && matches!(
                        key,
                        "surfaces"
                            | "parity_pages"
                            | "adrs"
                            | "design_docs"
                            | "specs"
                            | "freeze_ids"
                            | "crates"
                            | "evidence"
                    )
                {
                    active_list_field = Some(key.to_owned());
                } else {
                    errs.push(CatalogError::error(
                        line_no,
                        "CATALOG_EMPTY_VALUE",
                        format!("Field '{key}' cannot be empty."),
                    ));
                }
                continue;
            }
            let val = unquote_scalar(clean_val, line_no, &mut errs);
            match section {
                TopSection::Domains => {
                    let Some(cur) = domains.last_mut() else {
                        continue;
                    };
                    match key {
                        "title" => cur.title = val,
                        "summary" => cur.summary = val,
                        "parity_page" => cur.parity_page = val,
                        "band5_order" => match val.parse::<u8>() {
                            Ok(n @ 1..=6) => cur.band5_order = Some(n),
                            _ => errs.push(CatalogError::error(
                                line_no,
                                "CATALOG_BAND5",
                                format!("band5_order must be 1..=6, got '{val}'."),
                            )),
                        },
                        _ => errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_UNKNOWN_KEY",
                            format!("Unknown domain field '{key}'."),
                        )),
                    }
                }
                TopSection::Capabilities => {
                    let Some(cur) = capabilities.last_mut() else {
                        continue;
                    };
                    match key {
                        "domain" => cur.domain = val,
                        "title" => cur.title = val,
                        "summary" => cur.summary = val,
                        "maturity" => match CapabilityMaturity::parse(&val) {
                            Some(m) => cur.maturity = m,
                            None => errs.push(CatalogError::error(
                                line_no,
                                "CATALOG_MATURITY",
                                format!(
                                    "Invalid maturity '{val}'; expected built_today | v0_1_0 | staged | draft_rfc."
                                ),
                            )),
                        },
                        "target_release" => {
                            if !VALID_TARGETS.contains(&val.as_str()) {
                                errs.push(CatalogError::error(
                                    line_no,
                                    "CATALOG_TARGET",
                                    format!(
                                        "Invalid target_release '{val}'; expected one of {VALID_TARGETS:?}."
                                    ),
                                ));
                            }
                            cur.target_release = val;
                        }
                        _ => errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_UNKNOWN_KEY",
                            format!("Unknown or non-scalar capability field '{key}'."),
                        )),
                    }
                }
                TopSection::NonProductDesignDocs => {
                    let Some(cur) = non_product_design_docs.last_mut() else {
                        continue;
                    };
                    match key {
                        "category" => {
                            if !VALID_DESIGN_CATEGORIES.contains(&val.as_str()) {
                                errs.push(CatalogError::error(
                                    line_no,
                                    "CATALOG_CATEGORY",
                                    format!(
                                        "Invalid design doc category '{val}'; expected one of {VALID_DESIGN_CATEGORIES:?}."
                                    ),
                                ));
                            }
                            cur.category = val;
                        }
                        "reason" => cur.reason = val,
                        _ => errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_UNKNOWN_KEY",
                            format!("Unknown non_product_design_docs field '{key}'."),
                        )),
                    }
                }
                TopSection::NonProductAdrs => {
                    let Some(cur) = non_product_adrs.last_mut() else {
                        continue;
                    };
                    match key {
                        "category" => {
                            if !VALID_ADR_CATEGORIES.contains(&val.as_str()) {
                                errs.push(CatalogError::error(
                                    line_no,
                                    "CATALOG_CATEGORY",
                                    format!(
                                        "Invalid ADR category '{val}'; expected one of {VALID_ADR_CATEGORIES:?}."
                                    ),
                                ));
                            }
                            cur.category = val;
                        }
                        "reason" => cur.reason = val,
                        _ => errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_UNKNOWN_KEY",
                            format!("Unknown non_product_adrs field '{key}'."),
                        )),
                    }
                }
                TopSection::None => errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_SYNTAX",
                    "Unexpected field outside any section.",
                )),
            }
            continue;
        }

        if indent == 6 {
            if section != TopSection::Capabilities {
                errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_INDENT",
                    "Indent 6 list items are only valid inside capabilities entries.",
                ));
                continue;
            }
            let Some(ref field) = active_list_field else {
                errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_SYNTAX",
                    "List item at indent 6 has no active list field.",
                ));
                continue;
            };
            let Some(rest) = trimmed.strip_prefix("- ") else {
                errs.push(CatalogError::error(
                    line_no,
                    "CATALOG_SYNTAX",
                    format!("Expected '- <value>' at indent 6, got '{trimmed}'."),
                ));
                continue;
            };
            let clean_val = strip_inline_comment(rest);
            if let Some(why) = is_disallowed_value_syntax(clean_val) {
                errs.push(CatalogError::error(line_no, "CATALOG_SYNTAX", why));
                continue;
            }
            let val = unquote_scalar(clean_val, line_no, &mut errs);
            let Some(cur) = capabilities.last_mut() else {
                continue;
            };
            match field.as_str() {
                "surfaces" => {
                    if !VALID_SURFACES.contains(&val.as_str()) {
                        errs.push(CatalogError::error(
                            line_no,
                            "CATALOG_SURFACE",
                            format!("Invalid surface '{val}'; expected one of {VALID_SURFACES:?}."),
                        ));
                    }
                    cur.surfaces.push(val);
                }
                "parity_pages" => cur.parity_pages.push(val),
                "adrs" => cur.adrs.push(val),
                "design_docs" => cur.design_docs.push(val),
                "specs" => cur.specs.push(val),
                "freeze_ids" => cur.freeze_ids.push(val),
                "crates" => cur.crates.push(val),
                "evidence" => cur.evidence.push(val),
                _ => {}
            }
            continue;
        }

        errs.push(CatalogError::error(
            line_no,
            "CATALOG_INDENT",
            format!("Unsupported nesting depth ({indent} spaces)."),
        ));
    }

    if schema_version != Some(1) {
        errs.push(CatalogError::error(
            1,
            "CATALOG_SCHEMA_VERSION",
            format!("Expected schema_version: 1, got {schema_version:?}."),
        ));
    }

    // Validate domains and uniqueness.
    let mut domain_ids = BTreeSet::new();
    let mut band5_seen = BTreeMap::new();
    for d in &domains {
        if !is_valid_slug(&d.id) {
            errs.push(CatalogError::error(
                d.line,
                "CATALOG_DOMAIN_ID",
                format!("Invalid domain id '{}'; use lowercase kebab-case.", d.id),
            ));
        }
        if !domain_ids.insert(d.id.as_str()) {
            errs.push(CatalogError::error(
                d.line,
                "CATALOG_DUP_DOMAIN",
                format!("Duplicate domain id '{}'.", d.id),
            ));
        }
        if d.title.trim().is_empty() || d.summary.trim().is_empty() {
            errs.push(CatalogError::error(
                d.line,
                "CATALOG_DOMAIN_EMPTY",
                format!("Domain '{}' requires non-empty title and summary.", d.id),
            ));
        }
        if let Some(tok) = find_front_door_internal_id(&d.title)
            .or_else(|| find_front_door_internal_id(&d.summary))
        {
            errs.push(CatalogError::error(
                d.line,
                "CATALOG_FRONT_DOOR_ID",
                format!(
                    "Domain '{}' contains internal ID '{tok}' in public title/summary.",
                    d.id
                ),
            ));
        }
        if let Some(order) = d.band5_order
            && let Some(prev) = band5_seen.insert(order, d.id.as_str())
        {
            errs.push(CatalogError::error(
                d.line,
                "CATALOG_DUP_BAND5",
                format!(
                    "band5_order {order} assigned to both '{prev}' and '{}'.",
                    d.id
                ),
            ));
        }
    }

    // Validate capability fields and Zone-1 public prose.
    let mut cap_ids = BTreeSet::new();
    for c in &capabilities {
        if !is_valid_slug(&c.id) {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_CAP_ID",
                format!(
                    "Invalid capability id '{}'; use lowercase kebab-case.",
                    c.id
                ),
            ));
        }
        if !cap_ids.insert(c.id.as_str()) {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_DUP_CAP",
                format!("Duplicate capability id '{}'.", c.id),
            ));
        }
        if !domain_ids.contains(c.domain.as_str()) {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_UNKNOWN_DOMAIN",
                format!(
                    "Capability '{}' references unknown domain '{}'.",
                    c.id, c.domain
                ),
            ));
        }
        if c.title.trim().is_empty() || c.summary.trim().is_empty() {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_CAP_EMPTY",
                format!(
                    "Capability '{}' requires non-empty title and summary.",
                    c.id
                ),
            ));
        }
        if c.target_release.is_empty() {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_TARGET_MISSING",
                format!("Capability '{}' requires target_release.", c.id),
            ));
        }
        if c.surfaces.is_empty() {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_SURFACES_EMPTY",
                format!("Capability '{}' requires at least one surface.", c.id),
            ));
        }
        if let Some(tok) = find_front_door_internal_id(&c.title)
            .or_else(|| find_front_door_internal_id(&c.summary))
        {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_FRONT_DOOR_ID",
                format!(
                    "Capability '{}' contains internal ID '{tok}' in public title/summary.",
                    c.id
                ),
            ));
        }
        if c.maturity == CapabilityMaturity::BuiltToday && c.evidence.is_empty() {
            errs.push(CatalogError::error(
                c.line,
                "CATALOG_EVIDENCE_MISSING",
                format!(
                    "Capability '{}' has maturity built_today and requires at least one evidence file path.",
                    c.id
                ),
            ));
        }
    }

    for np in &non_product_design_docs {
        if np.category.is_empty() || np.reason.trim().is_empty() {
            errs.push(CatalogError::error(
                np.line,
                "CATALOG_NONPRODUCT_EMPTY",
                format!(
                    "non_product_design_docs '{}' requires category and reason.",
                    np.path
                ),
            ));
        }
    }
    for na in &non_product_adrs {
        if na.category.is_empty() || na.reason.trim().is_empty() {
            errs.push(CatalogError::error(
                na.line,
                "CATALOG_NONPRODUCT_EMPTY",
                format!("non_product_adrs '{}' requires category and reason.", na.id),
            ));
        }
    }

    if errs.is_empty() {
        Ok(FeatureCatalog {
            schema_version: 1,
            domains,
            capabilities,
            non_product_design_docs,
            non_product_adrs,
        })
    } else {
        Err(errs)
    }
}

/// Parses all active `| \`FF-NNN\` |` rows from `features/freeze.md` before `## 12.`.
pub fn parse_active_freeze_ids(freeze_md: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for line in freeze_md.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## 12.") {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("| `FF-")
            && let Some(end) = rest.find('`')
        {
            let digits = &rest[..end];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                ids.insert(format!("FF-{digits}"));
            }
        }
    }
    ids
}

fn is_regular_file_no_symlink(root: &Path, rel: &str) -> Result<bool, String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err("empty or NUL path".to_owned());
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(format!("path '{rel}' must be relative"));
    }
    let mut cursor = root.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => {
                cursor.push(part);
                let meta = match fs::symlink_metadata(&cursor) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(e) => return Err(format!("cannot stat '{rel}': {e}")),
                };
                if meta.file_type().is_symlink() {
                    return Err(format!("path '{rel}' traverses or ends at a symlink"));
                }
            }
            Component::CurDir => {}
            _ => return Err(format!("path '{rel}' escapes repository root")),
        }
    }
    Ok(cursor.is_file())
}

fn is_valid_evidence_ext(rel: &str) -> bool {
    (rel.starts_with("crates/") || rel.starts_with("tools/") || rel.starts_with("brand/"))
        && (rel.ends_with(".rs") || rel.ends_with(".cedar") || rel.ends_with(".toml"))
}

fn count_code_lines_and_markers(text: &str) -> (usize, bool, bool) {
    let mut code_lines = 0usize;
    let mut has_todo_macro = false;
    let mut has_test = false;
    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        code_lines += 1;
        if t.contains("todo!(") || t.contains("unimplemented!(") {
            has_todo_macro = true;
        }
        if t.contains("#[test]") || t.contains("#[tokio::test]") {
            has_test = true;
        }
    }
    (code_lines, has_todo_macro, has_test)
}

fn crate_has_tests(crate_dir: &Path) -> bool {
    for sub in ["src", "tests"] {
        let dir = crate_dir.join(sub);
        if dir_has_tests(&dir, 0) {
            return true;
        }
    }
    false
}

fn dir_has_tests(dir: &Path, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if dir_has_tests(&path, depth + 1) {
                return true;
            }
        } else if ft.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(text) = crate::read_regular_utf8_capped(&path, 2 * 1024 * 1024)
            && (text.contains("#[test]") || text.contains("#[tokio::test]"))
        {
            return true;
        }
    }
    false
}

fn is_auto_skipped_design_doc(text: &str) -> bool {
    for line in text.lines().take(20) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("* **Status:**") {
            let st = rest.trim();
            return st.starts_with("Active Pointer") || st.starts_with("Superseded");
        }
    }
    false
}

fn is_draft_or_proposed_status_doc(text: &str) -> bool {
    for line in text.lines().take(20) {
        let t = line.trim();
        let rest = t
            .strip_prefix("* **Status:**")
            .or_else(|| t.strip_prefix("Status:"))
            .map(str::trim);
        if let Some(st) = rest {
            let cleaned = st.trim_start_matches(['*', '`', '(']);
            let token = cleaned
                .split(|c: char| !c.is_ascii_alphabetic() && c != '-')
                .find(|part| !part.is_empty())
                .unwrap_or("");
            return token.eq_ignore_ascii_case("Draft") || token.eq_ignore_ascii_case("Proposed");
        }
    }
    false
}

/// Validates coverage ratchets, crate/file links, and `built_today` evidence proofs.
pub fn validate_catalog(
    root: &Path,
    facts: &RepoFacts,
    catalog: &FeatureCatalog,
) -> io::Result<Vec<CatalogError>> {
    let mut errs = Vec::new();

    // Known crates = root workspace members + tools/* directories.
    let mut known_crates: BTreeSet<String> = facts
        .workspace_members
        .iter()
        .filter_map(|m| Path::new(m).file_name().and_then(|n| n.to_str()))
        .map(str::to_owned)
        .collect();
    let tools_dir = root.join("tools");
    if tools_dir.is_dir() {
        for entry in fs::read_dir(&tools_dir)?.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_dir())
                && let Some(name) = entry.file_name().to_str()
            {
                known_crates.insert(name.to_owned());
            }
        }
    }

    // Track ADR, design doc, and FF coverage sets.
    let mut cap_adrs: BTreeSet<String> = BTreeSet::new();
    let mut cap_designs: BTreeSet<String> = BTreeSet::new();
    let mut cap_ffs: BTreeSet<String> = BTreeSet::new();
    let mut crate_test_cache: BTreeMap<String, bool> = BTreeMap::new();

    let freeze_path = root.join("features/freeze.md");
    let active_ffs = if freeze_path.is_file() {
        let txt = crate::read_regular_utf8_capped(&freeze_path, crate::MAX_DOC_FILE_BYTES)?;
        parse_active_freeze_ids(&txt)
    } else {
        BTreeSet::new()
    };

    for c in &catalog.capabilities {
        for adr in &c.adrs {
            cap_adrs.insert(adr.clone());
        }
        for d in &c.design_docs {
            cap_designs.insert(d.clone());
            match is_regular_file_no_symlink(root, d) {
                Ok(true) => {
                    if c.maturity == CapabilityMaturity::BuiltToday {
                        let doc_text = crate::read_regular_utf8_capped(
                            &root.join(d),
                            crate::MAX_DOC_FILE_BYTES,
                        )?;
                        if is_draft_or_proposed_status_doc(&doc_text) {
                            errs.push(CatalogError::error(
                                c.line,
                                "CATALOG_BUILT_TODAY_DRAFT_DOC",
                                format!(
                                    "built_today capability '{}' cites Draft/Proposed design doc '{d}'.",
                                    c.id
                                ),
                            ));
                        }
                    }
                }
                Ok(false) => errs.push(CatalogError::error(
                    c.line,
                    "CATALOG_DESIGN_MISSING_FILE",
                    format!("Capability '{}' cites missing design doc '{d}'.", c.id),
                )),
                Err(why) => errs.push(CatalogError::error(c.line, "CATALOG_BAD_PATH", why)),
            }
        }
        for s in &c.specs {
            match is_regular_file_no_symlink(root, s) {
                Ok(true) => {}
                Ok(false) => errs.push(CatalogError::error(
                    c.line,
                    "CATALOG_SPEC_MISSING_FILE",
                    format!("Capability '{}' cites missing spec '{s}'.", c.id),
                )),
                Err(why) => errs.push(CatalogError::error(c.line, "CATALOG_BAD_PATH", why)),
            }
        }
        for ff in &c.freeze_ids {
            if !active_ffs.is_empty() && !active_ffs.contains(ff) {
                errs.push(CatalogError::error(
                    c.line,
                    "CATALOG_UNKNOWN_FF",
                    format!(
                        "Capability '{}' cites '{ff}' which is absent from active features/freeze.md rows (before ## 12.).",
                        c.id
                    ),
                ));
            }
            cap_ffs.insert(ff.clone());
        }
        for cr in &c.crates {
            if !known_crates.contains(cr) {
                errs.push(CatalogError::error(
                    c.line,
                    "CATALOG_UNKNOWN_CRATE",
                    format!("Capability '{}' cites unknown crate '{cr}'.", c.id),
                ));
            }
        }

        if c.maturity == CapabilityMaturity::BuiltToday {
            for ev in &c.evidence {
                if !is_valid_evidence_ext(ev) {
                    errs.push(CatalogError::error(
                        c.line,
                        "CATALOG_EVIDENCE_PATH",
                        format!(
                            "Evidence path '{ev}' on built_today capability '{}' must match ^(crates|tools|brand)/.*\\.(rs|cedar|toml)$.",
                            c.id
                        ),
                    ));
                    continue;
                }
                match is_regular_file_no_symlink(root, ev) {
                    Ok(true) => {}
                    Ok(false) => {
                        errs.push(CatalogError::error(
                            c.line,
                            "CATALOG_EVIDENCE_MISSING_FILE",
                            format!("Evidence file '{ev}' for '{}' does not exist.", c.id),
                        ));
                        continue;
                    }
                    Err(why) => {
                        errs.push(CatalogError::error(c.line, "CATALOG_BAD_PATH", why));
                        continue;
                    }
                }
                if ev.ends_with(".rs") {
                    let text =
                        crate::read_regular_utf8_capped(&root.join(ev), crate::MAX_DOC_FILE_BYTES)?;
                    let (code_lines, has_todo, has_test_inline) =
                        count_code_lines_and_markers(&text);
                    if code_lines < 10 {
                        errs.push(CatalogError::error(
                            c.line,
                            "CATALOG_EVIDENCE_STUB",
                            format!(
                                "Evidence file '{ev}' has only {code_lines} non-comment lines (minimum 10)."
                            ),
                        ));
                    }
                    if has_todo {
                        errs.push(CatalogError::error(
                            c.line,
                            "CATALOG_EVIDENCE_TODO",
                            format!("Evidence file '{ev}' contains todo!() or unimplemented!()."),
                        ));
                    }
                    if !has_test_inline {
                        let parts: Vec<&str> = ev.split('/').collect();
                        let crate_key = if parts.len() >= 2 {
                            format!("{}/{}", parts[0], parts[1])
                        } else {
                            String::new()
                        };
                        let tested = *crate_test_cache
                            .entry(crate_key.clone())
                            .or_insert_with(|| crate_has_tests(&root.join(&crate_key)));
                        if !tested {
                            errs.push(CatalogError::error(
                                c.line,
                                "CATALOG_EVIDENCE_UNTESTED",
                                format!(
                                    "Evidence '{ev}' for '{}' has no #[test] in file or owning crate '{crate_key}'.",
                                    c.id
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    // Check 100% XOR ADR partition for Accepted ADRs.
    let mut non_prod_adrs: BTreeSet<String> = BTreeSet::new();
    for na in &catalog.non_product_adrs {
        if !non_prod_adrs.insert(na.id.clone()) {
            errs.push(CatalogError::error(
                na.line,
                "CATALOG_DUP_NONPROD_ADR",
                format!("Duplicate non_product_adrs entry '{}'.", na.id),
            ));
        }
        if cap_adrs.contains(&na.id) {
            errs.push(CatalogError::error(
                na.line,
                "CATALOG_XOR_ADR",
                format!(
                    "ADR '{}' appears in both capabilities[].adrs and non_product_adrs[].",
                    na.id
                ),
            ));
        }
    }
    for adr in &facts.adrs {
        if adr.status == "Accepted"
            && !cap_adrs.contains(&adr.id)
            && !non_prod_adrs.contains(&adr.id)
        {
            errs.push(CatalogError::error(
                1,
                "CATALOG_MISSING_ADR",
                format!(
                    "Accepted {} is missing from features/catalog.yaml. Add it to a capability's adrs list or:\n  - id: {}\n    category: governance\n    reason: \"Describe why non-product.\"",
                    adr.id, adr.id
                ),
            ));
        }
    }

    // Check 100% XOR design/*.md partition.
    let mut non_prod_designs: BTreeSet<String> = BTreeSet::new();
    for np in &catalog.non_product_design_docs {
        if !non_prod_designs.insert(np.path.clone()) {
            errs.push(CatalogError::error(
                np.line,
                "CATALOG_DUP_NONPROD_DESIGN",
                format!("Duplicate non_product_design_docs entry '{}'.", np.path),
            ));
        }
        if cap_designs.contains(&np.path) {
            errs.push(CatalogError::error(
                np.line,
                "CATALOG_XOR_DESIGN",
                format!(
                    "Design doc '{}' appears in both capabilities[].design_docs and non_product_design_docs[].",
                    np.path
                ),
            ));
        }
        match is_regular_file_no_symlink(root, &np.path) {
            Ok(true) => {}
            Ok(false) => errs.push(CatalogError::error(
                np.line,
                "CATALOG_DESIGN_MISSING_FILE",
                format!("non_product_design_docs cites missing file '{}'.", np.path),
            )),
            Err(why) => errs.push(CatalogError::error(np.line, "CATALOG_BAD_PATH", why)),
        }
    }

    let design_dir = root.join("design");
    if design_dir.is_dir() {
        let mut names: Vec<String> = fs::read_dir(&design_dir)?
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if ft.is_symlink() || !ft.is_file() {
                    return None;
                }
                let name = e.file_name().to_str()?.to_owned();
                (name != "README.md" && name.ends_with(".md")).then_some(name)
            })
            .collect();
        names.sort();
        for name in names {
            let rel = format!("design/{name}");
            let text = crate::read_regular_utf8_capped(
                &design_dir.join(&name),
                crate::MAX_DOC_FILE_BYTES,
            )?;
            if is_auto_skipped_design_doc(&text) {
                continue;
            }
            if !cap_designs.contains(&rel) && !non_prod_designs.contains(&rel) {
                errs.push(CatalogError::error(
                    1,
                    "CATALOG_MISSING_DESIGN",
                    format!(
                        "Design doc '{rel}' is missing from features/catalog.yaml. Add it to a capability's design_docs list or:\n  - path: {rel}\n    category: meta\n    reason: \"Describe why non-product.\""
                    ),
                ));
            }
        }
    }

    // Check bijective FF-* freeze coverage.
    for ff in &active_ffs {
        if !cap_ffs.contains(ff) {
            errs.push(CatalogError::error(
                1,
                "CATALOG_MISSING_FF",
                format!(
                    "Active freeze item '{ff}' in features/freeze.md is missing from capabilities[].freeze_ids."
                ),
            ));
        }
    }

    Ok(errs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL_VALID: &str = r#"schema_version: 1
domains:
  - id: containment
    title: "Security and Containment"
    summary: "Fail-closed sandboxing and policy gates."
    parity_page: /contain/
    band5_order: 1
capabilities:
  - id: policy-gate
    domain: containment
    title: "Fail-Closed Policy Gate"
    summary: "Checks every tool call before execution."
    maturity: built_today
    target_release: v0.1.0
    surfaces:
      - cli
      - tui
    parity_pages:
      - /contain/
    adrs:
      - ADR-0007
    design_docs:
      - design/assurance.md
    specs:
      - specs/sandbox.md
    freeze_ids:
      - FF-021
    crates:
      - srx-policy
    evidence:
      - crates/srx-policy/src/lib.rs
non_product_design_docs:
  - path: design/editorial.md
    category: brand_web
    reason: "Website editorial layout standard."
non_product_adrs:
  - id: ADR-0019
    category: governance
    reason: "License and DCO boundary."
"#;

    #[test]
    fn parses_valid_catalog() {
        let cat = parse_catalog_yaml(MINIMAL_VALID).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(cat.schema_version, 1);
        assert_eq!(cat.domains.len(), 1);
        assert_eq!(cat.capabilities.len(), 1);
        assert_eq!(cat.capabilities[0].maturity, CapabilityMaturity::BuiltToday);
        assert_eq!(cat.non_product_design_docs.len(), 1);
        assert_eq!(cat.non_product_adrs.len(), 1);
    }

    #[test]
    fn built_today_rejects_draft_or_proposed_design_doc() {
        assert!(is_draft_or_proposed_status_doc("* **Status:** Draft\n"));
        assert!(is_draft_or_proposed_status_doc(
            "* **Status:** Draft (v0.2 RFC)\n"
        ));
        assert!(is_draft_or_proposed_status_doc("Status: Proposed\n"));
        assert!(!is_draft_or_proposed_status_doc(
            "* **Status:** Implemented (v0.4 Track A Complete)\n"
        ));
        assert!(!is_draft_or_proposed_status_doc(
            "* **Status:** Active (Waves 0–2B Complete)\n"
        ));
    }

    #[test]
    fn rejects_tabs_flow_and_bidi() {
        let tab = "schema_version: 1\ndomains:\n\t- id: a\n";
        assert!(parse_catalog_yaml(tab).is_err());

        let flow = "schema_version: 1\ndomains:\n  - id: a\n    title: [a, b]\n";
        assert!(parse_catalog_yaml(flow).is_err());

        let bidi = "schema_version: 1\n# \u{202E}hidden\n";
        assert!(parse_catalog_yaml(bidi).is_err());
    }

    #[test]
    fn rejects_internal_id_in_public_summary() {
        let bad = MINIMAL_VALID.replace(
            "Checks every tool call before execution.",
            "Enforces ADR-0007 and FF-021 gates.",
        );
        let errs = parse_catalog_yaml(&bad).err().unwrap_or_default();
        assert!(errs.iter().any(|e| e.code == "CATALOG_FRONT_DOOR_ID"));
    }

    #[test]
    fn rejects_missing_built_today_evidence() {
        let bad =
            MINIMAL_VALID.replace("    evidence:\n      - crates/srx-policy/src/lib.rs\n", "");
        let errs = parse_catalog_yaml(&bad).err().unwrap_or_default();
        assert!(errs.iter().any(|e| e.code == "CATALOG_EVIDENCE_MISSING"));
    }

    #[test]
    fn parses_freeze_ids_before_section_12() {
        let md = "| `FF-001` | A |\n| `FF-259` | B |\n## 12. Cut\n| `FF-999` | Cut |\n";
        let set = parse_active_freeze_ids(md);
        assert!(set.contains("FF-001"));
        assert!(set.contains("FF-259"));
        assert!(!set.contains("FF-999"));
    }

    #[test]
    fn detects_front_door_internal_ids() {
        assert_eq!(
            find_front_door_internal_id("Enforces FF-021").as_deref(),
            Some("FF-021")
        );
        assert_eq!(
            find_front_door_internal_id("Uses KERNEL_V15").as_deref(),
            Some("KERNEL_V15")
        );
        assert_eq!(
            find_front_door_internal_id("Track A runtime").as_deref(),
            Some("Track A")
        );
        assert_eq!(find_front_door_internal_id("Pure Rust runtime"), None);
    }
}
