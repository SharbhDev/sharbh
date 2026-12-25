//! Zero-dependency parser and validator for `brand/narrative.yaml`.
//!
//! Accepts a strict flat and two-level block YAML subset (spaces only, no tabs,
//! no anchors, no flow syntax, no multi-doc markers) so `srx-docgen` and
//! `srx-site` share one typed narrative ledger without adding external crates.

use crate::check::Severity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeError {
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

impl NarrativeError {
    fn error(line: usize, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            file: "brand/narrative.yaml".to_owned(),
            line,
            severity: Severity::Error,
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeLedger {
    pub schema_version: u32,
    pub owner: String,
    pub standard: String,
    pub positioning: Positioning,
    pub maturity: Maturity,
    pub cta: CtaSet,
    pub proof_pillars: Vec<ProofPillar>,
    pub trinity: TrinityConfig,
    pub lint_rules: LintRules,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Positioning {
    pub headline: String,
    pub tagline: String,
    pub subhead: String,
    pub audience: String,
    pub category_claim: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Maturity {
    pub stage: String,
    pub available_today_summary: String,
    pub verify_command: String,
    pub next_milestone_summary: String,
    pub web_preview_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtaSet {
    pub pre_ga: CtaPair,
    pub ga: CtaPair,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtaPair {
    pub primary_label: String,
    pub primary_href: String,
    pub secondary_label: String,
    pub secondary_href: String,
    pub tertiary_label: String,
    pub tertiary_href: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofPillar {
    pub id: String,
    pub title: String,
    pub status: String,
    pub evidence: String,
    pub problem: String,
    pub mechanism: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrinityConfig {
    pub sharbh_share_pct: u32,
    pub wings_share_pct: u32,
    pub section_heading: String,
    pub decoupling_note: String,
    pub sharbh: Option<String>,
    pub shulni: Option<String>,
    pub prangri: Option<String>,
    pub mandrh: Option<String>,
    pub wings: Vec<TrinityWing>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrinityWing {
    pub id: String,
    pub name: String,
    pub code: String,
    pub url: String,
    pub repo: String,
    pub role: String,
    pub blurb: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintRules {
    pub banned_hype_terms: Vec<String>,
    pub banned_stale_claims: Vec<String>,
}

impl Default for NarrativeLedger {
    fn default() -> Self {
        Self {
            schema_version: 1,
            owner: "brand/narrative.yaml".to_owned(),
            standard: "ASD-STE100 Issue 9".to_owned(),
            positioning: Positioning {
                headline: "Run agents locally. Keep secrets contained.".to_owned(),
                tagline: "Local-first Rust runtime that isolates code agents from secrets. Apache-2.0. v0.0.1.".to_owned(),
                subhead: "One immutable pure-Rust kernel governs six native surfaces, eight lazy worker domains, and fail-closed Cedar policies. Zero Docker, zero leaked secrets, zero telemetry by default.".to_owned(),
                audience: "Staff Engineers and security-focused teams that run code agents on local machines.".to_owned(),
                category_claim: "One local-first pure-Rust runtime to run, isolate, and verify code agents across six native surfaces with zero Docker and zero leaked secrets.".to_owned(),
            },
            maturity: Maturity {
                stage: "pre_ga".to_owned(),
                available_today_summary: "44 pure-Rust workspace crates compile on stable Rust, including srx doctor, baseline Cedar policy rules, OS sandbox adapters, clean-room tool dossiers, verified papers, and Apache-2.0 fonts.".to_owned(),
                verify_command: "cargo xtask docs check && cargo test -p srx-policy".to_owned(),
                next_milestone_summary: "Signed multi-OS Desktop, TUI, CLI, and Mobile installers publish at v0.1.0 only after ADEMark budgets and exit gates pass.".to_owned(),
                web_preview_note: "app.sharbh.dev is v0.3.0 staged — Access-Gated; public blind-relay web access ships in v0.3.0.".to_owned(),
            },
            cta: CtaSet {
                pre_ga: CtaPair {
                    primary_label: "Verify Locally".to_owned(),
                    primary_href: "#verify-locally".to_owned(),
                    secondary_label: "Try Containment Demos".to_owned(),
                    secondary_href: "#live-playground".to_owned(),
                    tertiary_label: "Read Architecture Docs".to_owned(),
                    tertiary_href: "/docs/".to_owned(),
                },
                ga: CtaPair {
                    primary_label: "Download Signed Release".to_owned(),
                    primary_href: "/downloads/".to_owned(),
                    secondary_label: "Try Containment Drills (0 B JS)".to_owned(),
                    secondary_href: "#live-playground".to_owned(),
                    tertiary_label: "Read Architecture Docs".to_owned(),
                    tertiary_href: "/docs/".to_owned(),
                },
            },
            proof_pillars: Vec::new(),
            trinity: TrinityConfig {
                sharbh_share_pct: 90,
                wings_share_pct: 10,
                section_heading: "Track B Research Wings (Independent Repositories)".to_owned(),
                decoupling_note: "Sharbh (Track A) builds and ships in pure Rust with zero dependency on Track B research repositories (ADR-0009).".to_owned(),
                sharbh: None,
                shulni: None,
                prangri: None,
                mandrh: None,
                wings: Vec::new(),
            },
            lint_rules: LintRules {
                banned_hype_terms: Vec::new(),
                banned_stale_claims: Vec::new(),
            },
        }
    }
}

#[derive(Default)]
struct RawPillar {
    id: String,
    title: String,
    status: String,
    evidence: String,
    problem: String,
    mechanism: String,
}

#[derive(Default)]
struct RawWing {
    id: String,
    name: String,
    code: String,
    url: String,
    repo: String,
    role: String,
    blurb: String,
}

#[derive(Default)]
struct RawCtaPair {
    primary_label: String,
    primary_href: String,
    secondary_label: String,
    secondary_href: String,
    tertiary_label: String,
    tertiary_href: String,
}

fn unquote(raw: &str, line_no: usize, errs: &mut Vec<NarrativeError>) -> String {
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
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_ESCAPE",
                            format!("Unsupported escape '\\{other}' in string scalar."),
                        ));
                        out.push(other);
                    }
                    None => errs.push(NarrativeError::error(
                        line_no,
                        "NARRATIVE_ESCAPE",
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

fn parse_u32(val: &str, line_no: usize, key: &str, errs: &mut Vec<NarrativeError>) -> u32 {
    match val.trim().parse::<u32>() {
        Ok(n) => n,
        Err(_) => {
            errs.push(NarrativeError::error(
                line_no,
                "NARRATIVE_INT",
                format!("Expected unsigned integer for '{key}', got '{val}'."),
            ));
            0
        }
    }
}

fn apply_cta_field(
    pair: &mut RawCtaPair,
    key: &str,
    val: String,
    line_no: usize,
    errs: &mut Vec<NarrativeError>,
) {
    match key {
        "primary_label" => pair.primary_label = val,
        "primary_href" => pair.primary_href = val,
        "secondary_label" => pair.secondary_label = val,
        "secondary_href" => pair.secondary_href = val,
        "tertiary_label" => pair.tertiary_label = val,
        "tertiary_href" => pair.tertiary_href = val,
        other => errs.push(NarrativeError::error(
            line_no,
            "NARRATIVE_UNKNOWN_KEY",
            format!("Unknown cta key '{other}'."),
        )),
    }
}

fn apply_pillar_field(
    p: &mut RawPillar,
    key: &str,
    val: String,
    line_no: usize,
    errs: &mut Vec<NarrativeError>,
) {
    match key {
        "id" => p.id = val,
        "title" => p.title = val,
        "status" => p.status = val,
        "evidence" => p.evidence = val,
        "problem" => p.problem = val,
        "mechanism" => p.mechanism = val,
        other => errs.push(NarrativeError::error(
            line_no,
            "NARRATIVE_UNKNOWN_KEY",
            format!("Unknown proof_pillars key '{other}'."),
        )),
    }
}

fn apply_wing_field(
    w: &mut RawWing,
    key: &str,
    val: String,
    line_no: usize,
    errs: &mut Vec<NarrativeError>,
) {
    match key {
        "id" => w.id = val,
        "name" => w.name = val,
        "code" => w.code = val,
        "url" => w.url = val,
        "repo" => w.repo = val,
        "role" => w.role = val,
        "blurb" => w.blurb = val,
        other => errs.push(NarrativeError::error(
            line_no,
            "NARRATIVE_UNKNOWN_KEY",
            format!("Unknown trinity.wings key '{other}'."),
        )),
    }
}

pub fn parse_narrative_yaml(raw: &str) -> Result<NarrativeLedger, Vec<NarrativeError>> {
    let mut errs = Vec::new();
    let mut schema_version: Option<u32> = None;
    let mut owner = String::new();
    let mut standard = String::new();
    let mut headline = String::new();
    let mut tagline = String::new();
    let mut subhead = String::new();
    let mut audience = String::new();
    let mut category_claim = String::new();
    let mut stage = String::new();
    let mut available_today_summary = String::new();
    let mut verify_command = String::new();
    let mut next_milestone_summary = String::new();
    let mut web_preview_note = String::new();
    let mut cta_pre = RawCtaPair::default();
    let mut cta_ga = RawCtaPair::default();
    let mut pillars: Vec<RawPillar> = Vec::new();
    let mut sharbh_share_pct: Option<u32> = None;
    let mut wings_share_pct: Option<u32> = None;
    let mut section_heading = String::new();
    let mut decoupling_note = String::new();
    let mut trinity_sharbh: Option<String> = None;
    let mut trinity_shulni: Option<String> = None;
    let mut trinity_prangri: Option<String> = None;
    let mut trinity_mandrh: Option<String> = None;
    let mut wings: Vec<RawWing> = Vec::new();
    let mut banned_hype_terms: Vec<String> = Vec::new();
    let mut banned_stale_claims: Vec<String> = Vec::new();

    let mut section = "";
    let mut sub = "";

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        if line.contains('\t') {
            errs.push(NarrativeError::error(
                line_no,
                "NARRATIVE_TAB",
                "Tabs are forbidden in brand/narrative.yaml; use 2-space indentation.",
            ));
            continue;
        }
        if line.chars().any(is_forbidden_narrative_char) {
            errs.push(NarrativeError::error(
                line_no,
                "NARRATIVE_INVISIBLE",
                "Control, BiDi, or invisible Unicode characters are forbidden in brand/narrative.yaml.",
            ));
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();

        if indent == 0 {
            sub = "";
            let Some((key, val)) = split_kv(trimmed) else {
                errs.push(NarrativeError::error(
                    line_no,
                    "NARRATIVE_SYNTAX",
                    "Expected 'key: value' or section header at column 0.",
                ));
                continue;
            };
            match key {
                "schema_version" => {
                    schema_version = Some(parse_u32(val, line_no, key, &mut errs));
                    section = "";
                }
                "owner" => {
                    owner = unquote(val, line_no, &mut errs);
                    section = "";
                }
                "standard" => {
                    standard = unquote(val, line_no, &mut errs);
                    section = "";
                }
                "positioning" if val.is_empty() => section = "positioning",
                "maturity" if val.is_empty() => section = "maturity",
                "cta" if val.is_empty() => section = "cta",
                "proof_pillars" if val.is_empty() => section = "proof_pillars",
                "trinity" if val.is_empty() => section = "trinity",
                "lint_rules" if val.is_empty() => section = "lint_rules",
                other => {
                    errs.push(NarrativeError::error(
                        line_no,
                        "NARRATIVE_UNKNOWN_KEY",
                        format!("Unknown top-level key '{other}'."),
                    ));
                    section = "";
                }
            }
            continue;
        }

        if indent == 2 {
            match section {
                "positioning" => {
                    let Some((k, v)) = split_kv(trimmed) else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected key: value in positioning.",
                        ));
                        continue;
                    };
                    let val = unquote(v, line_no, &mut errs);
                    match k {
                        "headline" => headline = val,
                        "tagline" => tagline = val,
                        "subhead" => subhead = val,
                        "audience" => audience = val,
                        "category_claim" => category_claim = val,
                        other => errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_UNKNOWN_KEY",
                            format!("Unknown positioning key '{other}'."),
                        )),
                    }
                }
                "maturity" => {
                    let Some((k, v)) = split_kv(trimmed) else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected key: value in maturity.",
                        ));
                        continue;
                    };
                    let val = unquote(v, line_no, &mut errs);
                    match k {
                        "stage" => stage = val,
                        "available_today_summary" => available_today_summary = val,
                        "verify_command" => verify_command = val,
                        "next_milestone_summary" => next_milestone_summary = val,
                        "web_preview_note" => web_preview_note = val,
                        other => errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_UNKNOWN_KEY",
                            format!("Unknown maturity key '{other}'."),
                        )),
                    }
                }
                "cta" => {
                    let Some((k, v)) = split_kv(trimmed) else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected cta subsection.",
                        ));
                        continue;
                    };
                    if !v.is_empty() {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected empty value for cta subsection header.",
                        ));
                        continue;
                    }
                    match k {
                        "pre_ga" => sub = "pre_ga",
                        "ga" => sub = "ga",
                        other => {
                            sub = "";
                            errs.push(NarrativeError::error(
                                line_no,
                                "NARRATIVE_UNKNOWN_KEY",
                                format!("Unknown cta key '{other}'."),
                            ));
                        }
                    }
                }
                "proof_pillars" => {
                    if let Some(rest) = trimmed.strip_prefix("- ") {
                        pillars.push(RawPillar::default());
                        if let Some((k, v)) = split_kv(rest) {
                            let val = unquote(v, line_no, &mut errs);
                            if let Some(p) = pillars.last_mut() {
                                apply_pillar_field(p, k, val, line_no, &mut errs);
                            }
                        } else {
                            errs.push(NarrativeError::error(
                                line_no,
                                "NARRATIVE_SYNTAX",
                                "Expected key: value on proof_pillars list item.",
                            ));
                        }
                    } else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected '- ' list item in proof_pillars.",
                        ));
                    }
                }
                "trinity" => {
                    let Some((k, v)) = split_kv(trimmed) else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected key: value in trinity.",
                        ));
                        continue;
                    };
                    match k {
                        "sharbh_share_pct" => {
                            sharbh_share_pct = Some(parse_u32(v, line_no, k, &mut errs));
                            sub = "";
                        }
                        "wings_share_pct" => {
                            wings_share_pct = Some(parse_u32(v, line_no, k, &mut errs));
                            sub = "";
                        }
                        "section_heading" => {
                            section_heading = unquote(v, line_no, &mut errs);
                            sub = "";
                        }
                        "decoupling_note" => {
                            decoupling_note = unquote(v, line_no, &mut errs);
                            sub = "";
                        }
                        "sharbh" => {
                            let val = unquote(v, line_no, &mut errs);
                            if !val.is_empty() {
                                trinity_sharbh = Some(val);
                            }
                            sub = "";
                        }
                        "shulni" => {
                            let val = unquote(v, line_no, &mut errs);
                            if !val.is_empty() {
                                trinity_shulni = Some(val);
                            }
                            sub = "";
                        }
                        "prangri" => {
                            let val = unquote(v, line_no, &mut errs);
                            if !val.is_empty() {
                                trinity_prangri = Some(val);
                            }
                            sub = "";
                        }
                        "mandrh" => {
                            let val = unquote(v, line_no, &mut errs);
                            if !val.is_empty() {
                                trinity_mandrh = Some(val);
                            }
                            sub = "";
                        }
                        "wings" if v.is_empty() => sub = "wings",
                        other => {
                            sub = "";
                            errs.push(NarrativeError::error(
                                line_no,
                                "NARRATIVE_UNKNOWN_KEY",
                                format!("Unknown trinity key '{other}'."),
                            ));
                        }
                    }
                }
                "lint_rules" => {
                    let Some((k, v)) = split_kv(trimmed) else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected key: value in lint_rules.",
                        ));
                        continue;
                    };
                    if !v.is_empty() {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected list block under lint_rules key.",
                        ));
                        continue;
                    }
                    match k {
                        "banned_hype_terms" => sub = "banned_hype_terms",
                        "banned_stale_claims" => sub = "banned_stale_claims",
                        other => {
                            sub = "";
                            errs.push(NarrativeError::error(
                                line_no,
                                "NARRATIVE_UNKNOWN_KEY",
                                format!("Unknown lint_rules key '{other}'."),
                            ));
                        }
                    }
                }
                _ => errs.push(NarrativeError::error(
                    line_no,
                    "NARRATIVE_SYNTAX",
                    "Unexpected indented line outside known section.",
                )),
            }
            continue;
        }

        if indent == 4 {
            match (section, sub) {
                ("cta", "pre_ga") => {
                    if let Some((k, v)) = split_kv(trimmed) {
                        let val = unquote(v, line_no, &mut errs);
                        apply_cta_field(&mut cta_pre, k, val, line_no, &mut errs);
                    } else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected key: value in cta.pre_ga.",
                        ));
                    }
                }
                ("cta", "ga") => {
                    if let Some((k, v)) = split_kv(trimmed) {
                        let val = unquote(v, line_no, &mut errs);
                        apply_cta_field(&mut cta_ga, k, val, line_no, &mut errs);
                    } else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected key: value in cta.ga.",
                        ));
                    }
                }
                ("proof_pillars", _) => {
                    if let Some((k, v)) = split_kv(trimmed) {
                        let val = unquote(v, line_no, &mut errs);
                        if let Some(p) = pillars.last_mut() {
                            apply_pillar_field(p, k, val, line_no, &mut errs);
                        } else {
                            errs.push(NarrativeError::error(
                                line_no,
                                "NARRATIVE_SYNTAX",
                                "proof_pillars field before list item.",
                            ));
                        }
                    } else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected key: value in proof_pillars item.",
                        ));
                    }
                }
                ("trinity", "wings") => {
                    if let Some(rest) = trimmed.strip_prefix("- ") {
                        wings.push(RawWing::default());
                        if let Some((k, v)) = split_kv(rest) {
                            let val = unquote(v, line_no, &mut errs);
                            if let Some(w) = wings.last_mut() {
                                apply_wing_field(w, k, val, line_no, &mut errs);
                            }
                        } else {
                            errs.push(NarrativeError::error(
                                line_no,
                                "NARRATIVE_SYNTAX",
                                "Expected key: value on trinity.wings item.",
                            ));
                        }
                    } else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected '- ' list item in trinity.wings.",
                        ));
                    }
                }
                ("lint_rules", "banned_hype_terms") => {
                    if let Some(rest) = trimmed.strip_prefix("- ") {
                        banned_hype_terms.push(unquote(rest, line_no, &mut errs));
                    } else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected '- ' item in banned_hype_terms.",
                        ));
                    }
                }
                ("lint_rules", "banned_stale_claims") => {
                    if let Some(rest) = trimmed.strip_prefix("- ") {
                        banned_stale_claims.push(unquote(rest, line_no, &mut errs));
                    } else {
                        errs.push(NarrativeError::error(
                            line_no,
                            "NARRATIVE_SYNTAX",
                            "Expected '- ' item in banned_stale_claims.",
                        ));
                    }
                }
                _ => errs.push(NarrativeError::error(
                    line_no,
                    "NARRATIVE_SYNTAX",
                    "Unexpected 4-space indented line.",
                )),
            }
            continue;
        }

        if indent == 6 && section == "trinity" && sub == "wings" {
            if let Some((k, v)) = split_kv(trimmed) {
                let val = unquote(v, line_no, &mut errs);
                if let Some(w) = wings.last_mut() {
                    apply_wing_field(w, k, val, line_no, &mut errs);
                } else {
                    errs.push(NarrativeError::error(
                        line_no,
                        "NARRATIVE_SYNTAX",
                        "trinity.wings field before list item.",
                    ));
                }
            } else {
                errs.push(NarrativeError::error(
                    line_no,
                    "NARRATIVE_SYNTAX",
                    "Expected key: value in trinity.wings item.",
                ));
            }
            continue;
        }

        errs.push(NarrativeError::error(
            line_no,
            "NARRATIVE_INDENT",
            format!("Unsupported indentation ({indent} spaces) in brand/narrative.yaml."),
        ));
    }

    let req = |errs: &mut Vec<NarrativeError>, name: &str, val: &str| {
        if val.trim().is_empty() {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_MISSING",
                format!("Missing required field '{name}'."),
            ));
        }
    };

    req(&mut errs, "owner", &owner);
    req(&mut errs, "standard", &standard);
    req(&mut errs, "positioning.headline", &headline);
    req(&mut errs, "positioning.tagline", &tagline);
    req(&mut errs, "positioning.subhead", &subhead);
    req(&mut errs, "positioning.audience", &audience);
    req(&mut errs, "positioning.category_claim", &category_claim);
    req(&mut errs, "maturity.stage", &stage);
    req(
        &mut errs,
        "maturity.available_today_summary",
        &available_today_summary,
    );
    req(&mut errs, "maturity.verify_command", &verify_command);
    req(
        &mut errs,
        "maturity.next_milestone_summary",
        &next_milestone_summary,
    );
    req(&mut errs, "maturity.web_preview_note", &web_preview_note);
    req(
        &mut errs,
        "cta.pre_ga.primary_label",
        &cta_pre.primary_label,
    );
    req(&mut errs, "cta.pre_ga.primary_href", &cta_pre.primary_href);
    req(&mut errs, "cta.ga.primary_label", &cta_ga.primary_label);
    req(&mut errs, "cta.ga.primary_href", &cta_ga.primary_href);
    req(&mut errs, "trinity.section_heading", &section_heading);
    req(&mut errs, "trinity.decoupling_note", &decoupling_note);

    let sv = match schema_version {
        Some(1) => 1,
        Some(other) => {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_SCHEMA",
                format!("Unsupported schema_version '{other}'; expected 1."),
            ));
            other
        }
        None => {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_MISSING",
                "Missing required field 'schema_version'.",
            ));
            0
        }
    };

    if pillars.is_empty() {
        errs.push(NarrativeError::error(
            1,
            "NARRATIVE_MISSING",
            "proof_pillars must contain at least one item.",
        ));
    }
    if wings.is_empty() {
        errs.push(NarrativeError::error(
            1,
            "NARRATIVE_MISSING",
            "trinity.wings must contain at least one item.",
        ));
    }

    if !errs.is_empty() {
        return Err(errs);
    }

    Ok(NarrativeLedger {
        schema_version: sv,
        owner,
        standard,
        positioning: Positioning {
            headline,
            tagline,
            subhead,
            audience,
            category_claim,
        },
        maturity: Maturity {
            stage,
            available_today_summary,
            verify_command,
            next_milestone_summary,
            web_preview_note,
        },
        cta: CtaSet {
            pre_ga: CtaPair {
                primary_label: cta_pre.primary_label,
                primary_href: cta_pre.primary_href,
                secondary_label: cta_pre.secondary_label,
                secondary_href: cta_pre.secondary_href,
                tertiary_label: cta_pre.tertiary_label,
                tertiary_href: cta_pre.tertiary_href,
            },
            ga: CtaPair {
                primary_label: cta_ga.primary_label,
                primary_href: cta_ga.primary_href,
                secondary_label: cta_ga.secondary_label,
                secondary_href: cta_ga.secondary_href,
                tertiary_label: cta_ga.tertiary_label,
                tertiary_href: cta_ga.tertiary_href,
            },
        },
        proof_pillars: pillars
            .into_iter()
            .map(|p| ProofPillar {
                id: p.id,
                title: p.title,
                status: p.status,
                evidence: p.evidence,
                problem: p.problem,
                mechanism: p.mechanism,
            })
            .collect(),
        trinity: TrinityConfig {
            sharbh_share_pct: sharbh_share_pct.unwrap_or(0),
            wings_share_pct: wings_share_pct.unwrap_or(0),
            section_heading,
            decoupling_note,
            sharbh: trinity_sharbh,
            shulni: trinity_shulni,
            prangri: trinity_prangri,
            mandrh: trinity_mandrh,
            wings: wings
                .into_iter()
                .map(|w| TrinityWing {
                    id: w.id,
                    name: w.name,
                    code: w.code,
                    url: w.url,
                    repo: w.repo,
                    role: w.role,
                    blurb: w.blurb,
                })
                .collect(),
        },
        lint_rules: LintRules {
            banned_hype_terms,
            banned_stale_claims,
        },
    })
}

fn is_forbidden_narrative_char(ch: char) -> bool {
    (ch.is_control() && ch != '\r')
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_safe_cta_href(href: &str) -> bool {
    let h = href.trim();
    if h.is_empty() {
        return true;
    }
    if h.chars()
        .any(|c| c.is_whitespace() || is_forbidden_narrative_char(c))
    {
        return false;
    }
    h.starts_with('#') || h.starts_with('/') || h.starts_with("https://")
}

fn is_safe_https_url(url: &str) -> bool {
    let u = url.trim();
    u.starts_with("https://")
        && u.len() > "https://".len()
        && !u
            .chars()
            .any(|c| c.is_whitespace() || is_forbidden_narrative_char(c))
}

fn contains_word_ci(haystack: &str, needle: &str) -> bool {
    let lower_h = haystack.to_ascii_lowercase();
    let lower_n = needle.to_ascii_lowercase();
    if lower_n.is_empty() {
        return false;
    }
    let hb = lower_h.as_bytes();
    let nb = lower_n.as_bytes();
    let mut start = 0;
    while let Some(pos) = lower_h[start..].find(&lower_n) {
        let abs = start + pos;
        let before_ok = abs == 0 || !(hb[abs - 1].is_ascii_alphanumeric() || hb[abs - 1] == b'-');
        let end = abs + nb.len();
        let after_ok = end == hb.len() || !(hb[end].is_ascii_alphanumeric() || hb[end] == b'-');
        if before_ok && after_ok {
            return true;
        }
        let step = lower_h[abs..].chars().next().map_or(1, char::len_utf8);
        start = abs + step;
    }
    false
}

fn check_prose_field(field: &str, text: &str, banned: &[String], errs: &mut Vec<NarrativeError>) {
    const CONTRACTIONS: &[&str] = &[
        "don't", "won't", "can't", "isn't", "aren't", "doesn't", "didn't", "it's", "we're",
        "you're", "they're", "that's",
    ];
    for c in CONTRACTIONS {
        if contains_word_ci(text, c) {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_STYLE",
                format!("Contraction '{c}' forbidden in {field}."),
            ));
        }
    }
    for term in banned {
        if contains_word_ci(text, term) {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_HYPE",
                format!("Banned hype term '{term}' found in {field}."),
            ));
        }
    }
    for sentence in text.split('.') {
        let words = sentence
            .split_whitespace()
            .filter(|w| w.chars().any(|c| c.is_ascii_alphanumeric()))
            .count();
        if words > 25 {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_SENTENCE_LEN",
                format!("Sentence in {field} has {words} words (max 25 per ASD-STE100)."),
            ));
        }
    }
}

pub fn validate_narrative(ledger: &NarrativeLedger, version: &str) -> Vec<NarrativeError> {
    let mut errs = Vec::new();
    let is_pre_ga = version.starts_with("0.0.");

    match ledger.maturity.stage.as_str() {
        "pre_ga" => {}
        "ga" => {
            if is_pre_ga {
                errs.push(NarrativeError::error(
                    1,
                    "NARRATIVE_MATURITY",
                    format!("maturity.stage cannot be 'ga' while VERSION is '{version}'."),
                ));
            }
        }
        other => errs.push(NarrativeError::error(
            1,
            "NARRATIVE_MATURITY",
            format!("Invalid maturity.stage '{other}'; expected 'pre_ga' or 'ga'."),
        )),
    }

    if ledger.trinity.sharbh_share_pct != 90 || ledger.trinity.wings_share_pct != 10 {
        errs.push(NarrativeError::error(
            1,
            "NARRATIVE_TRINITY",
            "trinity share percentages must be 90/10 (Sharbh vs. Track B wings).",
        ));
    }
    if !ledger.trinity.decoupling_note.contains("ADR-0009") {
        errs.push(NarrativeError::error(
            1,
            "NARRATIVE_TRINITY",
            "trinity.decoupling_note must cite ADR-0009.",
        ));
    }

    for (field, href) in [
        ("cta.pre_ga.primary_href", &ledger.cta.pre_ga.primary_href),
        (
            "cta.pre_ga.secondary_href",
            &ledger.cta.pre_ga.secondary_href,
        ),
        ("cta.pre_ga.tertiary_href", &ledger.cta.pre_ga.tertiary_href),
        ("cta.ga.primary_href", &ledger.cta.ga.primary_href),
        ("cta.ga.secondary_href", &ledger.cta.ga.secondary_href),
        ("cta.ga.tertiary_href", &ledger.cta.ga.tertiary_href),
    ] {
        if !is_safe_cta_href(href) {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_URL",
                format!("Unsafe CTA href in {field}; must start with '#', '/', or 'https://'."),
            ));
        }
    }

    for pillar in &ledger.proof_pillars {
        if pillar.id.trim().is_empty() || pillar.title.trim().is_empty() {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_MISSING",
                "proof_pillars items require non-empty id and title.",
            ));
        }
        match pillar.status.as_str() {
            "built_today" | "target_budget" => {}
            "measured" => {
                if is_pre_ga {
                    errs.push(NarrativeError::error(
                        1,
                        "NARRATIVE_MATURITY",
                        format!(
                            "proof_pillars '{}' cannot use status 'measured' while VERSION is '{version}'.",
                            pillar.id
                        ),
                    ));
                }
            }
            other => errs.push(NarrativeError::error(
                1,
                "NARRATIVE_MATURITY",
                format!(
                    "Invalid proof_pillars '{}' status '{other}'; expected 'built_today', 'target_budget', or 'measured'.",
                    pillar.id
                ),
            )),
        }
    }

    let banned = &ledger.lint_rules.banned_hype_terms;
    check_prose_field(
        "positioning.headline",
        &ledger.positioning.headline,
        banned,
        &mut errs,
    );
    check_prose_field(
        "positioning.tagline",
        &ledger.positioning.tagline,
        banned,
        &mut errs,
    );
    check_prose_field(
        "positioning.subhead",
        &ledger.positioning.subhead,
        banned,
        &mut errs,
    );
    check_prose_field(
        "positioning.audience",
        &ledger.positioning.audience,
        banned,
        &mut errs,
    );
    check_prose_field(
        "positioning.category_claim",
        &ledger.positioning.category_claim,
        banned,
        &mut errs,
    );
    check_prose_field(
        "maturity.available_today_summary",
        &ledger.maturity.available_today_summary,
        banned,
        &mut errs,
    );
    check_prose_field(
        "maturity.next_milestone_summary",
        &ledger.maturity.next_milestone_summary,
        banned,
        &mut errs,
    );
    check_prose_field(
        "maturity.web_preview_note",
        &ledger.maturity.web_preview_note,
        banned,
        &mut errs,
    );
    check_prose_field(
        "trinity.decoupling_note",
        &ledger.trinity.decoupling_note,
        banned,
        &mut errs,
    );
    if let Some(text) = &ledger.trinity.sharbh {
        check_prose_field("trinity.sharbh", text, banned, &mut errs);
    }
    if let Some(text) = &ledger.trinity.shulni {
        check_prose_field("trinity.shulni", text, banned, &mut errs);
    }
    if let Some(text) = &ledger.trinity.prangri {
        check_prose_field("trinity.prangri", text, banned, &mut errs);
    }
    if let Some(text) = &ledger.trinity.mandrh {
        check_prose_field("trinity.mandrh", text, banned, &mut errs);
    }

    for p in &ledger.proof_pillars {
        check_prose_field(
            &format!("proof_pillars.{}.problem", p.id),
            &p.problem,
            banned,
            &mut errs,
        );
        check_prose_field(
            &format!("proof_pillars.{}.mechanism", p.id),
            &p.mechanism,
            banned,
            &mut errs,
        );
    }
    for w in &ledger.trinity.wings {
        if w.id.trim().is_empty() || w.name.trim().is_empty() {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_MISSING",
                "trinity.wings items require non-empty id and name.",
            ));
        }
        if !is_safe_https_url(&w.url) {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_URL",
                format!("trinity.wings.{}.url must be a valid https:// URL.", w.id),
            ));
        }
        if !w.repo.trim().is_empty() && !is_safe_https_url(&w.repo) {
            errs.push(NarrativeError::error(
                1,
                "NARRATIVE_URL",
                format!("trinity.wings.{}.repo must be a valid https:// URL.", w.id),
            ));
        }
        check_prose_field(
            &format!("trinity.wings.{}.blurb", w.id),
            &w.blurb,
            banned,
            &mut errs,
        );
    }

    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SAMPLE: &str = r##"schema_version: 1
owner: "brand/narrative.yaml"
standard: "ASD-STE100 Issue 9"

positioning:
  headline: "Run code agents locally with zero leaked secrets and instant rollback."
  tagline: "Local-first pure-Rust runtime that isolates code agents with OS sandboxes."
  subhead: "Sharbh confines code agents inside one Rust daemon. Child processes receive zero raw keys."
  audience: "Staff Engineers that run code agents locally."
  category_claim: "Sharbh delivers confined local execution inside one Apache-2.0 workspace."

maturity:
  stage: "pre_ga"
  available_today_summary: "44 pure-Rust crates compile on stable Rust."
  verify_command: "cargo test -p srx-policy && cargo run -p srx -- doctor"
  next_milestone_summary: "Signed installers publish at v0.1.0 after gates pass."
  web_preview_note: "app.sharbh.dev stays behind Cloudflare Access until v0.3.0."

cta:
  pre_ga:
    primary_label: "Verify Locally from Source"
    primary_href: "#verify-today"
    secondary_label: "Try Containment Drills"
    secondary_href: "#live-playground"
    tertiary_label: "Read Specs"
    tertiary_href: "/docs/"
  ga:
    primary_label: "Download Signed Release"
    primary_href: "/downloads/"
    secondary_label: "Try Containment Drills"
    secondary_href: "#live-playground"
    tertiary_label: "Read Docs"
    tertiary_href: "/docs/"

proof_pillars:
  - id: "secrets"
    title: "Zero Raw Secrets"
    status: "built_today"
    evidence: "srx-policy"
    problem: "Untrusted agents inherit raw API keys."
    mechanism: "Sharbh injects scoped tokens on pinned routes."

trinity:
  sharbh_share_pct: 90
  wings_share_pct: 10
  section_heading: "Track B Research Wings"
  decoupling_note: "Sharbh builds with zero Track B dependency (ADR-0009)."
  wings:
    - id: "sharbh"
      name: "Sharbh"
      code: "sr / srx"
      url: "https://sharbh.dev/"
      repo: "https://github.com/Tantrh/sharbh"
      role: "Track A Runtime"
      blurb: "Local-first pure-Rust runtime for code agents."

lint_rules:
  banned_hype_terms:
    - "cockpit"
  banned_stale_claims:
    - "30 + 4 + 2 + 8"
"##;

    #[test]
    fn valid_yaml_parses_and_validates() {
        let Ok(ledger) = parse_narrative_yaml(VALID_SAMPLE) else {
            panic!("valid narrative yaml must parse");
        };
        assert_eq!(ledger.schema_version, 1);
        assert_eq!(ledger.proof_pillars.len(), 1);
        assert_eq!(ledger.trinity.wings.len(), 1);
        assert!(validate_narrative(&ledger, "0.0.1").is_empty());
    }

    #[test]
    fn unknown_key_is_rejected() {
        let bad = VALID_SAMPLE.replace("owner:", "mystery_key:");
        let Err(errs) = parse_narrative_yaml(&bad) else {
            panic!("must fail on unknown key");
        };
        assert!(errs.iter().any(|e| e.code == "NARRATIVE_UNKNOWN_KEY"));
    }

    #[test]
    fn ga_stage_rejected_at_pre_ga_version() {
        let bad = VALID_SAMPLE.replace("stage: \"pre_ga\"", "stage: \"ga\"");
        let Ok(ledger) = parse_narrative_yaml(&bad) else {
            panic!("must parse");
        };
        let errs = validate_narrative(&ledger, "0.0.1");
        assert!(errs.iter().any(|e| e.code == "NARRATIVE_MATURITY"));
    }

    #[test]
    fn hype_term_cockpit_is_rejected() {
        let bad = VALID_SAMPLE.replace(
            "Run code agents locally with zero leaked secrets and instant rollback.",
            "Safe local cockpit for code agents.",
        );
        let Ok(ledger) = parse_narrative_yaml(&bad) else {
            panic!("must parse");
        };
        let errs = validate_narrative(&ledger, "0.0.1");
        assert!(errs.iter().any(|e| e.code == "NARRATIVE_HYPE"));
    }

    #[test]
    fn sentence_over_25_words_is_rejected() {
        let long = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty twentyone twentytwo twentythree twentyfour twentyfive twentysix.";
        let bad = VALID_SAMPLE.replace(
            "Run code agents locally with zero leaked secrets and instant rollback.",
            long,
        );
        let Ok(ledger) = parse_narrative_yaml(&bad) else {
            panic!("must parse");
        };
        let errs = validate_narrative(&ledger, "0.0.1");
        assert!(errs.iter().any(|e| e.code == "NARRATIVE_SENTENCE_LEN"));
    }

    #[test]
    fn trinity_canonical_blurbs_parse_and_validate() {
        let with_blurbs = VALID_SAMPLE.replace(
            "  wings:\n",
            "  sharbh: \"Sharbh runs local code agents across six native surfaces.\"\n  shulni: \"Shulni compiles explicit effects to ISO C11 and WASI 0.3.\"\n  prangri: \"Prangri builds security-hardened Apache-2.0 UI in Shulni.\"\n  mandrh: \"Mandrh isolates autonomous agents in hardware-verified compartments (ADR-0033).\"\n  wings:\n",
        );
        let Ok(ledger) = parse_narrative_yaml(&with_blurbs) else {
            panic!("narrative yaml with trinity blurbs must parse");
        };
        assert_eq!(
            ledger.trinity.sharbh.as_deref(),
            Some("Sharbh runs local code agents across six native surfaces.")
        );
        assert_eq!(
            ledger.trinity.shulni.as_deref(),
            Some("Shulni compiles explicit effects to ISO C11 and WASI 0.3.")
        );
        assert_eq!(
            ledger.trinity.prangri.as_deref(),
            Some("Prangri builds security-hardened Apache-2.0 UI in Shulni.")
        );
        assert_eq!(
            ledger.trinity.mandrh.as_deref(),
            Some("Mandrh isolates autonomous agents in hardware-verified compartments (ADR-0033).")
        );
        assert!(validate_narrative(&ledger, "0.0.1").is_empty());
    }

    #[test]
    fn mandrh_blurb_hype_term_is_rejected() {
        let bad = VALID_SAMPLE.replace(
            "  wings:\n",
            "  mandrh: \"Mandrh is a cockpit for agents.\"\n  wings:\n",
        );
        let Ok(ledger) = parse_narrative_yaml(&bad) else {
            panic!("must parse");
        };
        let errs = validate_narrative(&ledger, "0.0.1");
        assert!(
            errs.iter()
                .any(|e| e.code == "NARRATIVE_HYPE" && e.message.contains("trinity.mandrh")),
            "expected NARRATIVE_HYPE for trinity.mandrh, got: {errs:?}"
        );
    }

    #[test]
    fn contains_word_ci_handles_multibyte_utf8_and_contraction_boundaries() {
        assert!(!contains_word_ci("a—b", "—"));
        assert!(contains_word_ci("a—b — end", "—"));
        assert!(!contains_word_ci("caféx", "café"));
        assert!(contains_word_ci("caféx café", "café"));

        let mut errs = Vec::new();
        check_prose_field("test", "Split's checksum matches.", &[], &mut errs);
        assert!(errs.is_empty());
        check_prose_field("test", "It's a contraction.", &[], &mut errs);
        assert!(errs.iter().any(|e| e.code == "NARRATIVE_STYLE"));
    }

    #[test]
    fn rejects_invisible_chars_and_unsafe_cta_or_wing_urls() {
        let with_tag = VALID_SAMPLE.replace("Sharbh", "Sharbh\u{E0061}");
        let Err(parse_errs) = parse_narrative_yaml(&with_tag) else {
            panic!("must reject Unicode Tag characters");
        };
        assert!(parse_errs.iter().any(|e| e.code == "NARRATIVE_INVISIBLE"));

        let xss_cta = VALID_SAMPLE.replace("\"#verify-today\"", "\"javascript:alert(1)\"");
        let Ok(ledger) = parse_narrative_yaml(&xss_cta) else {
            panic!("must parse for validation");
        };
        let errs = validate_narrative(&ledger, "0.0.1");
        assert!(errs.iter().any(|e| e.code == "NARRATIVE_URL"));

        let bad_wing = VALID_SAMPLE.replace("\"https://sharbh.dev/\"", "\"javascript:evil()\"");
        let Ok(ledger2) = parse_narrative_yaml(&bad_wing) else {
            panic!("must parse for validation");
        };
        let errs2 = validate_narrative(&ledger2, "0.0.1");
        assert!(errs2.iter().any(|e| e.code == "NARRATIVE_URL"));
    }
}
