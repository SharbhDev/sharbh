//! Non-Cargo `CycloneDX 1.6` SBOM, SPDX expression allowlist, and forbidden-symbol audit (`P-01`).

use crate::types::{NonCargoComponent, SupplyChainError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Canonical `CycloneDX` `bomFormat` string.
pub const CYCLONEDX_BOM_FORMAT: &str = "CycloneDX";
/// Canonical `CycloneDX` `specVersion` string.
pub const CYCLONEDX_SPEC_VERSION: &str = "1.6";

/// Globally permitted SPDX identifiers matching `AGENTS.md` §1 and `deny.toml`.
pub const ALLOWED_BASE_SPDX: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Apache-2.0 WITH LLVM-exception",
];

/// Components forbidden from bundling inside Sharbh release archives (`deny.toml`, `specs/verify.md` Gate 3).
pub const FORBIDDEN_BUNDLED_COMPONENTS: &[&str] = &[
    "espeak-ng",
    "espeak-rs",
    "espeak-ng-sys",
    "openssl-sys",
    "native-tls",
    "aws-lc-rs",
    "aws-lc-sys",
    "onig",
    "onig_sys",
    "mupdf",
    "mupdf-sys",
    "audio_thread_priority",
    "openmls",
    "bolero-kani",
    "z3-sys",
    "cbindgen",
    "uniffi",
    "libduckdb-sys",
    "gtk4-sys",
    "webkit2gtk-sys",
    "fltk-sys",
    "bwrap",
    "semgrep",
    "shannon",
    "cbmc",
    "codeql",
    "atlas",
    "unsloth_cli",
    "vvaharness",
    "strix",
    "lean",
    "verus",
    "kani",
    "dafny",
    "cosign",
    "nats-server",
    "agentgateway",
    "cargo-nextest",
    "git",
    "ffmpeg",
];

/// Forbidden symbol and shared-library substrings scanned in `nm`/`otool`/`ldd`/`readelf` output.
pub const FORBIDDEN_BINARY_SYMBOLS: &[&str] = &[
    "espeak_",
    "espeak-ng",
    "libespeak",
    "libssl",
    "libcrypto",
    "ssl_ctx_new",
    "evp_md_ctx",
    "aws_lc_",
    "aws-lc",
    "onig_init",
    "onig_new",
    "libonig",
    "fz_new_context",
    "libmupdf",
    "duckdb_open",
    "libduckdb",
    "libgtk-4",
    "libwebkit2gtk",
    "libfltk",
    "libavcodec",
    "libavformat",
    "ffmpeg",
    "uniffi_",
];

/// Result of auditing symbol-table or dynamic-library output for forbidden linkage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolAuditReport {
    pub scanned_lines: usize,
    pub violations: Vec<String>,
}

/// `CycloneDX 1.6` Bill of Materials emitted for non-Cargo artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxBom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    pub version: u32,
    pub metadata: CycloneDxMetadata,
    pub components: Vec<CycloneDxComponent>,
}

/// Root metadata block of a [`CycloneDxBom`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxMetadata {
    pub component: CycloneDxRootComponent,
}

/// Root application descriptor inside [`CycloneDxMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxRootComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
}

/// Non-Cargo library entry inside [`CycloneDxBom`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
    pub hashes: Vec<CycloneDxHash>,
    pub licenses: Vec<CycloneDxLicense>,
    #[serde(rename = "externalReferences")]
    pub external_references: Vec<CycloneDxExternalRef>,
    pub properties: Vec<CycloneDxProperty>,
}

/// Cryptographic digest attached to a [`CycloneDxComponent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxHash {
    pub alg: String,
    pub content: String,
}

/// SPDX license expression attached to a [`CycloneDxComponent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxLicense {
    pub expression: String,
}

/// Origin reference attached to a [`CycloneDxComponent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxExternalRef {
    #[serde(rename = "type")]
    pub ref_type: String,
    pub url: String,
}

/// Key-value audit property attached to a [`CycloneDxComponent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CycloneDxProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SpdxToken {
    LParen,
    RParen,
    And,
    Or,
    Atom(String),
}

fn is_valid_field(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(|c| c.is_control() || is_bidi_override(c))
}

fn normalize_component_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

fn is_forbidden_component(name: &str) -> bool {
    let norm = normalize_component_name(name);
    FORBIDDEN_BUNDLED_COMPONENTS
        .iter()
        .any(|banned| normalize_component_name(banned) == norm)
}

fn is_unicode_exception_crate(name: &str) -> bool {
    matches!(
        name,
        "unicode-ident"
            | "unicode-normalization"
            | "litemap"
            | "potential_utf"
            | "tinystr"
            | "writeable"
    ) || name.starts_with("icu_")
        || name.starts_with("yoke")
        || name.starts_with("zerofrom")
        || name.starts_with("zerotrie")
        || name.starts_with("zerovec")
}

fn is_doc_or_weight_component(name: &str) -> bool {
    let lower = normalize_component_name(name);
    lower.starts_with("parakeet")
        || lower.ends_with(".onnx")
        || lower.ends_with(".gguf")
        || lower.ends_with(".safetensors")
        || lower.ends_with(".md")
        || lower.starts_with("spec-")
}

/// Checks one SPDX atom (or `<id> WITH <exception>`) against Sharbh's base allowlist and scoped exceptions.
fn is_spdx_atom_allowed(component_name: &str, spdx_atom: &str) -> bool {
    if ALLOWED_BASE_SPDX.contains(&spdx_atom) {
        return true;
    }
    match spdx_atom {
        "CC-BY-4.0" => is_doc_or_weight_component(component_name),
        "OpenSSL" => component_name == "ring",
        "CDLA-Permissive-2.0" => matches!(component_name, "webpki-roots" | "webpki-root-certs"),
        "Zlib" => matches!(component_name, "zlib-rs" | "foldhash" | "slotmap"),
        "Unicode-3.0" => is_unicode_exception_crate(component_name),
        _ => false,
    }
}

fn is_spdx_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+' | ':')
}

fn tokenize_spdx(expression: &str) -> Result<Vec<SpdxToken>, SupplyChainError> {
    if !is_valid_field(expression) {
        return Err(SupplyChainError::ForbiddenLicense(
            "SPDX expression must be non-empty and free of control characters".to_owned(),
        ));
    }
    let mut raw_tokens: Vec<String> = Vec::new();
    let mut chars = expression.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == '(' {
            raw_tokens.push("(".to_owned());
        } else if c == ')' {
            raw_tokens.push(")".to_owned());
        } else if is_spdx_ident_char(c) {
            let mut ident = String::new();
            ident.push(c);
            while let Some(&next) = chars.peek() {
                if is_spdx_ident_char(next) {
                    ident.push(next);
                    let _ = chars.next();
                } else {
                    break;
                }
            }
            raw_tokens.push(ident);
        } else {
            return Err(SupplyChainError::ForbiddenLicense(format!(
                "invalid character '{c}' in SPDX expression '{expression}'"
            )));
        }
    }

    let mut tokens: Vec<SpdxToken> = Vec::with_capacity(raw_tokens.len());
    let mut idx = 0usize;
    while idx < raw_tokens.len() {
        match raw_tokens[idx].as_str() {
            "(" => tokens.push(SpdxToken::LParen),
            ")" => tokens.push(SpdxToken::RParen),
            "AND" => tokens.push(SpdxToken::And),
            "OR" => tokens.push(SpdxToken::Or),
            "WITH" => {
                return Err(SupplyChainError::ForbiddenLicense(format!(
                    "unexpected WITH in SPDX expression '{expression}'"
                )));
            }
            id => {
                if idx + 1 < raw_tokens.len() && raw_tokens[idx + 1] == "WITH" {
                    let Some(exc) = raw_tokens.get(idx + 2) else {
                        return Err(SupplyChainError::ForbiddenLicense(format!(
                            "missing exception after WITH in SPDX expression '{expression}'"
                        )));
                    };
                    if matches!(exc.as_str(), "(" | ")" | "AND" | "OR" | "WITH") {
                        return Err(SupplyChainError::ForbiddenLicense(format!(
                            "invalid exception token '{exc}' in SPDX expression '{expression}'"
                        )));
                    }
                    tokens.push(SpdxToken::Atom(format!("{id} WITH {exc}")));
                    idx += 2;
                } else {
                    tokens.push(SpdxToken::Atom(id.to_owned()));
                }
            }
        }
        idx += 1;
    }
    Ok(tokens)
}

struct SpdxParser<'a> {
    component_name: Option<&'a str>,
    allow_cc_by_4: bool,
    tokens: &'a [SpdxToken],
    pos: usize,
}

impl<'a> SpdxParser<'a> {
    fn parse_or(&mut self) -> Result<bool, SupplyChainError> {
        let mut allowed = self.parse_and()?;
        while matches!(self.tokens.get(self.pos), Some(SpdxToken::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            allowed = allowed || rhs;
        }
        Ok(allowed)
    }

    fn parse_and(&mut self) -> Result<bool, SupplyChainError> {
        let mut allowed = self.parse_primary()?;
        while matches!(self.tokens.get(self.pos), Some(SpdxToken::And)) {
            self.pos += 1;
            let rhs = self.parse_primary()?;
            allowed = allowed && rhs;
        }
        Ok(allowed)
    }

    fn parse_primary(&mut self) -> Result<bool, SupplyChainError> {
        match self.tokens.get(self.pos) {
            Some(SpdxToken::LParen) => {
                self.pos += 1;
                let inner = self.parse_or()?;
                if !matches!(self.tokens.get(self.pos), Some(SpdxToken::RParen)) {
                    return Err(SupplyChainError::ForbiddenLicense(
                        "unclosed '(' in SPDX expression".to_owned(),
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(SpdxToken::Atom(atom)) => {
                self.pos += 1;
                let allowed = match self.component_name {
                    Some(name) => is_spdx_atom_allowed(name, atom),
                    None => {
                        if atom == "CC-BY-4.0" {
                            self.allow_cc_by_4
                        } else {
                            ALLOWED_BASE_SPDX.contains(&atom.as_str())
                        }
                    }
                };
                Ok(allowed)
            }
            _ => Err(SupplyChainError::ForbiddenLicense(
                "malformed SPDX expression".to_owned(),
            )),
        }
    }
}

/// Validates an SPDX expression for `component_name` under Sharbh's allowlist and scoped exceptions.
pub fn audit_spdx_expression(
    component_name: &str,
    expression: &str,
) -> Result<(), SupplyChainError> {
    let tokens = tokenize_spdx(expression)?;
    if tokens.is_empty() {
        return Err(SupplyChainError::ForbiddenLicense(
            "empty SPDX expression".to_owned(),
        ));
    }
    let mut parser = SpdxParser {
        component_name: Some(component_name),
        allow_cc_by_4: true,
        tokens: &tokens,
        pos: 0,
    };
    let allowed = parser.parse_or()?;
    if parser.pos != tokens.len() {
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "unexpected trailing token in SPDX expression '{expression}'"
        )));
    }
    if !allowed {
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "component '{component_name}' license '{expression}' is not allowed"
        )));
    }
    Ok(())
}

/// Validates an SPDX expression with zero crate-name exceptions and explicit `CC-BY-4.0` scoping.
pub fn audit_strict_spdx_expression(
    expression: &str,
    allow_cc_by_4: bool,
) -> Result<(), SupplyChainError> {
    let tokens = tokenize_spdx(expression)?;
    if tokens.is_empty() {
        return Err(SupplyChainError::ForbiddenLicense(
            "empty SPDX expression".to_owned(),
        ));
    }
    let mut parser = SpdxParser {
        component_name: None,
        allow_cc_by_4,
        tokens: &tokens,
        pos: 0,
    };
    let allowed = parser.parse_or()?;
    if parser.pos != tokens.len() {
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "unexpected trailing token in SPDX expression '{expression}'"
        )));
    }
    if !allowed {
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "license '{expression}' is not allowed under strict SPDX policy"
        )));
    }
    Ok(())
}

/// Scans `nm`, `otool -L`, `ldd`, or `readelf -Ws` output for forbidden linked symbols or libraries.
pub fn audit_symbol_table(tool_output: &str) -> Result<SymbolAuditReport, SupplyChainError> {
    let mut scanned_lines = 0usize;
    let mut matched: BTreeSet<String> = BTreeSet::new();
    for line in tool_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        scanned_lines += 1;
        let lower = trimmed.to_ascii_lowercase();
        for &pattern in FORBIDDEN_BINARY_SYMBOLS {
            if lower.contains(pattern) {
                matched.insert(pattern.to_owned());
            }
        }
    }
    if !matched.is_empty() {
        let violations: Vec<String> = matched.into_iter().collect();
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "forbidden binary symbols detected: {}",
            violations.join(", ")
        )));
    }
    Ok(SymbolAuditReport {
        scanned_lines,
        violations: Vec::new(),
    })
}

/// Audits a slice of [`NonCargoComponent`] records for banlist, SPDX, digest, and symbol-scan flags.
pub fn audit_non_cargo_components(
    components: &[NonCargoComponent],
) -> Result<(), SupplyChainError> {
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    for comp in components {
        if !is_valid_field(&comp.name)
            || !is_valid_field(&comp.version)
            || !is_valid_field(&comp.origin)
            || !is_valid_field(&comp.spdx_license)
        {
            return Err(SupplyChainError::ForbiddenLicense(
                "non-Cargo component fields must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        if !seen.insert((comp.name.as_str(), comp.version.as_str())) {
            return Err(SupplyChainError::ForbiddenLicense(format!(
                "duplicate non-Cargo component '{}@{}'",
                comp.name, comp.version
            )));
        }
        if is_forbidden_component(&comp.name) {
            return Err(SupplyChainError::ForbiddenLicense(format!(
                "forbidden bundled component '{}'",
                comp.name
            )));
        }
        if comp.artifact_sha256 == [0u8; 32] {
            return Err(SupplyChainError::ForbiddenLicense(format!(
                "component '{}' has empty all-zero SHA-256 digest",
                comp.name
            )));
        }
        if !comp.forbidden_symbols_checked {
            return Err(SupplyChainError::ForbiddenLicense(format!(
                "component '{}' missing forbidden symbol audit",
                comp.name
            )));
        }
        audit_spdx_expression(&comp.name, &comp.spdx_license)?;
    }
    Ok(())
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Generates a deterministic `CycloneDX 1.6` SBOM after auditing every non-Cargo component.
pub fn generate_cyclonedx_16_sbom(
    app_version: &str,
    components: &[NonCargoComponent],
) -> Result<CycloneDxBom, SupplyChainError> {
    if !is_valid_field(app_version) {
        return Err(SupplyChainError::ForbiddenLicense(
            "SBOM app_version must be non-empty and free of control characters".to_owned(),
        ));
    }
    audit_non_cargo_components(components)?;
    let mut sorted: Vec<&NonCargoComponent> = components.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));

    let bom_components = sorted
        .into_iter()
        .map(|c| CycloneDxComponent {
            component_type: "library".to_owned(),
            name: c.name.clone(),
            version: c.version.clone(),
            hashes: vec![CycloneDxHash {
                alg: "SHA-256".to_owned(),
                content: encode_hex_lower(&c.artifact_sha256),
            }],
            licenses: vec![CycloneDxLicense {
                expression: c.spdx_license.clone(),
            }],
            external_references: vec![CycloneDxExternalRef {
                ref_type: "distribution".to_owned(),
                url: c.origin.clone(),
            }],
            properties: vec![CycloneDxProperty {
                name: "sharbh:forbidden_symbols_checked".to_owned(),
                value: "true".to_owned(),
            }],
        })
        .collect();

    Ok(CycloneDxBom {
        bom_format: CYCLONEDX_BOM_FORMAT.to_owned(),
        spec_version: CYCLONEDX_SPEC_VERSION.to_owned(),
        version: 1,
        metadata: CycloneDxMetadata {
            component: CycloneDxRootComponent {
                component_type: "application".to_owned(),
                name: "sharbh".to_owned(),
                version: app_version.to_owned(),
            },
        },
        components: bom_components,
    })
}

/// Generates a deterministic JSON-encoded `CycloneDX 1.6` SBOM for non-Cargo artifacts.
pub fn generate_cyclonedx_16_sbom_json(
    app_version: &str,
    components: &[NonCargoComponent],
) -> Result<Vec<u8>, SupplyChainError> {
    let bom = generate_cyclonedx_16_sbom(app_version, components)?;
    serde_json::to_vec(&bom).map_err(|e| {
        SupplyChainError::ForbiddenLicense(format!("serialize CycloneDX 1.6 SBOM: {e}"))
    })
}

/// Workspace or transitive Cargo crate entry parsed from `cargo metadata --format-version 1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceCrateComponent {
    pub name: String,
    pub version: String,
    pub license: Option<String>,
    pub purl: String,
    pub sha256_hex: Option<String>,
}

fn normalize_legacy_spdx_slash(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains('/') && !trimmed.contains(" OR ") && !trimmed.contains(" AND ") {
        let parts: Vec<&str> = trimmed.split('/').map(str::trim).collect();
        if parts.iter().all(|p| !p.is_empty()) {
            return parts.join(" OR ");
        }
    }
    trimmed.to_owned()
}

/// Maximum allowed `cargo metadata` JSON byte length (`32 MiB`).
pub const MAX_CARGO_METADATA_BYTES: usize = 32 * 1024 * 1024;
/// Maximum allowed package components parsed into one SBOM.
pub const MAX_SBOM_COMPONENTS: usize = 8_192;

fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn validate_purl_segment(val: &str, label: &str) -> Result<(), SupplyChainError> {
    if val.is_empty()
        || val.len() > 128
        || val == "."
        || val == ".."
        || val.contains("..")
        || val.chars().any(|c| {
            c.is_control()
                || is_bidi_override(c)
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '@' | '?' | '#')
        })
    {
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "invalid cargo metadata package {label}: '{val}'"
        )));
    }
    Ok(())
}

/// Parses `cargo metadata --format-version 1` JSON into sorted [`WorkspaceCrateComponent`] entries.
pub fn parse_cargo_metadata_components(
    metadata_json: &[u8],
) -> Result<Vec<WorkspaceCrateComponent>, SupplyChainError> {
    if metadata_json.len() > MAX_CARGO_METADATA_BYTES {
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "cargo metadata JSON exceeds {MAX_CARGO_METADATA_BYTES} bytes"
        )));
    }
    let doc: serde_json::Value = serde_json::from_slice(metadata_json).map_err(|e| {
        SupplyChainError::ForbiddenLicense(format!("parse cargo metadata JSON: {e}"))
    })?;
    let packages = doc
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            SupplyChainError::ForbiddenLicense("cargo metadata missing packages array".to_owned())
        })?;
    if packages.len() > MAX_SBOM_COMPONENTS {
        return Err(SupplyChainError::ForbiddenLicense(format!(
            "cargo metadata package count exceeds {MAX_SBOM_COMPONENTS}"
        )));
    }
    let mut out = Vec::with_capacity(packages.len());
    for pkg in packages {
        let name = pkg
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                SupplyChainError::ForbiddenLicense("cargo metadata package missing name".to_owned())
            })?;
        validate_purl_segment(name, "name")?;
        let version = pkg
            .get("version")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                SupplyChainError::ForbiddenLicense(format!(
                    "cargo metadata package '{name}' missing version"
                ))
            })?;
        validate_purl_segment(version, "version")?;
        let raw_license = pkg
            .get("license")
            .and_then(serde_json::Value::as_str)
            .map(normalize_legacy_spdx_slash);
        let license = match raw_license {
            None if name == "ring" => Some("MIT AND ISC AND OpenSSL".to_owned()),
            other => other,
        };
        out.push(WorkspaceCrateComponent {
            name: name.to_owned(),
            version: version.to_owned(),
            license,
            purl: format!("pkg:cargo/{name}@{version}"),
            sha256_hex: None,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    Ok(out)
}

/// Audits all workspace and resolved crates against Sharbh's SPDX allowlist and emits a
/// deterministic `CycloneDX 1.6` SBOM JSON string.
pub fn generate_workspace_cyclonedx_16_sbom_json(
    root_name: &str,
    root_version: &str,
    components: &[WorkspaceCrateComponent],
) -> Result<String, SupplyChainError> {
    if !is_valid_field(root_name) || !is_valid_field(root_version) {
        return Err(SupplyChainError::ForbiddenLicense(
            "workspace SBOM root_name and root_version must be non-empty".to_owned(),
        ));
    }
    let mut sorted: Vec<&WorkspaceCrateComponent> = components.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));

    let mut bom_components = Vec::with_capacity(sorted.len());
    for comp in sorted {
        if !is_valid_field(&comp.name) || !is_valid_field(&comp.version) {
            return Err(SupplyChainError::ForbiddenLicense(
                "workspace crate name/version must be non-empty and free of control chars"
                    .to_owned(),
            ));
        }
        if is_forbidden_component(&comp.name) {
            return Err(SupplyChainError::ForbiddenLicense(format!(
                "forbidden bundled crate '{}'",
                comp.name
            )));
        }
        let expr = comp.license.as_deref().ok_or_else(|| {
            SupplyChainError::ForbiddenLicense(format!(
                "crate '{}@{}' missing SPDX license expression",
                comp.name, comp.version
            ))
        })?;
        audit_spdx_expression(&comp.name, expr)?;
        let hashes = match &comp.sha256_hex {
            Some(hex) => vec![CycloneDxHash {
                alg: "SHA-256".to_owned(),
                content: hex.to_ascii_lowercase(),
            }],
            None => Vec::new(),
        };
        bom_components.push(CycloneDxComponent {
            component_type: "library".to_owned(),
            name: comp.name.clone(),
            version: comp.version.clone(),
            hashes,
            licenses: vec![CycloneDxLicense {
                expression: expr.to_owned(),
            }],
            external_references: Vec::new(),
            properties: vec![CycloneDxProperty {
                name: "sharbh:purl".to_owned(),
                value: comp.purl.clone(),
            }],
        });
    }

    let bom = CycloneDxBom {
        bom_format: CYCLONEDX_BOM_FORMAT.to_owned(),
        spec_version: CYCLONEDX_SPEC_VERSION.to_owned(),
        version: 1,
        metadata: CycloneDxMetadata {
            component: CycloneDxRootComponent {
                component_type: "application".to_owned(),
                name: root_name.to_owned(),
                version: root_version.to_owned(),
            },
        },
        components: bom_components,
    };
    serde_json::to_string_pretty(&bom).map_err(|e| {
        SupplyChainError::ForbiddenLicense(format!("serialize workspace CycloneDX 1.6 SBOM: {e}"))
    })
}

#[cfg(test)]
mod sbom_hardening_tests {
    use super::*;

    #[test]
    fn valid_field_and_purl_reject_unicode_tags_invisibles_and_traversal() {
        assert!(!is_valid_field("openssl\u{E0061}"));
        assert!(!is_valid_field("pkg\u{202E}name"));
        assert!(is_valid_field("srx-verify"));

        assert!(validate_purl_segment("..", "name").is_err());
        assert!(validate_purl_segment("a..b", "name").is_err());
        assert!(validate_purl_segment("pkg\u{E0061}", "name").is_err());
        assert!(validate_purl_segment("srx-verify", "name").is_ok());
    }
}
