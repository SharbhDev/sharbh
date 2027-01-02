//! Pure-Rust Composite Surface Ratchet (`cargo xtask ratchet <check|report|diff|dynamic>`).
//!
//! Enforces `.srx/ratchet.toml` (explicit TOML config exception per `design/rewrite.md`),
//! keeping `tools/srx-xtask/src/ratchet.rs` dedicated to
//! `cargo xtask tdd clippy-ratchet`.

#![forbid(unsafe_code)]

use crate::dispatch::{read_regular_utf8_capped, read_version};
use crate::package::run_cmd_bounded;
use crate::release::{PreKind, SemVer, parse_semver};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const RATCHET_REL_PATH: &str = ".srx/ratchet.toml";
const MAX_RATCHET_BYTES: u64 = 1024 * 1024;
const MAX_DENY_BYTES: u64 = 1024 * 1024;
const MAX_ADR_BYTES: u64 = 1024 * 1024;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 512 * 1024;
const MAX_GIT_BYTES: usize = 1024 * 1024;
const METADATA_TIMEOUT: Duration = Duration::from_secs(120);
const GIT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitClass {
    RoiRewrite,
    DisposableShim,
    Engine,
    Custody,
    OsAbi,
}

impl ExitClass {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "RoiRewrite" => Ok(Self::RoiRewrite),
            "DisposableShim" => Ok(Self::DisposableShim),
            "Engine" => Ok(Self::Engine),
            "Custody" => Ok(Self::Custody),
            "OsAbi" => Ok(Self::OsAbi),
            other => Err(format!(
                "Invalid ExitClass '{other}'. Use RoiRewrite, DisposableShim, Engine, Custody, or OsAbi."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoiRewrite => "RoiRewrite",
            Self::DisposableShim => "DisposableShim",
            Self::Engine => "Engine",
            Self::Custody => "Custody",
            Self::OsAbi => "OsAbi",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GraphCeiling {
    pub transitive_crates: usize,
    pub native_build_crates: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynamicBudgets {
    pub shipped_binary_kib: u64,
    pub cold_compile_secs: u64,
    pub srxd_idle_rss_mib: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DynamicMeasurement {
    pub shipped_binary_kib: Option<u64>,
    pub cold_compile_secs: Option<u64>,
    pub srxd_idle_rss_mib: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenySunset {
    pub id: String,
    pub sunset_version: String,
    pub review_after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowIncrease {
    pub crate_name: String,
    pub exit_class: ExitClass,
    pub trait_wrapper: String,
    pub adr_path: String,
    pub sunset_version: String,
    pub reason: String,
    pub review_after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone2Removal {
    pub path: String,
    pub adr_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetConfig {
    pub schema_version: u64,
    pub repo: String,
    pub aggregation: String,
    pub locked_manifests: Vec<String>,
    pub unlocked_manifests: Vec<String>,
    pub runtime_default: GraphCeiling,
    pub optional: GraphCeiling,
    pub dynamic_artifact: DynamicBudgets,
    pub zone2_code_paths: Vec<String>,
    pub exit_class_overrides: BTreeMap<String, ExitClass>,
    pub deny_sunsets: Vec<DenySunset>,
    pub allow_increases: Vec<AllowIncrease>,
    pub zone2_removals: Vec<Zone2Removal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphMeasurement {
    pub runtime_default: GraphCeiling,
    pub optional: GraphCeiling,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyParity {
    pub allow_git_empty: bool,
    pub ignored_advisories: BTreeSet<String>,
    pub wrapper_bans: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_number_str(&self) -> Option<&str> {
        match self {
            Self::Number(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

pub fn parse_json_value(input: &str) -> Result<JsonValue, String> {
    if input.len() > MAX_METADATA_BYTES {
        return Err("JSON payload exceeds 16 MiB limit.".to_owned());
    }
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("Trailing JSON byte at offset {}.", parser.pos));
    }
    Ok(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded.".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.consume_lit(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.consume_lit(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.consume_lit(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(JsonValue::Number),
            Some(b) => Err(format!(
                "Unexpected JSON byte 0x{b:02x} at offset {}.",
                self.pos
            )),
            None => Err("Unexpected end of JSON input.".to_owned()),
        }
    }

    fn consume_lit(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("Invalid JSON literal at offset {}.", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(format!(
                    "Expected ':' in JSON object at offset {}.",
                    self.pos
                ));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => {
                    return Err(format!(
                        "Expected ',' or '}}' in JSON object at offset {}.",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => {
                    return Err(format!(
                        "Expected ',' or ']' in JSON array at offset {}.",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next_byte() != Some(b'"') {
            return Err(format!("Expected '\"' at offset {}.", self.pos));
        }
        let mut out = String::new();
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => return Ok(out),
                b'\\' => match self.next_byte() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{0008}'),
                    Some(b'f') => out.push('\u{000C}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("Lone high surrogate in JSON string.".to_owned());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("Invalid low surrogate in JSON string.".to_owned());
                            }
                            let scalar = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(scalar)
                                .ok_or_else(|| "Invalid surrogate scalar.".to_owned())?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "Invalid unicode escape in JSON.".to_owned())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(format!("Invalid JSON escape at offset {}.", self.pos)),
                },
                0x00..=0x1F => {
                    return Err(format!("Unescaped control byte in JSON at {}.", self.pos));
                }
                0x20..=0x7F => out.push(char::from(b)),
                _ => {
                    let start = self.pos - 1;
                    while let Some(&nb) = self.bytes.get(self.pos) {
                        if nb >= 0x80 {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    let slice = self
                        .bytes
                        .get(start..self.pos)
                        .ok_or_else(|| "Invalid UTF-8 slice in JSON.".to_owned())?;
                    let s = std::str::from_utf8(slice)
                        .map_err(|_| "Invalid UTF-8 bytes in JSON string.".to_owned())?;
                    out.push_str(s);
                }
            }
        }
        Err("Unterminated JSON string.".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "Truncated \\u escape in JSON.".to_owned())?;
        let text = std::str::from_utf8(slice).map_err(|_| "Non-ASCII \\u escape.".to_owned())?;
        let val =
            u16::from_str_radix(text, 16).map_err(|_| "Invalid hex \\u escape.".to_owned())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "Invalid JSON number.".to_owned())?;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| "Invalid UTF-8 in JSON number.".to_owned())
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_string(raw: &str, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return Err(format!("line {line_no}: expected double-quoted string."));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                _ => return Err(format!("line {line_no}: invalid escape in TOML string.")),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_toml_u64(raw: &str, line_no: usize) -> Result<u64, String> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| format!("line {line_no}: expected unsigned integer."))
}

fn parse_toml_string_array(raw: &str, line_no: usize) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(format!("line {line_no}: expected string array '[...]'."));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_quotes {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
            cur.push(ch);
        } else if ch == ',' {
            let entry = cur.trim();
            if !entry.is_empty() {
                items.push(parse_toml_string(entry, line_no)?);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err(format!("line {line_no}: unterminated string in array."));
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail, line_no)?);
    }
    Ok(items)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlSection {
    Root,
    Manifests,
    StaticRuntimeDefault,
    StaticOptional,
    DynamicArtifact,
    Zone2,
    ExitClassOverrides,
    DenySunset(usize),
    AllowIncrease(usize),
    Zone2Removal(usize),
}

pub fn parse_ratchet_toml(text: &str) -> Result<RatchetConfig, String> {
    let mut cfg = RatchetConfig {
        schema_version: 0,
        repo: String::new(),
        aggregation: String::new(),
        locked_manifests: Vec::new(),
        unlocked_manifests: Vec::new(),
        runtime_default: GraphCeiling::default(),
        optional: GraphCeiling::default(),
        dynamic_artifact: DynamicBudgets::default(),
        zone2_code_paths: Vec::new(),
        exit_class_overrides: BTreeMap::new(),
        deny_sunsets: Vec::new(),
        allow_increases: Vec::new(),
        zone2_removals: Vec::new(),
    };
    let mut section = TomlSection::Root;
    let mut seen_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut seen_sections: BTreeSet<String> = BTreeSet::new();
    let mut section_id = "root".to_owned();

    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line_no = i + 1;
        let cleaned = strip_toml_comment(lines[i]).trim();
        i += 1;
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.starts_with("[[") && cleaned.ends_with("]]") {
            let name = cleaned[2..cleaned.len() - 2].trim();
            match name {
                "deny_sunsets" => {
                    let idx = cfg.deny_sunsets.len();
                    cfg.deny_sunsets.push(DenySunset {
                        id: String::new(),
                        sunset_version: String::new(),
                        review_after: None,
                    });
                    section = TomlSection::DenySunset(idx);
                    section_id = format!("deny_sunsets[{idx}]");
                }
                "allow_increases" => {
                    let idx = cfg.allow_increases.len();
                    cfg.allow_increases.push(AllowIncrease {
                        crate_name: String::new(),
                        exit_class: ExitClass::RoiRewrite,
                        trait_wrapper: String::new(),
                        adr_path: String::new(),
                        sunset_version: String::new(),
                        reason: String::new(),
                        review_after: None,
                    });
                    section = TomlSection::AllowIncrease(idx);
                    section_id = format!("allow_increases[{idx}]");
                }
                "zone2_removals" => {
                    let idx = cfg.zone2_removals.len();
                    cfg.zone2_removals.push(Zone2Removal {
                        path: String::new(),
                        adr_path: String::new(),
                        reason: String::new(),
                    });
                    section = TomlSection::Zone2Removal(idx);
                    section_id = format!("zone2_removals[{idx}]");
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unknown array table '[[{other}]]'."
                    ));
                }
            }
            continue;
        }
        if cleaned.starts_with('[') && cleaned.ends_with(']') {
            let name = cleaned[1..cleaned.len() - 1].trim();
            if !seen_sections.insert(name.to_owned()) {
                return Err(format!("line {line_no}: duplicate section '[{name}]'."));
            }
            section = match name {
                "manifests" => TomlSection::Manifests,
                "static_graph.runtime_default" => TomlSection::StaticRuntimeDefault,
                "static_graph.optional" => TomlSection::StaticOptional,
                "dynamic_artifact" => TomlSection::DynamicArtifact,
                "zone2" => TomlSection::Zone2,
                "exit_class_overrides" => TomlSection::ExitClassOverrides,
                other => return Err(format!("line {line_no}: unknown section '[{other}]'.")),
            };
            section_id = name.to_owned();
            continue;
        }
        let Some((raw_key, raw_val_head)) = cleaned.split_once('=') else {
            return Err(format!("line {line_no}: expected 'key = value'."));
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(format!("line {line_no}: empty key."));
        }
        let key_set = seen_keys.entry(section_id.clone()).or_default();
        if !key_set.insert(key.to_owned()) {
            return Err(format!(
                "line {line_no}: duplicate key '{key}' in section '{section_id}'."
            ));
        }
        let mut val_buf = raw_val_head.trim().to_owned();
        if val_buf.starts_with('[') && !val_buf.ends_with(']') {
            let mut closed = false;
            while i < lines.len() {
                let next_clean = strip_toml_comment(lines[i]).trim();
                i += 1;
                if next_clean.is_empty() {
                    continue;
                }
                val_buf.push(' ');
                val_buf.push_str(next_clean);
                if next_clean.ends_with(']') {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(format!("line {line_no}: unterminated array for '{key}'."));
            }
        }
        apply_toml_kv(&mut cfg, &section, key, &val_buf, line_no)?;
    }
    validate_parsed_config(&cfg)?;
    Ok(cfg)
}

fn apply_toml_kv(
    cfg: &mut RatchetConfig,
    section: &TomlSection,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), String> {
    match section {
        TomlSection::Root => match key {
            "schema_version" => cfg.schema_version = parse_toml_u64(val, line_no)?,
            "repo" => cfg.repo = parse_toml_string(val, line_no)?,
            "aggregation" => cfg.aggregation = parse_toml_string(val, line_no)?,
            other => return Err(format!("line {line_no}: unknown root key '{other}'.")),
        },
        TomlSection::Manifests => match key {
            "locked" => cfg.locked_manifests = parse_toml_string_array(val, line_no)?,
            "unlocked" => cfg.unlocked_manifests = parse_toml_string_array(val, line_no)?,
            other => {
                return Err(format!(
                    "line {line_no}: unknown [manifests] key '{other}'."
                ));
            }
        },
        TomlSection::StaticRuntimeDefault => match key {
            "transitive_crates" => {
                cfg.runtime_default.transitive_crates =
                    usize::try_from(parse_toml_u64(val, line_no)?)
                        .map_err(|_| format!("line {line_no}: transitive_crates overflow."))?;
            }
            "native_build_crates" => {
                cfg.runtime_default.native_build_crates =
                    usize::try_from(parse_toml_u64(val, line_no)?)
                        .map_err(|_| format!("line {line_no}: native_build_crates overflow."))?;
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown [static_graph.runtime_default] key '{other}'."
                ));
            }
        },
        TomlSection::StaticOptional => match key {
            "transitive_crates" => {
                cfg.optional.transitive_crates = usize::try_from(parse_toml_u64(val, line_no)?)
                    .map_err(|_| format!("line {line_no}: transitive_crates overflow."))?;
            }
            "native_build_crates" => {
                cfg.optional.native_build_crates =
                    usize::try_from(parse_toml_u64(val, line_no)?)
                        .map_err(|_| format!("line {line_no}: native_build_crates overflow."))?;
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown [static_graph.optional] key '{other}'."
                ));
            }
        },
        TomlSection::DynamicArtifact => match key {
            "shipped_binary_kib" => {
                cfg.dynamic_artifact.shipped_binary_kib = parse_toml_u64(val, line_no)?
            }
            "cold_compile_secs" => {
                cfg.dynamic_artifact.cold_compile_secs = parse_toml_u64(val, line_no)?
            }
            "srxd_idle_rss_mib" => {
                cfg.dynamic_artifact.srxd_idle_rss_mib = parse_toml_u64(val, line_no)?
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown [dynamic_artifact] key '{other}'."
                ));
            }
        },
        TomlSection::Zone2 => match key {
            "code_paths" => cfg.zone2_code_paths = parse_toml_string_array(val, line_no)?,
            other => return Err(format!("line {line_no}: unknown [zone2] key '{other}'.")),
        },
        TomlSection::ExitClassOverrides => {
            let class = ExitClass::parse(&parse_toml_string(val, line_no)?)?;
            cfg.exit_class_overrides.insert(key.to_owned(), class);
        }
        TomlSection::DenySunset(idx) => {
            let item = cfg
                .deny_sunsets
                .get_mut(*idx)
                .ok_or_else(|| "Missing deny_sunsets slot.".to_owned())?;
            match key {
                "id" => item.id = parse_toml_string(val, line_no)?,
                "sunset_version" => item.sunset_version = parse_toml_string(val, line_no)?,
                "review_after" => item.review_after = Some(parse_toml_string(val, line_no)?),
                other => {
                    return Err(format!(
                        "line {line_no}: unknown [[deny_sunsets]] key '{other}'."
                    ));
                }
            }
        }
        TomlSection::AllowIncrease(idx) => {
            let item = cfg
                .allow_increases
                .get_mut(*idx)
                .ok_or_else(|| "Missing allow_increases slot.".to_owned())?;
            match key {
                "crate" => item.crate_name = parse_toml_string(val, line_no)?,
                "exit_class" => {
                    item.exit_class = ExitClass::parse(&parse_toml_string(val, line_no)?)?
                }
                "trait_wrapper" => item.trait_wrapper = parse_toml_string(val, line_no)?,
                "adr_path" => item.adr_path = parse_toml_string(val, line_no)?,
                "sunset_version" => item.sunset_version = parse_toml_string(val, line_no)?,
                "reason" => item.reason = parse_toml_string(val, line_no)?,
                "review_after" => item.review_after = Some(parse_toml_string(val, line_no)?),
                other => {
                    return Err(format!(
                        "line {line_no}: unknown [[allow_increases]] key '{other}'."
                    ));
                }
            }
        }
        TomlSection::Zone2Removal(idx) => {
            let item = cfg
                .zone2_removals
                .get_mut(*idx)
                .ok_or_else(|| "Missing zone2_removals slot.".to_owned())?;
            match key {
                "path" => item.path = parse_toml_string(val, line_no)?,
                "adr_path" => item.adr_path = parse_toml_string(val, line_no)?,
                "reason" => item.reason = parse_toml_string(val, line_no)?,
                other => {
                    return Err(format!(
                        "line {line_no}: unknown [[zone2_removals]] key '{other}'."
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_parsed_config(cfg: &RatchetConfig) -> Result<(), String> {
    if cfg.schema_version != 1 {
        return Err(format!(
            "Unsupported .srx/ratchet.toml schema_version {} (expected 1).",
            cfg.schema_version
        ));
    }
    if cfg.repo.trim().is_empty() {
        return Err(".srx/ratchet.toml missing non-empty 'repo'.".to_owned());
    }
    if cfg.aggregation != "dedup_union" {
        return Err(format!(
            "Unsupported aggregation '{}' (expected 'dedup_union').",
            cfg.aggregation
        ));
    }
    for path in cfg
        .locked_manifests
        .iter()
        .chain(cfg.unlocked_manifests.iter())
        .chain(cfg.zone2_code_paths.iter())
    {
        if !is_safe_rel_path(path) {
            return Err(format!(
                "Unsafe or absolute path in .srx/ratchet.toml: '{path}'."
            ));
        }
    }
    for ds in &cfg.deny_sunsets {
        if ds.id.trim().is_empty() || ds.sunset_version.trim().is_empty() {
            return Err(
                "[[deny_sunsets]] requires non-empty 'id' and 'sunset_version'.".to_owned(),
            );
        }
        parse_semver(&ds.sunset_version)?;
        if let Some(date) = &ds.review_after {
            validate_iso_date(date)?;
        }
    }
    for inc in &cfg.allow_increases {
        if inc.crate_name.is_empty()
            || inc.adr_path.is_empty()
            || inc.sunset_version.is_empty()
            || inc.reason.is_empty()
            || inc.trait_wrapper.is_empty()
        {
            return Err(
                "[[allow_increases]] requires crate, exit_class, trait_wrapper, adr_path, sunset_version, and reason."
                    .to_owned(),
            );
        }
        parse_semver(&inc.sunset_version)?;
        if !is_safe_rel_path(&inc.adr_path) {
            return Err(format!("Unsafe adr_path '{}'.", inc.adr_path));
        }
        if let Some(date) = &inc.review_after {
            validate_iso_date(date)?;
        }
    }
    for rem in &cfg.zone2_removals {
        if rem.path.is_empty() || rem.adr_path.is_empty() || rem.reason.is_empty() {
            return Err("[[zone2_removals]] requires path, adr_path, and reason.".to_owned());
        }
        if !is_safe_rel_path(&rem.adr_path) {
            return Err(format!("Unsafe adr_path '{}'.", rem.adr_path));
        }
    }
    Ok(())
}

fn is_safe_rel_path(raw: &str) -> bool {
    if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') {
        return false;
    }
    !Path::new(raw).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn validate_iso_date(raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    let ok = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(format!("Invalid ISO date '{raw}' (expected YYYY-MM-DD)."))
    }
}

pub fn compare_semver(a: &SemVer, b: &SemVer) -> std::cmp::Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (a.pre, b.pre) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some((ak, an)), Some((bk, bn))) => {
                pre_rank(ak).cmp(&pre_rank(bk)).then_with(|| an.cmp(&bn))
            }
        })
}

fn pre_rank(kind: PreKind) -> u8 {
    match kind {
        PreKind::Alpha => 0,
        PreKind::Beta => 1,
        PreKind::Rc => 2,
    }
}

pub fn parse_deny_toml(text: &str) -> Result<DenyParity, String> {
    let mut section = "";
    let mut allow_git_empty = false;
    let mut saw_allow_git = false;
    let mut ignored_advisories = BTreeSet::new();
    let mut wrapper_bans = BTreeSet::new();
    let mut in_ignore = false;
    let mut in_bans_deny = false;

    for raw in text.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && !line.starts_with("[[") && line.ends_with(']') {
            section = line[1..line.len() - 1].trim();
            in_ignore = false;
            in_bans_deny = false;
            continue;
        }
        if section == "sources" && line.starts_with("allow-git") {
            saw_allow_git = true;
            if let Some((_, rhs)) = line.split_once('=') {
                let items = parse_toml_string_array(rhs, 1)?;
                allow_git_empty = items.is_empty();
            }
            continue;
        }
        if section == "advisories" {
            if line.starts_with("ignore") && line.contains('[') {
                in_ignore = !line.ends_with(']');
                extract_inline_field(line, "id", &mut ignored_advisories);
            } else if in_ignore {
                extract_inline_field(line, "id", &mut ignored_advisories);
                if line.ends_with(']') {
                    in_ignore = false;
                }
            }
        }
        if section == "bans" {
            if line.starts_with("deny") && line.contains('[') {
                in_bans_deny = !line.ends_with(']');
                if line.contains("wrappers") {
                    extract_inline_field(line, "crate", &mut wrapper_bans);
                }
            } else if in_bans_deny {
                if line.contains("wrappers") {
                    extract_inline_field(line, "crate", &mut wrapper_bans);
                }
                if line.ends_with(']') {
                    in_bans_deny = false;
                }
            }
        }
    }
    if !saw_allow_git {
        return Err("deny.toml missing explicit 'allow-git = []' under [sources].".to_owned());
    }
    Ok(DenyParity {
        allow_git_empty,
        ignored_advisories,
        wrapper_bans,
    })
}

fn extract_inline_field(line: &str, field: &str, out: &mut BTreeSet<String>) {
    let needle = format!("{field} = \"");
    if let Some(idx) = line.find(&needle) {
        let rest = &line[idx + needle.len()..];
        if let Some(end) = rest.find('"') {
            out.insert(rest[..end].to_owned());
        }
    }
}

pub fn check_adr_accepted(repo_root: &Path, adr_path: &str) -> Result<(), String> {
    if !is_safe_rel_path(adr_path) {
        return Err(format!("Unsafe ADR path '{adr_path}'."));
    }
    let full = repo_root.join(adr_path);
    let text = read_regular_utf8_capped(&full, MAX_ADR_BYTES)?;
    if text.contains("**Status:** Accepted") || text.contains("Status: Accepted") {
        Ok(())
    } else {
        Err(format!("ADR '{adr_path}' is not marked Accepted."))
    }
}

pub fn check_deny_parity(
    cfg: &RatchetConfig,
    deny_text: &str,
    current_version: &SemVer,
    as_of: Option<&str>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let parity = match parse_deny_toml(deny_text) {
        Ok(p) => p,
        Err(e) => {
            errors.push(e);
            return errors;
        }
    };
    if !parity.allow_git_empty {
        errors.push("deny.toml must keep 'allow-git = []'.".to_owned());
    }
    if let Some(date) = as_of
        && let Err(e) = validate_iso_date(date)
    {
        errors.push(e);
    }
    for ds in &cfg.deny_sunsets {
        let in_deny =
            parity.ignored_advisories.contains(&ds.id) || parity.wrapper_bans.contains(&ds.id);
        if !in_deny {
            errors.push(format!(
                "[[deny_sunsets]] id '{}' not found in deny.toml ignores or wrapper bans.",
                ds.id
            ));
        }
        if let Ok(sunset) = parse_semver(&ds.sunset_version)
            && compare_semver(current_version, &sunset) != std::cmp::Ordering::Less
        {
            errors.push(format!(
                "Expired [[deny_sunsets]] id '{}': VERSION {current_version} >= sunset_version {sunset}.",
                ds.id
            ));
        }
        if let (Some(now), Some(review)) = (as_of, ds.review_after.as_deref())
            && now > review
        {
            errors.push(format!(
                "Overdue [[deny_sunsets]] review_after for '{}': {now} > {review}.",
                ds.id
            ));
        }
    }
    errors
}

pub fn check_against_base(
    repo_root: &Path,
    cfg: &RatchetConfig,
    base: &RatchetConfig,
    live: &GraphMeasurement,
    current_version: &SemVer,
    as_of: Option<&str>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let base_z2: BTreeSet<&str> = base.zone2_code_paths.iter().map(String::as_str).collect();
    let cur_z2: BTreeSet<&str> = cfg.zone2_code_paths.iter().map(String::as_str).collect();

    for added in cur_z2.difference(&base_z2) {
        errors.push(format!(
            "Net-new Zone 2 code path '{added}' is banned by the Clean-Room Rewrite Boundary (design/rewrite.md)."
        ));
    }
    let removals: BTreeMap<&str, &Zone2Removal> = cfg
        .zone2_removals
        .iter()
        .map(|r| (r.path.as_str(), r))
        .collect();
    for removed in base_z2.difference(&cur_z2) {
        match removals.get(removed) {
            None => errors.push(format!(
                "Removed Zone 2 path '{removed}' requires a [[zone2_removals]] entry with an accepted ADR."
            )),
            Some(rem) => {
                if let Err(e) = check_adr_accepted(repo_root, &rem.adr_path) {
                    errors.push(format!(
                        "Removed Zone 2 path '{removed}' ADR check failed: {e}"
                    ));
                }
            }
        }
    }

    let grew = live.runtime_default.transitive_crates > base.runtime_default.transitive_crates
        || live.runtime_default.native_build_crates > base.runtime_default.native_build_crates
        || live.optional.transitive_crates > base.optional.transitive_crates
        || live.optional.native_build_crates > base.optional.native_build_crates;

    if grew {
        let mut has_valid_waiver = false;
        for inc in &cfg.allow_increases {
            let adr_ok = check_adr_accepted(repo_root, &inc.adr_path).is_ok();
            let ver_ok = parse_semver(&inc.sunset_version)
                .map(|s| compare_semver(current_version, &s) == std::cmp::Ordering::Less)
                .unwrap_or(false);
            let date_ok = match (as_of, inc.review_after.as_deref()) {
                (Some(now), Some(rev)) => now <= rev,
                _ => true,
            };
            if adr_ok && ver_ok && date_ok {
                has_valid_waiver = true;
            }
        }
        if !has_valid_waiver {
            errors.push(format!(
                "Composite Surface Ratchet regression (runtime {}/{}, optional {}/{} vs base runtime {}/{}, optional {}/{}). Add an accepted ADR in [[allow_increases]].",
                live.runtime_default.transitive_crates,
                live.runtime_default.native_build_crates,
                live.optional.transitive_crates,
                live.optional.native_build_crates,
                base.runtime_default.transitive_crates,
                base.runtime_default.native_build_crates,
                base.optional.transitive_crates,
                base.optional.native_build_crates,
            ));
        }
    }
    errors
}

pub fn check_ceilings(cfg: &RatchetConfig, live: &GraphMeasurement) -> Vec<String> {
    let mut errors = Vec::new();
    if live.runtime_default.transitive_crates > cfg.runtime_default.transitive_crates {
        errors.push(format!(
            "runtime_default.transitive_crates {} exceeds ceiling {}.",
            live.runtime_default.transitive_crates, cfg.runtime_default.transitive_crates
        ));
    }
    if live.runtime_default.native_build_crates > cfg.runtime_default.native_build_crates {
        errors.push(format!(
            "runtime_default.native_build_crates {} exceeds ceiling {}.",
            live.runtime_default.native_build_crates, cfg.runtime_default.native_build_crates
        ));
    }
    if live.optional.transitive_crates > cfg.optional.transitive_crates {
        errors.push(format!(
            "optional.transitive_crates {} exceeds ceiling {}.",
            live.optional.transitive_crates, cfg.optional.transitive_crates
        ));
    }
    if live.optional.native_build_crates > cfg.optional.native_build_crates {
        errors.push(format!(
            "optional.native_build_crates {} exceeds ceiling {}.",
            live.optional.native_build_crates, cfg.optional.native_build_crates
        ));
    }
    errors
}

pub fn validate_static_config(repo_root: &Path, errors: &mut Vec<String>) {
    let path = repo_root.join(RATCHET_REL_PATH);
    let raw = match read_regular_utf8_capped(&path, MAX_RATCHET_BYTES) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!("Missing or invalid {RATCHET_REL_PATH}: {e}"));
            return;
        }
    };
    let cfg = match parse_ratchet_toml(&raw) {
        Ok(c) => c,
        Err(e) => {
            errors.push(format!("{RATCHET_REL_PATH}: {e}"));
            return;
        }
    };
    for rel in cfg
        .locked_manifests
        .iter()
        .chain(cfg.unlocked_manifests.iter())
    {
        if !repo_root.join(rel).is_file() {
            errors.push(format!(
                "{RATCHET_REL_PATH}: manifest '{rel}' does not exist."
            ));
        }
    }
    let current_ver = match read_version(repo_root).and_then(|v| parse_semver(&v)) {
        Ok(v) => v,
        Err(e) => {
            errors.push(e);
            return;
        }
    };
    match read_regular_utf8_capped(&repo_root.join("deny.toml"), MAX_DENY_BYTES) {
        Ok(deny_text) => errors.extend(check_deny_parity(&cfg, &deny_text, &current_ver, None)),
        Err(e) => errors.push(format!("Cannot read deny.toml: {e}")),
    }
    for inc in &cfg.allow_increases {
        if let Err(e) = check_adr_accepted(repo_root, &inc.adr_path) {
            errors.push(format!("[[allow_increases]] '{}': {e}", inc.crate_name));
        }
        if let Ok(sunset) = parse_semver(&inc.sunset_version)
            && compare_semver(&current_ver, &sunset) != std::cmp::Ordering::Less
        {
            errors.push(format!(
                "Expired [[allow_increases]] '{}': VERSION {current_ver} >= {sunset}.",
                inc.crate_name
            ));
        }
    }
    for rem in &cfg.zone2_removals {
        if let Err(e) = check_adr_accepted(repo_root, &rem.adr_path) {
            errors.push(format!("[[zone2_removals]] '{}': {e}", rem.path));
        }
    }
}

fn collect_metadata_packages(
    repo_root: &Path,
    manifest_rel: &str,
    locked: bool,
    features: Option<&str>,
    ext_ids: &mut BTreeSet<String>,
    native_ids: &mut BTreeSet<String>,
) -> Result<(), String> {
    let lock_path = repo_root
        .join(manifest_rel)
        .parent()
        .map(|p| p.join("Cargo.lock"));
    let lock_existed = lock_path.as_ref().is_some_and(|p| p.exists());
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root)
        .args(["metadata", "--format-version", "1", "--offline"]);
    if locked {
        cmd.arg("--locked");
    }
    cmd.args(["--manifest-path", manifest_rel]);
    if let Some(feat) = features {
        cmd.args(["--features", feat]);
    }
    let out = run_cmd_bounded(
        &mut cmd,
        METADATA_TIMEOUT,
        MAX_METADATA_BYTES,
        MAX_STDERR_BYTES,
    )?;
    if !locked
        && !lock_existed
        && let Some(lp) = lock_path
    {
        let _ = std::fs::remove_file(lp);
    }
    if out.stdout_truncated {
        return Err(format!(
            "cargo metadata output truncated for '{manifest_rel}'."
        ));
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "cargo metadata failed for '{manifest_rel}': {}",
            stderr.trim()
        ));
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| format!("cargo metadata stdout not UTF-8 for '{manifest_rel}'."))?;
    let json = parse_json_value(text)?;
    collect_from_metadata_json(&json, ext_ids, native_ids)
}

pub fn collect_from_metadata_json(
    json: &JsonValue,
    ext_ids: &mut BTreeSet<String>,
    native_ids: &mut BTreeSet<String>,
) -> Result<(), String> {
    let ws_members: BTreeSet<&str> = json
        .get("workspace_members")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "cargo metadata missing workspace_members.".to_owned())?
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();

    let mut pkg_map: BTreeMap<&str, &JsonValue> = BTreeMap::new();
    for pkg in json
        .get("packages")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "cargo metadata missing packages.".to_owned())?
    {
        if let Some(id) = pkg.get("id").and_then(JsonValue::as_str) {
            pkg_map.insert(id, pkg);
        }
    }

    let mut node_map: BTreeMap<&str, &JsonValue> = BTreeMap::new();
    for node in json
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "cargo metadata missing resolve.nodes.".to_owned())?
    {
        if let Some(id) = node.get("id").and_then(JsonValue::as_str) {
            node_map.insert(id, node);
        }
    }

    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = ws_members.iter().copied().collect();
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        let Some(node) = node_map.get(cur) else {
            continue;
        };
        if let Some(deps) = node.get("deps").and_then(JsonValue::as_array) {
            for dep in deps {
                let is_non_dev = match dep.get("dep_kinds").and_then(JsonValue::as_array) {
                    None | Some([]) => true,
                    Some(kinds) => kinds.iter().any(|k| match k.get("kind") {
                        Some(JsonValue::Null) | None => true,
                        Some(JsonValue::Str(s)) => s != "dev",
                        _ => true,
                    }),
                };
                if is_non_dev && let Some(pkg_id) = dep.get("pkg").and_then(JsonValue::as_str) {
                    stack.push(pkg_id);
                }
            }
        }
    }

    for id in visited {
        if ws_members.contains(id) {
            continue;
        }
        let Some(pkg) = pkg_map.get(id) else {
            continue;
        };
        let is_local_path = pkg.get("source").is_none_or(JsonValue::is_null);
        if is_local_path {
            continue;
        }
        ext_ids.insert(id.to_owned());
        let has_links = pkg.get("links").is_some_and(|v| !v.is_null());
        let has_build = pkg
            .get("targets")
            .and_then(JsonValue::as_array)
            .is_some_and(|targets| {
                targets.iter().any(|t| {
                    t.get("kind")
                        .and_then(JsonValue::as_array)
                        .is_some_and(|kinds| {
                            kinds.iter().any(|k| k.as_str() == Some("custom-build"))
                        })
                })
            });
        if has_links || has_build {
            native_ids.insert(id.to_owned());
        }
    }
    Ok(())
}

pub fn measure_static_graph(
    repo_root: &Path,
    cfg: &RatchetConfig,
) -> Result<GraphMeasurement, String> {
    let mut rt_ext = BTreeSet::new();
    let mut rt_native = BTreeSet::new();
    for rel in &cfg.locked_manifests {
        collect_metadata_packages(repo_root, rel, true, None, &mut rt_ext, &mut rt_native)?;
    }
    for rel in &cfg.unlocked_manifests {
        collect_metadata_packages(repo_root, rel, false, None, &mut rt_ext, &mut rt_native)?;
    }
    let mut opt_ext = rt_ext.clone();
    let mut opt_native = rt_native.clone();
    let optional_profiles = [
        ("crates/srx-ui/Cargo.toml", "gpui-native"),
        ("crates/srx-ui/Cargo.toml", "gpui-headless"),
        ("crates/srx-collab/Cargo.toml", "compute-mesh"),
    ];
    for (manifest, feat) in optional_profiles {
        if repo_root.join(manifest).is_file() {
            collect_metadata_packages(
                repo_root,
                manifest,
                true,
                Some(feat),
                &mut opt_ext,
                &mut opt_native,
            )?;
        }
    }
    Ok(GraphMeasurement {
        runtime_default: GraphCeiling {
            transitive_crates: rt_ext.len(),
            native_build_crates: rt_native.len(),
        },
        optional: GraphCeiling {
            transitive_crates: opt_ext.len(),
            native_build_crates: opt_native.len(),
        },
    })
}

fn load_base_config(repo_root: &Path, base_ref: &str) -> Result<RatchetConfig, String> {
    if base_ref.is_empty() || base_ref.starts_with('-') {
        return Err(format!("Invalid git base ref '{base_ref}'."));
    }
    let spec = format!("{base_ref}:{RATCHET_REL_PATH}");
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root).args(["show", &spec]);
    let out = run_cmd_bounded(&mut cmd, GIT_TIMEOUT, MAX_GIT_BYTES, MAX_STDERR_BYTES)?;
    if !out.status.success() || out.stdout_truncated {
        return Err(format!(
            "Failed to read '{spec}'. Pass --bootstrap only on the initial PR creating {RATCHET_REL_PATH}."
        ));
    }
    let text =
        std::str::from_utf8(&out.stdout).map_err(|_| format!("'{spec}' is not valid UTF-8."))?;
    parse_ratchet_toml(text)
}

pub fn format_report_json(
    cfg: &RatchetConfig,
    live: &GraphMeasurement,
    expired_sunsets: usize,
) -> String {
    format!(
        "{{\"repo\":\"{}\",\"runtime_default\":{{\"transitive_crates\":{},\"native_build_crates\":{}}},\"optional\":{{\"transitive_crates\":{},\"native_build_crates\":{}}},\"zone2_count\":{},\"expired_sunsets\":{}}}",
        cfg.repo,
        live.runtime_default.transitive_crates,
        live.runtime_default.native_build_crates,
        live.optional.transitive_crates,
        live.optional.native_build_crates,
        cfg.zone2_code_paths.len(),
        expired_sunsets,
    )
}

const NON_BINARY_EXTS: &[&str] = &[
    "d", "rlib", "rmeta", "pdb", "a", "so", "dylib", "dll", "lib", "exp", "json", "toml", "txt",
    "log",
];

pub fn measure_bin_dir_kib(bin_dir: &Path) -> Result<u64, String> {
    if !bin_dir.is_dir() {
        return Err(format!(
            "Binary directory '{}' does not exist or is not a directory.",
            bin_dir.display()
        ));
    }
    let entries = std::fs::read_dir(bin_dir)
        .map_err(|e| format!("Cannot read binary directory '{}': {e}", bin_dir.display()))?;
    let mut total_bytes: u64 = 0;
    let mut count: usize = 0;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("Cannot read directory entry: {e}"))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot stat '{}': {e}", path.display()))?;
        if !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && NON_BINARY_EXTS
                .iter()
                .any(|skip| ext.eq_ignore_ascii_case(skip))
        {
            continue;
        }
        total_bytes = total_bytes
            .checked_add(meta.len())
            .ok_or_else(|| "Total binary byte size overflowed u64.".to_owned())?;
        count += 1;
    }
    if count == 0 {
        return Err(format!(
            "Binary directory '{}' contains no regular binary files.",
            bin_dir.display()
        ));
    }
    Ok(total_bytes.div_ceil(1024))
}

pub fn parse_lane0_receipt_rss_mib(path: &Path) -> Result<u64, String> {
    let text = read_regular_utf8_capped(path, MAX_RATCHET_BYTES)?;
    let json = parse_json_value(&text)?;
    let raw = json
        .get("idle_rss_kib")
        .and_then(JsonValue::as_number_str)
        .ok_or_else(|| {
            format!(
                "Lane0 receipt '{}' missing numeric 'idle_rss_kib'.",
                path.display()
            )
        })?;
    let kib = raw.parse::<u64>().map_err(|_| {
        format!(
            "Lane0 receipt '{}' has invalid non-integer 'idle_rss_kib' value '{raw}'.",
            path.display()
        )
    })?;
    Ok(kib.div_ceil(1024))
}

pub fn check_dynamic_budgets(
    budgets: &DynamicBudgets,
    measured: &DynamicMeasurement,
) -> Vec<String> {
    let mut errors = Vec::new();
    let checks = [
        (
            "shipped_binary_kib",
            budgets.shipped_binary_kib,
            measured.shipped_binary_kib,
        ),
        (
            "cold_compile_secs",
            budgets.cold_compile_secs,
            measured.cold_compile_secs,
        ),
        (
            "srxd_idle_rss_mib",
            budgets.srxd_idle_rss_mib,
            measured.srxd_idle_rss_mib,
        ),
    ];
    for (name, budget, actual) in checks {
        if budget == 0 {
            continue;
        }
        match actual {
            Some(val) if val > budget => errors.push(format!(
                "dynamic_artifact.{name} {val} exceeds budget {budget}."
            )),
            Some(_) => {}
            None => errors.push(format!(
                "dynamic_artifact.{name} budget {budget} configured but no measurement provided."
            )),
        }
    }
    errors
}

fn format_opt_u64(val: Option<u64>) -> String {
    match val {
        Some(v) => v.to_string(),
        None => "null".to_owned(),
    }
}

pub fn format_dynamic_json(
    cfg: &RatchetConfig,
    measured: &DynamicMeasurement,
    errors: &[String],
) -> String {
    format!(
        "{{\"repo\":\"{}\",\"budgets\":{{\"shipped_binary_kib\":{},\"cold_compile_secs\":{},\"srxd_idle_rss_mib\":{}}},\"measured\":{{\"shipped_binary_kib\":{},\"cold_compile_secs\":{},\"srxd_idle_rss_mib\":{}}},\"passed\":{},\"error_count\":{}}}",
        cfg.repo,
        cfg.dynamic_artifact.shipped_binary_kib,
        cfg.dynamic_artifact.cold_compile_secs,
        cfg.dynamic_artifact.srxd_idle_rss_mib,
        format_opt_u64(measured.shipped_binary_kib),
        format_opt_u64(measured.cold_compile_secs),
        format_opt_u64(measured.srxd_idle_rss_mib),
        errors.is_empty(),
        errors.len(),
    )
}

fn run_dynamic(repo_root: &Path, tail: &[String]) -> Result<(), String> {
    let mut bin_dir: Option<PathBuf> = None;
    let mut lane0_receipt: Option<PathBuf> = None;
    let mut compile_secs: Option<u64> = None;
    let mut idle_rss_mib: Option<u64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < tail.len() {
        match tail[i].as_str() {
            "--bin-dir" => {
                i += 1;
                let raw = tail
                    .get(i)
                    .ok_or_else(|| "Missing value for --bin-dir.".to_owned())?;
                bin_dir = Some(PathBuf::from(raw));
            }
            "--lane0-receipt" => {
                i += 1;
                let raw = tail
                    .get(i)
                    .ok_or_else(|| "Missing value for --lane0-receipt.".to_owned())?;
                lane0_receipt = Some(PathBuf::from(raw));
            }
            "--compile-secs" => {
                i += 1;
                let raw = tail
                    .get(i)
                    .ok_or_else(|| "Missing value for --compile-secs.".to_owned())?;
                compile_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("Invalid u64 for --compile-secs: '{raw}'."))?,
                );
            }
            "--idle-rss-mib" => {
                i += 1;
                let raw = tail
                    .get(i)
                    .ok_or_else(|| "Missing value for --idle-rss-mib.".to_owned())?;
                idle_rss_mib = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("Invalid u64 for --idle-rss-mib: '{raw}'."))?,
                );
            }
            "--json" => json_out = true,
            other => return Err(format!("Unknown ratchet dynamic argument '{other}'.")),
        }
        i += 1;
    }

    if lane0_receipt.is_some() && idle_rss_mib.is_some() {
        return Err("Pass either --lane0-receipt or --idle-rss-mib, not both.".to_owned());
    }

    let cfg_text = read_regular_utf8_capped(&repo_root.join(RATCHET_REL_PATH), MAX_RATCHET_BYTES)?;
    let cfg = parse_ratchet_toml(&cfg_text)?;

    let shipped_binary_kib = match bin_dir.as_deref() {
        Some(dir) => Some(measure_bin_dir_kib(dir)?),
        None => None,
    };
    let srxd_idle_rss_mib = match lane0_receipt.as_deref() {
        Some(path) => Some(parse_lane0_receipt_rss_mib(path)?),
        None => idle_rss_mib,
    };
    let measured = DynamicMeasurement {
        shipped_binary_kib,
        cold_compile_secs: compile_secs,
        srxd_idle_rss_mib,
    };
    let errors = check_dynamic_budgets(&cfg.dynamic_artifact, &measured);

    if json_out {
        println!("{}", format_dynamic_json(&cfg, &measured, &errors));
    }
    if !errors.is_empty() {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
        return Err(format!(
            "Dynamic artifact ratchet failed with {} error(s).",
            errors.len()
        ));
    }
    if !json_out {
        println!(
            "OK: dynamic ratchet passed (bin_kib={}, compile_secs={}, idle_rss_mib={}).",
            format_opt_u64(measured.shipped_binary_kib),
            format_opt_u64(measured.cold_compile_secs),
            format_opt_u64(measured.srxd_idle_rss_mib),
        );
    }
    Ok(())
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("check");
    let tail = if args.is_empty() { &[] } else { &args[1..] };
    if sub == "dynamic" {
        return run_dynamic(repo_root, tail);
    }
    let mut base_ref: Option<String> = None;
    let mut bootstrap = false;
    let mut as_of: Option<String> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < tail.len() {
        match tail[i].as_str() {
            "--base" => {
                i += 1;
                base_ref = Some(
                    tail.get(i)
                        .ok_or_else(|| "Missing value for --base.".to_owned())?
                        .clone(),
                );
            }
            "--as-of" => {
                i += 1;
                as_of = Some(
                    tail.get(i)
                        .ok_or_else(|| "Missing value for --as-of.".to_owned())?
                        .clone(),
                );
            }
            "--bootstrap" => bootstrap = true,
            "--json" => json_out = true,
            other => return Err(format!("Unknown ratchet argument '{other}'.")),
        }
        i += 1;
    }

    let cfg_text = read_regular_utf8_capped(&repo_root.join(RATCHET_REL_PATH), MAX_RATCHET_BYTES)?;
    let cfg = parse_ratchet_toml(&cfg_text)?;
    let current_ver = parse_semver(&read_version(repo_root)?)?;
    let deny_text = read_regular_utf8_capped(&repo_root.join("deny.toml"), MAX_DENY_BYTES)?;
    let deny_errors = check_deny_parity(&cfg, &deny_text, &current_ver, as_of.as_deref());
    let live = measure_static_graph(repo_root, &cfg)?;

    match sub {
        "report" => {
            if json_out {
                println!("{}", format_report_json(&cfg, &live, deny_errors.len()));
            } else {
                println!(
                    "repo={} runtime_default={}/{} optional={}/{} zone2={} deny_errors={}",
                    cfg.repo,
                    live.runtime_default.transitive_crates,
                    live.runtime_default.native_build_crates,
                    live.optional.transitive_crates,
                    live.optional.native_build_crates,
                    cfg.zone2_code_paths.len(),
                    deny_errors.len(),
                );
            }
            Ok(())
        }
        "diff" => {
            let b_ref = base_ref.as_deref().unwrap_or("origin/main");
            let base = load_base_config(repo_root, b_ref)?;
            if json_out {
                println!(
                    "{{\"base_ref\":\"{b_ref}\",\"runtime_delta\":[{},{}],\"optional_delta\":[{},{}],\"zone2_delta\":{}}}",
                    (live.runtime_default.transitive_crates as isize)
                        - (base.runtime_default.transitive_crates as isize),
                    (live.runtime_default.native_build_crates as isize)
                        - (base.runtime_default.native_build_crates as isize),
                    (live.optional.transitive_crates as isize)
                        - (base.optional.transitive_crates as isize),
                    (live.optional.native_build_crates as isize)
                        - (base.optional.native_build_crates as isize),
                    (cfg.zone2_code_paths.len() as isize) - (base.zone2_code_paths.len() as isize),
                );
            } else {
                println!(
                    "diff base={b_ref} runtime={}/{}->{}//{} optional={}/{}->{}//{} zone2={}->{}",
                    base.runtime_default.transitive_crates,
                    base.runtime_default.native_build_crates,
                    live.runtime_default.transitive_crates,
                    live.runtime_default.native_build_crates,
                    base.optional.transitive_crates,
                    base.optional.native_build_crates,
                    live.optional.transitive_crates,
                    live.optional.native_build_crates,
                    base.zone2_code_paths.len(),
                    cfg.zone2_code_paths.len(),
                );
            }
            Ok(())
        }
        "check" => {
            let mut errors = deny_errors;
            errors.extend(check_ceilings(&cfg, &live));
            if !bootstrap {
                let b_ref = base_ref.as_deref().unwrap_or("origin/main");
                let base = load_base_config(repo_root, b_ref)?;
                errors.extend(check_against_base(
                    repo_root,
                    &cfg,
                    &base,
                    &live,
                    &current_ver,
                    as_of.as_deref(),
                ));
            }
            if json_out {
                println!("{}", format_report_json(&cfg, &live, errors.len()));
            }
            if !errors.is_empty() {
                for err in &errors {
                    eprintln!("ERROR: {err}");
                }
                return Err(format!(
                    "Ratchet check failed with {} error(s).",
                    errors.len()
                ));
            }
            if !json_out {
                println!(
                    "OK: ratchet check passed (runtime={}/{}, optional={}/{}, zone2={}).",
                    live.runtime_default.transitive_crates,
                    live.runtime_default.native_build_crates,
                    live.optional.transitive_crates,
                    live.optional.native_build_crates,
                    cfg.zone2_code_paths.len(),
                );
            }
            Ok(())
        }
        other => Err(format!(
            "Unknown ratchet subcommand '{other}'. Use check, report, diff, or dynamic."
        )),
    }
}

/// Canonicalizes `repo_root` and rejects paths escaping it (helper for tests/callers).
pub fn ensure_within_repo(repo_root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    let root_canon = repo_root
        .canonicalize()
        .map_err(|e| format!("Cannot canonicalize repo root: {e}"))?;
    let cand_canon = candidate
        .canonicalize()
        .map_err(|e| format!("Cannot canonicalize path {}: {e}", candidate.display()))?;
    if cand_canon.starts_with(&root_canon) {
        Ok(cand_canon)
    } else {
        Err(format!(
            "Path '{}' escapes repository root '{}'.",
            cand_canon.display(),
            root_canon.display()
        ))
    }
}
