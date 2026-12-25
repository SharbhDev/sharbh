//! Workspace-confined Source Map v3 parser and path resolver (`FF-098`).

use crate::error::DesignError;
use serde::Deserialize;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Hard cap on raw Source Map v3 JSON size (`8 MiB`).
pub const MAX_SOURCE_MAP_BYTES: usize = 8 * 1024 * 1024;
/// Hard cap on entries in `sources`.
pub const MAX_SOURCE_MAP_SOURCES: usize = 16_384;
/// Hard cap on `mappings` VLQ string length (`4 MiB`).
pub const MAX_SOURCE_MAP_MAPPINGS_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on a single resolved source path string length.
pub const MAX_SOURCE_PATH_BYTES: usize = 1_024;
/// Hard cap on decoded mapping segments to prevent CPU/memory amplification.
pub const MAX_SOURCE_MAP_SEGMENTS: usize = 1_000_000;
/// Hard cap on generated line entries in `mappings`.
pub const MAX_SOURCE_MAP_LINES: usize = 500_000;
/// Hard cap on nested directory segments in a resolved source path.
pub const MAX_SOURCE_PATH_DEPTH: usize = 64;
/// Hard cap on entries in `names`.
pub const MAX_SOURCE_MAP_NAMES: usize = 65_536;
/// Hard cap on JSON nesting depth before deserializing Source Map v3 payloads.
pub const MAX_SOURCE_MAP_JSON_DEPTH: usize = 32;

fn is_forbidden_source_char(c: char) -> bool {
    c.is_control()
        || crate::is_invisible_format(c)
        || matches!(
            c,
            '\u{2028}'..='\u{2029}' | '\u{2065}' | '\u{206A}'..='\u{206F}'
        )
}

fn precheck_json_depth(raw: &[u8], max_depth: usize) -> Result<(), DesignError> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in raw {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(DesignError::InvalidSourceMap(format!(
                        "JSON nesting depth exceeds limit {max_depth}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct RawSourceMapV3 {
    version: u32,
    #[serde(default, rename = "sourceRoot")]
    source_root: Option<String>,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    names: Vec<String>,
    mappings: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MappingSegment {
    generated_column: u32,
    source_index: u32,
    original_line: u32,
    original_column: u32,
    name_index: Option<u32>,
}

/// Raw unvalidated mapping lookup result inside a [`SourceMapV3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSourceMapping {
    pub source_root: Option<String>,
    pub source: String,
    pub original_line: u32,
    pub original_column: u32,
    pub name: Option<String>,
}

/// Parsed Source Map v3 with line-indexed Base64 VLQ mappings.
#[derive(Debug, Clone)]
pub struct SourceMapV3 {
    source_root: Option<String>,
    sources: Vec<String>,
    names: Vec<String>,
    lines: Vec<Vec<MappingSegment>>,
}

fn decode_vlq_char(b: u8) -> Result<i64, DesignError> {
    match b {
        b'A'..=b'Z' => Ok(i64::from(b - b'A')),
        b'a'..=b'z' => Ok(i64::from(b - b'a') + 26),
        b'0'..=b'9' => Ok(i64::from(b - b'0') + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(DesignError::InvalidSourceMap(format!(
            "invalid base64 VLQ byte 0x{other:02x}"
        ))),
    }
}

fn decode_vlq_value(bytes: &[u8], cursor: &mut usize) -> Result<i64, DesignError> {
    let mut result: i64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *cursor >= bytes.len() {
            return Err(DesignError::InvalidSourceMap(
                "truncated base64 VLQ segment".to_owned(),
            ));
        }
        let digit = decode_vlq_char(bytes[*cursor])?;
        *cursor += 1;
        let continuation = (digit & 32) != 0;
        let chunk = digit & 31;
        if shift >= 56 {
            return Err(DesignError::InvalidSourceMap(
                "base64 VLQ integer overflow".to_owned(),
            ));
        }
        result |= chunk << shift;
        shift += 5;
        if !continuation {
            break;
        }
    }
    let is_negative = (result & 1) == 1;
    let shifted = result >> 1;
    Ok(if is_negative { -shifted } else { shifted })
}

fn apply_delta_u32(acc: &mut i64, delta: i64, label: &str) -> Result<u32, DesignError> {
    *acc = acc
        .checked_add(delta)
        .ok_or_else(|| DesignError::InvalidSourceMap(format!("overflow updating {label}")))?;
    if *acc < 0 {
        return Err(DesignError::InvalidSourceMap(format!(
            "negative {label} in source map"
        )));
    }
    u32::try_from(*acc)
        .map_err(|_| DesignError::InvalidSourceMap(format!("{label} exceeds u32 range")))
}

impl SourceMapV3 {
    /// Parses and bounds-checks a Source Map v3 JSON payload.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, DesignError> {
        if raw.len() > MAX_SOURCE_MAP_BYTES {
            return Err(DesignError::FileTooLarge {
                bytes: raw.len(),
                limit: MAX_SOURCE_MAP_BYTES,
            });
        }
        precheck_json_depth(raw, MAX_SOURCE_MAP_JSON_DEPTH)?;
        let parsed: RawSourceMapV3 = serde_json::from_slice(raw)
            .map_err(|e| DesignError::InvalidSourceMap(format!("JSON parse failed: {e}")))?;
        if parsed.version != 3 {
            return Err(DesignError::InvalidSourceMap(format!(
                "unsupported source map version {} (expected 3)",
                parsed.version
            )));
        }
        if parsed.sources.len() > MAX_SOURCE_MAP_SOURCES {
            return Err(DesignError::InvalidSourceMap(format!(
                "sources count {} exceeds limit {MAX_SOURCE_MAP_SOURCES}",
                parsed.sources.len()
            )));
        }
        if parsed.names.len() > MAX_SOURCE_MAP_NAMES {
            return Err(DesignError::InvalidSourceMap(format!(
                "names count {} exceeds limit {MAX_SOURCE_MAP_NAMES}",
                parsed.names.len()
            )));
        }
        if parsed
            .source_root
            .as_ref()
            .is_some_and(|s| s.len() > MAX_SOURCE_PATH_BYTES)
        {
            return Err(DesignError::InvalidSourceMap(format!(
                "sourceRoot exceeds limit {MAX_SOURCE_PATH_BYTES} bytes"
            )));
        }
        if parsed
            .sources
            .iter()
            .any(|s| s.len() > MAX_SOURCE_PATH_BYTES)
        {
            return Err(DesignError::InvalidSourceMap(format!(
                "source entry exceeds limit {MAX_SOURCE_PATH_BYTES} bytes"
            )));
        }
        if parsed.names.iter().any(|s| s.len() > MAX_SOURCE_PATH_BYTES) {
            return Err(DesignError::InvalidSourceMap(format!(
                "name entry exceeds limit {MAX_SOURCE_PATH_BYTES} bytes"
            )));
        }
        if parsed
            .names
            .iter()
            .any(|s| s.chars().any(is_forbidden_source_char))
        {
            return Err(DesignError::InvalidSourceMap(
                "name entry contains control, bidirectional, or invisible characters".to_owned(),
            ));
        }
        if parsed.mappings.len() > MAX_SOURCE_MAP_MAPPINGS_BYTES {
            return Err(DesignError::InvalidSourceMap(format!(
                "mappings length {} exceeds limit {MAX_SOURCE_MAP_MAPPINGS_BYTES}",
                parsed.mappings.len()
            )));
        }

        let mut lines: Vec<Vec<MappingSegment>> = Vec::new();
        let mut source_idx_acc: i64 = 0;
        let mut orig_line_acc: i64 = 0;
        let mut orig_col_acc: i64 = 0;
        let mut name_idx_acc: i64 = 0;
        let mut total_segments: usize = 0;

        for line_str in parsed.mappings.split(';') {
            if lines.len() >= MAX_SOURCE_MAP_LINES {
                return Err(DesignError::InvalidSourceMap(format!(
                    "line count exceeds limit {MAX_SOURCE_MAP_LINES}"
                )));
            }
            let mut gen_col_acc: i64 = 0;
            let mut line_segments: Vec<MappingSegment> = Vec::new();
            if !line_str.is_empty() {
                for seg_str in line_str.split(',') {
                    total_segments += 1;
                    if total_segments > MAX_SOURCE_MAP_SEGMENTS {
                        return Err(DesignError::InvalidSourceMap(format!(
                            "segment count exceeds limit {MAX_SOURCE_MAP_SEGMENTS}"
                        )));
                    }
                    if seg_str.is_empty() {
                        continue;
                    }
                    let bytes = seg_str.as_bytes();
                    let mut cursor = 0usize;
                    let gen_col = apply_delta_u32(
                        &mut gen_col_acc,
                        decode_vlq_value(bytes, &mut cursor)?,
                        "generated_column",
                    )?;
                    if cursor == bytes.len() {
                        continue;
                    }
                    let src_idx = apply_delta_u32(
                        &mut source_idx_acc,
                        decode_vlq_value(bytes, &mut cursor)?,
                        "source_index",
                    )?;
                    if (src_idx as usize) >= parsed.sources.len() {
                        return Err(DesignError::InvalidSourceMap(format!(
                            "source_index {src_idx} out of bounds"
                        )));
                    }
                    let orig_line = apply_delta_u32(
                        &mut orig_line_acc,
                        decode_vlq_value(bytes, &mut cursor)?,
                        "original_line",
                    )?;
                    let orig_col = apply_delta_u32(
                        &mut orig_col_acc,
                        decode_vlq_value(bytes, &mut cursor)?,
                        "original_column",
                    )?;
                    let name_idx = if cursor < bytes.len() {
                        let idx = apply_delta_u32(
                            &mut name_idx_acc,
                            decode_vlq_value(bytes, &mut cursor)?,
                            "name_index",
                        )?;
                        if (idx as usize) >= parsed.names.len() {
                            return Err(DesignError::InvalidSourceMap(format!(
                                "name_index {idx} out of bounds"
                            )));
                        }
                        Some(idx)
                    } else {
                        None
                    };
                    if cursor != bytes.len() {
                        return Err(DesignError::InvalidSourceMap(
                            "unexpected trailing VLQ field in segment".to_owned(),
                        ));
                    }
                    line_segments.push(MappingSegment {
                        generated_column: gen_col,
                        source_index: src_idx,
                        original_line: orig_line,
                        original_column: orig_col,
                        name_index: name_idx,
                    });
                }
            }
            line_segments.sort_by_key(|s| s.generated_column);
            lines.push(line_segments);
        }

        Ok(Self {
            source_root: parsed.source_root,
            sources: parsed.sources,
            names: parsed.names,
            lines,
        })
    }

    /// Looks up the nearest preceding mapping for 0-based `(generated_line, generated_column)`.
    pub fn lookup(&self, generated_line: u32, generated_column: u32) -> Option<RawSourceMapping> {
        let line = self.lines.get(generated_line as usize)?;
        if line.is_empty() {
            return None;
        }
        let pos = line.partition_point(|s| s.generated_column <= generated_column);
        if pos == 0 {
            return None;
        }
        let seg = line.get(pos - 1)?;
        let source = self.sources.get(seg.source_index as usize)?.clone();
        let name = seg
            .name_index
            .and_then(|idx| self.names.get(idx as usize).cloned());
        Some(RawSourceMapping {
            source_root: self.source_root.clone(),
            source,
            original_line: seg.original_line,
            original_column: seg.original_column,
            name,
        })
    }
}

/// Validated file path guaranteed to reside inside the active workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWorkspacePath {
    pub relative_path: PathBuf,
    pub canonical_path: PathBuf,
}

/// Validated source-map navigation target ready to open in `srx-editor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceNavigationTarget {
    pub relative_path: PathBuf,
    pub canonical_path: PathBuf,
    pub line: u32,
    pub column: u32,
    pub symbol_name: Option<String>,
}

/// Strictly confined Source Map v3 resolver anchored at a canonical workspace directory.
#[derive(Debug, Clone)]
pub struct WorkspaceSourceResolver {
    workspace_root: PathBuf,
}

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment);
    WINDOWS_RESERVED_NAMES.contains(&base.to_ascii_lowercase().as_str())
}

pub(crate) fn is_sensitive_source_path(rel: &Path) -> bool {
    for component in rel.components() {
        let Component::Normal(os_seg) = component else {
            continue;
        };
        let raw_lower = os_seg.to_string_lossy().to_ascii_lowercase();
        let lower = raw_lower
            .trim_end_matches(['.', ' '])
            .trim_start_matches(' ');
        if matches!(
            lower,
            ".git"
                | ".srx"
                | ".env"
                | ".envrc"
                | ".ssh"
                | ".aws"
                | ".kube"
                | ".docker"
                | "kubeconfig"
                | ".gnupg"
                | ".npmrc"
                | ".netrc"
                | "_netrc"
                | ".pgpass"
                | ".pypirc"
                | ".git-credentials"
                | ".my.cnf"
                | ".vault-token"
                | ".htpasswd"
                | ".pip.conf"
                | ".mcp.json"
                | ".s3cfg"
                | ".boto"
                | ".bash_history"
                | ".zsh_history"
                | "known_hosts"
                | "service-account.json"
                | "shadow"
                | "master.key"
                | "terraform.tfstate"
                | "credentials.json"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | "authorized_keys"
                | "credentials"
        ) || lower.starts_with(".env.")
            || lower.starts_with("secrets")
            || lower.starts_with("terraform.tfstate")
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
            || lower.ends_with(".p8")
            || lower.ends_with(".jwk")
            || lower.ends_with(".p12")
            || lower.ends_with(".pfx")
            || lower.ends_with(".kdbx")
            || lower.ends_with(".jks")
            || lower.ends_with(".keystore")
            || lower.ends_with(".tfvars")
        {
            return true;
        }
    }
    false
}

fn validate_raw_path_fragment(raw: &str, label: &str) -> Result<PathBuf, DesignError> {
    if raw.trim().is_empty() {
        return Err(DesignError::WorkspaceEscape(format!(
            "{label} must not be empty"
        )));
    }
    if raw.len() > MAX_SOURCE_PATH_BYTES {
        return Err(DesignError::WorkspaceEscape(format!(
            "{label} exceeds {MAX_SOURCE_PATH_BYTES} bytes"
        )));
    }
    if raw.chars().any(is_forbidden_source_char) {
        return Err(DesignError::WorkspaceEscape(format!(
            "{label} contains control, bidirectional, or invisible format characters"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    if raw.contains("://")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("file:")
        || raw.contains(':')
    {
        return Err(DesignError::WorkspaceEscape(format!(
            "{label} contains forbidden URL scheme or drive prefix: {raw}"
        )));
    }
    if raw.contains('%') {
        return Err(DesignError::WorkspaceEscape(format!(
            "{label} must not contain percent-encoding: {raw}"
        )));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(DesignError::WorkspaceEscape(format!(
            "{label} must be workspace-relative: {raw}"
        )));
    }
    let normalized = raw.replace('\\', "/");
    let mut rel = PathBuf::new();
    let mut depth = 0usize;
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(DesignError::WorkspaceEscape(format!(
                "{label} contains traversal segment '..': {raw}"
            )));
        }
        if segment.ends_with('.') || segment.trim() != segment {
            return Err(DesignError::WorkspaceEscape(format!(
                "{label} contains trailing dot or surrounding whitespace in segment '{segment}': {raw}"
            )));
        }
        if segment
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(DesignError::WorkspaceEscape(format!(
                "{label} contains forbidden filename character in segment '{segment}': {raw}"
            )));
        }
        if is_windows_reserved_name(segment.trim()) {
            return Err(DesignError::WorkspaceEscape(format!(
                "{label} contains reserved device name '{segment}': {raw}"
            )));
        }
        depth += 1;
        if depth > MAX_SOURCE_PATH_DEPTH {
            return Err(DesignError::WorkspaceEscape(format!(
                "{label} exceeds max depth {MAX_SOURCE_PATH_DEPTH}: {raw}"
            )));
        }
        rel.push(segment);
    }
    if rel.as_os_str().is_empty() {
        return Err(DesignError::WorkspaceEscape(format!(
            "{label} resolves to empty path"
        )));
    }
    Ok(rel)
}

impl WorkspaceSourceResolver {
    /// Creates a resolver anchored at canonical `workspace_root`.
    pub fn new(workspace_root: &Path) -> Result<Self, DesignError> {
        let root_meta = fs::symlink_metadata(workspace_root).map_err(|e| {
            DesignError::Io(format!(
                "stat workspace root {} failed: {e}",
                workspace_root.display()
            ))
        })?;
        if root_meta.file_type().is_symlink() {
            return Err(DesignError::SymlinkRejected(
                workspace_root.to_string_lossy().into_owned(),
            ));
        }
        let canon = fs::canonicalize(workspace_root).map_err(|e| {
            DesignError::Io(format!(
                "canonicalize workspace root {} failed: {e}",
                workspace_root.display()
            ))
        })?;
        let meta = fs::metadata(&canon).map_err(|e| {
            DesignError::Io(format!(
                "stat workspace root {} failed: {e}",
                canon.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(DesignError::Io(format!(
                "workspace root is not a directory: {}",
                canon.display()
            )));
        }
        Ok(Self {
            workspace_root: canon,
        })
    }

    /// Returns the canonical workspace root path.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Resolves `(source_root, raw_source)` strictly inside `self.workspace_root`.
    /// Rejects traversal, schemes, absolute paths, and symlinks on every path component.
    pub fn resolve_source_path(
        &self,
        source_root: Option<&str>,
        raw_source: &str,
    ) -> Result<ResolvedWorkspacePath, DesignError> {
        let mut relative = PathBuf::new();
        if let Some(root) = source_root
            && !root.is_empty()
        {
            relative.push(validate_raw_path_fragment(root, "sourceRoot")?);
        }
        relative.push(validate_raw_path_fragment(raw_source, "source")?);
        if relative.as_os_str().len() > MAX_SOURCE_PATH_BYTES {
            return Err(DesignError::WorkspaceEscape(format!(
                "combined source path exceeds {MAX_SOURCE_PATH_BYTES} bytes"
            )));
        }
        if relative.components().count() > MAX_SOURCE_PATH_DEPTH {
            return Err(DesignError::WorkspaceEscape(format!(
                "combined source path exceeds max depth {MAX_SOURCE_PATH_DEPTH}"
            )));
        }
        if is_sensitive_source_path(&relative) {
            return Err(DesignError::WorkspaceEscape(format!(
                "protected path blocked by workspace policy: {}",
                relative.display()
            )));
        }

        let mut current = self.workspace_root.clone();
        for component in relative.components() {
            match component {
                Component::Normal(part) => {
                    current.push(part);
                    let meta = fs::symlink_metadata(&current).map_err(|e| {
                        DesignError::WorkspaceEscape(format!(
                            "source path unavailable ({}): {e}",
                            relative.display()
                        ))
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(DesignError::SymlinkRejected(
                            relative.to_string_lossy().into_owned(),
                        ));
                    }
                }
                Component::CurDir => {}
                _ => {
                    return Err(DesignError::WorkspaceEscape(format!(
                        "disallowed path component in {}",
                        relative.display()
                    )));
                }
            }
        }

        let canonical = fs::canonicalize(&current).map_err(|e| {
            DesignError::WorkspaceEscape(format!(
                "canonicalize source {} failed: {e}",
                relative.display()
            ))
        })?;
        if !canonical.starts_with(&self.workspace_root) {
            return Err(DesignError::WorkspaceEscape(
                relative.to_string_lossy().into_owned(),
            ));
        }
        if let Ok(canon_rel) = canonical.strip_prefix(&self.workspace_root)
            && is_sensitive_source_path(canon_rel)
        {
            return Err(DesignError::WorkspaceEscape(format!(
                "protected path blocked by workspace policy: {}",
                canon_rel.display()
            )));
        }
        let meta = fs::symlink_metadata(&canonical).map_err(|e| {
            DesignError::Io(format!("stat source {} failed: {e}", relative.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DesignError::WorkspaceEscape(format!(
                "source target is not a regular file: {}",
                relative.display()
            )));
        }

        Ok(ResolvedWorkspacePath {
            relative_path: relative,
            canonical_path: canonical,
        })
    }

    /// Resolves a 0-based generated bundle position via `map` into a confined workspace file.
    pub fn resolve_generated_position(
        &self,
        map: &SourceMapV3,
        generated_line: u32,
        generated_column: u32,
    ) -> Result<SourceNavigationTarget, DesignError> {
        let mapping = map.lookup(generated_line, generated_column).ok_or(
            DesignError::SourceLocationNotFound {
                line: generated_line,
                column: generated_column,
            },
        )?;
        let resolved = self.resolve_source_path(mapping.source_root.as_deref(), &mapping.source)?;
        Ok(SourceNavigationTarget {
            relative_path: resolved.relative_path,
            canonical_path: resolved.canonical_path,
            line: mapping.original_line,
            column: mapping.original_column,
            symbol_name: mapping.name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_workspace(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-design-sm-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn parses_vlq_and_resolves_confined_source() -> Result<(), Box<dyn std::error::Error>> {
        let ws = temp_workspace("ok")?;
        let src_dir = ws.join("src");
        fs::create_dir_all(&src_dir)?;
        fs::write(
            src_dir.join("Button.tsx"),
            "export function Button() {\n  return null;\n}\n",
        )?;

        // Segment "AAECA": gen_col=0, src=0, orig_line=2, orig_col=1, name=0
        let map_json = serde_json::json!({
            "version": 3,
            "sources": ["src/Button.tsx"],
            "names": ["Button"],
            "mappings": "AAECA"
        });
        let map = SourceMapV3::parse_bytes(&serde_json::to_vec(&map_json)?)?;
        let resolver = WorkspaceSourceResolver::new(&ws)?;
        let target = resolver.resolve_generated_position(&map, 0, 5)?;
        assert_eq!(target.relative_path, PathBuf::from("src/Button.tsx"));
        assert_eq!(target.line, 2);
        assert_eq!(target.column, 1);
        assert_eq!(target.symbol_name.as_deref(), Some("Button"));

        let _ = fs::remove_dir_all(&ws);
        Ok(())
    }

    #[test]
    fn rejects_traversal_absolute_and_url_schemes() -> Result<(), Box<dyn std::error::Error>> {
        let ws = temp_workspace("escape")?;
        let resolver = WorkspaceSourceResolver::new(&ws)?;

        for bad in [
            "../outside.tsx",
            "src/../../etc/passwd",
            "/etc/passwd",
            "\\windows\\system32\\hosts",
            "file:///etc/passwd",
            "https://evil.example/a.ts",
            "data:text/plain,hi",
            "C:/secret.ts",
        ] {
            assert!(
                matches!(
                    resolver.resolve_source_path(None, bad),
                    Err(DesignError::WorkspaceEscape(_))
                ),
                "expected WorkspaceEscape for {bad}"
            );
        }
        assert!(matches!(
            resolver.resolve_source_path(Some("../"), "a.ts"),
            Err(DesignError::WorkspaceEscape(_))
        ));

        let _ = fs::remove_dir_all(&ws);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_leaf_and_parent_directory_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let base = temp_workspace("symlink")?;
        let ws = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(ws.join("src"))?;
        fs::create_dir_all(&outside)?;
        let secret = outside.join("secret.ts");
        fs::write(&secret, "export const secret = true;\n")?;

        symlink(&secret, ws.join("src/link.ts"))?;
        symlink(&outside, ws.join("ext"))?;

        let resolver = WorkspaceSourceResolver::new(&ws)?;
        assert!(matches!(
            resolver.resolve_source_path(None, "src/link.ts"),
            Err(DesignError::SymlinkRejected(_))
        ));
        assert!(matches!(
            resolver.resolve_source_path(None, "ext/secret.ts"),
            Err(DesignError::SymlinkRejected(_))
        ));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn rejects_deep_paths_bidi_and_symlink_root() -> Result<(), Box<dyn std::error::Error>> {
        let base = temp_workspace("hard")?;
        let ws = base.join("ws");
        fs::create_dir_all(&ws)?;
        let resolver = WorkspaceSourceResolver::new(&ws)?;

        let deep = format!(
            "{}/a.ts",
            std::iter::repeat_n("d", MAX_SOURCE_PATH_DEPTH + 1)
                .collect::<Vec<_>>()
                .join("/")
        );
        assert!(matches!(
            resolver.resolve_source_path(None, &deep),
            Err(DesignError::WorkspaceEscape(_))
        ));
        assert!(matches!(
            resolver.resolve_source_path(None, "src/\u{202e}a.ts"),
            Err(DesignError::WorkspaceEscape(_))
        ));

        #[cfg(unix)]
        {
            let sym_root = base.join("sym-ws");
            std::os::unix::fs::symlink(&ws, &sym_root)?;
            assert!(matches!(
                WorkspaceSourceResolver::new(&sym_root),
                Err(DesignError::SymlinkRejected(_))
            ));
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn rejects_deep_json_poisoned_names_comma_flood_and_line_separators()
    -> Result<(), Box<dyn std::error::Error>> {
        let deep_json = format!(
            r#"{{"version":3,"sources":[],"names":[],"mappings":"","x":{}{}}}"#,
            "[".repeat(MAX_SOURCE_MAP_JSON_DEPTH + 2),
            "]".repeat(MAX_SOURCE_MAP_JSON_DEPTH + 2)
        );
        assert!(matches!(
            SourceMapV3::parse_bytes(deep_json.as_bytes()),
            Err(DesignError::InvalidSourceMap(_))
        ));

        for bad_name in [
            "Button\u{001B}[31m",
            "Button\u{202E}",
            "Button\u{2028}",
            "Button\u{E0001}",
        ] {
            let map_json = serde_json::json!({
                "version": 3,
                "sources": ["src/Button.tsx"],
                "names": [bad_name],
                "mappings": ""
            });
            assert!(
                matches!(
                    SourceMapV3::parse_bytes(&serde_json::to_vec(&map_json)?),
                    Err(DesignError::InvalidSourceMap(_))
                ),
                "expected InvalidSourceMap for {bad_name:?}"
            );
        }

        let comma_flood = format!(
            r#"{{"version":3,"sources":[],"names":[],"mappings":"{}"}}"#,
            ",".repeat(MAX_SOURCE_MAP_SEGMENTS)
        );
        assert!(matches!(
            SourceMapV3::parse_bytes(comma_flood.as_bytes()),
            Err(DesignError::InvalidSourceMap(_))
        ));

        let ws = temp_workspace("line-sep")?;
        let resolver = WorkspaceSourceResolver::new(&ws)?;
        for bad_path in [
            "src/\u{2028}a.ts",
            "src/\u{2029}a.ts",
            "src/\u{206A}a.ts",
            "src/\u{00A0}a.ts",
            "src/bad|name.ts",
            "src/bad?name.ts",
        ] {
            assert!(
                matches!(
                    resolver.resolve_source_path(None, bad_path),
                    Err(DesignError::WorkspaceEscape(_))
                ),
                "expected WorkspaceEscape for {bad_path:?}"
            );
        }
        let _ = fs::remove_dir_all(&ws);
        Ok(())
    }
}
