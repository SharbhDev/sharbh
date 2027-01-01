//! Confined, Cedar-gated workspace file explorer and read-only code viewer (`srx-web`).

use crate::error::WebError;
use serde::Serialize;
use srx_policy::{
    CedarPolicyEngine, LinearSecretMatcher, PolicyContext, PolicyEngine, PolicyRequest,
    SecretMatcher,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(crate) fn open_regular_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "symlink or non-regular file rejected",
        ));
    }
    srx_sys::open_regular_read_nofollow(path).map_err(|e| match e {
        srx_sys::SysError::PathTraversal(msg) => {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, msg)
        }
        other => std::io::Error::other(other.to_string()),
    })
}

/// Maximum directory entries returned per explorer listing.
pub const MAX_DIR_ENTRIES: usize = 200;
/// Maximum raw directory entries scanned before sorting and truncating.
const MAX_DIR_SCAN: usize = 2_000;
/// Maximum file bytes previewed in the browser code viewer (`128 KiB`).
pub const MAX_PREVIEW_BYTES: usize = 128 * 1024;
/// Maximum workspace files scanned per search request.
pub const MAX_SEARCH_FILES: usize = 500;
/// Maximum workspace directories visited per search request.
const MAX_SEARCH_DIRS: usize = 512;
/// Maximum matching lines returned per search request.
pub const MAX_SEARCH_MATCHES: usize = 80;
/// Maximum trimmed search query length in bytes.
pub const MAX_SEARCH_QUERY_LEN: usize = 128;
/// Maximum epics or tasks returned in the live `plan/` board.
pub const MAX_PLAN_ITEMS: usize = 100;
/// Maximum lines per file compared by `diff_workspace_files`.
pub const MAX_DIFF_LINES: usize = 600;

/// Single confined workspace entry shown in the explorer panel.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Maximum bytes allowed for bounded web media previews (`10 MiB`).
pub const MAX_WEB_MEDIA_PREVIEW_BYTES: u64 = 10 * 1024 * 1024;

/// Bounded media metadata parsed from file header bytes (`0 B JS` SSR previews).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MediaSummaryView {
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensions: Option<(u32, u32)>,
    pub within_cap: bool,
    pub is_raster: bool,
}

/// Parses bounded PNG, JPEG, WebP, GIF, PDF, or AV media metadata without external crates.
pub fn inspect_media_header(
    rel_path: &str,
    bytes: &[u8],
    size_bytes: u64,
) -> Option<MediaSummaryView> {
    let within_cap = size_bytes <= MAX_WEB_MEDIA_PREVIEW_BYTES;
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") && bytes.len() >= 24 && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some(MediaSummaryView {
            format: "PNG".to_owned(),
            dimensions: Some((w, h)),
            within_cap,
            is_raster: true,
        });
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        let dims = parse_jpeg_dimensions(bytes);
        return Some(MediaSummaryView {
            format: "JPEG".to_owned(),
            dimensions: dims,
            within_cap,
            is_raster: true,
        });
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let dims = parse_webp_dimensions(bytes);
        return Some(MediaSummaryView {
            format: "WebP".to_owned(),
            dimensions: dims,
            within_cap,
            is_raster: true,
        });
    }
    if (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) && bytes.len() >= 10 {
        let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
        let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
        return Some(MediaSummaryView {
            format: "GIF".to_owned(),
            dimensions: Some((w, h)),
            within_cap,
            is_raster: true,
        });
    }
    if bytes.starts_with(b"%PDF-") {
        return Some(MediaSummaryView {
            format: "PDF".to_owned(),
            dimensions: None,
            within_cap,
            is_raster: false,
        });
    }
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "mp3" | "wav" | "m4a" | "ogg" | "flac" => Some(MediaSummaryView {
            format: format!("Audio ({})", ext.to_ascii_uppercase()),
            dimensions: None,
            within_cap,
            is_raster: false,
        }),
        "mp4" | "webm" | "mov" => Some(MediaSummaryView {
            format: format!("Video ({})", ext.to_ascii_uppercase()),
            dimensions: None,
            within_cap,
            is_raster: false,
        }),
        _ => None,
    }
}

fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2usize;
    while i + 4 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        if matches!(marker, 0xC0 | 0xC2) && seg_len >= 7 {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Some((w, h));
        }
        i += seg_len;
    }
    None
}

fn parse_webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 30 && &bytes[12..16] == b"VP8X" {
        let w = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
        let h = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
        return Some((w, h));
    }
    if bytes.len() >= 30 && &bytes[12..16] == b"VP8 " {
        let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
        let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
        return Some((w, h));
    }
    if bytes.len() >= 25 && &bytes[12..16] == b"VP8L" && bytes[20] == 0x2F {
        let b0 = bytes[21] as u32;
        let b1 = bytes[22] as u32;
        let b2 = bytes[23] as u32;
        let b3 = bytes[24] as u32;
        let w = 1 + (b0 | ((b1 & 0x3F) << 8));
        let h = 1 + ((b1 >> 6) | (b2 << 2) | ((b3 & 0x0F) << 10));
        return Some((w, h));
    }
    None
}

/// Read-only line-numbered file view shown in the workspace code viewer.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceFileView {
    pub rel_path: String,
    pub size_bytes: u64,
    pub truncated: bool,
    pub is_binary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_summary: Option<MediaSummaryView>,
    pub lines: Vec<String>,
}

/// Returns `true` for protected secrets, credentials, or VCS metadata paths.
pub fn is_sensitive_path(rel: &str) -> bool {
    if srx_policy::is_sensitive_search_path(rel) {
        return true;
    }
    let norm = rel.trim().trim_start_matches("./").replace('\\', "/");
    for seg in norm.split('/') {
        let lower = seg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            ".git"
                | ".srx"
                | ".env"
                | ".envrc"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | "kubeconfig"
                | ".docker"
                | ".s3cfg"
                | ".boto"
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
                | ".bash_history"
                | ".zsh_history"
                | ".python_history"
                | "shadow"
                | "master.key"
                | "terraform.tfstate"
                | "credentials.json"
                | "service-account.json"
                | "id_ed25519"
                | "id_ed25519_sk"
                | "id_rsa"
                | "id_ecdsa"
                | "id_ecdsa_sk"
                | "id_dsa"
                | "authorized_keys"
                | "credentials"
        ) || lower.starts_with(".env.")
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
            || lower.ends_with(".p8")
            || lower.ends_with(".jwk")
            || lower.ends_with(".p12")
            || lower.ends_with(".pfx")
            || lower.ends_with(".kdbx")
            || lower.ends_with(".jks")
            || lower.ends_with(".keystore")
            || lower.starts_with("secrets")
        {
            return true;
        }
    }
    false
}

/// Resolves `rel` strictly inside canonical `root`, rejecting symlinks, traversal, and sensitive paths.
pub fn resolve_confined_workspace_path(root: &Path, rel: &str) -> Result<PathBuf, WebError> {
    if rel.chars().any(srx_proto::is_invisible_or_control)
        || rel.contains('\\')
        || rel.contains('%')
        || rel.starts_with('/')
    {
        return Err(WebError::Forbidden("Invalid workspace path.".to_owned()));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|_| WebError::Forbidden("Workspace root is unavailable.".to_owned()))?;
    let trimmed = rel.trim().trim_matches('/');
    let mut cur = canon_root.clone();
    if !trimmed.is_empty() {
        for seg in trimmed.split('/') {
            if seg == ".." || seg == "." || seg.is_empty() {
                return Err(WebError::Forbidden(
                    "Path traversal rejected inside workspace.".to_owned(),
                ));
            }
            cur = cur.join(seg);
            let meta = fs::symlink_metadata(&cur).map_err(|_| {
                WebError::Forbidden("Requested workspace path not found.".to_owned())
            })?;
            if meta.file_type().is_symlink() {
                return Err(WebError::Forbidden(
                    "Workspace symlink rejected.".to_owned(),
                ));
            }
        }
        if is_sensitive_path(trimmed) {
            return Err(WebError::Forbidden(format!(
                "Protected path '{trimmed}' is blocked by workspace policy."
            )));
        }
    }
    let canon_target = fs::canonicalize(&cur)
        .map_err(|_| WebError::Forbidden("Requested workspace path not found.".to_owned()))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(WebError::Forbidden(
            "Workspace path escapes confined root directory.".to_owned(),
        ));
    }
    let canon_rel = canon_target
        .strip_prefix(&canon_root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    if !canon_rel.is_empty() && is_sensitive_path(&canon_rel) {
        return Err(WebError::Forbidden(format!(
            "Protected path '{canon_rel}' is blocked by workspace policy."
        )));
    }
    Ok(canon_target)
}

fn check_cedar_read(resource_id: &str, egress: EgressTier) -> Result<(), WebError> {
    let engine = CedarPolicyEngine::new([0u8; 32]).map_err(|e| WebError::Policy(e.to_string()))?;
    let req = PolicyRequest {
        principal_type: "Agent".to_owned(),
        principal_id: "web-explorer".to_owned(),
        action: "ReadFile".to_owned(),
        resource_type: "File".to_owned(),
        resource_id: resource_id.to_owned(),
        context: PolicyContext {
            session_id: SessionId([0u8; 16]),
            agent_mode: AgentMode::Build,
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: egress,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: TrustRank::ToolOutput,
            action_risk: ActionRisk::ReadOnly,
            human_approved: false,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: false,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Web,
            peer_role: "Operator".to_owned(),
            peer_verified: true,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        },
    };
    let dec = engine
        .evaluate(&req, 0)
        .map_err(|e| WebError::Policy(e.to_string()))?;
    if !dec.cedar_allow || dec.cedar_forbid {
        return Err(WebError::Forbidden(format!(
            "Cedar policy denied ReadFile on '{resource_id}'."
        )));
    }
    Ok(())
}

/// Lists sorted entries inside a confined workspace directory (`MAX_DIR_ENTRIES`).
pub fn list_workspace_dir(
    root: &Path,
    rel_dir: &str,
    egress: EgressTier,
) -> Result<Vec<WorkspaceEntry>, WebError> {
    let clean_rel = rel_dir.trim().trim_matches('/');
    check_cedar_read(if clean_rel.is_empty() { "." } else { clean_rel }, egress)?;
    let target = resolve_confined_workspace_path(root, clean_rel)?;
    if !target.is_dir() {
        return Err(WebError::BadRequest(format!(
            "Path '{clean_rel}' is not a directory."
        )));
    }
    let mut entries = Vec::new();
    for item in fs::read_dir(&target)?.take(MAX_DIR_SCAN) {
        let item = item?;
        let name = item.file_name().to_string_lossy().into_owned();
        if name == ".git" || name == ".srx" || name == "target" {
            continue;
        }
        let child_rel = if clean_rel.is_empty() {
            name.clone()
        } else {
            format!("{clean_rel}/{name}")
        };
        if is_sensitive_path(&child_rel) {
            continue;
        }
        let meta = match fs::symlink_metadata(item.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        entries.push(WorkspaceEntry {
            name,
            rel_path: child_rel,
            is_dir: meta.is_dir(),
            size_bytes: meta.len(),
        });
    }
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    entries.truncate(MAX_DIR_ENTRIES);
    Ok(entries)
}

/// Reads up to `MAX_PREVIEW_BYTES` of a confined UTF-8 workspace file after Cedar verification.
pub fn read_workspace_file(
    root: &Path,
    rel_file: &str,
    egress: EgressTier,
) -> Result<WorkspaceFileView, WebError> {
    let clean_rel = rel_file.trim().trim_matches('/');
    if clean_rel.is_empty() {
        return Err(WebError::BadRequest("File path is empty.".to_owned()));
    }
    let target = resolve_confined_workspace_path(root, clean_rel)?;
    let link_meta = fs::symlink_metadata(&target)
        .map_err(|_| WebError::Forbidden("Requested workspace file not found.".to_owned()))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(WebError::Forbidden(
            "Workspace symlink or non-regular file rejected.".to_owned(),
        ));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|_| WebError::Forbidden("Workspace root is unavailable.".to_owned()))?;
    let canon_rel = target
        .strip_prefix(&canon_root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| clean_rel.to_owned());
    check_cedar_read(&canon_rel, egress)?;
    let file = open_regular_nofollow(&target).map_err(|_| {
        WebError::Forbidden("Workspace symlink or non-regular file rejected.".to_owned())
    })?;
    let size_bytes = file.metadata()?.len();
    let mut buf = Vec::new();
    let mut limited = file.take((MAX_PREVIEW_BYTES + 1) as u64);
    limited.read_to_end(&mut buf)?;
    let truncated = buf.len() > MAX_PREVIEW_BYTES;
    if truncated {
        buf.truncate(MAX_PREVIEW_BYTES);
    }
    let is_binary = buf.contains(&0);
    if is_binary {
        let header_slice = &buf[..buf.len().min(64 * 1024)];
        let media_summary = inspect_media_header(clean_rel, header_slice, size_bytes);
        return Ok(WorkspaceFileView {
            rel_path: clean_rel.to_owned(),
            size_bytes,
            truncated,
            is_binary: true,
            media_summary,
            lines: Vec::new(),
        });
    }
    let text = String::from_utf8_lossy(&buf);
    let lines = text.lines().map(ToOwned::to_owned).collect();
    Ok(WorkspaceFileView {
        rel_path: clean_rel.to_owned(),
        size_bytes,
        truncated,
        is_binary: false,
        media_summary: None,
        lines,
    })
}

/// Returns the parent relative directory of `rel_dir`, or `None` at workspace root.
pub fn parent_rel_dir(rel_dir: &str) -> Option<String> {
    let clean = rel_dir.trim().trim_matches('/');
    if clean.is_empty() {
        return None;
    }
    match clean.rsplit_once('/') {
        Some((parent, _)) => Some(parent.to_owned()),
        None => Some(String::new()),
    }
}

/// Single confined search match returned by `search_workspace_files`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceSearchHit {
    pub rel_path: String,
    pub line_number: usize,
    pub line_text: String,
}

/// Parsed summary of a single Git-native `plan/` epic or task file.
#[derive(Debug, Clone, Serialize)]
pub struct PlanItemSummary {
    pub key: String,
    pub kind: String,
    pub title: String,
    pub status: String,
    pub priority: String,
    pub epic: String,
    pub rel_path: String,
    pub depends_on: Vec<String>,
}

/// Snapshot of epics and tasks loaded from `plan/epics` and `plan/tasks`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct WorkspacePlanBoard {
    pub epics: Vec<PlanItemSummary>,
    pub tasks: Vec<PlanItemSummary>,
}

const MAX_WEB_PLAN_DAG_NODES: usize = 40;
const MAX_PLAN_DEPENDS_ON: usize = 64;

fn sanitize_dag_node_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push_str("n_");
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn sanitize_dag_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        match ch {
            '"' | '[' | ']' | '{' | '}' | '<' | '>' | '\n' | '\r' | ';' => out.push(' '),
            c if !srx_proto::is_invisible_or_control(c) => out.push(c),
            _ => {}
        }
    }
    out.trim().to_owned()
}

impl WorkspacePlanBoard {
    /// Projects up to 40 plan items into a bounded [`srx_kit::PlanBoardModel`].
    pub fn to_plan_board_model(&self) -> srx_kit::PlanBoardModel {
        let mut model = srx_kit::PlanBoardModel::new();
        let mut known_keys = std::collections::BTreeSet::new();
        for item in self
            .epics
            .iter()
            .chain(self.tasks.iter())
            .take(MAX_WEB_PLAN_DAG_NODES)
        {
            known_keys.insert(item.key.clone());
            model.nodes.push(srx_kit::PlanNode {
                id: item.key.clone(),
                label: item.title.clone(),
                epic: item.epic.clone(),
                status: item.status.clone(),
            });
        }
        for item in self
            .epics
            .iter()
            .chain(self.tasks.iter())
            .take(MAX_WEB_PLAN_DAG_NODES)
        {
            for dep in &item.depends_on {
                if known_keys.contains(dep) {
                    model.edges.push(srx_kit::PlanEdge {
                        from: dep.clone(),
                        to: item.key.clone(),
                        cycle_conflict: false,
                    });
                }
            }
        }
        model
    }

    /// Renders a deterministic, sanitized Mermaid `flowchart TD` block capped at 32 KiB.
    pub fn render_mermaid_source(&self) -> String {
        let mut lines = vec!["flowchart TD".to_owned()];
        let mut known_keys = std::collections::BTreeSet::new();
        for item in self
            .epics
            .iter()
            .chain(self.tasks.iter())
            .take(MAX_WEB_PLAN_DAG_NODES)
        {
            known_keys.insert(item.key.clone());
            let node_id = sanitize_dag_node_id(&item.key);
            let status_tag = item.status.to_ascii_uppercase();
            let title = sanitize_dag_label(&item.title);
            let line = format!("    {node_id}[\"[{status_tag}] {title}\"]");
            let current_bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
            if current_bytes + line.len() + 1 > srx_kit::MAX_PLAN_DAG_BYTES {
                break;
            }
            lines.push(line);
        }
        for item in self
            .epics
            .iter()
            .chain(self.tasks.iter())
            .take(MAX_WEB_PLAN_DAG_NODES)
        {
            let to_id = sanitize_dag_node_id(&item.key);
            for dep in &item.depends_on {
                if known_keys.contains(dep) {
                    let from_id = sanitize_dag_node_id(dep);
                    let line = format!("    {from_id} --> {to_id}");
                    let current_bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
                    if current_bytes + line.len() + 1 > srx_kit::MAX_PLAN_DAG_BYTES {
                        break;
                    }
                    lines.push(line);
                }
            }
        }
        lines.join("\n")
    }
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in inner.split(',') {
        if out.len() >= MAX_PLAN_DEPENDS_ON {
            break;
        }
        let val = unquote_toml_str(part);
        if !val.is_empty() {
            out.push(val);
        }
    }
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let mut out = String::new();
    for ch in trimmed.chars().take(max_chars) {
        out.push(ch);
    }
    out.push('…');
    out
}

/// Performs a bounded, confined, Cedar-gated case-insensitive text search across workspace files.
pub fn search_workspace_files(
    root: &Path,
    query: &str,
    egress: EgressTier,
) -> Result<Vec<WorkspaceSearchHit>, WebError> {
    search_workspace_files_scoped(root, "", query, egress)
}

/// Performs a bounded, confined, Cedar-gated case-insensitive search scoped to `rel_scope`.
pub fn search_workspace_files_scoped(
    root: &Path,
    rel_scope: &str,
    query: &str,
    egress: EgressTier,
) -> Result<Vec<WorkspaceSearchHit>, WebError> {
    let needle = query.trim();
    if needle.is_empty() {
        return Ok(Vec::new());
    }
    if needle.len() > MAX_SEARCH_QUERY_LEN {
        return Err(WebError::BadRequest(format!(
            "Search query exceeds {MAX_SEARCH_QUERY_LEN} bytes."
        )));
    }
    let clean_scope = rel_scope.trim().trim_matches('/');
    let cedar_target = if clean_scope.is_empty() {
        "."
    } else {
        clean_scope
    };
    check_cedar_read(cedar_target, egress)?;
    let canon_root = fs::canonicalize(root)
        .map_err(|_| WebError::Forbidden("Workspace root is unavailable.".to_owned()))?;
    let start_dir = if clean_scope.is_empty() {
        canon_root.clone()
    } else {
        let resolved = resolve_confined_workspace_path(root, clean_scope)?;
        if !resolved.is_dir() {
            return Err(WebError::BadRequest(format!(
                "Search scope '{clean_scope}' is not a directory."
            )));
        }
        resolved
    };
    let needle_lower = needle.to_ascii_lowercase();
    let matcher = LinearSecretMatcher::new();

    let mut queue = VecDeque::from([(start_dir, clean_scope.to_owned())]);
    let mut dirs_visited = 0usize;
    let mut scanned = 0usize;
    let mut hits = Vec::new();

    while let Some((dir_path, rel_dir)) = queue.pop_front() {
        if scanned >= MAX_SEARCH_FILES
            || dirs_visited >= MAX_SEARCH_DIRS
            || hits.len() >= MAX_SEARCH_MATCHES
        {
            break;
        }
        dirs_visited += 1;
        let Ok(read_dir) = fs::read_dir(&dir_path) else {
            continue;
        };
        let mut children: Vec<(PathBuf, String)> = Vec::new();
        for item in read_dir.take(MAX_DIR_SCAN).flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".srx") {
                continue;
            }
            let rel_child = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            if is_sensitive_path(&rel_child) {
                continue;
            }
            children.push((item.path(), rel_child));
        }
        children.sort_by(|a, b| a.1.cmp(&b.1));

        for (child_path, rel_child) in children {
            if scanned >= MAX_SEARCH_FILES || hits.len() >= MAX_SEARCH_MATCHES {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Ok(canon_child) = fs::canonicalize(&child_path) else {
                continue;
            };
            if !canon_child.starts_with(&canon_root) {
                continue;
            }
            if meta.is_dir() {
                if dirs_visited + queue.len() < MAX_SEARCH_DIRS {
                    queue.push_back((canon_child, rel_child));
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            scanned += 1;
            let Ok(file) = open_regular_nofollow(&canon_child) else {
                continue;
            };
            let mut buf = Vec::new();
            if file
                .take(MAX_PREVIEW_BYTES as u64)
                .read_to_end(&mut buf)
                .is_err()
            {
                continue;
            }
            if buf.contains(&0) {
                continue;
            }
            let Some(text) = decode_capped_utf8(&buf, MAX_PREVIEW_BYTES) else {
                continue;
            };

            let mut file_hits = Vec::new();
            for (idx, line) in text.lines().enumerate() {
                if hits.len() + file_hits.len() >= MAX_SEARCH_MATCHES {
                    break;
                }
                if line.to_ascii_lowercase().contains(&needle_lower) {
                    let (scrubbed, _) = matcher.redact(&truncate_chars(line, 180));
                    file_hits.push(WorkspaceSearchHit {
                        rel_path: rel_child.clone(),
                        line_number: idx + 1,
                        line_text: scrubbed,
                    });
                }
            }
            if !file_hits.is_empty() && check_cedar_read(&rel_child, egress).is_ok() {
                hits.extend(file_hits);
            }
        }
    }

    Ok(hits)
}

/// Decodes a buffer read with `take(cap)` as UTF-8.
///
/// When the cap cuts a multi-byte character, this returns the valid prefix.
/// Any other invalid UTF-8 returns `None`.
fn decode_capped_utf8(buf: &[u8], cap: usize) -> Option<&str> {
    match std::str::from_utf8(buf) {
        Ok(text) => Some(text),
        Err(e) if buf.len() >= cap && e.error_len().is_none() => {
            std::str::from_utf8(&buf[..e.valid_up_to()]).ok()
        }
        Err(_) => None,
    }
}

fn unquote_toml_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner.to_owned();
    }
    trimmed.to_owned()
}

fn parse_plan_meta(rel_path: &str, text: &str, default_kind: &str) -> Option<PlanItemSummary> {
    let after_marker = text.split_once("<!-- srx:plan:meta -->")?.1;
    let fence_start = after_marker.find("```toml")?;
    let body_start = fence_start + "```toml".len();
    let rest = &after_marker[body_start..];
    let fence_end = rest.find("```")?;
    let toml_block = &rest[..fence_end];

    let mut key = String::new();
    let mut kind = default_kind.to_owned();
    let mut title = String::new();
    let mut status = "todo".to_owned();
    let mut priority = "p2".to_owned();
    let mut epic = String::new();
    let mut depends_on = Vec::new();
    let mut in_ext = false;

    for line in toml_block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_ext = true;
            continue;
        }
        if in_ext {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key_name = k.trim();
        if key_name == "depends_on" {
            depends_on = parse_toml_string_array(v);
            continue;
        }
        let val = unquote_toml_str(v);
        match key_name {
            "key" => key = val,
            "kind" => kind = val,
            "title" => title = val,
            "status" => status = val,
            "priority" => priority = val,
            "epic" => epic = val,
            _ => {}
        }
    }

    if key.is_empty() || title.is_empty() {
        return None;
    }
    let (redacted_title, _) = LinearSecretMatcher::new().redact(&title);
    Some(PlanItemSummary {
        key,
        kind,
        title: redacted_title,
        status,
        priority,
        epic,
        rel_path: rel_path.to_owned(),
        depends_on,
    })
}

fn load_plan_dir(canon_root: &Path, subdir: &str, default_kind: &str) -> Vec<PlanItemSummary> {
    let dir_path = canon_root.join(subdir);
    let Ok(dir_meta) = fs::symlink_metadata(&dir_path) else {
        return Vec::new();
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Vec::new();
    }
    let Ok(canon_dir) = fs::canonicalize(&dir_path) else {
        return Vec::new();
    };
    if !canon_dir.starts_with(canon_root) {
        return Vec::new();
    }
    let Ok(read_dir) = fs::read_dir(&canon_dir) else {
        return Vec::new();
    };

    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.take(MAX_DIR_SCAN).flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".md") {
            continue;
        }
        candidates.push((name, entry.path()));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    let mut items = Vec::new();
    for (name, path) in candidates {
        if items.len() >= MAX_PLAN_ITEMS {
            break;
        }
        let rel_path = format!("{subdir}/{name}");
        if is_sensitive_path(&rel_path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(canon_file) = fs::canonicalize(&path) else {
            continue;
        };
        if !canon_file.starts_with(canon_root) {
            continue;
        }
        let Ok(file) = open_regular_nofollow(&canon_file) else {
            continue;
        };
        let mut buf = Vec::new();
        if file
            .take(MAX_PREVIEW_BYTES as u64)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        let Some(text) = decode_capped_utf8(&buf, MAX_PREVIEW_BYTES) else {
            continue;
        };
        if let Some(summary) = parse_plan_meta(&rel_path, text, default_kind) {
            items.push(summary);
        }
    }
    items.sort_by(|a, b| a.key.cmp(&b.key));
    items.truncate(MAX_PLAN_ITEMS);
    items
}

/// Loads epics and tasks from confined `plan/epics` and `plan/tasks` directories.
pub fn load_plan_board(root: &Path, egress: EgressTier) -> Result<WorkspacePlanBoard, WebError> {
    let canon_root = fs::canonicalize(root)
        .map_err(|_| WebError::Forbidden("Workspace root is unavailable.".to_owned()))?;
    let plan_dir = canon_root.join("plan");
    let Ok(meta) = fs::symlink_metadata(&plan_dir) else {
        return Ok(WorkspacePlanBoard::default());
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(WorkspacePlanBoard::default());
    }
    let Ok(canon_plan) = fs::canonicalize(&plan_dir) else {
        return Ok(WorkspacePlanBoard::default());
    };
    if !canon_plan.starts_with(&canon_root) {
        return Err(WebError::Forbidden(
            "Workspace plan/ directory escapes confined root.".to_owned(),
        ));
    }
    check_cedar_read("plan", egress)?;
    Ok(WorkspacePlanBoard {
        epics: load_plan_dir(&canon_root, "plan/epics", "epic"),
        tasks: load_plan_dir(&canon_root, "plan/tasks", "task"),
    })
}

/// Classification of one line inside a [`WorkspaceDiffView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DiffLineKind {
    Context,
    Added,
    Removed,
}

/// Single line inside a pure-Rust LCS file diff.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceDiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

/// Bounded pure-Rust LCS diff comparing two confined workspace files.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceDiffView {
    pub path_a: String,
    pub path_b: String,
    pub added: usize,
    pub removed: usize,
    pub truncated: bool,
    pub lines: Vec<WorkspaceDiffLine>,
}

/// Computes a bounded pure-Rust LCS line diff between two confined, Cedar-gated files.
pub fn diff_workspace_files(
    root: &Path,
    path_a: &str,
    path_b: &str,
    egress: EgressTier,
) -> Result<WorkspaceDiffView, WebError> {
    let a = read_workspace_file(root, path_a, egress)?;
    let b = read_workspace_file(root, path_b, egress)?;
    if a.is_binary || b.is_binary {
        return Err(WebError::BadRequest(
            "Cannot diff binary workspace files.".to_owned(),
        ));
    }
    let truncated = a.truncated
        || b.truncated
        || a.lines.len() > MAX_DIFF_LINES
        || b.lines.len() > MAX_DIFF_LINES;
    let lines_a: &[String] = &a.lines[..a.lines.len().min(MAX_DIFF_LINES)];
    let lines_b: &[String] = &b.lines[..b.lines.len().min(MAX_DIFF_LINES)];
    let m = lines_a.len();
    let n = lines_b.len();
    let stride = n + 1;

    let mut dp = vec![0u16; (m + 1).saturating_mul(stride)];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let idx = i * stride + j;
            dp[idx] = if lines_a[i] == lines_b[j] {
                dp[(i + 1) * stride + (j + 1)].saturating_add(1)
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let matcher = LinearSecretMatcher::new();
    let mut out = Vec::with_capacity(m.max(n));
    let (mut i, mut j) = (0usize, 0usize);
    let (mut added, mut removed) = (0usize, 0usize);
    while i < m && j < n {
        if lines_a[i] == lines_b[j] {
            out.push(WorkspaceDiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(i + 1),
                new_line: Some(j + 1),
                text: matcher.redact(&lines_a[i]).0,
            });
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            out.push(WorkspaceDiffLine {
                kind: DiffLineKind::Removed,
                old_line: Some(i + 1),
                new_line: None,
                text: matcher.redact(&lines_a[i]).0,
            });
            removed += 1;
            i += 1;
        } else {
            out.push(WorkspaceDiffLine {
                kind: DiffLineKind::Added,
                old_line: None,
                new_line: Some(j + 1),
                text: matcher.redact(&lines_b[j]).0,
            });
            added += 1;
            j += 1;
        }
    }
    while i < m {
        out.push(WorkspaceDiffLine {
            kind: DiffLineKind::Removed,
            old_line: Some(i + 1),
            new_line: None,
            text: matcher.redact(&lines_a[i]).0,
        });
        removed += 1;
        i += 1;
    }
    while j < n {
        out.push(WorkspaceDiffLine {
            kind: DiffLineKind::Added,
            old_line: None,
            new_line: Some(j + 1),
            text: matcher.redact(&lines_b[j]).0,
        });
        added += 1;
        j += 1;
    }

    Ok(WorkspaceDiffView {
        path_a: a.rel_path,
        path_b: b.rel_path,
        added,
        removed,
        truncated,
        lines: out,
    })
}

/// Maximum raster media blob size served by `GET /api/v1/media/blob` (`10 MiB`).
pub const MAX_MEDIA_BLOB_BYTES: usize = 10 * 1024 * 1024;

/// Verified confined raster media blob returned by `read_workspace_media_blob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceMediaBlob {
    pub rel_path: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// Reads a confined raster PNG, JPEG, or WebP blob up to `10 MiB` after Cedar and magic-byte checks.
pub fn read_workspace_media_blob(
    root: &Path,
    rel: &str,
    egress: EgressTier,
) -> Result<WorkspaceMediaBlob, WebError> {
    if rel.is_empty() || rel.len() > 1024 || rel.chars().any(srx_proto::is_invisible_or_control) {
        return Err(WebError::Forbidden("Invalid media path.".to_owned()));
    }
    let trimmed = rel.trim().trim_matches('/');
    if is_sensitive_path(trimmed) {
        return Err(WebError::Forbidden(
            "Access to sensitive workspace path is denied.".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let expected_type = if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else {
        return Err(WebError::Forbidden(
            "Unsupported media type; only raster PNG, JPEG, and WebP are permitted.".to_owned(),
        ));
    };

    let target = resolve_confined_workspace_path(root, trimmed)?;
    check_cedar_read(trimmed, egress)?;
    let file = open_regular_nofollow(&target)
        .map_err(|_| WebError::Forbidden("Requested media file is unavailable.".to_owned()))?;
    let open_meta = file
        .metadata()
        .map_err(|_| WebError::Forbidden("Requested media file is unavailable.".to_owned()))?;
    if !open_meta.file_type().is_file() {
        return Err(WebError::Forbidden(
            "Requested media file is unavailable.".to_owned(),
        ));
    }
    if open_meta.len() > MAX_MEDIA_BLOB_BYTES as u64 {
        return Err(WebError::BadRequest(
            "Media blob exceeds 10 MiB cap.".to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    let read_limit = (MAX_MEDIA_BLOB_BYTES as u64).saturating_add(1);
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|e| WebError::BadRequest(format!("Failed reading media blob: {e}")))?;
    if bytes.len() > MAX_MEDIA_BLOB_BYTES {
        return Err(WebError::BadRequest(
            "Media blob exceeds 10 MiB cap.".to_owned(),
        ));
    }

    let magic_ok = match expected_type {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "image/webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    };
    if !magic_ok {
        return Err(WebError::Forbidden(
            "Media content does not match allowed raster format.".to_owned(),
        ));
    }

    Ok(WorkspaceMediaBlob {
        rel_path: trimmed.to_owned(),
        content_type: expected_type,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::{load_plan_board, search_workspace_files};
    use srx_proto::EgressTier;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn search_skips_sensitive_and_git_paths() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-ws-search-{nanos}"));
        let _ = fs::create_dir_all(root.join("src"));
        let _ = fs::create_dir_all(root.join(".git"));
        let _ = fs::write(root.join("src/main.rs"), "pub fn needle_token() {}\n");
        let _ = fs::write(root.join(".env"), "NEEDLE_TOKEN=secret\n");
        let _ = fs::write(root.join(".git/config"), "needle_token = hidden\n");

        let hits = search_workspace_files(&root, "NEEDLE_TOKEN", EgressTier::AirgapLocal)
            .unwrap_or_else(|e| panic!("search failed: {e}"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rel_path, "src/main.rs");
        assert_eq!(hits[0].line_number, 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_board_parses_epics_and_tasks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-ws-plan-{nanos}"));
        let _ = fs::create_dir_all(root.join("plan/epics"));
        let _ = fs::create_dir_all(root.join("plan/tasks"));
        let epic_md = "<!-- srx:plan:meta -->\n```toml\nkey = \"e-demo\"\nkind = \"epic\"\ntitle = \"Demo Epic\"\nstatus = \"todo\"\npriority = \"p0\"\n```\n# Demo\n";
        let task_md = "<!-- srx:plan:meta -->\n```toml\nkey = \"t-demo\"\nkind = \"task\"\ntitle = \"Demo Task\"\nstatus = \"done\"\npriority = \"p1\"\nepic = \"e-demo\"\n[ext]\ntitle = \"ignored\"\n```\n# Demo\n";
        let _ = fs::write(root.join("plan/epics/e-demo.md"), epic_md);
        let _ = fs::write(root.join("plan/tasks/t-demo.md"), task_md);

        let board = load_plan_board(&root, EgressTier::AirgapLocal)
            .unwrap_or_else(|e| panic!("load_plan_board failed: {e}"));
        assert_eq!(board.epics.len(), 1);
        assert_eq!(board.epics[0].key, "e-demo");
        assert_eq!(board.tasks.len(), 1);
        assert_eq!(board.tasks[0].title, "Demo Task");
        assert_eq!(board.tasks[0].status, "done");
        assert_eq!(board.tasks[0].epic, "e-demo");
        let _ = fs::remove_dir_all(&root);
    }

    fn padded_with_split_char(head: &str) -> Vec<u8> {
        let mut body = head.as_bytes().to_vec();
        body.resize(super::MAX_PREVIEW_BYTES - 1, b'a');
        body.extend_from_slice("é tail\n".as_bytes());
        body
    }

    #[test]
    fn search_keeps_file_when_cap_splits_multibyte_char() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-ws-utf8cap-{nanos}"));
        let _ = fs::create_dir_all(&root);
        let _ = fs::write(root.join("big.txt"), padded_with_split_char("needle\n"));
        let mut bad = padded_with_split_char("needle\n");
        bad[10] = 0xFF;
        let _ = fs::write(root.join("bad.txt"), bad);

        let hits = search_workspace_files(&root, "needle", EgressTier::AirgapLocal)
            .unwrap_or_else(|e| panic!("search failed: {e}"));
        assert_eq!(hits.len(), 1, "hits: {hits:?}");
        assert_eq!(hits[0].rel_path, "big.txt");
        assert_eq!(hits[0].line_number, 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_board_keeps_item_when_cap_splits_multibyte_char() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-ws-plan-utf8cap-{nanos}"));
        let _ = fs::create_dir_all(root.join("plan/epics"));
        let epic_md =
            "<!-- srx:plan:meta -->\n```toml\nkey = \"e-big\"\ntitle = \"Big Epic\"\n```\n";
        let _ = fs::write(
            root.join("plan/epics/e-big.md"),
            padded_with_split_char(epic_md),
        );

        let board = load_plan_board(&root, EgressTier::AirgapLocal)
            .unwrap_or_else(|e| panic!("load_plan_board failed: {e}"));
        assert_eq!(board.epics.len(), 1, "epics: {:?}", board.epics);
        assert_eq!(board.epics[0].key, "e-big");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scoped_search_limits_to_dir_and_rejects_traversal() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-ws-scoped-{nanos}"));
        let _ = fs::create_dir_all(root.join("src"));
        let _ = fs::create_dir_all(root.join("docs"));
        let _ = fs::create_dir_all(root.join(".git"));
        let _ = fs::write(root.join("src/mod.rs"), "pub fn scoped_needle() {}\n");
        let _ = fs::write(root.join("docs/note.md"), "scoped_needle in docs\n");
        let _ = fs::write(root.join(".git/config"), "scoped_needle in git\n");

        let hits = super::search_workspace_files_scoped(
            &root,
            "src",
            "scoped_needle",
            EgressTier::AirgapLocal,
        )
        .unwrap_or_else(|e| panic!("scoped search failed: {e}"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rel_path, "src/mod.rs");

        assert!(
            super::search_workspace_files_scoped(
                &root,
                "../",
                "scoped_needle",
                EgressTier::AirgapLocal
            )
            .is_err()
        );
        assert!(
            super::search_workspace_files_scoped(
                &root,
                ".git",
                "scoped_needle",
                EgressTier::AirgapLocal
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_workspace_files_produces_context_added_and_removed() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-ws-diff-{nanos}"));
        let _ = fs::create_dir_all(&root);
        let _ = fs::write(root.join("a.txt"), "alpha\nbeta\ngamma\n");
        let _ = fs::write(root.join("b.txt"), "alpha\nbeta-2\ngamma\ndelta\n");
        let _ = fs::write(root.join(".env"), "SECRET=1\n");

        let diff = super::diff_workspace_files(&root, "a.txt", "b.txt", EgressTier::AirgapLocal)
            .unwrap_or_else(|e| panic!("diff failed: {e}"));
        assert_eq!(diff.removed, 1);
        assert_eq!(diff.added, 2);
        assert!(!diff.truncated);
        assert!(
            diff.lines
                .iter()
                .any(|l| matches!(l.kind, super::DiffLineKind::Context) && l.text == "alpha")
        );
        assert!(
            diff.lines
                .iter()
                .any(|l| matches!(l.kind, super::DiffLineKind::Removed) && l.text == "beta")
        );
        assert!(
            diff.lines
                .iter()
                .any(|l| matches!(l.kind, super::DiffLineKind::Added) && l.text == "delta")
        );
        assert!(
            super::diff_workspace_files(&root, ".env", "a.txt", EgressTier::AirgapLocal).is_err()
        );
        assert!(
            super::diff_workspace_files(&root, "../x", "a.txt", EgressTier::AirgapLocal).is_err()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn media_blob_blocks_sensitive_paths_and_controls() {
        let root = std::env::temp_dir().join(format!("srx-ws-media-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::create_dir_all(root.join("assets"));
        let _ = fs::create_dir_all(root.join(".srx"));
        let _ = fs::create_dir_all(root.join(".git"));
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR";
        let _ = fs::write(root.join("assets/ok.png"), png);
        let _ = fs::write(root.join(".srx/secret.png"), png);
        let _ = fs::write(root.join(".git/logo.png"), png);

        assert!(
            super::read_workspace_media_blob(&root, "assets/ok.png", EgressTier::AirgapLocal)
                .is_ok()
        );
        for bad in [
            ".srx/secret.png",
            ".git/logo.png",
            "assets/ok.png\n",
            "assets/ok\u{202E}.png",
        ] {
            assert!(
                super::read_workspace_media_blob(&root, bad, EgressTier::AirgapLocal).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adr0034_web_workspace_guards_reject_fillers_and_tag_chars() {
        let root = std::env::temp_dir();
        assert!(super::resolve_confined_workspace_path(&root, "src/\u{3164}lib.rs").is_err());
        assert!(super::resolve_confined_workspace_path(&root, "src/\u{E0001}lib.rs").is_err());
    }
}
