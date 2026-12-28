//! Pure in-memory Git-native `plan/` parser, graph validator, Mermaid emitter, and patcher.

use crate::KernelError;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    ContentDigest, PlanDiagnostic, PlanEdge, PlanItemId, PlanItemSummary, PlanKind, PlanOp,
    PlanPriority, PlanProposalBatch, PlanProposalConflict, PlanProposalEntry, PlanScalarField,
    PlanStatus, Sha256Digest,
};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const MAX_META_SLICE_BYTES: usize = 8 * 1024;
pub const MAX_PLAN_DOC_BYTES: usize = 256 * 1024;
pub const MAX_MERMAID_NODES: usize = 40;
pub const MAX_MERMAID_BYTES: usize = 32 * 1024;
pub const MAX_TITLE_BYTES: usize = 256;
pub const MAX_LABELS: usize = 16;
pub const MAX_LABEL_BYTES: usize = 48;
pub const MAX_DEPENDS_ON: usize = 64;
pub const MAX_EXT_DEPTH: usize = 4;
pub const MAX_EXT_KEYS: usize = 32;
pub const MAX_EXT_BYTES: usize = 2 * 1024;
pub const PLAN_BINARY_MAX_SCHEMA: u16 = 1;

const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Pure in-memory Git-native project management engine (zero `PathBuf`, HTTP, or YAML).
pub trait PlanEngine: Send + Sync {
    /// Parses the top `<!-- srx:plan:meta -->` fenced `toml` block capped at `8 KiB`.
    fn parse_meta_slice(
        &self,
        expected_key: &str,
        bytes: &[u8],
    ) -> Result<PlanItemSummary, KernelError>;

    /// Runs Tarjan SCC cycle detection, flags cyclic edges, and keeps all valid nodes.
    fn validate_graph(&self, items: &[PlanItemSummary], edges: &[PlanEdge]) -> Vec<PlanDiagnostic>;

    /// Emits deterministic guarded `<!-- srx:plan:start:* -->` blocks (`<= 40` nodes, `<= 32 KiB`).
    fn render_readme_blocks(
        &self,
        items: &[PlanItemSummary],
        edges: &[PlanEdge],
    ) -> Result<String, KernelError>;

    /// Applies one `PlanOp` after `expected_blake3` match and preserves `[ext]`, body bytes, and line endings.
    /// Dependency ops (`AddDep`, `RemoveDep`) go through [`apply_dep_op_with_keys`], which resolves the blocker id to its plan key.
    fn apply_plan_op(
        &self,
        raw_doc: &[u8],
        expected_blake3: ContentDigest,
        op: &PlanOp,
    ) -> Result<Vec<u8>, KernelError>;
}

/// Default pure-Rust implementation of [`PlanEngine`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPlanEngine;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlPlanMeta {
    schema_version: u16,
    id: String,
    key: String,
    kind: String,
    title: String,
    status: String,
    priority: String,
    #[serde(default)]
    epic: Option<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    ext: BTreeMap<String, toml::Value>,
}

/// Validates a `plan/` item key slug and rejects Windows reserved device names.
pub fn is_valid_plan_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() < 2 || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return false;
    }
    !WINDOWS_RESERVED.contains(&key)
}

fn find_meta_block(raw: &[u8]) -> Result<(usize, usize, bool), KernelError> {
    if raw.is_empty() {
        return Err(KernelError::PlanInvalid("empty plan document".into()));
    }
    let slice = &raw[..raw.len().min(MAX_META_SLICE_BYTES)];
    let mut pos = if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };

    let (line1, after1) = next_raw_line(slice, pos)
        .ok_or_else(|| KernelError::PlanInvalid("missing meta marker line".into()))?;
    if trim_cr(line1) != b"<!-- srx:plan:meta -->" {
        return Err(KernelError::PlanInvalid(
            "line 1 must be <!-- srx:plan:meta -->".into(),
        ));
    }

    let (line2, after2) = next_raw_line(slice, after1)
        .ok_or_else(|| KernelError::PlanInvalid("missing opening toml fence".into()))?;
    let is_crlf = line2.ends_with(b"\r");
    if trim_cr(line2) != b"```toml" {
        return Err(KernelError::PlanInvalid("line 2 must be ```toml".into()));
    }

    pos = after2;
    let toml_start = pos;
    while let Some((line, next_pos)) = next_raw_line(slice, pos) {
        if trim_cr(line) == b"```" {
            return Ok((toml_start, pos, is_crlf));
        }
        pos = next_pos;
    }

    Err(KernelError::PlanInvalid(
        "unclosed or oversized (> 8 KiB) metadata block".into(),
    ))
}

fn next_raw_line(buf: &[u8], start: usize) -> Option<(&[u8], usize)> {
    if start >= buf.len() {
        return None;
    }
    if let Some(rel) = buf[start..].iter().position(|&b| b == b'\n') {
        Some((&buf[start..start + rel], start + rel + 1))
    } else {
        Some((&buf[start..], buf.len()))
    }
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn check_ext_limits(ext: &BTreeMap<String, toml::Value>) -> Result<(), KernelError> {
    let serialized = toml::to_string(ext)
        .map_err(|e| KernelError::PlanInvalid(format!("ext serialization failed: {e}")))?;
    if serialized.len() > MAX_EXT_BYTES {
        return Err(KernelError::PlanInvalid("ext exceeds 2 KiB cap".into()));
    }
    let mut key_count = 0usize;
    for (k, v) in ext {
        key_count += 1;
        if key_count > MAX_EXT_KEYS {
            return Err(KernelError::PlanInvalid("ext exceeds 32 keys cap".into()));
        }
        if k == "external_ref" {
            validate_external_ref(v)?;
            continue;
        }
        validate_ext_key_and_value(k, v, 1, &mut key_count)?;
    }
    Ok(())
}

const MAX_EXTERNAL_REF_FIELD_BYTES: usize = 128;
const MAX_EXTERNAL_REF_URL_BYTES: usize = 512;

const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn validate_external_ref(v: &toml::Value) -> Result<(), KernelError> {
    let table = v
        .as_table()
        .ok_or_else(|| KernelError::PlanInvalid("external_ref must be a table".into()))?;
    for (k, val) in table {
        match k.as_str() {
            "provider" | "id" => {
                let s = val.as_str().ok_or_else(|| {
                    KernelError::PlanInvalid("external_ref provider/id must be string".into())
                })?;
                if s.trim().is_empty()
                    || s.len() > MAX_EXTERNAL_REF_FIELD_BYTES
                    || s.chars().any(|c| c.is_control() || is_bidi_override(c))
                {
                    return Err(KernelError::PlanInvalid(format!(
                        "external_ref.{k} must be 1..={MAX_EXTERNAL_REF_FIELD_BYTES} non-control bytes"
                    )));
                }
            }
            "url" => {
                let url = val.as_str().ok_or_else(|| {
                    KernelError::PlanInvalid("external_ref.url must be string".into())
                })?;
                if !url.starts_with("https://")
                    || url.len() > MAX_EXTERNAL_REF_URL_BYTES
                    || !url.is_ascii()
                    || url.bytes().any(|b| b <= 0x20 || b == 0x7F)
                    || url.chars().any(is_bidi_override)
                {
                    return Err(KernelError::PlanInvalid(
                        "external_ref.url must be a clean https:// URL <= 512 bytes".into(),
                    ));
                }
                let rest = url.strip_prefix("https://").unwrap_or("");
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                if authority.is_empty() || authority.contains('@') {
                    return Err(KernelError::PlanInvalid(
                        "external_ref.url authority must be non-empty and free of credentials"
                            .into(),
                    ));
                }
            }
            other => {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "unknown external_ref key `{other}`"
                )));
            }
        }
    }
    Ok(())
}

fn is_forbidden_meta_key(lower: &str) -> bool {
    matches!(
        lower,
        "autonomy"
            | "sandbox"
            | "egress"
            | "tier3_override"
            | "command"
            | "cmd"
            | "hook"
            | "hooks"
            | "url"
            | "endpoint"
            | "base_url"
            | "token"
            | "secret"
            | "password"
            | "env"
    )
}

fn validate_ext_key_and_value(
    key: &str,
    val: &toml::Value,
    depth: usize,
    key_count: &mut usize,
) -> Result<(), KernelError> {
    if depth > MAX_EXT_DEPTH {
        return Err(KernelError::PlanInvalid("ext exceeds max depth 4".into()));
    }
    let lower = key.to_ascii_lowercase();
    if is_forbidden_meta_key(&lower) {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "forbidden metadata key `{key}`"
        )));
    }
    match val {
        toml::Value::Table(map) => {
            for (ck, cv) in map {
                *key_count += 1;
                if *key_count > MAX_EXT_KEYS {
                    return Err(KernelError::PlanInvalid("ext exceeds 32 keys cap".into()));
                }
                validate_ext_key_and_value(ck, cv, depth + 1, key_count)?;
            }
        }
        toml::Value::Array(items) => {
            if depth + 1 > MAX_EXT_DEPTH && items.iter().any(|i| i.is_table() || i.is_array()) {
                return Err(KernelError::PlanInvalid(
                    "ext array exceeds max depth 4".into(),
                ));
            }
            for item in items {
                match item {
                    toml::Value::Table(map) => {
                        for (ck, cv) in map {
                            *key_count += 1;
                            if *key_count > MAX_EXT_KEYS {
                                return Err(KernelError::PlanInvalid(
                                    "ext exceeds 32 keys cap".into(),
                                ));
                            }
                            validate_ext_key_and_value(ck, cv, depth + 1, key_count)?;
                        }
                    }
                    toml::Value::Array(_) => {
                        validate_ext_key_and_value(key, item, depth + 1, key_count)?;
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn sha256_bytes(bytes: &[u8]) -> Sha256Digest {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    Sha256Digest(out)
}

/// Parses a canonical `plan/` kind slug (`epic`, `task`, `bug`, `chore`).
pub fn parse_plan_kind_str(s: &str) -> Result<PlanKind, KernelError> {
    parse_kind(s)
}

/// Parses a canonical `plan/` status slug (`backlog`..`cancelled`).
pub fn parse_plan_status_str(s: &str) -> Result<PlanStatus, KernelError> {
    parse_status(s)
}

/// Parses a canonical `plan/` priority slug (`p0`..`p3`).
pub fn parse_plan_priority_str(s: &str) -> Result<PlanPriority, KernelError> {
    parse_priority(s)
}

/// Formats a [`PlanKind`] as its canonical TOML slug.
pub const fn plan_kind_str(kind: PlanKind) -> &'static str {
    match kind {
        PlanKind::Epic => "epic",
        PlanKind::Task => "task",
        PlanKind::Bug => "bug",
        PlanKind::Chore => "chore",
    }
}

/// Formats a [`PlanStatus`] as its canonical TOML slug.
pub const fn plan_status_str(status: PlanStatus) -> &'static str {
    match status {
        PlanStatus::Backlog => "backlog",
        PlanStatus::Todo => "todo",
        PlanStatus::InProgress => "in_progress",
        PlanStatus::InReview => "in_review",
        PlanStatus::Blocked => "blocked",
        PlanStatus::Done => "done",
        PlanStatus::Cancelled => "cancelled",
    }
}

/// Formats a [`PlanPriority`] as its canonical TOML slug.
pub const fn plan_priority_str(priority: PlanPriority) -> &'static str {
    match priority {
        PlanPriority::P0 => "p0",
        PlanPriority::P1 => "p1",
        PlanPriority::P2 => "p2",
        PlanPriority::P3 => "p3",
    }
}

/// Adds or removes a human-readable `blocker_key` in `depends_on`, preserving body and line endings.
pub fn apply_key_dep_edit(
    raw_doc: &[u8],
    expected_blake3: Option<ContentDigest>,
    blocker_key: &str,
    add: bool,
) -> Result<Vec<u8>, KernelError> {
    if !is_valid_plan_key(blocker_key) {
        return Err(KernelError::PlanInvalid(format!(
            "invalid blocker key `{blocker_key}`"
        )));
    }
    if let Some(expected) = expected_blake3 {
        let actual = ContentDigest::compute(raw_doc);
        if actual != expected {
            return Err(KernelError::PlanInvalid(
                "stale expected_blake3 digest".into(),
            ));
        }
    }
    let (start, end, is_crlf) = find_meta_block(raw_doc)?;
    let toml_text = std::str::from_utf8(&raw_doc[start..end])
        .map_err(|e| KernelError::PlanInvalid(format!("non-utf8 metadata: {e}")))?;
    let mut doc: toml_edit::DocumentMut = toml_text
        .parse()
        .map_err(|e| KernelError::PlanInvalid(format!("toml_edit parse failed: {e}")))?;

    if add {
        let mut arr = doc
            .get("depends_on")
            .and_then(toml_edit::Item::as_array)
            .cloned()
            .unwrap_or_default();
        if !arr.iter().any(|v| v.as_str() == Some(blocker_key)) {
            if arr.len() >= MAX_DEPENDS_ON {
                return Err(KernelError::PlanInvalid(
                    "depends_on exceeds 64 entries cap".into(),
                ));
            }
            arr.push(blocker_key);
        }
        doc["depends_on"] = toml_edit::value(arr);
    } else if let Some(arr) = doc
        .get_mut("depends_on")
        .and_then(toml_edit::Item::as_array_mut)
    {
        arr.retain(|v| v.as_str() != Some(blocker_key));
    }

    let mut patched = doc.to_string();
    if is_crlf {
        patched = patched.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    let mut out = Vec::with_capacity(start + patched.len() + (raw_doc.len() - end));
    out.extend_from_slice(&raw_doc[..start]);
    out.extend_from_slice(patched.as_bytes());
    out.extend_from_slice(&raw_doc[end..]);
    Ok(out)
}

/// Failure of [`apply_dep_op_with_keys`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PlanDepError {
    /// The blocker id has no plan key in the supplied map (`PLAN_UNRESOLVED_EDGE`).
    #[error("blocker `{}` has no plan key", plan_item_uuid(.0))]
    UnresolvedBlocker(PlanItemId),
    /// The op is not a dependency edit, the digest is stale, or the key edit failed.
    #[error(transparent)]
    Kernel(#[from] KernelError),
}

fn plan_item_uuid(id: &PlanItemId) -> Uuid {
    Uuid::from_bytes(id.0)
}

/// Applies one `AddDep` or `RemoveDep` [`PlanOp`] through the blocker plan key.
///
/// `depends_on` holds plan keys, so the blocker [`PlanItemId`] resolves through
/// `id_to_key` before the edit. The edit delegates to [`apply_key_dep_edit`], which
/// checks `expected_blake3`, the key shape, and [`MAX_DEPENDS_ON`].
pub fn apply_dep_op_with_keys(
    raw_doc: &[u8],
    expected_blake3: ContentDigest,
    op: &PlanOp,
    id_to_key: &BTreeMap<PlanItemId, String>,
) -> Result<Vec<u8>, PlanDepError> {
    let (blocker, add) = match op {
        PlanOp::AddDep { blocker, .. } => (blocker, true),
        PlanOp::RemoveDep { blocker, .. } => (blocker, false),
        _ => {
            return Err(KernelError::PlanInvalid(
                "apply_dep_op_with_keys accepts only AddDep and RemoveDep".into(),
            )
            .into());
        }
    };
    let Some(blocker_key) = id_to_key.get(blocker) else {
        return Err(PlanDepError::UnresolvedBlocker(*blocker));
    };
    Ok(apply_key_dep_edit(
        raw_doc,
        Some(expected_blake3),
        blocker_key,
        add,
    )?)
}

fn parse_kind(s: &str) -> Result<PlanKind, KernelError> {
    match s {
        "epic" => Ok(PlanKind::Epic),
        "task" => Ok(PlanKind::Task),
        "bug" => Ok(PlanKind::Bug),
        "chore" => Ok(PlanKind::Chore),
        other => Err(KernelError::PlanInvalid(format!("unknown kind `{other}`"))),
    }
}

fn parse_status(s: &str) -> Result<PlanStatus, KernelError> {
    match s {
        "backlog" => Ok(PlanStatus::Backlog),
        "todo" => Ok(PlanStatus::Todo),
        "in_progress" => Ok(PlanStatus::InProgress),
        "in_review" => Ok(PlanStatus::InReview),
        "blocked" => Ok(PlanStatus::Blocked),
        "done" => Ok(PlanStatus::Done),
        "cancelled" => Ok(PlanStatus::Cancelled),
        other => Err(KernelError::PlanInvalid(format!(
            "unknown status `{other}`"
        ))),
    }
}

fn parse_priority(s: &str) -> Result<PlanPriority, KernelError> {
    match s {
        "p0" => Ok(PlanPriority::P0),
        "p1" => Ok(PlanPriority::P1),
        "p2" => Ok(PlanPriority::P2),
        "p3" => Ok(PlanPriority::P3),
        other => Err(KernelError::PlanInvalid(format!(
            "unknown priority `{other}`"
        ))),
    }
}

fn status_tag(s: PlanStatus) -> &'static str {
    match s {
        PlanStatus::Backlog => "[BKLG]",
        PlanStatus::Todo => "[TODO]",
        PlanStatus::InProgress => "[WIP]",
        PlanStatus::InReview => "[REV]",
        PlanStatus::Blocked => "[BLK]",
        PlanStatus::Done => "[DONE]",
        PlanStatus::Cancelled => "[CANC]",
    }
}

fn sanitize_mermaid_label(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut in_ansi = false;
    for ch in raw.chars() {
        if ch == '\x1b' {
            in_ansi = true;
            continue;
        }
        if in_ansi {
            if ch.is_ascii_alphabetic() {
                in_ansi = false;
            }
            continue;
        }
        if matches!(
            ch,
            '"' | '`' | '<' | '>' | '#' | '&' | '\r' | '\n' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        ) || ch.is_control()
        {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    cleaned.trim().chars().take(64).collect()
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('`', "\\`")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace(['\r', '\n'], " ")
}

fn mermaid_node_id(key: &str) -> String {
    format!("n_{}", key.replace('-', "_"))
}

fn tarjan_nontrivial_sccs(
    nodes: &BTreeSet<PlanItemId>,
    edges: &[PlanEdge],
) -> BTreeSet<PlanItemId> {
    let mut adj: BTreeMap<PlanItemId, Vec<PlanItemId>> = BTreeMap::new();
    let mut cyclic = BTreeSet::new();
    for e in edges {
        if e.from == e.to {
            cyclic.insert(e.from);
        }
        adj.entry(e.from).or_default().push(e.to);
    }

    struct Tarjan<'a> {
        adj: &'a BTreeMap<PlanItemId, Vec<PlanItemId>>,
        index: usize,
        indices: BTreeMap<PlanItemId, usize>,
        lowlinks: BTreeMap<PlanItemId, usize>,
        on_stack: BTreeSet<PlanItemId>,
        stack: Vec<PlanItemId>,
        cyclic: &'a mut BTreeSet<PlanItemId>,
    }

    impl Tarjan<'_> {
        fn strongconnect(&mut self, v: PlanItemId) {
            self.indices.insert(v, self.index);
            self.lowlinks.insert(v, self.index);
            self.index += 1;
            self.stack.push(v);
            self.on_stack.insert(v);

            if let Some(neighbors) = self.adj.get(&v) {
                for &w in neighbors {
                    if !self.indices.contains_key(&w) {
                        self.strongconnect(w);
                        let lw = self.lowlinks.get(&w).copied().unwrap_or(0);
                        if let Some(lv) = self.lowlinks.get_mut(&v) {
                            *lv = (*lv).min(lw);
                        }
                    } else if self.on_stack.contains(&w) {
                        let iw = self.indices.get(&w).copied().unwrap_or(0);
                        if let Some(lv) = self.lowlinks.get_mut(&v) {
                            *lv = (*lv).min(iw);
                        }
                    }
                }
            }

            if self.lowlinks.get(&v) == self.indices.get(&v) {
                let mut scc = Vec::new();
                while let Some(w) = self.stack.pop() {
                    self.on_stack.remove(&w);
                    scc.push(w);
                    if w == v {
                        break;
                    }
                }
                if scc.len() >= 2 {
                    for id in scc {
                        self.cyclic.insert(id);
                    }
                }
            }
        }
    }

    let mut state = Tarjan {
        adj: &adj,
        index: 0,
        indices: BTreeMap::new(),
        lowlinks: BTreeMap::new(),
        on_stack: BTreeSet::new(),
        stack: Vec::new(),
        cyclic: &mut cyclic,
    };
    for &node in nodes {
        if !state.indices.contains_key(&node) {
            state.strongconnect(node);
        }
    }
    cyclic
}

const CANONICAL_PLAN_BLOCKS: &[&str] = &["summary", "dag", "kanban", "epics"];

/// Derives deterministic, deduplicated `PlanEdge`s (`from = blocker`, `to = dependent`).
/// Skips unresolved keys (so `validate_graph` emits `PLAN_UNRESOLVED_EDGE`) and avoids
/// false self-loops caused only by duplicate UUIDs across distinct keys.
pub fn build_plan_edges(items: &[PlanItemSummary]) -> Vec<PlanEdge> {
    let mut by_key: BTreeMap<&str, Vec<PlanItemId>> = BTreeMap::new();
    for item in items {
        let entry = by_key.entry(item.key.as_str()).or_default();
        if !entry.contains(&item.id) {
            entry.push(item.id);
        }
    }
    for ids in by_key.values_mut() {
        ids.sort();
    }

    let mut edges: BTreeSet<(PlanItemId, PlanItemId)> = BTreeSet::new();
    for item in items {
        for dep_key in &item.depends_on {
            let Some(dep_ids) = by_key.get(dep_key.as_str()) else {
                continue;
            };
            for &dep_id in dep_ids {
                if dep_key != &item.key && dep_id == item.id {
                    continue;
                }
                edges.insert((dep_id, item.id));
            }
        }
    }

    edges
        .into_iter()
        .map(|(from, to)| PlanEdge {
            from,
            to,
            cycle_conflict: false,
        })
        .collect()
}

fn render_readme_block_map(
    items: &[PlanItemSummary],
    edges: &[PlanEdge],
) -> BTreeMap<&'static str, String> {
    let sorted_items: BTreeMap<&str, &PlanItemSummary> =
        items.iter().map(|i| (i.key.as_str(), i)).collect();
    let id_to_key: BTreeMap<PlanItemId, &str> =
        items.iter().map(|i| (i.id, i.key.as_str())).collect();

    let mut blocks = BTreeMap::new();
    blocks.insert("summary", format!("Total items: {}\n", sorted_items.len()));

    const MERMAID_FOOTER_RESERVE: usize = 96;
    let mut dag = String::from("```mermaid\nflowchart TD\n");
    let mut included = BTreeSet::new();
    let mut truncated = false;
    for (key, item) in &sorted_items {
        if included.len() >= MAX_MERMAID_NODES {
            truncated = true;
            break;
        }
        let nid = mermaid_node_id(key);
        let label = sanitize_mermaid_label(&item.title);
        let line = format!("    {nid}[\"{} {label}\"]\n", status_tag(item.git_status));
        if dag.len() + line.len() + MERMAID_FOOTER_RESERVE > MAX_MERMAID_BYTES {
            truncated = true;
            break;
        }
        dag.push_str(&line);
        included.insert(item.id);
    }

    let mut sorted_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
    for edge in edges {
        if included.contains(&edge.from)
            && included.contains(&edge.to)
            && let (Some(&fk), Some(&tk)) = (id_to_key.get(&edge.from), id_to_key.get(&edge.to))
        {
            sorted_edges.insert((fk, tk));
        }
    }
    for (fk, tk) in sorted_edges {
        let line = format!("    {} --> {}\n", mermaid_node_id(fk), mermaid_node_id(tk));
        if dag.len() + line.len() + MERMAID_FOOTER_RESERVE > MAX_MERMAID_BYTES {
            truncated = true;
            break;
        }
        dag.push_str(&line);
    }
    dag.push_str("```\n");
    if truncated {
        dag.push_str("Diagram truncated at 40 nodes or 32 KiB.\n");
    }
    blocks.insert("dag", dag);

    let mut kanban = String::from("| Key | Status | Title |\n| :--- | :--- | :--- |\n");
    for (key, item) in &sorted_items {
        kanban.push_str(&format!(
            "| `{key}` | `{}` | {} |\n",
            status_tag(item.git_status),
            escape_md_cell(&item.title)
        ));
    }
    blocks.insert("kanban", kanban);

    let mut epics: BTreeMap<&str, usize> = BTreeMap::new();
    for item in sorted_items.values() {
        if let Some(ep) = item.epic.as_deref() {
            *epics.entry(ep).or_insert(0) += 1;
        }
    }
    let mut epics_body = String::new();
    for (ep, count) in epics {
        epics_body.push_str(&format!("- `{}`: {count} item(s)\n", escape_md_cell(ep)));
    }
    blocks.insert("epics", epics_body);

    blocks
}

fn parse_fence_open(line: &str) -> Option<(u8, usize)> {
    if line.starts_with('\t') {
        return None;
    }
    let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if lead_spaces > 3 {
        return None;
    }
    let rest = &line.as_bytes()[lead_spaces..];
    let ch = *rest.first()?;
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let count = rest.iter().take_while(|&&b| b == ch).count();
    if count < 3 {
        return None;
    }
    // CommonMark forbids backticks in info strings for backtick fences.
    if ch == b'`' && rest[count..].contains(&b'`') {
        return None;
    }
    Some((ch, count))
}

fn is_fence_close(line: &str, ch: u8, open_len: usize) -> bool {
    if line.starts_with('\t') {
        return false;
    }
    let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if lead_spaces > 3 {
        return false;
    }
    let rest = &line.as_bytes()[lead_spaces..];
    let count = rest.iter().take_while(|&&b| b == ch).count();
    if count < open_len {
        return false;
    }
    rest[count..].iter().all(|&b| b == b' ' || b == b'\t')
}

fn parse_plan_marker<'a>(line: &'a str, kind: &str) -> Option<&'a str> {
    if line.starts_with('\t') {
        return None;
    }
    let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if lead_spaces > 3 {
        return None;
    }
    let trimmed = line.trim();
    let prefix = if kind == "start" {
        "<!-- srx:plan:start:"
    } else {
        "<!-- srx:plan:end:"
    };
    let rest = trimmed.strip_prefix(prefix)?;
    let id = rest.strip_suffix(" -->")?;
    if id.is_empty() || id.contains(char::is_whitespace) {
        return None;
    }
    Some(id)
}

/// Updates guarded `<!-- srx:plan:start:* -->` blocks in `plan/README.md`.
/// Keeps user prose, line endings, and fenced code examples unchanged.
pub fn sync_readme_guarded_blocks(
    existing: Option<&str>,
    items: &[PlanItemSummary],
    edges: &[PlanEdge],
) -> Result<String, KernelError> {
    let blocks = render_readme_block_map(items, edges);
    let Some(text) = existing else {
        let mut out = String::from("# Sharbh Plan\n\n");
        out.push_str(&default_readme_from_blocks(&blocks));
        if out.len() > MAX_PLAN_DOC_BYTES {
            return Err(KernelError::PlanInvalid(
                "plan/README.md exceeds 256 KiB cap".into(),
            ));
        }
        return Ok(out);
    };
    if text.len() > MAX_PLAN_DOC_BYTES {
        return Err(KernelError::PlanInvalid(
            "plan/README.md exceeds 256 KiB cap".into(),
        ));
    }

    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_nl = text.ends_with('\n');
    let mut fence: Option<(u8, usize)> = None;
    let mut open_block: Option<&'static str> = None;
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    let mut out_lines: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if open_block.is_none() {
            if let Some((fch, flen)) = fence {
                out_lines.push(line.to_owned());
                if is_fence_close(line, fch, flen) {
                    fence = None;
                }
                continue;
            }
            if let Some(open) = parse_fence_open(line) {
                fence = Some(open);
                out_lines.push(line.to_owned());
                continue;
            }
        }

        if let Some(start_id) = parse_plan_marker(line, "start") {
            let Some(&canon) = CANONICAL_PLAN_BLOCKS.iter().find(|&&c| c == start_id) else {
                return Err(KernelError::PlanInvalid(format!(
                    "unknown plan marker `{start_id}`; valid IDs: summary, dag, kanban, epics"
                )));
            };
            if open_block.is_some() {
                return Err(KernelError::PlanInvalid(format!(
                    "nested plan marker `{start_id}` inside open block"
                )));
            }
            if !seen.insert(canon) {
                return Err(KernelError::PlanInvalid(format!(
                    "duplicate plan marker `{start_id}`"
                )));
            }
            open_block = Some(canon);
            out_lines.push(line.to_owned());
            continue;
        }

        if let Some(end_id) = parse_plan_marker(line, "end") {
            let Some(active) = open_block.take() else {
                return Err(KernelError::PlanInvalid(format!(
                    "unmatched closing plan marker `{end_id}`"
                )));
            };
            if active != end_id {
                return Err(KernelError::PlanInvalid(format!(
                    "mismatched plan marker: expected `{active}`, found `{end_id}`"
                )));
            }
            if let Some(body) = blocks.get(active) {
                for body_line in body.lines() {
                    out_lines.push(body_line.to_owned());
                }
            }
            out_lines.push(line.to_owned());
            continue;
        }

        if open_block.is_none() {
            out_lines.push(line.to_owned());
        }
    }

    if let Some(unclosed) = open_block {
        return Err(KernelError::PlanInvalid(format!(
            "unclosed guarded plan block `{unclosed}`"
        )));
    }
    for &req in CANONICAL_PLAN_BLOCKS {
        if !seen.contains(req) {
            return Err(KernelError::PlanInvalid(format!(
                "missing guarded block `{req}` (expected <!-- srx:plan:start:{req} --> and <!-- srx:plan:end:{req} -->)"
            )));
        }
    }

    let mut out = out_lines.join(eol);
    if had_trailing_nl {
        out.push_str(eol);
    }
    if out.len() > MAX_PLAN_DOC_BYTES {
        return Err(KernelError::PlanInvalid(
            "plan/README.md exceeds 256 KiB cap".into(),
        ));
    }
    Ok(out)
}

fn default_readme_from_blocks(blocks: &BTreeMap<&'static str, String>) -> String {
    let mut out = String::new();
    for (idx, &id) in CANONICAL_PLAN_BLOCKS.iter().enumerate() {
        out.push_str(&format!("<!-- srx:plan:start:{id} -->\n"));
        if let Some(body) = blocks.get(id) {
            out.push_str(body);
        }
        out.push_str(&format!("<!-- srx:plan:end:{id} -->\n"));
        if idx + 1 < CANONICAL_PLAN_BLOCKS.len() {
            out.push('\n');
        }
    }
    out
}

impl PlanEngine for DefaultPlanEngine {
    fn parse_meta_slice(
        &self,
        expected_key: &str,
        bytes: &[u8],
    ) -> Result<PlanItemSummary, KernelError> {
        let (start, end, _) = find_meta_block(bytes)?;
        let toml_text = std::str::from_utf8(&bytes[start..end])
            .map_err(|e| KernelError::PlanInvalid(format!("non-utf8 metadata: {e}")))?;

        let meta: TomlPlanMeta = toml::from_str(toml_text)
            .map_err(|e| KernelError::PlanInvalid(format!("invalid toml metadata: {e}")))?;

        if meta.schema_version > PLAN_BINARY_MAX_SCHEMA {
            return Err(KernelError::PlanInvalid(format!(
                "unsupported schema_version {}",
                meta.schema_version
            )));
        }
        if !is_valid_plan_key(&meta.key) {
            return Err(KernelError::PlanInvalid(format!(
                "invalid or reserved key `{}`",
                meta.key
            )));
        }
        if meta.key != expected_key {
            return Err(KernelError::PlanInvalid(format!(
                "filename stem `{expected_key}` does not match key `{}`",
                meta.key
            )));
        }
        if meta.title.len() > MAX_TITLE_BYTES {
            return Err(KernelError::PlanInvalid("title exceeds 256 bytes".into()));
        }
        if meta.labels.len() > MAX_LABELS || meta.labels.iter().any(|l| l.len() > MAX_LABEL_BYTES) {
            return Err(KernelError::PlanInvalid("labels exceed size cap".into()));
        }
        if meta.depends_on.len() > MAX_DEPENDS_ON {
            return Err(KernelError::PlanInvalid("depends_on exceeds cap 64".into()));
        }
        if let Some(ref ep) = meta.epic
            && !is_valid_plan_key(ep)
        {
            return Err(KernelError::PlanInvalid(format!("invalid epic key `{ep}`")));
        }
        check_ext_limits(&meta.ext)?;

        let uuid = Uuid::parse_str(&meta.id)
            .map_err(|e| KernelError::PlanInvalid(format!("invalid uuid `{}`: {e}", meta.id)))?;

        Ok(PlanItemSummary {
            schema_version: meta.schema_version,
            id: PlanItemId(*uuid.as_bytes()),
            key: meta.key,
            kind: parse_kind(&meta.kind)?,
            title: meta.title,
            git_status: parse_status(&meta.status)?,
            priority: parse_priority(&meta.priority)?,
            epic: meta.epic,
            depends_on: meta.depends_on,
            labels: meta.labels,
            frontmatter_sha256: sha256_bytes(&bytes[start..end]),
            content_blake3: ContentDigest::compute(bytes),
        })
    }

    fn validate_graph(&self, items: &[PlanItemSummary], edges: &[PlanEdge]) -> Vec<PlanDiagnostic> {
        let mut diagnostics = Vec::new();
        let mut keys = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut by_id: BTreeMap<PlanItemId, &PlanItemSummary> = BTreeMap::new();

        for item in items {
            if !keys.insert(item.key.as_str()) {
                diagnostics.push(PlanDiagnostic {
                    key_or_path: item.key.clone(),
                    code: "PLAN_DUPLICATE_KEY".into(),
                    line: 1,
                    col: 1,
                    message: format!("Duplicate plan key `{}`.", item.key),
                });
            }
            if !ids.insert(item.id) {
                diagnostics.push(PlanDiagnostic {
                    key_or_path: item.key.clone(),
                    code: "PLAN_DUPLICATE_ID".into(),
                    line: 1,
                    col: 1,
                    message: format!("Duplicate plan id for `{}`.", item.key),
                });
            }
            by_id.insert(item.id, item);
        }

        for item in items {
            for dep_key in &item.depends_on {
                if !keys.contains(dep_key.as_str()) {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: item.key.clone(),
                        code: "PLAN_UNRESOLVED_EDGE".into(),
                        line: 1,
                        col: 1,
                        message: format!("Unresolved dependency `{dep_key}`."),
                    });
                }
            }
        }

        let cyclic_ids = tarjan_nontrivial_sccs(&ids, edges);
        for id in cyclic_ids {
            if let Some(item) = by_id.get(&id) {
                diagnostics.push(PlanDiagnostic {
                    key_or_path: item.key.clone(),
                    code: "PLAN_CYCLE".into(),
                    line: 1,
                    col: 1,
                    message: format!("Task `{}` participates in a dependency cycle.", item.key),
                });
            }
        }

        diagnostics.sort_by(|a, b| {
            a.key_or_path
                .cmp(&b.key_or_path)
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.message.cmp(&b.message))
        });
        diagnostics
    }

    fn render_readme_blocks(
        &self,
        items: &[PlanItemSummary],
        edges: &[PlanEdge],
    ) -> Result<String, KernelError> {
        let blocks = render_readme_block_map(items, edges);
        Ok(default_readme_from_blocks(&blocks))
    }

    fn apply_plan_op(
        &self,
        raw_doc: &[u8],
        expected_blake3: ContentDigest,
        op: &PlanOp,
    ) -> Result<Vec<u8>, KernelError> {
        let actual = ContentDigest::compute(raw_doc);
        if actual != expected_blake3 {
            return Err(KernelError::PlanInvalid(
                "stale expected_blake3 digest".into(),
            ));
        }
        let (start, end, is_crlf) = find_meta_block(raw_doc)?;
        let toml_text = std::str::from_utf8(&raw_doc[start..end])
            .map_err(|e| KernelError::PlanInvalid(format!("non-utf8 metadata: {e}")))?;
        let mut doc: toml_edit::DocumentMut = toml_text
            .parse()
            .map_err(|e| KernelError::PlanInvalid(format!("toml_edit parse failed: {e}")))?;

        match op {
            PlanOp::SetScalarField {
                field, value_json, ..
            } => {
                let key_name = match field {
                    PlanScalarField::Title => "title",
                    PlanScalarField::Status => "status",
                    PlanScalarField::Priority => "priority",
                    PlanScalarField::Epic => "epic",
                    PlanScalarField::Labels => "labels",
                };
                let val: serde_json::Value = serde_json::from_str(value_json)
                    .map_err(|e| KernelError::PlanInvalid(format!("invalid value_json: {e}")))?;
                match (field, val) {
                    (PlanScalarField::Labels, serde_json::Value::Array(arr)) => {
                        let mut edit_arr = toml_edit::Array::new();
                        for elem in arr {
                            let s = elem.as_str().ok_or_else(|| {
                                KernelError::PlanInvalid("labels must be strings".into())
                            })?;
                            edit_arr.push(s);
                        }
                        doc[key_name] = toml_edit::value(edit_arr);
                    }
                    (_, serde_json::Value::String(s)) => {
                        if *field == PlanScalarField::Status {
                            parse_status(&s)?;
                        } else if *field == PlanScalarField::Priority {
                            parse_priority(&s)?;
                        }
                        doc[key_name] = toml_edit::value(s);
                    }
                    _ => {
                        return Err(KernelError::PlanInvalid(
                            "value_json type does not match PlanScalarField".into(),
                        ));
                    }
                }
            }
            PlanOp::AddDep { .. } | PlanOp::RemoveDep { .. } => {
                return Err(KernelError::PlanInvalid(
                    "AddDep and RemoveDep require key resolution; use apply_dep_op_with_keys"
                        .into(),
                ));
            }
            PlanOp::CreateTask { .. } | PlanOp::PatchBody { .. } => {
                return Err(KernelError::PlanInvalid(
                    "CreateTask and PatchBody require dedicated file handlers".into(),
                ));
            }
        }

        let mut patched = doc.to_string();
        if is_crlf {
            patched = patched.replace("\r\n", "\n").replace('\n', "\r\n");
        }
        let mut out = Vec::with_capacity(start + patched.len() + (raw_doc.len() - end));
        out.extend_from_slice(&raw_doc[..start]);
        out.extend_from_slice(patched.as_bytes());
        out.extend_from_slice(&raw_doc[end..]);
        Ok(out)
    }
}

/// Upper bound on one glob segment for the overlap matcher. It mirrors
/// `MAX_OWNED_GLOB_BYTES` in `dag.rs`. A longer segment reports overlap (fail-closed).
const MAX_OVERLAP_SEGMENT_BYTES: usize = 256;

/// Upper bound on the `(i, j)` grid. A larger grid reports overlap (fail-closed).
const MAX_OVERLAP_GRID_CELLS: usize = 16 * 1024;

/// One glob token inside a path segment. The matcher handles `*` before this type.
#[derive(Clone, Copy)]
enum GlobToken<'a> {
    /// `?`: matches one character.
    Any,
    /// One literal character.
    Lit(char),
    /// `[set]` with optional `!` or `^` negation. `body` holds the raw members.
    Class { negated: bool, body: &'a [char] },
}

/// Parses the glob token that starts at `pos` and returns it with its length in chars.
/// An unterminated `[` is a literal. A `]` in the first body position is a member.
fn glob_token(seg: &[char], pos: usize) -> (GlobToken<'_>, usize) {
    match seg[pos] {
        '?' => (GlobToken::Any, 1),
        '[' => {
            let mut k = pos + 1;
            let negated = matches!(seg.get(k), Some('!' | '^'));
            if negated {
                k += 1;
            }
            let body_start = k;
            if matches!(seg.get(k), Some(']')) {
                k += 1;
            }
            while k < seg.len() && seg[k] != ']' {
                k += 1;
            }
            if k >= seg.len() {
                return (GlobToken::Lit('['), 1);
            }
            let body = &seg[body_start..k];
            (GlobToken::Class { negated, body }, k + 1 - pos)
        }
        c => (GlobToken::Lit(c), 1),
    }
}

/// Reports whether a `[set]` body with optional negation contains `c`. Ranges use `-`.
fn class_contains(negated: bool, body: &[char], c: char) -> bool {
    let mut k = 0;
    let mut hit = false;
    while k < body.len() {
        if k + 2 < body.len() && body[k + 1] == '-' {
            hit |= body[k] <= c && c <= body[k + 2];
            k += 3;
        } else {
            hit |= body[k] == c;
            k += 1;
        }
    }
    hit != negated
}

/// Reports whether the character sets of two tokens can intersect.
/// Two sets stay conservative and always intersect.
fn glob_tokens_intersect(a: GlobToken<'_>, b: GlobToken<'_>) -> bool {
    match (a, b) {
        (GlobToken::Any, _) | (_, GlobToken::Any) => true,
        (GlobToken::Lit(x), GlobToken::Lit(y)) => x == y,
        (GlobToken::Class { negated, body }, GlobToken::Lit(c))
        | (GlobToken::Lit(c), GlobToken::Class { negated, body }) => {
            class_contains(negated, body, c)
        }
        (GlobToken::Class { .. }, GlobToken::Class { .. }) => true,
    }
}

/// Reports whether two glob path segments can match one common string.
///
/// The check is a product-automaton emptiness test over the two patterns. It fills an
/// `(i, j)` grid from the end of both segments, so it needs no recursion. A `*` on either
/// side consumes zero or more tokens of the other side. For other tokens, the test compares
/// the character sets. `?` meets every token, a literal meets an equal literal, and a `[set]`
/// meets a literal that it contains. Two sets stay conservative and always meet.
/// An unterminated `[` is a literal. Two unequal literal segments return `false` at once.
///
/// The result is sound: the function reports every real overlap. It is exact except for the
/// set-versus-set case. A segment above `MAX_OVERLAP_SEGMENT_BYTES` reports overlap, so an
/// oversize glob cannot pass the gate. A grid above `MAX_OVERLAP_GRID_CELLS` also reports
/// overlap, so a hostile manifest cannot stall the planner. Cost is `O(|a| * |b|)` time and
/// memory inside those bounds.
fn segment_pattern_overlap(a: &str, b: &str) -> bool {
    if a == b || a == "*" || b == "*" {
        return true;
    }
    if !a.contains(['*', '?', '[']) && !b.contains(['*', '?', '[']) {
        return false;
    }
    if a.len() > MAX_OVERLAP_SEGMENT_BYTES || b.len() > MAX_OVERLAP_SEGMENT_BYTES {
        return true;
    }
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    if (n + 1) * (m + 1) > MAX_OVERLAP_GRID_CELLS {
        return true;
    }
    let width = m + 1;
    // reach[i * width + j] is true when a[i..] and b[j..] can match one common string.
    let mut reach = vec![false; (n + 1) * width];
    reach[n * width + m] = true;
    for i in (0..=n).rev() {
        for j in (0..=m).rev() {
            if i == n && j == m {
                continue;
            }
            let mut hit = false;
            if i < n && a[i] == '*' {
                hit |= reach[(i + 1) * width + j];
                if j < m {
                    let skip = if b[j] == '*' { 1 } else { glob_token(&b, j).1 };
                    hit |= reach[i * width + j + skip];
                }
            }
            if !hit && j < m && b[j] == '*' {
                hit |= reach[i * width + j + 1];
                if i < n {
                    let skip = if a[i] == '*' { 1 } else { glob_token(&a, i).1 };
                    hit |= reach[(i + skip) * width + j];
                }
            }
            if !hit && i < n && j < m && a[i] != '*' && b[j] != '*' {
                let (ta, la) = glob_token(&a, i);
                let (tb, lb) = glob_token(&b, j);
                if glob_tokens_intersect(ta, tb) {
                    hit = reach[(i + la) * width + j + lb];
                }
            }
            reach[i * width + j] = hit;
        }
    }
    reach[0]
}

fn glob_segments_overlap(a: &[&str], b: &[&str]) -> bool {
    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![false; m + 1]; n + 1];
    dp[n][m] = true;
    for i in (0..=n).rev() {
        for j in (0..=m).rev() {
            if i == n && j == m {
                continue;
            }
            let a_globstar = i < n && a[i] == "**";
            let b_globstar = j < m && b[j] == "**";
            let mut hit = false;
            if a_globstar {
                hit |= dp[i + 1][j];
                if j < m {
                    hit |= dp[i][j + 1];
                }
            }
            if b_globstar {
                hit |= dp[i][j + 1];
                if i < n {
                    hit |= dp[i + 1][j];
                }
            }
            if i < n && j < m && segment_pattern_overlap(a[i], b[j]) {
                hit |= dp[i + 1][j + 1];
            }
            dp[i][j] = hit;
        }
    }
    dp[0][0]
}

pub(crate) fn globs_overlap(a: &str, b: &str) -> bool {
    let norm_a = a.trim().trim_start_matches("./");
    let norm_b = b.trim().trim_start_matches("./");
    let seg_a: Vec<&str> = norm_a.split('/').filter(|s| !s.is_empty()).collect();
    let seg_b: Vec<&str> = norm_b.split('/').filter(|s| !s.is_empty()).collect();
    if seg_a.is_empty() || seg_b.is_empty() {
        return false;
    }
    glob_segments_overlap(&seg_a, &seg_b)
}

fn is_reachable(start: PlanItemId, goal: PlanItemId, edges: &[PlanEdge]) -> bool {
    let mut adj: BTreeMap<PlanItemId, Vec<PlanItemId>> = BTreeMap::new();
    for e in edges {
        adj.entry(e.from).or_default().push(e.to);
    }
    let mut seen = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(cur) = stack.pop() {
        if cur == goal {
            return true;
        }
        if !seen.insert(cur) {
            continue;
        }
        if let Some(nexts) = adj.get(&cur) {
            for &n in nexts {
                stack.push(n);
            }
        }
    }
    false
}

fn scan_op_secrets(matcher: &LinearSecretMatcher, op: &PlanOp) -> bool {
    let check = |s: &str| matcher.scan(s.as_bytes()) != ScrubStatus::Clean;
    match op {
        PlanOp::CreateTask {
            key,
            title,
            epic,
            depends_on,
            labels,
            ..
        } => {
            check(key)
                || check(title)
                || epic.as_deref().is_some_and(check)
                || depends_on.iter().any(|d| check(d))
                || labels.iter().any(|l| check(l))
        }
        PlanOp::SetScalarField { value_json, .. } => check(value_json),
        PlanOp::AddDep { .. } | PlanOp::RemoveDep { .. } => false,
        PlanOp::PatchBody { body_diff, .. } => check(body_diff),
    }
}

fn op_key_hint(op: &PlanOp, id_to_key: &BTreeMap<PlanItemId, String>) -> String {
    match op {
        PlanOp::CreateTask { key, .. } => key.clone(),
        PlanOp::SetScalarField { id, .. }
        | PlanOp::AddDep { id, .. }
        | PlanOp::RemoveDep { id, .. }
        | PlanOp::PatchBody { id, .. } => id_to_key
            .get(id)
            .cloned()
            .unwrap_or_else(|| Uuid::from_bytes(id.0).to_string()),
    }
}

impl DefaultPlanEngine {
    /// Computes the canonical RFC 8785 JCS + BLAKE3 digest for a proposal batch.
    pub fn compute_bundle_blake3(
        entries: &[PlanProposalEntry],
        tainted_sources: &[ContentDigest],
    ) -> Result<ContentDigest, KernelError> {
        let jcs = crate::to_jcs(&serde_json::json!({
            "entries": entries,
            "tainted_sources": tainted_sources,
        }))?;
        Ok(ContentDigest::compute(jcs.as_bytes()))
    }

    /// Validates a [`PlanProposalBatch`] for stale digest, secrets, DAG cycles,
    /// unresolved edges, duplicate keys/IDs, and unordered static glob overlaps (`V-SWM-05`).
    pub fn validate_proposal_batch(
        &self,
        batch: &PlanProposalBatch,
        existing_items: &[PlanItemSummary],
        proposed_globs: &BTreeMap<String, Vec<String>>,
    ) -> Result<(), Vec<PlanProposalConflict>> {
        let mut conflicts = Vec::new();
        match Self::compute_bundle_blake3(&batch.entries, &batch.tainted_sources) {
            Ok(expected) if expected != batch.bundle_blake3 => {
                conflicts.push(PlanProposalConflict {
                    entry_index: 0,
                    key_or_path: "bundle_blake3".into(),
                    code: "PLAN_STALE_BUNDLE".into(),
                    message: "bundle_blake3 does not match canonical batch digest.".into(),
                });
            }
            Err(e) => {
                conflicts.push(PlanProposalConflict {
                    entry_index: 0,
                    key_or_path: "bundle_blake3".into(),
                    code: "PLAN_BUNDLE_HASH_ERROR".into(),
                    message: format!("Failed to hash proposal batch: {e}"),
                });
            }
            Ok(_) => {}
        }

        let matcher = LinearSecretMatcher::new();
        let mut merged: Vec<PlanItemSummary> = existing_items.to_vec();
        let mut id_to_key: BTreeMap<PlanItemId, String> =
            merged.iter().map(|i| (i.id, i.key.clone())).collect();
        for entry in &batch.entries {
            if let PlanOp::CreateTask { id, key, .. } = &entry.op {
                id_to_key.entry(*id).or_insert_with(|| key.clone());
            }
        }

        for (idx, entry) in batch.entries.iter().enumerate() {
            let entry_index = idx as u32;
            let key_hint = op_key_hint(&entry.op, &id_to_key);
            if scan_op_secrets(&matcher, &entry.op) {
                conflicts.push(PlanProposalConflict {
                    entry_index,
                    key_or_path: key_hint.clone(),
                    code: "PLAN_SECRET_DETECTED".into(),
                    message: "Secret material detected in proposal entry.".into(),
                });
            }

            match &entry.op {
                PlanOp::CreateTask {
                    id,
                    key,
                    kind,
                    title,
                    priority,
                    epic,
                    depends_on,
                    labels,
                    ..
                } => {
                    if !is_valid_plan_key(key) {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key.clone(),
                            code: "PLAN_INVALID_KEY".into(),
                            message: format!("Invalid or reserved plan key `{key}`."),
                        });
                    }
                    if title.len() > MAX_TITLE_BYTES {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key.clone(),
                            code: "PLAN_TITLE_TOO_LONG".into(),
                            message: "Title exceeds 256 bytes.".into(),
                        });
                    }
                    if labels.len() > MAX_LABELS || labels.iter().any(|l| l.len() > MAX_LABEL_BYTES)
                    {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key.clone(),
                            code: "PLAN_LABELS_INVALID".into(),
                            message: "Labels exceed size cap.".into(),
                        });
                    }
                    if depends_on.len() > MAX_DEPENDS_ON {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key.clone(),
                            code: "PLAN_DEPENDS_TOO_LONG".into(),
                            message: "depends_on exceeds cap 64.".into(),
                        });
                    }
                    if let Some(ep) = epic
                        && !is_valid_plan_key(ep)
                    {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key.clone(),
                            code: "PLAN_INVALID_EPIC".into(),
                            message: format!("Invalid epic key `{ep}`."),
                        });
                    }
                    merged.push(PlanItemSummary {
                        schema_version: PLAN_BINARY_MAX_SCHEMA,
                        id: *id,
                        key: key.clone(),
                        kind: *kind,
                        title: title.clone(),
                        git_status: PlanStatus::Todo,
                        priority: priority.unwrap_or(PlanPriority::P2),
                        epic: epic.clone(),
                        depends_on: depends_on.clone(),
                        labels: labels.clone(),
                        frontmatter_sha256: sha256_bytes(key.as_bytes()),
                        content_blake3: ContentDigest::compute(key.as_bytes()),
                    });
                }
                PlanOp::SetScalarField {
                    id,
                    field,
                    value_json,
                } => {
                    let Some(target) = merged.iter_mut().find(|i| i.id == *id) else {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key_hint,
                            code: "PLAN_TARGET_MISSING".into(),
                            message: "Target item does not exist.".into(),
                        });
                        continue;
                    };
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(value_json) {
                        match (field, val) {
                            (PlanScalarField::Title, serde_json::Value::String(s)) => {
                                target.title = s;
                            }
                            (PlanScalarField::Epic, serde_json::Value::String(s)) => {
                                target.epic = Some(s);
                            }
                            (PlanScalarField::Status, serde_json::Value::String(s)) => {
                                if let Ok(st) = parse_status(&s) {
                                    target.git_status = st;
                                } else {
                                    conflicts.push(PlanProposalConflict {
                                        entry_index,
                                        key_or_path: key_hint,
                                        code: "PLAN_INVALID_STATUS".into(),
                                        message: format!("Unknown status `{s}`."),
                                    });
                                }
                            }
                            (PlanScalarField::Priority, serde_json::Value::String(s)) => {
                                if let Ok(pr) = parse_priority(&s) {
                                    target.priority = pr;
                                } else {
                                    conflicts.push(PlanProposalConflict {
                                        entry_index,
                                        key_or_path: key_hint,
                                        code: "PLAN_INVALID_PRIORITY".into(),
                                        message: format!("Unknown priority `{s}`."),
                                    });
                                }
                            }
                            (PlanScalarField::Labels, serde_json::Value::Array(arr)) => {
                                target.labels = arr
                                    .into_iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect();
                            }
                            _ => {
                                conflicts.push(PlanProposalConflict {
                                    entry_index,
                                    key_or_path: key_hint,
                                    code: "PLAN_INVALID_VALUE".into(),
                                    message: "value_json type does not match PlanScalarField."
                                        .into(),
                                });
                            }
                        }
                    } else {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key_hint,
                            code: "PLAN_INVALID_JSON".into(),
                            message: "Malformed value_json.".into(),
                        });
                    }
                }
                PlanOp::AddDep { id, blocker } => {
                    let Some(blocker_key) = id_to_key.get(blocker).cloned() else {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key_hint,
                            code: "PLAN_UNRESOLVED_EDGE".into(),
                            message: "Blocker item does not exist.".into(),
                        });
                        continue;
                    };
                    if let Some(target) = merged.iter_mut().find(|i| i.id == *id) {
                        if !target.depends_on.contains(&blocker_key) {
                            target.depends_on.push(blocker_key);
                        }
                    } else {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key_hint,
                            code: "PLAN_TARGET_MISSING".into(),
                            message: "Target item does not exist.".into(),
                        });
                    }
                }
                PlanOp::RemoveDep { id, blocker } => {
                    if let Some(blocker_key) = id_to_key.get(blocker)
                        && let Some(target) = merged.iter_mut().find(|i| i.id == *id)
                    {
                        target.depends_on.retain(|d| d != blocker_key);
                    }
                }
                PlanOp::PatchBody { id, .. } => {
                    if !merged.iter().any(|i| i.id == *id) {
                        conflicts.push(PlanProposalConflict {
                            entry_index,
                            key_or_path: key_hint,
                            code: "PLAN_TARGET_MISSING".into(),
                            message: "Target item does not exist.".into(),
                        });
                    }
                }
            }
        }

        let edges = build_plan_edges(&merged);
        for diag in self.validate_graph(&merged, &edges) {
            conflicts.push(PlanProposalConflict {
                entry_index: 0,
                key_or_path: diag.key_or_path,
                code: diag.code,
                message: diag.message,
            });
        }

        let key_to_id: BTreeMap<&str, PlanItemId> =
            merged.iter().map(|i| (i.key.as_str(), i.id)).collect();
        let glob_keys: Vec<&String> = proposed_globs.keys().collect();
        for i in 0..glob_keys.len() {
            for j in (i + 1)..glob_keys.len() {
                let k1 = glob_keys[i];
                let k2 = glob_keys[j];
                let ordered = match (key_to_id.get(k1.as_str()), key_to_id.get(k2.as_str())) {
                    (Some(&id1), Some(&id2)) => {
                        is_reachable(id1, id2, &edges) || is_reachable(id2, id1, &edges)
                    }
                    _ => false,
                };
                if ordered {
                    continue;
                }
                let g1 = &proposed_globs[k1];
                let g2 = &proposed_globs[k2];
                if let Some((p1, p2)) = g1.iter().find_map(|p1| {
                    g2.iter()
                        .find(|p2| globs_overlap(p1, p2))
                        .map(|p2| (p1, p2))
                }) {
                    conflicts.push(PlanProposalConflict {
                        entry_index: 0,
                        key_or_path: format!("{k1},{k2}"),
                        code: "PLAN_GLOB_OVERLAP".into(),
                        message: format!(
                            "Unordered glob overlap `{p1}` and `{p2}` requires depends_on."
                        ),
                    });
                }
            }
        }

        if conflicts.is_empty() {
            Ok(())
        } else {
            Err(conflicts)
        }
    }

    /// Recomputes `bundle_blake3` after `select` or `edit` and runs full validation again.
    pub fn rebuild_after_edit(
        &self,
        entries: Vec<PlanProposalEntry>,
        tainted_sources: Vec<ContentDigest>,
        existing_items: &[PlanItemSummary],
        proposed_globs: &BTreeMap<String, Vec<String>>,
    ) -> Result<PlanProposalBatch, Vec<PlanProposalConflict>> {
        let bundle_blake3 =
            Self::compute_bundle_blake3(&entries, &tainted_sources).map_err(|e| {
                vec![PlanProposalConflict {
                    entry_index: 0,
                    key_or_path: "bundle_blake3".into(),
                    code: "PLAN_BUNDLE_HASH_ERROR".into(),
                    message: format!("Failed to hash proposal batch: {e}"),
                }]
            })?;
        let batch = PlanProposalBatch {
            entries,
            tainted_sources,
            bundle_blake3,
        };
        self.validate_proposal_batch(&batch, existing_items, proposed_globs)?;
        Ok(batch)
    }
}

/// Extracts and caps the Markdown body after the `<!-- srx:plan:meta -->` TOML fence.
pub fn extract_plan_body_markdown(
    raw_doc: &[u8],
    max_bytes: usize,
) -> Result<(String, bool), KernelError> {
    let (_toml_start, fence_start, _is_crlf) = find_meta_block(raw_doc)?;
    let body_start = match next_raw_line(raw_doc, fence_start) {
        Some((_closing_fence, after_fence)) => after_fence,
        None => raw_doc.len(),
    };
    let text = std::str::from_utf8(&raw_doc[body_start..])
        .map_err(|e| KernelError::PlanInvalid(format!("non-utf8 plan body: {e}")))?;
    let trimmed = text.trim_start_matches(['\r', '\n']);
    if trimmed.len() <= max_bytes {
        return Ok((trimmed.to_owned(), false));
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Ok((trimmed[..end].to_owned(), true))
}

/// Edits `title`, `priority`, and/or Markdown body while preserving line endings and digest checks.
pub fn apply_task_edit(
    raw_doc: &[u8],
    expected_blake3: Option<ContentDigest>,
    title: Option<&str>,
    priority: Option<PlanPriority>,
    body_markdown: Option<&str>,
) -> Result<Vec<u8>, KernelError> {
    if let Some(expected) = expected_blake3 {
        let actual = ContentDigest::compute(raw_doc);
        if actual != expected {
            return Err(KernelError::PlanInvalid(
                "stale expected_blake3 digest".into(),
            ));
        }
    }
    let (toml_start, fence_start, is_crlf) = find_meta_block(raw_doc)?;
    let toml_text = std::str::from_utf8(&raw_doc[toml_start..fence_start])
        .map_err(|e| KernelError::PlanInvalid(format!("non-utf8 metadata: {e}")))?;
    let mut doc: toml_edit::DocumentMut = toml_text
        .parse()
        .map_err(|e| KernelError::PlanInvalid(format!("toml_edit parse failed: {e}")))?;

    if let Some(new_title) = title {
        doc["title"] = toml_edit::value(new_title);
    }
    if let Some(new_priority) = priority {
        doc["priority"] = toml_edit::value(plan_priority_str(new_priority));
    }

    let mut patched = doc.to_string();
    let eol = if is_crlf { "\r\n" } else { "\n" };
    if is_crlf {
        patched = patched.replace("\r\n", "\n").replace('\n', "\r\n");
    }

    let body_start = match next_raw_line(raw_doc, fence_start) {
        Some((_closing_fence, after_fence)) => after_fence,
        None => raw_doc.len(),
    };
    let mut out = Vec::with_capacity(raw_doc.len() + body_markdown.map_or(0, str::len) + 64);
    out.extend_from_slice(&raw_doc[..toml_start]);
    out.extend_from_slice(patched.as_bytes());
    if let Some(body) = body_markdown {
        let normalized = body
            .replace("\r\n", "\n")
            .trim_matches('\n')
            .replace('\n', eol);
        out.extend_from_slice(&raw_doc[fence_start..body_start]);
        out.extend_from_slice(eol.as_bytes());
        out.extend_from_slice(normalized.as_bytes());
        out.extend_from_slice(eol.as_bytes());
    } else {
        out.extend_from_slice(&raw_doc[fence_start..]);
    }
    Ok(out)
}

#[cfg(test)]
mod plan_edit_tests {
    use super::*;

    #[test]
    fn extract_and_apply_task_edit_preserves_crlf_and_checks_digest() {
        let raw_lf = b"<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"01a293eb-aab7-74c2-b52d-bb1fa1741001\"\nkey = \"t-edit\"\nkind = \"task\"\ntitle = \"Old\"\nstatus = \"todo\"\npriority = \"p2\"\ndepends_on = []\nlabels = []\n```\n\n# Old Heading\nBody line.\n";
        let (body, trunc) = extract_plan_body_markdown(raw_lf, 1024)
            .unwrap_or_else(|e| panic!("extract failed: {e}"));
        assert!(!trunc);
        assert!(body.starts_with("# Old Heading"));

        let (short, trunc_short) = extract_plan_body_markdown(raw_lf, 5)
            .unwrap_or_else(|e| panic!("short extract failed: {e}"));
        assert!(trunc_short);
        assert_eq!(short.len(), 5);

        let digest = ContentDigest::compute(raw_lf);
        let edited = apply_task_edit(
            raw_lf,
            Some(digest),
            Some("New Title"),
            Some(PlanPriority::P0),
            Some("# New\nUpdated body."),
        )
        .unwrap_or_else(|e| panic!("edit failed: {e}"));
        let edited_str = std::str::from_utf8(&edited).unwrap_or("");
        assert!(edited_str.contains("title = \"New Title\""));
        assert!(edited_str.contains("priority = \"p0\""));
        assert!(edited_str.contains("# New\nUpdated body."));

        let stale = apply_task_edit(
            raw_lf,
            Some(ContentDigest([0u8; 32])),
            Some("Nope"),
            None,
            None,
        );
        assert!(stale.is_err());

        let raw_crlf = String::from_utf8_lossy(raw_lf).replace('\n', "\r\n");
        let edited_crlf = apply_task_edit(
            raw_crlf.as_bytes(),
            None,
            Some("CRLF Title"),
            None,
            Some("# CRLF\r\nLine 2"),
        )
        .unwrap_or_else(|e| panic!("crlf edit failed: {e}"));
        let crlf_str = std::str::from_utf8(&edited_crlf).unwrap_or("");
        assert!(crlf_str.contains("title = \"CRLF Title\"\r\n"));
        assert!(crlf_str.contains("# CRLF\r\nLine 2\r\n"));
    }

    #[test]
    fn segment_pattern_overlap_is_sound_for_stars_questions_and_classes() {
        let overlapping = [
            ("*test*.rs", "mytestfile.rs"),
            ("lib?.rs", "libx.rs"),
            ("x?", "xa"),
            ("*.[ch]", "main.c"),
            ("a?*.rs", "ab.rs"),
            ("*-?.md", "t-1.md"),
            ("a*b*c", "a*c"),
            ("*.rs", "plan.rs"),
            ("*", "anything"),
            ("[a-c]x", "bx"),
            ("[!a]x", "bx"),
            ("[^a]x", "bx"),
            ("[]]x", "]x"),
            ("a[b", "a[b"),
            ("a[b", "a?b"),
            ("?x", "\u{e9}x"),
            // Two sets stay conservative.
            ("[ab]", "[cd]"),
        ];
        for (a, b) in overlapping {
            assert!(
                segment_pattern_overlap(a, b),
                "expected overlap `{a}` vs `{b}`"
            );
            assert!(
                segment_pattern_overlap(b, a),
                "expected overlap `{b}` vs `{a}`"
            );
        }

        let disjoint = [
            ("*test*.rs", "main.rs"),
            ("lib?.rs", "libxy.rs"),
            ("*.[ch]", "main.rs"),
            ("[a-c]x", "dx"),
            ("[!a]x", "ax"),
            ("a[b", "a[c"),
            ("a*b", "b*a*c"),
            ("x?", "x"),
            // Two unequal literals never overlap.
            ("crates", "src"),
            // An empty range makes an empty class.
            ("[z-a]", "x"),
        ];
        for (a, b) in disjoint {
            assert!(
                !segment_pattern_overlap(a, b),
                "expected no overlap `{a}` vs `{b}`"
            );
            assert!(
                !segment_pattern_overlap(b, a),
                "expected no overlap `{b}` vs `{a}`"
            );
        }

        // An oversize segment fails closed; a segment at the cap still gets an exact answer.
        let at_cap = format!("{}?", "a".repeat(MAX_OVERLAP_SEGMENT_BYTES - 1));
        assert_eq!(at_cap.len(), MAX_OVERLAP_SEGMENT_BYTES);
        assert!(!segment_pattern_overlap(&at_cap, "x"));
        let oversize = format!("{}?", "a".repeat(MAX_OVERLAP_SEGMENT_BYTES));
        assert!(segment_pattern_overlap(&oversize, "x"));

        // A grid above the cell budget fails closed even without a common witness.
        let heavy_a = "*a".repeat(65);
        let heavy_b = "*b".repeat(65);
        assert!(heavy_a.len() <= MAX_OVERLAP_SEGMENT_BYTES);
        assert!((heavy_a.len() + 1) * (heavy_b.len() + 1) > MAX_OVERLAP_GRID_CELLS);
        assert!(segment_pattern_overlap(&heavy_a, &heavy_b));

        // The segment DP with `**` stays unchanged.
        assert!(globs_overlap("crates/a/**", "crates/a/src/lib.rs"));
        assert!(globs_overlap(
            "crates/srx-kernel/src/*.rs",
            "crates/srx-kernel/src/plan.rs"
        ));
        assert!(!globs_overlap("crates/a/**", "crates/b/**"));
        assert!(!globs_overlap("src/*test*.rs", "src/main.rs"));
        assert!(!globs_overlap("src/a/b.rs", "src/a/b/c.rs"));
    }
}
