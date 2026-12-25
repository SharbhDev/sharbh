//! Declarative remote pane layout sanitization (`FF-113`, `TC-34`, `specs/compute.md` §6.3).

use crate::{RemoteError, is_bidi_or_invisible, validate_short_id};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::BTreeSet;

/// Maximum raw JSON payload byte length accepted for a remote layout snapshot (`256 KiB`).
pub const MAX_LAYOUT_JSON_BYTES: usize = 256 * 1024;
/// Maximum nesting depth permitted in a remote layout tree.
pub const MAX_LAYOUT_DEPTH: usize = 8;
/// Maximum total panes permitted in a restored remote layout snapshot.
pub const MAX_LAYOUT_PANES: usize = 64;

const NORMALIZED_FORBIDDEN_LAYOUT_KEYS: &[&str] = &[
    "command",
    "cmd",
    "argv",
    "args",
    "exec",
    "shell",
    "script",
    "env",
    "environment",
    "secret",
    "secretkey",
    "token",
    "password",
    "passwordhash",
    "privatekey",
    "apikey",
    "credentials",
    "cookie",
    "authorization",
    "authtoken",
    "accesstoken",
    "refreshtoken",
    "bearertoken",
    "clientsecret",
    "sshkey",
    "sessioncookie",
];

/// Split axis for one pane layout node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneSplitDirection {
    Horizontal,
    Vertical,
}

/// Strictly declarative pane geometry node (zero commands, env values, or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaneLayoutNode {
    pub pane_id: String,
    pub title: String,
    pub weight_pct: u8,
    #[serde(default)]
    pub split: Option<PaneSplitDirection>,
    #[serde(default)]
    pub children: Vec<PaneLayoutNode>,
}

/// Declarative remote pane layout snapshot (`FF-113`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteLayoutSnapshot {
    pub schema_version: u8,
    pub host_id: String,
    pub workspace_name: String,
    #[serde(default)]
    pub active_pane_id: Option<String>,
    pub panes: Vec<PaneLayoutNode>,
    pub captured_ns: i64,
}

fn is_extended_invisible(ch: char) -> bool {
    is_bidi_or_invisible(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn check_decoded_string(
    raw: &str,
    matcher: &LinearSecretMatcher,
    path: &str,
) -> Result<(), RemoteError> {
    if raw
        .chars()
        .any(|c| c.is_control() || is_extended_invisible(c))
    {
        return Err(RemoteError::InvalidInput(format!(
            "layout string at '{path}' contains control, BiDi, or invisible characters"
        )));
    }
    if matches!(
        matcher.scan(raw.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(RemoteError::SecretRejected(format!(
            "secret pattern detected in decoded layout string at '{path}'"
        )));
    }
    Ok(())
}

fn check_forbidden_keys(
    value: &Value,
    matcher: &LinearSecretMatcher,
    path: &str,
    depth: usize,
) -> Result<(), RemoteError> {
    if depth > MAX_LAYOUT_DEPTH * 4 {
        return Err(RemoteError::InvalidInput(format!(
            "layout JSON nesting exceeded {}",
            MAX_LAYOUT_DEPTH * 4
        )));
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                check_decoded_string(key, matcher, path)?;
                let normalized: String = key
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                if NORMALIZED_FORBIDDEN_LAYOUT_KEYS.contains(&normalized.as_str()) {
                    return Err(RemoteError::SecretRejected(format!(
                        "forbidden field '{key}' at '{path}'"
                    )));
                }
                let next = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                check_forbidden_keys(child, matcher, &next, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (idx, child) in items.iter().enumerate() {
                check_forbidden_keys(child, matcher, &format!("{path}[{idx}]"), depth + 1)?;
            }
            Ok(())
        }
        Value::String(s) => check_decoded_string(s, matcher, path),
        _ => Ok(()),
    }
}

fn validate_pane_node(
    node: &PaneLayoutNode,
    depth: usize,
    total_panes: &mut usize,
    seen_pane_ids: &mut BTreeSet<String>,
) -> Result<(), RemoteError> {
    if depth > MAX_LAYOUT_DEPTH {
        return Err(RemoteError::InvalidInput(format!(
            "layout depth exceeded {MAX_LAYOUT_DEPTH}"
        )));
    }
    *total_panes = total_panes.saturating_add(1);
    if *total_panes > MAX_LAYOUT_PANES {
        return Err(RemoteError::InvalidInput(format!(
            "layout pane count exceeded {MAX_LAYOUT_PANES}"
        )));
    }
    validate_short_id("pane_id", &node.pane_id, 64)?;
    if !seen_pane_ids.insert(node.pane_id.clone()) {
        return Err(RemoteError::InvalidInput(format!(
            "duplicate pane_id '{}'",
            node.pane_id
        )));
    }
    validate_short_id("pane title", &node.title, 128)?;
    if node.weight_pct == 0 || node.weight_pct > 100 {
        return Err(RemoteError::InvalidInput(format!(
            "pane '{}' weight_pct {} out of range 1..=100",
            node.pane_id, node.weight_pct
        )));
    }
    for child in &node.children {
        validate_pane_node(child, depth + 1, total_panes, seen_pane_ids)?;
    }
    Ok(())
}

fn check_decoded_secrets_in_str(s: &str, matcher: &LinearSecretMatcher) -> Result<(), RemoteError> {
    if matches!(matcher.scan(s.as_bytes()), ScrubStatus::SecretFound { .. }) {
        return Err(RemoteError::SecretRejected(
            "secret pattern detected in decoded layout field".to_owned(),
        ));
    }
    Ok(())
}

fn check_decoded_secrets_in_panes(
    panes: &[PaneLayoutNode],
    matcher: &LinearSecretMatcher,
) -> Result<(), RemoteError> {
    for pane in panes {
        check_decoded_secrets_in_str(&pane.pane_id, matcher)?;
        check_decoded_secrets_in_str(&pane.title, matcher)?;
        check_decoded_secrets_in_panes(&pane.children, matcher)?;
    }
    Ok(())
}

/// Validates and parses a remote layout snapshot JSON payload, rejecting commands,
/// env maps, forbidden keys, and detected secrets before restore (`TC-34`).
pub fn sanitize_and_validate_layout(
    raw_json: &str,
    matcher: &LinearSecretMatcher,
) -> Result<RemoteLayoutSnapshot, RemoteError> {
    if raw_json.len() > MAX_LAYOUT_JSON_BYTES {
        return Err(RemoteError::InvalidInput(format!(
            "layout JSON exceeds {MAX_LAYOUT_JSON_BYTES} bytes"
        )));
    }
    if raw_json.chars().any(is_extended_invisible) {
        return Err(RemoteError::InvalidInput(
            "layout JSON contains forbidden BiDi or invisible characters".to_owned(),
        ));
    }
    if matches!(
        matcher.scan(raw_json.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(RemoteError::SecretRejected(
            "secret pattern detected in layout snapshot".to_owned(),
        ));
    }
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| RemoteError::InvalidInput(format!("invalid layout JSON: {e}")))?;
    check_forbidden_keys(&val, matcher, "", 0)?;

    let snapshot: RemoteLayoutSnapshot = serde_json::from_value(val)
        .map_err(|e| RemoteError::InvalidInput(format!("layout schema rejected: {e}")))?;
    if snapshot.schema_version != 1 {
        return Err(RemoteError::InvalidInput(format!(
            "unsupported layout schema_version {}",
            snapshot.schema_version
        )));
    }
    if snapshot.captured_ns < 0 {
        return Err(RemoteError::InvalidInput(
            "layout captured_ns must be non-negative".to_owned(),
        ));
    }
    validate_short_id("host_id", &snapshot.host_id, 128)?;
    validate_short_id("workspace_name", &snapshot.workspace_name, 128)?;
    if let Some(ref active) = snapshot.active_pane_id {
        validate_short_id("active_pane_id", active, 64)?;
        check_decoded_secrets_in_str(active, matcher)?;
    }
    check_decoded_secrets_in_str(&snapshot.host_id, matcher)?;
    check_decoded_secrets_in_str(&snapshot.workspace_name, matcher)?;
    check_decoded_secrets_in_panes(&snapshot.panes, matcher)?;
    let mut total_panes = 0usize;
    let mut seen_pane_ids = BTreeSet::new();
    for pane in &snapshot.panes {
        validate_pane_node(pane, 1, &mut total_panes, &mut seen_pane_ids)?;
    }
    if let Some(ref active) = snapshot.active_pane_id
        && !seen_pane_ids.contains(active)
    {
        return Err(RemoteError::InvalidInput(format!(
            "active_pane_id '{active}' does not exist in layout panes"
        )));
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_json_unicode_escaped_secrets_bidi_and_negative_captured_ns() {
        let matcher = LinearSecretMatcher::new();

        let escaped_secret = r#"{
            "schema_version": 1,
            "host_id": "host-1",
            "workspace_name": "ws",
            "panes": [{
                "pane_id": "p1",
                "title": "\u0067hp_1234567890abcdefghijklmnop",
                "weight_pct": 100
            }],
            "captured_ns": 100
        }"#;
        assert!(matches!(
            sanitize_and_validate_layout(escaped_secret, &matcher),
            Err(RemoteError::SecretRejected(_))
        ));

        let escaped_bidi = r#"{
            "schema_version": 1,
            "host_id": "host-1",
            "workspace_name": "ws",
            "panes": [{
                "pane_id": "p1",
                "title": "pane\u202eok",
                "weight_pct": 100
            }],
            "captured_ns": 100
        }"#;
        assert!(sanitize_and_validate_layout(escaped_bidi, &matcher).is_err());

        let neg_ts = r#"{
            "schema_version": 1,
            "host_id": "host-1",
            "workspace_name": "ws",
            "panes": [{
                "pane_id": "p1",
                "title": "Editor",
                "weight_pct": 100
            }],
            "captured_ns": -1
        }"#;
        assert!(sanitize_and_validate_layout(neg_ts, &matcher).is_err());
    }
}
