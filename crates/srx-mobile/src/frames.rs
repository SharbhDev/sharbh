//! Additive editor frame DTOs carried over the frozen 8-symbol C-ABI (`FF-186`).

use crate::MobileError;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher, is_sensitive_search_path};
use std::collections::BTreeMap;
use std::path::{Component, Path};
use zeroize::Zeroize;

/// Maximum byte length accepted for an editor frame path.
pub const MAX_EDITOR_FRAME_PATH_BYTES: usize = 4_096;
/// Maximum byte length accepted for an editor frame operation payload (`64 KiB`).
pub const MAX_EDITOR_FRAME_OP_BYTES: usize = 65_536;
/// Maximum byte length accepted for a Goto query frame.
pub const MAX_EDITOR_FRAME_QUERY_BYTES: usize = 512;
/// Maximum byte length accepted for a macro playback name.
pub const MAX_EDITOR_FRAME_MACRO_NAME_BYTES: usize = 128;
/// Maximum byte length accepted for a document identifier.
pub const MAX_EDITOR_FRAME_DOC_ID_BYTES: usize = 128;
/// Maximum lines returned in one [`EditorViewportDiff`].
pub const MAX_EDITOR_VIEWPORT_LINES: usize = 256;
/// Maximum concurrent open documents tracked by [`MobileEditorFrameState`].
pub const MAX_EDITOR_OPEN_DOCS: usize = 64;

/// Error code for malformed or disallowed editor frame arguments.
pub const EDITOR_ERR_INVALID_ARG: u32 = 1;
/// Error code for secret-bearing editor frame payloads.
pub const EDITOR_ERR_SECRET_BLOCKED: u32 = 2;
/// Error code for requests that target an unknown document identifier.
pub const EDITOR_ERR_UNKNOWN_DOC: u32 = 3;
/// Error code for optimistic revision mismatches in `ApplyOp`.
pub const EDITOR_ERR_REV_MISMATCH: u32 = 4;
/// Error code when the open-document table reaches [`MAX_EDITOR_OPEN_DOCS`].
pub const EDITOR_ERR_CAPACITY: u32 = 5;

/// Additive editor request frame carried inside `MobileRequest::EditorFrame`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EditorFrameRequest {
    Open {
        path: String,
    },
    ApplyOp {
        doc_id: String,
        base_rev: u64,
        op_bytes: Vec<u8>,
    },
    Save {
        doc_id: String,
        expected_blake3: [u8; 32],
    },
    GotoQuery {
        query: String,
    },
    PlayMacro {
        macro_name: String,
    },
}

/// Additive editor response frame carried inside `MobileResponse::EditorFrameReply`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EditorFrameResponse {
    Ack { doc_id: String, rev: u64 },
    Error { code: u32, message: String },
}

/// Bounded viewport diff emitted to mobile hosts over `MobileEvent::EditorViewportUpdated`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorViewportDiff {
    pub doc_id: String,
    pub rev: u64,
    pub first_line: u32,
    pub lines: Vec<String>,
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
}

fn is_windows_reserved_segment(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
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

fn strip_invisible_and_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || nc == '\u{009C}' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                _ => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if crate::security::is_bidi_or_invisible_control(c) || c.is_control() {
            continue;
        }
        out.push(c);
    }
    out
}

fn is_valid_editor_path(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_EDITOR_FRAME_PATH_BYTES
        || raw.trim() != raw
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.contains("//")
        || has_control_or_bidi(raw)
    {
        return false;
    }
    let path = Path::new(raw);
    if path.components().any(|comp| {
        matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return false;
    }
    for seg in raw.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_segment(seg)
        {
            return false;
        }
    }
    !is_sensitive_search_path(raw)
}

fn is_valid_doc_id(doc_id: &str) -> bool {
    !doc_id.is_empty()
        && doc_id.len() <= MAX_EDITOR_FRAME_DOC_ID_BYTES
        && doc_id.trim() == doc_id
        && !doc_id.chars().any(char::is_whitespace)
        && !has_control_or_bidi(doc_id)
}

fn err_response(code: u32, message: impl Into<String>) -> EditorFrameResponse {
    EditorFrameResponse::Error {
        code,
        message: message.into(),
    }
}

/// Lightweight per-session tracker for thin mobile editor frames (zero `srx-editor` linkage).
#[derive(Debug, Default)]
pub struct MobileEditorFrameState {
    docs: BTreeMap<String, u64>,
    next_doc_seq: u64,
}

impl MobileEditorFrameState {
    /// Creates an empty mobile editor frame state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of tracked open documents.
    pub fn open_doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Validates and handles one [`EditorFrameRequest`] fail-closed.
    pub fn handle_request(
        &mut self,
        req: EditorFrameRequest,
    ) -> Result<(EditorFrameResponse, Option<EditorViewportDiff>), MobileError> {
        match req {
            EditorFrameRequest::Open { path } => {
                if !is_valid_editor_path(&path) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "editor path rejected"),
                        None,
                    ));
                }
                if self.docs.len() >= MAX_EDITOR_OPEN_DOCS {
                    return Ok((
                        err_response(EDITOR_ERR_CAPACITY, "open document limit reached"),
                        None,
                    ));
                }
                self.next_doc_seq = self.next_doc_seq.saturating_add(1);
                let doc_id = format!("doc-{}", self.next_doc_seq);
                self.docs.insert(doc_id.clone(), 0);
                let viewport = EditorViewportDiff {
                    doc_id: doc_id.clone(),
                    rev: 0,
                    first_line: 0,
                    lines: Vec::new(),
                };
                Ok((EditorFrameResponse::Ack { doc_id, rev: 0 }, Some(viewport)))
            }
            EditorFrameRequest::ApplyOp {
                doc_id,
                base_rev,
                mut op_bytes,
            } => {
                if op_bytes.len() > MAX_EDITOR_FRAME_OP_BYTES {
                    let bytes = op_bytes.len();
                    op_bytes.zeroize();
                    return Err(MobileError::DraftTooLarge {
                        bytes,
                        max_bytes: MAX_EDITOR_FRAME_OP_BYTES,
                    });
                }
                let matcher = LinearSecretMatcher::new();
                let mut raw_text = String::from_utf8_lossy(&op_bytes).into_owned();
                let mut stripped = strip_invisible_and_controls(&raw_text);
                let secret_found =
                    matches!(matcher.scan(&op_bytes), ScrubStatus::SecretFound { .. })
                        || matches!(
                            matcher.scan(stripped.as_bytes()),
                            ScrubStatus::SecretFound { .. }
                        );
                if secret_found {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Err(MobileError::SecretBlocked);
                }
                if !is_valid_doc_id(&doc_id) {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(rev_slot) = self.docs.get_mut(&doc_id) else {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                if *rev_slot != base_rev {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_REV_MISMATCH, "document revision mismatch"),
                        None,
                    ));
                }
                *rev_slot = rev_slot.saturating_add(1);
                let next_rev = *rev_slot;
                let lines: Vec<String> = raw_text
                    .lines()
                    .take(MAX_EDITOR_VIEWPORT_LINES)
                    .map(strip_invisible_and_controls)
                    .collect();
                op_bytes.zeroize();
                raw_text.zeroize();
                stripped.zeroize();
                let viewport = EditorViewportDiff {
                    doc_id: doc_id.clone(),
                    rev: next_rev,
                    first_line: 0,
                    lines,
                };
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id,
                        rev: next_rev,
                    },
                    Some(viewport),
                ))
            }
            EditorFrameRequest::Save {
                doc_id,
                expected_blake3,
            } => {
                if expected_blake3 == [0u8; 32] {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "save requires non-zero digest"),
                        None,
                    ));
                }
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(&rev) = self.docs.get(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                Ok((EditorFrameResponse::Ack { doc_id, rev }, None))
            }
            EditorFrameRequest::GotoQuery { mut query } => {
                if query.trim().is_empty()
                    || query.len() > MAX_EDITOR_FRAME_QUERY_BYTES
                    || has_control_or_bidi(&query)
                {
                    query.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid goto query"),
                        None,
                    ));
                }
                let matcher = LinearSecretMatcher::new();
                let mut stripped = strip_invisible_and_controls(&query);
                let has_secret = matches!(
                    matcher.scan(query.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) || matches!(
                    matcher.scan(stripped.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                );
                query.zeroize();
                stripped.zeroize();
                if has_secret {
                    return Err(MobileError::SecretBlocked);
                }
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id: String::new(),
                        rev: 0,
                    },
                    None,
                ))
            }
            EditorFrameRequest::PlayMacro { macro_name } => {
                if macro_name.is_empty()
                    || macro_name.trim() != macro_name
                    || macro_name.len() > MAX_EDITOR_FRAME_MACRO_NAME_BYTES
                    || macro_name.contains('/')
                    || macro_name.contains('\\')
                    || macro_name.contains("..")
                    || macro_name.chars().any(char::is_whitespace)
                    || has_control_or_bidi(&macro_name)
                {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid macro name"),
                        None,
                    ));
                }
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id: String::new(),
                        rev: 0,
                    },
                    None,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_roundtrip_and_deny_unknown_fields() -> Result<(), Box<dyn std::error::Error>> {
        let req = EditorFrameRequest::ApplyOp {
            doc_id: "doc-1".to_owned(),
            base_rev: 2,
            op_bytes: b"hello".to_vec(),
        };
        let encoded = postcard::to_allocvec(&req)?;
        let decoded: EditorFrameRequest = postcard::from_bytes(&encoded)?;
        assert_eq!(decoded, req);

        let resp = EditorFrameResponse::Ack {
            doc_id: "doc-1".to_owned(),
            rev: 3,
        };
        let encoded_resp = postcard::to_allocvec(&resp)?;
        let decoded_resp: EditorFrameResponse = postcard::from_bytes(&encoded_resp)?;
        assert_eq!(decoded_resp, resp);

        let diff = EditorViewportDiff {
            doc_id: "doc-1".to_owned(),
            rev: 3,
            first_line: 0,
            lines: vec!["hello".to_owned()],
        };
        let encoded_diff = postcard::to_allocvec(&diff)?;
        let decoded_diff: EditorViewportDiff = postcard::from_bytes(&encoded_diff)?;
        assert_eq!(decoded_diff, diff);

        let bad_json = r#"{"Open":{"path":"src/lib.rs","extra":true}}"#;
        assert!(serde_json::from_str::<EditorFrameRequest>(bad_json).is_err());
        let bad_resp = r#"{"Ack":{"doc_id":"doc-1","rev":0,"extra":1}}"#;
        assert!(serde_json::from_str::<EditorFrameResponse>(bad_resp).is_err());
        let bad_diff = r#"{"doc_id":"doc-1","rev":0,"first_line":0,"lines":[],"extra":1}"#;
        assert!(serde_json::from_str::<EditorViewportDiff>(bad_diff).is_err());
        Ok(())
    }

    #[test]
    fn open_rejects_traversal_and_sensitive_paths() -> Result<(), MobileError> {
        let mut state = MobileEditorFrameState::new();
        for bad in [
            "",
            "../etc/passwd",
            "src/../../x",
            ".env",
            "a\\b.rs",
            "a\0b",
        ] {
            let (resp, vp) = state.handle_request(EditorFrameRequest::Open {
                path: bad.to_owned(),
            })?;
            assert!(
                matches!(
                    resp,
                    EditorFrameResponse::Error {
                        code: EDITOR_ERR_INVALID_ARG,
                        ..
                    }
                ),
                "expected rejection for path {bad:?}, got {resp:?}"
            );
            assert!(vp.is_none());
        }
        assert_eq!(state.open_doc_count(), 0);
        Ok(())
    }

    #[test]
    fn apply_op_save_goto_and_macro_enforce_bounds_rev_and_secrets() -> Result<(), MobileError> {
        let mut state = MobileEditorFrameState::new();
        let (open_resp, open_vp) = state.handle_request(EditorFrameRequest::Open {
            path: "src/main.rs".to_owned(),
        })?;
        let doc_id = match open_resp {
            EditorFrameResponse::Ack { doc_id, rev: 0 } => doc_id,
            other => panic!("unexpected open response: {other:?}"),
        };
        assert!(open_vp.is_some());

        let (bad_rev, _) = state.handle_request(EditorFrameRequest::ApplyOp {
            doc_id: doc_id.clone(),
            base_rev: 5,
            op_bytes: b"fn main() {}\n".to_vec(),
        })?;
        assert!(matches!(
            bad_rev,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_REV_MISMATCH,
                ..
            }
        ));

        let too_big = vec![b'a'; MAX_EDITOR_FRAME_OP_BYTES + 1];
        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id: doc_id.clone(),
                base_rev: 0,
                op_bytes: too_big,
            }),
            Err(MobileError::DraftTooLarge {
                bytes: MAX_EDITOR_FRAME_OP_BYTES + 1,
                max_bytes: MAX_EDITOR_FRAME_OP_BYTES,
            })
        );

        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id: doc_id.clone(),
                base_rev: 0,
                op_bytes: b"ghp_1234567890abcdefghijklmnop".to_vec(),
            }),
            Err(MobileError::SecretBlocked)
        );

        let obf = "ghp_\u{200B}1234567890abcdefghijklmnop".as_bytes().to_vec();
        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id: doc_id.clone(),
                base_rev: 0,
                op_bytes: obf,
            }),
            Err(MobileError::SecretBlocked)
        );

        let (ok_resp, ok_vp) = state.handle_request(EditorFrameRequest::ApplyOp {
            doc_id: doc_id.clone(),
            base_rev: 0,
            op_bytes: b"fn main() {}\nlet x = 1;\n".to_vec(),
        })?;
        assert_eq!(
            ok_resp,
            EditorFrameResponse::Ack {
                doc_id: doc_id.clone(),
                rev: 1,
            }
        );
        assert_eq!(
            ok_vp.as_ref().map(|v| v.lines.len()),
            Some(2),
            "expected two viewport lines"
        );

        let (zero_save, _) = state.handle_request(EditorFrameRequest::Save {
            doc_id: doc_id.clone(),
            expected_blake3: [0u8; 32],
        })?;
        assert!(matches!(
            zero_save,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));

        let (ok_save, _) = state.handle_request(EditorFrameRequest::Save {
            doc_id: doc_id.clone(),
            expected_blake3: [0xAB; 32],
        })?;
        assert_eq!(ok_save, EditorFrameResponse::Ack { doc_id, rev: 1 });

        let (bad_goto, _) = state.handle_request(EditorFrameRequest::GotoQuery {
            query: String::new(),
        })?;
        assert!(matches!(
            bad_goto,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        let (ok_goto, _) = state.handle_request(EditorFrameRequest::GotoQuery {
            query: "main.rs:1".to_owned(),
        })?;
        assert!(matches!(ok_goto, EditorFrameResponse::Ack { .. }));

        let (bad_macro, _) = state.handle_request(EditorFrameRequest::PlayMacro {
            macro_name: "bad\u{202E}name".to_owned(),
        })?;
        assert!(matches!(
            bad_macro,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        let (ok_macro, _) = state.handle_request(EditorFrameRequest::PlayMacro {
            macro_name: "trim_eol".to_owned(),
        })?;
        assert!(matches!(ok_macro, EditorFrameResponse::Ack { .. }));
        Ok(())
    }

    #[test]
    fn rejects_abs_and_drive_paths_ansi_split_secrets_and_blank_queries_or_macros()
    -> Result<(), MobileError> {
        let mut state = MobileEditorFrameState::new();
        for bad in [
            "/etc/passwd",
            "C:/Windows/win.ini",
            "src/CON.rs",
            "src/a.rs.",
            " src/a.rs ",
        ] {
            let (resp, vp) = state.handle_request(EditorFrameRequest::Open {
                path: bad.to_owned(),
            })?;
            assert!(
                matches!(
                    resp,
                    EditorFrameResponse::Error {
                        code: EDITOR_ERR_INVALID_ARG,
                        ..
                    }
                ),
                "expected reject for {bad:?}"
            );
            assert!(vp.is_none());
        }

        let (open_resp, _) = state.handle_request(EditorFrameRequest::Open {
            path: "src/lib.rs".to_owned(),
        })?;
        let doc_id = match open_resp {
            EditorFrameResponse::Ack { doc_id, .. } => doc_id,
            other => panic!("unexpected open: {other:?}"),
        };
        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id,
                base_rev: 0,
                op_bytes: b"ghp_\x1b[31m1234567890abcdefghijklmnop".to_vec(),
            }),
            Err(MobileError::SecretBlocked)
        );
        assert_eq!(
            state.handle_request(EditorFrameRequest::GotoQuery {
                query: "ghp_1234567890abcdefghijklmnop".to_owned(),
            }),
            Err(MobileError::SecretBlocked)
        );
        let (blank_q, _) = state.handle_request(EditorFrameRequest::GotoQuery {
            query: "   ".to_owned(),
        })?;
        assert!(matches!(
            blank_q,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        let (trav_macro, _) = state.handle_request(EditorFrameRequest::PlayMacro {
            macro_name: "../evil".to_owned(),
        })?;
        assert!(matches!(
            trav_macro,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        Ok(())
    }
}
