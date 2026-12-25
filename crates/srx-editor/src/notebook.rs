//! Trust-gated Jupyter notebook viewer and kernel spawn verifier (`FF-054`).
//!
//! Opens every notebook read-only with sanitized outputs and requires an
//! explicit, unexpired BLAKE3-pinned [`NotebookTrustGrant`] before kernel spawn.

use crate::markdown::{is_unsafe_invisible_or_bidi, neutralize_unsafe_links, strip_raw_html};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Maximum accepted `.ipynb` byte length (`8 MiB`).
pub const MAX_NOTEBOOK_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of cells parsed from one notebook.
pub const MAX_NOTEBOOK_CELLS: usize = 512;
/// Maximum number of outputs retained per notebook cell.
pub const MAX_OUTPUTS_PER_CELL: usize = 64;
/// Maximum byte size kept for a single sanitized cell output (`256 KiB`).
pub const MAX_CELL_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_KERNEL_NAME_BYTES: usize = 128;
const MAX_GRANT_ISSUER_BYTES: usize = 256;
const MAX_CELL_ID_BYTES: usize = 128;

/// Supported Jupyter cell types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotebookCellKind {
    Markdown,
    Code,
    Raw,
}

/// Sanitized output attached to a [`NotebookCell`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizedCellOutput {
    pub mime: String,
    pub text: String,
    pub html_stripped: bool,
    pub ansi_stripped: bool,
}

/// One parsed notebook cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotebookCell {
    pub id: String,
    pub kind: NotebookCellKind,
    pub source: String,
    pub outputs: Vec<SanitizedCellOutput>,
}

/// Parsed, sanitized, read-only Jupyter notebook document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotebookDocument {
    pub nbformat: u32,
    pub kernel_name: String,
    pub cells: Vec<NotebookCell>,
    pub content_blake3: [u8; 32],
    pub read_only: bool,
}

/// Explicit trust grant required before spawning a notebook kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotebookTrustGrant {
    pub notebook_blake3: [u8; 32],
    pub granted_by: String,
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
}

/// Verified sandboxed kernel spawn plan returned only after trust validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelSpawnPlan {
    pub kernel_name: String,
    pub notebook_blake3: [u8; 32],
    pub sandbox_tier: u8,
    pub zero_network: bool,
}

/// Errors returned by [`NotebookDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum NotebookError {
    #[error("notebook exceeds {MAX_NOTEBOOK_BYTES} bytes")]
    TooLarge,
    #[error("notebook cell count exceeds {MAX_NOTEBOOK_CELLS}")]
    TooManyCells,
    #[error("invalid notebook JSON: {detail}")]
    InvalidFormat { detail: String },
    #[error("notebook kernel spawn denied: missing explicit trust grant")]
    TrustRequired,
    #[error("notebook trust grant digest mismatch")]
    TrustDigestMismatch,
    #[error("notebook trust grant issuer is empty")]
    TrustIssuerEmpty,
    #[error("notebook trust grant is expired or not yet valid")]
    TrustExpired,
}

impl NotebookDocument {
    /// Parses an `.ipynb` document read-only with HTML/script/ANSI output sanitization.
    pub fn parse_ipynb(raw: &str) -> Result<Self, NotebookError> {
        if raw.len() > MAX_NOTEBOOK_BYTES {
            return Err(NotebookError::TooLarge);
        }
        let val: Value = serde_json::from_str(raw).map_err(|e| NotebookError::InvalidFormat {
            detail: e.to_string(),
        })?;
        let nbformat = val
            .get("nbformat")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(4);
        let kernel_name = match val
            .get("metadata")
            .and_then(|m| m.get("kernelspec"))
            .and_then(|k| k.get("name"))
            .and_then(Value::as_str)
        {
            Some(raw_name) => {
                if !is_valid_kernel_name(raw_name) {
                    return Err(NotebookError::InvalidFormat {
                        detail: "invalid kernelspec name".to_owned(),
                    });
                }
                raw_name.to_owned()
            }
            None => "python3".to_owned(),
        };
        let raw_cells = val.get("cells").and_then(Value::as_array).ok_or_else(|| {
            NotebookError::InvalidFormat {
                detail: "missing `cells` array".to_owned(),
            }
        })?;
        if raw_cells.len() > MAX_NOTEBOOK_CELLS {
            return Err(NotebookError::TooManyCells);
        }

        let mut cells = Vec::with_capacity(raw_cells.len());
        for (idx, cell) in raw_cells.iter().enumerate() {
            let id = cell
                .get("id")
                .and_then(Value::as_str)
                .map(sanitize_cell_id)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("cell-{idx}"));
            let kind = match cell
                .get("cell_type")
                .and_then(Value::as_str)
                .unwrap_or("raw")
            {
                "markdown" => NotebookCellKind::Markdown,
                "code" => NotebookCellKind::Code,
                _ => NotebookCellKind::Raw,
            };
            let source = join_nb_text(cell.get("source"));
            let outputs = cell
                .get("outputs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .take(MAX_OUTPUTS_PER_CELL)
                        .filter_map(sanitize_output)
                        .collect()
                })
                .unwrap_or_default();
            cells.push(NotebookCell {
                id,
                kind,
                source,
                outputs,
            });
        }

        let content_blake3 = *blake3::hash(raw.as_bytes()).as_bytes();
        Ok(Self {
            nbformat,
            kernel_name,
            cells,
            content_blake3,
            read_only: true,
        })
    }

    /// Fails closed unless `grant` is present, unexpired, non-empty issuer, and pinned to this notebook digest.
    pub fn authorize_kernel_spawn(
        &self,
        grant: Option<&NotebookTrustGrant>,
        now_ns: u64,
    ) -> Result<KernelSpawnPlan, NotebookError> {
        let Some(grant) = grant else {
            return Err(NotebookError::TrustRequired);
        };
        if !is_valid_kernel_name(&self.kernel_name) {
            return Err(NotebookError::InvalidFormat {
                detail: "invalid kernelspec name".to_owned(),
            });
        }
        if grant.granted_by.trim().is_empty() {
            return Err(NotebookError::TrustIssuerEmpty);
        }
        if grant.granted_by.len() > MAX_GRANT_ISSUER_BYTES
            || grant.granted_by.trim() != grant.granted_by
            || grant
                .granted_by
                .chars()
                .any(|c| c.is_control() || is_unsafe_invisible_or_bidi(c))
        {
            return Err(NotebookError::InvalidFormat {
                detail: "invalid trust grant issuer".to_owned(),
            });
        }
        let digest_diff = grant
            .notebook_blake3
            .iter()
            .zip(self.content_blake3.iter())
            .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));
        if grant.notebook_blake3 == [0u8; 32] || core::hint::black_box(digest_diff) != 0 {
            return Err(NotebookError::TrustDigestMismatch);
        }
        if now_ns < grant.issued_at_ns || now_ns >= grant.expires_at_ns {
            return Err(NotebookError::TrustExpired);
        }
        Ok(KernelSpawnPlan {
            kernel_name: self.kernel_name.clone(),
            notebook_blake3: self.content_blake3,
            sandbox_tier: 2,
            zero_network: true,
        })
    }
}

fn join_nb_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn sanitize_output(out: &Value) -> Option<SanitizedCellOutput> {
    let (mime, raw_text) = if let Some(text) = out.get("text") {
        ("text/plain".to_owned(), join_nb_text(Some(text)))
    } else if let Some(data) = out.get("data").and_then(Value::as_object) {
        if let Some(html) = data.get("text/html") {
            ("text/html".to_owned(), join_nb_text(Some(html)))
        } else if let Some(plain) = data.get("text/plain") {
            ("text/plain".to_owned(), join_nb_text(Some(plain)))
        } else {
            let first = data.iter().next()?;
            (first.0.clone(), join_nb_text(Some(first.1)))
        }
    } else {
        let tb = out.get("traceback")?;
        ("text/plain".to_owned(), join_nb_text(Some(tb)))
    };

    let (no_ansi, ansi_stripped) = strip_ansi_escapes(&raw_text);
    let (no_html, html_stripped) = strip_html_and_schemes(&no_ansi);
    let mut text = no_html;
    if text.len() > MAX_CELL_OUTPUT_BYTES {
        let mut end = MAX_CELL_OUTPUT_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let safe_mime = if html_stripped || !is_safe_output_mime(&mime) {
        "text/plain".to_owned()
    } else {
        mime
    };
    Some(SanitizedCellOutput {
        mime: safe_mime,
        text,
        html_stripped,
        ansi_stripped,
    })
}

fn is_safe_output_mime(mime: &str) -> bool {
    if mime.is_empty()
        || mime.len() > 128
        || mime.trim() != mime
        || mime
            .chars()
            .any(|c| c.is_control() || is_unsafe_invisible_or_bidi(c))
    {
        return false;
    }
    let lower = mime.to_ascii_lowercase();
    let essence = lower.split(';').next().unwrap_or("").trim();
    !matches!(
        essence,
        "text/html"
            | "application/javascript"
            | "text/javascript"
            | "application/ecmascript"
            | "image/svg+xml"
            | "application/xhtml+xml"
    )
}

fn is_valid_kernel_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_KERNEL_NAME_BYTES
        && !name.starts_with('-')
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn sanitize_cell_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_CELL_ID_BYTES));
    for ch in raw.chars() {
        if ch.is_control() || is_unsafe_invisible_or_bidi(ch) {
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > MAX_CELL_ID_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn skip_until_st(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    while let Some(next) = chars.next() {
        if (allow_bel && next == '\x07') || next == '\u{009C}' {
            break;
        }
        if next == '\x1b' && chars.peek() == Some(&'\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn skip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for next in chars.by_ref() {
        if ('@'..='~').contains(&next) {
            break;
        }
    }
}

fn strip_ansi_escapes(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut stripped = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            stripped = true;
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi(&mut chars);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_until_st(&mut chars, true);
                }
                Some('P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    skip_until_st(&mut chars, false);
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if ('\u{0080}'..='\u{009F}').contains(&ch) {
            stripped = true;
            match ch {
                '\u{009B}' => skip_csi(&mut chars),
                '\u{009D}' => skip_until_st(&mut chars, true),
                '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                    skip_until_st(&mut chars, false);
                }
                _ => {}
            }
            continue;
        }
        if (ch.is_control() && ch != '\n' && ch != '\t') || is_unsafe_invisible_or_bidi(ch) {
            stripped = true;
            continue;
        }
        out.push(ch);
    }
    (out, stripped)
}

fn strip_html_and_schemes(input: &str) -> (String, bool) {
    let (no_html, html_count) = strip_raw_html(input);
    let cleaned = neutralize_unsafe_links(&no_html);
    let stripped = html_count > 0 || cleaned != no_html;
    (cleaned, stripped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notebook_strips_c0_controls_downgrades_active_mime_and_falls_back_empty_cell_id()
    -> Result<(), NotebookError> {
        let nb = r#"{
            "nbformat": 4,
            "cells": [
                {
                    "id": "\u200B\u202E",
                    "cell_type": "code",
                    "source": "1+1",
                    "outputs": [
                        {
                            "data": {
                                "application/javascript": "safe\r\u0008alert(1)"
                            }
                        }
                    ]
                }
            ]
        }"#;
        let doc = NotebookDocument::parse_ipynb(nb)?;
        assert_eq!(doc.cells[0].id, "cell-0");
        assert_eq!(doc.cells[0].outputs[0].mime, "text/plain");
        assert_eq!(doc.cells[0].outputs[0].text, "safealert(1)");
        assert!(doc.cells[0].outputs[0].ansi_stripped);

        let untrimmed_grant = NotebookTrustGrant {
            notebook_blake3: doc.content_blake3,
            granted_by: " alice ".to_owned(),
            issued_at_ns: 1,
            expires_at_ns: 100,
        };
        assert!(
            doc.authorize_kernel_spawn(Some(&untrimmed_grant), 50)
                .is_err()
        );
        Ok(())
    }
}
