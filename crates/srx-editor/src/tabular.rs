//! Bounded streaming CSV/TSV tabular previewer with formula-injection neutralization (`FF-049`).

use crate::markdown::is_unsafe_invisible_or_bidi;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum input bytes scanned per window call (`16 MiB`).
pub const MAX_TABULAR_SCAN_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of columns parsed per row.
pub const MAX_TABULAR_COLS: usize = 256;
/// Maximum raw byte length kept per cell (`8 KiB`).
pub const MAX_TABULAR_CELL_BYTES: usize = 8_192;
/// Maximum number of data rows returned in one preview window.
pub const MAX_TABULAR_WINDOW_ROWS: usize = 500;

/// Supported delimiter for tabular previews.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TabularDelimiter {
    Csv,
    Tsv,
}

impl TabularDelimiter {
    fn as_byte(self) -> u8 {
        match self {
            Self::Csv => b',',
            Self::Tsv => b'\t',
        }
    }
}

/// One parsed cell with formula-prefix neutralization and truncation flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabularCell {
    pub raw: String,
    pub display: String,
    pub formula_neutralized: bool,
    pub truncated: bool,
}

/// Bounded row window returned by [`parse_tabular_window`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabularWindow {
    pub headers: Vec<TabularCell>,
    pub rows: Vec<Vec<TabularCell>>,
    pub offset_row: usize,
    pub total_rows_scanned: usize,
    pub truncated_file: bool,
}

/// Errors returned by [`parse_tabular_window`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TabularError {
    #[error("tabular column count exceeds {MAX_TABULAR_COLS}")]
    TooManyColumns,
    #[error("unterminated quoted field in tabular input")]
    UnterminatedQuote,
}

fn is_extended_invisible(ch: char) -> bool {
    is_unsafe_invisible_or_bidi(ch)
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

fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if (is_osc && c == '\x07') || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if ch == '\u{009D}' {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_cell(raw: String, truncated: bool) -> TabularCell {
    let starts_ctrl = raw
        .chars()
        .next()
        .is_some_and(|ch| matches!(ch, '\t' | '\r' | '\n'));
    let stripped = strip_ansi_sequences(&raw);
    let trimmed = stripped.trim_start_matches(|c: char| {
        c.is_whitespace() || c.is_control() || is_extended_invisible(c)
    });
    let dangerous = starts_ctrl
        || trimmed
            .chars()
            .next()
            .is_some_and(|ch| matches!(ch, '=' | '+' | '-' | '@' | '|'));
    if dangerous {
        TabularCell {
            display: format!("'{raw}"),
            raw,
            formula_neutralized: true,
            truncated,
        }
    } else {
        TabularCell {
            display: raw.clone(),
            raw,
            formula_neutralized: false,
            truncated,
        }
    }
}

/// Parses an RFC-4180 CSV/TSV preview window with bounded memory and zero formula evaluation.
///
/// The first row populates `headers`. `offset_row` and `limit_rows` select data rows.
pub fn parse_tabular_window(
    input: &str,
    delimiter: TabularDelimiter,
    offset_row: usize,
    limit_rows: usize,
) -> Result<TabularWindow, TabularError> {
    let effective_limit = limit_rows.min(MAX_TABULAR_WINDOW_ROWS);
    let truncated_file = input.len() > MAX_TABULAR_SCAN_BYTES;
    let slice_end = if truncated_file {
        let mut end = MAX_TABULAR_SCAN_BYTES;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        end
    } else {
        input.len()
    };
    let bytes = &input.as_bytes()[..slice_end];
    let delim = delimiter.as_byte();

    let mut headers: Vec<TabularCell> = Vec::new();
    let mut rows: Vec<Vec<TabularCell>> = Vec::with_capacity(effective_limit.min(64));
    let mut total_rows_scanned = 0usize;
    let mut saw_header = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let mut current_row: Vec<TabularCell> = Vec::new();
        loop {
            if current_row.len() >= MAX_TABULAR_COLS {
                return Err(TabularError::TooManyColumns);
            }
            let mut field = Vec::new();
            let mut cell_truncated = false;
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                            push_bounded(&mut field, b'"', &mut cell_truncated);
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        push_bounded(&mut field, bytes[i], &mut cell_truncated);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(TabularError::UnterminatedQuote);
                }
                // Consume trailing non-delimiter bytes up to delimiter or newline.
                while i < bytes.len() && bytes[i] != delim && bytes[i] != b'\n' && bytes[i] != b'\r'
                {
                    i += 1;
                }
            } else {
                while i < bytes.len() && bytes[i] != delim && bytes[i] != b'\n' && bytes[i] != b'\r'
                {
                    push_bounded(&mut field, bytes[i], &mut cell_truncated);
                    i += 1;
                }
            }

            let raw = String::from_utf8_lossy(&field).into_owned();
            current_row.push(sanitize_cell(raw, cell_truncated));

            if i < bytes.len() && bytes[i] == delim {
                i += 1;
                if i == bytes.len() {
                    if current_row.len() >= MAX_TABULAR_COLS {
                        return Err(TabularError::TooManyColumns);
                    }
                    current_row.push(sanitize_cell(String::new(), false));
                    break;
                }
                continue;
            }
            if i < bytes.len() && bytes[i] == b'\r' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'\n' {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            break;
        }

        if !saw_header {
            headers = current_row;
            saw_header = true;
        } else {
            let data_idx = total_rows_scanned;
            total_rows_scanned = total_rows_scanned.saturating_add(1);
            if data_idx >= offset_row && rows.len() < effective_limit {
                rows.push(current_row);
            }
        }
    }

    Ok(TabularWindow {
        headers,
        rows,
        offset_row,
        total_rows_scanned,
        truncated_file,
    })
}

fn push_bounded(buf: &mut Vec<u8>, b: u8, truncated: &mut bool) {
    if buf.len() < MAX_TABULAR_CELL_BYTES {
        buf.push(b);
    } else {
        *truncated = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralizes_ansi_and_unicode_tag_prefixed_formulas_and_caps_trailing_delimiter()
    -> Result<(), TabularError> {
        let csv = "h\n\"\x1b[31m=CMD|x\"\n\"\u{E0041}+1\"\n";
        let win = parse_tabular_window(csv, TabularDelimiter::Csv, 0, 10)?;
        assert_eq!(win.rows.len(), 2);
        for row in &win.rows {
            assert!(row[0].formula_neutralized);
            assert!(row[0].display.starts_with('\''));
        }

        let too_many_with_trailing = format!("{},", vec!["x"; MAX_TABULAR_COLS].join(","));
        assert!(matches!(
            parse_tabular_window(&too_many_with_trailing, TabularDelimiter::Csv, 0, 10),
            Err(TabularError::TooManyColumns)
        ));
        Ok(())
    }
}
