#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Isolated blind holdout oracle barrier (`srx-oracle`, `specs/pty.md`).

pub mod barrier;
pub mod custody;
pub mod probe;
pub mod store;
pub mod types;

pub(crate) const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub(crate) fn sanitize_oracle_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() || is_invisible_format(c) => continue,
            c => c,
        };
        if out.len().saturating_add(mapped.len_utf8()) > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out
}

pub use barrier::LocalOracleBarrier;
pub use custody::{
    MAX_CUSTODY_DEPTH, MAX_CUSTODY_FILE_BYTES, MAX_CUSTODY_FILES, MAX_CUSTODY_TOTAL_BYTES,
    walk_tree_custody,
};
pub use probe::{
    BoundedCommandProbe, DEFAULT_PROBE_OUTPUT_BYTES, DEFAULT_PROBE_TIMEOUT_MS, MAX_PROBE_ARG_BYTES,
    MAX_PROBE_ARGS, MAX_PROBE_OUTPUT_BYTES, MAX_PROBE_PROGRAM_BYTES, MAX_PROBE_TIMEOUT_MS,
    MIN_PROBE_OUTPUT_BYTES, classify_exit_code,
};
pub use store::{MAX_RECEIPT_QUERY_LIMIT, ORACLE_V1_DDL, OracleStore};
pub use types::{
    AuditorView, AuthorView, CustodyEntry, EvalUtc, HoldoutProbe, MAX_AUTHOR_VIEW_BYTES,
    OracleBarrier, OracleError, OracleReceipt, ProbeLiveness, ProbeRunOutcome,
    decode_author_view_json,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oracle_sanitizer_strips_line_separators_and_hangul_filler() {
        for ch in ['\u{2028}', '\u{2029}', '\u{3164}', '\u{E0001}'] {
            assert!(
                is_invisible_format(ch),
                "expected blocked: U+{:04X}",
                ch as u32
            );
        }
        let cleaned = sanitize_oracle_text("ok\u{2028}\u{2029}\u{3164}done", 64);
        assert_eq!(cleaned, "okdone");
    }
}
