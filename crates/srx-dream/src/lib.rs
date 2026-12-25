#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Offline self-refine worker backed by `Bucket D` verification and `srx-oracle` (`FF-040`).

pub mod budget;
pub mod ledger;
pub mod redact;
pub mod worker;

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

pub use budget::{
    DreamBudget, DreamBudgetTracker, DreamError, MAX_DREAM_ORACLE_PROBES_CAP, MAX_DREAM_ROUNDS_CAP,
    MAX_DREAM_STALL_CAP, MAX_DREAM_TOKENS_CAP, MAX_DREAM_WALL_MS_CAP, MAX_SCORE_MILLI, StopReason,
};
pub use ledger::{DreamJournalRecord, DreamLedger, DreamRecoveryState, MAX_DREAM_LEDGER_BYTES};
pub use redact::{
    CandidateProposal, FORBIDDEN_PROMPT_KEYS, MAX_CANDIDATE_ID_BYTES, MAX_DIFF_SUMMARY_BYTES,
    MAX_METADATA_ENTRIES, MAX_METADATA_KEY_BYTES, MAX_METADATA_VALUE_BYTES, compute_prompt_digest,
    sanitize_proposal_for_admission,
};
pub use worker::{
    CandidateProposer, DeterministicVerifier, DreamRunConfig, DreamRunSummary, DreamWorker,
    RoundContext,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_format_blocks_line_separators_and_hangul_filler() {
        for ch in ['\u{2028}', '\u{2029}', '\u{3164}', '\u{E0001}'] {
            assert!(
                is_invisible_format(ch),
                "expected blocked: U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_format('a'));
    }
}
