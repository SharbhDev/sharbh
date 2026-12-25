//! Pure-Rust zero-GPL grapheme-to-phoneme backend (`loqui-g2p` seam, `VOC-07`).
//!
//! Ships zero `espeak-ng` or `GPL` runtime linkage.

use crate::VoiceError;

/// Maximum input character length accepted by [`G2pBackend::phonemize`].
pub const MAX_G2P_INPUT_CHARS: usize = 8_192;

/// First-party grapheme-to-phoneme trait isolating `srx-voice` from external lexicons.
pub trait G2pBackend: Send + Sync {
    fn engine_name(&self) -> &'static str;
    fn phonemize(&self, text: &str) -> Result<Vec<String>, VoiceError>;
}

/// Pure-Rust zero-GPL lexicon + deterministic English letter-to-sound OOV fallback.
#[derive(Debug, Default, Clone, Copy)]
pub struct LoquiCompatibleG2p;

impl LoquiCompatibleG2p {
    /// Creates a new pure-Rust G2P converter.
    pub const fn new() -> Self {
        Self
    }
}

fn lexicon_lookup(word: &str) -> Option<&'static str> {
    match word {
        "sharbh" => Some("SH AA R B"),
        "rust" => Some("R AH S T"),
        "cargo" => Some("K AA R G OW"),
        "srx" => Some("EH S AA R EH K S"),
        "onnx" => Some("AA N EH K S"),
        "cedar" => Some("S IY D ER"),
        "voice" => Some("V OY S"),
        "build" => Some("B IH L D"),
        "check" => Some("CH EH K"),
        "test" => Some("T EH S T"),
        "pass" => Some("P AE S"),
        "passed" => Some("P AE S T"),
        "fail" => Some("F EY L"),
        "failed" => Some("F EY L D"),
        "ready" => Some("R EH D IY"),
        "push" => Some("P UH SH"),
        "diff" => Some("D IH F"),
        "plan" => Some("P L AE N"),
        "task" => Some("T AE S K"),
        "done" => Some("D AH N"),
        "open" => Some("OW P AH N"),
        "close" => Some("K L OW Z"),
        "error" => Some("EH R ER"),
        "warning" => Some("W AO R N IH NG"),
        _ => None,
    }
}

fn oov_phonemize(word: &str) -> Vec<String> {
    let chars: Vec<char> = word.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();
        let (sym, step) = match (ch, next) {
            ('s', Some('h')) => ("SH", 2),
            ('c', Some('h')) => ("CH", 2),
            ('t', Some('h')) => ("TH", 2),
            ('n', Some('g')) => ("NG", 2),
            ('p', Some('h')) => ("F", 2),
            ('e', Some('e')) => ("IY", 2),
            ('o', Some('o')) => ("UW", 2),
            ('a', _) => ("AE", 1),
            ('e', _) => ("EH", 1),
            ('i', _) => ("IH", 1),
            ('o', _) => ("AA", 1),
            ('u', _) => ("AH", 1),
            ('b', _) => ("B", 1),
            ('c', _) | ('k', _) => ("K", 1),
            ('d', _) => ("D", 1),
            ('f', _) => ("F", 1),
            ('g', _) => ("G", 1),
            ('h', _) => ("HH", 1),
            ('j', _) => ("JH", 1),
            ('l', _) => ("L", 1),
            ('m', _) => ("M", 1),
            ('n', _) => ("N", 1),
            ('p', _) => ("P", 1),
            ('q', _) => ("K", 1),
            ('r', _) => ("R", 1),
            ('s', _) => ("S", 1),
            ('t', _) => ("T", 1),
            ('v', _) => ("V", 1),
            ('w', _) => ("W", 1),
            ('x', _) => ("K S", 1),
            ('y', _) => ("Y", 1),
            ('z', _) => ("Z", 1),
            _ => ("", 1),
        };
        if !sym.is_empty() {
            for part in sym.split(' ') {
                out.push(part.to_owned());
            }
        }
        i += step;
    }
    out
}

impl G2pBackend for LoquiCompatibleG2p {
    fn engine_name(&self) -> &'static str {
        "loqui-compatible-pure-rust"
    }

    fn phonemize(&self, text: &str) -> Result<Vec<String>, VoiceError> {
        if text.len() > MAX_G2P_INPUT_CHARS * 4 || text.chars().count() > MAX_G2P_INPUT_CHARS {
            return Err(VoiceError::InvalidInput {
                detail: format!("G2P input exceeds {MAX_G2P_INPUT_CHARS} chars"),
            });
        }
        if text
            .chars()
            .any(|c| (c.is_control() && c != '\n' && c != '\t') || crate::is_invisible_format(c))
        {
            return Err(VoiceError::InvalidInput {
                detail: "G2P input contains disallowed control characters".to_owned(),
            });
        }
        let mut phonemes = Vec::new();
        for token in text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
            let clean = token.trim_matches('-').to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            let before_len = phonemes.len();
            for sub in clean.split(['_', '-']).filter(|s| !s.is_empty()) {
                if let Some(entry) = lexicon_lookup(sub) {
                    phonemes.extend(entry.split(' ').map(str::to_owned));
                } else {
                    phonemes.extend(oov_phonemize(sub));
                }
            }
            if phonemes.len() > before_len {
                phonemes.push("SP".to_owned());
            }
        }
        if phonemes.last().is_some_and(|p| p == "SP") {
            let _ = phonemes.pop();
        }
        Ok(phonemes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digit_only_and_non_latin_tokens_do_not_emit_duplicate_or_bare_pauses()
    -> Result<(), VoiceError> {
        let g2p = LoquiCompatibleG2p::new();
        assert!(g2p.phonemize("123 456 789")?.is_empty());
        let mixed = g2p.phonemize("rust 123 test")?;
        let sp_count = mixed.iter().filter(|p| p.as_str() == "SP").count();
        assert_eq!(sp_count, 1);
        assert_eq!(mixed.first().map(String::as_str), Some("R"));
        assert_eq!(mixed.last().map(String::as_str), Some("T"));
        Ok(())
    }
}
