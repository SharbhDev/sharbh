#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Offline local developer voice dictation and TTS over `srx-onnx` (`FF-107`).
//!
//! Ships zero `GPL`/`espeak-ng` linkage, zero cloud audio uploads, zeroized PCM
//! rings, half-duplex `ResourceGrant` leases, and `P-03` `ActionRisk` barriers.

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

pub mod g2p;
pub mod manifest;
pub mod safety;
pub mod speech;
pub mod vad;

pub use g2p::{G2pBackend, LoquiCompatibleG2p, MAX_G2P_INPUT_CHARS};
pub use manifest::{
    MAX_VOICE_MANIFEST_ARTIFACTS, VoiceError, VoiceModelArtifact, VoiceModelManifest,
    ensure_offline_audio_boundary, validate_weight_license, verify_voice_manifest,
};
pub use safety::{VoiceActionVerdict, VoiceTranscriptDraft, evaluate_voice_action_barrier};
pub use speech::{
    HalfDuplexLeaseGuard, MAX_STT_AUDIO_SAMPLES, MAX_TRANSCRIPT_BYTES, MAX_TTS_PHONEMES,
    MAX_VOICE_VOCAB_TERMS, OfflineKokoroPipeline, OfflineParakeetPipeline, SttPipeline,
    TtsPipeline, rerank_transcript_with_vocab,
};
pub use vad::{
    BARGE_IN_ONSET_FRAMES, IDLE_MIC_CLOSE_NS, MAX_PREROLL_SAMPLES, PcmPreRollRing,
    SileroCompatibleVad, VAD_FRAME_SAMPLES, VOICE_SAMPLE_RATE_HZ, VadEngine, VoiceState,
    VoiceVadController,
};

#[cfg(test)]
mod invisible_format_tests {
    use super::is_invisible_format;

    #[test]
    fn blocks_hangul_filler_and_invisible_format_chars() {
        assert!(is_invisible_format('\u{3164}'));
        assert!(is_invisible_format('\u{115F}'));
        assert!(is_invisible_format('\u{1160}'));
        assert!(is_invisible_format('\u{FFA0}'));
        assert!(is_invisible_format('\u{200B}'));
        assert!(is_invisible_format('\u{202E}'));
        assert!(!is_invisible_format('a'));
        assert!(!is_invisible_format(' '));
    }
}
