#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Offline local developer voice dictation and TTS over `srx-onnx` (`FF-107`).
//!
//! Ships zero `GPL`/`espeak-ng` linkage, zero cloud audio uploads, zeroized PCM
//! rings, half-duplex `ResourceGrant` leases, and `P-03` `ActionRisk` barriers.

pub(crate) use srx_proto::is_invisible_format;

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
pub use safety::{
    VoiceActionVerdict, VoiceTranscriptDraft, evaluate_voice_action_barrier,
    evaluate_xr_intent_proposal,
};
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
