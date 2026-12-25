//! Zeroized PCM pre-roll ring, 4-state voice status, offline VAD, and 2-frame barge-in (`VOC-05`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical mono PCM capture rate in Hz.
pub const VOICE_SAMPLE_RATE_HZ: u32 = 16_000;
/// Canonical VAD frame width (`32 ms` at `16 kHz`).
pub const VAD_FRAME_SAMPLES: usize = 512;
/// Maximum pre-roll capture ring capacity (`10 s` at `16 kHz`).
pub const MAX_PREROLL_SAMPLES: usize = 160_000;
/// Auto-close idle microphone handle after `5 min` of silence.
pub const IDLE_MIC_CLOSE_NS: i64 = 5 * 60 * 1_000_000_000;
/// Consecutive speech frames (`64 ms`) required to trigger barge-in zero-fill.
pub const BARGE_IN_ONSET_FRAMES: u8 = 2;

/// Four unmistakable microphone status states (`brand/ICONOGRAPHY.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoiceState {
    VoiceOff,
    VoiceVadStandby,
    VoiceWakingModel,
    VoiceMicLive,
}

impl VoiceState {
    /// Returns the canonical glyph ID so capturing states never show `mic-off`.
    pub const fn glyph_id(self) -> &'static str {
        match self {
            Self::VoiceOff => "mic-off",
            Self::VoiceVadStandby => "ear",
            Self::VoiceWakingModel => "loader-circle",
            Self::VoiceMicLive => "mic",
        }
    }

    /// Returns true while the microphone handle is open.
    pub const fn is_capturing(self) -> bool {
        !matches!(self, Self::VoiceOff)
    }
}

/// Bounded PCM ring buffer zeroized unconditionally on clear or drop (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PcmPreRollRing {
    buf: Vec<i16>,
    cap: usize,
    head: usize,
    len: usize,
}

impl PcmPreRollRing {
    /// Allocates a bounded pre-roll ring clamped to [`MAX_PREROLL_SAMPLES`].
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_PREROLL_SAMPLES);
        Self {
            buf: vec![0i16; cap],
            cap,
            head: 0,
            len: 0,
        }
    }

    /// Returns the number of live samples stored in the ring.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns true when the ring holds zero live samples.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Pushes one PCM frame, overwriting oldest samples once full.
    pub fn push_frame(&mut self, frame: &[i16]) {
        let tail = if frame.len() > self.cap {
            &frame[frame.len() - self.cap..]
        } else {
            frame
        };
        for &sample in tail {
            let write_idx = (self.head + self.len) % self.cap;
            if self.len < self.cap {
                self.buf[write_idx] = sample;
                self.len += 1;
            } else {
                self.buf[self.head] = sample;
                self.head = (self.head + 1) % self.cap;
            }
        }
    }

    /// Drains all samples in chronological order while zeroizing underlying ring slots.
    pub fn drain_zeroized(&mut self) -> Vec<i16> {
        let mut out = Vec::with_capacity(self.len);
        for i in 0..self.len {
            let idx = (self.head + i) % self.cap;
            out.push(self.buf[idx]);
            self.buf[idx].zeroize();
        }
        self.head = 0;
        self.len = 0;
        out
    }

    /// Wipes every PCM sample in memory immediately.
    pub fn clear_and_zeroize(&mut self) {
        self.buf.zeroize();
        self.head = 0;
        self.len = 0;
    }
}

/// First-party VAD trait isolating callers from `Silero` ONNX runtime details.
pub trait VadEngine: Send {
    fn detect_speech_frame(&mut self, frame: &[i16]) -> bool;
    fn reset(&mut self);
}

/// Deterministic pure-Rust offline RMS + zero-crossing detector (`Silero` seam).
#[derive(Debug, Clone)]
pub struct SileroCompatibleVad {
    rms_threshold: f64,
    max_zcr: f64,
}

impl Default for SileroCompatibleVad {
    fn default() -> Self {
        Self {
            rms_threshold: 450.0,
            max_zcr: 0.45,
        }
    }
}

impl SileroCompatibleVad {
    /// Constructs a detector with explicit RMS amplitude and zero-crossing thresholds.
    pub fn new(rms_threshold: f64, max_zcr: f64) -> Self {
        let rms_threshold = if rms_threshold.is_finite() {
            rms_threshold.max(1.0)
        } else {
            450.0
        };
        let max_zcr = if max_zcr.is_finite() {
            max_zcr.clamp(0.01, 1.0)
        } else {
            0.45
        };
        Self {
            rms_threshold,
            max_zcr,
        }
    }
}

impl VadEngine for SileroCompatibleVad {
    fn detect_speech_frame(&mut self, frame: &[i16]) -> bool {
        if frame.is_empty() {
            return false;
        }
        let mut sum_sq = 0.0_f64;
        let mut crossings = 0usize;
        let mut prev_pos = frame[0] >= 0;
        for &sample in frame {
            let s = f64::from(sample);
            sum_sq += s * s;
            let pos = sample >= 0;
            if pos != prev_pos {
                crossings += 1;
                prev_pos = pos;
            }
        }
        let rms = (sum_sq / frame.len() as f64).sqrt();
        let zcr = crossings as f64 / frame.len() as f64;
        rms >= self.rms_threshold && zcr <= self.max_zcr
    }

    fn reset(&mut self) {}
}

/// Coordinates 4-state microphone lifecycle, 5-minute silence auto-close, and barge-in zero-fill.
pub struct VoiceVadController<V: VadEngine> {
    vad: V,
    state: VoiceState,
    last_voice_ns: i64,
    consecutive_speech_frames: u8,
    pub barge_in: Arc<AtomicBool>,
}

impl<V: VadEngine> VoiceVadController<V> {
    /// Initializes a controller in [`VoiceState::VoiceOff`] with zero open microphone handle.
    pub fn new(vad: V) -> Self {
        Self {
            vad,
            state: VoiceState::VoiceOff,
            last_voice_ns: 0,
            consecutive_speech_frames: 0,
            barge_in: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns the active [`VoiceState`].
    pub fn state(&self) -> VoiceState {
        self.state
    }

    /// Enters standby VAD mode at `now_ns`.
    pub fn enter_standby(&mut self, now_ns: i64) {
        self.state = VoiceState::VoiceVadStandby;
        self.last_voice_ns = now_ns;
        self.consecutive_speech_frames = 0;
        self.barge_in.store(false, Ordering::Release);
    }

    /// Closes the microphone immediately and clears detector state.
    pub fn close_mic(&mut self, ring: &mut PcmPreRollRing) {
        self.state = VoiceState::VoiceOff;
        self.consecutive_speech_frames = 0;
        self.barge_in.store(false, Ordering::Release);
        self.vad.reset();
        ring.clear_and_zeroize();
    }

    /// Processes one audio frame, updating barge-in after `BARGE_IN_ONSET_FRAMES` and idle close.
    pub fn process_frame(
        &mut self,
        frame: &[i16],
        ring: &mut PcmPreRollRing,
        now_ns: i64,
    ) -> VoiceState {
        if !self.state.is_capturing() {
            return self.state;
        }
        ring.push_frame(frame);
        if self.vad.detect_speech_frame(frame) {
            self.last_voice_ns = now_ns;
            self.consecutive_speech_frames = self.consecutive_speech_frames.saturating_add(1);
            if self.consecutive_speech_frames >= BARGE_IN_ONSET_FRAMES {
                self.barge_in.store(true, Ordering::Release);
                self.state = VoiceState::VoiceMicLive;
            } else if self.state == VoiceState::VoiceVadStandby {
                self.state = VoiceState::VoiceWakingModel;
            }
        } else {
            self.consecutive_speech_frames = 0;
            // Re-anchor idle timer if wall-clock steps backward so auto-close cannot stall.
            if now_ns < self.last_voice_ns {
                self.last_voice_ns = now_ns;
            }
            if now_ns.saturating_sub(self.last_voice_ns) >= IDLE_MIC_CLOSE_NS {
                self.close_mic(ring);
            }
        }
        self.state
    }

    /// Immediately zero-fills queued TTS output samples when barge-in is latched (`VOC-05`).
    pub fn apply_barge_in_zero_fill(&self, tts_out: &mut [i16]) -> bool {
        if self.barge_in.load(Ordering::Acquire) {
            tts_out.fill(0);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_regression_reanchors_idle_mic_close_timer() {
        let mut ctrl = VoiceVadController::new(SileroCompatibleVad::default());
        let mut ring = PcmPreRollRing::new(VAD_FRAME_SAMPLES);
        let silent = vec![0i16; VAD_FRAME_SAMPLES];

        // Start at a future-skewed timestamp, then step clock backward.
        ctrl.enter_standby(10_000_000_000_000);
        assert_eq!(
            ctrl.process_frame(&silent, &mut ring, 1_000),
            VoiceState::VoiceVadStandby
        );
        // After IDLE_MIC_CLOSE_NS from the re-anchored clock, mic auto-closes and wipes ring.
        assert_eq!(
            ctrl.process_frame(&silent, &mut ring, 1_000 + IDLE_MIC_CLOSE_NS),
            VoiceState::VoiceOff
        );
        assert!(ring.is_empty());
    }
}
