//! Audio/video pipeline (`Interop` `ffmpeg`/`ffprobe` + optional local `Kokoro-82M` TTS), WebVTT sync, and `8 MiB` cap.

use crate::deck::LoadedPitch;
use crate::error::PitchError;
use crate::svg_render::render_slide_frame_png;
use srx_research::sha256::sha256_hex;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard raw byte ceiling per Cloudflare Pages pitch media file (`8 MiB`).
pub const MAX_PAGES_MEDIA_BYTES: u64 = 8 * 1024 * 1024;
static MEDIA_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn read_temp_media_capped(path: &Path, label: &str) -> Result<Vec<u8>, PitchError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PitchError::ComplianceViolation(format!(
            "Rendered media '{label}' at '{}' must be a regular non-symlink file.",
            path.display()
        )));
    }
    let file = OpenOptions::new().read(true).open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_PAGES_MEDIA_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_PAGES_MEDIA_BYTES {
        return Err(PitchError::BudgetExceeded(format!(
            "Media artifact '{label}' exceeds 8 MiB ({MAX_PAGES_MEDIA_BYTES} bytes) cap."
        )));
    }
    Ok(buf)
}
const SOFT_VIDEO_CAP_BYTES: u64 = 7_800_000;
const VIDEO_FPS: u32 = 12;
const XFADE_DUR: f64 = 0.40;
const TAIL_PAD_SEC: &str = "0.55";

#[derive(Debug, Clone)]
pub struct RenderedMediaManifest {
    pub video_mp4: String,
    pub audio_m4a: Option<String>,
    pub audio_opus: Option<String>,
    pub captions_vtt: String,
    pub poster_png: String,
    pub silent_visual_only: bool,
}

/// Applies phonetic substitutions strictly for spoken TTS input without mutating canonical script/captions.
#[must_use]
pub fn prepare_tts_text(raw: &str) -> String {
    raw.replace("Sharbh", "Sharb")
        .replace("Shulni", "Shool-nee")
        .replace("Prangri", "Prahn-gree")
        .replace("Apache-2.0", "Apache 2 point 0")
        .replace("0.0.1", "0 point 0 point 1")
        .replace("512 MiB", "512 megabytes")
}

/// Renders deterministic WebVTT captions from `pitch/script.yaml` using scripted target durations.
#[must_use]
pub fn generate_webvtt(loaded: &LoadedPitch) -> String {
    let durations: Vec<f64> = loaded
        .script
        .slides
        .iter()
        .map(|s| s.duration_sec as f64)
        .collect();
    generate_webvtt_scaled(loaded, &durations)
}

/// Renders millisecond-accurate WebVTT captions scaled proportionally to actual per-slide audio durations.
#[must_use]
pub fn generate_webvtt_scaled(loaded: &LoadedPitch, actual_durations: &[f64]) -> String {
    let mut out = String::from("WEBVTT\n\n");
    let mut offset_ms: u64 = 0;
    let mut cue_num = 1usize;
    for (idx, sc) in loaded.script.slides.iter().enumerate() {
        let target_sec = (sc.duration_sec as f64).max(0.001);
        let actual_sec = actual_durations
            .get(idx)
            .copied()
            .filter(|d| d.is_finite() && *d > 0.0)
            .unwrap_or(target_sec);
        let actual_ms = (actual_sec * 1000.0).round() as u64;
        let scale = actual_sec / target_sec;
        for cue in &sc.captions {
            let start_ms = offset_ms + ((cue.start_sec as f64 * scale) * 1000.0).round() as u64;
            let raw_end_ms = offset_ms + ((cue.end_sec as f64 * scale) * 1000.0).round() as u64;
            let end_ms = raw_end_ms.min(offset_ms + actual_ms).max(start_ms + 1);
            let start = fmt_vtt_ts_ms(start_ms);
            let end = fmt_vtt_ts_ms(end_ms);
            let _ = writeln!(out, "{cue_num}\n{start} --> {end}\n{}\n", cue.text);
            cue_num += 1;
        }
        offset_ms = offset_ms.saturating_add(actual_ms);
    }
    out
}

fn fmt_vtt_ts_ms(total_ms: u64) -> String {
    let h = total_ms / 3_600_000;
    let m = (total_ms % 3_600_000) / 60_000;
    let s = (total_ms % 60_000) / 1000;
    let ms = total_ms % 1000;
    format!("{h:02}:{m:02}:{s:02}.{ms:03}")
}

/// Writes a recording guide mapping each slide to exact filenames and `script_sha256` keys.
pub fn write_recording_guide(loaded: &LoadedPitch, out_path: &Path) -> Result<(), PitchError> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut md = String::from(
        "# Sharbh Trinity Pitch — Narration Recording Guide\n\n\
Record founder voice clips or synthesize locally via `cargo xtask pitch synth-audio` (Kokoro-82M INT8, Apache-2.0).\n\
Use mono 48 kHz `.wav`, `.m4a`, or `.flac` clips named `<slide_id>-<sha12>.wav` (or `<slide_id>.wav`).\n\n\
| # | Slide ID | Target (s) | Key (`sha12`) | Narration Script |\n\
| :--- | :--- | ---: | :--- | :--- |\n",
    );
    for (idx, sc) in loaded.script.slides.iter().enumerate() {
        let sha12 = &sc.script_sha256[..12];
        let _ = writeln!(
            md,
            "| {} | `{}` | {} | `{sha12}` | {} |",
            idx + 1,
            sc.slide_id,
            sc.duration_sec,
            sc.narration.replace('|', "\\|")
        );
    }
    fs::write(out_path, md.as_bytes())?;
    Ok(())
}

/// Finds an audio clip for `slide_id` (preferring `<slide_id>-<sha12>.<ext>`).
pub fn find_slide_audio(audio_dir: &Path, slide_id: &str, script_sha256: &str) -> Option<PathBuf> {
    let sha12 = &script_sha256[..12];
    for ext in ["wav", "m4a", "flac", "opus", "mp3"] {
        let keyed = audio_dir.join(format!("{slide_id}-{sha12}.{ext}"));
        if keyed.is_file() {
            return Some(keyed);
        }
    }
    for ext in ["wav", "m4a", "flac", "opus", "mp3"] {
        let plain = audio_dir.join(format!("{slide_id}.{ext}"));
        if plain.is_file() {
            return Some(plain);
        }
    }
    None
}

/// Probes exact media duration in seconds via external `Interop` `ffprobe`.
pub fn probe_duration_sec(path: &Path) -> Result<f64, PitchError> {
    let mut cmd = Command::new("ffprobe");
    cmd.args([
        "-v",
        "error",
        "-show_entries",
        "format=duration",
        "-of",
        "default=noprint_wrappers=1:nokey=1",
        &path.to_string_lossy(),
    ]);
    let output = crate::run_command_bounded(
        &mut cmd,
        None,
        crate::VERIFY_CMD_TIMEOUT,
        4_096,
        crate::MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| PitchError::MediaTool(format!("Failed to spawn ffprobe: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(PitchError::MediaTool(format!(
            "ffprobe failed on {}: {}",
            path.display(),
            stderr.trim()
        )));
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let dur = raw.parse::<f64>().map_err(|_| {
        PitchError::MediaTool(format!(
            "ffprobe returned invalid duration '{raw}' for {}.",
            path.display()
        ))
    })?;
    if !dur.is_finite() || dur <= 0.0 {
        return Err(PitchError::MediaTool(format!(
            "ffprobe returned non-positive duration {dur} for {}.",
            path.display()
        )));
    }
    Ok(dur)
}

/// Synthesizes per-slide `.wav` narration using local open-weight `Kokoro-82M` INT8 (`Apache-2.0`)
/// via external `Interop` CLI `kokoro-tts` (or `uvx --python 3.12 kokoro-tts`).
#[derive(Debug, Clone, Copy)]
pub struct KokoroSynthOpts<'a> {
    pub out_dir: &'a Path,
    pub model: &'a Path,
    pub voices: &'a Path,
    pub voice: &'a str,
    pub speed: f32,
    pub lang: &'a str,
}

pub fn synth_audio_kokoro(
    loaded: &LoadedPitch,
    opts: KokoroSynthOpts<'_>,
) -> Result<Vec<PathBuf>, PitchError> {
    if !opts.model.is_file() {
        return Err(PitchError::MediaTool(format!(
            "Kokoro model file not found: {}",
            opts.model.display()
        )));
    }
    if !opts.voices.is_file() {
        return Err(PitchError::MediaTool(format!(
            "Kokoro voices file not found: {}",
            opts.voices.display()
        )));
    }
    fs::create_dir_all(opts.out_dir)?;
    let mut ver_cmd = Command::new("kokoro-tts");
    ver_cmd.arg("--version");
    let use_direct =
        crate::run_command_bounded(&mut ver_cmd, None, crate::PROBE_CMD_TIMEOUT, 4_096, 4_096)
            .is_ok_and(|o| o.status.success());
    let speed_str = format!("{:.2}", opts.speed);
    let mut outputs = Vec::with_capacity(loaded.script.slides.len());

    for sc in &loaded.script.slides {
        let sha12 = &sc.script_sha256[..12];
        let wav_path = opts.out_dir.join(format!("{}-{sha12}.wav", sc.slide_id));
        if wav_path.is_file() && fs::metadata(&wav_path).is_ok_and(|m| m.len() > 1024) {
            outputs.push(wav_path);
            continue;
        }
        let tmp_txt = opts.out_dir.join(format!(".{}-{sha12}.txt", sc.slide_id));
        let spoken = prepare_tts_text(&sc.narration);
        fs::write(&tmp_txt, spoken.as_bytes())?;

        let mut cmd = if use_direct {
            Command::new("kokoro-tts")
        } else {
            let mut c = Command::new("uvx");
            c.args(["--python", "3.12", "kokoro-tts"]);
            c
        };
        cmd.args([
            tmp_txt.to_string_lossy().as_ref(),
            wav_path.to_string_lossy().as_ref(),
            "--voice",
            opts.voice,
            "--speed",
            &speed_str,
            "--lang",
            opts.lang,
            "--format",
            "wav",
            "--model",
            opts.model.to_string_lossy().as_ref(),
            "--voices",
            opts.voices.to_string_lossy().as_ref(),
        ]);
        let res = crate::run_command_bounded(
            &mut cmd,
            None,
            crate::MEDIA_CMD_TIMEOUT,
            crate::MAX_CMD_STDOUT_BYTES,
            crate::MAX_CMD_STDERR_BYTES,
        );
        let _ = fs::remove_file(&tmp_txt);
        let output = res.map_err(|e| {
            PitchError::MediaTool(format!("Failed to launch kokoro-tts (via PATH/uvx): {e}"))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            return Err(PitchError::MediaTool(format!(
                "kokoro-tts failed for slide '{}': {} {}",
                sc.slide_id,
                stdout.trim(),
                stderr.trim()
            )));
        }
        if !wav_path.is_file() || fs::metadata(&wav_path)?.len() <= 1024 {
            return Err(PitchError::MediaTool(format!(
                "kokoro-tts emitted empty audio for slide '{}'.",
                sc.slide_id
            )));
        }
        let _dur = probe_duration_sec(&wav_path)?;
        outputs.push(wav_path);
    }

    Ok(outputs)
}

/// Renders CFR H.264 `.mp4`, optional `.m4a` + `.opus` audio, `.vtt` captions, and `.png` poster
/// using external `Interop` `ffmpeg` and `ffprobe`. Fails closed when audio clips are missing unless
/// `silent_visual_only` is explicitly requested.
pub fn render_media(
    loaded: &LoadedPitch,
    audio_dir: Option<&Path>,
    out_dir: &Path,
    silent_visual_only: bool,
) -> Result<RenderedMediaManifest, PitchError> {
    let mut clips: Vec<PathBuf> = Vec::new();
    if !silent_visual_only {
        let dir = audio_dir.ok_or_else(|| {
            PitchError::MediaTool(
                "Audio directory required (--audio-dir <dir>). \
                 Run `cargo xtask pitch synth-audio` for local Kokoro-82M narration or record clips per `script-sheet`, \
                 or pass --silent-visual-only for a visual-only smoke render."
                    .to_owned(),
            )
        })?;
        let mut missing = Vec::new();
        for sc in &loaded.script.slides {
            match find_slide_audio(dir, &sc.slide_id, &sc.script_sha256) {
                Some(p) => clips.push(p),
                None => missing.push(format!("{}-{}", sc.slide_id, &sc.script_sha256[..12])),
            }
        }
        if !missing.is_empty() {
            return Err(PitchError::MediaTool(format!(
                "Missing audio clip(s) in {}: {}.",
                dir.display(),
                missing.join(", ")
            )));
        }
    }

    ensure_ffmpeg()?;
    fs::create_dir_all(out_dir)?;
    let work_dir = out_dir.join(".tmp-frames");
    if work_dir.exists() {
        let _ = fs::remove_dir_all(&work_dir);
    }
    fs::create_dir_all(&work_dir)?;

    let res = render_media_inner(loaded, &clips, &work_dir, out_dir, silent_visual_only);
    let _ = fs::remove_dir_all(&work_dir);
    res
}

fn render_media_inner(
    loaded: &LoadedPitch,
    clips: &[PathBuf],
    work_dir: &Path,
    out_dir: &Path,
    silent_visual_only: bool,
) -> Result<RenderedMediaManifest, PitchError> {
    let tmp_mp4 = work_dir.join("sharbh-pitch.mp4");
    let mut audio_m4a_name = None;
    let mut audio_opus_name = None;
    let mut actual_durations: Vec<f64> = Vec::with_capacity(loaded.deck.slides.len());

    if silent_visual_only {
        for sc in &loaded.script.slides {
            actual_durations.push(sc.duration_sec as f64);
        }
    } else {
        // Normalize every clip to EBU R128 (-16 LUFS), 48 kHz mono PCM WAV with 0.55 s tail pause.
        let mut audio_concat = String::new();
        let af_filter = format!("loudnorm=I=-16:TP=-1.5:LRA=11,apad=pad_dur={TAIL_PAD_SEC}");
        for (idx, clip) in clips.iter().enumerate() {
            let norm_name = format!("norm-{:02}.wav", idx + 1);
            let norm_path = work_dir.join(&norm_name);
            let abs_clip = fs::canonicalize(clip)?;
            run_ffmpeg(&[
                "-y",
                "-v",
                "error",
                "-i",
                &abs_clip.to_string_lossy(),
                "-ac",
                "1",
                "-ar",
                "48000",
                "-af",
                &af_filter,
                "-c:a",
                "pcm_s16le",
                &norm_path.to_string_lossy(),
            ])?;
            let dur = probe_duration_sec(&norm_path)?;
            actual_durations.push(dur);
            let _ = writeln!(audio_concat, "file '{norm_name}'");
        }
        let audio_list = work_dir.join("audio.txt");
        fs::write(&audio_list, audio_concat.as_bytes())?;

        // Render composed 1920x1080 frames matched to probed post-loudnorm durations.
        let mut poster_bytes = Vec::new();
        let frame_paths = write_slide_frames(loaded, work_dir, &mut poster_bytes)?;

        let tmp_m4a = work_dir.join("sharbh-pitch.m4a");
        let tmp_opus = work_dir.join("sharbh-pitch.opus");
        run_ffmpeg(&[
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            &audio_list.to_string_lossy(),
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-movflags",
            "+faststart",
            &tmp_m4a.to_string_lossy(),
        ])?;
        run_ffmpeg(&[
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            &audio_list.to_string_lossy(),
            "-c:a",
            "libopus",
            "-b:a",
            "96k",
            &tmp_opus.to_string_lossy(),
        ])?;
        encode_xfade_mp4_within_cap(&frame_paths, &actual_durations, Some(&tmp_m4a), &tmp_mp4)?;

        let m4a_bytes = read_temp_media_capped(&tmp_m4a, "sharbh-pitch.m4a")?;
        audio_m4a_name = Some(write_content_addressed(
            out_dir,
            "sharbh-pitch.m4a",
            &m4a_bytes,
        )?);
        let opus_bytes = read_temp_media_capped(&tmp_opus, "sharbh-pitch.opus")?;
        audio_opus_name = Some(write_content_addressed(
            out_dir,
            "sharbh-pitch.opus",
            &opus_bytes,
        )?);
        let mp4_bytes = read_temp_media_capped(&tmp_mp4, "sharbh-pitch.mp4")?;
        let video_mp4 = write_content_addressed(out_dir, "sharbh-pitch.mp4", &mp4_bytes)?;
        let vtt = generate_webvtt_scaled(loaded, &actual_durations);
        let captions_vtt = write_content_addressed(out_dir, "captions.vtt", vtt.as_bytes())?;
        let poster_png = write_content_addressed(out_dir, "poster.png", &poster_bytes)?;
        return Ok(RenderedMediaManifest {
            video_mp4,
            audio_m4a: audio_m4a_name,
            audio_opus: audio_opus_name,
            captions_vtt,
            poster_png,
            silent_visual_only,
        });
    }

    let mut poster_bytes = Vec::new();
    let frame_paths = write_slide_frames(loaded, work_dir, &mut poster_bytes)?;
    encode_xfade_mp4_within_cap(&frame_paths, &actual_durations, None, &tmp_mp4)?;

    let mp4_bytes = read_temp_media_capped(&tmp_mp4, "sharbh-pitch.mp4")?;
    let video_mp4 = write_content_addressed(out_dir, "sharbh-pitch.mp4", &mp4_bytes)?;
    let vtt = generate_webvtt_scaled(loaded, &actual_durations);
    let captions_vtt = write_content_addressed(out_dir, "captions.vtt", vtt.as_bytes())?;
    let poster_png = write_content_addressed(out_dir, "poster.png", &poster_bytes)?;

    Ok(RenderedMediaManifest {
        video_mp4,
        audio_m4a: audio_m4a_name,
        audio_opus: audio_opus_name,
        captions_vtt,
        poster_png,
        silent_visual_only,
    })
}

fn write_slide_frames(
    loaded: &LoadedPitch,
    work_dir: &Path,
    poster_bytes: &mut Vec<u8>,
) -> Result<Vec<PathBuf>, PitchError> {
    let total = loaded.deck.slides.len();
    let mut paths = Vec::with_capacity(total);
    for (idx, slide) in loaded.deck.slides.iter().enumerate() {
        let png = render_slide_frame_png(loaded, slide, idx + 1, total)?;
        if idx == 0 {
            *poster_bytes = png.clone();
        }
        let frame_path = work_dir.join(format!("frame-{:02}.png", idx + 1));
        fs::write(&frame_path, &png)?;
        paths.push(frame_path);
    }
    Ok(paths)
}

fn encode_xfade_mp4_within_cap(
    frame_paths: &[PathBuf],
    durations: &[f64],
    audio_path: Option<&Path>,
    out_mp4: &Path,
) -> Result<(), PitchError> {
    for crf in [24u8, 27u8, 30u8, 33u8] {
        encode_xfade_mp4(frame_paths, durations, audio_path, out_mp4, crf)?;
        let len = fs::metadata(out_mp4)?.len();
        if len <= SOFT_VIDEO_CAP_BYTES {
            return Ok(());
        }
    }
    Ok(())
}

fn encode_xfade_mp4(
    frame_paths: &[PathBuf],
    durations: &[f64],
    audio_path: Option<&Path>,
    out_mp4: &Path,
    crf: u8,
) -> Result<(), PitchError> {
    if frame_paths.is_empty() {
        return Err(PitchError::MediaTool(
            "Cannot encode video with zero slide frames.".to_owned(),
        ));
    }
    let fps_str = VIDEO_FPS.to_string();
    let crf_str = crf.to_string();
    let mut args: Vec<String> = vec!["-y".to_owned(), "-v".to_owned(), "error".to_owned()];

    let fade = if durations.len() > 1 {
        durations
            .iter()
            .copied()
            .fold(XFADE_DUR, |acc, d| acc.min((d * 0.4).max(0.05)))
    } else {
        0.0
    };

    for (idx, frame) in frame_paths.iter().enumerate() {
        let base_dur = durations.get(idx).copied().unwrap_or(20.0).max(0.5);
        let input_dur = if idx == 0 { base_dur } else { base_dur + fade };
        args.push("-loop".to_owned());
        args.push("1".to_owned());
        args.push("-framerate".to_owned());
        args.push(fps_str.clone());
        args.push("-t".to_owned());
        args.push(format!("{input_dur:.3}"));
        args.push("-i".to_owned());
        args.push(frame.to_string_lossy().into_owned());
    }

    if let Some(audio) = audio_path {
        args.push("-i".to_owned());
        args.push(audio.to_string_lossy().into_owned());
    }

    if frame_paths.len() > 1 {
        let mut fc = String::new();
        for idx in 0..frame_paths.len() {
            let _ = write!(fc, "[{idx}:v]format=yuv420p,setsar=1[v{idx}];");
        }
        let mut cumulative = durations.first().copied().unwrap_or(20.0).max(0.5);
        let mut prev_label = "v0".to_owned();
        for (idx, dur) in durations.iter().enumerate().skip(1) {
            let offset = (cumulative - fade).max(0.05);
            let out_label = if idx + 1 == frame_paths.len() {
                "vout".to_owned()
            } else {
                format!("x{idx}")
            };
            let _ = write!(
                fc,
                "[{prev_label}][v{idx}]xfade=transition=fade:duration={fade:.3}:offset={offset:.3}[{out_label}]"
            );
            if idx + 1 < frame_paths.len() {
                fc.push(';');
            }
            cumulative += dur.max(0.5);
            prev_label = out_label;
        }
        args.push("-filter_complex".to_owned());
        args.push(fc);
        args.push("-map".to_owned());
        args.push("[vout]".to_owned());
    } else {
        args.push("-map".to_owned());
        args.push("0:v".to_owned());
    }

    if audio_path.is_some() {
        let audio_idx = frame_paths.len();
        args.push("-map".to_owned());
        args.push(format!("{audio_idx}:a"));
    }

    args.extend([
        "-c:v".to_owned(),
        "libx264".to_owned(),
        "-r".to_owned(),
        fps_str,
        "-fps_mode".to_owned(),
        "cfr".to_owned(),
        "-g".to_owned(),
        "48".to_owned(),
        "-tune".to_owned(),
        "stillimage".to_owned(),
        "-profile:v".to_owned(),
        "main".to_owned(),
        "-level".to_owned(),
        "4.0".to_owned(),
        "-pix_fmt".to_owned(),
        "yuv420p".to_owned(),
        "-crf".to_owned(),
        crf_str,
    ]);
    if audio_path.is_some() {
        args.extend(["-c:a".to_owned(), "copy".to_owned(), "-shortest".to_owned()]);
    } else {
        args.push("-an".to_owned());
    }
    args.extend([
        "-movflags".to_owned(),
        "+faststart".to_owned(),
        out_mp4.to_string_lossy().into_owned(),
    ]);

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_ffmpeg(&arg_refs)
}

pub fn write_content_addressed(
    out_dir: &Path,
    suffix: &str,
    bytes: &[u8],
) -> Result<String, PitchError> {
    if (bytes.len() as u64) > MAX_PAGES_MEDIA_BYTES {
        return Err(PitchError::BudgetExceeded(format!(
            "Media artifact '{suffix}' is {} bytes, exceeding 8 MiB ({MAX_PAGES_MEDIA_BYTES} bytes) cap.",
            bytes.len()
        )));
    }
    let dir_meta = fs::symlink_metadata(out_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(PitchError::ComplianceViolation(format!(
            "Media output dir '{}' must be a regular non-symlink directory.",
            out_dir.display()
        )));
    }
    let sha = sha256_hex(bytes);
    let filename = format!("{sha}-{suffix}");
    let dst = out_dir.join(&filename);
    match fs::symlink_metadata(&dst) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(PitchError::ComplianceViolation(format!(
                "Refusing to overwrite symlink or non-regular media file '{}'.",
                dst.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(PitchError::Io(e)),
    }
    let seq = MEDIA_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".srx-pitch-media-{}-{nanos}-{seq}", std::process::id());
    let tmp_path = out_dir.join(tmp_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(PitchError::Io(e));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, &dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PitchError::Io(e));
    }
    Ok(filename)
}

fn ensure_ffmpeg() -> Result<(), PitchError> {
    for bin in ["ffmpeg", "ffprobe"] {
        let mut cmd = Command::new(bin);
        cmd.arg("-version");
        let ok = crate::run_command_bounded(&mut cmd, None, crate::PROBE_CMD_TIMEOUT, 4_096, 4_096)
            .is_ok_and(|o| o.status.success());
        if !ok {
            return Err(PitchError::MediaTool(format!(
                "External Interop binary '{bin}' was not found on PATH."
            )));
        }
    }
    Ok(())
}

fn run_ffmpeg(args: &[&str]) -> Result<(), PitchError> {
    let mut cmd = Command::new("ffmpeg");
    cmd.args(args);
    let output = crate::run_command_bounded(
        &mut cmd,
        None,
        crate::MEDIA_CMD_TIMEOUT,
        crate::MAX_CMD_STDOUT_BYTES,
        crate::MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| PitchError::MediaTool(format!("Failed to spawn ffmpeg: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(PitchError::MediaTool(format!(
            "ffmpeg exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-pitch-media-{label}-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn write_content_addressed_and_read_temp_media_enforce_cap() {
        let dir = unique_tmp_dir("cap");
        let name = write_content_addressed(&dir, "captions.vtt", b"WEBVTT\n")
            .unwrap_or_else(|e| panic!("write failed: {e}"));
        let read_back = read_temp_media_capped(&dir.join(&name), "captions.vtt")
            .unwrap_or_else(|e| panic!("read failed: {e}"));
        assert_eq!(read_back, b"WEBVTT\n");

        let oversized = dir.join("oversized.mp4");
        let _ = fs::write(&oversized, vec![0u8; (MAX_PAGES_MEDIA_BYTES as usize) + 16]);
        let res = read_temp_media_capped(&oversized, "oversized.mp4");
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(PitchError::BudgetExceeded(_))),
            "expected BudgetExceeded for >8 MiB temp media, got {res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_content_addressed_rejects_symlink_target() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink");
        let payload = b"WEBVTT\n";
        let sha = sha256_hex(payload);
        let dst = dir.join(format!("{sha}-captions.vtt"));
        let real = dir.join("real.vtt");
        let _ = fs::write(&real, b"original");
        let _ = symlink(&real, &dst);

        let res = write_content_addressed(&dir, "captions.vtt", payload);
        let preserved = fs::read(&real).ok();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(PitchError::ComplianceViolation(_))),
            "expected symlink target rejection, got {res:?}"
        );
        assert_eq!(preserved.as_deref(), Some(b"original".as_slice()));
    }
}
