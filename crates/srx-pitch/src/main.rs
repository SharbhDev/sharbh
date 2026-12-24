use srx_pitch::deck::load_pitch;
use srx_pitch::error::PitchError;
use srx_pitch::fonts::{ensure_non_symlink_dir, stage_fonts, write_atomic_nofollow};
use srx_pitch::media::{KokoroSynthOpts, render_media, synth_audio_kokoro, write_recording_guide};
use srx_pitch::pdf::build_pdf;
use srx_pitch::pptx::build_pptx;
use srx_pitch::release::{PackageReleaseOpts, package_release, verify_release};
use srx_research::sha256::sha256_hex;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn print_usage() {
    println!(
        "Usage:
  srx-pitch check [--repo <dir>]
  srx-pitch build [--repo <dir>] [--out-dir <dir>]
  srx-pitch stage-fonts [--repo <dir>] [--cache-dir <dir>]
  srx-pitch script-sheet [--repo <dir>] [--out <path>]
  srx-pitch synth-audio --model <onnx> --voices <bin> [--repo <dir>] [--out-dir <dir>] [--voice <name>] [--speed <f>] [--lang <code>]
  srx-pitch render-media [--repo <dir>] [--audio-dir <dir>] [--out-dir <dir>] [--silent-visual-only]
  srx-pitch package-release --version <semver> --revision <n> [--repo <dir>] [--audio-dir <dir>] [--narration-source <text>] [--out-dir <dir>] [--write-manifest <path>]
  srx-pitch verify-release --dir <dir> [--repo <dir>]
  srx-pitch --help | --version"
    );
}

fn next_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, PitchError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| PitchError::CliUsage(format!("Missing value for {flag}.")))
}

fn run() -> Result<(), PitchError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err(PitchError::CliUsage("Missing subcommand.".to_owned()));
    };
    let tail = &args[1..];
    match cmd {
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "--version" | "version" => {
            println!("srx-pitch {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "check" => {
            let mut repo = PathBuf::from(".");
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for check."
                        )));
                    }
                }
                i += 1;
            }
            let loaded = load_pitch(&repo)?;
            let pptx = build_pptx(&loaded)?;
            let pdf = build_pdf(&loaded)?;
            println!(
                "OK: pitch check passed slides={} version={} pptx={}B pdf={}B",
                loaded.deck.slides.len(),
                loaded.facts.version,
                pptx.len(),
                pdf.len()
            );
            Ok(())
        }
        "build" => {
            let mut repo = PathBuf::from(".");
            let mut out_dir = PathBuf::from("dist/pitch");
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    "--out-dir" => out_dir = PathBuf::from(next_val(tail, &mut i, "--out-dir")?),
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for build."
                        )));
                    }
                }
                i += 1;
            }
            let loaded = load_pitch(&repo)?;
            ensure_non_symlink_dir(&out_dir)?;
            let pptx = build_pptx(&loaded)?;
            let pdf = build_pdf(&loaded)?;
            let pptx_name = format!("sharbh-pitch-{}.pptx", loaded.facts.version);
            let pdf_name = format!("sharbh-pitch-{}.pdf", loaded.facts.version);
            write_atomic_nofollow(&out_dir.join(&pptx_name), &pptx)?;
            write_atomic_nofollow(&out_dir.join(&pdf_name), &pdf)?;
            println!(
                "OK: built {pptx_name} ({}B sha256={}) and {pdf_name} ({}B sha256={})",
                pptx.len(),
                &sha256_hex(&pptx)[..12],
                pdf.len(),
                &sha256_hex(&pdf)[..12]
            );
            Ok(())
        }
        "stage-fonts" => {
            let mut repo = PathBuf::from(".");
            let mut cache_dir = PathBuf::from(".srx/pitch-cache/fonts");
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    "--cache-dir" => {
                        cache_dir = PathBuf::from(next_val(tail, &mut i, "--cache-dir")?)
                    }
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for stage-fonts."
                        )));
                    }
                }
                i += 1;
            }
            let loaded = load_pitch(&repo)?;
            let report = stage_fonts(&cache_dir, &loaded.used_chars())?;
            println!(
                "OK: staged {} Apache-2.0 TTFs ({}B) sums_sha256={} missing_ascii={}",
                report.font_count,
                report.total_bytes,
                &report.sums_sha256[..12],
                report.missing_ascii_chars.len()
            );
            Ok(())
        }
        "script-sheet" => {
            let mut repo = PathBuf::from(".");
            let mut out = PathBuf::from("dist/pitch/recording-guide.md");
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    "--out" => out = PathBuf::from(next_val(tail, &mut i, "--out")?),
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for script-sheet."
                        )));
                    }
                }
                i += 1;
            }
            let loaded = load_pitch(&repo)?;
            write_recording_guide(&loaded, &out)?;
            println!("OK: wrote recording guide to {}", out.display());
            Ok(())
        }
        "synth-audio" => {
            let mut repo = PathBuf::from(".");
            let mut out_dir = PathBuf::from(".srx/pitch-cache/audio");
            let mut model: Option<PathBuf> = None;
            let mut voices: Option<PathBuf> = None;
            let mut voice = "am_michael".to_owned();
            let mut speed = 1.0f32;
            let mut lang = "en-us".to_owned();
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    "--out-dir" => out_dir = PathBuf::from(next_val(tail, &mut i, "--out-dir")?),
                    "--model" => model = Some(PathBuf::from(next_val(tail, &mut i, "--model")?)),
                    "--voices" => voices = Some(PathBuf::from(next_val(tail, &mut i, "--voices")?)),
                    "--voice" => voice = next_val(tail, &mut i, "--voice")?,
                    "--speed" => {
                        let raw = next_val(tail, &mut i, "--speed")?;
                        speed = raw.parse::<f32>().map_err(|_| {
                            PitchError::CliUsage(format!("Invalid --speed '{raw}'."))
                        })?;
                    }
                    "--lang" => lang = next_val(tail, &mut i, "--lang")?,
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for synth-audio."
                        )));
                    }
                }
                i += 1;
            }
            let model = model.ok_or_else(|| {
                PitchError::CliUsage("Missing required --model <kokoro-v1.0.int8.onnx>.".to_owned())
            })?;
            let voices = voices.ok_or_else(|| {
                PitchError::CliUsage("Missing required --voices <voices-v1.0.bin>.".to_owned())
            })?;
            let loaded = load_pitch(&repo)?;
            let clips = synth_audio_kokoro(
                &loaded,
                KokoroSynthOpts {
                    out_dir: &out_dir,
                    model: &model,
                    voices: &voices,
                    voice: &voice,
                    speed,
                    lang: &lang,
                },
            )?;
            println!(
                "OK: synthesized {} clips (voice={voice} speed={speed:.2} lang={lang}) into {}",
                clips.len(),
                out_dir.display()
            );
            Ok(())
        }
        "render-media" => {
            let mut repo = PathBuf::from(".");
            let mut audio_dir: Option<PathBuf> = None;
            let mut out_dir = PathBuf::from("dist/pitch/media");
            let mut silent_visual_only = false;
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    "--audio-dir" => {
                        audio_dir = Some(PathBuf::from(next_val(tail, &mut i, "--audio-dir")?))
                    }
                    "--out-dir" => out_dir = PathBuf::from(next_val(tail, &mut i, "--out-dir")?),
                    "--silent-visual-only" => silent_visual_only = true,
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for render-media."
                        )));
                    }
                }
                i += 1;
            }
            let loaded = load_pitch(&repo)?;
            let manifest =
                render_media(&loaded, audio_dir.as_deref(), &out_dir, silent_visual_only)?;
            println!(
                "OK: rendered media mp4={} vtt={} poster={} silent={}",
                manifest.video_mp4,
                manifest.captions_vtt,
                manifest.poster_png,
                manifest.silent_visual_only
            );
            Ok(())
        }
        "package-release" => {
            let mut repo = PathBuf::from(".");
            let mut version: Option<String> = None;
            let mut revision: Option<u32> = None;
            let mut audio_dir: Option<PathBuf> = None;
            let mut narration_source: Option<String> = None;
            let mut out_dir = PathBuf::from("dist/pitch/release");
            let mut write_manifest: Option<PathBuf> = None;
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    "--version" => version = Some(next_val(tail, &mut i, "--version")?),
                    "--revision" => {
                        let raw = next_val(tail, &mut i, "--revision")?;
                        revision = Some(raw.parse::<u32>().map_err(|_| {
                            PitchError::CliUsage(format!("Invalid --revision '{raw}'."))
                        })?);
                    }
                    "--audio-dir" => {
                        audio_dir = Some(PathBuf::from(next_val(tail, &mut i, "--audio-dir")?))
                    }
                    "--narration-source" => {
                        narration_source = Some(next_val(tail, &mut i, "--narration-source")?)
                    }
                    "--out-dir" => out_dir = PathBuf::from(next_val(tail, &mut i, "--out-dir")?),
                    "--write-manifest" => {
                        write_manifest =
                            Some(PathBuf::from(next_val(tail, &mut i, "--write-manifest")?))
                    }
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for package-release."
                        )));
                    }
                }
                i += 1;
            }
            let version = version.ok_or_else(|| {
                PitchError::CliUsage("Missing required --version <semver>.".to_owned())
            })?;
            let revision = revision.ok_or_else(|| {
                PitchError::CliUsage("Missing required --revision <n>.".to_owned())
            })?;
            let loaded = load_pitch(&repo)?;
            let rep = package_release(
                &repo,
                &loaded,
                PackageReleaseOpts {
                    version: &version,
                    revision,
                    audio_dir: audio_dir.as_deref(),
                    narration_source: narration_source.as_deref(),
                    out_dir: &out_dir,
                    write_manifest: write_manifest.as_deref(),
                },
            )?;
            println!(
                "OK: packaged {} pptx={} pdf={} media={} sha256sums_digest={}",
                rep.tag,
                rep.pptx_file,
                rep.pdf_file,
                rep.media_files.len(),
                rep.sha256sums_digest
            );
            Ok(())
        }
        "verify-release" => {
            let mut repo = PathBuf::from(".");
            let mut dir: Option<PathBuf> = None;
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--repo" => repo = PathBuf::from(next_val(tail, &mut i, "--repo")?),
                    "--dir" => dir = Some(PathBuf::from(next_val(tail, &mut i, "--dir")?)),
                    other => {
                        return Err(PitchError::CliUsage(format!(
                            "Unknown flag '{other}' for verify-release."
                        )));
                    }
                }
                i += 1;
            }
            let dir = dir
                .ok_or_else(|| PitchError::CliUsage("Missing required --dir <dir>.".to_owned()))?;
            let digest = verify_release(&repo, Path::new(&dir))?;
            println!(
                "OK: verified release in {} sha256sums_digest={digest}",
                dir.display()
            );
            Ok(())
        }
        other => {
            print_usage();
            Err(PitchError::CliUsage(format!(
                "Unknown subcommand '{other}'."
            )))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}
