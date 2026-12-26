#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Bounded soak runner example invoked by `cargo xtask bench soak` (`t-v10-soak-rss-harness`).

use srx_collab::{MAX_COLLAB_SOAK_CYCLES, run_collab_soak_cycles};
use std::fs::DirBuilder;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

fn validate_dir_arg(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("--dir must not be empty".to_owned());
    }
    if path.to_string_lossy().contains('\0') {
        return Err("--dir must not contain NUL bytes".to_owned());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("--dir must not contain '..' traversal segments".to_owned());
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "--dir '{}' must be a real directory",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn exclusive_dir_builder() -> DirBuilder {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    builder
}

#[cfg(not(unix))]
fn exclusive_dir_builder() -> DirBuilder {
    DirBuilder::new()
}

fn create_exclusive_temp_dir() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for attempt in 0u32..64 {
        let candidate = base.join(format!("srx-collab-soak-{pid}-{nanos}-{attempt}"));
        let builder = exclusive_dir_builder();
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create exclusive soak temp dir '{}': {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err("failed to allocate unique soak temp directory after 64 attempts".to_owned())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cycles: u32 = 4;
    let mut dir_opt: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--cycles" => {
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("ERROR: missing value for --cycles");
                    return ExitCode::FAILURE;
                };
                match raw.parse::<u32>() {
                    Ok(v) if (1..=MAX_COLLAB_SOAK_CYCLES).contains(&v) => cycles = v,
                    Ok(v) => {
                        eprintln!(
                            "ERROR: --cycles value {v} out of range 1..={MAX_COLLAB_SOAK_CYCLES}"
                        );
                        return ExitCode::FAILURE;
                    }
                    Err(_) => {
                        eprintln!("ERROR: invalid --cycles value '{raw}'");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--dir" => {
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("ERROR: missing value for --dir");
                    return ExitCode::FAILURE;
                };
                let candidate = PathBuf::from(raw);
                if let Err(err) = validate_dir_arg(&candidate) {
                    eprintln!("ERROR: {err}");
                    return ExitCode::FAILURE;
                }
                dir_opt = Some(candidate);
                i += 2;
            }
            other => {
                eprintln!("ERROR: unknown flag '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let (work_dir, owned_temp) = match dir_opt {
        Some(dir) => (dir, false),
        None => match create_exclusive_temp_dir() {
            Ok(dir) => (dir, true),
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    let res = run_collab_soak_cycles(cycles, &work_dir);
    if owned_temp {
        let _ = std::fs::remove_dir_all(&work_dir);
    }
    match res {
        Ok(stats) => {
            let ops = stats
                .crdt_ops_applied
                .saturating_add(stats.cob_ops_verified)
                .saturating_add(stats.compacted_snapshots);
            println!(
                "{{\"surface\":\"srx-collab\",\"cycles\":{},\"ops\":{ops},\"audit_rows\":{},\"passed\":true}}",
                stats.cycles, stats.audit_rows_verified
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}
