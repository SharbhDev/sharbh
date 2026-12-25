#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Bounded soak runner example invoked by `cargo xtask bench soak` (`t-v10-soak-rss-harness`).

use srx_collab::{CollabSoakStats, run_collab_soak_cycles};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Longest request line that `--serve` accepts (a decimal cycle count and a newline).
const MAX_SOAK_LINE_BYTES: u64 = 32;

fn reply_line(stats: &CollabSoakStats) -> String {
    let ops = stats
        .crdt_ops_applied
        .saturating_add(stats.cob_ops_verified)
        .saturating_add(stats.compacted_snapshots);
    format!(
        "{{\"surface\":\"srx-collab\",\"cycles\":{},\"ops\":{ops},\"audit_rows\":{},\"passed\":true}}",
        stats.cycles, stats.audit_rows_verified
    )
}

/// Serves soak requests for `cargo xtask bench soak`. Each `stdin` line holds a cycle count; each reply is one JSON
/// line on `stdout`. The process stays alive until `stdin` closes, so a leak across requests shows in its RSS.
fn serve(work_dir: &Path) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut input)
            .take(MAX_SOAK_LINE_BYTES)
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("read soak request: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        if line.last() != Some(&b'\n') {
            return Err("soak request line is too long or incomplete".to_owned());
        }
        let cycles: u32 = String::from_utf8_lossy(&line)
            .trim()
            .parse()
            .map_err(|_| "invalid soak request (expected a cycle count)".to_owned())?;
        let stats = run_collab_soak_cycles(cycles, work_dir).map_err(|e| e.to_string())?;
        writeln!(out, "{}", reply_line(&stats))
            .and_then(|()| out.flush())
            .map_err(|e| format!("write soak reply: {e}"))?;
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cycles: u32 = 4;
    let mut dir_opt: Option<PathBuf> = None;
    let mut serve_mode = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--cycles" => {
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("ERROR: missing value for --cycles");
                    return ExitCode::FAILURE;
                };
                match raw.parse::<u32>() {
                    Ok(v) => cycles = v,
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
                dir_opt = Some(PathBuf::from(raw));
                i += 2;
            }
            "--serve" => {
                serve_mode = true;
                i += 1;
            }
            other => {
                eprintln!("ERROR: unknown flag '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let temp_fallback =
        std::env::temp_dir().join(format!("srx-collab-soak-{}", std::process::id()));
    let owned_temp = dir_opt.is_none();
    let work_dir = dir_opt.unwrap_or(temp_fallback);

    if serve_mode {
        let res = serve(&work_dir);
        if owned_temp {
            let _ = std::fs::remove_dir_all(&work_dir);
        }
        return match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let res = run_collab_soak_cycles(cycles, &work_dir);
    if owned_temp {
        let _ = std::fs::remove_dir_all(&work_dir);
    }
    match res {
        Ok(stats) => {
            println!("{}", reply_line(&stats));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}
