//! CLI handlers for `srx bots` (`FF-034`, `FF-099..FF-104`).

use clap::{Subcommand, ValueEnum};
use serde_json::json;
use srx_bots::{
    BotTemplateView, ImportFormat, MemoryEntry, MemoryUpkeepConfig, WebhookConfig, WebhookVerifier,
    builtin_templates, default_offline_eval_suite, import_bot_dir, load_eval_suite,
    run_memory_upkeep, run_offline_eval_suite,
};
use srx_policy::LinearSecretMatcher;
use srx_proto::TrustRank;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CLI_FILE_BYTES: usize = 512 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ImportFormatArg {
    Openclaw,
    Hermes,
    Openbot,
}

impl From<ImportFormatArg> for ImportFormat {
    fn from(arg: ImportFormatArg) -> Self {
        match arg {
            ImportFormatArg::Openclaw => Self::OpenClaw,
            ImportFormatArg::Hermes => Self::Hermes,
            ImportFormatArg::Openbot => Self::OpenBot,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum BotsAction {
    /// List the 24 built-in declarative bot templates.
    Templates {
        #[arg(long)]
        json: bool,
    },
    /// Import OpenClaw, Hermes, or OpenBot definitions with secret scrubbing.
    Import {
        #[arg(long, value_enum)]
        format: ImportFormatArg,
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        to: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run deterministic offline bot-eval safety fixtures.
    Eval {
        #[arg(long)]
        fixture: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify a webhook HMAC-SHA256 signature in constant time from a secret file.
    VerifyWebhook {
        #[arg(long)]
        secret_file: PathBuf,
        #[arg(long)]
        timestamp: i64,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        body_file: PathBuf,
        #[arg(long)]
        now: Option<i64>,
        #[arg(long)]
        json: bool,
    },
    /// Run zero-tool Memory Upkeep compaction on a MEMORY.md file.
    Upkeep {
        #[arg(long)]
        memory: PathBuf,
        #[arg(long, default_value_t = 2048)]
        max_tokens: usize,
        #[arg(long)]
        json: bool,
    },
}

fn is_unsafe_bots_path_char(c: char) -> bool {
    crate::audit::is_unsafe_path_char(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E007F}')
}

fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    if path.as_os_str().is_empty() || path.to_string_lossy().chars().any(is_unsafe_bots_path_char) {
        return Err(format!(
            "path '{}' is empty or contains control/invisible characters",
            path.display()
        ));
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "path '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "opened path '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "path '{}' changed between stat and open",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn print_json(val: &serde_json::Value) -> ExitCode {
    match serde_json::to_string_pretty(val) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: failed to encode JSON: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn handle_bots_command(action: BotsAction) -> ExitCode {
    match action {
        BotsAction::Templates { json } => {
            let views: Vec<BotTemplateView> = builtin_templates()
                .iter()
                .map(BotTemplateView::from)
                .collect();
            if json {
                let Ok(val) = serde_json::to_value(&views) else {
                    eprintln!("ERROR: failed to serialize templates");
                    return ExitCode::FAILURE;
                };
                return print_json(&val);
            }
            for tpl in &views {
                println!("{:<20} {:<12} {}", tpl.id, tpl.folder, tpl.summary);
            }
            ExitCode::SUCCESS
        }
        BotsAction::Import {
            format,
            from,
            to,
            json,
        } => {
            let matcher = LinearSecretMatcher::new();
            match import_bot_dir(format.into(), &from, &to, &matcher) {
                Ok(report) => {
                    if json {
                        let Ok(val) = serde_json::to_value(&report) else {
                            eprintln!("ERROR: failed to serialize import report");
                            return ExitCode::FAILURE;
                        };
                        return print_json(&val);
                    }
                    println!(
                        "OK: imported={} refused={} secrets_scrubbed={}",
                        report.imported_files.len(),
                        report.refused_files.len(),
                        report.secrets_scrubbed
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BotsAction::Eval { fixture, json } => {
            let suite = match fixture {
                Some(path) => match load_eval_suite(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => default_offline_eval_suite(),
            };
            let report = run_offline_eval_suite(&suite);
            let exit = if report.failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
            if json {
                if let Ok(text) = serde_json::to_string_pretty(&report) {
                    println!("{text}");
                } else {
                    eprintln!("ERROR: failed to serialize eval report");
                    return ExitCode::FAILURE;
                }
                return exit;
            }
            println!(
                "{}: suite={} total={} passed={} failed={}",
                if report.failed == 0 { "OK" } else { "FAIL" },
                crate::audit::sanitize_terminal_text(&report.suite),
                report.total,
                report.passed,
                report.failed
            );
            exit
        }
        BotsAction::VerifyWebhook {
            secret_file,
            timestamp,
            nonce,
            signature,
            body_file,
            now,
            json,
        } => {
            let secret_raw = match read_regular_bounded(&secret_file, MAX_SECRET_FILE_BYTES) {
                Ok(mut b) => {
                    while matches!(b.last(), Some(b'\n' | b'\r')) {
                        b.pop();
                    }
                    b
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let body = match read_regular_bounded(&body_file, MAX_CLI_FILE_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let cfg = match WebhookConfig::new(secret_raw) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let mut verifier = WebhookVerifier::new(cfg);
            let check_now = now.unwrap_or_else(now_unix_secs);
            let res = verifier
                .verify_provider_header(&signature, timestamp, &nonce, &body, check_now)
                .or_else(|_| verifier.verify(timestamp, &nonce, &signature, &body, check_now));
            match res {
                Ok(verified) => {
                    if json {
                        return print_json(&json!({
                            "ok": true,
                            "nonce": verified.nonce,
                            "timestamp_secs": verified.timestamp_secs,
                            "trust_rank": format!("{:?}", verified.trust_rank),
                        }));
                    }
                    println!(
                        "OK: webhook verified (trust_rank={:?})",
                        verified.trust_rank
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if json {
                        let _ = print_json(&json!({
                            "ok": false,
                            "error": e.to_string(),
                        }));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        BotsAction::Upkeep {
            memory,
            max_tokens,
            json,
        } => {
            if max_tokens == 0 {
                eprintln!("ERROR: --max-tokens must be greater than 0");
                return ExitCode::FAILURE;
            }
            let bytes = match read_regular_bounded(&memory, MAX_CLI_FILE_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("ERROR: {}", crate::audit::sanitize_terminal_text(&e));
                    return ExitCode::FAILURE;
                }
            };
            let Ok(text) = String::from_utf8(bytes) else {
                eprintln!("ERROR: memory file must be valid UTF-8");
                return ExitCode::FAILURE;
            };
            let entries: Vec<MemoryEntry> = text
                .lines()
                .enumerate()
                .filter_map(|(idx, line)| {
                    let trimmed = line.trim().strip_prefix("- ").unwrap_or(line.trim());
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(MemoryEntry {
                            text: trimmed.to_owned(),
                            trust_rank: TrustRank::ToolOutput,
                            updated_ns: i64::try_from(idx).unwrap_or(i64::MAX),
                        })
                    }
                })
                .collect();
            let cfg = MemoryUpkeepConfig {
                max_tokens,
                max_entries: 128,
                tools_enabled: false,
                requested_tools: Vec::new(),
            };
            let matcher = LinearSecretMatcher::new();
            match run_memory_upkeep(&entries, &cfg, &matcher) {
                Ok(res) => {
                    if json {
                        let Ok(val) = serde_json::to_value(&res) else {
                            eprintln!("ERROR: failed to serialize upkeep report");
                            return ExitCode::FAILURE;
                        };
                        return print_json(&val);
                    }
                    println!(
                        "OK: kept={} dropped={} tokens={} secrets_scrubbed={}",
                        res.kept_entries.len(),
                        res.dropped_entries,
                        res.estimated_tokens,
                        res.secrets_scrubbed
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod bots_cli_tests {
    use super::*;

    #[test]
    fn read_regular_bounded_rejects_invisible_chars_oversize_and_symlinks() {
        let bad_zw = Path::new("secret\u{200B}.txt");
        assert!(read_regular_bounded(bad_zw, 64).is_err());

        let bad_tag = Path::new("secret\u{E0001}.txt");
        assert!(read_regular_bounded(bad_tag, 64).is_err());

        let dir = std::env::temp_dir().join(format!("srx-bots-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);

        let big = dir.join("big.txt");
        let _ = std::fs::write(&big, vec![b'a'; 128]);
        assert!(read_regular_bounded(&big, 64).is_err());

        let ok = dir.join("ok.txt");
        let _ = std::fs::write(&ok, b"hello");
        assert_eq!(
            read_regular_bounded(&ok, 64).ok().as_deref(),
            Some(b"hello".as_slice())
        );

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            let _ = std::os::unix::fs::symlink(&ok, &link);
            assert!(read_regular_bounded(&link, 64).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upkeep_rejects_zero_max_tokens() {
        let code = handle_bots_command(BotsAction::Upkeep {
            memory: PathBuf::from("nonexistent.md"),
            max_tokens: 0,
            json: false,
        });
        assert_eq!(code, ExitCode::FAILURE);
    }
}
