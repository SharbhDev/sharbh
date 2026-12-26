//! Out-of-process `srx-index`, `srx-verify`, and `srx-relay` CLI subcommands over `srxd` RPC.

use crate::client::rpc_call_empty;
use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use srx_proto::{
    CMD_INDEX_STATUS, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS,
    IndexStatusResp, RelayProbeResp, RelayStatusResp, SocketPlane, VerifySelfTestResp,
    VerifyStatusResp,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Subcommand)]
pub enum IndexAction {
    /// Query status of the out-of-process srx-index worker via srxd.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum VerifyAction {
    /// Query status of the out-of-process srx-verify worker via srxd.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run the out-of-process srx-verify self-test via srxd.
    SelfTest {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run the offline 4-layer security containment proof (`sharbh.attack-proof/v1`).
    Drill(Box<crate::drill::VerifyDrillArgs>),
    /// Verify an offline V-INV-21 in-toto v1 + DSSE PR receipt.
    PrReceipt(Box<crate::audit::VerifyPrReceiptArgs>),
}

#[derive(Debug, Subcommand)]
pub enum RelayAction {
    /// Query status of the out-of-process srx-relay worker via srxd.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Probe the out-of-process srx-relay bridge via srxd.
    Probe {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

const MAX_WORKER_HUMAN_FIELD_BYTES: usize = 512;

fn is_invisible_or_bidi(ch: char) -> bool {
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

fn sanitize_worker_human_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_WORKER_HUMAN_FIELD_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() || is_invisible_or_bidi(ch) {
            if matches!(ch, '\n' | '\r' | '\t') && !out.ends_with(' ') {
                if out.len() + 1 > MAX_WORKER_HUMAN_FIELD_BYTES {
                    break;
                }
                out.push(' ');
            }
            continue;
        }
        let ch_len = ch.len_utf8();
        if out.len() + ch_len > MAX_WORKER_HUMAN_FIELD_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn format_index_status_human(resp: &IndexStatusResp) -> String {
    format!(
        "srx index status: worker_found={} db_present={} chunks={} vecs={} ({})",
        resp.worker_found,
        resp.db_present,
        resp.chunks,
        resp.vecs,
        sanitize_worker_human_field(&resp.status_line)
    )
}

fn format_verify_status_human(resp: &VerifyStatusResp) -> String {
    let version = resp
        .worker_version
        .as_deref()
        .map(sanitize_worker_human_field)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".to_owned());
    format!(
        "srx verify status: worker_found={} version={} cache_db={} advisory_db={}",
        resp.worker_found, version, resp.cache_db_present, resp.advisory_db_present
    )
}

fn format_verify_self_test_human(resp: &VerifySelfTestResp) -> String {
    format!(
        "srx verify self-test: ok={} worker_found={} elapsed_ms={} ({})",
        resp.ok,
        resp.worker_found,
        resp.elapsed_ms,
        sanitize_worker_human_field(&resp.summary)
    )
}

fn format_relay_status_human(resp: &RelayStatusResp) -> String {
    let version = resp
        .worker_version
        .as_deref()
        .map(sanitize_worker_human_field)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".to_owned());
    format!(
        "srx relay status: worker_found={} version={} egress={:?} relay_allowed={} paired_devices={}",
        resp.worker_found, version, resp.egress_tier, resp.relay_allowed, resp.paired_devices
    )
}

fn format_relay_probe_human(resp: &RelayProbeResp) -> String {
    format!(
        "srx relay probe: ok={} worker_found={} egress={:?} ({})",
        resp.ok,
        resp.worker_found,
        resp.egress_tier,
        sanitize_worker_human_field(&resp.summary)
    )
}

fn emit_worker_output<T: serde::Serialize>(
    resp: &T,
    json: bool,
    human: &str,
) -> Result<(), String> {
    let val = serde_json::to_value(resp).map_err(|e| e.to_string())?;
    print_or_json(&val, json, human)
}

pub fn cmd_index(action: IndexAction) -> Result<ExitCode, String> {
    match action {
        IndexAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: IndexStatusResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_INDEX_STATUS)?;
            let human = format_index_status_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub fn cmd_verify(action: VerifyAction) -> Result<ExitCode, String> {
    match action {
        VerifyAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: VerifyStatusResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_VERIFY_STATUS)?;
            let human = format_verify_status_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        VerifyAction::SelfTest { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: VerifySelfTestResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_VERIFY_SELF_TEST)?;
            let human = format_verify_self_test_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(if resp.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        VerifyAction::Drill(args) => crate::drill::run_verify_drill(*args),
        VerifyAction::PrReceipt(args) => crate::audit::cmd_verify_pr_receipt(*args),
    }
}

pub fn cmd_relay(action: RelayAction) -> Result<ExitCode, String> {
    match action {
        RelayAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: RelayStatusResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_RELAY_STATUS)?;
            let human = format_relay_status_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        RelayAction::Probe { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: RelayProbeResp = rpc_call_empty(&dir, SocketPlane::Client, CMD_RELAY_PROBE)?;
            let human = format_relay_probe_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(if resp.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::EgressTier;

    #[test]
    fn sanitize_worker_human_field_strips_ansi_osc_controls_and_bidi() {
        let dirty = "\x1b[31mready\x1b[0m\x1b]52;c;ZGF0YQ==\x07\nnext\u{202E}\u{3164}\u{200B}ok";
        assert_eq!(sanitize_worker_human_field(dirty), "ready nextok");
    }

    #[test]
    fn sanitize_worker_human_field_bounds_utf8_length() {
        let long = "é".repeat(400);
        let sanitized = sanitize_worker_human_field(&long);
        assert!(sanitized.len() <= MAX_WORKER_HUMAN_FIELD_BYTES);
        assert!(!sanitized.is_empty());
    }

    #[test]
    fn worker_human_formatters_neutralize_untrusted_rpc_strings() {
        let idx = IndexStatusResp {
            worker_found: true,
            db_present: true,
            chunks: 3,
            vecs: 9,
            status_line: "\x1b[2Jspoof\r\nline".to_owned(),
        };
        let idx_line = format_index_status_human(&idx);
        assert!(!idx_line.contains('\x1b'));
        assert!(!idx_line.contains('\n'));
        assert!(idx_line.contains("(spoof line)"));

        let ver = VerifyStatusResp {
            worker_found: true,
            worker_version: Some("\x1b[31m\u{3164}".to_owned()),
            cache_db_present: false,
            advisory_db_present: true,
        };
        assert!(format_verify_status_human(&ver).contains("version=none"));

        let probe = RelayProbeResp {
            ok: true,
            worker_found: true,
            egress_tier: EgressTier::AirgapLocal,
            summary: "ok\x1b]0;title\x1b\\\u{202E}!".to_owned(),
        };
        let probe_line = format_relay_probe_human(&probe);
        assert!(!probe_line.contains('\x1b'));
        assert!(!probe_line.contains('\u{202E}'));
        assert!(probe_line.contains("(ok!)"));
    }
}
