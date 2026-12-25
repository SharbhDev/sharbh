//! Read-only offline local AI agent exposure auditor (`srx scan`).
//!
//! Reports ambient provider key names, ambient egress env names, repo dotenv presence,
//! unpinned MCP/agent runner configs, literal secret key names inside configs, missing
//! `.srx/` policy baselines, and host OS sandbox enforcement tier.
//!
//! Security boundary: never reads `.env` file contents, never stores or prints secret
//! values or prefix hashes, never makes network calls, never writes to disk, and
//! rejects symlinked targets.

use crate::airgap::{collect_ambient_egress_keys, strip_terminal_hazards};
use clap::Args;
use serde::Serialize;
use srx_sandbox::{EgressEnforcement, run_doctor_probes};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};
use std::process::ExitCode;

pub const SCAN_SCHEMA: &str = "sharbh.exposure-scan/v1";
const MAX_SCAN_CONFIG_BYTES: u64 = 256 * 1024;

pub const PROVIDER_ENV_KEYS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "XAI_API_KEY",
    "COHERE_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "HF_TOKEN",
    "HUGGINGFACE_HUB_TOKEN",
];

const DOTENV_FILES: &[&str] = &[".env", ".env.local", ".env.production", ".env.development"];

const AGENT_CONFIG_FILES: &[&str] = &[
    ".mcp.json",
    ".cursor/mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".vscode/mcp.json",
];

const UNPINNED_RUNNERS: &[&str] = &["npx", "uvx", "bunx", "pipx", "pnpx"];

const NEXT_STEPS: &[&str] = &[
    "srx init",
    "srx wrap --dry-run -- claude",
    "srx demo --keep-evidence ./proof",
    "srx doctor --airgap",
];

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Workspace directory to audit offline.
    #[arg(long, default_value = ".")]
    pub path: String,
    /// Emit sharbh.exposure-scan/v1 JSON receipt.
    #[arg(long)]
    pub json: bool,
    /// Emit SARIF 2.1.0 JSON for CI or Code Scanning upload.
    #[arg(long)]
    pub sarif: bool,
    /// Exit non-zero if any critical or high exposure is found.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

impl Severity {
    fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Info => "INFO",
        }
    }

    fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Info => "note",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScanFinding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub category: &'static str,
    pub message: String,
    pub target: Option<String>,
    pub remediation: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScanSummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub info: usize,
    pub total_exposures: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExposureScanReport {
    pub schema: &'static str,
    pub version: &'static str,
    pub os: String,
    pub arch: String,
    pub sandbox_backend: String,
    pub egress_enforcement: String,
    pub can_enforce_airgap_alone: bool,
    pub target_path: String,
    pub summary: ScanSummary,
    pub findings: Vec<ScanFinding>,
    pub next_steps: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPosture {
    pub os: String,
    pub arch: String,
    pub backend_id: String,
    pub egress_enforcement: EgressEnforcement,
    pub can_enforce_airgap_alone: bool,
}

fn egress_wire_str(tier: EgressEnforcement) -> &'static str {
    match tier {
        EgressEnforcement::Strict => "enforced",
        EgressEnforcement::BestEffort => "tier_limited_best_effort",
        EgressEnforcement::None => "none",
    }
}

/// Collects active non-empty provider key environment variable names without retaining values.
pub fn collect_active_provider_keys() -> Vec<String> {
    let mut active = Vec::new();
    for &key in PROVIDER_ENV_KEYS {
        let Some(val) = std::env::var_os(key) else {
            continue;
        };
        let has_content = match val.to_str() {
            Some(s) => !s.trim().is_empty(),
            None => !val.is_empty(),
        };
        if has_content {
            active.push(key.to_owned());
        }
    }
    active
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > max_bytes {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts.open(path).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.file_type().is_file() || fmeta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return None;
        }
    }
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_regular_file_under_root_capped(root: &Path, rel: &str, max_bytes: u64) -> Option<String> {
    let mut cursor = root.to_path_buf();
    let comps: Vec<&str> = Path::new(rel)
        .components()
        .map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    if comps.is_empty() {
        return None;
    }
    for (idx, seg) in comps.iter().enumerate() {
        cursor.push(seg);
        let meta = fs::symlink_metadata(&cursor).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if idx + 1 < comps.len() {
            if !meta.file_type().is_dir() {
                return None;
            }
        } else if !meta.file_type().is_file() {
            return None;
        }
    }
    read_regular_file_capped(&cursor, max_bytes)
}

fn parse_gitignore_rules(root: &Path) -> Vec<(bool, String)> {
    let mut rules = Vec::new();
    let Some(content) =
        read_regular_file_under_root_capped(root, ".gitignore", MAX_SCAN_CONFIG_BYTES)
    else {
        return rules;
    };
    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('!') {
            let pat = neg.trim();
            if !pat.is_empty() {
                rules.push((true, pat.to_owned()));
            }
        } else {
            rules.push((false, trimmed.to_owned()));
        }
    }
    rules
}

fn gitignore_pattern_matches_dotenv(name: &str, pat: &str) -> bool {
    let normalized = pat.strip_prefix('/').unwrap_or(pat);
    if normalized == name {
        return true;
    }
    if name != ".env" && normalized == ".env.*" {
        return true;
    }
    normalized == ".env*"
}

fn dotenv_is_gitignored(name: &str, rules: &[(bool, String)]) -> bool {
    let mut ignored = false;
    for (is_negated, pat) in rules {
        if gitignore_pattern_matches_dotenv(name, pat) {
            ignored = !*is_negated;
        }
    }
    ignored
}

fn is_token_delimited(text: &str, token: &str) -> bool {
    let mut search = text;
    while let Some(pos) = search.find(token) {
        let before = search[..pos].chars().next_back();
        let after_idx = pos + token.len();
        let after = search[after_idx..].chars().next();
        let before_ok = before.is_none_or(|c| {
            matches!(
                c,
                '"' | '\'' | ' ' | '\t' | '\n' | '\r' | '=' | '[' | '(' | ',' | '/' | '\\'
            )
        });
        let after_ok = after.is_none_or(|c| {
            matches!(
                c,
                '"' | '\'' | ' ' | '\t' | '\n' | '\r' | ',' | ']' | ')' | ';' | '.'
            )
        });
        let ext_ok = if after == Some('.') {
            let rest = &search[after_idx..];
            rest.starts_with(".cmd") || rest.starts_with(".exe")
        } else {
            true
        };
        if before_ok && after_ok && ext_ok {
            return true;
        }
        search = &search[after_idx..];
    }
    false
}

fn detect_unpinned_runners(content: &str) -> Vec<&'static str> {
    let lower = content.to_ascii_lowercase();
    let mut hits = Vec::new();
    for &runner in UNPINNED_RUNNERS {
        if is_token_delimited(&lower, runner) {
            hits.push(runner);
        }
    }
    let has_fetcher = is_token_delimited(&lower, "curl") || is_token_delimited(&lower, "wget");
    let has_shell_pipe = lower.split('|').skip(1).any(|rhs| {
        let first = rhs
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches(['"', '\'', '}', ']', ')', ';', ',']);
        matches!(
            first,
            "sh" | "bash" | "zsh" | "dash" | "/bin/sh" | "/bin/bash"
        )
    });
    if has_fetcher && has_shell_pipe {
        hits.push("curl|sh");
    }
    hits
}

fn detect_provider_key_names_in_config(content: &str, is_toml: bool) -> Vec<&'static str> {
    let mut hits = Vec::new();
    for &key in PROVIDER_ENV_KEYS {
        let json_key = format!("\"{key}\"");
        if content.contains(&json_key) {
            hits.push(key);
            continue;
        }
        if is_toml {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                if let Some((lhs, _)) = trimmed.split_once('=')
                    && lhs.trim().trim_matches('"').trim_matches('\'') == key
                {
                    hits.push(key);
                    break;
                }
            }
        }
    }
    hits
}

fn has_workspace_srx_policy(root: &Path) -> bool {
    let srx_dir = root.join(".srx");
    if !fs::symlink_metadata(&srx_dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
    {
        return false;
    }
    is_regular_non_symlink(&srx_dir.join("policy.cedar"))
        || is_regular_non_symlink(&srx_dir.join("config.toml"))
}

pub fn evaluate_exposure_scan(
    root: &Path,
    active_provider_keys: &[String],
    ambient_egress_keys: &[String],
    host: &HostPosture,
) -> Result<ExposureScanReport, String> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot inspect scan path '{}': {e}", root.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to scan symlinked directory '{}'",
            root.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!("scan path '{}' is not a directory", root.display()));
    }

    let mut findings = Vec::new();

    if !active_provider_keys.is_empty() {
        let safe_names: Vec<String> = active_provider_keys
            .iter()
            .map(|k| strip_terminal_hazards(k))
            .collect();
        findings.push(ScanFinding {
            rule_id: "SRX-SCAN-ENV-001",
            severity: Severity::Critical,
            category: "env",
            message: format!(
                "{} ambient provider key(s) exposed in process environment: {} (values never read or printed).",
                safe_names.len(),
                safe_names.join(", ")
            ),
            target: Some("environment".to_owned()),
            remediation: "Move raw keys out of child shells behind a host credential proxy (ByoProxyInjected).",
        });
    }

    if !ambient_egress_keys.is_empty() {
        let safe_names: Vec<String> = ambient_egress_keys
            .iter()
            .map(|k| strip_terminal_hazards(k))
            .collect();
        findings.push(ScanFinding {
            rule_id: "SRX-SCAN-ENV-002",
            severity: Severity::Medium,
            category: "env",
            message: format!(
                "{} ambient egress or proxy env variable(s) set: {}.",
                safe_names.len(),
                safe_names.join(", ")
            ),
            target: Some("environment".to_owned()),
            remediation: "Verify proxy/update env vars before running agents offline; audit with srx doctor --airgap.",
        });
    }

    let gitignore = parse_gitignore_rules(root);
    let mut dotenv_notes = Vec::new();
    for &dotenv in DOTENV_FILES {
        if is_regular_non_symlink(&root.join(dotenv)) {
            let status = if dotenv_is_gitignored(dotenv, &gitignore) {
                "gitignored"
            } else {
                "not listed in .gitignore"
            };
            dotenv_notes.push(format!("{dotenv} ({status})"));
        }
    }
    if !dotenv_notes.is_empty() {
        findings.push(ScanFinding {
            rule_id: "SRX-SCAN-REPO-001",
            severity: Severity::High,
            category: "repo",
            message: format!(
                "{} dotenv file(s) present in workspace root: {} (contents never read).",
                dotenv_notes.len(),
                dotenv_notes.join(", ")
            ),
            target: Some(strip_terminal_hazards(&root.to_string_lossy())),
            remediation: "Block direct agent reads of .env* via Cedar policy and verify .gitignore coverage.",
        });
    }

    for &rel in AGENT_CONFIG_FILES {
        let Some(content) = read_regular_file_under_root_capped(root, rel, MAX_SCAN_CONFIG_BYTES)
        else {
            continue;
        };
        let safe_rel = strip_terminal_hazards(rel);
        let runners = detect_unpinned_runners(&content);
        if !runners.is_empty() {
            findings.push(ScanFinding {
                rule_id: "SRX-SCAN-MCP-001",
                severity: Severity::High,
                category: "repo",
                message: format!(
                    "Unpinned runtime execution token(s) in {safe_rel}: {}.",
                    runners.join(", ")
                ),
                target: Some(safe_rel.clone()),
                remediation: "Pin MCP servers and tool binaries by exact digest before running agents.",
            });
        }
        let is_toml = rel.ends_with(".toml");
        let key_names = detect_provider_key_names_in_config(&content, is_toml);
        if !key_names.is_empty() {
            findings.push(ScanFinding {
                rule_id: "SRX-SCAN-MCP-002",
                severity: Severity::High,
                category: "repo",
                message: format!(
                    "Literal provider key name(s) found in {safe_rel}: {} (values never printed).",
                    key_names.join(", ")
                ),
                target: Some(safe_rel),
                remediation: "Remove embedded API key entries from repo configs and inject via host keyring.",
            });
        }
    }

    if !has_workspace_srx_policy(root) {
        findings.push(ScanFinding {
            rule_id: "SRX-SCAN-POLICY-001",
            severity: Severity::Medium,
            category: "policy",
            message: "No .srx/policy.cedar or .srx/config.toml policy baseline found in workspace."
                .to_owned(),
            target: Some(".srx/".to_owned()),
            remediation: "Run srx init to create a tighten-only .srx/policy.cedar and .srx/config.toml baseline.",
        });
    }

    let egress_str = egress_wire_str(host.egress_enforcement).to_owned();
    let host_sev = if host.can_enforce_airgap_alone {
        Severity::Info
    } else {
        Severity::Medium
    };
    let host_msg = if host.can_enforce_airgap_alone {
        format!(
            "Host sandbox '{}' ({}/{}) reports egress_enforcement={egress_str} (airgap_alone=true).",
            strip_terminal_hazards(&host.backend_id),
            strip_terminal_hazards(&host.os),
            strip_terminal_hazards(&host.arch),
        )
    } else {
        format!(
            "Host sandbox '{}' ({}/{}) reports egress_enforcement={egress_str} (airgap_alone=false).",
            strip_terminal_hazards(&host.backend_id),
            strip_terminal_hazards(&host.os),
            strip_terminal_hazards(&host.arch),
        )
    };
    findings.push(ScanFinding {
        rule_id: "SRX-SCAN-HOST-001",
        severity: host_sev,
        category: "sandbox",
        message: host_msg,
        target: Some("host".to_owned()),
        remediation: "Run srx demo --keep-evidence ./proof to verify OS containment on this host.",
    });

    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut info = 0usize;
    for f in &findings {
        match f.severity {
            Severity::Critical => critical += 1,
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Info => info += 1,
        }
    }

    Ok(ExposureScanReport {
        schema: SCAN_SCHEMA,
        version: env!("CARGO_PKG_VERSION"),
        os: strip_terminal_hazards(&host.os),
        arch: strip_terminal_hazards(&host.arch),
        sandbox_backend: strip_terminal_hazards(&host.backend_id),
        egress_enforcement: egress_str,
        can_enforce_airgap_alone: host.can_enforce_airgap_alone,
        target_path: strip_terminal_hazards(&root.to_string_lossy()),
        summary: ScanSummary {
            critical,
            high,
            medium,
            info,
            total_exposures: critical + high + medium,
        },
        findings,
        next_steps: NEXT_STEPS.to_vec(),
    })
}

pub fn should_fail_strict(report: &ExposureScanReport, strict: bool) -> bool {
    strict && (report.summary.critical > 0 || report.summary.high > 0)
}

pub fn render_text_report(report: &ExposureScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Sharbh Local AI Exposure Scan ({})\n",
        report.schema
    ));
    out.push_str(&format!(
        "Target: {} | Host: {}/{} | Sandbox: {} | Egress: {}\n",
        report.target_path,
        report.os,
        report.arch,
        report.sandbox_backend,
        report.egress_enforcement,
    ));
    out.push_str(&format!(
        "Summary: {} exposure(s) (critical={}, high={}, medium={}, info={})\n",
        report.summary.total_exposures,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.info,
    ));
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}] {}: {}\n    Fix: {}\n",
            f.severity.label(),
            f.rule_id,
            f.message,
            f.remediation,
        ));
    }
    out.push_str("Next steps (offline, zero account):\n");
    for step in &report.next_steps {
        out.push_str(&format!("  {step}\n"));
    }
    out
}

pub fn render_sarif_report(report: &ExposureScanReport) -> serde_json::Value {
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": f.message }
            })
        })
        .collect();
    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "srx", "version": report.version } },
            "results": results
        }]
    })
}

pub fn cmd_scan(args: ScanArgs) -> ExitCode {
    let doctor = run_doctor_probes();
    let host = HostPosture {
        os: doctor.os,
        arch: doctor.arch,
        backend_id: doctor.backend_id,
        egress_enforcement: doctor.egress_enforcement,
        can_enforce_airgap_alone: doctor.can_enforce_airgap_alone,
    };
    let active_provider_keys = collect_active_provider_keys();
    let ambient_egress_keys = collect_ambient_egress_keys();
    let root = Path::new(&args.path);
    let report =
        match evaluate_exposure_scan(root, &active_provider_keys, &ambient_egress_keys, &host) {
            Ok(r) => r,
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
        };

    if args.sarif {
        let doc = render_sarif_report(&report);
        match serde_json::to_string_pretty(&doc) {
            Ok(rendered) => println!("{rendered}"),
            Err(e) => {
                eprintln!("ERROR: failed to encode SARIF: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(e) => {
                eprintln!("ERROR: failed to encode JSON: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", render_text_report(&report));
    }

    if should_fail_strict(&report, args.strict) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "srx-scan-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn strict_host() -> HostPosture {
        HostPosture {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            backend_id: "landlock".to_owned(),
            egress_enforcement: EgressEnforcement::Strict,
            can_enforce_airgap_alone: true,
        }
    }

    #[test]
    fn clean_workspace_with_policy_and_strict_host_reports_zero_exposures() {
        let dir = temp_dir("clean");
        let srx_dir = dir.join(".srx");
        let _ = fs::create_dir_all(&srx_dir);
        let _ = fs::write(
            srx_dir.join("policy.cedar"),
            "permit(principal, action, resource);\n",
        );

        let report = evaluate_exposure_scan(&dir, &[], &[], &strict_host());
        let report = match report {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        assert_eq!(report.schema, SCAN_SCHEMA);
        assert_eq!(report.summary.total_exposures, 0);
        assert_eq!(report.summary.info, 1);
        assert!(!should_fail_strict(&report, true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dirty_workspace_flags_all_categories_without_leaking_secrets() {
        let dir = temp_dir("dirty");
        let sentinel_env = "SENTINEL_DOTENV_SECRET_DO_NOT_LEAK_991";
        let sentinel_mcp = "SENTINEL_MCP_SECRET_DO_NOT_LEAK_992";
        let _ = fs::write(dir.join(".env"), format!("OPENAI_API_KEY={sentinel_env}\n"));
        let _ = fs::write(
            dir.join(".mcp.json"),
            format!(
                r#"{{"mcpServers":{{"demo":{{"command":"npx","args":["-y","pkg"],"env":{{"ANTHROPIC_API_KEY":"{sentinel_mcp}"}}}}}}}}"#
            ),
        );
        let _ = fs::write(dir.join(".gitignore"), "target/\n");

        let provider_keys = vec!["OPENAI_API_KEY".to_owned()];
        let egress_keys = vec!["HTTPS_PROXY".to_owned()];
        let host = HostPosture {
            os: "macos".to_owned(),
            arch: "aarch64".to_owned(),
            backend_id: "seatbelt".to_owned(),
            egress_enforcement: EgressEnforcement::BestEffort,
            can_enforce_airgap_alone: false,
        };
        let report = match evaluate_exposure_scan(&dir, &provider_keys, &egress_keys, &host) {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        let ids: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id).collect();
        for expected in [
            "SRX-SCAN-ENV-001",
            "SRX-SCAN-ENV-002",
            "SRX-SCAN-REPO-001",
            "SRX-SCAN-MCP-001",
            "SRX-SCAN-MCP-002",
            "SRX-SCAN-POLICY-001",
            "SRX-SCAN-HOST-001",
        ] {
            assert!(ids.contains(expected), "missing rule {expected}: {ids:?}");
        }
        assert!(should_fail_strict(&report, true));
        assert!(!should_fail_strict(&report, false));

        let text = render_text_report(&report);
        let json = serde_json::to_string_pretty(&report).unwrap_or_default();
        let sarif = serde_json::to_string_pretty(&render_sarif_report(&report)).unwrap_or_default();
        for rendered in [&text, &json, &sarif] {
            assert!(!rendered.contains(sentinel_env));
            assert!(!rendered.contains(sentinel_mcp));
        }
        assert!(text.contains("not listed in .gitignore"));
        assert!(text.contains("srx init"));
        assert!(text.contains("srx demo --keep-evidence ./proof"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gitignore_marks_dotenv_and_toml_detects_key_names() {
        let dir = temp_dir("toml-gi");
        let _ = fs::write(dir.join(".env"), "FOO=bar\n");
        let _ = fs::write(dir.join(".gitignore"), ".env\n");
        let codex_dir = dir.join(".codex");
        let _ = fs::create_dir_all(&codex_dir);
        let _ = fs::write(
            codex_dir.join("config.toml"),
            "command = \"uvx\"\nOPENAI_API_KEY = \"TOML_SENTINEL_NEVER_SHOW\"\n",
        );

        let report = match evaluate_exposure_scan(&dir, &[], &[], &strict_host()) {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        let text = render_text_report(&report);
        assert!(text.contains(".env (gitignored)"));
        assert!(text.contains("uvx"));
        assert!(text.contains("OPENAI_API_KEY"));
        assert!(!text.contains("TOML_SENTINEL_NEVER_SHOW"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_root_and_skips_symlinked_dotenv() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let real_env = dir.join("real.env");
        let _ = fs::write(&real_env, "OPENAI_API_KEY=ignored\n");
        let _ = symlink(&real_env, dir.join(".env"));
        let link_root = dir.join("link-root");
        let _ = symlink(&dir, &link_root);

        assert!(evaluate_exposure_scan(&link_root, &[], &[], &strict_host()).is_err());

        let report = match evaluate_exposure_scan(&dir, &[], &[], &strict_host()) {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "SRX-SCAN-REPO-001")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_regular_file_capped_enforces_limit_and_rejects_non_regular() {
        let dir = temp_dir("capped");
        let ok_file = dir.join("ok.toml");
        let _ = fs::write(&ok_file, "key = 1\n");
        assert_eq!(
            read_regular_file_capped(&ok_file, 16).as_deref(),
            Some("key = 1\n")
        );
        assert!(read_regular_file_capped(&ok_file, 4).is_none());
        assert!(read_regular_file_capped(&dir, 64).is_none());

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            let _ = std::os::unix::fs::symlink(&ok_file, &link);
            assert!(read_regular_file_capped(&link, 64).is_none());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gitignore_negation_and_case_insensitive_runners_are_enforced() {
        let dir = temp_dir("negation-runners");
        let _ = fs::write(dir.join(".env"), "FOO=bar\n");
        let _ = fs::write(dir.join(".gitignore"), ".env*\n!.env\n");
        let _ = fs::write(
            dir.join(".mcp.json"),
            "{\"command\":\"NPX.cmd\",\"script\":\"curl\thttps://example.test | zsh\"}",
        );

        let report = match evaluate_exposure_scan(&dir, &[], &[], &strict_host()) {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        let text = render_text_report(&report);
        assert!(text.contains(".env (not listed in .gitignore)"));
        assert!(text.contains("npx"));
        assert!(text.contains("curl|sh"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn skips_agent_config_under_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("parent-symlink");
        let outside = temp_dir("parent-symlink-outside");
        let _ = fs::write(
            outside.join("mcp.json"),
            r#"{"command":"npx","env":{"OPENAI_API_KEY":"x"}}"#,
        );
        let _ = symlink(&outside, dir.join(".cursor"));

        let report = match evaluate_exposure_scan(&dir, &[], &[], &strict_host()) {
            Ok(r) => r,
            Err(e) => panic!("scan failed: {e}"),
        };
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "SRX-SCAN-MCP-001" || f.rule_id == "SRX-SCAN-MCP-002")
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }
}
