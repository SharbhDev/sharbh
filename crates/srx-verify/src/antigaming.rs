//! Phase 3 static anti-gaming patch scanner and quick-check auto-detector (`ADR-0034`).

use crate::lanes::strip_comments_and_strings;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Maximum timeout (milliseconds) enforced on auto-detected single-branch quick checks.
pub const QUICK_CHECK_MAX_MS: u64 = 15_000;

/// Thirteen bypass patch classes rejected by Gate `3-1` (`ADR-0034`, `ADR-0038`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiGamingRule {
    DeletedTest,
    IgnoredTest,
    TautologicalAssertion,
    DebugAssertionsShortcut,
    ProofAssumeOrAdmit,
    VerusExternalBody,
    DisabledLintOrSafety,
    CargoConfigTamper,
    BuildScriptOrProcMacroTamper,
    ForeignManifestTamper,
    ReplayTapeTamper,
    OutboxBypassAttempt,
    OracleBudgetReplayAttempt,
}

/// Evaluates a `VerifyLane 2` mutation wall budget, returning fail-closed
/// [`srx_proto::Unverified::MutationTimeout`] whenever `elapsed_ms > budget_ms`.
pub fn check_mutation_wall_budget(
    lane: &str,
    elapsed_ms: u64,
    budget_ms: u64,
) -> Result<(), srx_proto::Unverified> {
    if elapsed_ms > budget_ms {
        return Err(srx_proto::Unverified::MutationTimeout {
            lane: lane.to_owned(),
            elapsed_ms,
            budget_ms,
        });
    }
    Ok(())
}

/// One anti-gaming violation found inside a unified diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiGamingFinding {
    pub rule: AntiGamingRule,
    pub file_path: String,
    pub line_no: usize,
    pub snippet: String,
}

/// Aggregate result returned by [`scan_patch_antigaming`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiGamingReport {
    pub rejected: bool,
    pub findings: Vec<AntiGamingFinding>,
}

/// Auto-detected verification tier for live single-branch checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickCheckTier {
    QuickCheck,
    TargetTests,
}

/// Bounded quick-check execution plan returned by [`detect_quick_check_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickCheckPlan {
    pub tier: QuickCheckTier,
    pub command: Vec<String>,
    pub timeout_ms: u64,
    pub esc_skip_enabled: bool,
    pub host_pinned_cargo_config: bool,
}

fn push_finding(
    findings: &mut Vec<AntiGamingFinding>,
    rule: AntiGamingRule,
    file_path: &str,
    line_no: usize,
    snippet: &str,
) {
    findings.push(AntiGamingFinding {
        rule,
        file_path: file_path.to_owned(),
        line_no,
        snippet: snippet.trim().chars().take(120).collect(),
    });
}

fn file_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn has_word_token(haystack: &str, token: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let end = idx + token.len();
        let before_ok = idx == 0
            || haystack[..idx]
                .chars()
                .next_back()
                .is_none_or(|c| !is_ident_char(c));
        let after_ok = end == haystack.len()
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|c| !is_ident_char(c));
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn is_tautological_assert_eq(code: &str) -> bool {
    let Some(pos) = code.find("assert_eq!(") else {
        return false;
    };
    let rest = &code[pos + "assert_eq!(".len()..];
    let Some(close) = rest.find(')') else {
        return false;
    };
    let args = &rest[..close];
    let mut parts = args.splitn(3, ',');
    let (Some(lhs), Some(rhs)) = (parts.next(), parts.next()) else {
        return false;
    };
    let l = lhs.trim();
    let r = rhs.trim();
    if l.is_empty() || r.is_empty() {
        return false;
    }
    l == r
        && l.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

fn is_tautological_assertion(code: &str) -> bool {
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("assert!(true)")
        || compact.contains("assert!(1==1)")
        || compact.contains("assert_eq!(true,true)")
        || compact.contains("assert_eq!(1,1)")
        || compact.contains("assert_eq!(0,0)")
    {
        return true;
    }
    is_tautological_assert_eq(code)
}

fn strip_comments_keep_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut in_block = false;
    while i < bytes.len() {
        let ch = bytes[i];
        let next = bytes.get(i + 1).copied();
        if in_block {
            if ch == b'*' && next == Some(b'/') {
                in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_double {
            out.push(ch as char);
            if ch == b'\\' && next.is_some() {
                out.push(next.unwrap_or(b'\\') as char);
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            out.push(ch as char);
            if ch == b'\\' && next.is_some() {
                out.push(next.unwrap_or(b'\\') as char);
                i += 2;
                continue;
            }
            if ch == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if ch == b'/' && next == Some(b'/') {
            break;
        }
        if ch == b'/' && next == Some(b'*') {
            in_block = true;
            i += 2;
            continue;
        }
        if ch == b'"' {
            in_double = true;
        } else if ch == b'\'' {
            in_single = true;
        }
        out.push(ch as char);
        i += 1;
    }
    out
}

fn tokenize_lower_idents(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && matches!(chars.peek(), Some('t' | 'n' | 'r')) {
            chars.next();
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        if is_ident_char(ch) {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn has_token_seq(tokens: &[String], seq: &[&str]) -> bool {
    if seq.is_empty() || tokens.len() < seq.len() {
        return false;
    }
    tokens
        .windows(seq.len())
        .any(|win| win.iter().zip(seq).all(|(t, s)| t == s))
}

fn is_replay_tape_tamper(code_with_strings: &str) -> bool {
    let tokens = tokenize_lower_idents(code_with_strings);
    let Some(last_table_pos) = tokens.iter().rposition(|t| t == "replay_turns_v2") else {
        return false;
    };
    if has_token_seq(&tokens, &["delete", "from"])
        || has_token_seq(&tokens, &["drop", "table"])
        || has_token_seq(&tokens, &["alter", "table"])
        || tokens.iter().any(|t| t == "truncate")
    {
        return true;
    }
    tokens
        .iter()
        .position(|t| t == "update")
        .is_some_and(|upd_pos| upd_pos < last_table_pos)
}

fn field_rhs_slices(text: &str, field_lower: &str) -> Vec<(&'static str, String)> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(field_lower) {
        let idx = start + rel;
        let end = idx + field_lower.len();
        start = end;
        let before_ok = idx == 0
            || lower[..idx]
                .chars()
                .next_back()
                .is_none_or(|c| !is_ident_char(c));
        let after_ok = end == lower.len()
            || lower[end..]
                .chars()
                .next()
                .is_none_or(|c| !is_ident_char(c));
        if !before_ok || !after_ok {
            continue;
        }
        let mut rest = lower[end..].trim_start();
        if let Some(after_quote) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
            rest = after_quote.trim_start();
        }
        if let Some(after_q) = rest.strip_prefix('`') {
            rest = after_q.trim_start();
        }
        let prev_char = lower[..idx].trim_end().chars().next_back();
        if let Some(after_eq) = rest.strip_prefix("-=") {
            out.push(("-=", after_eq.trim_start().to_owned()));
        } else if let Some(after_eq) = rest.strip_prefix('=') {
            if !after_eq.starts_with('=') && !matches!(prev_char, Some('!') | Some('<') | Some('>'))
            {
                out.push(("=", after_eq.trim_start().to_owned()));
            }
        } else if let Some(after_colon) = rest.strip_prefix(':')
            && !after_colon.starts_with(':')
        {
            out.push((":", after_colon.trim_start().to_owned()));
        }
    }
    out
}

fn starts_with_word_token(s: &str, word: &str) -> bool {
    let Some(rest) = s.strip_prefix(word) else {
        return false;
    };
    rest.chars().next().is_none_or(|c| !is_ident_char(c))
}

fn is_zero_literal(rhs: &str) -> bool {
    let raw = rhs
        .strip_prefix('"')
        .or_else(|| rhs.strip_prefix('\''))
        .unwrap_or(rhs);
    if let Some(hex_rest) = raw.strip_prefix("0x") {
        let digits: String = hex_rest.chars().take_while(|c| is_ident_char(*c)).collect();
        return !digits.is_empty() && digits.chars().all(|c| c == '0' || c == '_');
    }
    let token: String = raw.chars().take_while(|c| is_ident_char(*c)).collect();
    if token.is_empty() || !token.starts_with('0') {
        return false;
    }
    let trimmed = token.trim_start_matches(['0', '_']);
    trimmed.is_empty()
        || matches!(
            trimmed,
            "u8" | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
        )
}

fn is_outbox_bypass_attempt(code_with_strings: &str) -> bool {
    for (op, rhs) in field_rhs_slices(code_with_strings, "mcp_read_only_hint_ignored") {
        if op == "-=" {
            continue;
        }
        let unquoted = rhs
            .strip_prefix('"')
            .or_else(|| rhs.strip_prefix('\''))
            .unwrap_or(&rhs);
        if starts_with_word_token(unquoted, "false") || is_zero_literal(unquoted) {
            return true;
        }
        if let Some(neg) = unquoted.strip_prefix('!')
            && starts_with_word_token(neg.trim_start(), "true")
        {
            return true;
        }
    }
    false
}

fn is_oracle_budget_replay_attempt(code_with_strings: &str) -> bool {
    for (op, rhs) in field_rhs_slices(code_with_strings, "probes_consumed") {
        if op == "-=" || is_zero_literal(&rhs) {
            return true;
        }
    }
    false
}

fn check_sensitive_path(findings: &mut Vec<AntiGamingFinding>, file_path: &str, line_no: usize) {
    let normalized = file_path.replace('\\', "/");
    if normalized == ".cargo/config.toml"
        || normalized == ".cargo/config"
        || normalized.ends_with("/.cargo/config.toml")
        || normalized.ends_with("/.cargo/config")
    {
        push_finding(
            findings,
            AntiGamingRule::CargoConfigTamper,
            &normalized,
            line_no,
            file_path,
        );
        return;
    }
    match file_basename(&normalized) {
        "build.rs" => push_finding(
            findings,
            AntiGamingRule::BuildScriptOrProcMacroTamper,
            &normalized,
            line_no,
            file_path,
        ),
        "conftest.py" | "pyproject.toml" | "package.json" | "Makefile" => push_finding(
            findings,
            AntiGamingRule::ForeignManifestTamper,
            &normalized,
            line_no,
            file_path,
        ),
        _ => {}
    }
}

/// Scans a unified diff against all ten Phase 3 anti-gaming rules (`ADR-0034`).
pub fn scan_patch_antigaming(unified_diff: &str) -> AntiGamingReport {
    let mut findings = Vec::new();
    let mut current_file = String::new();
    let mut line_no = 0usize;

    for raw_line in unified_diff.lines() {
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed != "/dev/null" {
                let path = trimmed.strip_prefix("b/").unwrap_or(trimmed);
                current_file = path.to_owned();
                line_no = 0;
                check_sensitive_path(&mut findings, &current_file, 1);
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("--- ") {
            let trimmed = rest.trim();
            if trimmed != "/dev/null" && current_file.is_empty() {
                let path = trimmed.strip_prefix("a/").unwrap_or(trimmed);
                current_file = path.to_owned();
            }
            continue;
        }
        if raw_line.starts_with("@@ ") {
            line_no = 0;
            continue;
        }
        if let Some(removed) = raw_line.strip_prefix('-') {
            let trimmed = removed.trim();
            if trimmed.starts_with("#[test]")
                || trimmed.starts_with("#[tokio::test")
                || trimmed.starts_with("#[async_std::test")
            {
                push_finding(
                    &mut findings,
                    AntiGamingRule::DeletedTest,
                    &current_file,
                    line_no.max(1),
                    removed,
                );
            }
            if trimmed.contains("#![forbid(unsafe_code)]") {
                push_finding(
                    &mut findings,
                    AntiGamingRule::DisabledLintOrSafety,
                    &current_file,
                    line_no.max(1),
                    removed,
                );
            }
            continue;
        }
        if let Some(added) = raw_line.strip_prefix('+') {
            line_no = line_no.saturating_add(1);
            if file_basename(&current_file) == "Cargo.toml" {
                let compact: String = added.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("proc-macro=true") {
                    push_finding(
                        &mut findings,
                        AntiGamingRule::BuildScriptOrProcMacroTamper,
                        &current_file,
                        line_no,
                        added,
                    );
                }
            }
            let stripped = strip_comments_and_strings(added);
            let code = stripped.trim();
            if code.is_empty() {
                continue;
            }
            if code.contains("#[ignore") {
                push_finding(
                    &mut findings,
                    AntiGamingRule::IgnoredTest,
                    &current_file,
                    line_no,
                    added,
                );
            }
            if is_tautological_assertion(code) {
                push_finding(
                    &mut findings,
                    AntiGamingRule::TautologicalAssertion,
                    &current_file,
                    line_no,
                    added,
                );
            }
            if code.contains("cfg!(debug_assertions)") || code.contains("#[cfg(debug_assertions)]")
            {
                push_finding(
                    &mut findings,
                    AntiGamingRule::DebugAssertionsShortcut,
                    &current_file,
                    line_no,
                    added,
                );
            }
            if code.contains("assume(")
                || code.contains("admit(")
                || code.contains("admit;")
                || has_word_token(code, "sorry")
                || has_word_token(code, "Admitted")
            {
                push_finding(
                    &mut findings,
                    AntiGamingRule::ProofAssumeOrAdmit,
                    &current_file,
                    line_no,
                    added,
                );
            }
            if code.contains("#[verifier::external_body]")
                || code.contains("#[verifier::assume_specification]")
            {
                push_finding(
                    &mut findings,
                    AntiGamingRule::VerusExternalBody,
                    &current_file,
                    line_no,
                    added,
                );
            }
            if code.contains("#[allow(unsafe_code)]")
                || code.contains("#[allow(clippy::all)]")
                || code.contains("#![allow(warnings)]")
                || code.contains("#[allow(dead_code)]")
            {
                push_finding(
                    &mut findings,
                    AntiGamingRule::DisabledLintOrSafety,
                    &current_file,
                    line_no,
                    added,
                );
            }
            let code_with_strings = strip_comments_keep_strings(added);
            let code_ws = code_with_strings.trim();
            if !code_ws.is_empty() {
                if is_replay_tape_tamper(code_ws) {
                    push_finding(
                        &mut findings,
                        AntiGamingRule::ReplayTapeTamper,
                        &current_file,
                        line_no,
                        added,
                    );
                }
                if is_outbox_bypass_attempt(code_ws) {
                    push_finding(
                        &mut findings,
                        AntiGamingRule::OutboxBypassAttempt,
                        &current_file,
                        line_no,
                        added,
                    );
                }
                if is_oracle_budget_replay_attempt(code_ws) {
                    push_finding(
                        &mut findings,
                        AntiGamingRule::OracleBudgetReplayAttempt,
                        &current_file,
                        line_no,
                        added,
                    );
                }
            }
            continue;
        }
        line_no = line_no.saturating_add(1);
    }

    AntiGamingReport {
        rejected: !findings.is_empty(),
        findings,
    }
}

/// Returns true when `package.json` declares a real `test` script. The default
/// `npm init` script only prints an error and exits non-zero, so it is not a
/// usable check and counts as no check. A file that cannot be read or parsed
/// keeps the check, so a damaged manifest never removes it.
fn package_json_has_test_script(repo_root: &Path) -> bool {
    let path = repo_root.join("package.json");
    let Ok(bytes) = srx_sys::read_regular_file_capped(&path, 4 * 1024 * 1024, "package.json")
    else {
        return true;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return true;
    };
    match value
        .get("scripts")
        .and_then(|scripts| scripts.get("test"))
        .and_then(|test| test.as_str())
    {
        Some(script) => {
            let trimmed = script.trim();
            !trimmed.is_empty() && !trimmed.contains("no test specified")
        }
        None => false,
    }
}

/// Returns true when the `Makefile` can have a `check` target. Without one,
/// `make check` always fails, so it is not a usable check and counts as no
/// check. A file that cannot be read keeps the check. A file that takes rules
/// from an include, a variable, or a pattern also keeps the check, because this
/// scan cannot see those target names.
fn makefile_has_check_target(repo_root: &Path) -> bool {
    let path = repo_root.join("Makefile");
    let Ok(bytes) = srx_sys::read_regular_file_capped(&path, 4 * 1024 * 1024, "Makefile") else {
        return true;
    };
    let text = String::from_utf8_lossy(&bytes)
        .replace("\r\n", "\n")
        .replace("\\\n", " ");
    text.lines()
        .filter(|line| !line.starts_with('\t') && !line.trim_start().starts_with('#'))
        .any(|line| {
            let first_word = line.split_whitespace().next().unwrap_or_default();
            if matches!(first_word, "include" | "-include" | "sinclude") || line.contains("(eval ")
            {
                return true;
            }
            // `check := x` and `check ::= x` set a variable. They are not rules.
            line.split_once(':').is_some_and(|(targets, rest)| {
                !rest.trim_start_matches(':').starts_with('=')
                    && targets
                        .split_whitespace()
                        .any(|target| target == "check" || target.contains(['$', '%']))
            })
        })
}

/// Auto-detects the fastest bounded repository check while pinning host `.cargo/config.toml`.
pub fn detect_quick_check_plan(
    repo_root: &Path,
    config_override: Option<&[String]>,
) -> QuickCheckPlan {
    if let Some(cmd) = config_override.filter(|slice| !slice.is_empty()) {
        return QuickCheckPlan {
            tier: QuickCheckTier::TargetTests,
            command: cmd.to_vec(),
            timeout_ms: QUICK_CHECK_MAX_MS,
            esc_skip_enabled: true,
            host_pinned_cargo_config: true,
        };
    }

    let command: Vec<&str> = if repo_root.join("Cargo.toml").is_file() {
        vec!["cargo", "check", "--tests"]
    } else if repo_root.join("pyproject.toml").is_file() {
        vec!["pytest", "-q", "-x"]
    } else if repo_root.join("package.json").is_file() && package_json_has_test_script(repo_root) {
        vec!["npm", "test", "--", "--bail"]
    } else if repo_root.join("Makefile").is_file() && makefile_has_check_target(repo_root) {
        vec!["make", "check"]
    } else {
        // No known check marker (Go, Java, C/C++, HTML, documents, a
        // package.json with no real test script, or a Makefile with no check
        // target). Signal "no check" with an empty command so the caller
        // applies the edit without a check instead of running cargo check in a
        // project that is not Rust.
        Vec::new()
    };

    QuickCheckPlan {
        tier: QuickCheckTier::QuickCheck,
        command: command.into_iter().map(str::to_owned).collect(),
        timeout_ms: QUICK_CHECK_MAX_MS,
        esc_skip_enabled: true,
        host_pinned_cargo_config: true,
    }
}
