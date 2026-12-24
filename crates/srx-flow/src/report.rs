use crate::issue::resolve_target_repo;
use crate::json::{JsonValue, parse_json};
use crate::lock::{now_epoch_secs, reject_if_symlink_or_nonfile};
use crate::worktree::{
    GH_CMD_TIMEOUT, MAX_CMD_STDERR_BYTES, MAX_CMD_STDOUT_BYTES, git_output, run_command_bounded,
};
use std::env;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

pub const BUG_SCHEMA: &str = "sharbh.report/v1";
pub const FEATURE_SCHEMA: &str = "sharbh.feature/v1";
pub const MAX_INPUT_BYTES: usize = 1_048_576;
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 65_536;
pub const MAX_BODY_BYTES: usize = 65_536;

pub const ALLOWED_SURFACES: &[&str] =
    &["cli", "tui", "gui", "web", "mobile", "tablet", "tv", "docs"];
pub const PRANGRI_SURFACES: &[&str] = &["desktop", "web", "mobile", "tablet", "tv", "sbc", "docs"];
pub const SHULNI_SURFACES: &[&str] = &["compiler", "stdlib", "wasm32", "c11-abi", "xtask", "docs"];
pub const ALLOWED_SYMPTOMS: &[&str] = &[
    "crash",
    "wrong-result",
    "regression",
    "doc-or-spec-defect",
    "security-policy",
];

/// Return allowed surface tokens for a Trinity repository profile.
pub fn allowed_surfaces_for_profile(profile: &str) -> Result<&'static [&'static str], String> {
    match profile {
        "sharbh" => Ok(ALLOWED_SURFACES),
        "prangri" => Ok(PRANGRI_SURFACES),
        "shulni" => Ok(SHULNI_SURFACES),
        other => Err(format!(
            "invalid --profile '{other}'. Allowed: sharbh, prangri, shulni."
        )),
    }
}
const ALLOWED_RELEASES: &[&str] = &["v0.1.0", "v0.2.0", "v0.3.0", "v0.4.0"];

const ALLOWED_EMAIL_EXACT: &[&str] = &["sarvex.jatasra@gmail.com"];
const ALLOWED_EMAIL_DOMAINS: &[&str] = &["example.com", "example.org", "example.net"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedReport {
    pub kind: String,
    pub title: String,
    pub surface: String,
    pub labels: Vec<String>,
    pub rendered_body: String,
    pub body_sha256: String,
    pub redactions: usize,
    pub warnings: Vec<String>,
}

const SHA256_H: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (idx, word) in block.as_chunks::<4>().0.iter().enumerate() {
        w[idx] = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Compute lowercase FIPS 180-4 SHA-256 hex digest in pure Rust with zero subprocesses.
pub fn sha256_hex(data: &[u8]) -> Result<String, String> {
    let mut state = SHA256_H;
    let (blocks, tail) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }

    let bit_len = (data.len() as u128).wrapping_mul(8) as u64;
    let mut last = [0u8; 64];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    if tail.len() >= 56 {
        sha256_compress(&mut state, &last);
        last = [0u8; 64];
    }
    last[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &last);

    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(&mut hex, "{word:08x}");
    }
    Ok(hex)
}

fn is_left_secret_boundary(bytes: &[u8], pos: usize, allow_prev_hyphen: bool) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = bytes[pos - 1];
    if prev.is_ascii_alphanumeric() || prev == b'_' {
        return false;
    }
    if !allow_prev_hyphen && prev == b'-' {
        return false;
    }
    true
}

fn has_bounded_prefix(text: &str, prefix: &str, allow_prev_hyphen: bool) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = text[start..].find(prefix) {
        let abs = start + rel;
        let tail = &text[abs + prefix.len()..];
        let has_value = tail.chars().next().is_some_and(|c| !c.is_whitespace());
        if has_value && is_left_secret_boundary(bytes, abs, allow_prev_hyphen) {
            return true;
        }
        start = abs + prefix.len();
    }
    false
}

/// Scan text for secret tokens, private keys, credential assignments, and private email addresses.
pub fn scan_secret_residue(text: &str) -> Vec<String> {
    let mut hits = Vec::new();

    if text.contains("-----BEGIN ")
        && (text.contains("PRIVATE KEY-----") || text.contains("PRIVATE KEY BLOCK-----"))
    {
        hits.push("PEM or PGP private key block detected".to_owned());
    }

    // AWS access key IDs (AKIA / ASIA + 16 uppercase alnum).
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 20 <= bytes.len() {
        let tag = &bytes[i..i + 4];
        if (tag == b"AKIA" || tag == b"ASIA")
            && is_left_secret_boundary(bytes, i, false)
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            hits.push("AWS access key ID detected".to_owned());
            break;
        }
        i += 1;
    }

    for (prefix, label, allow_prev_hyphen) in [
        ("ghp_", "GitHub personal access token", false),
        ("gho_", "GitHub OAuth token", false),
        ("ghu_", "GitHub user-to-server token", false),
        ("ghs_", "GitHub server-to-server token", false),
        ("ghr_", "GitHub refresh token", false),
        ("github_pat_", "GitHub fine-grained token", false),
        ("glpat-", "GitLab personal access token", false),
        ("npm_", "npm access token", false),
        ("hf_", "Hugging Face token", false),
        ("AIza", "Google API key", false),
        ("sk-ant-", "Anthropic API key", false),
        ("sk-proj-", "OpenAI project API key", false),
        ("sk-live-", "Live secret key", false),
        ("sk_live_", "Stripe live secret key", false),
        ("rk_live_", "Stripe live restricted key", false),
        ("xoxb-", "Slack bot token", false),
        ("xoxp-", "Slack user token", false),
        ("xoxa-", "Slack app token", false),
        ("xoxs-", "Slack legacy token", false),
        ("xoxe-", "Slack configuration token", false),
        ("SRX-PQC-SK1:", "Sharbh PQC private key", true),
        ("SRX-PQC-WRAP1:", "Sharbh PQC wrapped key", true),
    ] {
        if has_bounded_prefix(text, prefix, allow_prev_hyphen) {
            hits.push(format!("{label} prefix '{prefix}' detected"));
        }
    }

    // Generic sk-<20+ alnum> key check.
    if has_prefixed_token(text, "sk-", 20) {
        hits.push("Generic secret key 'sk-...' detected".to_owned());
    }

    // Authorization: Bearer <non-placeholder>
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("authorization:") {
            let rest = line[pos + "authorization:".len()..].trim();
            if let Some(bearer) = rest
                .strip_prefix("Bearer ")
                .or_else(|| rest.strip_prefix("bearer "))
            {
                let val = bearer.split_whitespace().next().unwrap_or("");
                if !val.is_empty() && !is_placeholder(val) {
                    hits.push("Bearer token header value detected".to_owned());
                }
            }
        }
    }

    // Credential assignment checks (API_KEY=, SECRET=, TOKEN=, PASSWORD=).
    for line in text.lines() {
        if let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .to_ascii_uppercase();
            if matches!(key.as_str(), "API_KEY" | "SECRET" | "TOKEN" | "PASSWORD") {
                let val = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
                if !val.is_empty() && !is_placeholder(val) {
                    hits.push(format!("Credential assignment '{key}=' detected"));
                }
            }
        }
    }

    // Non-example email address check.
    for token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';'
            )
    }) {
        if !token.contains('@') {
            continue;
        }
        let cleaned = token.trim_matches(|c: char| c == '.' || c == ':');
        let Some((local, domain)) = cleaned.split_once('@') else {
            continue;
        };
        if local.is_empty() || domain.is_empty() || !domain.contains('.') || domain.contains('@') {
            continue;
        }
        let lower_full = cleaned.to_ascii_lowercase();
        let lower_domain = domain.to_ascii_lowercase();
        if ALLOWED_EMAIL_EXACT.contains(&lower_full.as_str())
            || ALLOWED_EMAIL_DOMAINS
                .iter()
                .any(|d| lower_domain == *d || lower_domain.ends_with(&format!(".{d}")))
        {
            continue;
        }
        if !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        {
            continue;
        }
        hits.push(format!(
            "Non-example email address detected (domain '{lower_domain}')"
        ));
    }

    hits
}

fn has_prefixed_token(text: &str, prefix: &str, min_tail: usize) -> bool {
    let mut start = 0;
    while let Some(pos) = text[start..].find(prefix) {
        let abs = start + pos;
        let prev_ok = abs == 0
            || !text[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok {
            let tail = &text[abs + prefix.len()..];
            let count = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                .count();
            if count >= min_tail {
                return true;
            }
        }
        start = abs + prefix.len();
    }
    false
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    (val.starts_with('<') && val.ends_with('>'))
        || lower.starts_with("redacted")
        || lower.starts_with("your_")
        || lower.starts_with("example")
        || lower.starts_with("placeholder")
        || lower.bytes().all(|b| b == b'x' || b == b'*')
}

/// Replace local repository and home paths with `<REPO>` and `<HOME>`.
pub fn redact_local_paths(text: &str, repo: &Path) -> (String, usize) {
    let mut pairs: Vec<(String, &'static str)> = Vec::new();
    if let Ok(canon) = fs::canonicalize(repo) {
        let s = canon.to_string_lossy().into_owned();
        if s.len() > 1 {
            pairs.push((s, "<REPO>"));
        }
    }
    let raw_repo = repo.to_string_lossy().into_owned();
    if raw_repo.len() > 1 && !pairs.iter().any(|(p, _)| p == &raw_repo) {
        pairs.push((raw_repo, "<REPO>"));
    }
    if let Ok(home) = env::var("HOME")
        && home.len() > 1
    {
        pairs.push((home, "<HOME>"));
    }
    // Replace longest paths first so <REPO> wins over <HOME>.
    pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let mut out = text.to_owned();
    let mut count = 0usize;
    for (needle, replacement) in pairs {
        if out.contains(&needle) {
            let matches = out.matches(&needle).count();
            out = out.replace(&needle, replacement);
            count += matches;
        }
    }
    (out, count)
}

/// Return a compact JSON schema guide (`<= 2 KiB`) for `bug` or `feature`.
pub fn report_schema(kind: &str) -> Result<String, String> {
    match kind {
        "bug" => Ok(format!(
            "{{\n  \"schema\": \"{BUG_SCHEMA}\",\n  \"required\": [\"title\", \"surface\", \"symptom_kind\", \"os\", \"steps\", \"expected\", \"actual\"],\n  \"optional\": [\"crate\", \"diagnostics\", \"version\", \"git_head\"],\n  \"enums\": {{\n    \"surface\": [\"cli\", \"tui\", \"gui\", \"web\", \"mobile\", \"tablet\", \"tv\", \"docs\"],\n    \"symptom_kind\": [\"crash\", \"wrong-result\", \"regression\", \"doc-or-spec-defect\", \"security-policy\"]\n  }},\n  \"limits\": {{ \"title_max_chars\": {MAX_TITLE_CHARS}, \"body_max_chars\": {MAX_BODY_CHARS}, \"input_max_bytes\": {MAX_INPUT_BYTES} }}\n}}\n"
        )),
        "feature" => Ok(format!(
            "{{\n  \"schema\": \"{FEATURE_SCHEMA}\",\n  \"required\": [\"title\", \"surface\", \"problem\", \"proposal\", \"license_impact\", \"acceptance_criteria\"],\n  \"optional\": [\"crate\", \"target_release\", \"track\", \"version\", \"git_head\"],\n  \"enums\": {{\n    \"surface\": [\"cli\", \"tui\", \"gui\", \"web\", \"mobile\", \"tablet\", \"tv\", \"docs\"],\n    \"target_release\": [\"v0.1.0\", \"v0.2.0\", \"v0.3.0\", \"v0.4.0\"]\n  }},\n  \"limits\": {{ \"title_max_chars\": {MAX_TITLE_CHARS}, \"body_max_chars\": {MAX_BODY_CHARS}, \"input_max_bytes\": {MAX_INPUT_BYTES} }}\n}}\n"
        )),
        other => Err(format!(
            "unknown report kind '{other}'. Expected 'bug' or 'feature'."
        )),
    }
}

/// Scaffold a read-only JSON skeleton with safe host and repository metadata.
pub fn prepare_report(
    repo: &Path,
    kind: &str,
    surface: Option<&str>,
    crate_scope: Option<&str>,
) -> Result<String, String> {
    let chosen_surface = surface.unwrap_or("cli");
    if !ALLOWED_SURFACES.contains(&chosen_surface) {
        return Err(format!(
            "invalid --surface '{chosen_surface}'. Allowed: {}.",
            ALLOWED_SURFACES.join(", ")
        ));
    }

    let version = crate::lock::read_regular_utf8_capped(&repo.join("VERSION"), 64 * 1024)
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());
    let git_head = git_output(repo, &["rev-parse", "--short=12", "HEAD"])
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());
    let os_desc = format!("{} {}", env::consts::OS, env::consts::ARCH);

    let mut obj = JsonValue::empty_object();
    match kind {
        "bug" => {
            obj.set("schema", JsonValue::String(BUG_SCHEMA.to_owned()));
            obj.set(
                "title",
                JsonValue::String("TODO: short one-line defect summary".to_owned()),
            );
            obj.set("surface", JsonValue::String(chosen_surface.to_owned()));
            obj.set("symptom_kind", JsonValue::String("wrong-result".to_owned()));
            obj.set("os", JsonValue::String(os_desc));
            obj.set("version", JsonValue::String(version));
            obj.set("git_head", JsonValue::String(git_head));
            obj.set(
                "crate",
                JsonValue::String(crate_scope.unwrap_or("srx-flow").to_owned()),
            );
            obj.set(
                "steps",
                JsonValue::Array(vec![JsonValue::String(
                    "TODO: step-by-step reproduction".to_owned(),
                )]),
            );
            obj.set(
                "expected",
                JsonValue::String("TODO: expected behavior".to_owned()),
            );
            obj.set(
                "actual",
                JsonValue::String("TODO: actual behavior".to_owned()),
            );
            obj.set("diagnostics", JsonValue::String(String::new()));
            obj.set(
                "srx_flow_version",
                JsonValue::String(env!("CARGO_PKG_VERSION").to_owned()),
            );
        }
        "feature" => {
            obj.set("schema", JsonValue::String(FEATURE_SCHEMA.to_owned()));
            obj.set(
                "title",
                JsonValue::String("TODO: short one-line enhancement summary".to_owned()),
            );
            obj.set("surface", JsonValue::String(chosen_surface.to_owned()));
            obj.set("target_release", JsonValue::String("v0.1.0".to_owned()));
            obj.set("version", JsonValue::String(version));
            obj.set("git_head", JsonValue::String(git_head));
            obj.set(
                "crate",
                JsonValue::String(crate_scope.unwrap_or("srx-flow").to_owned()),
            );
            obj.set("track", JsonValue::String(String::new()));
            obj.set(
                "problem",
                JsonValue::String("TODO: developer problem statement".to_owned()),
            );
            obj.set(
                "proposal",
                JsonValue::String("TODO: pure-Rust proposal".to_owned()),
            );
            obj.set(
                "license_impact",
                JsonValue::String("Zero new crates (Apache-2.0 std-only)".to_owned()),
            );
            obj.set(
                "acceptance_criteria",
                JsonValue::Array(vec![JsonValue::String(
                    "TODO: verifiable pass criteria".to_owned(),
                )]),
            );
            obj.set(
                "srx_flow_version",
                JsonValue::String(env!("CARGO_PKG_VERSION").to_owned()),
            );
        }
        other => {
            return Err(format!(
                "unknown report kind '{other}'. Expected 'bug' or 'feature'."
            ));
        }
    }
    Ok(obj.to_pretty_string())
}

fn require_non_empty_field(
    val: &JsonValue,
    key: &str,
    repo: &Path,
    redactions: &mut usize,
) -> Result<String, String> {
    let raw = val
        .get_str(key)
        .ok_or_else(|| format!("missing required string field '{key}'."))?
        .trim();
    if raw.is_empty() {
        return Err(format!("field '{key}' cannot be empty."));
    }
    if raw.contains("TODO:") {
        return Err(format!(
            "field '{key}' still contains a 'TODO:' placeholder."
        ));
    }
    let (clean, count) = redact_local_paths(raw, repo);
    *redactions += count;
    Ok(clean)
}

fn optional_field(val: &JsonValue, key: &str, repo: &Path, redactions: &mut usize) -> String {
    let raw = val.get_str(key).unwrap_or("").trim();
    if raw.is_empty() {
        return String::new();
    }
    let (clean, count) = redact_local_paths(raw, repo);
    *redactions += count;
    clean
}

fn require_string_list(
    val: &JsonValue,
    key: &str,
    repo: &Path,
    redactions: &mut usize,
) -> Result<Vec<String>, String> {
    let arr = val
        .get_array(key)
        .ok_or_else(|| format!("missing required array field '{key}'."))?;
    if arr.is_empty() {
        return Err(format!("field '{key}' must contain at least one item."));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw = item
            .as_str()
            .ok_or_else(|| format!("field '{key}[{idx}]' must be a string."))?
            .trim();
        if raw.is_empty() {
            return Err(format!("field '{key}[{idx}]' cannot be empty."));
        }
        if raw.contains("TODO:") {
            return Err(format!(
                "field '{key}[{idx}]' still contains a 'TODO:' placeholder."
            ));
        }
        let (clean, count) = redact_local_paths(raw, repo);
        *redactions += count;
        out.push(clean);
    }
    Ok(out)
}

/// Validate, redact local paths, scan for secret residue, and render deterministic Markdown.
pub fn validate_report(repo: &Path, raw_json: &str) -> Result<ValidatedReport, String> {
    if raw_json.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "report JSON exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})."
        ));
    }
    let root = parse_json(raw_json)?;
    let schema = root
        .get_str("schema")
        .ok_or_else(|| "missing required 'schema' field.".to_owned())?;

    let mut redactions = 0usize;
    let mut warnings = Vec::new();

    let title_raw = require_non_empty_field(&root, "title", repo, &mut redactions)?;
    if title_raw.contains('\n') || title_raw.contains('\r') {
        return Err("field 'title' must be a single line.".to_owned());
    }
    if title_raw.chars().count() > MAX_TITLE_CHARS {
        return Err(format!(
            "field 'title' exceeds {MAX_TITLE_CHARS} characters."
        ));
    }

    let surface = require_non_empty_field(&root, "surface", repo, &mut redactions)?;
    if !ALLOWED_SURFACES.contains(&surface.as_str()) {
        return Err(format!(
            "invalid 'surface' value '{surface}'. Allowed: {}.",
            ALLOWED_SURFACES.join(", ")
        ));
    }

    let crate_scope = optional_field(&root, "crate", repo, &mut redactions);
    let version = optional_field(&root, "version", repo, &mut redactions);
    let git_head = optional_field(&root, "git_head", repo, &mut redactions);

    let (kind, title, labels, body) = match schema {
        BUG_SCHEMA => {
            let symptom = require_non_empty_field(&root, "symptom_kind", repo, &mut redactions)?;
            if !ALLOWED_SYMPTOMS.contains(&symptom.as_str()) {
                return Err(format!(
                    "invalid 'symptom_kind' value '{symptom}'. Allowed: {}.",
                    ALLOWED_SYMPTOMS.join(", ")
                ));
            }
            if symptom == "security-policy" {
                warnings.push(
                    "Security vulnerabilities must follow SECURITY.md instead of public GitHub issues."
                        .to_owned(),
                );
            }
            let os = require_non_empty_field(&root, "os", repo, &mut redactions)?;
            let steps = require_string_list(&root, "steps", repo, &mut redactions)?;
            let expected = require_non_empty_field(&root, "expected", repo, &mut redactions)?;
            let actual = require_non_empty_field(&root, "actual", repo, &mut redactions)?;
            let diagnostics = optional_field(&root, "diagnostics", repo, &mut redactions);

            let full_title = if title_raw.starts_with("[bug]:") {
                title_raw.clone()
            } else {
                format!("[bug]: {title_raw}")
            };

            let mut md = String::new();
            md.push_str("### Surface\n\n");
            md.push_str(&format!("{surface}\n\n"));
            md.push_str("### Symptom Kind\n\n");
            md.push_str(&format!("`{symptom}`\n\n"));
            md.push_str("### Operating System and Version\n\n");
            md.push_str(&format!("{os}\n\n"));
            if !crate_scope.is_empty() || !version.is_empty() || !git_head.is_empty() {
                md.push_str("### Environment\n\n");
                if !crate_scope.is_empty() {
                    md.push_str(&format!("* Crate: `{crate_scope}`\n"));
                }
                if !version.is_empty() {
                    md.push_str(&format!("* Version: `{version}`\n"));
                }
                if !git_head.is_empty() {
                    md.push_str(&format!("* Git HEAD: `{git_head}`\n"));
                }
                md.push('\n');
            }
            md.push_str("### Steps to Reproduce\n\n");
            for (idx, step) in steps.iter().enumerate() {
                md.push_str(&format!("{}. {step}\n", idx + 1));
            }
            md.push_str("\n### Expected Behavior\n\n");
            md.push_str(&format!("{expected}\n\n"));
            md.push_str("### Actual Behavior\n\n");
            md.push_str(&format!("{actual}\n\n"));
            if !diagnostics.is_empty() {
                md.push_str("### Sanitized Diagnostics\n\n");
                md.push_str(&format!("```text\n{diagnostics}\n```\n\n"));
            }
            md.push_str("<!-- sharbh-report:v1 kind=bug -->\n");
            ("bug".to_owned(), full_title, Vec::new(), md)
        }
        FEATURE_SCHEMA => {
            let problem = require_non_empty_field(&root, "problem", repo, &mut redactions)?;
            let proposal = require_non_empty_field(&root, "proposal", repo, &mut redactions)?;
            let license_impact =
                require_non_empty_field(&root, "license_impact", repo, &mut redactions)?;
            let criteria =
                require_string_list(&root, "acceptance_criteria", repo, &mut redactions)?;
            let target_release = optional_field(&root, "target_release", repo, &mut redactions);
            if !target_release.is_empty() && !ALLOWED_RELEASES.contains(&target_release.as_str()) {
                return Err(format!(
                    "invalid 'target_release' value '{target_release}'. Allowed: {}.",
                    ALLOWED_RELEASES.join(", ")
                ));
            }
            let track = optional_field(&root, "track", repo, &mut redactions);

            let full_title = if title_raw.starts_with("[feature]:") {
                title_raw.clone()
            } else {
                format!("[feature]: {title_raw}")
            };

            let mut md = String::new();
            md.push_str("### Surface\n\n");
            md.push_str(&format!("{surface}\n\n"));
            if !crate_scope.is_empty() || !target_release.is_empty() || !track.is_empty() {
                md.push_str("### Scope\n\n");
                if !crate_scope.is_empty() {
                    md.push_str(&format!("* Crate: `{crate_scope}`\n"));
                }
                if !target_release.is_empty() {
                    md.push_str(&format!("* Target release: `{target_release}`\n"));
                }
                if !track.is_empty() {
                    md.push_str(&format!("* Related track or spec: {track}\n"));
                }
                md.push('\n');
            }
            md.push_str("### Problem Statement\n\n");
            md.push_str(&format!("{problem}\n\n"));
            md.push_str("### Pure-Rust Proposal\n\n");
            md.push_str(&format!("{proposal}\n\n"));
            md.push_str("### Acceptance Criteria\n\n");
            for item in &criteria {
                md.push_str(&format!("* {item}\n"));
            }
            md.push_str("\n### License and Security Impact\n\n");
            md.push_str(&format!("{license_impact}\n\n"));
            md.push_str("<!-- sharbh-report:v1 kind=feature -->\n");
            ("feature".to_owned(), full_title, Vec::new(), md)
        }
        other => {
            return Err(format!(
                "unsupported schema '{other}'. Expected '{BUG_SCHEMA}' or '{FEATURE_SCHEMA}'."
            ));
        }
    };

    if body.len() > MAX_BODY_BYTES {
        return Err(format!(
            "rendered report body exceeds {MAX_BODY_BYTES} bytes."
        ));
    }

    let secret_hits = scan_secret_residue(&format!("{title}\n{body}"));
    if !secret_hits.is_empty() {
        return Err(format!("SECRET_RESIDUE: {}", secret_hits.join("; ")));
    }

    let body_sha256 = sha256_hex(body.as_bytes())?;
    Ok(ValidatedReport {
        kind,
        title,
        surface,
        labels,
        rendered_body: body,
        body_sha256,
        redactions,
        warnings,
    })
}

/// Format a validated report as structured JSON for `--json` previews.
pub fn validated_to_json(report: &ValidatedReport) -> String {
    let mut obj = JsonValue::empty_object();
    obj.set("kind", JsonValue::String(report.kind.clone()));
    obj.set("title", JsonValue::String(report.title.clone()));
    obj.set("surface", JsonValue::String(report.surface.clone()));
    obj.set(
        "labels",
        JsonValue::Array(
            report
                .labels
                .iter()
                .map(|l| JsonValue::String(l.clone()))
                .collect(),
        ),
    );
    obj.set("body_sha256", JsonValue::String(report.body_sha256.clone()));
    obj.set("redactions", JsonValue::Int(report.redactions as i64));
    obj.set(
        "warnings",
        JsonValue::Array(
            report
                .warnings
                .iter()
                .map(|w| JsonValue::String(w.clone()))
                .collect(),
        ),
    );
    obj.set(
        "rendered_body",
        JsonValue::String(report.rendered_body.clone()),
    );
    obj.to_pretty_string()
}

/// File a validated report either as an offline sanitized bundle or via `gh issue create`.
pub fn file_report(
    repo: &Path,
    raw_json: &str,
    confirm_sha256: &str,
    target_repo: Option<&str>,
    offline_out: Option<&Path>,
) -> Result<String, String> {
    let report = validate_report(repo, raw_json)?;
    let supplied = confirm_sha256.trim().to_ascii_lowercase();
    if supplied != report.body_sha256 {
        return Err(format!(
            "SHA-256 mismatch: supplied '{supplied}', expected '{}'. Run `srx-flow report validate --dry-run --json` and confirm the rendered body.",
            report.body_sha256
        ));
    }

    if let Some(out_path) = offline_out {
        if let Ok(meta) = fs::symlink_metadata(out_path)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "offline output path {} must not be a symlink",
                out_path.display()
            ));
        }
        let short = &report.body_sha256[..12];
        let (md_path, json_path) = if out_path.extension().and_then(|e| e.to_str()) == Some("md") {
            let parent = out_path.parent().unwrap_or_else(|| Path::new("."));
            if !parent.as_os_str().is_empty() {
                reject_symlink_dir(parent)?;
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
            (out_path.to_path_buf(), out_path.with_extension("json"))
        } else {
            reject_symlink_dir(out_path)?;
            fs::create_dir_all(out_path)
                .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
            (
                out_path.join(format!("report-{short}.md")),
                out_path.join(format!("report-{short}.json")),
            )
        };
        let md_full = format!("# {}\n\n{}", report.title, report.rendered_body);
        write_regular_nofollow(&md_path, md_full.as_bytes())?;
        write_regular_nofollow(&json_path, validated_to_json(&report).as_bytes())?;
        return Ok(format!(
            "OK: wrote offline sanitized bundle:\n  markdown: {}\n  json: {}\n  body_sha256: {}",
            md_path.display(),
            json_path.display(),
            report.body_sha256
        ));
    }

    if report.warnings.iter().any(|w| w.contains("SECURITY.md")) {
        return Err(
            "Security-policy reports cannot be filed publicly via GitHub issues. Follow SECURITY.md or export with --offline-out."
                .to_owned(),
        );
    }

    let target = resolve_target_repo(repo, target_repo)?;

    // Check open duplicates before creating a new issue.
    let mut dup_cmd = Command::new("gh");
    dup_cmd.args([
        "issue",
        "list",
        "--repo",
        &target,
        "--state",
        "open",
        "--search",
        &report.title,
        "--json",
        "number,title,url",
        "--limit",
        "5",
    ]);
    if let Ok(dup_out) = run_command_bounded(
        &mut dup_cmd,
        None,
        GH_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    ) && dup_out.status.success()
    {
        let raw_dups = String::from_utf8_lossy(&dup_out.stdout);
        if let Ok(JsonValue::Array(items)) = parse_json(&raw_dups) {
            for item in items {
                if item
                    .get_str("title")
                    .is_some_and(|t| t.eq_ignore_ascii_case(&report.title))
                {
                    let url = item.get_str("url").unwrap_or("-");
                    let num = item.get_u64("number").unwrap_or(0);
                    return Err(format!(
                        "Duplicate open issue found: #{num} ({url}). Add details there instead of filing a duplicate."
                    ));
                }
            }
        }
    }

    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ts = now_epoch_secs();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let body_file = env::temp_dir().join(format!("srx-report-{pid}-{ts}-{nanos}-{seq}.md"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&body_file)
        .map_err(|e| format!("failed to create temporary body file: {e}"))?;
    if let Err(e) = f
        .write_all(report.rendered_body.as_bytes())
        .and_then(|()| f.sync_all())
    {
        drop(f);
        let _ = fs::remove_file(&body_file);
        return Err(format!("failed to write temporary body file: {e}"));
    }
    drop(f);

    let issue_type = if report.kind == "bug" {
        "Bug"
    } else {
        "Feature"
    };
    let mut args = vec![
        "issue".to_owned(),
        "create".to_owned(),
        "--repo".to_owned(),
        target.clone(),
        "--title".to_owned(),
        report.title.clone(),
        "--body-file".to_owned(),
        body_file.to_string_lossy().into_owned(),
        "--type".to_owned(),
        issue_type.to_owned(),
    ];
    for label in &report.labels {
        if let Err(e) = crate::issue::validate_gh_label(label) {
            let _ = fs::remove_file(&body_file);
            return Err(e);
        }
        args.push("--label".to_owned());
        args.push(label.clone());
    }

    let mut create_cmd = Command::new("gh");
    create_cmd.args(&args);
    let result = run_command_bounded(
        &mut create_cmd,
        None,
        GH_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    );
    let _ = fs::remove_file(&body_file);

    let out = result.map_err(|e| {
        format!("failed to run 'gh' CLI: {e}. Install gh or pass --offline-out <dir>.")
    })?;
    if !out.status.success() {
        let err = crate::guard::redact_secrets(String::from_utf8_lossy(&out.stderr).trim());
        return Err(format!(
            "gh issue create failed for {target}: {err}. Ensure gh >= 2.65.0 supports --type {issue_type}."
        ));
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok(format!(
        "OK: filed {} issue ({url}) body_sha256={}",
        report.kind, report.body_sha256
    ))
}

fn reject_symlink_dir(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "directory {} must not be a symlink",
                path.display()
            ));
        }
        if !meta.file_type().is_dir() {
            return Err(format!("path {} is not a directory", path.display()));
        }
    }
    Ok(())
}

fn write_regular_nofollow(path: &Path, data: &[u8]) -> Result<(), String> {
    reject_if_symlink_or_nonfile(path)?;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(crate::lock::unix_o_nofollow())
            .open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("path {} must be a regular file", path.display()));
    }
    file.write_all(data)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}
