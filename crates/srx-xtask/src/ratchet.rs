//! Pure-Rust Clippy `disallowed_methods` ratchet (`cargo xtask tdd clippy-ratchet`).
//! Enforces monotonic burn-down against `.srx/lint-baseline.yaml` and runs `srx-verify scan-allow`.

use crate::dispatch::read_regular_utf8_capped;
use crate::gui::run_command_bounded;
use crate::tdd::{EXIT_PASS, EXIT_TDD_DEFECT, EXIT_TDD_INFRA, format_t1_report};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub type BaselineMap = BTreeMap<String, BTreeMap<String, u32>>;

const MAX_BASELINE_BYTES: u64 = 1024 * 1024;
const MAX_JSON_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 256 * 1024;
const MAX_SCAN_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const CLIPPY_TIMEOUT: Duration = Duration::from_secs(300);
const SCAN_ALLOW_TIMEOUT: Duration = Duration::from_secs(180);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const BASELINE_REL_PATH: &str = ".srx/lint-baseline.yaml";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetViolation {
    pub crate_name: String,
    pub method: String,
    pub baseline: u32,
    pub live: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetReport {
    pub total_baseline: u32,
    pub total_live: u32,
    pub violations: Vec<RatchetViolation>,
}

/// Strictly parse `.srx/lint-baseline.yaml` (`schema_version: 1`).
pub fn parse_lint_baseline(yaml: &str) -> Result<BaselineMap, String> {
    let mut seen_schema = false;
    let mut in_crates = false;
    let mut current_crate: Option<String> = None;
    let mut map: BaselineMap = BTreeMap::new();

    for (idx, raw_line) in yaml.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.bytes().take_while(|b| *b == b' ').count();
        if line.starts_with('\t') || (indent > 0 && line.as_bytes().get(indent) == Some(&b'\t')) {
            return Err(format!("line {line_no}: tab indentation is not allowed."));
        }
        if indent == 0 {
            if let Some(val) = trimmed.strip_prefix("schema_version:") {
                if seen_schema {
                    return Err(format!("line {line_no}: duplicate schema_version."));
                }
                if val.trim() != "1" {
                    return Err(format!(
                        "line {line_no}: expected schema_version: 1, got '{}'.",
                        val.trim()
                    ));
                }
                seen_schema = true;
                current_crate = None;
                in_crates = false;
                continue;
            }
            if trimmed == "crates:" {
                if in_crates {
                    return Err(format!("line {line_no}: duplicate crates section."));
                }
                in_crates = true;
                current_crate = None;
                continue;
            }
            return Err(format!(
                "line {line_no}: unexpected top-level entry '{trimmed}'."
            ));
        }
        if !in_crates {
            return Err(format!(
                "line {line_no}: indented entry outside crates section."
            ));
        }
        if indent == 2 {
            let crate_name = trimmed
                .strip_suffix(':')
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
                .ok_or_else(|| format!("line {line_no}: invalid crate key '{trimmed}'."))?;
            if map.contains_key(crate_name) {
                return Err(format!("line {line_no}: duplicate crate '{crate_name}'."));
            }
            map.insert(crate_name.to_owned(), BTreeMap::new());
            current_crate = Some(crate_name.to_owned());
            continue;
        }
        if indent == 4 {
            let crate_name = current_crate
                .as_deref()
                .ok_or_else(|| format!("line {line_no}: method entry without crate header."))?;
            let (method_raw, count_raw) = trimmed
                .rsplit_once(':')
                .ok_or_else(|| format!("line {line_no}: expected '<method>: <count>'."))?;
            let method = method_raw.trim();
            let count_str = count_raw.trim();
            if method.is_empty() {
                return Err(format!("line {line_no}: empty method name."));
            }
            let count = count_str.parse::<u32>().map_err(|_| {
                format!("line {line_no}: invalid non-negative u32 count '{count_str}'.")
            })?;
            let entry = map
                .get_mut(crate_name)
                .ok_or_else(|| format!("line {line_no}: internal missing crate '{crate_name}'."))?;
            if entry.insert(method.to_owned(), count).is_some() {
                return Err(format!(
                    "line {line_no}: duplicate method '{method}' in crate '{crate_name}'."
                ));
            }
            continue;
        }
        return Err(format!(
            "line {line_no}: unexpected indentation width {indent}."
        ));
    }

    if !seen_schema {
        return Err("missing required `schema_version: 1`.".to_owned());
    }
    if !in_crates {
        return Err("missing required `crates:` section.".to_owned());
    }
    Ok(map)
}

#[derive(Debug)]
enum JsonVal {
    Str(String),
    Obj(Vec<(String, JsonVal)>),
    Other,
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            JsonVal::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonVal> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        let b = *self.bytes.get(self.pos)?;
        match b {
            b'"' => Some(JsonVal::Str(self.parse_string()?)),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.consume_literal(b"true").map(|()| JsonVal::Other),
            b'f' => self.consume_literal(b"false").map(|()| JsonVal::Other),
            b'n' => self.consume_literal(b"null").map(|()| JsonVal::Other),
            b'-' | b'0'..=b'9' => {
                self.pos += 1;
                while let Some(c) = self.bytes.get(self.pos) {
                    if c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Some(JsonVal::Other)
            }
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Option<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let s = std::str::from_utf8(slice).ok()?;
        let val = u16::from_str_radix(s, 16).ok()?;
        self.pos += 4;
        Some(val)
    }

    fn parse_string(&mut self) -> Option<String> {
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if let Some(ch) = char::from_u32(u32::from(code)) {
                                out.push(ch);
                            } else {
                                out.push('\u{FFFD}');
                            }
                        }
                        _ => return None,
                    }
                }
                _ if b < 0x80 => out.push(char::from(b)),
                _ => {
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while let Some(&nb) = self.bytes.get(end) {
                        if nb & 0xC0 == 0x80 {
                            end += 1;
                        } else {
                            break;
                        }
                    }
                    let s = std::str::from_utf8(self.bytes.get(start..end)?).ok()?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
        None
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Some(JsonVal::Obj(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(JsonVal::Other);
        }
        loop {
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Some(JsonVal::Other);
                }
                _ => return None,
            }
        }
    }
}

fn crate_from_manifest_path(raw: &str) -> Option<String> {
    let norm = raw.replace('\\', "/");
    if let Some((_, rest)) = norm.rsplit_once("/crates/")
        && let Some((crate_name, tail)) = rest.split_once('/')
        && tail == "Cargo.toml"
        && !crate_name.is_empty()
    {
        return Some(crate_name.to_owned());
    }
    let parent = norm.strip_suffix("/Cargo.toml")?;
    let name = parent.rsplit('/').next()?;
    if name.is_empty() {
        None
    } else {
        Some(name.to_owned())
    }
}

fn crate_from_package_id(pkg_id: &str) -> Option<String> {
    if let Some((_, frag)) = pkg_id.split_once('#') {
        if let Some((name, _)) = frag.split_once('@')
            && !name.is_empty()
        {
            return Some(name.to_owned());
        }
        if let Some((name, _)) = frag.split_once(':')
            && !name.is_empty()
        {
            return Some(name.to_owned());
        }
    }
    let first = pkg_id.split(['#', ' ']).next()?.trim();
    if first.is_empty() || first.contains("://") {
        None
    } else {
        Some(first.to_owned())
    }
}

fn extract_disallowed_method(msg: &str) -> Option<String> {
    if !msg.starts_with("use of a disallowed ") {
        return None;
    }
    let (_, after_open) = msg.split_once('`')?;
    let (method, _) = after_open.split_once('`')?;
    if method.is_empty() {
        None
    } else {
        Some(method.to_owned())
    }
}

/// Extract `(crate_name, method_path)` from one `cargo clippy --message-format=json` line.
pub fn parse_clippy_disallowed_json_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') || !trimmed.contains("clippy::disallowed_methods") {
        return None;
    }
    let mut parser = JsonParser {
        bytes: trimmed.as_bytes(),
        pos: 0,
    };
    let root = parser.parse_value(0)?;
    if root.get("reason")?.as_str()? != "compiler-message" {
        return None;
    }
    let message = root.get("message")?;
    if message.get("code")?.get("code")?.as_str()? != "clippy::disallowed_methods" {
        return None;
    }
    let method = extract_disallowed_method(message.get("message")?.as_str()?)?;
    let crate_name = root
        .get("manifest_path")
        .and_then(JsonVal::as_str)
        .and_then(crate_from_manifest_path)
        .or_else(|| {
            root.get("package_id")
                .and_then(JsonVal::as_str)
                .and_then(crate_from_package_id)
        })
        .or_else(|| {
            root.get("target")
                .and_then(|t| t.get("name"))
                .and_then(JsonVal::as_str)
                .map(str::to_owned)
        })?;
    Some((crate_name, method))
}

/// Compare live `disallowed_methods` counts against the baseline map.
pub fn evaluate_ratchet(baseline: &BaselineMap, live: &BaselineMap) -> RatchetReport {
    let mut total_baseline = 0u32;
    for methods in baseline.values() {
        for &count in methods.values() {
            total_baseline = total_baseline.saturating_add(count);
        }
    }
    let mut total_live = 0u32;
    let mut violations = Vec::new();
    for (crate_name, methods) in live {
        for (method, &live_count) in methods {
            total_live = total_live.saturating_add(live_count);
            let base_count = baseline
                .get(crate_name)
                .and_then(|m| m.get(method))
                .copied()
                .unwrap_or(0);
            if live_count > base_count {
                violations.push(RatchetViolation {
                    crate_name: crate_name.clone(),
                    method: method.clone(),
                    baseline: base_count,
                    live: live_count,
                });
            }
        }
    }
    RatchetReport {
        total_baseline,
        total_live,
        violations,
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> Result<bool, String> {
    buf.clear();
    let cap = u64::try_from(MAX_JSON_LINE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut limited = reader.take(cap);
    let n = limited
        .read_until(b'\n', buf)
        .map_err(|e| format!("failed reading clippy JSON stream: {e}"))?;
    if n == 0 {
        return Ok(false);
    }
    if buf.len() > MAX_JSON_LINE_BYTES {
        return Err(format!(
            "clippy JSON line exceeded {MAX_JSON_LINE_BYTES} bytes."
        ));
    }
    Ok(true)
}

fn collect_clippy_live_counts(repo_root: &Path, offline: bool) -> Result<BaselineMap, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root).args([
        "clippy",
        "--workspace",
        "--lib",
        "--bins",
        "--message-format=json",
    ]);
    if offline {
        cmd.arg("--offline");
    }
    cmd.args(["--", "-W", "clippy::disallowed_methods"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn cargo clippy: {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "clippy stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "clippy stderr pipe missing".to_owned())?;

    let stdout_handle = thread::spawn(move || -> Result<BaselineMap, String> {
        let mut reader = BufReader::new(stdout_pipe);
        let mut buf = Vec::new();
        let mut live: BaselineMap = BTreeMap::new();
        while read_bounded_line(&mut reader, &mut buf)? {
            if let Ok(line) = std::str::from_utf8(&buf)
                && let Some((crate_name, method)) = parse_clippy_disallowed_json_line(line)
            {
                let count = live
                    .entry(crate_name)
                    .or_default()
                    .entry(method)
                    .or_insert(0);
                *count = count.saturating_add(1);
            }
        }
        Ok(live)
    });

    let stderr_handle = thread::spawn(move || {
        let mut out = Vec::new();
        let cap = u64::try_from(MAX_STDERR_BYTES).unwrap_or(u64::MAX);
        let _ = stderr_pipe.take(cap).read_to_end(&mut out);
        out
    });

    let deadline = Instant::now() + CLIPPY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "cargo clippy timed out after {}s.",
                        CLIPPY_TIMEOUT.as_secs()
                    ));
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("failed waiting for cargo clippy: {e}"));
            }
        }
    };

    let live = stdout_handle
        .join()
        .map_err(|_| "clippy stdout reader thread panicked.".to_owned())??;
    let stderr_bytes = stderr_handle
        .join()
        .map_err(|_| "clippy stderr reader thread panicked.".to_owned())?;
    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        let tail: String = stderr_text
            .lines()
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "cargo clippy failed (exit {:?}):\n{tail}",
            status.code()
        ));
    }
    Ok(live)
}

fn find_verify_bin_override() -> Option<PathBuf> {
    let raw = env::var("SRX_GATE_VERIFY_BIN").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    Some(path)
}

fn run_scan_allow(repo_root: &Path, offline: bool) -> Result<u8, String> {
    let mut cmd = if let Some(bin) = find_verify_bin_override() {
        let mut c = Command::new(bin);
        c.current_dir(repo_root)
            .args(["scan-allow", "--root"])
            .arg(repo_root);
        c
    } else {
        let mut c = Command::new("cargo");
        c.current_dir(repo_root).args(["run", "--quiet"]);
        if offline {
            c.arg("--offline");
        }
        c.args(["-p", "srx-verify", "--", "scan-allow", "--root"])
            .arg(repo_root);
        c
    };

    let out = run_command_bounded(
        &mut cmd,
        SCAN_ALLOW_TIMEOUT,
        MAX_SCAN_STDOUT_BYTES,
        MAX_STDERR_BYTES,
    )?;
    if out.status.success() {
        return Ok(EXIT_PASS);
    }
    if out.status.code() == Some(2) {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        eprintln!(
            "{}",
            format_t1_report(
                "T1:CLIPPY-RATCHET",
                "scan-allow",
                "#[allow(clippy::disallowed_methods)] is forbidden outside srx-sys/src/fs.rs and tests",
                "remove the allow attribute and use srx-sys confined I/O helpers",
                "cargo run -p srx-verify -- scan-allow --root ."
            )
        );
        for line in stdout.lines().chain(stderr.lines()).take(12) {
            if !line.trim().is_empty() {
                eprintln!("  {line}");
            }
        }
        return Ok(EXIT_TDD_DEFECT);
    }
    Err(format!(
        "scan-allow failed (exit {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Run the full `clippy-ratchet` check against `.srx/lint-baseline.yaml` and `scan-allow`.
pub fn run_clippy_ratchet(repo_root: &Path, offline: bool) -> Result<u8, String> {
    let baseline_path = repo_root.join(BASELINE_REL_PATH);
    let baseline_yaml = read_regular_utf8_capped(&baseline_path, MAX_BASELINE_BYTES)?;
    let baseline = parse_lint_baseline(&baseline_yaml)?;

    let live = match collect_clippy_live_counts(repo_root, offline) {
        Ok(counts) => counts,
        Err(err) => {
            eprintln!(
                "{}",
                format_t1_report(
                    "T1:TDD-INFRA",
                    "clippy-ratchet",
                    "cargo clippy --message-format=json must succeed to measure disallowed_methods",
                    "fix compile or environment errors before running the ratchet",
                    "cargo xtask tdd clippy-ratchet"
                )
            );
            eprintln!("detail: {err}");
            return Ok(EXIT_TDD_INFRA);
        }
    };

    match run_scan_allow(repo_root, offline) {
        Ok(EXIT_PASS) => {}
        Ok(code) => return Ok(code),
        Err(err) => {
            eprintln!(
                "{}",
                format_t1_report(
                    "T1:TDD-INFRA",
                    "scan-allow",
                    "srx-verify scan-allow must run cleanly",
                    "check srx-verify build or SRX_GATE_VERIFY_BIN path",
                    "cargo run -p srx-verify -- scan-allow --root ."
                )
            );
            eprintln!("detail: {err}");
            return Ok(EXIT_TDD_INFRA);
        }
    }

    let report = evaluate_ratchet(&baseline, &live);
    if !report.violations.is_empty() {
        eprintln!(
            "{}",
            format_t1_report(
                "T1:CLIPPY-RATCHET",
                BASELINE_REL_PATH,
                "per-crate clippy::disallowed_methods counts must not exceed .srx/lint-baseline.yaml",
                "replace raw std::fs/tokio::fs calls with srx-sys confined I/O helpers",
                "cargo xtask tdd clippy-ratchet"
            )
        );
        for v in &report.violations {
            eprintln!(
                "  {} :: {} (live={}, baseline={})",
                v.crate_name, v.method, v.live, v.baseline
            );
        }
        return Ok(EXIT_TDD_DEFECT);
    }

    let headroom = report.total_baseline.saturating_sub(report.total_live);
    println!(
        "OK: clippy disallowed_methods ratchet passed (live={}, baseline={}, headroom={headroom}).",
        report.total_live, report.total_baseline
    );
    Ok(EXIT_PASS)
}
