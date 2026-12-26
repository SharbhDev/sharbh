//! Test Explorer model and zero-script `lcov`/LLVM JSON coverage prefix tree (`FF-055`).

use crate::markdown::is_unsafe_invisible_or_bidi;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use thiserror::Error;

/// Maximum byte size accepted for `lcov` or LLVM JSON coverage inputs (`16 MiB`).
pub const MAX_COVERAGE_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of coverage file summaries parsed from one report.
pub const MAX_COVERAGE_FILES: usize = 65_536;
/// Maximum number of test cases retained inside [`TestExplorerModel`].
pub const MAX_TEST_CASES: usize = 65_536;
const MAX_COVERAGE_PATH_SEGMENTS: usize = 64;
const MAX_TEST_CASE_ID_BYTES: usize = 256;

fn is_invisible_format(ch: char) -> bool {
    is_unsafe_invisible_or_bidi(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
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
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if (is_osc && c == '\x07') || (prev_esc && c == '\\') {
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
        } else if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if ch == '\u{009D}' {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_test_text(raw: &str) -> String {
    strip_ansi_sequences(raw)
        .chars()
        .filter(|&c| !c.is_control() && !is_invisible_format(c))
        .collect()
}

fn is_windows_drive_prefix(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Execution status for a single discovered test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TestCaseStatus {
    Passed,
    Failed,
    Skipped,
    Unknown,
}

/// One test case entry tracked inside [`TestExplorerModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCaseNode {
    pub id: String,
    pub suite: String,
    pub name: String,
    pub file_path: String,
    pub line: u32,
    pub status: TestCaseStatus,
    pub duration_ms: u64,
}

/// Line coverage summary for one source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCoverageSummary {
    pub file_path: String,
    pub lines_total: u64,
    pub lines_covered: u64,
}

/// Node in a hierarchical [`CoveragePrefixTree`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoveragePrefixNode {
    pub segment: String,
    pub lines_total: u64,
    pub lines_covered: u64,
    pub children: BTreeMap<String, CoveragePrefixNode>,
}

/// Prefix tree aggregating file coverage counts deterministically by POSIX path segment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoveragePrefixTree {
    pub root: CoveragePrefixNode,
}

/// Errors returned while parsing `lcov` or LLVM JSON coverage data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TestExplorerError {
    #[error("coverage input exceeds {MAX_COVERAGE_INPUT_BYTES} bytes")]
    TooLarge,
    #[error("invalid LLVM JSON coverage report: {detail}")]
    InvalidLlvmJson { detail: String },
}

fn normalize_posix_path(raw: &str) -> String {
    let cleaned = sanitize_test_text(raw).replace('\\', "/");
    let mut segments = Vec::new();
    for raw_seg in cleaned.split('/') {
        let seg = raw_seg.trim();
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        if segments.is_empty() && is_windows_drive_prefix(seg) {
            continue;
        }
        segments.push(seg);
        if segments.len() >= MAX_COVERAGE_PATH_SEGMENTS {
            break;
        }
    }
    segments.join("/")
}

/// Parses an `lcov` tracefile into file-level coverage summaries without script execution.
pub fn parse_lcov(raw: &str) -> Result<Vec<FileCoverageSummary>, TestExplorerError> {
    if raw.len() > MAX_COVERAGE_INPUT_BYTES {
        return Err(TestExplorerError::TooLarge);
    }
    let mut out = Vec::new();
    let mut current_file: Option<String> = None;
    let mut total = 0u64;
    let mut covered = 0u64;
    let mut saw_lf = false;
    let mut saw_lh = false;
    let mut da_total = 0u64;
    let mut da_covered = 0u64;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(path) = trimmed.strip_prefix("SF:") {
            current_file = Some(normalize_posix_path(path));
            total = 0;
            covered = 0;
            saw_lf = false;
            saw_lh = false;
            da_total = 0;
            da_covered = 0;
        } else if let Some(val) = trimmed.strip_prefix("LF:") {
            if let Ok(n) = val.trim().parse::<u64>() {
                total = n;
                saw_lf = true;
            }
        } else if let Some(val) = trimmed.strip_prefix("LH:") {
            if let Ok(n) = val.trim().parse::<u64>() {
                covered = n;
                saw_lh = true;
            }
        } else if let Some(val) = trimmed.strip_prefix("DA:") {
            if let Some((_, hits_str)) = val.split_once(',') {
                let hits = hits_str.split(',').next().unwrap_or("0").trim();
                if let Ok(h) = hits.parse::<u64>() {
                    da_total = da_total.saturating_add(1);
                    if h > 0 {
                        da_covered = da_covered.saturating_add(1);
                    }
                }
            }
        } else if trimmed == "end_of_record"
            && let Some(file_path) = current_file.take()
        {
            if file_path.is_empty() {
                continue;
            }
            if out.len() >= MAX_COVERAGE_FILES {
                break;
            }
            let lines_total = if saw_lf { total } else { da_total };
            let lines_covered = if saw_lh { covered } else { da_covered };
            out.push(FileCoverageSummary {
                file_path,
                lines_total,
                lines_covered: lines_covered.min(lines_total),
            });
        }
    }

    Ok(out)
}

/// Parses LLVM JSON coverage export (`data[].files[].summary.lines`) without script execution.
pub fn parse_llvm_json_coverage(raw: &str) -> Result<Vec<FileCoverageSummary>, TestExplorerError> {
    if raw.len() > MAX_COVERAGE_INPUT_BYTES {
        return Err(TestExplorerError::TooLarge);
    }
    let val: Value = serde_json::from_str(raw).map_err(|e| TestExplorerError::InvalidLlvmJson {
        detail: e.to_string(),
    })?;
    let data = val.get("data").and_then(Value::as_array).ok_or_else(|| {
        TestExplorerError::InvalidLlvmJson {
            detail: "missing `data` array".to_owned(),
        }
    })?;
    let mut out = Vec::new();
    'outer: for entry in data {
        let Some(files) = entry.get("files").and_then(Value::as_array) else {
            continue;
        };
        for file in files {
            let Some(raw_name) = file.get("filename").and_then(Value::as_str) else {
                continue;
            };
            let Some(lines) = file.get("summary").and_then(|s| s.get("lines")) else {
                continue;
            };
            let file_path = normalize_posix_path(raw_name);
            if file_path.is_empty() {
                continue;
            }
            let count = lines.get("count").and_then(Value::as_u64).unwrap_or(0);
            let covered = lines.get("covered").and_then(Value::as_u64).unwrap_or(0);
            if out.len() >= MAX_COVERAGE_FILES {
                break 'outer;
            }
            out.push(FileCoverageSummary {
                file_path,
                lines_total: count,
                lines_covered: covered.min(count),
            });
        }
    }
    Ok(out)
}

impl CoveragePrefixTree {
    /// Builds a prefix tree from file-level summaries.
    pub fn from_summaries(summaries: &[FileCoverageSummary]) -> Self {
        let mut root = CoveragePrefixNode {
            segment: String::new(),
            lines_total: 0,
            lines_covered: 0,
            children: BTreeMap::new(),
        };
        for s in summaries {
            let norm = normalize_posix_path(&s.file_path);
            if norm.is_empty() {
                continue;
            }
            root.lines_total = root.lines_total.saturating_add(s.lines_total);
            root.lines_covered = root.lines_covered.saturating_add(s.lines_covered);
            let mut cursor = &mut root;
            for seg in norm.split('/') {
                cursor =
                    cursor
                        .children
                        .entry(seg.to_owned())
                        .or_insert_with(|| CoveragePrefixNode {
                            segment: seg.to_owned(),
                            lines_total: 0,
                            lines_covered: 0,
                            children: BTreeMap::new(),
                        });
                cursor.lines_total = cursor.lines_total.saturating_add(s.lines_total);
                cursor.lines_covered = cursor.lines_covered.saturating_add(s.lines_covered);
            }
        }
        Self { root }
    }

    /// Returns deterministic integer coverage in basis points (`0..=10000`) for a prefix.
    pub fn coverage_pct_bps(&self, prefix: &str) -> Option<u32> {
        let norm = normalize_posix_path(prefix);
        let mut cursor = &self.root;
        if !norm.is_empty() {
            for seg in norm.split('/') {
                cursor = cursor.children.get(seg)?;
            }
        }
        if cursor.lines_total == 0 {
            return Some(0);
        }
        let bps = u128::from(cursor.lines_covered)
            .saturating_mul(10_000)
            .checked_div(u128::from(cursor.lines_total))
            .unwrap_or(0);
        u32::try_from(bps.min(10_000)).ok()
    }
}

/// Headless Test Explorer state tracking suites, cases, filters, and coverage.
#[derive(Debug, Clone, Default)]
pub struct TestExplorerModel {
    cases: BTreeMap<String, TestCaseNode>,
    pub coverage: CoveragePrefixTree,
}

impl TestExplorerModel {
    /// Creates an empty Test Explorer model.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates a single test case keyed by sanitized `case.id`.
    pub fn upsert_case(&mut self, mut case: TestCaseNode) {
        let id = sanitize_test_text(&case.id).trim().to_owned();
        if id.is_empty() || id.len() > MAX_TEST_CASE_ID_BYTES {
            return;
        }
        if !self.cases.contains_key(&id) && self.cases.len() >= MAX_TEST_CASES {
            return;
        }
        case.id = id.clone();
        case.suite = sanitize_test_text(&case.suite).trim().to_owned();
        case.name = sanitize_test_text(&case.name).trim().to_owned();
        case.file_path = normalize_posix_path(&case.file_path);
        self.cases.insert(id, case);
    }

    /// Replaces the coverage prefix tree from parsed summaries.
    pub fn set_coverage(&mut self, summaries: &[FileCoverageSummary]) {
        self.coverage = CoveragePrefixTree::from_summaries(summaries);
    }

    /// Returns deterministically ordered test cases matching optional status and substring query.
    pub fn filter(&self, status: Option<TestCaseStatus>, query: &str) -> Vec<&TestCaseNode> {
        let q = query.trim().to_ascii_lowercase();
        self.cases
            .values()
            .filter(|c| status.is_none_or(|st| c.status == st))
            .filter(|c| {
                q.is_empty()
                    || c.id.to_ascii_lowercase().contains(&q)
                    || c.suite.to_ascii_lowercase().contains(&q)
                    || c.name.to_ascii_lowercase().contains(&q)
                    || c.file_path.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Returns sorted IDs for all currently failed test cases ready for deterministic rerun.
    pub fn rerun_ids_for_failed(&self) -> Vec<String> {
        self.cases
            .values()
            .filter(|c| c.status == TestCaseStatus::Failed)
            .map(|c| c.id.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_parsers_strip_ansi_invisibles_drive_prefix_and_skip_empty_paths()
    -> Result<(), TestExplorerError> {
        let lcov = "\
SF:../../..
LF:10
LH:10
end_of_record
SF:C:\\src\\\x1b[31mlib\x1b[0m\u{E0041}.rs
LF: 10
LH: 7
end_of_record
";
        let summaries = parse_lcov(lcov)?;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].file_path, "src/lib.rs");
        assert_eq!(summaries[0].lines_total, 10);
        assert_eq!(summaries[0].lines_covered, 7);

        let llvm = r#"{
            "data": [{
                "files": [
                    { "filename": "../..", "summary": { "lines": { "count": 5, "covered": 5 } } },
                    { "filename": "D:\\crates\\\u001b]0;evil\u0007srx\\main.rs", "summary": { "lines": { "count": 4, "covered": 3 } } }
                ]
            }]
        }"#;
        let llvm_summaries = parse_llvm_json_coverage(llvm)?;
        assert_eq!(llvm_summaries.len(), 1);
        assert_eq!(llvm_summaries[0].file_path, "crates/srx/main.rs");
        Ok(())
    }

    #[test]
    fn upsert_case_rejects_empty_ids_and_sanitizes_ansi_and_invisibles() {
        let mut model = TestExplorerModel::new();
        model.upsert_case(TestCaseNode {
            id: " \x1b[31m\u{200B} ".to_owned(),
            suite: "s".to_owned(),
            name: "n".to_owned(),
            file_path: "src/a.rs".to_owned(),
            line: 1,
            status: TestCaseStatus::Passed,
            duration_ms: 1,
        });
        assert!(model.filter(None, "").is_empty());

        model.upsert_case(TestCaseNode {
            id: "\x1b[32mcase-1\x1b[0m".to_owned(),
            suite: "suite\u{202E}1".to_owned(),
            name: "\x1b]0;spoof\x07test_ok".to_owned(),
            file_path: "C:\\crates\\srx-editor\\src\\lib.rs".to_owned(),
            line: 42,
            status: TestCaseStatus::Failed,
            duration_ms: 5,
        });
        let found = model.filter(Some(TestCaseStatus::Failed), "test_ok");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "case-1");
        assert_eq!(found[0].suite, "suite1");
        assert_eq!(found[0].name, "test_ok");
        assert_eq!(found[0].file_path, "crates/srx-editor/src/lib.rs");
    }
}
