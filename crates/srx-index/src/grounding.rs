//! Read-only render-time reply grounding verifier (`design/grounding.md`, `P-02`, `P-04`).
//!
//! Confines every filesystem check to `workspace_root` with non-symlink component checks,
//! enforces `MAX_GROUNDING_CANDIDATES` (`128`) and a soft `budget_ms` timeout, and consults
//! ONLY a static CLI flag manifest (zero subprocess execution under `AirgapLocal` / `OQ-GRD-1`).

use crate::scip::{MAX_SCIP_FILE_BYTES, ScipDocument};
#[cfg(unix)]
use crate::store::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};
use srx_proto::{
    DEFAULT_GROUNDING_BUDGET_MS, GroundingCandidate, GroundingCandidateKind, GroundingFinding,
    GroundingFindingKind, MAX_GROUNDING_CANDIDATES, MAX_GROUNDING_DETAIL_BYTES,
    ReplyGroundCheckResp,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_BUDGET_MS: u16 = 250;

/// Configuration for [`check_grounding_candidates`].
#[derive(Clone, Debug)]
pub struct GroundingIndexConfig {
    pub workspace_root: PathBuf,
    pub budget_ms: u16,
    pub static_cli_flags: BTreeMap<String, BTreeSet<String>>,
}

impl GroundingIndexConfig {
    /// Creates a config with default `25 ms` budget and built-in static CLI flags.
    #[must_use]
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            workspace_root,
            budget_ms: DEFAULT_GROUNDING_BUDGET_MS,
            static_cli_flags: default_static_cli_flags(),
        }
    }
}

/// Global flags accepted across `srx` subcommands in the static manifest (`OQ-GRD-1`).
const GLOBAL_CLI_FLAGS: &[&str] = &["--help", "--json", "--state-dir", "--offline", "--cloud"];

/// Builds the default static CLI flag manifest with zero subprocess probes (`OQ-GRD-1`).
#[must_use]
pub fn default_static_cli_flags() -> BTreeMap<String, BTreeSet<String>> {
    let mut map = BTreeMap::new();
    let entries: &[(&str, &[&str])] = &[
        ("inspect", &[]),
        ("ground", &[]),
        ("show-request", &[]),
        ("restart", &["--substitute", "--approval-receipt"]),
        ("chat", &["--agent", "--mode", "--btw", "--session"]),
        ("doctor", &["--strict"]),
        ("verify", &["--all", "--lane"]),
        ("status", &["--verbose"]),
    ];
    for &(cmd, flags) in entries {
        let mut set: BTreeSet<String> = flags.iter().map(|s| (*s).to_owned()).collect();
        for g in GLOBAL_CLI_FLAGS {
            set.insert((*g).to_owned());
        }
        map.insert(cmd.to_owned(), set);
    }
    map
}

/// Extracts exact `symbol_id` strings and trailing `::`-delimited symbol names from
/// [`ScipDocument`] definitions for passing into [`check_grounding_candidates`].
#[must_use]
pub fn collect_scip_symbol_names(docs: &[ScipDocument]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for doc in docs {
        for sym in &doc.symbols {
            out.insert(sym.symbol_id.clone());
            if let Some(tail) = sym.symbol_id.rsplit("::").next()
                && !tail.is_empty()
            {
                out.insert(tail.to_owned());
            }
            let segs: Vec<&str> = sym.symbol_id.split("::").collect();
            if segs.len() >= 2 {
                out.insert(format!(
                    "{}::{}",
                    segs[segs.len() - 2],
                    segs[segs.len() - 1]
                ));
            }
        }
    }
    out
}

fn truncate_detail(detail: &str) -> String {
    if detail.len() <= MAX_GROUNDING_DETAIL_BYTES {
        return detail.to_owned();
    }
    let mut end = MAX_GROUNDING_DETAIL_BYTES;
    while end > 0 && !detail.is_char_boundary(end) {
        end -= 1;
    }
    detail[..end].to_owned()
}

fn finding(
    cand: &GroundingCandidate,
    kind: GroundingFindingKind,
    detail: impl AsRef<str>,
) -> GroundingFinding {
    GroundingFinding {
        kind,
        token: cand.token.clone(),
        byte_start: cand.byte_start,
        byte_end: cand.byte_end,
        detail: truncate_detail(detail.as_ref()),
    }
}

fn split_rel_path_and_line(token: &str, is_file_line: bool) -> (&str, Option<u32>) {
    if !is_file_line {
        return (token, None);
    }
    let mut parts = token.rsplitn(3, ':');
    let Some(last) = parts.next() else {
        return (token, None);
    };
    let Some(second) = parts.next() else {
        return (token, None);
    };
    if let Some(third) = parts.next() {
        let line = second.parse::<u32>().ok().filter(|&n| n > 0);
        return (third, line);
    }
    let line = last.parse::<u32>().ok().filter(|&n| n > 0);
    (second, line)
}

enum ResolvedPath {
    File(PathBuf, u64),
    Dir,
    Missing,
    Unverified(&'static str),
}

fn resolve_confined_no_symlink(root: &Path, rel_path: &str) -> ResolvedPath {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\\')
        || rel_path
            .chars()
            .any(|ch| ch.is_control() || srx_proto::is_invisible_or_control(ch))
    {
        return ResolvedPath::Unverified("path rejected by confinement hygiene");
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return ResolvedPath::Unverified("absolute path excluded from grounding");
    }
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => current.push(seg),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return ResolvedPath::Unverified("path traversal excluded from grounding");
            }
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return ResolvedPath::Unverified("symlink excluded from grounding");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ResolvedPath::Missing,
            Err(_) => return ResolvedPath::Unverified("filesystem metadata unreadable"),
        }
    }
    match fs::symlink_metadata(&current) {
        Ok(meta) if meta.file_type().is_symlink() => {
            ResolvedPath::Unverified("symlink excluded from grounding")
        }
        Ok(meta) if meta.file_type().is_file() => ResolvedPath::File(current, meta.len()),
        Ok(meta) if meta.file_type().is_dir() => ResolvedPath::Dir,
        Ok(_) => ResolvedPath::Unverified("non-regular file excluded from grounding"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ResolvedPath::Missing,
        Err(_) => ResolvedPath::Unverified("filesystem metadata unreadable"),
    }
}

fn check_path_candidate(
    root: &Path,
    cand: &GroundingCandidate,
    is_file_line: bool,
) -> Option<GroundingFinding> {
    let (rel_path, line_opt) = split_rel_path_and_line(&cand.token, is_file_line);
    match resolve_confined_no_symlink(root, rel_path) {
        ResolvedPath::Missing => Some(finding(
            cand,
            GroundingFindingKind::MissingPath,
            format!("path not found in workspace: {rel_path}"),
        )),
        ResolvedPath::Unverified(reason) => {
            Some(finding(cand, GroundingFindingKind::Unverified, reason))
        }
        ResolvedPath::Dir => {
            if is_file_line {
                Some(finding(
                    cand,
                    GroundingFindingKind::MissingPath,
                    format!("expected file for line citation, found directory: {rel_path}"),
                ))
            } else {
                None
            }
        }
        ResolvedPath::File(abs, len) => {
            let line = line_opt?;
            if len > MAX_SCIP_FILE_BYTES {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    format!("file exceeds {MAX_SCIP_FILE_BYTES}-byte grounding limit"),
                ));
            }
            let Ok(pre_meta) = fs::symlink_metadata(&abs) else {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    "unable to stat file for line check",
                ));
            };
            if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    "symlink or non-regular file excluded from grounding",
                ));
            }
            if pre_meta.len() > MAX_SCIP_FILE_BYTES {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    format!("file exceeds {MAX_SCIP_FILE_BYTES}-byte grounding limit"),
                ));
            }
            #[cfg(unix)]
            let opened = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
                    .open(&abs)
            };
            #[cfg(not(unix))]
            let opened = fs::File::open(&abs);
            let Ok(file) = opened else {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    "unable to open file for line check",
                ));
            };
            let Ok(open_meta) = file.metadata() else {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    "unable to stat opened file for line check",
                ));
            };
            if !open_meta.file_type().is_file() || open_meta.len() > MAX_SCIP_FILE_BYTES {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    "non-regular or oversized file excluded from grounding",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if (open_meta.dev(), open_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
                    return Some(finding(
                        cand,
                        GroundingFindingKind::Unverified,
                        "file changed while opening for line check",
                    ));
                }
            }
            let mut buf = Vec::new();
            if file
                .take(MAX_SCIP_FILE_BYTES.saturating_add(1))
                .read_to_end(&mut buf)
                .is_err()
            {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    "unable to read file for line check",
                ));
            }
            if buf.len() as u64 > MAX_SCIP_FILE_BYTES {
                return Some(finding(
                    cand,
                    GroundingFindingKind::Unverified,
                    format!("file exceeds {MAX_SCIP_FILE_BYTES}-byte grounding limit"),
                ));
            }
            let line_count = buf.split(|&b| b == b'\n').count().max(1);
            let total_lines = if buf.ends_with(b"\n") && line_count > 1 {
                line_count - 1
            } else {
                line_count
            };
            if (line as usize) > total_lines {
                return Some(finding(
                    cand,
                    GroundingFindingKind::MissingPath,
                    format!("line {line} exceeds file length {total_lines}"),
                ));
            }
            None
        }
    }
}

fn check_symbol_candidate(
    cand: &GroundingCandidate,
    known_symbols: Option<&BTreeSet<String>>,
) -> Option<GroundingFinding> {
    let Some(symbols) = known_symbols else {
        return Some(finding(
            cand,
            GroundingFindingKind::Unverified,
            "symbol index unavailable",
        ));
    };
    if symbols.contains(&cand.token) {
        return None;
    }
    let tail = cand.token.rsplit("::").next().unwrap_or("");
    if !tail.is_empty() && symbols.contains(tail) {
        return None;
    }
    Some(finding(
        cand,
        GroundingFindingKind::UndefinedSymbol,
        format!("symbol not found in SCIP index: {}", cand.token),
    ))
}

fn check_cli_flag_candidate(
    config: &GroundingIndexConfig,
    cand: &GroundingCandidate,
) -> Option<GroundingFinding> {
    let mut parts = cand.token.split_whitespace();
    if parts.next() != Some("srx") {
        return Some(finding(
            cand,
            GroundingFindingKind::Unverified,
            "non-srx CLI command excluded from static flag manifest",
        ));
    }
    let subcmd = parts.next()?;
    if subcmd.starts_with("--") {
        if GLOBAL_CLI_FLAGS.contains(&subcmd) {
            return None;
        }
        return Some(finding(
            cand,
            GroundingFindingKind::UnknownFlag,
            format!("unknown global flag: {subcmd}"),
        ));
    }
    let Some(allowed) = config.static_cli_flags.get(subcmd) else {
        return Some(finding(
            cand,
            GroundingFindingKind::Unverified,
            format!("subcommand not in static flag manifest: {subcmd}"),
        ));
    };
    for part in parts {
        if let Some(flag_name) = part.split('=').next()
            && flag_name.starts_with("--")
            && flag_name.len() > 2
            && !allowed.contains(flag_name)
        {
            return Some(finding(
                cand,
                GroundingFindingKind::UnknownFlag,
                format!("unknown flag `{flag_name}` for `srx {subcmd}`"),
            ));
        }
    }
    None
}

/// Verifies up to [`MAX_GROUNDING_CANDIDATES`] candidate citations read-only inside
/// `config.workspace_root` without spawning subprocesses (`P-02`, `P-04`, `OQ-GRD-1`).
#[must_use]
pub fn check_grounding_candidates(
    config: &GroundingIndexConfig,
    candidates: &[GroundingCandidate],
    known_symbols: Option<&BTreeSet<String>>,
) -> ReplyGroundCheckResp {
    let budget = Duration::from_millis(u64::from(config.budget_ms.clamp(1, MAX_BUDGET_MS)));
    let started = Instant::now();
    let mut findings = Vec::new();
    let mut timed_out = false;

    for cand in candidates.iter().take(MAX_GROUNDING_CANDIDATES) {
        if timed_out || started.elapsed() >= budget {
            timed_out = true;
            findings.push(finding(
                cand,
                GroundingFindingKind::Unverified,
                "grounding budget exceeded",
            ));
            continue;
        }
        let maybe_finding = match cand.kind {
            GroundingCandidateKind::FilePath => {
                check_path_candidate(&config.workspace_root, cand, false)
            }
            GroundingCandidateKind::FileLine => {
                check_path_candidate(&config.workspace_root, cand, true)
            }
            GroundingCandidateKind::SymbolRef => check_symbol_candidate(cand, known_symbols),
            GroundingCandidateKind::CliFlag => check_cli_flag_candidate(config, cand),
        };
        if let Some(f) = maybe_finding {
            findings.push(f);
        }
    }

    let elapsed_ms = u16::try_from(started.elapsed().as_millis()).unwrap_or(u16::MAX);
    ReplyGroundCheckResp {
        findings,
        elapsed_ms,
        timed_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scip::{ScipSymbolDef, ScipSymbolKind};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_workspace() -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("srx-grounding-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("create temp src: {e}"));
        fs::write(dir.join("src/lib.rs"), "line1\nline2\nline3\n")
            .unwrap_or_else(|e| panic!("write lib.rs: {e}"));
        dir
    }

    fn cand(kind: GroundingCandidateKind, token: &str) -> GroundingCandidate {
        GroundingCandidate {
            kind,
            token: token.to_owned(),
            byte_start: 0,
            byte_end: token.len() as u32,
        }
    }

    #[test]
    fn verifies_paths_lines_symbols_and_cli_flags() {
        let root = temp_workspace();
        let cfg = GroundingIndexConfig::new(root.clone());
        let docs = vec![ScipDocument {
            file_id: "src/lib.rs".to_owned(),
            language: "rust".to_owned(),
            symbols: vec![ScipSymbolDef {
                symbol_id: "srx_kit::SrxRefUri::parse".to_owned(),
                kind: ScipSymbolKind::Method,
                file_id: "src/lib.rs".to_owned(),
                line: 1,
                signature: "fn parse(raw: &str)".to_owned(),
            }],
            edges: Vec::new(),
        }];
        let symbols = collect_scip_symbol_names(&docs);

        let inputs = vec![
            cand(GroundingCandidateKind::FilePath, "src/lib.rs"),
            cand(GroundingCandidateKind::FileLine, "src/lib.rs:3"),
            cand(GroundingCandidateKind::FilePath, "src/missing.rs"),
            cand(GroundingCandidateKind::FileLine, "src/lib.rs:99"),
            cand(GroundingCandidateKind::FilePath, "../etc/passwd"),
            cand(GroundingCandidateKind::SymbolRef, "SrxRefUri::parse"),
            cand(GroundingCandidateKind::SymbolRef, "Ghost::nope"),
            cand(GroundingCandidateKind::CliFlag, "srx chat --mode"),
            cand(GroundingCandidateKind::CliFlag, "srx chat --bogus"),
            cand(GroundingCandidateKind::CliFlag, "srx unknowncmd --x"),
        ];

        let resp = check_grounding_candidates(&cfg, &inputs, Some(&symbols));
        assert!(!resp.timed_out);

        let by_tok: BTreeMap<&str, GroundingFindingKind> = resp
            .findings
            .iter()
            .map(|f| (f.token.as_str(), f.kind))
            .collect();
        assert!(!by_tok.contains_key("src/lib.rs"));
        assert!(!by_tok.contains_key("src/lib.rs:3"));
        assert!(!by_tok.contains_key("SrxRefUri::parse"));
        assert!(!by_tok.contains_key("srx chat --mode"));
        assert_eq!(
            by_tok.get("src/missing.rs"),
            Some(&GroundingFindingKind::MissingPath)
        );
        assert_eq!(
            by_tok.get("src/lib.rs:99"),
            Some(&GroundingFindingKind::MissingPath)
        );
        assert_eq!(
            by_tok.get("../etc/passwd"),
            Some(&GroundingFindingKind::Unverified)
        );
        assert_eq!(
            by_tok.get("Ghost::nope"),
            Some(&GroundingFindingKind::UndefinedSymbol)
        );
        assert_eq!(
            by_tok.get("srx chat --bogus"),
            Some(&GroundingFindingKind::UnknownFlag)
        );
        assert_eq!(
            by_tok.get("srx unknowncmd --x"),
            Some(&GroundingFindingKind::Unverified)
        );

        let no_idx = check_grounding_candidates(
            &cfg,
            &[cand(GroundingCandidateKind::SymbolRef, "SrxRefUri::parse")],
            None,
        );
        assert_eq!(no_idx.findings[0].kind, GroundingFindingKind::Unverified);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_returns_unverified_without_following() {
        let root = temp_workspace();
        std::os::unix::fs::symlink(root.join("src/lib.rs"), root.join("src/link.rs"))
            .unwrap_or_else(|e| panic!("create symlink: {e}"));
        let cfg = GroundingIndexConfig::new(root.clone());
        let resp = check_grounding_candidates(
            &cfg,
            &[cand(GroundingCandidateKind::FilePath, "src/link.rs")],
            None,
        );
        assert_eq!(resp.findings.len(), 1);
        assert_eq!(resp.findings[0].kind, GroundingFindingKind::Unverified);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn caps_candidates_and_detail_bytes() {
        let root = temp_workspace();
        let cfg = GroundingIndexConfig::new(root.clone());
        let mut many = Vec::new();
        for i in 0..160 {
            many.push(cand(
                GroundingCandidateKind::FilePath,
                &format!("src/missing_{i}_{}.rs", "x".repeat(200)),
            ));
        }
        let resp = check_grounding_candidates(&cfg, &many, None);
        assert_eq!(resp.findings.len(), MAX_GROUNDING_CANDIDATES);
        for f in &resp.findings {
            assert!(f.detail.len() <= MAX_GROUNDING_DETAIL_BYTES);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hardening_file_line_rejects_oversized_and_symlink_targets() -> Result<(), String> {
        let root = temp_workspace();
        let huge = root.join("src/huge.rs");
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&huge)
            .map_err(|e| format!("create huge: {e}"))?;
        f.set_len(MAX_SCIP_FILE_BYTES + 1)
            .map_err(|e| format!("set_len huge: {e}"))?;
        drop(f);

        let cfg = GroundingIndexConfig::new(root.clone());
        let resp = check_grounding_candidates(
            &cfg,
            &[cand(GroundingCandidateKind::FileLine, "src/huge.rs:1")],
            None,
        );
        assert_eq!(resp.findings.len(), 1);
        assert_eq!(resp.findings[0].kind, GroundingFindingKind::Unverified);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("src/lib.rs"), root.join("src/link.rs"))
                .map_err(|e| format!("symlink: {e}"))?;
            let sym_resp = check_grounding_candidates(
                &cfg,
                &[cand(GroundingCandidateKind::FileLine, "src/link.rs:1")],
                None,
            );
            assert_eq!(sym_resp.findings.len(), 1);
            assert_eq!(sym_resp.findings[0].kind, GroundingFindingKind::Unverified);
        }

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
