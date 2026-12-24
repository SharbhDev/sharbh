#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_index::{
    CodeGraphQueryKind, CodeGraphRequest, GitignoreMatcher, GraphCompleteness, SearchIndex,
    SqliteSearchIndex,
};
use srx_onnx::OfflineEmbedder;
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{MapRpcNode, MapRpcResponse, Oid, RepoHashAlgo, TrustRank};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_MAP_SCAN: u32 = 2_048;
const MAX_MAP_DIRS: usize = 8_192;
const MAX_MAP_ENTRIES: usize = 65_536;
const MAX_INDEX_FILES: usize = 128;
const MAX_INDEX_FILE_BYTES: u64 = 64 * 1024;
const MAX_MAP_NODES: usize = 64;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn validate_cli_arg(value: &str, label: &str) -> Result<(), String> {
    if value
        .chars()
        .any(|c| c == '\0' || char::is_control(c) || is_bidi_or_invisible(c))
    {
        return Err(format!("{label} contains control or BiDi characters"));
    }
    Ok(())
}

fn validate_cli_db_path(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("missing non-empty --db <path>".to_owned());
    }
    validate_cli_arg(raw, "--db")?;
    let path = PathBuf::from(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("--db path must not contain parent traversal".to_owned());
    }
    Ok(path)
}

fn validate_flag_list(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if bool_flags.contains(&arg) {
            i += 1;
            continue;
        }
        if value_flags.contains(&arg) {
            if i + 1 >= args.len() {
                return Err(format!("missing value for {arg}"));
            }
            i += 2;
            continue;
        }
        if value_flags
            .iter()
            .any(|flag| arg.strip_prefix(flag).is_some_and(|r| r.starts_with('=')))
        {
            i += 1;
            continue;
        }
        return Err(format!("unknown argument '{arg}'"));
    }
    Ok(())
}

fn read_bounded_index_file(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_INDEX_FILE_BYTES
    {
        return None;
    }
    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
                .open(path)
                .ok()?
        }
        #[cfg(not(unix))]
        {
            std::fs::File::open(path).ok()?
        }
    };
    let open_meta = file.metadata().ok()?;
    if !open_meta.file_type().is_file() || open_meta.len() > MAX_INDEX_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != meta.dev() || open_meta.ino() != meta.ino() {
            return None;
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_INDEX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > MAX_INDEX_FILE_BYTES || bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn print_help() {
    println!("srx-index - Sharbh hybrid FTS5 and vector RRF search index");
    println!("Usage:");
    println!("  srx-index smoke");
    println!("  srx-index status --db <path>");
    println!(
        "  srx-index map --workspace <dir> [--db <path>] [--query <q>] [--max-depth <u8>] [--json]"
    );
    println!(
        "  srx-index vault-import --db <path> --tool <cli> --session <key> --file <path> [--json]"
    );
    println!(
        "  srx-index vault-search --db <path> --query <q> [--tool <cli>] [--limit <n>] [--json]"
    );
    println!("  srx-index --version | --help");
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1)
}

fn parse_flag<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let Some(val) = args.get(i + 1) else {
                return Err(format!("missing value for {flag}"));
            };
            return Ok(Some(val.as_str()));
        }
        let prefix = format!("{flag}=");
        if let Some(val) = args[i].strip_prefix(&prefix) {
            return Ok(Some(val));
        }
        i += 1;
    }
    Ok(None)
}

fn is_indexable_text(rel: &str) -> bool {
    const EXTS: &[&str] = &[
        ".rs", ".md", ".toml", ".yaml", ".yml", ".json", ".ts", ".tsx", ".js", ".py", ".go",
    ];
    EXTS.iter().any(|ext| rel.ends_with(ext))
}

fn extract_symbol_name(line: &str, is_rust: bool, is_md: bool) -> Option<String> {
    let trimmed = line.trim_start();
    if is_md {
        if let Some(heading) = trimmed.strip_prefix("# ") {
            let cleaned = heading.trim();
            if !cleaned.is_empty() {
                return Some(cleaned.chars().take(80).collect());
            }
        }
        return None;
    }
    if !is_rust {
        return None;
    }
    for prefix in [
        "pub fn ",
        "pub async fn ",
        "pub(crate) fn ",
        "pub(crate) async fn ",
        "fn ",
        "async fn ",
        "pub struct ",
        "struct ",
        "pub enum ",
        "enum ",
        "pub trait ",
        "trait ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let ident: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !ident.is_empty() {
                return Some(ident);
            }
        }
    }
    None
}

#[derive(Clone)]
struct ScannedSymbol {
    file_path: String,
    symbol_id: String,
    kind: &'static str,
    line: u32,
}

struct WalkOutput {
    total_scanned: u32,
    files: Vec<String>,
    indexable: Vec<(String, PathBuf)>,
}

fn walk_workspace(workspace: &Path, max_depth: u8) -> Result<WalkOutput, String> {
    let ignore = GitignoreMatcher::load_root_gitignore(workspace);
    let mut stack = vec![(workspace.to_path_buf(), 0u8)];
    let mut files = Vec::new();
    let mut indexable = Vec::new();
    let mut total_scanned = 0u32;
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if total_scanned >= MAX_MAP_SCAN || entries_visited >= MAX_MAP_ENTRIES {
            break;
        }
        dirs_visited = dirs_visited.saturating_add(1);
        if dirs_visited > MAX_MAP_DIRS {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted = Vec::new();
        for entry_res in entries {
            entries_visited = entries_visited.saturating_add(1);
            if entries_visited > MAX_MAP_ENTRIES {
                break;
            }
            if let Ok(entry) = entry_res {
                sorted.push(entry);
            }
        }
        sorted.sort_by_key(|e| e.file_name());
        for entry in sorted {
            if total_scanned >= MAX_MAP_SCAN {
                break;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(workspace) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if meta.file_type().is_dir() {
                if ignore.is_ignored(&rel_str, true) {
                    continue;
                }
                if depth.saturating_add(1) < max_depth {
                    stack.push((path, depth.saturating_add(1)));
                }
            } else if meta.file_type().is_file() {
                if ignore.is_ignored(&rel_str, false) {
                    continue;
                }
                total_scanned = total_scanned.saturating_add(1);
                if is_indexable_text(&rel_str)
                    && meta.len() <= MAX_INDEX_FILE_BYTES
                    && indexable.len() < MAX_INDEX_FILES
                {
                    indexable.push((rel_str.clone(), path));
                }
                files.push(rel_str);
            }
        }
    }
    files.sort();
    Ok(WalkOutput {
        total_scanned,
        files,
        indexable,
    })
}

fn run_map(args: &[String]) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    validate_flag_list(
        args,
        &["--workspace", "--db", "--query", "--max-depth"],
        &["--json"],
    )?;

    let workspace_raw = parse_flag(args, "--workspace")?
        .ok_or_else(|| "missing required --workspace <dir>".to_owned())?;
    validate_cli_arg(workspace_raw, "--workspace")?;
    let workspace = PathBuf::from(workspace_raw);
    let meta = std::fs::symlink_metadata(&workspace)
        .map_err(|e| format!("stat workspace {}: {e}", workspace.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("workspace must be a real non-symlink directory".to_owned());
    }
    let db_path = match parse_flag(args, "--db")? {
        Some(raw) => Some(validate_cli_db_path(raw)?),
        None => None,
    };
    let query_raw = parse_flag(args, "--query")?.unwrap_or("");
    validate_cli_arg(query_raw, "--query")?;
    let query = query_raw.trim().to_owned();
    let max_depth: u8 = match parse_flag(args, "--max-depth")? {
        Some(raw) => raw
            .parse::<u8>()
            .map_err(|_| format!("invalid --max-depth '{raw}'"))?
            .clamp(1, 16),
        None => 4,
    };

    let idx = match db_path {
        Some(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                if let Ok(pmeta) = std::fs::symlink_metadata(parent) {
                    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                        return Err("--db parent directory must not be a symlink".to_owned());
                    }
                } else {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("create db dir {}: {e}", parent.display()))?;
                }
            }
            SqliteSearchIndex::open(&path, Arc::new(OfflineEmbedder::unavailable()))
                .map_err(|e| e.to_string())?
        }
        None => SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .map_err(|e| e.to_string())?,
    };
    idx.set_graph_stamp(
        Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        },
        GraphCompleteness::Partial,
    )
    .map_err(|e| e.to_string())?;

    let WalkOutput {
        total_scanned,
        files,
        indexable,
    } = walk_workspace(&workspace, max_depth)?;
    let ts = now_ns();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| e.to_string())?;

    let mut symbols = Vec::new();
    let matcher = LinearSecretMatcher::default();
    let mut secret_files = BTreeSet::new();
    let (completeness, rrf_hits) = rt
        .block_on(async {
            for (rel_path, abs_path) in &indexable {
                let Some(content) = read_bounded_index_file(abs_path) else {
                    continue;
                };
                if content.trim().is_empty() {
                    continue;
                }
                if matches!(
                    matcher.scan(content.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) {
                    secret_files.insert(rel_path.clone());
                    continue;
                }
                let _ = idx
                    .index_blob(rel_path, &content, TrustRank::RepoUnverified, ts)
                    .await;
                let is_rust = rel_path.ends_with(".rs");
                let is_md = rel_path.ends_with(".md");
                for (line_idx, line_text) in content.lines().enumerate() {
                    if let Some(name) = extract_symbol_name(line_text, is_rust, is_md) {
                        let line_no = u32::try_from(line_idx.saturating_add(1)).unwrap_or(u32::MAX);
                        let symbol_id = format!("{rel_path}::{name}");
                        let _ = idx.add_scip_edge(rel_path, &symbol_id, "defines", 1.0);
                        symbols.push(ScannedSymbol {
                            file_path: rel_path.clone(),
                            symbol_id: name,
                            kind: if is_md { "heading" } else { "symbol" },
                            line: line_no,
                        });
                    }
                }
            }
            let status = idx
                .query_code_graph(&CodeGraphRequest {
                    kind: CodeGraphQueryKind::GraphStatus,
                    symbol: None,
                    target: None,
                    max_depth,
                    expected_tree_oid: None,
                })
                .await?;
            let hits = if query.is_empty() {
                Vec::new()
            } else {
                idx.search_rrf(&query, MAX_MAP_NODES, 0.0)
                    .await
                    .unwrap_or_default()
            };
            Ok::<_, srx_index::IndexError>((status.completeness, hits))
        })
        .map_err(|e| e.to_string())?;

    let mut nodes: Vec<MapRpcNode> = Vec::new();
    let mut seen: BTreeSet<(String, u32)> = BTreeSet::new();
    let mut push_node = |file_path: String, kind: &str, line: u32| {
        if nodes.len() >= MAX_MAP_NODES {
            return;
        }
        let norm_line = line.max(1);
        if seen.insert((file_path.clone(), norm_line)) {
            nodes.push(MapRpcNode {
                file_path,
                kind: kind.to_owned(),
                line: norm_line,
            });
        }
    };

    let visible_files: Vec<String> = files
        .into_iter()
        .filter(|rel| !secret_files.contains(rel))
        .collect();

    let needle = query.to_ascii_lowercase();
    if !needle.is_empty() {
        for sym in &symbols {
            if sym.symbol_id.to_ascii_lowercase().contains(&needle)
                || sym.file_path.to_ascii_lowercase().contains(&needle)
            {
                push_node(sym.file_path.clone(), sym.kind, sym.line);
            }
        }
        for hit in rrf_hits {
            push_node(hit.file_id, "symbol", hit.line_start.max(1));
        }
        for rel in visible_files {
            if rel.to_ascii_lowercase().contains(&needle) {
                push_node(rel, "file", 1);
            }
        }
    } else {
        for sym in &symbols {
            push_node(sym.file_path.clone(), sym.kind, sym.line);
        }
        for rel in visible_files {
            push_node(rel, "file", 1);
        }
    }

    let completeness_str = match completeness {
        GraphCompleteness::Complete => "Complete",
        GraphCompleteness::Partial => "Partial",
        GraphCompleteness::Stale => "Stale",
    };
    let resp = MapRpcResponse {
        completeness: completeness_str.to_owned(),
        offline_capable: true,
        total_scanned,
        nodes,
    };

    if as_json {
        let json = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
        println!("{json}");
    } else {
        println!(
            "srx-index map: completeness={} offline_capable={} scanned={} nodes={}",
            resp.completeness,
            resp.offline_capable,
            resp.total_scanned,
            resp.nodes.len()
        );
        for node in &resp.nodes {
            println!("  {}:{} ({})", node.file_path, node.line, node.kind);
        }
    }
    Ok(())
}

fn run_smoke() -> Result<(), String> {
    let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
        .map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| e.to_string())?;
    let hits = rt
        .block_on(async {
            idx.index_blob(
                "crates/srx/src/main.rs",
                "Sharbh pure-Rust ADE control daemon",
                TrustRank::RepoUnverified,
                1,
            )
            .await?;
            idx.search_rrf("pure-Rust ADE", 5, 0.0).await
        })
        .map_err(|e| e.to_string())?;
    let (chunks, vecs) = idx.counts().map_err(|e| e.to_string())?;
    println!(
        "srx-index smoke: chunks={chunks} vecs={vecs} hits={} fts5_fallback=true",
        hits.len()
    );
    Ok(())
}

fn run_vault_import(args: &[String]) -> Result<(), String> {
    validate_flag_list(
        args,
        &["--db", "--tool", "--session", "--file"],
        &["--json"],
    )?;
    let db = parse_flag(args, "--db")?.ok_or_else(|| "missing --db <path>".to_owned())?;
    let db_path = validate_cli_db_path(db)?;
    let tool = parse_flag(args, "--tool")?.ok_or_else(|| "missing --tool <cli>".to_owned())?;
    validate_cli_arg(tool, "--tool")?;
    let session =
        parse_flag(args, "--session")?.ok_or_else(|| "missing --session <key>".to_owned())?;
    validate_cli_arg(session, "--session")?;
    let file = parse_flag(args, "--file")?.ok_or_else(|| "missing --file <path>".to_owned())?;
    validate_cli_arg(file, "--file")?;
    let as_json = args.iter().any(|a| a == "--json");

    let idx = SqliteSearchIndex::open(&db_path, Arc::new(OfflineEmbedder::unavailable()))
        .map_err(|e| e.to_string())?;
    let result = idx
        .import_external_conversation_file(tool, session, Path::new(file), now_ns())
        .map_err(|e| e.to_string())?;
    if as_json {
        let out = serde_json::to_string(&result).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "srx-index vault-import: tool={} session={} turns={} redactions={} trust=UntrustedExternal",
            result.source_tool, result.session_key, result.turns_imported, result.secret_redactions
        );
    }
    Ok(())
}

fn run_vault_search(args: &[String]) -> Result<(), String> {
    validate_flag_list(args, &["--db", "--query", "--tool", "--limit"], &["--json"])?;
    let db = parse_flag(args, "--db")?.ok_or_else(|| "missing --db <path>".to_owned())?;
    let db_path = validate_cli_db_path(db)?;
    let query = parse_flag(args, "--query")?.ok_or_else(|| "missing --query <q>".to_owned())?;
    validate_cli_arg(query, "--query")?;
    let tool = parse_flag(args, "--tool")?;
    if let Some(t) = tool {
        validate_cli_arg(t, "--tool")?;
    }
    let limit = match parse_flag(args, "--limit")? {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| "invalid --limit integer".to_owned())?,
        None => 20,
    };
    let as_json = args.iter().any(|a| a == "--json");

    let idx = SqliteSearchIndex::open(&db_path, Arc::new(OfflineEmbedder::unavailable()))
        .map_err(|e| e.to_string())?;
    let hits = idx
        .search_ai_vault(query, tool, limit)
        .map_err(|e| e.to_string())?;
    if as_json {
        let out = serde_json::to_string(&hits).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!("srx-index vault-search: hits={}", hits.len());
        for hit in &hits {
            println!(
                "  [{}#{} t={}] {}",
                hit.source_tool,
                hit.session_key,
                hit.turn_index,
                hit.snippet.replace('\n', " ")
            );
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match arg_refs.as_slice() {
        [] | ["--help" | "-h"] => {
            print_help();
            Ok(())
        }
        ["--version" | "-V"] => {
            println!("srx-index {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["smoke"] => run_smoke(),
        ["map", ..] => run_map(&args[1..]),
        ["vault-import", ..] => run_vault_import(&args[1..]),
        ["vault-search", ..] => run_vault_search(&args[1..]),
        ["status", "--db", db_path] => {
            let path = validate_cli_db_path(db_path)?;
            let idx = SqliteSearchIndex::open(&path, Arc::new(OfflineEmbedder::unavailable()))
                .map_err(|e| e.to_string())?;
            let (chunks, vecs) = idx.counts().map_err(|e| e.to_string())?;
            println!("srx-index status: db={db_path} chunks={chunks} vecs={vecs}");
            Ok(())
        }
        _ => Err(format!("invalid arguments: {}", args.join(" "))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_workspace_discovers_regular_files() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-index-main-walk-{}-{stamp}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(dir.join("src")) {
            panic!("mkdir failed: {e}");
        }
        if let Err(e) = std::fs::write(dir.join("src/main.rs"), b"fn main() {}\n") {
            panic!("write failed: {e}");
        }
        let out = match walk_workspace(&dir, 4) {
            Ok(w) => w,
            Err(e) => panic!("walk failed: {e}"),
        };
        assert_eq!(out.total_scanned, 1);
        assert_eq!(out.files, vec!["src/main.rs".to_owned()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
