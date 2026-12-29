#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_index::OfflineEmbedder;
use srx_index::{
    CodeGraphQueryKind, CodeGraphRequest, GitignoreMatcher, GraphCompleteness, SearchIndex,
    SqliteSearchIndex,
};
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

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

fn validate_cli_arg(value: &str, label: &str) -> Result<(), String> {
    if value.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("{label} contains control or invisible characters"));
    }
    Ok(())
}

fn validate_cli_db_path(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.trim() != raw {
        return Err("missing non-empty trimmed --db <path>".to_owned());
    }
    validate_cli_arg(raw, "--db")?;
    let path = PathBuf::from(raw);
    let untrimmed_leaf = path.file_name().is_some_and(|n| {
        let s = n.to_string_lossy();
        s.trim() != s
    });
    if untrimmed_leaf {
        return Err("--db filename must not have leading or trailing whitespace".to_owned());
    }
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
    println!("  srx-index serve --db <path> [--idle-secs <n>]");
    println!("  srx-index lsp-serve [--daemon-state-dir <path>]");
    println!("  srx-index scip-inspect --file <path> [--json]");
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
                // Retire the active chunk for this key before the new insert. A rerun
                // then never leaves a superseded body searchable (`V-IDX-01`, `V-IDX-08`).
                let _ = idx.retire_key(rel_path);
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

fn inspect_scip_file(path: &Path) -> Result<serde_json::Value, String> {
    let raw_str = path.to_string_lossy();
    if raw_str.trim().is_empty() || raw_str.trim() != raw_str {
        return Err("missing non-empty trimmed --file <path>".to_owned());
    }
    validate_cli_arg(&raw_str, "--file")?;
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("--file path must not contain parent traversal".to_owned());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("cannot stat --file: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("--file must be a regular non-symlink file".to_owned());
    }
    let max_bytes = srx_index::MAX_BINARY_SCIP_BYTES as u64;
    if meta.len() > max_bytes {
        return Err(format!("--file exceeds {max_bytes}-byte SCIP cap"));
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("cannot open --file: {e}"))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open --file: {e}"))?;
    let open_meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect --file: {e}"))?;
    if !open_meta.file_type().is_file() || open_meta.len() > max_bytes {
        return Err("--file changed or exceeds SCIP size cap".to_owned());
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read --file: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err("--file exceeded SCIP size cap during read".to_owned());
    }
    let index = srx_index::decode_binary_scip_index(&bytes).map_err(|e| e.to_string())?;
    let symbol_count: usize = index.documents.iter().map(|d| d.symbols.len()).sum();
    let edge_count: usize = index.documents.iter().map(|d| d.edges.len()).sum();
    Ok(serde_json::json!({
        "tool_name": index.tool_name,
        "tool_version": index.tool_version,
        "project_root": index.project_root,
        "documents": index.documents.len(),
        "symbols": symbol_count,
        "call_edges": edge_count,
    }))
}

fn run_scip_inspect(args: &[String]) -> Result<(), String> {
    validate_flag_list(args, &["--file"], &["--json"])?;
    let file = parse_flag(args, "--file")?.ok_or_else(|| "missing --file <path>".to_owned())?;
    let as_json = args.iter().any(|a| a == "--json");
    let summary = inspect_scip_file(Path::new(file))?;
    if as_json {
        let out = serde_json::to_string(&summary).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "srx-index scip-inspect: documents={} symbols={} call_edges={}",
            summary["documents"], summary["symbols"], summary["call_edges"]
        );
    }
    Ok(())
}

fn validate_daemon_state_dir(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.trim().is_empty() || raw.trim() != raw {
        return Err("--daemon-state-dir must be a non-empty trimmed path".to_owned());
    }
    if raw.chars().any(srx_proto::is_invisible_or_control) {
        return Err("--daemon-state-dir contains control or invisible characters".to_owned());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("--daemon-state-dir must not contain parent traversal".to_owned());
    }
    Ok(path.to_path_buf())
}

fn push_lsp_event_to_daemon(state_dir: &Path, event: srx_index::LspSurfaceEvent) {
    #[cfg(unix)]
    {
        let sock = state_dir.join("client.sock");
        let clear = |uri: String| {
            let Ok(mut client) =
                srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
            else {
                return;
            };
            let req = srx_proto::ProtocolSurfaceClearLspReq { uri };
            if let Ok(body) = serde_json::to_vec(&req) {
                let _ = client.call_raw(srx_proto::CMD_PROTOCOL_SURFACE_CLEAR_LSP, body);
            }
        };
        match event {
            srx_index::LspSurfaceEvent::DiagnosticsUpdated { uri, diags } => {
                clear(uri);
                for diag in diags {
                    let Ok(mut client) =
                        srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
                    else {
                        return;
                    };
                    let req = srx_proto::ProtocolSurfaceIngestReq {
                        a2a_task: None,
                        ag_ui_event: None,
                        lsp_diag: Some(diag),
                    };
                    if let Ok(body) = serde_json::to_vec(&req) {
                        let _ = client.call_raw(srx_proto::CMD_PROTOCOL_SURFACE_INGEST, body);
                    }
                }
            }
            srx_index::LspSurfaceEvent::DocumentClosed { uri } => clear(uri),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, event);
    }
}

fn run_lsp_serve(args: &[&str]) -> Result<(), String> {
    let mut daemon_state_dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if arg == "--daemon-state-dir" {
            let Some(val) = args.get(i + 1) else {
                return Err("missing value for --daemon-state-dir".to_owned());
            };
            daemon_state_dir = Some(validate_daemon_state_dir(val)?);
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--daemon-state-dir=") {
            daemon_state_dir = Some(validate_daemon_state_dir(val)?);
            i += 1;
        } else {
            return Err(format!("unknown lsp-serve argument '{arg}'"));
        }
    }
    let mut server = srx_index::SharbhLspServer::new();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    server
        .serve_stdio_with_observer(&mut stdin.lock(), &mut stdout.lock(), |ev| {
            if let Some(ref dir) = daemon_state_dir {
                push_lsp_event_to_daemon(dir, ev);
            }
        })
        .map_err(|e| e.to_string())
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
        ["serve", ..] => run_serve(&args[1..]),
        ["lsp-serve", rest @ ..] => run_lsp_serve(rest),
        ["scip-inspect", ..] => run_scip_inspect(&args[1..]),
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

fn validate_vault_root_dir(raw: &str) -> Result<PathBuf, (String, String)> {
    if raw.trim().is_empty() {
        return Err((
            "bad_request".to_owned(),
            "vault_root must not be empty".to_owned(),
        ));
    }
    if validate_cli_arg(raw, "vault_root").is_err() {
        return Err((
            "bad_request".to_owned(),
            "vault_root contains control or BiDi characters".to_owned(),
        ));
    }
    let path = PathBuf::from(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err((
            "invalid_path".to_owned(),
            "vault_root must not contain '..' segments".to_owned(),
        ));
    }
    let meta = std::fs::symlink_metadata(&path).map_err(|e| {
        (
            "invalid_path".to_owned(),
            format!("vault_root unavailable: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err((
            "invalid_path".to_owned(),
            "vault_root must be a regular non-symlink directory".to_owned(),
        ));
    }
    Ok(path)
}

fn ensure_vault_scanned(
    idx: &SqliteSearchIndex,
    vault_root: &Path,
    _vault_id: &[u8; 32],
) -> Result<(), (String, String)> {
    if srx_index::is_marked_vault(vault_root) {
        let _ = srx_index::reconcile_vault_if_stale(
            idx,
            vault_root,
            TrustRank::RepoUnverified,
            srx_index::DEFAULT_MAX_VAULT_FILES,
        )
        .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
    }
    Ok(())
}

fn decode_worker_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, (String, String)> {
    serde_json::from_slice(body)
        .map_err(|e| ("bad_request".to_owned(), format!("invalid JSON: {e}")))
}

fn encode_worker_json<T: serde::Serialize>(val: &T) -> Result<Vec<u8>, (String, String)> {
    serde_json::to_vec(val).map_err(|e| ("encode_error".to_owned(), e.to_string()))
}

fn handle_worker_envelope(
    idx: &SqliteSearchIndex,
    lsp_mgr: &mut srx_index::lsp_worker::LspSessionManager,
    kind: u16,
    body: &[u8],
) -> Result<Vec<u8>, (String, String)> {
    if srx_index::lsp_worker::LspSessionManager::is_lsp_opcode(kind) {
        return lsp_mgr.handle_lsp_rpc(kind, body);
    }
    use srx_proto::{
        CMD_GRAPH_BACKLINKS, CMD_GRAPH_DATALOG_QUERY, CMD_GRAPH_FORCE_LAYOUT, CMD_GRAPH_NEIGHBORS,
        CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY, CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF,
        CMD_GRAPH_STATUS, CMD_SRS_DUE_LIST, CMD_SRS_RECORD_REVIEW, GraphBacklinksReq,
        GraphDatalogQueryReq, GraphForceLayoutReq, GraphNeighborsReq, GraphPageListReq,
        GraphQueryReq, GraphReindexPathReq, GraphReindexPathResp, GraphResolveRefReq,
        GraphStatusReq, SrsDueListReq, SrsRecordReviewReq,
    };

    match kind {
        CMD_GRAPH_STATUS => {
            let req: GraphStatusReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::graph_status(idx, &vault_id, true)
                .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_GRAPH_REINDEX_PATH => {
            let req: GraphReindexPathReq = decode_worker_json(body)?;
            if !srx_policy::is_safe_vault_rel_path(&req.rel_path) {
                return Err((
                    "invalid_path".to_owned(),
                    format!("unsafe vault relative path: {}", req.rel_path),
                ));
            }
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            let target = root.join(&req.rel_path);
            let exists = std::fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_file());
            let resp = if exists {
                if req.expected_blake3 != [0u8; 32]
                    && let Ok(bytes) = srx_sys::read_regular_file_capped(
                        &target,
                        srx_editor::outliner::MAX_OUTLINER_BYTES as u64,
                        "vault note",
                    )
                {
                    let actual = *blake3::hash(&bytes).as_bytes();
                    if actual != req.expected_blake3 {
                        return Err((
                            "blake3_mismatch".to_owned(),
                            format!("expected_blake3 mismatch for {}", req.rel_path),
                        ));
                    }
                }
                srx_index::index_vault_file(
                    idx,
                    &root,
                    &vault_id,
                    &req.rel_path,
                    TrustRank::RepoUnverified,
                )
                .map_err(|e| ("index_error".to_owned(), e.to_string()))?
            } else {
                let removed = srx_index::remove_vault_file(idx, &vault_id, &req.rel_path)
                    .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
                let status = srx_index::graph_status(idx, &vault_id, true)
                    .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
                GraphReindexPathResp {
                    vault_id,
                    graph_rev: status.graph_rev,
                    blocks_indexed: 0,
                    links_indexed: 0,
                    props_indexed: 0,
                    removed,
                }
            };
            encode_worker_json(&resp)
        }
        CMD_GRAPH_PAGE_LIST => {
            let req: GraphPageListReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::graph_page_list(
                idx,
                &vault_id,
                req.namespace_prefix.as_deref(),
                req.cursor.as_deref(),
                req.limit,
            )
            .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_GRAPH_BACKLINKS => {
            let req: GraphBacklinksReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::graph_backlinks_paged(
                idx,
                &vault_id,
                &req.target_slug,
                req.include_unlinked,
                req.cursor.as_deref(),
                req.limit,
            )
            .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_GRAPH_RESOLVE_REF => {
            let req: GraphResolveRefReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::graph_resolve_ref(idx, &vault_id, &req.ref_expr, req.max_depth)
                .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_GRAPH_QUERY => {
            let req: GraphQueryReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::execute_flat_query_paged(
                idx,
                &vault_id,
                &req.query_expr,
                req.cursor.as_deref(),
                req.limit,
            )
            .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_GRAPH_DATALOG_QUERY => {
            let req: GraphDatalogQueryReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::execute_datalog_query(idx, &vault_id, &req)
                .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_SRS_DUE_LIST => {
            let req: SrsDueListReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::srs_due_list_paged(
                idx,
                &vault_id,
                req.now_epoch_s,
                req.cursor.as_deref(),
                req.limit,
            )
            .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_SRS_RECORD_REVIEW => {
            let req: SrsRecordReviewReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::srs_record_review(
                idx,
                &vault_id,
                req.block_id,
                req.rating,
                req.now_epoch_s,
            )
            .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_GRAPH_FORCE_LAYOUT => {
            let req: GraphForceLayoutReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::compute_force_layout(
                idx,
                &vault_id,
                req.max_nodes,
                req.max_edges,
                req.iterations,
            )
            .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        CMD_GRAPH_NEIGHBORS => {
            let req: GraphNeighborsReq = decode_worker_json(body)?;
            let root = validate_vault_root_dir(&req.vault_root)?;
            let vault_id = srx_index::compute_vault_id(&root);
            ensure_vault_scanned(idx, &root, &vault_id)?;
            let resp = srx_index::graph_neighbors_paged(
                idx,
                &vault_id,
                &req.center_slug,
                req.depth,
                req.cursor.as_deref(),
                req.limit,
            )
            .map_err(|e| ("index_error".to_owned(), e.to_string()))?;
            encode_worker_json(&resp)
        }
        _ => Err((
            "unsupported".to_owned(),
            format!("unsupported srx-index serve opcode {kind:#06x}"),
        )),
    }
}

fn recv_worker_frame<R: Read>(
    reader: &mut R,
    tracker: &mut srx_proto::StreamSeqTracker,
) -> Result<Option<srx_proto::RpcEnvelope>, String> {
    use std::io::ErrorKind;

    let mut hdr_buf = [0u8; srx_proto::FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while filled < srx_proto::FRAME_HEADER_LEN {
        match reader.read(&mut hdr_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err("truncated WorkerPipe frame header".to_owned()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read WorkerPipe frame header: {e}")),
        }
    }
    let hdr = srx_proto::decode_worker_frame_header(&hdr_buf)
        .map_err(|e| format!("decode_worker_frame_header: {e}"))?;
    let total_len = srx_proto::FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or_else(|| "WorkerPipe frame length overflow".to_owned())?;
    let mut frame_buf = vec![0u8; total_len];
    frame_buf[..srx_proto::FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
    if hdr.payload_len > 0 {
        reader
            .read_exact(&mut frame_buf[srx_proto::FRAME_HEADER_LEN..])
            .map_err(|e| format!("read WorkerPipe frame body: {e}"))?;
    }
    let (_hdr, env) = srx_proto::decode_worker_frame(&frame_buf, tracker)
        .map_err(|e| format!("decode_worker_frame: {e}"))?;
    Ok(Some(env))
}

fn run_serve(args: &[String]) -> Result<(), String> {
    use std::io::Write;
    use std::sync::mpsc;
    use std::time::Duration;

    validate_flag_list(args, &["--db", "--idle-secs"], &[])?;
    let db = parse_flag(args, "--db")?.ok_or_else(|| "missing --db <path>".to_owned())?;
    let db_path = validate_cli_db_path(db)?;
    let idle_secs = match parse_flag(args, "--idle-secs")? {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| "invalid --idle-secs integer".to_owned())?
            .max(1),
        None => 300,
    };

    let idx = SqliteSearchIndex::open(&db_path, Arc::new(OfflineEmbedder::unavailable()))
        .map_err(|e| e.to_string())?;
    let mut lsp_mgr = srx_index::lsp_worker::LspSessionManager::new();

    let (tx, rx) = mpsc::channel::<Result<Option<srx_proto::RpcEnvelope>, String>>();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut tracker = srx_proto::StreamSeqTracker::new();
        loop {
            match recv_worker_frame(&mut reader, &mut tracker) {
                Ok(Some(env)) => {
                    if tx.send(Ok(Some(env))).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(Ok(None));
                    break;
                }
                Err(err) => {
                    let _ = tx.send(Err(err));
                    break;
                }
            }
        }
    });

    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    let mut next_tx_seq = 0u64;
    let idle_timeout = Duration::from_secs(idle_secs);

    loop {
        let env = match rx.recv_timeout(idle_timeout) {
            Ok(Ok(Some(env))) => env,
            Ok(Ok(None))
            | Err(mpsc::RecvTimeoutError::Timeout)
            | Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Ok(());
            }
            Ok(Err(err)) => return Err(err),
        };

        let (flags, body_bytes) =
            match handle_worker_envelope(&idx, &mut lsp_mgr, env.kind, &env.body_bytes) {
                Ok(bytes) => (srx_proto::FrameFlags::RESPONSE, bytes),
                Err((code, message)) => {
                    let err_body =
                        serde_json::to_vec(&srx_proto::RpcErrorPayload { code, message })
                            .unwrap_or_else(|_| {
                                b"{\"code\":\"encode_error\",\"message\":\"error\"}".to_vec()
                            });
                    (
                        srx_proto::FrameFlags::RESPONSE | srx_proto::FrameFlags::ERROR,
                        err_body,
                    )
                }
            };

        let resp_env = srx_proto::RpcEnvelope {
            proto_version: srx_proto::ProtoVersion::CURRENT,
            kind: env.kind,
            ext_bytes: env.ext_bytes,
            body_bytes,
        };
        let wire = srx_proto::encode_worker_frame(flags, next_tx_seq, &resp_env)
            .map_err(|e| format!("encode_worker_frame: {e}"))?;
        next_tx_seq = next_tx_seq.saturating_add(1);
        if writer.write_all(&wire).is_err() || writer.flush().is_err() {
            return Ok(());
        }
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
    use srx_proto::{
        CMD_GRAPH_BACKLINKS, CMD_GRAPH_NEIGHBORS, CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY,
        CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF, CMD_GRAPH_STATUS, GraphBacklinksReq,
        GraphBacklinksResp, GraphNeighborsReq, GraphNeighborsResp, GraphPageListReq,
        GraphPageListResp, GraphQueryReq, GraphQueryResp, GraphReindexPathReq,
        GraphReindexPathResp, GraphResolveRefReq, GraphResolveRefResp, GraphStatusReq,
        GraphStatusResp,
    };

    #[test]
    fn worker_envelope_dispatches_all_graph_opcodes_on_marked_vault() {
        let dir = std::env::temp_dir().join(format!(
            "srx-index-serve-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::create_dir_all(dir.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        std::fs::create_dir_all(dir.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        std::fs::write(dir.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        std::fs::write(
            dir.join("pages/Alpha.md"),
            "- Alpha overview #core\n  id:: 11111111-1111-1111-1111-111111111111\n",
        )
        .unwrap_or_else(|e| panic!("write Alpha.md: {e}"));
        std::fs::write(
            dir.join("journals/2026_12_26.md"),
            "- TODO Ship [[Alpha]] #core\n",
        )
        .unwrap_or_else(|e| panic!("write journal: {e}"));

        let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("open index: {e}"));
        let mut lsp_mgr = srx_index::lsp_worker::LspSessionManager::new();
        let root_str = dir.to_string_lossy().into_owned();

        let status_body = serde_json::to_vec(&GraphStatusReq {
            vault_root: root_str.clone(),
        })
        .unwrap_or_default();
        let status_out = handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_STATUS, &status_body)
            .unwrap_or_else(|e| panic!("status: {e:?}"));
        let status: GraphStatusResp =
            serde_json::from_slice(&status_out).unwrap_or_else(|e| panic!("decode status: {e}"));
        assert_eq!(status.page_count, 2);
        assert!(status.worker_active);

        let list_body = serde_json::to_vec(&GraphPageListReq {
            vault_root: root_str.clone(),
            namespace_prefix: None,
            cursor: None,
            limit: 50,
        })
        .unwrap_or_default();
        let list_out = handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_PAGE_LIST, &list_body)
            .unwrap_or_else(|e| panic!("page list: {e:?}"));
        let list: GraphPageListResp =
            serde_json::from_slice(&list_out).unwrap_or_else(|e| panic!("decode list: {e}"));
        assert_eq!(list.pages.len(), 2);

        let bl_body = serde_json::to_vec(&GraphBacklinksReq {
            vault_root: root_str.clone(),
            target_slug: "alpha".to_owned(),
            include_unlinked: false,
            cursor: None,
            limit: 20,
        })
        .unwrap_or_default();
        let bl_out = handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_BACKLINKS, &bl_body)
            .unwrap_or_else(|e| panic!("backlinks: {e:?}"));
        let bl: GraphBacklinksResp =
            serde_json::from_slice(&bl_out).unwrap_or_else(|e| panic!("decode bl: {e}"));
        assert_eq!(bl.hits.len(), 1);

        let res_body = serde_json::to_vec(&GraphResolveRefReq {
            vault_root: root_str.clone(),
            ref_expr: "((11111111-1111-1111-1111-111111111111))".to_owned(),
            max_depth: 4,
        })
        .unwrap_or_default();
        let res_out = handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_RESOLVE_REF, &res_body)
            .unwrap_or_else(|e| panic!("resolve ref: {e:?}"));
        let resolved: GraphResolveRefResp =
            serde_json::from_slice(&res_out).unwrap_or_else(|e| panic!("decode ref: {e}"));
        assert!(resolved.target.is_some());

        let q_body = serde_json::to_vec(&GraphQueryReq {
            vault_root: root_str.clone(),
            query_expr: "{{query (and (task TODO) (tag core))}}".to_owned(),
            cursor: None,
            limit: 50,
        })
        .unwrap_or_default();
        let q_out = handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_QUERY, &q_body)
            .unwrap_or_else(|e| panic!("query: {e:?}"));
        let q: GraphQueryResp =
            serde_json::from_slice(&q_out).unwrap_or_else(|e| panic!("decode query: {e}"));
        assert_eq!(q.rows.len(), 1);

        let n_body = serde_json::to_vec(&GraphNeighborsReq {
            vault_root: root_str.clone(),
            center_slug: "2026_12_26".to_owned(),
            depth: 1,
            cursor: None,
            limit: 20,
        })
        .unwrap_or_default();
        let n_out = handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_NEIGHBORS, &n_body)
            .unwrap_or_else(|e| panic!("neighbors: {e:?}"));
        let n: GraphNeighborsResp =
            serde_json::from_slice(&n_out).unwrap_or_else(|e| panic!("decode neighbors: {e}"));
        assert!(n.nodes.len() >= 2);

        let reindex_body = serde_json::to_vec(&GraphReindexPathReq {
            vault_root: root_str.clone(),
            rel_path: "pages/Alpha.md".to_owned(),
            expected_blake3: [0u8; 32],
        })
        .unwrap_or_default();
        let reindex_out =
            handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_REINDEX_PATH, &reindex_body)
                .unwrap_or_else(|e| panic!("reindex: {e:?}"));
        let reindex: GraphReindexPathResp =
            serde_json::from_slice(&reindex_out).unwrap_or_else(|e| panic!("decode reindex: {e}"));
        assert!(!reindex.removed);
        assert_eq!(reindex.blocks_indexed, 1);

        let org_path = dir.join("pages/OrgNote.org");
        std::fs::write(&org_path, "* TODO Org Task :rust:\n")
            .unwrap_or_else(|e| panic!("write org: {e}"));
        let org_reindex_body = serde_json::to_vec(&GraphReindexPathReq {
            vault_root: root_str.clone(),
            rel_path: "pages/OrgNote.org".to_owned(),
            expected_blake3: [0u8; 32],
        })
        .unwrap_or_default();
        let org_out = handle_worker_envelope(
            &idx,
            &mut lsp_mgr,
            CMD_GRAPH_REINDEX_PATH,
            &org_reindex_body,
        )
        .unwrap_or_else(|e| panic!("org reindex: {e:?}"));
        let org_res: GraphReindexPathResp =
            serde_json::from_slice(&org_out).unwrap_or_else(|e| panic!("decode org: {e}"));
        assert_eq!(org_res.blocks_indexed, 1);

        let dl_body = serde_json::to_vec(&srx_proto::GraphDatalogQueryReq {
            vault_root: root_str.clone(),
            query_expr:
                "#+BEGIN_QUERY { :query [:find ?b :where [?b :block/marker \"TODO\"]] } #+END_QUERY"
                    .to_owned(),
            preset: Some(srx_proto::DatalogResultPreset::Table),
            limit: 50,
            cursor: None,
        })
        .unwrap_or_default();
        let dl_out = handle_worker_envelope(
            &idx,
            &mut lsp_mgr,
            srx_proto::CMD_GRAPH_DATALOG_QUERY,
            &dl_body,
        )
        .unwrap_or_else(|e| panic!("datalog: {e:?}"));
        let dl: srx_proto::GraphDatalogQueryResp =
            serde_json::from_slice(&dl_out).unwrap_or_else(|e| panic!("decode datalog: {e}"));
        assert!(dl.diagnostic.is_none());
        assert!(dl.rows.iter().any(|r| r.body_redacted.contains("Org Task")));

        let bad_dl_body = serde_json::to_vec(&srx_proto::GraphDatalogQueryReq {
            vault_root: root_str.clone(),
            query_expr: "#+BEGIN_QUERY { :query [:find ?b :where [?b :block/marker \"TODO\"]] :view (fn [r] r) } #+END_QUERY".to_owned(),
            preset: None,
            limit: 50,
            cursor: None,
        })
        .unwrap_or_default();
        let bad_dl_out = handle_worker_envelope(
            &idx,
            &mut lsp_mgr,
            srx_proto::CMD_GRAPH_DATALOG_QUERY,
            &bad_dl_body,
        )
        .unwrap_or_else(|e| panic!("bad datalog: {e:?}"));
        let bad_dl: srx_proto::GraphDatalogQueryResp =
            serde_json::from_slice(&bad_dl_out).unwrap_or_else(|e| panic!("decode bad dl: {e}"));
        assert_eq!(
            bad_dl.diagnostic.as_ref().map(|d| d.code.as_str()),
            Some("VIEW_LAMBDA_FORBIDDEN")
        );

        let layout_body = serde_json::to_vec(&srx_proto::GraphForceLayoutReq {
            vault_root: root_str.clone(),
            max_nodes: 50,
            max_edges: 100,
            iterations: 20,
        })
        .unwrap_or_default();
        let layout_out = handle_worker_envelope(
            &idx,
            &mut lsp_mgr,
            srx_proto::CMD_GRAPH_FORCE_LAYOUT,
            &layout_body,
        )
        .unwrap_or_else(|e| panic!("layout: {e:?}"));
        let layout: srx_proto::GraphForceLayoutResp =
            serde_json::from_slice(&layout_out).unwrap_or_else(|e| panic!("decode layout: {e}"));
        assert!(layout.nodes.len() >= 2);
        assert!(
            layout
                .nodes
                .iter()
                .all(|n| n.x_bp <= 10_000 && n.y_bp <= 10_000)
        );

        let card_path = dir.join("pages/Card.md");
        std::fs::write(&card_path, "- What is SM-2? #card\n")
            .unwrap_or_else(|e| panic!("write card: {e}"));
        let card_reindex = serde_json::to_vec(&GraphReindexPathReq {
            vault_root: root_str.clone(),
            rel_path: "pages/Card.md".to_owned(),
            expected_blake3: [0u8; 32],
        })
        .unwrap_or_default();
        let _ = handle_worker_envelope(&idx, &mut lsp_mgr, CMD_GRAPH_REINDEX_PATH, &card_reindex)
            .unwrap_or_else(|e| panic!("card reindex: {e:?}"));
        let due_body = serde_json::to_vec(&srx_proto::SrsDueListReq {
            vault_root: root_str.clone(),
            now_epoch_s: 1_700_000_000,
            limit: 10,
            cursor: None,
        })
        .unwrap_or_default();
        let due_out =
            handle_worker_envelope(&idx, &mut lsp_mgr, srx_proto::CMD_SRS_DUE_LIST, &due_body)
                .unwrap_or_else(|e| panic!("srs due: {e:?}"));
        let due: srx_proto::SrsDueListResp =
            serde_json::from_slice(&due_out).unwrap_or_else(|e| panic!("decode srs due: {e}"));
        assert_eq!(due.cards.len(), 1);
        let rev_body = serde_json::to_vec(&srx_proto::SrsRecordReviewReq {
            vault_root: root_str,
            block_id: due.cards[0].block_id,
            rating: srx_proto::SrsRating::Good,
            now_epoch_s: 1_700_000_000,
        })
        .unwrap_or_default();
        let rev_out = handle_worker_envelope(
            &idx,
            &mut lsp_mgr,
            srx_proto::CMD_SRS_RECORD_REVIEW,
            &rev_body,
        )
        .unwrap_or_else(|e| panic!("srs rev: {e:?}"));
        let rev: srx_proto::SrsRecordReviewResp =
            serde_json::from_slice(&rev_out).unwrap_or_else(|e| panic!("decode srs rev: {e}"));
        assert_eq!(rev.card.repetitions, 1);
        assert!(rev.card.due_epoch_s > 1_700_000_000);

        assert!(handle_worker_envelope(&idx, &mut lsp_mgr, 0xFFFF, b"{}").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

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

    #[test]
    fn scip_inspect_decodes_binary_index_and_blocks_traversal() -> Result<(), String> {
        let mut bytes = Vec::new();
        // Metadata (field 1, len-delimited) -> tool_info (field 2) -> name (field 1) = "rust-analyzer"
        let tool_name = b"rust-analyzer";
        let mut tool_info = Vec::with_capacity(2 + tool_name.len());
        tool_info.push((1 << 3) | 2);
        tool_info.push(tool_name.len() as u8);
        tool_info.extend_from_slice(tool_name);
        let mut meta = Vec::with_capacity(2 + tool_info.len());
        meta.push((2 << 3) | 2);
        meta.push(tool_info.len() as u8);
        meta.extend_from_slice(&tool_info);
        bytes.push((1 << 3) | 2);
        bytes.push(meta.len() as u8);
        bytes.extend_from_slice(&meta);

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "srx-scip-inspect-{}-{stamp}.scip",
            std::process::id()
        ));
        std::fs::write(&path, &bytes).map_err(|e| e.to_string())?;
        let summary = inspect_scip_file(&path)?;
        let _ = std::fs::remove_file(&path);
        assert_eq!(summary["tool_name"], "rust-analyzer");
        assert_eq!(summary["documents"], 0);
        assert!(inspect_scip_file(Path::new("../escape.scip")).is_err());
        Ok(())
    }
}
