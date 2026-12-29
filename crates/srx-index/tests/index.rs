use srx_index::OfflineEmbedder;
use srx_index::{
    CODE_GRAPH_MAX_INLINE_TOKENS, CodeGraphQueryKind, CodeGraphRequest, DEFAULT_LSP_BUDGET_BYTES,
    DefaultLspPool, GraphCompleteness, IndexError, LspPool, SearchIndex, SqliteSearchIndex,
    TranscriptImportRecord,
};
use srx_proto::{Oid, RepoHashAlgo, TrustRank};
use std::sync::Arc;

#[tokio::test]
async fn fts5_fallback_when_weights_missing() {
    let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
        .unwrap_or_else(|e| panic!("open: {e}"));
    idx.index_blob(
        "src/lib.rs",
        "zero-config fail-closed policy engine",
        TrustRank::RepoUnverified,
        10,
    )
    .await
    .unwrap_or_else(|e| panic!("index: {e}"));
    let (chunks, vecs) = idx.counts().unwrap_or_else(|e| panic!("counts: {e}"));
    assert_eq!(chunks, 1);
    assert_eq!(vecs, 0);

    let hits = idx
        .search_rrf("fail-closed policy", 5, 0.0)
        .await
        .unwrap_or_else(|e| panic!("search: {e}"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].file_id, "src/lib.rs");
}

#[tokio::test]
async fn hybrid_rrf_codemap_codegraph_transcript_and_schema_rebuild() {
    let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::deterministic_hash384()))
        .unwrap_or_else(|e| panic!("open: {e}"));
    idx.index_blob(
        "src/alpha.rs",
        "hybrid search reciprocal rank fusion engine",
        TrustRank::RepoUnverified,
        100,
    )
    .await
    .unwrap_or_else(|e| panic!("index alpha: {e}"));
    idx.index_blob(
        "src/beta.rs",
        "terminal pty multiplexer session handle",
        TrustRank::RepoUnverified,
        101,
    )
    .await
    .unwrap_or_else(|e| panic!("index beta: {e}"));

    let (chunks, vecs) = idx.counts().unwrap_or_else(|e| panic!("counts: {e}"));
    assert_eq!(chunks, 2);
    assert_eq!(vecs, 2);

    let hits = idx
        .search_rrf("reciprocal rank fusion", 5, 0.0)
        .await
        .unwrap_or_else(|e| panic!("search: {e}"));
    assert!(!hits.is_empty());
    assert_eq!(hits[0].file_id, "src/alpha.rs");
    // Combined FTS5 rank 1 + vector rank 1 scores 2 / 61.
    assert!(hits[0].rrf_score > 0.03);

    // Codemap PageRank + V-IDX-06 CodeGraph.
    let tree_oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [1u8; 32],
    };
    idx.set_graph_stamp(tree_oid, GraphCompleteness::Partial)
        .unwrap_or_else(|e| panic!("stamp: {e}"));
    idx.add_scip_edge("a::root", "b::mid", "calls", 1.0)
        .unwrap_or_else(|e| panic!("edge1: {e}"));
    idx.add_scip_edge("b::mid", "c::leaf", "calls", 1.0)
        .unwrap_or_else(|e| panic!("edge2: {e}"));

    let map = idx
        .build_codemap("a::root", 3)
        .await
        .unwrap_or_else(|e| panic!("codemap: {e}"));
    assert_eq!(map.len(), 3);

    // Unindexed symbol MUST report reachability_unknown = true (V-IDX-06).
    let unknown = idx
        .query_code_graph(&CodeGraphRequest {
            kind: CodeGraphQueryKind::GraphReachability,
            symbol: Some("a::root".to_owned()),
            target: Some("z::missing".to_owned()),
            max_depth: 4,
            expected_tree_oid: Some(tree_oid),
        })
        .await
        .unwrap_or_else(|e| panic!("cg unknown: {e}"));
    assert!(unknown.reachability_unknown);
    assert_eq!(unknown.completeness, GraphCompleteness::Partial);

    // Mismatched tree OID stamps Stale.
    let stale = idx
        .query_code_graph(&CodeGraphRequest {
            kind: CodeGraphQueryKind::GraphStatus,
            symbol: None,
            target: None,
            max_depth: 1,
            expected_tree_oid: Some(Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [9u8; 32],
            }),
        })
        .await
        .unwrap_or_else(|e| panic!("cg stale: {e}"));
    assert_eq!(stale.completeness, GraphCompleteness::Stale);

    // Large edge set enforces <= 1,500-token cap and sets cas_overflow.
    for i in 0..250 {
        idx.add_scip_edge(
            "hub::entry",
            &format!("hub::callee_{i:03}_symbol_long_name"),
            "calls",
            1.0,
        )
        .unwrap_or_else(|e| panic!("edge {i}: {e}"));
    }
    let overflow = idx
        .query_code_graph(&CodeGraphRequest {
            kind: CodeGraphQueryKind::GraphNeighbors,
            symbol: Some("hub::entry".to_owned()),
            target: None,
            max_depth: 1,
            expected_tree_oid: Some(tree_oid),
        })
        .await
        .unwrap_or_else(|e| panic!("cg overflow: {e}"));
    assert!(overflow.cas_overflow);
    assert!(overflow.inline_token_estimate <= CODE_GRAPH_MAX_INLINE_TOKENS);

    // Transcript import scrubs secrets (K-INV-12 / W-14).
    let secret_rec = TranscriptImportRecord {
        source_tool: "claude".to_owned(),
        session_key: "s1".to_owned(),
        turn_index: 0,
        body: "token=ghp_1234567890abcdef".to_owned(),
        imported_ns: 1,
    };
    assert!(matches!(
        idx.import_transcript(&secret_rec),
        Err(IndexError::SecretBlocked)
    ));
    let clean_rec = TranscriptImportRecord {
        source_tool: "claude".to_owned(),
        session_key: "s1".to_owned(),
        turn_index: 1,
        body: "resolved borrow checker lifetime issue".to_owned(),
        imported_ns: 2,
    };
    idx.import_transcript(&clean_rec)
        .unwrap_or_else(|e| panic!("import clean: {e}"));
    let found = idx
        .search_transcripts("lifetime", 5)
        .unwrap_or_else(|e| panic!("search tx: {e}"));
    assert_eq!(found.len(), 1);

    // Schema mismatch triggers rebuild detection.
    assert!(idx.verify_schema_stamp().await.unwrap_or(false));
    idx.set_schema_version_for_test(99)
        .unwrap_or_else(|e| panic!("bump ver: {e}"));
    assert!(!idx.verify_schema_stamp().await.unwrap_or(true));
    idx.rebuild_all()
        .await
        .unwrap_or_else(|e| panic!("rebuild: {e}"));
    assert!(idx.verify_schema_stamp().await.unwrap_or(false));
    let (after_chunks, after_vecs) = idx.counts().unwrap_or_else(|e| panic!("counts: {e}"));
    assert_eq!(after_chunks, 0);
    assert_eq!(after_vecs, 0);
}

#[tokio::test]
async fn lsp_pool_lru_evicts_to_budget() {
    let pool = DefaultLspPool::new(1024);
    assert_eq!(pool.budget_bytes(), DEFAULT_LSP_BUDGET_BYTES);
    pool.record_rss("rust-analyzer", "wt1", 300)
        .unwrap_or_else(|e| panic!("rss1: {e}"));
    pool.record_rss("tsserver", "wt2", 250)
        .unwrap_or_else(|e| panic!("rss2: {e}"));
    pool.touch("rust-analyzer", "wt1")
        .await
        .unwrap_or_else(|e| panic!("touch: {e}"));
    let evicted = pool
        .evict_lru_to_budget(350)
        .await
        .unwrap_or_else(|e| panic!("evict: {e}"));
    assert_eq!(evicted, 1);
    assert_eq!(pool.total_rss_bytes(), 300);
}

#[tokio::test]
async fn transcript_fts_triggers_bounds_codegraph_cap_and_lsp_hardening() {
    let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::deterministic_hash384()))
        .unwrap_or_else(|e| panic!("open: {e}"));

    // Secret in session_key blocked.
    let bad_session = TranscriptImportRecord {
        source_tool: "claude".to_owned(),
        session_key: "sk-proj-secret123456".to_owned(),
        turn_index: 0,
        body: "benign text".to_owned(),
        imported_ns: 1,
    };
    assert!(matches!(
        idx.import_transcript(&bad_session),
        Err(IndexError::SecretBlocked)
    ));

    // Transcript FTS5 consistency after INSERT OR REPLACE and rebuild_all().
    let t1 = TranscriptImportRecord {
        source_tool: "claude".to_owned(),
        session_key: "sess-1".to_owned(),
        turn_index: 0,
        body: "obsolete_alpha_marker".to_owned(),
        imported_ns: 1,
    };
    idx.import_transcript(&t1)
        .unwrap_or_else(|e| panic!("import t1: {e}"));
    assert_eq!(
        idx.search_transcripts("obsolete_alpha_marker", 5)
            .unwrap_or_else(|e| panic!("search old: {e}"))
            .len(),
        1
    );
    let t1_replaced = TranscriptImportRecord {
        source_tool: "claude".to_owned(),
        session_key: "sess-1".to_owned(),
        turn_index: 0,
        body: "replacement_beta_marker".to_owned(),
        imported_ns: 2,
    };
    idx.import_transcript(&t1_replaced)
        .unwrap_or_else(|e| panic!("replace t1: {e}"));
    assert!(
        idx.search_transcripts("obsolete_alpha_marker", 5)
            .unwrap_or_else(|e| panic!("search stale: {e}"))
            .is_empty()
    );
    assert_eq!(
        idx.search_transcripts("replacement_beta_marker", 5)
            .unwrap_or_else(|e| panic!("search new: {e}"))
            .len(),
        1
    );

    // search_rrf rejects NaN min_score and handles usize::MAX safely.
    assert!(idx.search_rrf("query", 5, f32::NAN).await.is_err());
    assert!(idx.search_rrf("query", usize::MAX, 0.0).await.is_ok());

    // add_scip_edge rejects empty symbols and NaN/negative weights.
    assert!(idx.add_scip_edge("", "b", "calls", 1.0).is_err());
    assert!(idx.add_scip_edge("a", "b", "calls", f32::NAN).is_err());
    assert!(idx.add_scip_edge("a", "b", "calls", -1.0).is_err());

    // CodeGraph missing symbol sets reachability_unknown and enforces real inline token cap.
    let no_sym = idx
        .query_code_graph(&CodeGraphRequest {
            kind: CodeGraphQueryKind::GraphNeighbors,
            symbol: None,
            target: None,
            max_depth: 1,
            expected_tree_oid: None,
        })
        .await
        .unwrap_or_else(|e| panic!("no_sym: {e}"));
    assert!(no_sym.reachability_unknown);

    let long_suffix = "x".repeat(120);
    for i in 0..80 {
        idx.add_scip_edge(
            "hub::long",
            &format!("callee::{i:03}_{long_suffix}"),
            "calls",
            1.0,
        )
        .unwrap_or_else(|e| panic!("add long edge {i}: {e}"));
    }
    let capped = idx
        .query_code_graph(&CodeGraphRequest {
            kind: CodeGraphQueryKind::GraphNeighbors,
            symbol: Some("hub::long".to_owned()),
            target: None,
            max_depth: 1,
            expected_tree_oid: None,
        })
        .await
        .unwrap_or_else(|e| panic!("capped: {e}"));
    assert!(capped.cas_overflow);
    let recomputed: usize = capped
        .edges
        .iter()
        .map(|(a, b, c)| (a.len() + b.len() + c.len()) / 4 + 4)
        .sum::<usize>()
        + capped
            .nodes
            .iter()
            .map(|n| n.symbol_id.len() / 4 + 8)
            .sum::<usize>();
    assert!(recomputed <= CODE_GRAPH_MAX_INLINE_TOKENS);
    assert_eq!(capped.inline_token_estimate, recomputed);

    // rebuild_all clears transcript_fts cleanly without corruption.
    idx.rebuild_all()
        .await
        .unwrap_or_else(|e| panic!("rebuild: {e}"));
    assert!(
        idx.search_transcripts("replacement_beta_marker", 5)
            .unwrap_or_else(|e| panic!("search after rebuild: {e}"))
            .is_empty()
    );
    assert!(idx.verify_schema_stamp().await.unwrap_or(false));

    // Symlink DB path rejected on Unix.
    #[cfg(unix)]
    {
        let dir = std::env::temp_dir().join(format!(
            "srx-index-sym-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let real_db = dir.join("real.db");
        std::fs::write(&real_db, b"").unwrap_or_else(|e| panic!("touch: {e}"));
        let link_db = dir.join("link.db");
        std::os::unix::fs::symlink(&real_db, &link_db).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(matches!(
            SqliteSearchIndex::open(&link_db, Arc::new(OfflineEmbedder::unavailable())),
            Err(IndexError::InvalidInput(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // DefaultLspPool avoids delimiter collision, rejects bad IDs, and saturates u64::MAX RSS.
    let pool = DefaultLspPool::default();
    assert!(pool.record_rss("", "wt", 10).is_err());
    assert!(pool.record_rss("rs", "bad\nwt", 10).is_err());
    pool.record_rss("a:b", "c", u64::MAX)
        .unwrap_or_else(|e| panic!("rss max1: {e}"));
    pool.record_rss("a", "b:c", 123)
        .unwrap_or_else(|e| panic!("rss max2: {e}"));
    assert_eq!(pool.entry_count(), 2);
    assert_eq!(pool.total_rss_bytes(), u64::MAX);

    // CLI smoke succeeds and rejects extra args.
    let ok = std::process::Command::new(env!("CARGO_BIN_EXE_srx-index"))
        .arg("smoke")
        .output()
        .unwrap_or_else(|e| panic!("run srx-index smoke: {e}"));
    assert!(ok.status.success());
    let bad = std::process::Command::new(env!("CARGO_BIN_EXE_srx-index"))
        .args(["smoke", "--extra"])
        .output()
        .unwrap_or_else(|e| panic!("run srx-index smoke --extra: {e}"));
    assert!(!bad.status.success());
}

#[tokio::test]
async fn v_swm_04_offline_code_graph_partial_completeness() {
    let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
        .unwrap_or_else(|e| panic!("open offline index: {e}"));
    let tree_oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [7u8; 32],
    };
    idx.set_graph_stamp(tree_oid, GraphCompleteness::Partial)
        .unwrap_or_else(|e| panic!("stamp partial: {e}"));
    let resp = idx
        .query_code_graph(&CodeGraphRequest {
            kind: CodeGraphQueryKind::GraphReachability,
            symbol: Some("entry::main".to_owned()),
            target: Some("unindexed::leaf".to_owned()),
            max_depth: 2,
            expected_tree_oid: Some(tree_oid),
        })
        .await
        .unwrap_or_else(|e| panic!("offline query_code_graph: {e}"));
    assert_eq!(resp.completeness, GraphCompleteness::Partial);
    assert!(resp.reachability_unknown);
}

#[test]
fn cli_map_indexes_offline_workspace_and_reports_symbol_line() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("srx-idx-map-{nanos}"));
    let ws = root.join("ws");
    let src = ws.join("crates/demo/src");
    std::fs::create_dir_all(&src).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    std::fs::write(
        src.join("lib.rs"),
        "//! Demo module\n\npub fn swarm_offline_sentinel() {}\n",
    )
    .unwrap_or_else(|e| panic!("write lib.rs: {e}"));
    let db = root.join("state/srx-index.db");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_srx-index"))
        .args([
            "map",
            "--workspace",
            &ws.to_string_lossy(),
            "--db",
            &db.to_string_lossy(),
            "--query",
            "swarm_offline_sentinel",
            "--max-depth",
            "5",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run srx-index map: {e}"));
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(db.is_file());
    let resp: srx_proto::MapRpcResponse =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("parse map json: {e}"));
    assert!(resp.offline_capable);
    assert_eq!(resp.completeness, "Partial");
    assert!(resp.total_scanned >= 1);
    assert!(
        resp.nodes
            .iter()
            .any(|n| { n.file_path == "crates/demo/src/lib.rs" && n.line == 3 })
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn cli_map_reruns_do_not_duplicate_or_leak_stale_chunks() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("srx-idx-map-rerun-{nanos}"));
    let ws = root.join("ws");
    let src = ws.join("src");
    std::fs::create_dir_all(&src).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    std::fs::write(
        src.join("a.rs"),
        "// old body with oldtok_zq marker\npub fn alpha() {}\n",
    )
    .unwrap_or_else(|e| panic!("write a.rs: {e}"));
    std::fs::write(
        src.join("b.rs"),
        "// stable body with stabletok_rb marker\npub fn beta() {}\n",
    )
    .unwrap_or_else(|e| panic!("write b.rs: {e}"));
    let db = root.join("state/srx-index.db");

    let run_map = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_srx-index"))
            .args([
                "map",
                "--workspace",
                &ws.to_string_lossy(),
                "--db",
                &db.to_string_lossy(),
                "--json",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run srx-index map: {e}"))
    };
    let first = run_map();
    assert!(
        first.status.success(),
        "first run stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Edit `src/a.rs` between runs: the new body drops `oldtok_zq` and gains one line.
    std::fs::write(
        src.join("a.rs"),
        "// new body with newtok_qv marker\n\npub fn alpha() {}\n",
    )
    .unwrap_or_else(|e| panic!("rewrite a.rs: {e}"));
    let second = run_map();
    assert!(
        second.status.success(),
        "second run stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    let idx = SqliteSearchIndex::open(&db, Arc::new(OfflineEmbedder::unavailable()))
        .unwrap_or_else(|e| panic!("open db: {e}"));
    let stale = idx
        .search_rrf("oldtok_zq", 5, 0.0)
        .await
        .unwrap_or_else(|e| panic!("search stale: {e}"));
    assert!(
        stale.is_empty(),
        "superseded body of src/a.rs still searchable after rerun: {stale:?}"
    );
    let (chunks, _vecs) = idx.counts().unwrap_or_else(|e| panic!("counts: {e}"));
    assert_eq!(
        chunks, 2,
        "two indexed files must hold exactly two active chunks after two runs"
    );
    let fresh = idx
        .search_rrf("newtok_qv", 5, 0.0)
        .await
        .unwrap_or_else(|e| panic!("search fresh: {e}"));
    assert_eq!(fresh.len(), 1, "fresh hits: {fresh:?}");
    assert_eq!(fresh[0].file_id, "src/a.rs");
    assert_eq!(fresh[0].line_start, 1);
    assert_eq!(fresh[0].line_end, 3);
    let stable = idx
        .search_rrf("stabletok_rb", 5, 0.0)
        .await
        .unwrap_or_else(|e| panic!("search stable: {e}"));
    assert_eq!(stable.len(), 1, "stable hits: {stable:?}");
    assert_eq!(stable[0].file_id, "src/b.rs");

    drop(idx);
    let _ = std::fs::remove_dir_all(&root);
}
