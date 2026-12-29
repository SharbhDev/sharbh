//! Verification suite for `srx-editor` (`VER-SURF-01..04`, `20`, `36`, `38`, `INV-SURF-03`, `15`).

use proptest::prelude::*;
use srx_editor::{
    AnnotationAnchorStatus, BoundedFallbackHighlighter, BufferError, CursorSelection,
    DefaultModalEngine, DiffOp, FenwickHeightIndex, GhostPredictionState, GlobPattern, GotoQuery,
    HashAnchoredAnnotation, HeightIndex, HelixSubMode, ImePreedit, KeymapMode, LineEnding,
    MirrorText, ModalEngine, PartialAcceptKind, RopeBuffer, SearchQuery, SyntaxFallback,
    TabArbitrationPolicy, TabDecision, TextBuffer, TextEdit, TokenQuality, TokenSpan, TokenStore,
    VimSubMode, accept_prediction_partial, arbitrate_tab, compute_buffer_diff,
    compute_line_blake3_prefix, compute_line_diff, reanchor_annotation, score_fuzzy, search_buffer,
};
use srx_proto::{
    BufferRev, ByteOffset, ByteSpan, CharOffset, Oid, RepoHashAlgo, TrustRank, Utf16UnitOffset,
};
use std::time::Duration;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn ver_surf_01_offset_round_trip_unicode_and_crlf(
        s in "([a-zA-Z0-9é中🚀\r\n]|👨‍👩‍👧‍👦){0,64}"
    ) {
        let buf = RopeBuffer::from_str(&s);
        let total_chars = buf.len_chars().0;
        let mut expected_bytes = 0u64;
        let mut expected_u16 = 0u64;

        for (i, ch) in s.chars().enumerate() {
            let c_off = CharOffset(i as u64);
            let b_off = ByteOffset(expected_bytes);
            let u_off = Utf16UnitOffset(expected_u16);

            prop_assert_eq!(buf.char_to_byte(c_off), Ok(b_off));
            prop_assert_eq!(buf.byte_to_char(b_off), Ok(c_off));
            prop_assert_eq!(buf.char_to_utf16(c_off), Ok(u_off));
            prop_assert_eq!(buf.utf16_to_char(u_off), Ok(c_off));

            expected_bytes += ch.len_utf8() as u64;
            expected_u16 += ch.len_utf16() as u64;
        }
        prop_assert_eq!(buf.len_chars(), CharOffset(total_chars));
        prop_assert_eq!(buf.len_bytes(), ByteOffset(expected_bytes));
        prop_assert_eq!(buf.len_utf16(), Utf16UnitOffset(expected_u16));
    }
}

#[test]
fn ver_surf_02_atomic_batch_rejects_stale_overlap_boundary_and_readonly() {
    let mut buf = RopeBuffer::from_str("hello 🚀 world");
    let orig = buf.slice_utf8(ByteOffset(0)..buf.len_bytes()).ok();
    assert_eq!(orig.as_deref(), Some("hello 🚀 world"));

    // Stale revision fails cleanly.
    assert_eq!(
        buf.apply_batch(
            BufferRev(99),
            &[TextEdit {
                range: ByteOffset(0)..ByteOffset(5),
                replacement: "hi".into(),
            }]
        ),
        Err(BufferError::RevisionMismatch {
            expected: BufferRev(99),
            actual: BufferRev(0),
        })
    );

    // Mid-UTF-8 emoji boundary fails cleanly.
    assert_eq!(
        buf.apply_batch(
            BufferRev(0),
            &[TextEdit {
                range: ByteOffset(7)..ByteOffset(8),
                replacement: "x".into(),
            }]
        ),
        Err(BufferError::InvalidBoundary(ByteOffset(7)))
    );

    // Overlapping edits fail atomically without mutating buffer.
    assert_eq!(
        buf.apply_batch(
            BufferRev(0),
            &[
                TextEdit {
                    range: ByteOffset(0)..ByteOffset(5),
                    replacement: "a".into(),
                },
                TextEdit {
                    range: ByteOffset(3)..ByteOffset(6),
                    replacement: "b".into(),
                },
            ]
        ),
        Err(BufferError::OverlappingEdits)
    );

    // Duplicate zero-width insert point fails cleanly.
    assert_eq!(
        buf.apply_batch(
            BufferRev(0),
            &[
                TextEdit {
                    range: ByteOffset(0)..ByteOffset(0),
                    replacement: "a".into(),
                },
                TextEdit {
                    range: ByteOffset(0)..ByteOffset(0),
                    replacement: "b".into(),
                },
            ]
        ),
        Err(BufferError::OverlappingEdits)
    );

    // Out-of-bounds fails cleanly.
    assert!(matches!(
        buf.validate_span(ByteSpan {
            start: ByteOffset(0),
            end: ByteOffset(999),
            rev: BufferRev(0),
        }),
        Err(BufferError::OutOfBounds { .. })
    ));

    // Buffer remained completely untouched across all rejected operations.
    assert_eq!(buf.rev(), BufferRev(0));
    assert_eq!(
        buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
            .ok()
            .as_deref(),
        Some("hello 🚀 world")
    );

    // Disjoint multi-cursor batch applies atomically in descending order.
    let next_rev = buf.apply_batch(
        BufferRev(0),
        &[
            TextEdit {
                range: ByteOffset(0)..ByteOffset(5),
                replacement: "hi".into(),
            },
            TextEdit {
                range: ByteOffset(11)..ByteOffset(16),
                replacement: "srx".into(),
            },
        ],
    );
    assert_eq!(next_rev, Ok(BufferRev(1)));
    assert_eq!(
        buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
            .ok()
            .as_deref(),
        Some("hi 🚀 srx")
    );

    // Read-only rejects edits and checkpoint restore.
    let cp = buf
        .checkpoint()
        .unwrap_or_else(|e| panic!("checkpoint: {e}"));
    buf.set_read_only(true);
    assert_eq!(
        buf.apply_batch(
            BufferRev(1),
            &[TextEdit {
                range: ByteOffset(0)..ByteOffset(2),
                replacement: "no".into(),
            }]
        ),
        Err(BufferError::ReadOnlyBuffer)
    );
    assert_eq!(
        buf.restore_checkpoint(&cp),
        Err(BufferError::ReadOnlyBuffer)
    );
}

#[test]
fn ver_surf_03_inv_surf_15_large_rope_and_bounded_fallback() {
    let chunk = "pub fn demo_line() -> u64 { 42 }\n";
    let repeats = 700_000usize; // ~23.1 MB (> 20 MB RSCode cutoff)
    let mut big = String::with_capacity(chunk.len() * repeats);
    for _ in 0..repeats {
        big.push_str(chunk);
    }
    let mut buf = RopeBuffer::from_str(&big);
    assert!(buf.len_bytes().0 > 20 * 1024 * 1024);
    assert_eq!(
        buf.apply_batch(
            BufferRev(0),
            &[TextEdit {
                range: ByteOffset(0)..ByteOffset(3),
                replacement: "fn ".into(),
            }]
        ),
        Ok(BufferRev(1))
    );
    assert_eq!(
        buf.slice_utf8(ByteOffset(0)..ByteOffset(12))
            .ok()
            .as_deref(),
        Some("fn  fn demo_")
    );

    let hi = BoundedFallbackHighlighter::default();
    let minified = "let x=1;".repeat(1_250); // 10,000 bytes > 4,096 cap
    assert!(hi.highlight_line(0, &minified, 4_096).is_empty());
    assert!(!hi.highlight_line(0, "pub fn ok() {}", 4_096).is_empty());
}

#[test]
fn ver_surf_04_20_36_38_modal_goto_tab_ime_and_zeta2() {
    assert_eq!(
        GotoQuery::parse("@TokenStore"),
        GotoQuery::Symbol("TokenStore".into())
    );
    assert_eq!(GotoQuery::parse(":42"), GotoQuery::Line(42));
    assert_eq!(
        GotoQuery::parse(">morph"),
        GotoQuery::Command("morph".into())
    );
    assert_eq!(
        GotoQuery::parse("src/lib.rs"),
        GotoQuery::File("src/lib.rs".into())
    );

    let mut modal = DefaultModalEngine::new();
    assert!(!modal.ime_suspended());
    assert_eq!(modal.leader_key(), "Ctrl+K");
    assert!(!modal.leader_hud("").is_empty());
    let labels = modal.jump_labels(20);
    assert_eq!(labels.len(), 20);
    assert!(labels.iter().all(|l| l.len() == 2));

    modal.set_mode(KeymapMode::Vim);
    assert_eq!(modal.leader_key(), "Space");
    assert!(modal.ime_suspended());
    modal.set_vim_sub_mode(VimSubMode::Insert);
    assert!(!modal.ime_suspended());

    modal.set_mode(KeymapMode::Helix);
    assert!(modal.ime_suspended());
    modal.set_helix_sub_mode(HelixSubMode::Insert);
    assert!(!modal.ime_suspended());

    // VER-SURF-20: Tab arbitration produces exactly one target.
    assert_eq!(
        arbitrate_tab(TabArbitrationPolicy::LspMenuFirst, true, true, false),
        TabDecision::AcceptLsp
    );
    assert_eq!(
        arbitrate_tab(TabArbitrationPolicy::PredictionFirst, true, true, false),
        TabDecision::AcceptPrediction
    );
    assert_eq!(
        arbitrate_tab(TabArbitrationPolicy::DedicatedKey, true, true, false),
        TabDecision::AcceptLsp
    );
    assert_eq!(
        arbitrate_tab(TabArbitrationPolicy::DedicatedKey, true, true, true),
        TabDecision::AcceptPrediction
    );

    // VER-SURF-36: CJK IME preedit never mutates BufferRev; ZWJ grapheme stepping.
    let mut buf = RopeBuffer::from_str("a👨‍👩‍👧‍👦b");
    buf.set_preedit(Some(ImePreedit {
        anchor: CharOffset(1),
        text: "漢".into(),
        cursor_range: Some((0, 1)),
    }));
    assert_eq!(buf.rev(), BufferRev(0));
    let sel = CursorSelection {
        anchor: CharOffset(1),
        head: CharOffset(1),
        preferred_col: Some(7),
    };
    let stepped = buf
        .step_cursor_grapheme(sel, true, false)
        .unwrap_or_else(|e| panic!("step fwd: {e}"));
    assert_eq!(stepped.head, CharOffset(buf.len_chars().0 - 1));
    assert_eq!(stepped.preferred_col, Some(7));
    let back = buf
        .step_cursor_grapheme(stepped, false, false)
        .unwrap_or_else(|e| panic!("step back: {e}"));
    assert_eq!(back.head, CharOffset(1));

    // VER-SURF-38: Zeta2 partial accept and stale revision cancellation.
    let pred = GhostPredictionState {
        target_line: 3,
        suggestion: "hello world\nsecond line".into(),
        buffer_rev: BufferRev(0),
    };
    assert!(accept_prediction_partial(&pred, BufferRev(1), PartialAcceptKind::Word).is_none());
    let (word, rest) = accept_prediction_partial(&pred, BufferRev(0), PartialAcceptKind::Word)
        .unwrap_or_else(|| panic!("word accept failed"));
    assert_eq!(word, "hello");
    let rest = rest.unwrap_or_else(|| panic!("expected remainder"));
    let (line, rest2) = accept_prediction_partial(&rest, BufferRev(0), PartialAcceptKind::Line)
        .unwrap_or_else(|| panic!("line accept failed"));
    assert_eq!(line, " world\n");
    let rest2 = rest2.unwrap_or_else(|| panic!("expected second line"));
    assert_eq!(rest2.target_line, 4);
    let (hunk, done) = accept_prediction_partial(&rest2, BufferRev(0), PartialAcceptKind::Hunk)
        .unwrap_or_else(|| panic!("hunk accept failed"));
    assert_eq!(hunk, "second line");
    assert!(done.is_none());
}

#[test]
fn fenwick_height_diff_reanchor_tokens_search_and_bom_hostsync() {
    // Fenwick height index.
    let mut hi = FenwickHeightIndex::new(10, 20);
    assert_eq!(hi.total_height_px(), 200);
    hi.set_block_height(2, 60);
    assert_eq!(hi.total_height_px(), 240);
    assert_eq!(hi.line_to_y(3), 100);
    assert_eq!(hi.y_to_line(50), 2);
    assert_eq!(hi.y_to_line(105), 3);

    // Line diff + moved block detection.
    let old = "a\nb\nc\nd\ne\n";
    let new = "a\nd\ne\nb\nc\n";
    let report = compute_line_diff(old, new);
    assert!(!report.hunks.is_empty());
    assert!(report.hunks[0].lines.iter().any(|l| l.op != DiffOp::Equal));
    assert!(!report.moved_blocks.is_empty());

    let b1 = RopeBuffer::from_str("line1\nline2\n");
    let b2 = RopeBuffer::from_str("line1\nline2_mod\n");
    let bd = compute_buffer_diff(&b1, &b2).unwrap_or_else(|e| panic!("buf diff: {e}"));
    assert_eq!(bd.added_lines, 1);
    assert_eq!(bd.deleted_lines, 1);

    // HashAnchoredAnnotation exact, relocated, and orphaned.
    let ann = HashAnchoredAnnotation {
        annotation_id: [1u8; 16],
        file_path: "src/main.rs".into(),
        base_oid: Oid::from_slice(RepoHashAlgo::Sha256, &[2u8; 32])
            .unwrap_or_else(|| panic!("valid sha256 oid")),
        line_start: 2,
        line_end: 3,
        line_blake3_prefix: compute_line_blake3_prefix("let a = 1;\nlet b = 2;"),
        trust_rank: TrustRank::OperatorSigned,
        body: "check overflow".into(),
    };
    assert_eq!(
        reanchor_annotation(&ann, "fn main() {\nlet a = 1;\nlet b = 2;\n}"),
        AnnotationAnchorStatus::Exact
    );
    assert_eq!(
        reanchor_annotation(&ann, "// header\n\nfn main() {\nlet a = 1;\nlet b = 2;\n}"),
        AnnotationAnchorStatus::Relocated {
            new_start: 4,
            new_end: 5
        }
    );
    assert_eq!(
        reanchor_annotation(&ann, "totally different"),
        AnnotationAnchorStatus::Orphaned
    );

    // TokenStore min_quality and incremental byte shifting.
    let mut store = TokenStore::new();
    store.apply_tokens(
        BufferRev(0),
        TokenQuality::TreeSitter,
        &[TokenSpan {
            range: ByteOffset(10)..ByteOffset(15),
            scope_id: 2,
            quality: TokenQuality::TreeSitter,
        }],
    );
    // Lower heuristic token cannot override TreeSitter token.
    store.apply_tokens(
        BufferRev(0),
        TokenQuality::Heuristic,
        &[TokenSpan {
            range: ByteOffset(10)..ByteOffset(15),
            scope_id: 99,
            quality: TokenQuality::Heuristic,
        }],
    );
    assert_eq!(store.tokens().len(), 1);
    assert_eq!(store.tokens()[0].scope_id, 2);
    store.apply_edit(
        BufferRev(1),
        &TextEdit {
            range: ByteOffset(0)..ByteOffset(2),
            replacement: "abcd".into(),
        },
    );
    assert_eq!(store.tokens()[0].range, ByteOffset(12)..ByteOffset(17));

    let mirror = MirrorText::from_buffer(&b1).unwrap_or_else(|e| panic!("mirror: {e}"));
    let processed = store.tokenize_with_budget(
        &mirror,
        &BoundedFallbackHighlighter::default(),
        0,
        4_096,
        Duration::from_millis(1),
    );
    assert!(processed >= 1);

    // Glob, fuzzy score, and two-pass literal search.
    assert!(GlobPattern::new("crates/**/src/*.rs").matches("crates/srx-editor/src/lib.rs"));
    assert!(!GlobPattern::new("!*.lock").matches("Cargo.lock"));
    let m1 = score_fuzzy("se", "src/srx_editor.rs").unwrap_or_else(|| panic!("fuzzy"));
    let m2 = score_fuzzy("se", "x/y/z/something_else.rs").unwrap_or_else(|| panic!("fuzzy"));
    assert!(m1.score > m2.score);
    let hits = search_buffer(&b1, &SearchQuery::literal("LINE2"))
        .unwrap_or_else(|e| panic!("search: {e}"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].line, 2);

    // UTF-8 BOM + CRLF preservation and HostSync edit-before-query flush.
    let raw = b"\xEF\xBB\xBFhello\r\nworld\r\n";
    let mut enc_buf = RopeBuffer::from_bytes(raw).unwrap_or_else(|e| panic!("utf8: {e}"));
    assert!(enc_buf.encoding().utf8_bom);
    assert_eq!(enc_buf.encoding().line_ending, LineEnding::Crlf);
    assert_eq!(enc_buf.to_bytes(), raw);
    assert!(!enc_buf.flush_host_sync());
    assert!(
        enc_buf
            .apply_batch(
                BufferRev(0),
                &[TextEdit {
                    range: ByteOffset(0)..ByteOffset(0),
                    replacement: "x".into(),
                }]
            )
            .is_ok()
    );
    assert!(enc_buf.host_sync().dirty_since_query);
    assert!(enc_buf.flush_host_sync());
    assert!(!enc_buf.host_sync().dirty_since_query);
}

#[test]
fn editor_hardening_glob_redos_checkpoint_digest_unicode_search_and_diff_bounds() {
    // Adversarial glob pattern completes quickly without exponential backtracking.
    let deep = "a/".repeat(40) + "end";
    let start = std::time::Instant::now();
    assert!(!GlobPattern::new("**/**/**/**/**/**/z").matches(&deep));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "glob match took too long: {:?}",
        start.elapsed()
    );
    assert!(GlobPattern::new("crates/**/src/*.rs").matches("crates/src/lib.rs"));
    assert!(GlobPattern::new("crates/**/src/*.rs").matches("crates/a/b/src/lib.rs"));
    assert!(!GlobPattern::new("[!a]").matches("/"));

    // Tampered checkpoint digest is rejected without mutating buffer.
    let mut buf = RopeBuffer::from_str("original");
    let mut cp = buf
        .checkpoint()
        .unwrap_or_else(|e| panic!("checkpoint: {e}"));
    cp.snapshot = "tampered".to_owned();
    assert_eq!(
        buf.restore_checkpoint(&cp),
        Err(BufferError::CorruptCheckpoint)
    );
    assert_eq!(
        buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
            .ok()
            .as_deref(),
        Some("original")
    );

    // Non-ASCII case-insensitive search emits valid UTF-8 byte ranges accepted by slice_utf8.
    let ubuf = RopeBuffer::from_str("prefix İ suffix K end");
    for needle in ["i", "İ", "k", "K"] {
        let hits = search_buffer(&ubuf, &SearchQuery::literal(needle))
            .unwrap_or_else(|e| panic!("search {needle}: {e}"));
        for hit in hits {
            assert!(
                ubuf.slice_utf8(hit.range).is_ok(),
                "invalid UTF-8 slice for needle {needle}"
            );
        }
    }

    // reanchor_annotation handles line_end = u32::MAX without overflow.
    let ann = HashAnchoredAnnotation {
        annotation_id: [3u8; 16],
        file_path: "src/lib.rs".into(),
        base_oid: Oid::from_slice(RepoHashAlgo::Sha256, &[4u8; 32])
            .unwrap_or_else(|| panic!("valid sha256 oid")),
        line_start: 1,
        line_end: u32::MAX,
        line_blake3_prefix: [0u8; 8],
        trust_rank: TrustRank::OperatorSigned,
        body: "overflow check".into(),
    };
    assert_eq!(
        reanchor_annotation(&ann, "line1\nline2"),
        AnnotationAnchorStatus::Orphaned
    );

    // Repeated lines complete quickly in compute_line_diff.
    let old_rep = "\n".repeat(500) + "a\n";
    let new_rep = "b\n".to_owned() + &"\n".repeat(500);
    let diff_start = std::time::Instant::now();
    let _rep = compute_line_diff(&old_rep, &new_rep);
    assert!(
        diff_start.elapsed() < Duration::from_secs(1),
        "compute_line_diff took too long: {:?}",
        diff_start.elapsed()
    );

    // TokenStore::apply_edit ignores inverted ranges without corrupting rev or spans.
    let mut store = TokenStore::new();
    store.apply_tokens(
        BufferRev(1),
        TokenQuality::TreeSitter,
        &[TokenSpan {
            range: ByteOffset(4)..ByteOffset(8),
            scope_id: 5,
            quality: TokenQuality::TreeSitter,
        }],
    );
    store.apply_edit(
        BufferRev(2),
        &TextEdit {
            range: ByteOffset(6)..ByteOffset(2),
            replacement: "bad".into(),
        },
    );
    assert_eq!(store.rev(), BufferRev(1));
    assert_eq!(store.tokens().len(), 1);
    assert_eq!(store.tokens()[0].range, ByteOffset(4)..ByteOffset(8));

    // TokenStore::tokenize_with_budget ignores out-of-bounds spans from fallback highlighters.
    struct BadHighlighter;
    impl SyntaxFallback for BadHighlighter {
        fn supports_extension(&self, _ext: &str) -> bool {
            true
        }
        fn highlight_line(
            &self,
            _line_idx: u64,
            _text: &str,
            _max_line_bytes: usize,
        ) -> Vec<(std::ops::Range<ByteOffset>, String)> {
            vec![(ByteOffset(0)..ByteOffset(999), "bogus".into())]
        }
    }
    let mirror = MirrorText {
        rev: BufferRev(5),
        text: "abc".into(),
    };
    let processed = store.tokenize_with_budget(
        &mirror,
        &BadHighlighter,
        0,
        4_096,
        Duration::from_millis(10),
    );
    assert_eq!(processed, 1);
    assert_eq!(store.rev(), BufferRev(5));
    assert_eq!(store.tokens().len(), 1);

    // Leader HUD matches sub-chords strictly on token boundaries.
    let modal = DefaultModalEngine::new();
    assert_eq!(modal.leader_hud("w").len(), 1);
    assert_eq!(
        modal.leader_hud("w").first().map(|e| e.chord.as_str()),
        Some("w m")
    );
    assert!(modal.leader_hud("wo").is_empty());
}

#[test]
fn buffer_coordinates_line_endings_bom_and_multi_cursor() {
    use srx_editor::{DEFAULT_MULTI_CURSOR_LIMIT, MultiCursorState};

    // Coordinate helpers stay LF-only even with standalone \r, \x0C, CJK, and emoji.
    let tricky = "a\x0Cb\r中\n🚀z\n";
    let buf = RopeBuffer::from_str(tricky);
    assert_eq!(buf.len_lines(), 3);
    assert_eq!(buf.line_byte_range(0), Some(ByteOffset(0)..ByteOffset(8)));
    assert_eq!(buf.line_byte_range(1), Some(ByteOffset(8)..ByteOffset(14)));
    assert_eq!(buf.line_byte_range(2), Some(ByteOffset(14)..ByteOffset(14)));
    assert_eq!(buf.line_byte_range(3), None);
    assert_eq!(buf.byte_to_line(ByteOffset(8)), Ok(1));
    assert_eq!(
        buf.byte_to_line_byte_col(ByteOffset(12)),
        Ok((1, ByteOffset(4)))
    );
    assert_eq!(
        buf.byte_to_line_byte_col(ByteOffset(9)),
        Err(BufferError::InvalidBoundary(ByteOffset(9)))
    );

    // Empty buffer line 0 returns 0..0.
    let empty = RopeBuffer::new();
    assert_eq!(empty.line_byte_range(0), Some(ByteOffset(0)..ByteOffset(0)));
    assert_eq!(empty.line_byte_range(1), None);

    // First-newline detection and chunk-boundary-safe CRLF/LF serialization.
    let mut lf_mixed = RopeBuffer::from_str("line1\nline2\r\n");
    assert_eq!(lf_mixed.encoding().line_ending, LineEnding::Lf);
    assert_eq!(lf_mixed.to_bytes(), b"line1\nline2\n");
    let standalone_cr = RopeBuffer::from_str("a\rb\nc\r");
    assert_eq!(standalone_cr.to_bytes(), b"a\rb\nc\r");

    // Chunk boundary split between \r and \n across a > 1 KiB CRLF document.
    let mut crlf_raw = Vec::from(b"\xEF\xBB\xBF".as_slice());
    for i in 0..300 {
        crlf_raw.extend_from_slice(format!("row-{i:03}\r\n").as_bytes());
    }
    let mut crlf_buf =
        RopeBuffer::from_bytes(&crlf_raw).unwrap_or_else(|e| panic!("crlf utf8: {e}"));
    assert_eq!(crlf_buf.encoding().line_ending, LineEnding::Crlf);
    assert!(crlf_buf.encoding().utf8_bom);
    // Insert bare LF and verify to_bytes normalizes it to CRLF without doubling existing CRLF.
    let _ = crlf_buf.apply_batch(
        BufferRev(0),
        &[TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "x\n".into(),
        }],
    );
    let saved = crlf_buf.to_bytes();
    assert!(saved.starts_with(b"\xEF\xBB\xBFx\r\nrow-000\r\n"));
    assert!(!saved.windows(3).any(|w| w == b"\r\r\n"));
    assert!(!saved.starts_with(b"\xEF\xBB\xBF\xEF\xBB\xBF"));
    // Mutating to insert a BOM does not emit a double BOM on save.
    let _ = lf_mixed.apply_batch(
        BufferRev(0),
        &[TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "\u{FEFF}".into(),
        }],
    );
    let lf_saved = lf_mixed.to_bytes();
    assert!(lf_saved.starts_with(b"\xEF\xBB\xBF"));
    assert!(!lf_saved.starts_with(b"\xEF\xBB\xBF\xEF\xBB\xBF"));

    // MultiCursorState::normalize preserves adjacent non-empty ranges, merges overlaps & duplicates,
    // preserves directionality, tracks primary, and enforces DEFAULT_MULTI_CURSOR_LIMIT.
    let mut mc = MultiCursorState {
        primary: 2,
        selections: vec![
            CursorSelection {
                anchor: CharOffset(3),
                head: CharOffset(6),
                preferred_col: Some(2),
            },
            CursorSelection {
                anchor: CharOffset(0),
                head: CharOffset(3),
                preferred_col: None,
            },
            CursorSelection {
                anchor: CharOffset(5),
                head: CharOffset(4),
                preferred_col: Some(1),
            },
            CursorSelection::caret(CharOffset(8)),
            CursorSelection::caret(CharOffset(8)),
        ],
    };
    mc.normalize();
    assert_eq!(mc.selections.len(), 3);
    assert_eq!(mc.primary, 1);
    assert_eq!(mc.selections[0].ordered(), (CharOffset(0), CharOffset(3)));
    assert_eq!(mc.selections[1].anchor, CharOffset(6));
    assert_eq!(mc.selections[1].head, CharOffset(3));
    assert_eq!(mc.selections[1].preferred_col, None);
    assert_eq!(mc.selections[2], CursorSelection::caret(CharOffset(8)));

    let many = (0..DEFAULT_MULTI_CURSOR_LIMIT + 50)
        .map(|i| CursorSelection::caret(CharOffset(i as u64)))
        .collect();
    let mut capped = MultiCursorState {
        primary: DEFAULT_MULTI_CURSOR_LIMIT + 10,
        selections: many,
    };
    capped.normalize();
    assert_eq!(capped.selections.len(), DEFAULT_MULTI_CURSOR_LIMIT);

    // Multi-cursor replace uses char deltas (emoji/CJK safe) and fails closed on OOB.
    let mut mb = RopeBuffer::from_str("aa bb cc");
    let cursors = MultiCursorState {
        primary: 0,
        selections: vec![
            CursorSelection {
                anchor: CharOffset(0),
                head: CharOffset(2),
                preferred_col: None,
            },
            CursorSelection {
                anchor: CharOffset(3),
                head: CharOffset(5),
                preferred_col: None,
            },
        ],
    };
    let (rev, next_mc) = mb
        .apply_multi_cursor_replace(&cursors, "🚀")
        .unwrap_or_else(|e| panic!("multi replace: {e}"));
    assert_eq!(rev, BufferRev(1));
    assert_eq!(
        mb.slice_utf8(ByteOffset(0)..mb.len_bytes()).ok().as_deref(),
        Some("🚀 🚀 cc")
    );
    assert_eq!(next_mc.selections[0], CursorSelection::caret(CharOffset(1)));
    assert_eq!(next_mc.selections[1], CursorSelection::caret(CharOffset(3)));

    let oob_cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(999)));
    assert!(matches!(
        mb.apply_multi_cursor_replace(&oob_cursors, "x"),
        Err(BufferError::OutOfBounds { .. })
    ));

    // Stepping colliding carets backward merges them cleanly.
    let stepped = mb
        .step_multi_cursor_grapheme(
            &MultiCursorState {
                primary: 0,
                selections: vec![
                    CursorSelection::caret(CharOffset(0)),
                    CursorSelection::caret(CharOffset(1)),
                ],
            },
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("step multi: {e}"));
    assert_eq!(stepped.selections.len(), 1);
    assert_eq!(stepped.selections[0], CursorSelection::caret(CharOffset(0)));
}

/// Applies `edits` at the current revision and returns the whole buffer text.
fn apply_and_read(buf: &mut RopeBuffer, edits: &[TextEdit]) -> String {
    let rev = buf.rev();
    if let Err(e) = buf.apply_batch(rev, edits) {
        panic!("apply: {e}");
    }
    buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
        .unwrap_or_else(|e| panic!("slice: {e}"))
        .to_string()
}

#[test]
fn backspace_and_delete_remove_whole_crlf_sequence() {
    use srx_editor::MultiCursorState;

    // Backspace at the start of `def` removes both `\r` and `\n`, not only `\n`.
    let mut crlf = RopeBuffer::from_str("abc\r\ndef");
    assert_eq!(crlf.encoding().line_ending, LineEnding::Crlf);
    let (edits, after) = MultiCursorState::new(CursorSelection::caret(CharOffset(5)))
        .build_backspace_edits(&crlf)
        .unwrap_or_else(|e| panic!("backspace: {e}"));
    assert_eq!(apply_and_read(&mut crlf, &edits), "abcdef");
    assert_eq!(after.selections[0], CursorSelection::caret(CharOffset(3)));
    assert!(!crlf.to_bytes().contains(&b'\r'));

    // Forward Delete at the end of `abc` removes both `\r` and `\n`, not only `\r`.
    let mut crlf = RopeBuffer::from_str("abc\r\ndef");
    let (edits, after) = MultiCursorState::new(CursorSelection::caret(CharOffset(3)))
        .build_delete_edits(&crlf)
        .unwrap_or_else(|e| panic!("delete: {e}"));
    assert_eq!(apply_and_read(&mut crlf, &edits), "abcdef");
    assert_eq!(after.selections[0], CursorSelection::caret(CharOffset(3)));
    assert!(!crlf.to_bytes().contains(&b'\r'));

    // Control: a plain scalar still deletes one char, and the buffer edges stay no-ops.
    let mut plain = RopeBuffer::from_str("ab");
    let (edits, after) = MultiCursorState::new(CursorSelection::caret(CharOffset(2)))
        .build_backspace_edits(&plain)
        .unwrap_or_else(|e| panic!("plain backspace: {e}"));
    assert_eq!(apply_and_read(&mut plain, &edits), "a");
    assert_eq!(after.selections[0], CursorSelection::caret(CharOffset(1)));
    let (edits, after) = MultiCursorState::new(CursorSelection::caret(CharOffset(0)))
        .build_backspace_edits(&plain)
        .unwrap_or_else(|e| panic!("edge backspace: {e}"));
    assert!(edits.is_empty());
    assert_eq!(after.selections[0], CursorSelection::caret(CharOffset(0)));
    let (edits, after) = MultiCursorState::new(CursorSelection::caret(CharOffset(1)))
        .build_delete_edits(&plain)
        .unwrap_or_else(|e| panic!("edge delete: {e}"));
    assert!(edits.is_empty());
    assert_eq!(after.selections[0], CursorSelection::caret(CharOffset(1)));

    // A caret deletes one UAX #29 cluster: a ZWJ family emoji or `e` + U+0301 goes as one unit.
    let mut zwj = RopeBuffer::from_str("a👨‍👩‍👧‍👦b");
    assert_eq!(zwj.len_chars(), CharOffset(9));
    let (edits, after) = MultiCursorState::new(CursorSelection::caret(CharOffset(8)))
        .build_backspace_edits(&zwj)
        .unwrap_or_else(|e| panic!("zwj backspace: {e}"));
    assert_eq!(apply_and_read(&mut zwj, &edits), "ab");
    assert_eq!(after.selections[0], CursorSelection::caret(CharOffset(1)));
    let mut combining = RopeBuffer::from_str("xe\u{301}y");
    let (edits, after) = MultiCursorState::new(CursorSelection::caret(CharOffset(1)))
        .build_delete_edits(&combining)
        .unwrap_or_else(|e| panic!("combining delete: {e}"));
    assert_eq!(apply_and_read(&mut combining, &edits), "xy");
    assert_eq!(after.selections[0], CursorSelection::caret(CharOffset(1)));
}

#[test]
fn multi_caret_delete_inside_one_cluster_merges_carets() {
    use srx_editor::MultiCursorState;

    // Each case: text, two carets, forward, expected text, expected caret set.
    type Case = (&'static str, u64, u64, bool, &'static str, &'static [u64]);
    let flags = "\u{1F1FA}\u{1F1F8}\u{1F1EB}\u{1F1F7}";
    let cases: [Case; 5] = [
        ("xe\u{301}y", 1, 2, true, "xy", &[1]),
        ("abc\r\ndef", 3, 4, true, "abcdef", &[3]),
        ("xe\u{301}y", 2, 3, false, "xy", &[1]),
        ("abc\r\ndef", 4, 5, false, "abcdef", &[3]),
        (flags, 0, 1, true, "\u{1F1EB}\u{1F1F7}", &[0]),
    ];
    for (text, first, second, forward, want_text, want_carets) in cases {
        let mut buf = RopeBuffer::from_str(text);
        let mut cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(first)));
        cursors.add_cursor(CursorSelection::caret(CharOffset(second)));
        assert_eq!(cursors.selections.len(), 2, "{text:?}: setup");
        let built = if forward {
            cursors.build_delete_edits(&buf)
        } else {
            cursors.build_backspace_edits(&buf)
        };
        let (edits, after) = built.unwrap_or_else(|e| panic!("{text:?}: build: {e}"));
        let got_text = apply_and_read(&mut buf, &edits);
        let got_carets: Vec<u64> = after.selections.iter().map(|s| s.head.0).collect();
        assert_eq!(
            (got_text.as_str(), got_carets.as_slice()),
            (want_text, want_carets),
            "{text:?} carets {first} and {second}, forward {forward}"
        );
        assert!(!buf.to_bytes().contains(&b'\r'));
    }
}

#[test]
fn word_diff_moved_block_dedup_and_streaming_reanchor() {
    use srx_editor::{compute_word_diff, compute_word_diff_bounded};

    let old_line = "let alpha = foo(1, 2); // old";
    let new_line = "let beta = foo(1, 3); // new";
    let segs = compute_word_diff(old_line, new_line);
    let recon_old: String = segs
        .iter()
        .filter(|s| s.op != DiffOp::Insert)
        .map(|s| s.text.as_str())
        .collect();
    let recon_new: String = segs
        .iter()
        .filter(|s| s.op != DiffOp::Delete)
        .map(|s| s.text.as_str())
        .collect();
    assert_eq!(recon_old, old_line);
    assert_eq!(recon_new, new_line);

    // Oversized line skips DP and still reconstructs losslessly.
    let long_a = format!("pre {} post", "a ".repeat(2_200));
    let long_b = format!("pre {} post", "b ".repeat(2_200));
    let bsegs = compute_word_diff_bounded(&long_a, &long_b, 4_096, 65_536);
    let brecon_a: String = bsegs
        .iter()
        .filter(|s| s.op != DiffOp::Insert)
        .map(|s| s.text.as_str())
        .collect();
    let brecon_b: String = bsegs
        .iter()
        .filter(|s| s.op != DiffOp::Delete)
        .map(|s| s.text.as_str())
        .collect();
    assert_eq!(brecon_a, long_a);
    assert_eq!(brecon_b, long_b);

    // Moved-block detection claims each deleted block at most once.
    let old_dup = "x\ny\nkeep1\nkeep2\nkeep3\n";
    let new_dup = "keep1\nkeep2\nkeep3\nx\ny\nsep\nx\ny\n";
    let rep = compute_line_diff(old_dup, new_dup);
    assert_eq!(
        rep.moved_blocks.len(),
        1,
        "deleted block claimed twice: {:?}",
        rep.moved_blocks
    );

    // Re-anchoring chooses the occurrence closest to the original anchor.
    let target = "alpha();\nbeta();";
    let ann = HashAnchoredAnnotation {
        annotation_id: [9u8; 16],
        file_path: "a.rs".into(),
        base_oid: Oid::from_slice(RepoHashAlgo::Sha256, &[7u8; 32])
            .unwrap_or_else(|| panic!("valid oid")),
        line_start: 8,
        line_end: 9,
        line_blake3_prefix: compute_line_blake3_prefix(target),
        trust_rank: TrustRank::OperatorSigned,
        body: "nearest".into(),
    };
    let doc = "alpha();\nbeta();\n1\n2\n3\n4\n5\n6\nalpha();\nbeta();\n";
    assert_eq!(
        reanchor_annotation(&ann, doc),
        AnnotationAnchorStatus::Relocated {
            new_start: 9,
            new_end: 10
        }
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn word_diff_lossless_round_trip(
        a in "[a-zA-Z0-9_ é🚀.,;]{0,48}",
        b in "[a-zA-Z0-9_ é🚀.,;]{0,48}"
    ) {
        let segs = srx_editor::compute_word_diff(&a, &b);
        let recon_a: String = segs
            .iter()
            .filter(|s| s.op != DiffOp::Insert)
            .map(|s| s.text.as_str())
            .collect();
        let recon_b: String = segs
            .iter()
            .filter(|s| s.op != DiffOp::Delete)
            .map(|s| s.text.as_str())
            .collect();
        prop_assert_eq!(recon_a, a);
        prop_assert_eq!(recon_b, b);
    }
}

#[test]
fn token_store_merge_range_batch_cursor_and_extractor() {
    use srx_editor::{SyntaxNodeSpan, TokenizeCursor, extract_syntax_tokens, scope_id_for_name};

    assert_eq!(scope_id_for_name("keyword.control"), 2);
    assert_eq!(scope_id_for_name("string"), 3);
    assert_eq!(scope_id_for_name("number"), 4);
    assert_eq!(scope_id_for_name("unknown_node"), 0);

    // No-hole guarantee: blocked incoming span must NOT drop lower-quality existing span.
    let mut store = TokenStore::new();
    store.apply_tokens(
        BufferRev(2),
        TokenQuality::Heuristic,
        &[
            TokenSpan {
                range: ByteOffset(0)..ByteOffset(6),
                scope_id: 1,
                quality: TokenQuality::Heuristic,
            },
            TokenSpan {
                range: ByteOffset(6)..ByteOffset(12),
                scope_id: 5,
                quality: TokenQuality::Semantic,
            },
        ],
    );
    // Stale revision rejected completely.
    store.apply_tokens(
        BufferRev(1),
        TokenQuality::Heuristic,
        &[TokenSpan {
            range: ByteOffset(0)..ByteOffset(20),
            scope_id: 9,
            quality: TokenQuality::Semantic,
        }],
    );
    assert_eq!(store.rev(), BufferRev(2));
    assert_eq!(store.tokens().len(), 2);

    // TreeSitter span [0..10) is blocked by Semantic [6..12), so Heuristic [0..6) stays intact.
    store.apply_tokens(
        BufferRev(3),
        TokenQuality::Heuristic,
        &[TokenSpan {
            range: ByteOffset(0)..ByteOffset(10),
            scope_id: 2,
            quality: TokenQuality::TreeSitter,
        }],
    );
    assert_eq!(store.tokens().len(), 2);
    assert_eq!(store.tokens()[0].range, ByteOffset(0)..ByteOffset(6));
    assert_eq!(store.tokens()[1].range, ByteOffset(6)..ByteOffset(12));

    // O(log T) tokens_in_range handles inverted, empty, and viewport queries cleanly.
    assert!(
        store
            .tokens_in_range(ByteOffset(8)..ByteOffset(4))
            .is_empty()
    );
    assert!(
        store
            .tokens_in_range(ByteOffset(4)..ByteOffset(4))
            .is_empty()
    );
    assert_eq!(store.tokens_in_range(ByteOffset(7)..ByteOffset(9)).len(), 1);

    // Atomic apply_batch rejects overlapping edits and shifts disjoint edits in one pass.
    assert_eq!(
        store.apply_batch(
            BufferRev(4),
            &[
                TextEdit {
                    range: ByteOffset(0)..ByteOffset(4),
                    replacement: "x".into(),
                },
                TextEdit {
                    range: ByteOffset(2)..ByteOffset(5),
                    replacement: "y".into(),
                },
            ],
        ),
        Err(BufferError::OverlappingEdits)
    );
    assert_eq!(store.rev(), BufferRev(3));

    store
        .apply_batch(
            BufferRev(4),
            &[TextEdit {
                range: ByteOffset(0)..ByteOffset(0),
                replacement: "ab".into(),
            }],
        )
        .unwrap_or_else(|e| panic!("apply_batch: {e}"));
    assert_eq!(store.tokens()[0].range, ByteOffset(2)..ByteOffset(8));
    assert_eq!(store.tokens()[1].range, ByteOffset(8)..ByteOffset(14));

    // Large 10,000-span merge finishes quickly on a fresh store.
    let mut perf_store = TokenStore::new();
    let many: Vec<TokenSpan> = (0..10_000u64)
        .map(|i| TokenSpan {
            range: ByteOffset(i * 4)..ByteOffset(i * 4 + 3),
            scope_id: 2,
            quality: TokenQuality::TreeSitter,
        })
        .collect();
    let started = std::time::Instant::now();
    perf_store.apply_tokens(BufferRev(5), TokenQuality::Heuristic, &many);
    assert_eq!(perf_store.tokens().len(), 10_000);
    assert!(started.elapsed() < Duration::from_secs(1));

    // Resumable TokenizeCursor handles EOF without trailing newline and resets on stale rev.
    let mut cstore = TokenStore::new();
    let mirror = MirrorText {
        rev: BufferRev(1),
        text: "let x = 42;\nlet s = \"hi\"".into(),
    };
    let hi = BoundedFallbackHighlighter::default();
    let cur1 = cstore.tokenize_slice(
        &mirror,
        &hi,
        TokenizeCursor::start(BufferRev(1)),
        4_096,
        1,
        4_096,
    );
    assert!(!cur1.done);
    assert_eq!(cur1.next_line, 1);
    let cur2 = cstore.tokenize_slice(&mirror, &hi, cur1, 4_096, 10, 4_096);
    assert!(cur2.done);
    assert!(cstore.tokens().iter().any(|t| t.scope_id == 2));
    assert!(cstore.tokens().iter().any(|t| t.scope_id == 3));
    assert!(cstore.tokens().iter().any(|t| t.scope_id == 4));
    let mirror2 = MirrorText {
        rev: BufferRev(2),
        text: "fn ok() {}".into(),
    };
    let cur3 = cstore.tokenize_slice(&mirror2, &hi, cur2, 4_096, 10, 4_096);
    assert!(cur3.done);
    assert_eq!(cur3.rev, BufferRev(2));

    // Pure-Rust syntax node extractor enforces range pruning, non-overlap, and caps.
    let extracted = extract_syntax_tokens(
        [
            SyntaxNodeSpan {
                range: ByteOffset(0)..ByteOffset(2),
                kind: "comment",
                is_leaf: true,
            },
            SyntaxNodeSpan {
                range: ByteOffset(4)..ByteOffset(10),
                kind: "string",
                is_leaf: false,
            },
            SyntaxNodeSpan {
                range: ByteOffset(5)..ByteOffset(8),
                kind: "identifier",
                is_leaf: true,
            },
            SyntaxNodeSpan {
                range: ByteOffset(20)..ByteOffset(25),
                kind: "keyword",
                is_leaf: true,
            },
        ],
        ByteOffset(3)..ByteOffset(15),
        10,
        100,
        |k| match scope_id_for_name(k) {
            0 => None,
            id => Some(id),
        },
    );
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].scope_id, 3);
}

#[cfg(all(feature = "native-ts", not(target_arch = "wasm32")))]
#[test]
fn native_ts_to_input_edit_matches_lf_only_points() {
    use srx_editor::tokens::native_ts::to_input_edit;

    let buf = RopeBuffer::from_str("a\x0Cb\r中\n🚀z\n");
    let ie = to_input_edit(
        &buf,
        &TextEdit {
            range: ByteOffset(8)..ByteOffset(12),
            replacement: "hi\n!".into(),
        },
    )
    .unwrap_or_else(|e| panic!("to_input_edit: {e}"));
    assert_eq!(ie.start_byte, 8);
    assert_eq!(ie.old_end_byte, 12);
    assert_eq!(ie.new_end_byte, 12);
    assert_eq!(ie.start_position.row, 1);
    assert_eq!(ie.start_position.column, 0);
    assert_eq!(ie.old_end_position.row, 1);
    assert_eq!(ie.old_end_position.column, 4);
    assert_eq!(ie.new_end_position.row, 2);
    assert_eq!(ie.new_end_position.column, 1);
}

#[test]
fn wave2_regressions_blocker_clearing_reanchor_word_ranges_and_trailing_nl() {
    // 1. TokenStore::apply_tokens clears cached_blocker after replacing a blocking span.
    let mut store = TokenStore::new();
    store.apply_tokens(
        BufferRev(1),
        TokenQuality::Heuristic,
        &[TokenSpan {
            range: ByteOffset(5)..ByteOffset(100),
            scope_id: 5,
            quality: TokenQuality::Semantic,
        }],
    );
    store.apply_tokens(
        BufferRev(2),
        TokenQuality::Heuristic,
        &[
            TokenSpan {
                range: ByteOffset(0)..ByteOffset(6),
                scope_id: 1,
                quality: TokenQuality::Heuristic,
            },
            TokenSpan {
                range: ByteOffset(6)..ByteOffset(10),
                scope_id: 2,
                quality: TokenQuality::Semantic,
            },
            TokenSpan {
                range: ByteOffset(10)..ByteOffset(20),
                scope_id: 3,
                quality: TokenQuality::Heuristic,
            },
        ],
    );
    assert_eq!(store.tokens().len(), 2);
    assert_eq!(store.tokens()[0].range, ByteOffset(6)..ByteOffset(10));
    assert_eq!(store.tokens()[1].range, ByteOffset(10)..ByteOffset(20));

    // 2. reanchor_annotation checks max_start when file shrinks past exact_start.
    let ann_shrunk = HashAnchoredAnnotation {
        annotation_id: [11u8; 16],
        file_path: "b.rs".into(),
        base_oid: Oid::from_slice(RepoHashAlgo::Sha256, &[8u8; 32])
            .unwrap_or_else(|| panic!("valid oid")),
        line_start: 4,
        line_end: 5,
        line_blake3_prefix: compute_line_blake3_prefix("three\nfour"),
        trust_rank: TrustRank::OperatorSigned,
        body: "shrunk".into(),
    };
    assert_eq!(
        reanchor_annotation(&ann_shrunk, "one\ntwo\nthree\nfour\n"),
        AnnotationAnchorStatus::Relocated {
            new_start: 3,
            new_end: 4
        }
    );

    // 3. Trailing newline does not create a phantom empty line in compute_line_diff.
    let d_nl = compute_line_diff("", "a\nb\n");
    assert_eq!(d_nl.added_lines, 2);

    // 4. WordDiffSegment ranges slice exact UTF-8 bytes on both normal and oversized lines.
    for (old_s, new_s, max_b) in [
        ("fn é_old(x) {}", "fn é_new(x) {}", 4_096usize),
        ("prefix 🚀 old suffix", "prefix 🚀 new suffix", 8usize),
    ] {
        let segs = srx_editor::compute_word_diff_bounded(old_s, new_s, max_b, 65_536);
        for seg in segs {
            if let Some(r) = seg.old_range {
                assert_eq!(&old_s[r.start.0 as usize..r.end.0 as usize], seg.text);
            }
            if let Some(r) = seg.new_range {
                assert_eq!(&new_s[r.start.0 as usize..r.end.0 as usize], seg.text);
            }
        }
    }

    // 5. MultiCursorState::normalize deduplicates before enforcing DEFAULT_MULTI_CURSOR_LIMIT.
    let mut dup_mc = srx_editor::MultiCursorState {
        primary: 0,
        selections: vec![CursorSelection::caret(CharOffset(1)); 1_100],
    };
    dup_mc.add_cursor(CursorSelection::caret(CharOffset(50)));
    assert_eq!(dup_mc.selections.len(), 2);
}
