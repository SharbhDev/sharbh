#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Cross-surface Vim and Helix modal conformance suite for `srx-ui` (`#1543`).

use srx_editor::{
    ByteOffset, CharOffset, KeymapMode, ModalEngine, ModalKey, ModalOutcome, TextBuffer,
};
use srx_kit::SurfaceError;
use srx_ui::EditorDocument;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("srx-ui-modal-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

fn doc_text(doc: &EditorDocument) -> String {
    doc.buffer
        .slice_utf8(ByteOffset(0)..doc.buffer.len_bytes())
        .unwrap_or_else(|e| panic!("slice: {e}"))
}

fn press_keys(doc: &mut EditorDocument, keys: &[ModalKey]) -> Vec<ModalOutcome> {
    keys.iter()
        .map(|k| {
            doc.apply_modal_key(k, false)
                .unwrap_or_else(|e| panic!("modal key {k:?} failed: {e}"))
        })
        .collect()
}

fn press_str(doc: &mut EditorDocument, seq: &str) -> Vec<ModalOutcome> {
    let keys: Vec<ModalKey> = seq
        .chars()
        .map(|c| ModalKey::plain(c.to_string()))
        .collect();
    press_keys(doc, &keys)
}

#[test]
fn desktop_vim_conformance_motions_operators_text_objects_registers_marks_macros_and_ex() {
    let tmp = temp_dir("vim");
    let _ = fs::write(tmp.join("sample.txt"), "hello \"world\"\nsecond line\n");
    let mut doc = EditorDocument::open_confined(&tmp, "sample.txt")
        .unwrap_or_else(|e| panic!("open_confined: {e}"));
    doc.set_keymap_mode(KeymapMode::Vim);
    assert_eq!(doc.modal.mode(), KeymapMode::Vim);

    // Motion `f"` + operator/text object `di"`.
    press_str(&mut doc, "f\"di\"");
    assert_eq!(doc_text(&doc), "hello \"\"\nsecond line\n");
    assert_eq!(
        doc.modal.register('"').map(|r| r.text.as_str()),
        Some("world")
    );

    // Named register `"ayiw`, mark `ma`, undo `u`, redo `Ctrl+r`.
    press_str(&mut doc, "0\"ayiw");
    assert_eq!(
        doc.modal.register('a').map(|r| r.text.as_str()),
        Some("hello")
    );
    press_str(&mut doc, "ma");
    assert!(doc.modal.mark('a').is_some());
    press_str(&mut doc, "u");
    assert_eq!(doc_text(&doc), "hello \"world\"\nsecond line\n");
    press_keys(&mut doc, &[ModalKey::ctrl("r")]);
    assert_eq!(doc_text(&doc), "hello \"\"\nsecond line\n");

    // Change inner word `ciw` + Escape, then paste named register `"aP` before line end `$`.
    press_str(&mut doc, "0ciwHI");
    press_keys(&mut doc, &[ModalKey::plain("Escape")]);
    assert_eq!(doc_text(&doc), "HI \"\"\nsecond line\n");
    press_str(&mut doc, "$\"aP");
    assert_eq!(doc_text(&doc), "HI \"\"hello\nsecond line\n");

    // Motions `gg`, `dw`, `j`, `0`, `d$`.
    press_str(&mut doc, "ggdw");
    assert_eq!(doc_text(&doc), "\"\"hello\nsecond line\n");
    press_str(&mut doc, "j0d$");
    assert_eq!(doc_text(&doc), "\"\"hello\n\n");

    // Ex substitute, macro `qa...q` / `@a`, and Ex `:w`.
    let _ = fs::write(tmp.join("macro.txt"), "alpha beta\ngamma delta\n");
    let mut macro_doc = EditorDocument::open_confined(&tmp, "macro.txt")
        .unwrap_or_else(|e| panic!("open_confined macro: {e}"));
    macro_doc.set_keymap_mode(KeymapMode::Vim);
    press_str(&mut macro_doc, ":%s/gamma/updated/g");
    press_keys(&mut macro_doc, &[ModalKey::plain("Enter")]);
    assert_eq!(doc_text(&macro_doc), "alpha beta\nupdated delta\n");

    press_str(&mut macro_doc, "ggqaxq@a");
    assert_eq!(doc_text(&macro_doc), "pha beta\nupdated delta\n");

    press_str(&mut macro_doc, ":w");
    let outs = press_keys(&mut macro_doc, &[ModalKey::plain("Enter")]);
    assert_eq!(outs[0].ex_command.as_deref(), Some("w"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn desktop_helix_conformance_selection_first_motions_operators_and_match_bracket() {
    let tmp = temp_dir("helix");
    let _ = fs::write(tmp.join("helix.rs"), "fn main() {\n    let x = 1;\n}\n");
    let mut doc = EditorDocument::open_confined(&tmp, "helix.rs")
        .unwrap_or_else(|e| panic!("open_confined: {e}"));
    doc.set_keymap_mode(KeymapMode::Helix);
    assert_eq!(doc.modal.mode(), KeymapMode::Helix);

    // Match bracket `mm` after moving to `{`.
    let open_brace = doc_text(&doc)
        .find('{')
        .unwrap_or_else(|| panic!("missing brace"));
    doc.cursors.selections[0].anchor = CharOffset(open_brace as u64);
    doc.cursors.selections[0].head = CharOffset(open_brace as u64);
    press_str(&mut doc, "mm");
    let head = doc.cursors.selections[0].head.0 as usize;
    assert_eq!(doc_text(&doc).chars().nth(head), Some('}'));

    // Line select `x` + delete `d` + undo `u`.
    press_str(&mut doc, "xd");
    assert_eq!(doc_text(&doc), "fn main() {\n    let x = 1;\n");
    press_str(&mut doc, "u");
    assert_eq!(doc_text(&doc), "fn main() {\n    let x = 1;\n}\n");

    // Selection-first `v`, `w`, yank `y`, then `v`, `w`, delete `d`, paste `p`.
    doc.cursors.selections[0].anchor = CharOffset(0);
    doc.cursors.selections[0].head = CharOffset(0);
    press_str(&mut doc, "vwyvwd");
    assert_eq!(doc_text(&doc), "main() {\n    let x = 1;\n}\n");
    press_str(&mut doc, "p");
    assert_eq!(doc_text(&doc), "fn main() {\n    let x = 1;\n}\n");

    // Insert mode typing + Escape.
    doc.cursors.selections[0].anchor = CharOffset(0);
    doc.cursors.selections[0].head = CharOffset(0);
    press_str(&mut doc, "i//");
    press_keys(&mut doc, &[ModalKey::plain("Escape")]);
    assert!(doc_text(&doc).starts_with("//"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn desktop_modal_blocks_kiosk_tv_read_only_and_shifts_bookmarks() {
    let tmp = temp_dir("kiosk");
    let _ = fs::write(tmp.join("lines.txt"), "one\ntwo\nthree\n");
    let mut doc = EditorDocument::open_confined(&tmp, "lines.txt")
        .unwrap_or_else(|e| panic!("open_confined: {e}"));
    doc.set_keymap_mode(KeymapMode::Vim);
    assert!(doc.toggle_bookmark_line(2));

    assert!(matches!(
        doc.apply_modal_key(&ModalKey::plain("x"), true),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert_eq!(doc_text(&doc), "one\ntwo\nthree\n");

    press_str(&mut doc, "dd");
    assert_eq!(doc_text(&doc), "two\nthree\n");
    assert_eq!(doc.bookmarked_lines(), vec![1]);

    let _ = fs::remove_dir_all(&tmp);
}
