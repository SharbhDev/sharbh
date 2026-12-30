//! Wave 1 Zed Editor parity tests for `srx-ui` (`FF-145`..`FF-150`, `FF-156`).

use srx_editor::{KeymapMode, ModalKey, TextBuffer};
use srx_kit::{DockPanelKind, DockSide, PaneSplitAxis, SurfaceError};
use srx_proto::ByteOffset;
use srx_ui::{EditorDocument, WorkspaceWorkbenchState};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn editor_document_typing_indent_folds_undo_redo_and_vim_mode() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("srx-ui-zed-{nanos}"));
    let _ = fs::create_dir_all(&tmp);
    let file = tmp.join("main.rs");
    let _ = fs::write(&file, "fn main() {\n    let x = 1;\n}\n");

    let mut doc = match EditorDocument::open_confined(&tmp, "main.rs") {
        Ok(d) => d,
        Err(e) => panic!("open_confined failed: {e}"),
    };
    assert_eq!(doc.breadcrumbs(), vec!["main.rs".to_owned()]);
    assert!(doc.folds.is_fold_start(0));
    assert_eq!(doc.toggle_fold_at_cursor(), Some(true));
    assert_eq!(doc.visible_lines_with_folds(0, 10).len(), 2);
    doc.unfold_all();
    assert_eq!(doc.visible_lines_with_folds(0, 10).len(), 4);

    // Kiosk TV stays strictly read-only.
    assert!(matches!(
        doc.insert_text_at_cursor("x", true),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(doc.undo(true), Err(SurfaceError::TvKioskReadOnly)));

    // Normal insert + undo/redo roundtrip.
    assert!(doc.insert_text_at_cursor("// hi\n", false).is_ok());
    assert!(doc.dirty);
    assert_eq!(doc.undo(false).ok(), Some(true));
    assert!(!doc.dirty);
    assert_eq!(doc.redo(false).ok(), Some(true));
    assert!(doc.dirty);

    // Vim modal execution inside EditorDocument.
    doc.set_keymap_mode(KeymapMode::Vim);
    assert!(doc.apply_modal_key(&ModalKey::plain("g"), false).is_ok());
    assert!(doc.apply_modal_key(&ModalKey::plain("g"), false).is_ok());
    assert!(doc.apply_modal_key(&ModalKey::plain("d"), false).is_ok());
    assert!(doc.apply_modal_key(&ModalKey::plain("d"), false).is_ok());
    let text = doc
        .buffer
        .slice_utf8(ByteOffset(0)..doc.buffer.len_bytes())
        .unwrap_or_default();
    assert!(text.starts_with("fn main()"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn workbench_splits_palette_outline_and_multibuffer_replace() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("srx-ui-ws-{nanos}"));
    let _ = fs::create_dir_all(&tmp);
    let _ = fs::write(tmp.join("a.rs"), "pub fn alpha() {}\nlet foo = 1;\n");
    let _ = fs::write(tmp.join("b.rs"), "let Foo = 2;\n");

    let mut ws = WorkspaceWorkbenchState::new(Some(tmp.clone()));
    assert!(ws.open_file("a.rs").is_ok());
    assert_eq!(ws.outline_symbols_active().len(), 1);
    assert!(ws.splits.split_pane(PaneSplitAxis::Horizontal).is_some());
    assert_eq!(ws.splits.root.pane_count(), 2);
    ws.splits
        .toggle_dock(DockSide::Bottom, Some(DockPanelKind::Diagnostics));
    assert!(ws.splits.bottom_dock.open);

    ws.workspace_search_query = "foo".to_owned();
    assert!(ws.search_workspace().is_ok());
    assert_eq!(ws.build_multibuffer_from_search(), 2);
    let report = ws.replace_all_in_project("bar", false).unwrap_or_default();
    assert_eq!(report.replacements, 2);
    assert_eq!(report.buffers_modified, 2);

    assert!(matches!(
        ws.replace_all_in_project("baz", true),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = fs::remove_dir_all(&tmp);
}

fn text_of(doc: &EditorDocument) -> String {
    doc.buffer
        .slice_utf8(ByteOffset(0)..doc.buffer.len_bytes())
        .unwrap_or_default()
}

fn active_text(ws: &WorkspaceWorkbenchState) -> String {
    ws.active_doc.as_ref().map(text_of).unwrap_or_default()
}

fn type_at_start(ws: &mut WorkspaceWorkbenchState, text: &str) {
    let Some(doc) = ws.active_doc.as_mut() else {
        panic!("expected an active document");
    };
    if let Err(err) = doc.insert_text_at_cursor(text, false) {
        panic!("insert_text_at_cursor: {err}");
    }
}

fn open(ws: &mut WorkspaceWorkbenchState, rel_path: &str) {
    if let Err(err) = ws.open_file(rel_path) {
        panic!("open {rel_path}: {err}");
    }
}

#[test]
fn open_file_keeps_unsaved_edits_of_an_open_document() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("srx-ui-unsaved-{nanos}"));
    let _ = fs::create_dir_all(&tmp);
    let _ = fs::write(tmp.join("a.rs"), "fn a() {}\n");
    let _ = fs::write(tmp.join("b.rs"), "fn b() {}\n");
    let _ = fs::write(tmp.join("n.md"), "# Note\n");
    let mut ws = WorkspaceWorkbenchState::new(Some(tmp.clone()));

    // Edit two files, and visit the other tabs between the edits.
    open(&mut ws, "a.rs");
    type_at_start(&mut ws, "// draft\n");
    open(&mut ws, "n.md");
    type_at_start(&mut ws, "draft ");
    open(&mut ws, "b.rs");
    assert_eq!(active_text(&ws), "fn b() {}\n");

    // Each edited file comes back with its edits, its undo history, and its dirty marker.
    open(&mut ws, "n.md");
    assert_eq!(active_text(&ws), "draft # Note\n");
    open(&mut ws, "a.rs");
    assert_eq!(active_text(&ws), "// draft\nfn a() {}\n");
    // A click on the tab that is already active must not discard edits.
    open(&mut ws, "a.rs");
    assert_eq!(active_text(&ws), "// draft\nfn a() {}\n");
    assert!(ws.active_doc.as_ref().is_some_and(|d| d.dirty));
    assert!(
        ws.splits
            .focused_pane()
            .and_then(|p| p.active())
            .is_some_and(|t| t.rel_path == "a.rs" && t.dirty)
    );

    // A save after the round trip writes the edits.
    assert_eq!(ws.save_all_documents(false).unwrap_or_default(), (2, 0));
    assert_eq!(
        fs::read_to_string(tmp.join("a.rs")).unwrap_or_default(),
        "// draft\nfn a() {}\n"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn open_file_reloads_clean_documents_and_never_overwrites_a_disk_change() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("srx-ui-reload-{nanos}"));
    let _ = fs::create_dir_all(&tmp);
    let _ = fs::write(tmp.join("a.rs"), "one\n");
    let _ = fs::write(tmp.join("b.rs"), "two\n");
    let mut ws = WorkspaceWorkbenchState::new(Some(tmp.clone()));

    // A document with no edits shows the current file on disk.
    open(&mut ws, "a.rs");
    open(&mut ws, "b.rs");
    let _ = fs::write(tmp.join("a.rs"), "one, changed on disk\n");
    open(&mut ws, "a.rs");
    assert_eq!(active_text(&ws), "one, changed on disk\n");

    // With edits on both sides, the edits stay in memory and the save reports the conflict.
    type_at_start(&mut ws, "draft ");
    open(&mut ws, "b.rs");
    let _ = fs::write(tmp.join("a.rs"), "one, changed again\n");
    open(&mut ws, "a.rs");
    assert_eq!(active_text(&ws), "draft one, changed on disk\n");
    let save = ws
        .active_doc
        .as_mut()
        .map(|d| d.save_confined(&tmp, false).is_err());
    assert_eq!(save, Some(true));
    assert_eq!(
        fs::read_to_string(tmp.join("a.rs")).unwrap_or_default(),
        "one, changed again\n"
    );

    // Revert is the explicit way to drop the edits. The next open then reads the disk again.
    if let Some(doc) = ws.active_doc.as_mut() {
        assert!(doc.revert(false).is_ok());
    }
    open(&mut ws, "a.rs");
    assert_eq!(active_text(&ws), "one, changed again\n");
    let _ = fs::remove_dir_all(&tmp);
}
