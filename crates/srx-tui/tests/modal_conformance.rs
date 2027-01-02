#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Cross-surface Vim and Helix modal conformance suite for `srx-tui` (`#1543`).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use srx_editor::{KeymapMode, ModalKey};
use srx_kernel::PathRedactionContext;
use srx_tui::{TuiApp, TuiEditorState, TuiPane, handle_key_event, render_app};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "srx-tui-modal-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn render_text(app: &TuiApp) -> String {
    let backend = TestBackend::new(120, 40);
    let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));
    terminal
        .draw(|f| render_app(f, app))
        .unwrap_or_else(|e| panic!("draw: {e}"));
    buffer_text(&terminal)
}

fn send_key(
    app: &mut TuiApp,
    key: KeyEvent,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
) {
    let _ = handle_key_event(app, key, ctx, workspace_root, None);
}

fn send_str(
    app: &mut TuiApp,
    seq: &str,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
) {
    for ch in seq.chars() {
        let mods = if ch.is_ascii_uppercase() {
            KeyModifiers::SHIFT
        } else {
            KeyModifiers::NONE
        };
        send_key(
            app,
            KeyEvent::new(KeyCode::Char(ch), mods),
            ctx,
            workspace_root,
        );
    }
}

#[test]
fn tui_vim_conformance_motions_operators_text_objects_registers_marks_macros_and_ex() {
    let ws = temp_dir("vim");
    let ctx = PathRedactionContext::default();
    let mut app = TuiApp::new();
    app.active_pane = TuiPane::Editor;
    app.editor = TuiEditorState::open_text("sample.txt", "hello \"world\"\nsecond line\n");
    let _ = app.handle_slash_command("/keymap vim", ctx.clone());
    assert_eq!(app.editor.keymap_mode(), KeymapMode::Vim);
    assert!(render_text(&app).contains("[Vim]"));

    // Motion `f"` + operator/text object `di"`.
    send_str(&mut app, "f\"di\"", &ctx, Some(&ws));
    assert_eq!(app.editor.text(), "hello \"\"\nsecond line\n");
    assert_eq!(
        app.editor.modal.register('"').map(|r| r.text.as_str()),
        Some("world")
    );

    // Named register `"ayiw`, jump end `$`, mark `ma`, undo `u`, redo `Ctrl+r`.
    send_str(&mut app, "0\"ayiw", &ctx, Some(&ws));
    assert_eq!(
        app.editor.modal.register('a').map(|r| r.text.as_str()),
        Some("hello")
    );
    send_str(&mut app, "ma", &ctx, Some(&ws));
    assert!(app.editor.modal.mark('a').is_some());
    send_str(&mut app, "u", &ctx, Some(&ws));
    assert_eq!(app.editor.text(), "hello \"world\"\nsecond line\n");
    send_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL),
        &ctx,
        Some(&ws),
    );
    assert_eq!(app.editor.text(), "hello \"\"\nsecond line\n");

    // Change inner word `ciw` + Escape, then paste named register `"aP` before line end `$`.
    send_str(&mut app, "0ciwHI", &ctx, Some(&ws));
    send_key(
        &mut app,
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        Some(&ws),
    );
    assert_eq!(app.editor.text(), "HI \"\"\nsecond line\n");
    send_str(&mut app, "$\"aP", &ctx, Some(&ws));
    assert_eq!(app.editor.text(), "HI \"\"hello\nsecond line\n");

    // Line motions `j`/`G`, `dw`, `d$`, and `b`/`e`/`gg`.
    send_str(&mut app, "ggdw", &ctx, Some(&ws));
    assert_eq!(app.editor.text(), "\"\"hello\nsecond line\n");
    send_str(&mut app, "j0d$", &ctx, Some(&ws));
    assert_eq!(app.editor.text(), "\"\"hello\n\n");

    // Restore clean content for Ex substitute + macro + `:w`.
    app.editor = TuiEditorState::open_text("sample.txt", "alpha beta\ngamma delta\n");
    app.editor.set_keymap_mode(KeymapMode::Vim);
    send_str(&mut app, ":%s/gamma/updated/g", &ctx, Some(&ws));
    send_key(
        &mut app,
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &ctx,
        Some(&ws),
    );
    assert_eq!(app.editor.text(), "alpha beta\nupdated delta\n");

    // Record macro `qa` deleting one char and replay `@a`.
    send_str(&mut app, "ggqaxq@a", &ctx, Some(&ws));
    assert_eq!(app.editor.text(), "pha beta\nupdated delta\n");

    // Ex `:w` writes file atomically to workspace.
    send_str(&mut app, ":w", &ctx, Some(&ws));
    send_key(
        &mut app,
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &ctx,
        Some(&ws),
    );
    let saved = fs::read_to_string(ws.join("sample.txt"))
        .unwrap_or_else(|e| panic!("read sample.txt: {e}"));
    assert_eq!(saved, "pha beta\nupdated delta\n");
    assert!(!app.editor.dirty);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn tui_helix_conformance_selection_first_motions_operators_and_match_bracket() {
    let ctx = PathRedactionContext::default();
    let mut app = TuiApp::new();
    app.active_pane = TuiPane::Editor;
    app.editor = TuiEditorState::open_text("helix.rs", "fn main() {\n    let x = 1;\n}\n");
    let _ = app.handle_slash_command("/keymap helix", ctx.clone());
    assert_eq!(app.editor.keymap_mode(), KeymapMode::Helix);
    assert!(render_text(&app).contains("[Helix]"));

    // Match bracket `mm` after moving to `{`, then verify cursor jumps to `}`.
    let open_brace = app
        .editor
        .text()
        .find('{')
        .unwrap_or_else(|| panic!("missing brace"));
    app.editor.session.cursors.selections[0].anchor = srx_editor::CharOffset(open_brace as u64);
    app.editor.session.cursors.selections[0].head = srx_editor::CharOffset(open_brace as u64);
    send_str(&mut app, "mm", &ctx, None);
    let head_after_mm = app.editor.session.cursors.selections[0].head.0 as usize;
    assert_eq!(app.editor.text().chars().nth(head_after_mm), Some('}'));

    // Line selection `x` + delete `d` + undo `u`.
    send_str(&mut app, "xd", &ctx, None);
    assert_eq!(app.editor.text(), "fn main() {\n    let x = 1;\n");
    send_str(&mut app, "u", &ctx, None);
    assert_eq!(app.editor.text(), "fn main() {\n    let x = 1;\n}\n");

    // Selection-first `w` + `y` then `v`, `w`, `d` and paste `p`.
    app.editor.session.cursors.selections[0].anchor = srx_editor::CharOffset(0);
    app.editor.session.cursors.selections[0].head = srx_editor::CharOffset(0);
    send_str(&mut app, "vwyvwd", &ctx, None);
    assert_eq!(app.editor.text(), "main() {\n    let x = 1;\n}\n");
    send_str(&mut app, "p", &ctx, None);
    assert_eq!(app.editor.text(), "fn main() {\n    let x = 1;\n}\n");

    // Insert mode typing + Escape.
    app.editor.session.cursors.selections[0].anchor = srx_editor::CharOffset(0);
    app.editor.session.cursors.selections[0].head = srx_editor::CharOffset(0);
    send_str(&mut app, "i//", &ctx, None);
    send_key(
        &mut app,
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
    );
    assert!(app.editor.text().starts_with("//"));
}

#[test]
fn tui_modal_keymap_switches_and_large_file_fails_closed() {
    let ctx = PathRedactionContext::default();
    let mut app = TuiApp::new();
    app.active_pane = TuiPane::Editor;
    let _ = app.handle_slash_command("/keymap sublime", ctx.clone());
    assert_eq!(app.editor.keymap_mode(), KeymapMode::Cua);
    assert!(render_text(&app).contains("[Sublime]"));

    let _ = app.handle_slash_command("/keymap vim", ctx.clone());
    assert_eq!(app.editor.keymap_mode(), KeymapMode::Vim);
    let query = app.handle_slash_command("/keymap", ctx.clone());
    assert!(format!("{query:?}").contains("keymap=vim"));

    let _ = app.handle_slash_command("/keymap cua", ctx.clone());
    assert_eq!(app.editor.keymap_mode(), KeymapMode::Cua);
    assert!(render_text(&app).contains("[CUA]"));

    let invalid = app.handle_slash_command("/keymap bogus", ctx.clone());
    assert!(format!("{invalid:?}").contains("/keymap [cua|sublime|vim|helix]"));

    // LargeFileMode rejects modal edits fail-closed.
    let huge = "a".repeat((srx_tui::TUI_MAX_EDITABLE_BYTES as usize) + 16);
    app.editor = TuiEditorState::open_text("big.log", &huge);
    app.editor.set_keymap_mode(KeymapMode::Vim);
    assert!(app.editor.apply_modal_key(&ModalKey::plain("x")).is_err());
}
