//! Interactive crossterm/Ratatui terminal event loop used by the unified `srx` binary.

use crate::app::{
    ApprovalDecisionOption, DiffReviewController, DiffScopeMode, LayoutMode, SlashCommandResult,
    SubmitAction, TuiApp,
};
use crate::daemon::DaemonBridge;
use crate::render::render_app;
use crate::report::ReportField;
use crate::theme::detect_runtime_theme_with_options;
use crate::workspace::{DEFAULT_TUI_VIEW_LINES, read_tui_file_window, search_tui_workspace};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use srx_kernel::PathRedactionContext;
use srx_kit::fonts::{default_sidecar_font_dirs, resolve_desktop_font_profile};
use srx_policy::LinearSecretMatcher;
use srx_proto::{ReportKind, ReportSymptomKind, SwarmEventSubscribeRequest};
use std::env;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Maximum UTF-8 bytes accepted in the interactive composer buffer (`4 KiB`).
pub const MAX_COMPOSER_BUF_BYTES: usize = 4_096;
const MAX_REPORT_TITLE_BYTES: usize = 256;
const MAX_REPORT_BODY_BYTES: usize = 8_192;
const MAX_SEARCH_DISPLAY_HITS: usize = 15;

/// Options passed from the unified `srx` binary into the interactive TUI loop.
#[derive(Debug, Clone)]
pub struct TuiRunOptions {
    pub mini: bool,
    pub theme: Option<String>,
    pub cvd_safe: Option<bool>,
    pub ascii_icons: bool,
    pub nerd_font: bool,
    pub font_profile: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub esc_timeout_ms: u64,
    pub enable_kkp: bool,
}

impl Default for TuiRunOptions {
    fn default() -> Self {
        Self {
            mini: false,
            theme: None,
            cvd_safe: None,
            ascii_icons: false,
            nerd_font: false,
            font_profile: None,
            state_dir: None,
            esc_timeout_ms: crate::editor::DEFAULT_ESC_TIMEOUT_MS,
            enable_kkp: true,
        }
    }
}

/// Returns the static Escape-sequence disambiguation duration (`0 ms` bypasses delay).
pub const fn resolve_esc_timeout(esc_timeout_ms: u64) -> Duration {
    Duration::from_millis(esc_timeout_ms)
}

/// Pushes or pops the Kitty Keyboard Protocol disambiguation flag on `writer` (best-effort).
pub fn apply_kkp_attach<W: io::Write>(writer: &mut W, enable: bool) -> bool {
    if enable {
        execute!(
            writer,
            crossterm::event::PushKeyboardEnhancementFlags(
                crossterm::event::KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES
            )
        )
        .is_ok()
    } else {
        execute!(writer, crossterm::event::PopKeyboardEnhancementFlags).is_ok()
    }
}

/// Control action returned by [`handle_key_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiLoopAction {
    Continue,
    Quit,
}

struct RawTerminalGuard;

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = apply_kkp_attach(&mut stdout, false);
        let _ = execute!(stdout, LeaveAlternateScreen, crossterm::cursor::Show);
    }
}

fn next_symptom(current: Option<ReportSymptomKind>) -> ReportSymptomKind {
    match current {
        Some(ReportSymptomKind::Crash) => ReportSymptomKind::WrongResult,
        Some(ReportSymptomKind::WrongResult) => ReportSymptomKind::Regression,
        Some(ReportSymptomKind::Regression) => ReportSymptomKind::DocOrSpecDefect,
        Some(ReportSymptomKind::DocOrSpecDefect) => ReportSymptomKind::SecurityPolicy,
        Some(ReportSymptomKind::SecurityPolicy) | None => ReportSymptomKind::Crash,
    }
}

fn format_request_id(bytes: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn handle_approval_modal_key(app: &mut TuiApp, key: KeyEvent, bridge: Option<&DaemonBridge>) {
    let Some(modal) = app.approval_modal.as_mut() else {
        return;
    };
    let len = ApprovalDecisionOption::ALL.len();
    match key.code {
        KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
            modal.esc_hint_visible = false;
            modal.dwell_hint_visible = false;
            modal.select_next();
        }
        KeyCode::Up | KeyCode::Char('k') => {
            modal.esc_hint_visible = false;
            modal.dwell_hint_visible = false;
            modal.selected_index = (modal.selected_index + len - 1) % len;
        }
        KeyCode::Enter => {
            let Ok(decision) = modal.confirm_with_dwell(modal.elapsed_ms()) else {
                return;
            };
            let scope = modal.card.scope_summary.clone();
            let approval_id = format_request_id(modal.card.request_id);
            let allow = matches!(
                decision,
                ApprovalDecisionOption::AllowOnce | ApprovalDecisionOption::AllowScopedSession
            );
            app.approval_modal = None;
            if let Some(b) = bridge {
                let req = srx_proto::ApprovalDecideReq {
                    approval_id,
                    allow,
                    actor: "srx-tui".to_owned(),
                    note: None,
                    payload_blake3: None,
                };
                match b.decide_approval(&req) {
                    Ok(_) => app.push_chat_line(&format!(
                        "[approval] {scope} -> {} (dispatched)",
                        decision.label()
                    )),
                    Err(err) => app.push_chat_line(&format!(
                        "[approval] {scope} -> {} (error: {err})",
                        decision.label()
                    )),
                }
            } else {
                app.push_chat_line(&format!("[approval] {scope} -> {}", decision.label()));
            }
        }
        KeyCode::Esc => {
            // `VER-SURF-27`: `Esc` never dismisses or denies a pending approval card.
            modal.handle_escape_blocked();
        }
        _ => {}
    }
}

fn handle_report_modal_key(app: &mut TuiApp, key: KeyEvent) {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => {
            app.close_report_composer();
            app.push_chat_line("[report] Closed.");
        }
        KeyCode::Tab => {
            if let Some(modal) = app.report_modal.as_mut() {
                modal.active_field = modal.active_field.next();
            }
        }
        KeyCode::Char('p') if ctrl => {
            let msg = if let Some(modal) = app.report_modal.as_mut() {
                match modal.prepare_preview(&LinearSecretMatcher::new()) {
                    Ok(sha) => format!(
                        "[report] Preview ready (sha256={}..., redactions={}+{}).",
                        &sha[..sha.len().min(12)],
                        modal.path_redaction_count,
                        modal.secret_redaction_count
                    ),
                    Err(e) => format!("[report] {e}"),
                }
            } else {
                return;
            };
            app.push_chat_line(&msg);
        }
        KeyCode::Backspace => {
            if let Some(modal) = app.report_modal.as_mut() {
                match modal.active_field {
                    ReportField::Title => {
                        let mut next = modal.title.clone();
                        next.pop();
                        modal.set_title(next);
                    }
                    ReportField::Body => {
                        let mut next = modal.body.clone();
                        next.pop();
                        modal.set_body(next);
                    }
                    ReportField::Kind | ReportField::Symptom => {}
                }
            }
        }
        KeyCode::Char(' ') | KeyCode::Enter => {
            let Some(modal) = app.report_modal.as_mut() else {
                return;
            };
            match modal.active_field {
                ReportField::Kind => {
                    if modal.kind == ReportKind::Bug {
                        modal.kind = ReportKind::Feature;
                        modal.set_symptom(None);
                    } else {
                        modal.kind = ReportKind::Bug;
                        modal.set_symptom(Some(ReportSymptomKind::WrongResult));
                    }
                }
                ReportField::Symptom => {
                    if modal.kind == ReportKind::Bug {
                        let next = next_symptom(modal.symptom_kind);
                        modal.set_symptom(Some(next));
                    }
                }
                ReportField::Title if key.code == KeyCode::Char(' ') => {
                    if modal.title.len() < MAX_REPORT_TITLE_BYTES {
                        let mut next = modal.title.clone();
                        next.push(' ');
                        modal.set_title(next);
                    }
                }
                ReportField::Body => {
                    let ch = if key.code == KeyCode::Enter {
                        '\n'
                    } else {
                        ' '
                    };
                    if modal.body.len() < MAX_REPORT_BODY_BYTES {
                        let mut next = modal.body.clone();
                        next.push(ch);
                        modal.set_body(next);
                    }
                }
                ReportField::Title => {}
            }
        }
        KeyCode::Char(c) if !ctrl && !c.is_control() && !crate::app::is_bidi_control(c) => {
            if let Some(modal) = app.report_modal.as_mut() {
                match modal.active_field {
                    ReportField::Title => {
                        if modal.title.len().saturating_add(c.len_utf8()) <= MAX_REPORT_TITLE_BYTES
                        {
                            let mut next = modal.title.clone();
                            next.push(c);
                            modal.set_title(next);
                        }
                    }
                    ReportField::Body => {
                        if modal.body.len().saturating_add(c.len_utf8()) <= MAX_REPORT_BODY_BYTES {
                            let mut next = modal.body.clone();
                            next.push(c);
                            modal.set_body(next);
                        }
                    }
                    ReportField::Kind | ReportField::Symptom => {}
                }
            }
        }
        _ => {}
    }
}

/// Processes one keyboard event with strict modal priority and fail-closed defaults.
pub fn handle_key_event(
    app: &mut TuiApp,
    key: KeyEvent,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
    bridge: Option<&DaemonBridge>,
) -> TuiLoopAction {
    if matches!(key.code, KeyCode::Char('a' | 'A'))
        && key.modifiers.contains(KeyModifiers::ALT)
        && let Some(modal) = app.approval_modal.as_mut()
    {
        let minimized = modal.toggle_minimize();
        if minimized {
            app.push_chat_line("[approval] Minimized to header beacon (Alt+A to reopen).");
        } else {
            app.push_chat_line("[approval] Restored approval drawer.");
        }
        return TuiLoopAction::Continue;
    }
    if app.has_open_approval() {
        handle_approval_modal_key(app, key, bridge);
        return TuiLoopAction::Continue;
    }
    if app.report_modal.is_some() {
        handle_report_modal_key(app, key);
        return TuiLoopAction::Continue;
    }
    if app.leader_hud.active {
        match key.code {
            KeyCode::Esc => app.cancel_leader(),
            KeyCode::Char(c) => {
                if let SlashCommandResult::DensityChanged(density) =
                    app.handle_leader_key(c, ctx.clone())
                    && let Some(cfg_path) = resolve_user_surface_config_path()
                {
                    let _ = write_user_surface_density(&cfg_path, density);
                }
            }
            _ => app.cancel_leader(),
        }
        return TuiLoopAction::Continue;
    }
    if app.picker.is_some() {
        return handle_picker_modal_key(app, key, ctx, workspace_root, bridge);
    }
    if app.overlay == crate::app::TuiOverlay::AskQuestion {
        match key.code {
            KeyCode::Esc => {
                app.dismiss_question();
                app.push_chat_line("[question] dismissed.");
                return TuiLoopAction::Continue;
            }
            KeyCode::Enter => {
                if let Some(ans) = app.answer_question(0) {
                    app.push_chat_line(&format!("[question] selected: {ans}"));
                }
                return TuiLoopAction::Continue;
            }
            KeyCode::Char(c) if ('1'..='9').contains(&c) => {
                let idx = (c as u8 - b'1') as usize;
                if let Some(ans) = app.answer_question(idx) {
                    app.push_chat_line(&format!("[question] selected: {ans}"));
                }
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if app.overlay == crate::app::TuiOverlay::AuxPane {
        let count = crate::antigravity::TUI_AUX_TABS.len();
        match key.code {
            KeyCode::Esc => {
                app.overlay = crate::app::TuiOverlay::None;
                return TuiLoopAction::Continue;
            }
            KeyCode::Tab | KeyCode::Right => {
                app.aux_tab_index = (app.aux_tab_index + 1) % count;
                return TuiLoopAction::Continue;
            }
            KeyCode::BackTab | KeyCode::Left => {
                app.aux_tab_index = (app.aux_tab_index + count - 1) % count;
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if app.overlay != crate::app::TuiOverlay::None && key.code == KeyCode::Esc {
        app.overlay = crate::app::TuiOverlay::None;
        return TuiLoopAction::Continue;
    }
    if app.overlay == crate::app::TuiOverlay::Settings
        && matches!(key.code, KeyCode::Left | KeyCode::Right)
    {
        let delta = if key.code == KeyCode::Left { -1 } else { 1 };
        let profile = app.step_morph_slider(delta);
        if let Some(cfg_path) = resolve_user_surface_config_path() {
            let _ = write_user_surface_profile(&cfg_path, profile);
        }
        return TuiLoopAction::Continue;
    }
    if app.outliner.active
        && app.composer.buffer.is_empty()
        && !app.leader_hud.active
        && app.overlay == crate::app::TuiOverlay::None
        && app.approval_modal.as_ref().is_none_or(|m| !m.is_open())
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.contains(KeyModifiers::ALT)
    {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                app.outliner.move_focus_down();
                return TuiLoopAction::Continue;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.outliner.move_focus_up();
                return TuiLoopAction::Continue;
            }
            KeyCode::Tab => {
                let _ = app.outliner.indent_current();
                return TuiLoopAction::Continue;
            }
            KeyCode::BackTab => {
                let _ = app.outliner.outdent_current();
                return TuiLoopAction::Continue;
            }
            KeyCode::Char(' ') => {
                let _ = app.outliner.toggle_task_current();
                return TuiLoopAction::Continue;
            }
            KeyCode::Enter => {
                app.outliner.toggle_collapse();
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('r') => {
                app.outliner.raw_mode = !app.outliner.raw_mode;
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('b') => {
                app.outliner.toggle_block_stack_modal();
                return TuiLoopAction::Continue;
            }
            KeyCode::Esc => {
                if app.outliner.block_stack_modal_open {
                    app.outliner.block_stack_modal_open = false;
                } else {
                    app.outliner.active = false;
                }
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if app.active_pane == crate::app::TuiPane::DagPlan
        && app.composer.buffer.is_empty()
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.contains(KeyModifiers::ALT)
        && let Some(review) = app.proposal_review.as_mut()
    {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                review.move_cursor(1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                review.move_cursor(-1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Char(' ') => {
                review.toggle_cursor();
                let (sel, total) = (review.selected_count(), review.total_count());
                app.push_chat_line(&format!("[plan] Selected {sel}/{total} steps."));
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('a') => {
                review.select_all();
                let total = review.total_count();
                app.push_chat_line(&format!("[plan] Selected all {total} steps."));
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('c') => {
                review.clear_all();
                let total = review.total_count();
                app.push_chat_line(&format!("[plan] Cleared all steps (0/{total})."));
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if app.active_pane == crate::app::TuiPane::DiffReview
        && app.composer.buffer.is_empty()
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.contains(KeyModifiers::ALT)
    {
        match key.code {
            KeyCode::Char('f') => {
                let expanded = app.diff_review.toggle_boilerplate_hunks();
                app.reset_diff_scroll();
                if expanded {
                    app.push_chat_line("[diff] Expanded boilerplate hunks.");
                } else {
                    app.push_chat_line("[diff] Folded boilerplate hunks.");
                }
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                let total = app.diff_total_rows();
                app.scroll_diff(1, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('k') | KeyCode::Up => {
                let total = app.diff_total_rows();
                app.scroll_diff(-1, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::PageDown => {
                let total = app.diff_total_rows();
                app.scroll_diff(12, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::PageUp => {
                let total = app.diff_total_rows();
                app.scroll_diff(-12, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('g') | KeyCode::Home => {
                app.reset_diff_scroll();
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('G') | KeyCode::End => {
                app.diff_scroll_offset = app.diff_total_rows().saturating_sub(1);
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }

    if app.active_pane == crate::app::TuiPane::Editor
        && app.composer.buffer.is_empty()
        && !app.leader_hud.active
    {
        match (key.code, key.modifiers) {
            // Isolate Tab (0x09) inside Editor pane so it inserts a literal tab instead of FF-139 cycling.
            (KeyCode::Tab, KeyModifiers::NONE) => {
                let _ = app.editor.insert_tab();
                return TuiLoopAction::Continue;
            }
            (KeyCode::BackTab, _) => {
                app.active_pane = app.active_pane.next();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Backspace, KeyModifiers::NONE) => {
                let _ = app.editor.backspace();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('z'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.undo();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('y'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.redo();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('u'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.soft_undo();
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(2), _) => {
                let line = app.editor.current_line();
                let _ = app.editor.toggle_bookmark(line);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('d'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.add_next_occurrence();
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(11), mods) if mods.contains(KeyModifiers::SHIFT) => {
                app.editor.distraction_free = !app.editor.distraction_free;
                app.zen_mode = app.editor.distraction_free;
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char(c), mods)
                if !mods.contains(KeyModifiers::CONTROL)
                    && !mods.contains(KeyModifiers::ALT)
                    && !c.is_control()
                    && !crate::app::is_bidi_control(c) =>
            {
                let _ = app.editor.insert_char(c);
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }

    match (key.code, key.modifiers) {
        (KeyCode::Char('q'), mods) if mods.contains(KeyModifiers::CONTROL) => {
            return TuiLoopAction::Quit;
        }
        (KeyCode::Char('k'), mods) if mods.contains(KeyModifiers::CONTROL) => {
            app.open_leader();
        }
        (KeyCode::Char('p'), mods) if mods.contains(KeyModifiers::CONTROL) => {
            app.picker = Some(crate::opencode::PickerModal::open(
                crate::opencode::PickerKind::CommandPalette,
                &app.sessions,
            ));
        }
        (KeyCode::Char('j'), mods)
            if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::ALT) =>
        {
            if app.composer.buffer.len() < MAX_COMPOSER_BUF_BYTES {
                app.composer.insert_typed_char('\n');
            }
        }
        (KeyCode::Enter, mods)
            if app.kkp_enabled
                && mods.contains(KeyModifiers::SHIFT)
                && !mods.contains(KeyModifiers::ALT) =>
        {
            if app.composer.buffer.len() < MAX_COMPOSER_BUF_BYTES {
                app.composer.insert_typed_char('\n');
            }
        }
        (KeyCode::Tab, KeyModifiers::NONE) => {
            let buf = app.composer.buffer.clone();
            if app.composer.slash_popup_open
                && !app.composer.vim_normal_mode
                && buf.starts_with('/')
                && !buf.chars().any(char::is_whitespace)
            {
                let hits = crate::antigravity::slash_completions(&buf);
                if let Some(first) = hits.first() {
                    app.composer.buffer = format!("{} ", first.command);
                    app.composer.slash_popup_open = false;
                    return TuiLoopAction::Continue;
                }
            } else if let Some(at_pos) = buf.rfind('@')
                && !buf[at_pos..].contains(' ')
            {
                let q = &buf[at_pos + 1..];
                let mentions = crate::antigravity::mention_completions(
                    q,
                    &[],
                    &app.sessions,
                    &["AGENTS.md".to_owned()],
                    &[],
                );
                if let Some(first) = mentions.first() {
                    app.composer.buffer = format!("{}{} ", &buf[..at_pos], first.insert_text);
                    return TuiLoopAction::Continue;
                }
            }
            app.active_pane = app.active_pane.next();
        }
        (KeyCode::BackTab, _) => app.composer.shift_tab(),
        (KeyCode::Enter, mods) if mods.contains(KeyModifiers::ALT) => {
            if let Some(SubmitAction::Steer(text)) = app.composer.submit_steer() {
                if text.starts_with('/') {
                    return dispatch_submitted_line(app, &text, ctx, workspace_root, bridge);
                }
                app.push_chat_line(&format!("[steer] {text}"));
            }
        }
        (KeyCode::Enter, _) => {
            if let Some(SubmitAction::Queue(text)) = app.composer.submit_queue() {
                return dispatch_submitted_line(app, &text, ctx, workspace_root, bridge);
            }
        }
        (KeyCode::Esc, _) => {
            if let Some(SubmitAction::CancelTurn) = app.composer.tap_escape() {
                app.push_chat_line("[turn] Cancel requested.");
            }
        }
        (KeyCode::Backspace, _) => {
            app.composer.backspace();
        }
        (KeyCode::Char('?'), mods)
            if app.composer.buffer.is_empty()
                && !mods.contains(KeyModifiers::CONTROL)
                && !mods.contains(KeyModifiers::ALT) =>
        {
            let _ = app.handle_slash_command("/help", ctx.clone());
        }
        (KeyCode::Char(c), mods)
            if !mods.contains(KeyModifiers::CONTROL)
                && !c.is_control()
                && !crate::app::is_bidi_control(c)
                && app.composer.buffer.len().saturating_add(c.len_utf8())
                    <= MAX_COMPOSER_BUF_BYTES =>
        {
            app.composer.insert_typed_char(c);
        }
        _ => {}
    }
    TuiLoopAction::Continue
}

/// Inserts pasted text into the composer without opening the `/` slash popup.
pub fn handle_paste_event(app: &mut TuiApp, raw: &str) {
    if app.has_open_approval() || app.report_modal.is_some() || app.picker.is_some() {
        return;
    }
    let clean = app.scrub_text(raw);
    app.composer
        .insert_pasted_text(&clean, MAX_COMPOSER_BUF_BYTES);
}

fn handle_picker_modal_key(
    app: &mut TuiApp,
    key: KeyEvent,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
    bridge: Option<&DaemonBridge>,
) -> TuiLoopAction {
    match key.code {
        KeyCode::Esc => {
            app.picker = None;
        }
        KeyCode::Down | KeyCode::Tab => {
            if let Some(p) = app.picker.as_mut() {
                p.select_next();
            }
        }
        KeyCode::Up | KeyCode::BackTab => {
            if let Some(p) = app.picker.as_mut() {
                p.select_prev();
            }
        }
        KeyCode::Backspace => {
            if let Some(p) = app.picker.as_mut() {
                p.query.pop();
                p.selected = 0;
            }
        }
        KeyCode::Enter => {
            let selection = app
                .picker
                .take()
                .and_then(|p| p.confirm().map(|id| (p.kind, id)));
            if let Some((kind, id)) = selection {
                match kind {
                    crate::opencode::PickerKind::CommandPalette => {
                        return dispatch_submitted_line(app, &id, ctx, workspace_root, bridge);
                    }
                    crate::opencode::PickerKind::ThemePicker => {
                        let cmd = format!("/theme {id}");
                        return dispatch_submitted_line(app, &cmd, ctx, workspace_root, bridge);
                    }
                    crate::opencode::PickerKind::ModelPicker => {
                        let cmd = format!("/model {id}");
                        return dispatch_submitted_line(app, &cmd, ctx, workspace_root, bridge);
                    }
                    crate::opencode::PickerKind::AgentPicker => {
                        app.active_mode = id;
                    }
                    _ => {}
                }
            }
        }
        KeyCode::Char(c)
            if !key.modifiers.contains(KeyModifiers::CONTROL)
                && !c.is_control()
                && !crate::app::is_bidi_control(c) =>
        {
            if let Some(p) = app.picker.as_mut() {
                p.query.push(c);
                p.selected = 0;
            }
        }
        _ => {}
    }
    TuiLoopAction::Continue
}

/// Dispatches a submitted composer line (plain prompt or slash command) into `app` and `bridge`.
fn resolve_active_chat_session<'a>(
    app: &TuiApp,
    rows: &'a [srx_proto::ChatSessionRecord],
) -> Option<&'a srx_proto::ChatSessionRecord> {
    if let Some(active) = app.active_chat_session_id.as_deref()
        && let Some(found) = rows.iter().find(|r| r.session_id == active)
    {
        return Some(found);
    }
    rows.first()
}

fn validate_blob_filter(raw: &str) -> Result<String, &'static str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err("invalid filter name");
    }
    Ok(clean.to_owned())
}

fn validate_blob_stop_id(raw: &str) -> Result<String, &'static str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err("invalid stop id");
    }
    Ok(clean.to_owned())
}

fn validate_blob_explain_target(raw: &str) -> Result<String, &'static str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 2048
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err("invalid explain target");
    }
    Ok(clean.to_owned())
}

/// Dispatches `/blobs [status [name] | stop <id> | explain <target>]` against `srxd`.
pub fn dispatch_blobs_command(app: &mut TuiApp, arg: &str, bridge: Option<&DaemonBridge>) {
    let Some(b) = bridge else {
        app.push_chat_line("[blobs] Standalone mode (no --state-dir configured).");
        return;
    };
    #[cfg(not(unix))]
    {
        let _ = (b, arg);
        app.push_chat_line("[blobs] Blob IPC is unavailable on this platform.");
    }
    #[cfg(unix)]
    {
        let trimmed = arg.trim();
        if trimmed.is_empty() {
            render_blob_status_into_app(app, b, None);
            return;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let sub = parts.next().unwrap_or("");
        let rest = parts.next().map(str::trim).unwrap_or("");
        match sub {
            "status" => {
                let filter = if rest.is_empty() {
                    None
                } else {
                    match validate_blob_filter(rest) {
                        Ok(clean) => Some(clean),
                        Err(msg) => {
                            app.push_chat_line(&format!("[blobs] {msg}"));
                            return;
                        }
                    }
                };
                render_blob_status_into_app(app, b, filter);
            }
            "stop" => match validate_blob_stop_id(rest) {
                Ok(id) => match b.blob_stop(id.clone()) {
                    Ok(_) => {
                        app.push_chat_line(&format!("[blobs] stopped {id}"));
                        if let Ok(view) = b.blob_status(None, app.airgap_view.egress_tier) {
                            app.set_blob_view(view);
                        }
                    }
                    Err(e) => app.push_chat_line(&format!("[blobs] {e}")),
                },
                Err(msg) => app.push_chat_line(&format!("[blobs] {msg}")),
            },
            "explain" => match validate_blob_explain_target(rest) {
                Ok(target) => match b.blob_explain(target) {
                    Ok(view) => {
                        app.push_chat_line(&format!(
                            "[blobs] explain {}: allowed={} tier={:?} stripped_hints={} reason={}",
                            view.target,
                            view.allowed,
                            view.egress_tier,
                            view.stripped_hints,
                            view.reason
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!("[blobs] {e}")),
                },
                Err(msg) => app.push_chat_line(&format!("[blobs] {msg}")),
            },
            _ => app.push_chat_line(
                "[blobs] usage: /blobs [status [name] | stop <id> | explain <target>]",
            ),
        }
    }
}

#[cfg(unix)]
fn render_blob_status_into_app(app: &mut TuiApp, bridge: &DaemonBridge, filter: Option<String>) {
    match bridge.blob_status(filter, app.airgap_view.egress_tier) {
        Ok(view) => {
            let suffix = if view.truncated { " (truncated)" } else { "" };
            app.push_chat_line(&format!(
                "[blobs] active={} downloading={} seeding={} tier={:?}{suffix}",
                view.active_count, view.transferring_count, view.seeding_count, view.egress_tier
            ));
            for row in view.entries.iter().take(8) {
                app.push_chat_line(&format!(
                    "[blobs] {} ({:?}/{:?}) {}% peers={} root={}",
                    row.name,
                    row.mode,
                    row.state,
                    row.progress_bps / 100,
                    row.peers,
                    row.root_short
                ));
            }
            app.set_blob_view(view);
        }
        Err(e) => app.push_chat_line(&format!("[blobs] {e}")),
    }
}

pub fn dispatch_submitted_line(
    app: &mut TuiApp,
    text: &str,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
    bridge: Option<&DaemonBridge>,
) -> TuiLoopAction {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return TuiLoopAction::Continue;
    }
    if !trimmed.starts_with('/') {
        app.push_chat_line(&format!("> {trimmed}"));
        if let Some(b) = bridge {
            match b.send_chat_prompt(trimmed, srx_proto::InboxDeliveryMode::Steer, false) {
                Ok(resp) => app.push_chat_line(&resp.assistant_text),
                Err(err) => app.push_chat_line(&format!("[chat error] {err}")),
            }
        }
        return TuiLoopAction::Continue;
    }
    let (cmd, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((c, r)) => (c, r.trim()),
        None => (trimmed, ""),
    };

    match cmd {
        "/editor" => {
            app.outliner.active = false;
            app.active_pane = crate::app::TuiPane::Editor;
            if rest == "split" {
                app.editor.split_enabled = !app.editor.split_enabled;
                app.push_chat_line(&format!("[editor] split={}", app.editor.split_enabled));
            } else {
                app.push_chat_line(&format!("[editor] active={}", app.editor.rel_path));
            }
            return TuiLoopAction::Continue;
        }
        "/journal" | "/outliner" => {
            app.outliner.active = !app.outliner.active;
            if app.outliner.active {
                app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                app.outliner.ensure_default_document();
                app.push_chat_line(&format!(
                    "[outliner] active={}",
                    app.outliner.active_rel_path
                ));
            } else {
                app.push_chat_line("[outliner] closed");
            }
            return TuiLoopAction::Continue;
        }
        "/srs" => {
            app.outliner.active = true;
            app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Srs;
            app.push_chat_line(&format!(
                "[srs] due_total={} shown={}",
                app.outliner.srs_due_total,
                app.outliner.srs_cards.len()
            ));
            return TuiLoopAction::Continue;
        }
        "/graph" => {
            app.outliner.active = true;
            app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Graph;
            let (nodes, edges) = app
                .outliner
                .graph_layout
                .as_ref()
                .map_or((0, 0), |l| (l.nodes.len(), l.edges.len()));
            app.push_chat_line(&format!("[graph] nodes={nodes} edges={edges}"));
            return TuiLoopAction::Continue;
        }
        "/import-sublime" => {
            if rest.is_empty() {
                app.push_chat_line("[sublime] usage: /import-sublime <jsonc-keymap>");
            } else {
                match app.editor.import_sublime_keymap(rest) {
                    Ok(rep) => app.push_chat_line(&format!(
                        "[sublime] imported={} skipped={} blocked={}",
                        rep.imported_count,
                        rep.skipped_commands.len(),
                        rep.blocked_safety_chords.len()
                    )),
                    Err(e) => app.push_chat_line(&format!("[sublime] {e}")),
                }
            }
            return TuiLoopAction::Continue;
        }
        "/agents" => {
            app.overlay = crate::app::TuiOverlay::Agents;
            #[cfg(unix)]
            if let Some(b) = bridge {
                if let Some(spawn_rest) = rest.strip_prefix("spawn ") {
                    let mut parts = spawn_rest.splitn(3, ' ');
                    let (Some(ty), Some(role), Some(prompt)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        app.push_chat_line("[agents] usage: /agents spawn <type> <role> <prompt>");
                        return TuiLoopAction::Continue;
                    };
                    match b.subagent_spawn(&srx_proto::SubagentSpawnReq {
                        type_name: ty.to_owned(),
                        role: role.to_owned(),
                        prompt: prompt.to_owned(),
                        workspace_mode: None,
                    }) {
                        Ok(sa) => {
                            app.push_chat_line(&format!(
                                "[agents] spawned {} ({})",
                                sa.conversation_id, sa.role
                            ));
                        }
                        Err(e) => app.push_chat_line(&format!("[agents] {e}")),
                    }
                } else if let Some(msg_rest) = rest.strip_prefix("message ") {
                    let mut parts = msg_rest.splitn(2, ' ');
                    let (Some(cid), Some(msg)) = (parts.next(), parts.next()) else {
                        app.push_chat_line("[agents] usage: /agents message <id> <text>");
                        return TuiLoopAction::Continue;
                    };
                    match b.subagent_message(&srx_proto::SubagentMessageReq {
                        conversation_id: cid.trim().to_owned(),
                        message: msg.trim().to_owned(),
                    }) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[agents] delivered to {} (inbox={})",
                            r.conversation_id, r.inbox_len
                        )),
                        Err(e) => app.push_chat_line(&format!("[agents] {e}")),
                    }
                } else if let Some(target) = rest.strip_prefix("kill ") {
                    let kill_all = target.trim() == "all";
                    match b.subagent_kill(&srx_proto::SubagentKillReq {
                        conversation_id: if kill_all {
                            None
                        } else {
                            Some(target.trim().to_owned())
                        },
                        kill_all,
                    }) {
                        Ok(r) => app.push_chat_line(&format!("[agents] killed {}", r.killed_count)),
                        Err(e) => app.push_chat_line(&format!("[agents] {e}")),
                    }
                }
                if let Ok(rows) = b.subagent_list() {
                    app.subagents = rows;
                }
            }
            return TuiLoopAction::Continue;
        }
        "/models" => {
            app.push_chat_line("[models] 42 offline providers ready (`srx models` for full list).");
            return TuiLoopAction::Continue;
        }
        "/settings" if rest.trim().is_empty() => {
            let modal = crate::opencode::PickerModal::open(
                crate::opencode::PickerKind::SettingsPicker,
                &[],
            );
            app.push_chat_line(&format!(
                "[settings] {} categories (compaction=20%, secrets=os-keyring):",
                modal.items.len()
            ));
            for item in modal.items {
                app.push_chat_line(&format!("  {} — {}", item.label, item.detail));
            }
            return TuiLoopAction::Continue;
        }
        "/keybinds" => {
            app.push_chat_line(
                "[keybinds] Ctrl+K leader | Ctrl+P palette | Tab pane | Alt+A approval",
            );
            for (cmd_name, desc) in crate::opencode::TUI_SLASH_HELP_ROWS {
                app.push_chat_line(&format!("  {cmd_name} — {desc}"));
            }
            return TuiLoopAction::Continue;
        }
        "/delivery" => {
            let mode = rest.trim().to_ascii_lowercase();
            let chosen = if mode == "queue" { "queue" } else { "steer" };
            #[cfg(unix)]
            if let Some(b) = bridge {
                match b.settings_update(&srx_proto::AntigravitySettingsUpdateReq {
                    default_prompt_delivery: Some(chosen.to_owned()),
                    ..srx_proto::AntigravitySettingsUpdateReq::default()
                }) {
                    Ok(s) => app.push_chat_line(&format!(
                        "[delivery] Inbox delivery mode persisted as {}.",
                        s.default_prompt_delivery
                    )),
                    Err(e) => app.push_chat_line(&format!("[delivery] {e}")),
                }
                return TuiLoopAction::Continue;
            }
            app.push_chat_line(&format!("[delivery] Inbox delivery mode set to {chosen}."));
            return TuiLoopAction::Continue;
        }
        "/effort" => {
            let lvl = rest.trim().to_ascii_lowercase();
            let (chosen, wire_lvl) = match lvl.as_str() {
                "low" => ("low", "low"),
                "high" => ("high", "high"),
                "max" | "xhigh" => ("max", "xhigh"),
                _ => ("medium", "medium"),
            };
            #[cfg(not(unix))]
            let _ = wire_lvl;
            #[cfg(unix)]
            if let Some(b) = bridge {
                match b.settings_update(&srx_proto::AntigravitySettingsUpdateReq {
                    thinking_level: Some(wire_lvl.to_owned()),
                    ..srx_proto::AntigravitySettingsUpdateReq::default()
                }) {
                    Ok(s) => app.push_chat_line(&format!(
                        "[effort] Reasoning effort persisted as {chosen} (thinking={}).",
                        s.thinking_level
                    )),
                    Err(e) => app.push_chat_line(&format!("[effort] {e}")),
                }
                return TuiLoopAction::Continue;
            }
            app.push_chat_line(&format!("[effort] Reasoning effort set to {chosen}."));
            return TuiLoopAction::Continue;
        }
        "/stage-revert" | "/clear-revert" | "/commit-revert" => {
            let Some(b) = bridge else {
                app.push_chat_line(&format!(
                    "[{}] Offline: connect with `--state-dir <path>`.",
                    cmd.trim_start_matches('/')
                ));
                return TuiLoopAction::Continue;
            };
            let phase = match cmd {
                "/stage-revert" => srx_proto::RevertPhaseDto::Stage,
                "/clear-revert" => srx_proto::RevertPhaseDto::Clear,
                _ => srx_proto::RevertPhaseDto::Commit,
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line(&format!(
                            "[{}] No active durable session.",
                            cmd.trim_start_matches('/')
                        ));
                        return TuiLoopAction::Continue;
                    };
                    match b.revert_chat(&first.session_id, phase) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[{}] {} ({}) turns={}",
                            cmd.trim_start_matches('/'),
                            r.status,
                            first.session_id,
                            r.affected_turns
                        )),
                        Err(e) => {
                            app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/')))
                        }
                    }
                }
                Err(e) => app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/'))),
            }
            return TuiLoopAction::Continue;
        }
        "/diff-comments" => {
            let Some(b) = bridge else {
                app.push_chat_line("[diff-comments] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            match parts.next() {
                Some("resolve") => {
                    let Some(aid) = parts.next() else {
                        app.push_chat_line("[diff-comments] Usage: /diff-comments resolve <id>");
                        return TuiLoopAction::Continue;
                    };
                    match b.resolve_diff_comment(aid, true) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[diff-comments] resolved {} (updated={})",
                            app.scrub_text(&r.annotation_id),
                            r.updated
                        )),
                        Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                    }
                }
                Some("reopen") => {
                    let Some(aid) = parts.next() else {
                        app.push_chat_line("[diff-comments] Usage: /diff-comments reopen <id>");
                        return TuiLoopAction::Continue;
                    };
                    match b.resolve_diff_comment(aid, false) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[diff-comments] reopened {} (updated={})",
                            app.scrub_text(&r.annotation_id),
                            r.updated
                        )),
                        Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                    }
                }
                _ => match b.list_diff_comments(None) {
                    Ok(rows) if rows.is_empty() => {
                        app.push_chat_line("[diff-comments] No inline diff comments.");
                    }
                    Ok(rows) => {
                        app.push_chat_line(&format!(
                            "[diff-comments] {} diff comment(s):",
                            rows.len()
                        ));
                        for c in rows.iter().take(16) {
                            let res_tag = if c.resolved { " [resolved]" } else { "" };
                            app.push_chat_line(&format!(
                                "  {}:{}-{} [{}]{} {}",
                                app.scrub_text(&c.file_path),
                                c.line_start,
                                c.line_end,
                                app.scrub_text(&c.author),
                                res_tag,
                                app.scrub_text(&c.body)
                            ));
                        }
                    }
                    Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                },
            }
            return TuiLoopAction::Continue;
        }
        "/resume" => {
            let Some(b) = bridge else {
                app.push_chat_line("[resume] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let needle = rest.trim().to_ascii_lowercase();
            if needle.is_empty() {
                app.push_chat_line("[resume] Usage: /resume <session-id-prefix-or-title>");
                return TuiLoopAction::Continue;
            }
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let matched = rows.iter().find(|r| {
                        let id_l = r.session_id.to_ascii_lowercase();
                        id_l == needle
                            || id_l.starts_with(&needle)
                            || r.title.to_ascii_lowercase().contains(&needle)
                    });
                    if let Some(m) = matched {
                        app.active_chat_session_id = Some(m.session_id.clone());
                        let title_tag = if m.title.is_empty() {
                            String::new()
                        } else {
                            format!(" \"{}\"", app.scrub_text(&m.title))
                        };
                        app.push_chat_line(&format!(
                            "[resume] active session set to {} ({}){}",
                            app.scrub_text(&m.session_id),
                            app.scrub_text(&m.agent_mode),
                            title_tag
                        ));
                    } else {
                        app.push_chat_line(&format!("[resume] No session matches '{rest}'."));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[resume] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/rename" => {
            let Some(b) = bridge else {
                app.push_chat_line("[rename] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let new_title = rest.trim();
            if new_title.is_empty() {
                app.push_chat_line("[rename] Usage: /rename <title>");
                return TuiLoopAction::Continue;
            }
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(active) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[rename] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: active.session_id.clone(),
                        title: Some(new_title.to_owned()),
                        archived: None,
                        agent_mode: None,
                    }) {
                        Ok(updated) => app.push_chat_line(&format!(
                            "[rename] {} -> {}",
                            app.scrub_text(&updated.session_id),
                            app.scrub_text(&updated.title)
                        )),
                        Err(e) => app.push_chat_line(&format!("[rename] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[rename] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/unarchive" => {
            let Some(b) = bridge else {
                app.push_chat_line("[unarchive] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let needle = rest.trim().to_ascii_lowercase();
            if needle.is_empty() {
                app.push_chat_line("[unarchive] Usage: /unarchive <session-id-or-prefix>");
                return TuiLoopAction::Continue;
            }
            match b.list_chat_sessions_with_archived(true) {
                Ok(rows) => {
                    let matched = rows.iter().find(|r| {
                        let id_l = r.session_id.to_ascii_lowercase();
                        r.archived && (id_l == needle || id_l.starts_with(&needle))
                    });
                    let Some(target) = matched else {
                        app.push_chat_line(&format!(
                            "[unarchive] No archived session matches '{rest}'."
                        ));
                        return TuiLoopAction::Continue;
                    };
                    match b.update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: target.session_id.clone(),
                        title: None,
                        archived: Some(false),
                        agent_mode: None,
                    }) {
                        Ok(restored) => {
                            app.active_chat_session_id = Some(restored.session_id.clone());
                            app.push_chat_line(&format!(
                                "[unarchive] restored {}",
                                app.scrub_text(&restored.session_id)
                            ));
                        }
                        Err(e) => app.push_chat_line(&format!("[unarchive] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[unarchive] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/new" => {
            let Some(b) = bridge else {
                app.push_chat_line("[new] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let agent_mode = if rest.is_empty() {
                None
            } else {
                match rest.to_ascii_lowercase().as_str() {
                    "build" => Some("Build".to_owned()),
                    "plan" => Some("Plan".to_owned()),
                    "general" => Some("General".to_owned()),
                    "explore" => Some("Explore".to_owned()),
                    other => {
                        app.push_chat_line(&format!(
                            "[new] Unknown agent mode '{other}' (use Build, Plan, General, Explore)."
                        ));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.create_chat_session(&srx_proto::ChatSessionCreateReq {
                agent_mode,
                ..srx_proto::ChatSessionCreateReq::default()
            }) {
                Ok(s) => app.push_chat_line(&format!(
                    "[new] created {} ({})",
                    app.scrub_text(&s.session_id),
                    app.scrub_text(&s.agent_mode)
                )),
                Err(e) => app.push_chat_line(&format!("[new] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/agent" => {
            let Some(b) = bridge else {
                app.push_chat_line("[agent] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                app.push_chat_line(
                    "[agent] Available modes: Build, Plan, General, Explore (`/agent <mode>`).",
                );
            } else {
                let mode = match rest.to_ascii_lowercase().as_str() {
                    "build" => Some("Build"),
                    "plan" => Some("Plan"),
                    "general" => Some("General"),
                    "explore" => Some("Explore"),
                    _ => None,
                };
                match mode {
                    Some(canonical) => {
                        match b.create_chat_session(&srx_proto::ChatSessionCreateReq {
                            agent_mode: Some(canonical.to_owned()),
                            ..srx_proto::ChatSessionCreateReq::default()
                        }) {
                            Ok(s) => app.push_chat_line(&format!(
                                "[agent] mode={canonical} session={}",
                                app.scrub_text(&s.session_id)
                            )),
                            Err(e) => app.push_chat_line(&format!("[agent] {e}")),
                        }
                    }
                    None => app.push_chat_line(
                        "[agent] Invalid mode. Use Build, Plan, General, or Explore.",
                    ),
                }
            }
            return TuiLoopAction::Continue;
        }
        "/move" => {
            let Some(b) = bridge else {
                app.push_chat_line("[move] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            let Some(target_repo_id) = parts.next() else {
                app.push_chat_line("[move] Usage: /move <target_repo_id> [<session_id>]");
                return TuiLoopAction::Continue;
            };
            let session_id = if let Some(explicit) = parts.next() {
                explicit.to_owned()
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[move] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[move] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.move_chat_session(&srx_proto::ChatSessionMoveReq {
                session_id: session_id.clone(),
                target_repo_id: target_repo_id.to_owned(),
            }) {
                Ok(moved) => app.push_chat_line(&format!(
                    "[move] {} -> {} (moved={moved})",
                    app.scrub_text(&session_id),
                    app.scrub_text(target_repo_id)
                )),
                Err(e) => app.push_chat_line(&format!("[move] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/delete" => {
            let Some(b) = bridge else {
                app.push_chat_line("[delete] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let session_id = if !rest.is_empty() {
                rest.to_owned()
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[delete] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[delete] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.delete_chat_session(&session_id) {
                Ok(()) => app.push_chat_line(&format!(
                    "[delete] archived {}",
                    app.scrub_text(&session_id)
                )),
                Err(e) => app.push_chat_line(&format!("[delete] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/import" => {
            let Some(b) = bridge else {
                app.push_chat_line("[import] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                app.push_chat_line("[import] Usage: /import <sanitized-export.json>");
                return TuiLoopAction::Continue;
            }
            let path = Path::new(rest);
            let meta = match std::fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) => {
                    app.push_chat_line(&format!("[import] {e}"));
                    return TuiLoopAction::Continue;
                }
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                app.push_chat_line("[import] Refused: path must be a regular non-symlink file.");
                return TuiLoopAction::Continue;
            }
            const MAX_IMPORT_BYTES: u64 = 512 * 1024;
            if meta.len() > MAX_IMPORT_BYTES {
                app.push_chat_line("[import] Refused: snapshot exceeds 512 KiB limit.");
                return TuiLoopAction::Continue;
            }
            let raw = match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    app.push_chat_line(&format!("[import] {e}"));
                    return TuiLoopAction::Continue;
                }
            };
            let snapshot: srx_proto::ChatSessionExportResp = match serde_json::from_slice(&raw) {
                Ok(s) => s,
                Err(e) => {
                    app.push_chat_line(&format!("[import] Invalid snapshot JSON: {e}"));
                    return TuiLoopAction::Continue;
                }
            };
            match b.import_chat_session(&snapshot) {
                Ok(s) => app.push_chat_line(&format!(
                    "[import] imported {} (tainted={})",
                    app.scrub_text(&s.session_id),
                    s.tainted
                )),
                Err(e) => app.push_chat_line(&format!("[import] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/cancel-inbox" => {
            let Some(b) = bridge else {
                app.push_chat_line("[cancel-inbox] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            let Some(inbox_raw) = parts.next() else {
                app.push_chat_line("[cancel-inbox] Usage: /cancel-inbox <inbox_id> [<session_id>]");
                return TuiLoopAction::Continue;
            };
            let Ok(inbox_id) = inbox_raw.parse::<i64>() else {
                app.push_chat_line("[cancel-inbox] inbox_id must be an integer.");
                return TuiLoopAction::Continue;
            };
            let session_id = if let Some(explicit) = parts.next() {
                explicit.to_owned()
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[cancel-inbox] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[cancel-inbox] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.cancel_chat_inbox(&srx_proto::ChatInboxCancelReq {
                session_id: session_id.clone(),
                inbox_id,
            }) {
                Ok(cancelled) => app.push_chat_line(&format!(
                    "[cancel-inbox] session={} inbox_id={inbox_id} cancelled={cancelled}",
                    app.scrub_text(&session_id)
                )),
                Err(e) => app.push_chat_line(&format!("[cancel-inbox] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/themes" => {
            app.picker = Some(crate::opencode::PickerModal::open(
                crate::opencode::PickerKind::ThemePicker,
                &app.sessions,
            ));
            app.push_chat_line(&format!(
                "[themes] {} WCAG JSON themes available (`/theme <slug>`).",
                crate::theme::BUILTIN_JSON_THEME_COUNT
            ));
            return TuiLoopAction::Continue;
        }
        "/fork" => {
            let Some(b) = bridge else {
                app.push_chat_line("[fork] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let parent_id = if !rest.is_empty() {
                rest.to_owned()
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[fork] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[fork] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.create_chat_session(&srx_proto::ChatSessionCreateReq {
                parent_session_id: Some(parent_id.clone()),
                ..srx_proto::ChatSessionCreateReq::default()
            }) {
                Ok(child) => app.push_chat_line(&format!(
                    "[fork] forked {} -> {}",
                    app.scrub_text(&parent_id),
                    app.scrub_text(&child.session_id)
                )),
                Err(e) => app.push_chat_line(&format!("[fork] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/stats" => {
            let Some(b) = bridge else {
                app.push_chat_line("[stats] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let sessions_n = b.list_chat_sessions().map_or(0, |v| v.len());
            let pins_n = b
                .sync_pins(&srx_proto::PinSyncReq::default())
                .map_or(0, |r| r.pinned_ids.len());
            let comments_n = b.list_diff_comments(None).map_or(0, |v| v.len());
            let machines_n = b.list_machines().map_or(0, |v| v.len());
            app.push_chat_line(&format!(
                "[stats] sessions={sessions_n} pins={pins_n} comments={comments_n} machines={machines_n}"
            ));
            return TuiLoopAction::Continue;
        }
        "/sessions" => {
            let Some(b) = bridge else {
                app.push_chat_line("[sessions] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut include_archived = false;
            let mut query_parts = Vec::new();
            for tok in rest.split_whitespace() {
                if tok == "--archived" {
                    include_archived = true;
                } else {
                    query_parts.push(tok);
                }
            }
            let query_str = query_parts.join(" ");
            match b.list_chat_sessions_with_archived(include_archived) {
                Ok(rows) if rows.is_empty() => {
                    app.push_chat_line("[sessions] No durable chat sessions yet.");
                }
                Ok(rows) => {
                    let q = query_str.trim().to_ascii_lowercase();
                    let filtered: Vec<_> = if q.is_empty() {
                        rows.iter().collect()
                    } else {
                        rows.iter()
                            .filter(|r| {
                                r.session_id.to_ascii_lowercase().contains(&q)
                                    || r.title.to_ascii_lowercase().contains(&q)
                                    || r.agent_mode.to_ascii_lowercase().contains(&q)
                                    || r.repo_id.to_ascii_lowercase().contains(&q)
                                    || r.parent_session_id
                                        .as_deref()
                                        .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                            })
                            .collect()
                    };
                    if q.is_empty() {
                        app.push_chat_line(&format!(
                            "[sessions] {} durable session(s):",
                            filtered.len()
                        ));
                    } else {
                        app.push_chat_line(&format!(
                            "[sessions] {} matching session(s) for '{query_str}':",
                            filtered.len()
                        ));
                    }
                    for row in filtered.into_iter().take(16) {
                        let parent_tag = row
                            .parent_session_id
                            .as_deref()
                            .filter(|p| !p.is_empty())
                            .map(|p| format!(" forked_from={}", &p[..p.len().min(8)]))
                            .unwrap_or_default();
                        let arch_tag = if row.archived { " [archived]" } else { "" };
                        let title_tag = if row.title.is_empty() {
                            String::new()
                        } else {
                            format!(" \"{}\"", app.scrub_text(&row.title))
                        };
                        app.push_chat_line(&format!(
                            "  {} ({}){} [{}]{}{}",
                            app.scrub_text(&row.session_id),
                            app.scrub_text(&row.agent_mode),
                            title_tag,
                            app.scrub_text(&row.repo_id),
                            app.scrub_text(&parent_tag),
                            arch_tag,
                        ));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[sessions] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/find" => {
            let Some(b) = bridge else {
                app.push_chat_line("[find] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let q = rest.trim().to_ascii_lowercase();
            if q.is_empty() {
                app.push_chat_line("[find] Usage: /find <query>");
                return TuiLoopAction::Continue;
            }
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[find] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    let short_sid = &first.session_id[..first.session_id.len().min(8)];
                    match b.get_chat_session(&first.session_id) {
                        Ok(detail) => {
                            let matches: Vec<_> = detail
                                .nodes
                                .iter()
                                .filter(|n| {
                                    n.content.to_ascii_lowercase().contains(&q)
                                        || n.role.to_ascii_lowercase().contains(&q)
                                })
                                .collect();
                            app.push_chat_line(&format!(
                                "[find] {} matching node(s) in {short_sid}:",
                                matches.len()
                            ));
                            for node in matches.into_iter().take(16) {
                                let taint = if node.tainted { "[tainted]" } else { "" };
                                app.push_chat_line(&format!(
                                    "  [turn {}] {}{}: {}",
                                    node.turn_index,
                                    app.scrub_text(&node.role),
                                    taint,
                                    app.scrub_text(&node.content),
                                ));
                            }
                        }
                        Err(e) => app.push_chat_line(&format!("[find] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[find] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/undo" | "/redo" => {
            let Some(b) = bridge else {
                app.push_chat_line(&format!(
                    "[{}] Offline: connect with `--state-dir <path>`.",
                    cmd.trim_start_matches('/')
                ));
                return TuiLoopAction::Continue;
            };
            let phase = if cmd == "/undo" {
                srx_proto::RevertPhaseDto::Undo
            } else {
                srx_proto::RevertPhaseDto::Redo
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line(&format!(
                            "[{}] No active durable session.",
                            cmd.trim_start_matches('/')
                        ));
                        return TuiLoopAction::Continue;
                    };
                    match b.revert_chat(&first.session_id, phase) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[{}] {} ({}) turns={}",
                            r.phase, r.status, first.session_id, r.affected_turns
                        )),
                        Err(e) => {
                            app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/')))
                        }
                    }
                }
                Err(e) => app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/'))),
            }
            return TuiLoopAction::Continue;
        }
        "/edit" => {
            let prompt = rest.trim();
            if prompt.is_empty() {
                app.push_chat_line("[edit] Usage: /edit <prompt>");
                return TuiLoopAction::Continue;
            }
            if let Err(err) = app.editor.open_inline_edit(prompt) {
                app.push_chat_line(&format!("[edit] {err}"));
                return TuiLoopAction::Continue;
            }
            let Some(b) = bridge else {
                if let Some(session) = app.editor.inline_edit.as_mut() {
                    session.fail("Inline edits require a running Sharbh daemon.");
                }
                app.push_chat_line(
                    "[edit] Unavailable offline: start the Sharbh daemon to run inline edits.",
                );
                return TuiLoopAction::Continue;
            };
            let full_text = app.editor.text();
            let mut context_window = String::new();
            for ch in full_text.chars() {
                if context_window.len().saturating_add(ch.len_utf8())
                    > srx_proto::MAX_INLINE_EDIT_CONTEXT_BYTES
                {
                    break;
                }
                context_window.push(ch);
            }
            let matcher = srx_policy::LinearSecretMatcher::default();
            let (redacted_prompt, _) = srx_policy::SecretMatcher::redact(&matcher, prompt);
            let (redacted_ctx, _) = srx_policy::SecretMatcher::redact(&matcher, &context_window);
            let digest = srx_proto::ContentDigest::compute(redacted_ctx.as_bytes());
            let mut context_blake3_hex = String::with_capacity(64);
            for byte in digest.0 {
                use std::fmt::Write as _;
                let _ = write!(&mut context_blake3_hex, "{byte:02x}");
            }
            let line_start = app.editor.current_line().saturating_add(1);
            let req = srx_proto::InlineEditStartReq {
                file_path: app.editor.rel_path.clone(),
                base_rev: srx_editor::TextBuffer::rev(&app.editor.session.buffer).0,
                line_start,
                line_end: line_start,
                context_window: redacted_ctx,
                context_blake3_hex,
                prompt: redacted_prompt,
                provenance: srx_proto::InlineEditProvenanceKind::HumanApproved,
            };
            match b.start_inline_edit(&req) {
                Ok(resp) if resp.accepted => {
                    if let Some(session) = app.editor.inline_edit.as_mut() {
                        session.begin_streaming(
                            resp.change_id.clone(),
                            srx_editor::InlineEditSource::HumanInline,
                        );
                    }
                    app.push_chat_line(&format!(
                        "[edit] streaming ({}, audit={})",
                        resp.change_id, resp.audit_event_id
                    ));
                }
                Ok(resp) => {
                    let reason = resp
                        .deny_reason
                        .unwrap_or_else(|| "Inline edit requires approval.".to_owned());
                    if let Some(session) = app.editor.inline_edit.as_mut() {
                        session.mark_awaiting_approval(reason.clone());
                    }
                    app.push_chat_line(&format!("[edit] awaiting approval: {reason}"));
                }
                Err(e) => {
                    if let Some(session) = app.editor.inline_edit.as_mut() {
                        session.fail(e.clone());
                    }
                    app.push_chat_line(&format!("[edit] {e}"));
                }
            }
            return TuiLoopAction::Continue;
        }
        "/edit-accept" => {
            match app.editor.accept_inline_edit() {
                Ok(rev) => app.push_chat_line(&format!("[edit-accept] applied (rev={rev})")),
                Err(e) => app.push_chat_line(&format!("[edit-accept] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/edit-reject" => {
            let reason = (!rest.trim().is_empty()).then(|| rest.trim().to_owned());
            if let Some(change_id) = app.editor.reject_inline_edit(reason.clone()) {
                if let Some(b) = bridge {
                    let _ = b.cancel_inline_edit(&srx_proto::InlineEditCancelReq {
                        change_id: change_id.clone(),
                        reason,
                    });
                }
                app.push_chat_line(&format!("[edit-reject] canceled ({change_id})"));
            } else {
                app.push_chat_line("[edit-reject] cleared");
            }
            return TuiLoopAction::Continue;
        }
        "/compact" => {
            let Some(b) = bridge else {
                app.push_chat_line("[compact] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[compact] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.compact_chat(&first.session_id) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[compact] compacted={} saved_tokens={}",
                            r.compacted_nodes, r.saved_tokens
                        )),
                        Err(e) => app.push_chat_line(&format!("[compact] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[compact] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/pins" => {
            let Some(b) = bridge else {
                app.push_chat_line("[pins] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let req = if parts.is_empty() {
                srx_proto::PinSyncReq::default()
            } else if parts[0] == "toggle" && parts.len() == 2 {
                srx_proto::PinSyncReq {
                    action: srx_proto::PinSyncAction::Toggle,
                    session_ids: vec![parts[1].to_owned()],
                }
            } else if (parts[0] == "up" || parts[0] == "down") && parts.len() == 2 {
                let target = parts[1];
                let mut ids = match b.sync_pins(&srx_proto::PinSyncReq::default()) {
                    Ok(r) => r.pinned_ids,
                    Err(e) => {
                        app.push_chat_line(&format!("[pins] {e}"));
                        return TuiLoopAction::Continue;
                    }
                };
                if let Some(pos) = ids.iter().position(|id| id == target) {
                    if parts[0] == "up" && pos > 0 {
                        ids.swap(pos - 1, pos);
                    } else if parts[0] == "down" && pos + 1 < ids.len() {
                        ids.swap(pos, pos + 1);
                    }
                }
                srx_proto::PinSyncReq {
                    action: srx_proto::PinSyncAction::Replace,
                    session_ids: ids,
                }
            } else {
                srx_proto::PinSyncReq {
                    action: srx_proto::PinSyncAction::Replace,
                    session_ids: parts.into_iter().map(str::to_owned).collect(),
                }
            };
            match b.sync_pins(&req) {
                Ok(r) => app.push_chat_line(&format!(
                    "[pins] rev={} count={}",
                    r.revision,
                    r.pinned_ids.len()
                )),
                Err(e) => app.push_chat_line(&format!("[pins] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/machines" => {
            let Some(b) = bridge else {
                app.push_chat_line("[machines] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                match b.list_machines() {
                    Ok(rows) if rows.is_empty() => {
                        app.push_chat_line("[machines] No remote machines configured.");
                    }
                    Ok(rows) => {
                        app.push_chat_line(&format!("[machines] {} configured:", rows.len()));
                        for m in rows.iter().take(16) {
                            app.push_chat_line(&format!(
                                "  {} ({}) {}",
                                app.scrub_text(&m.label),
                                app.scrub_text(&m.transport),
                                app.scrub_text(&m.host)
                            ));
                        }
                    }
                    Err(e) => app.push_chat_line(&format!("[machines] {e}")),
                }
            } else {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() == 4 && (parts[0] == "add" || parts[0] == "remove") {
                    match b.manage_machine(&srx_proto::MachineManageReq {
                        action: parts[0].to_owned(),
                        machine_id: None,
                        label: parts[1].to_owned(),
                        transport: parts[2].to_owned(),
                        host: parts[3].to_owned(),
                        user: None,
                    }) {
                        Ok(rows) => app.push_chat_line(&format!(
                            "[machines] {} '{}' ok ({} configured).",
                            parts[0],
                            app.scrub_text(parts[1]),
                            rows.len()
                        )),
                        Err(e) => app.push_chat_line(&format!("[machines] {e}")),
                    }
                } else {
                    app.push_chat_line(
                        "[machines] Usage: /machines [add|remove <label> <transport> <host>]",
                    );
                }
            }
            return TuiLoopAction::Continue;
        }
        "/review" => {
            let Some(b) = bridge else {
                app.push_chat_line("[review] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                match b.list_diff_comments(None) {
                    Ok(rows) if rows.is_empty() => {
                        app.push_chat_line("[review] No inline diff comments.");
                    }
                    Ok(rows) => {
                        app.push_chat_line(&format!("[review] {} diff comment(s):", rows.len()));
                        for c in rows.iter().take(16) {
                            let res_tag = if c.resolved { " [resolved]" } else { "" };
                            app.push_chat_line(&format!(
                                "  {}:{}-{} [{}]{} {}",
                                app.scrub_text(&c.file_path),
                                c.line_start,
                                c.line_end,
                                app.scrub_text(&c.author),
                                res_tag,
                                app.scrub_text(&c.body)
                            ));
                        }
                    }
                    Err(e) => app.push_chat_line(&format!("[review] {e}")),
                }
            } else {
                let mut parts = rest.splitn(2, char::is_whitespace);
                let file_path = parts.next().unwrap_or_default().trim().to_owned();
                let body = parts.next().unwrap_or_default().trim().to_owned();
                if file_path.is_empty() || body.is_empty() {
                    app.push_chat_line("[review] Usage: /review [<file> <body>]");
                } else {
                    match b.add_diff_comment(&srx_proto::DiffCommentAddReq {
                        worktree_id: None,
                        file_path,
                        content_hash: "0".repeat(64),
                        line_start: 1,
                        line_end: 1,
                        author: "tui-reviewer".to_owned(),
                        body,
                        session_id: None,
                    }) {
                        Ok(c) => app.push_chat_line(&format!(
                            "[review] added {} on {}:{}",
                            app.scrub_text(&c.annotation_id),
                            app.scrub_text(&c.file_path),
                            c.line_start
                        )),
                        Err(e) => app.push_chat_line(&format!("[review] {e}")),
                    }
                }
            }
            return TuiLoopAction::Continue;
        }
        "/voice" => {
            let Some(b) = bridge else {
                app.push_chat_line("[voice] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let transcript = if rest.is_empty() {
                "status check"
            } else {
                rest
            };
            match b.voice_session(&srx_proto::VoiceSessionReq {
                session_id: None,
                action: "dictate".to_owned(),
                transcript_utf8: Some(transcript.to_owned()),
                audio_digest_hex: None,
                confidence_bps: 9_500,
            }) {
                Ok(v) => {
                    if let Some(reason) = v.blocked_reason {
                        app.push_chat_line(&format!(
                            "[voice] BLOCKED: {}",
                            app.scrub_text(&reason)
                        ));
                    } else if v.requires_confirmation {
                        app.push_chat_line(&format!(
                            "[voice] CONFIRM: {}",
                            app.scrub_text(&v.sanitized_transcript)
                        ));
                    } else {
                        app.push_chat_line(&format!(
                            "[voice] {}: {}",
                            app.scrub_text(&v.status),
                            app.scrub_text(&v.sanitized_transcript)
                        ));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[voice] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/export" => {
            let Some(b) = bridge else {
                app.push_chat_line("[export] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[export] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.export_chat(&first.session_id) {
                        Ok(exp) => app.push_chat_line(&format!(
                            "[export] sanitized={} sha256={} nodes={}",
                            exp.sanitized,
                            app.scrub_text(&exp.sha256_hex),
                            exp.nodes.len()
                        )),
                        Err(e) => app.push_chat_line(&format!("[export] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[export] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/pair" => {
            let Some(b) = bridge else {
                app.push_chat_line("[pair] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let surface = if rest.is_empty() { "ios" } else { rest };
            match b.create_pair_ticket(surface, 120) {
                Ok(rec) => app.push_chat_line(&format!(
                    "[pair] sharbh://pair?device_id={}&code={}&surface={}",
                    app.scrub_text(&rec.id),
                    app.scrub_text(&rec.ticket_code),
                    app.scrub_text(surface)
                )),
                Err(e) => app.push_chat_line(&format!("[pair] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/auth" => {
            let Some(b) = bridge else {
                app.push_chat_line("[auth] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let req = if rest.is_empty() {
                srx_proto::AuthProviderReq {
                    action: "list".to_owned(),
                    provider_id: None,
                    account_label: None,
                    keyring_ref: None,
                }
            } else {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                match parts.as_slice() {
                    ["login", provider, label, keyring_ref] => {
                        if !keyring_ref.starts_with("keychain://") {
                            app.push_chat_line(
                                "[auth] Refused: credentials must use keychain:// references only.",
                            );
                            return TuiLoopAction::Continue;
                        }
                        srx_proto::AuthProviderReq {
                            action: "login".to_owned(),
                            provider_id: Some((*provider).to_owned()),
                            account_label: Some((*label).to_owned()),
                            keyring_ref: Some((*keyring_ref).to_owned()),
                        }
                    }
                    ["switch", provider, label] => srx_proto::AuthProviderReq {
                        action: "switch".to_owned(),
                        provider_id: Some((*provider).to_owned()),
                        account_label: Some((*label).to_owned()),
                        keyring_ref: None,
                    },
                    ["logout", provider, label] => srx_proto::AuthProviderReq {
                        action: "logout".to_owned(),
                        provider_id: Some((*provider).to_owned()),
                        account_label: Some((*label).to_owned()),
                        keyring_ref: None,
                    },
                    _ => {
                        app.push_chat_line(
                            "[auth] Usage: /auth [login <provider> <label> <keychain://...> | switch <provider> <label> | logout <provider> <label>]",
                        );
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.auth_provider(&req) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[auth] status={} refs={}",
                    app.scrub_text(&resp.status),
                    resp.accounts.len()
                )),
                Err(e) => app.push_chat_line(&format!("[auth] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/interrupt" => {
            let Some(b) = bridge else {
                app.push_chat_line("[interrupt] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[interrupt] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.interrupt_chat(&first.session_id) {
                        Ok(()) => app.push_chat_line(&format!(
                            "[interrupt] requested for {}",
                            app.scrub_text(&first.session_id)
                        )),
                        Err(e) => app.push_chat_line(&format!("[interrupt] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[interrupt] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/search" => {
            let Some(root) = workspace_root else {
                app.push_chat_line("[search] No workspace directory configured.");
                return TuiLoopAction::Continue;
            };
            let (case_sensitive, query) = if let Some(after) = rest.strip_prefix("-c") {
                if after.is_empty() {
                    (true, "")
                } else if after.starts_with(char::is_whitespace) {
                    (true, after.trim())
                } else {
                    (false, rest)
                }
            } else {
                (false, rest)
            };
            if query.is_empty() {
                app.push_chat_line("[search] Usage: /search [-c] <query>");
                return TuiLoopAction::Continue;
            }
            match search_tui_workspace(root, query, case_sensitive) {
                Ok((hits, files_scanned, truncated)) => {
                    let suffix = if truncated { " (truncated)" } else { "" };
                    app.push_chat_line(&format!(
                        "[search] Found {} matches in {files_scanned} files{suffix}.",
                        hits.len()
                    ));
                    for hit in hits.iter().take(MAX_SEARCH_DISPLAY_HITS) {
                        app.push_chat_line(&format!(
                            "  {}:{}: {}",
                            hit.rel_path,
                            hit.line,
                            hit.preview.trim()
                        ));
                    }
                    if hits.len() > MAX_SEARCH_DISPLAY_HITS {
                        app.push_chat_line(&format!(
                            "  ({} more matches omitted.)",
                            hits.len() - MAX_SEARCH_DISPLAY_HITS
                        ));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[search] {e}")),
            }
        }
        "/open" => {
            let Some(root) = workspace_root else {
                app.push_chat_line("[open] No workspace directory configured.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            let Some(rel_path) = parts.next() else {
                app.push_chat_line("[open] Usage: /open <rel_path> [line]");
                return TuiLoopAction::Continue;
            };
            let start_line = match parts.next() {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(n) if n >= 1 => n,
                    _ => {
                        app.push_chat_line("[open] Line number must be a positive integer.");
                        return TuiLoopAction::Continue;
                    }
                },
                None => 1,
            };
            match read_tui_file_window(root, rel_path, start_line, DEFAULT_TUI_VIEW_LINES) {
                Ok(excerpt) => {
                    app.push_chat_line(&format!(
                        "[open] {} (from line {}, {} total lines)",
                        excerpt.rel_path, excerpt.start_line, excerpt.total_lines
                    ));
                    for (line_no, content) in excerpt.lines {
                        app.push_chat_line(&format!("{line_no:>4} | {content}"));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[open] {e}")),
            }
        }
        "/diff-reject-all" => match app.diff_review.reject_all() {
            Ok(toast) => app.push_chat_line(&format!(
                "[diff] Rejected all hunks. Run /diff-undo within {} s to restore.",
                toast.ttl_ms / 1_000
            )),
            Err(e) => app.push_chat_line(&format!("[diff] {e}")),
        },
        "/diff-undo" => {
            let toast_id = app.diff_review.active_toast.as_ref().map(|t| t.toast_id);
            match toast_id {
                Some(id) => match app.diff_review.restore_toast(id) {
                    Ok(()) => app.push_chat_line("[diff] Restored rejected hunks."),
                    Err(e) => app.push_chat_line(&format!("[diff] {e}")),
                },
                None => app.push_chat_line("[diff] No active undo toast."),
            }
        }
        "/diff-scope" => {
            let next = match app.diff_review.scope {
                DiffScopeMode::LastTurnOnly => DiffScopeMode::CumulativeUnreviewed,
                DiffScopeMode::CumulativeUnreviewed => DiffScopeMode::LastTurnOnly,
            };
            app.diff_review.set_scope(next);
            let label = match next {
                DiffScopeMode::LastTurnOnly => "LastTurnOnly",
                DiffScopeMode::CumulativeUnreviewed => "CumulativeUnreviewed",
            };
            app.push_chat_line(&format!("[diff] Scope: {label}."));
        }
        "/diff-fold" => {
            let expanded = app.diff_review.toggle_boilerplate_hunks();
            if expanded {
                app.push_chat_line("[diff] Expanded boilerplate hunks.");
            } else {
                app.push_chat_line("[diff] Folded boilerplate hunks.");
            }
        }
        "/workers" | "/worker-status" | "/verify-self-test" | "/relay-probe" | "/mcp"
        | "/mcp-status" | "/mcp-probe" | "/mcp-grant" | "/mcp-revoke" | "/mcp-grants"
        | "/mcp-call" => {
            if let Some(b) = bridge {
                if let Err(e) = b.dispatch_worker_slash(app, trimmed) {
                    app.push_chat_line(&format!("[srxd] {e}"));
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/wt-create" | "/wt-card" | "/wt-remove" | "/pty-spawn" | "/pty-write" | "/pty-read"
        | "/pty-kill" | "/approve" | "/deny" | "/gates" | "/gate-resolve" | "/orca" | "/inbox"
        | "/inbox-send" | "/worker-start" => {
            if let Some(b) = bridge {
                if let Err(e) = b.dispatch_control_slash(app, trimmed) {
                    app.push_chat_line(&format!("[srxd] {e}"));
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/skills" => {
            let topic = rest.trim();
            if topic.is_empty() {
                let names: Vec<&str> = crate::daemon::TUI_BUILTIN_SKILL_TOPICS
                    .iter()
                    .map(|(k, _)| *k)
                    .collect();
                app.push_chat_line(&format!(
                    "[skills] topics: {} (usage: /skills <topic>)",
                    names.join(", ")
                ));
            } else {
                let ws_root = std::env::current_dir().ok();
                match crate::daemon::resolve_tui_skill_topic(topic, ws_root.as_deref()) {
                    Ok((src, body)) => {
                        let clean = app.scrub_text(&format!("[skills:{src}] {topic}: {body}"));
                        app.push_chat_line(&clean);
                    }
                    Err(err) => app.push_chat_line(&format!("[skills] {err}")),
                }
            }
        }
        "/plan-create" | "/plan-status" | "/plan-dep" => {
            if let Some(b) = bridge {
                if let Err(e) = b.dispatch_plan_slash(app, trimmed) {
                    app.push_chat_line(&format!("[srxd] {e}"));
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/plan-apply" => {
            if let Some(b) = bridge {
                match b.apply_active_proposal(app, None) {
                    Ok(srx_proto::PlanProposalApplyResponse::Applied { applied_count, .. }) => {
                        app.push_chat_line(&format!(
                            "[srxd] Applied proposal: {applied_count} entries."
                        ));
                    }
                    Ok(srx_proto::PlanProposalApplyResponse::Conflict { conflicts }) => {
                        app.push_chat_line(&format!(
                            "[srxd] Proposal conflict: {} entries.",
                            conflicts.len()
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!("[srxd] {e}")),
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/plan-discard" => {
            if app.proposal_review.is_some() {
                app.discard_proposal_review();
                app.push_chat_line("[plan] Discarded active proposal.");
            } else {
                app.push_chat_line("[plan] No active proposal.");
            }
        }
        _ => match app.handle_slash_command(trimmed, ctx.clone()) {
            SlashCommandResult::SwarmDispatch(env) => {
                if let Some(b) = bridge {
                    if let Err(e) = b.dispatch_swarm_into(app, &env) {
                        app.push_chat_line(&format!("[srxd] {e}"));
                    }
                } else {
                    app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::None => {
                app.push_chat_line(
                    "[tui] Unknown command. Use /search, /open, /report, /mini, /context, /theme, /diff-scope.",
                );
            }
            SlashCommandResult::OpenedReport(_)
            | SlashCommandResult::ToggledContext
            | SlashCommandResult::ToggledMini(_)
            | SlashCommandResult::ThemeChanged(_)
            | SlashCommandResult::EnteredPlanMode
            | SlashCommandResult::EnteredFastMode
            | SlashCommandResult::TriggeredCompaction
            | SlashCommandResult::OpenedDiff
            | SlashCommandResult::OpenedAgents
            | SlashCommandResult::AddedDir(_)
            | SlashCommandResult::ClearedTranscript
            | SlashCommandResult::ShowHelp => {}
            SlashCommandResult::OpenedPlugins(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if arg.as_deref().map(str::trim) == Some("slots") {
                        match b.list_plugin_slots() {
                            Ok(resp) => {
                                app.push_chat_line(&format!(
                                    "[plugin-slots] safe_mode={} count={}",
                                    resp.safe_mode,
                                    resp.slots.len()
                                ));
                                for slot in &resp.slots {
                                    if let Ok(lines) = crate::render::render_plugin_slot_lines(slot)
                                    {
                                        for line in lines {
                                            app.push_chat_line(&line);
                                        }
                                    }
                                }
                            }
                            Err(e) => app
                                .push_chat_line(&format!("[plugin-slots] {}", app.scrub_text(&e))),
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("explain "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.explain_plugin(id) {
                            Ok(exp) => {
                                let pid = app.scrub_text(&exp.plugin.plugin_id);
                                let dec = app.scrub_text(&exp.cedar_decision);
                                let pols = app.scrub_text(&exp.policy_ids.join(","));
                                app.push_chat_line(&format!(
                                    "[plugin] id={pid} state={} crl={} cedar={dec} policies=[{pols}]",
                                    exp.plugin.state.as_str(),
                                    exp.plugin.crl_state.as_cedar_str(),
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("enable "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.enable_plugin(id) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] enabled id={pid} state={}",
                                    resp.state.as_str()
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("disable "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.disable_plugin(id) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] disabled id={pid} state={}",
                                    resp.state.as_str()
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(rest) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("revoke "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let mut it = rest.splitn(2, char::is_whitespace);
                        let id = it.next().unwrap_or(rest);
                        let reason = it
                            .next()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("tui emergency revoke");
                        match b.revoke_plugin(id, reason, 1) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] revoked id={pid} state={} affected={}",
                                    resp.state.as_str(),
                                    resp.revoked_count
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(rest_args) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("approve "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let mut parts = rest_args.split_whitespace();
                        let id = parts.next();
                        let digest = parts.next();
                        let repo_hex = parts.next();
                        let cap_sha_opt = parts.next();
                        let is_hex64 = |s: &str| {
                            s.len() == 64
                                && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        };
                        let valid_digest = digest
                            .is_some_and(|d| d.starts_with("blake3:") || d.starts_with("sha256:"));
                        let valid_repo = repo_hex.is_some_and(is_hex64);
                        let valid_cap = cap_sha_opt
                            .is_none_or(|c| c.strip_prefix("sha256:").is_some_and(is_hex64));
                        if let (Some(id), Some(digest), Some(repo_hex)) = (id, digest, repo_hex)
                            && valid_digest
                            && valid_repo
                            && valid_cap
                            && parts.next().is_none()
                        {
                            let cap_sha = cap_sha_opt
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("sha256:{}", "00".repeat(32)));
                            let req = srx_proto::PluginApproveReq {
                                repo_root_hash_hex: repo_hex.to_owned(),
                                plugin_id: id.to_owned(),
                                bundle_cas_digest: digest.to_owned(),
                                capability_set_sha256: cap_sha,
                                signer_key_pin: None,
                                approval_surface: srx_proto::SurfaceKind::Tui,
                                approved_by: "operator".to_owned(),
                                principal_kind: "User".to_owned(),
                            };
                            match b.approve_plugin(&req) {
                                Ok(resp) => {
                                    let pid = app.scrub_text(&resp.plugin_id);
                                    app.push_chat_line(&format!(
                                        "[plugin] approved id={pid} state={}",
                                        resp.state.as_str()
                                    ));
                                }
                                Err(e) => {
                                    app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                                }
                            }
                        } else {
                            app.push_chat_line(
                                "[plugin] Usage: /plugin approve <id> <blake3:digest> <repo_hash_64hex> [sha256:<64hex>]",
                            );
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("remove "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.remove_plugin(id) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] removed id={pid} state={}",
                                    resp.state.as_str()
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else {
                        match b.list_plugins() {
                            Ok(resp) => {
                                let filter =
                                    arg.as_deref().map(str::trim).filter(|s| !s.is_empty());
                                let matched: Vec<_> = resp
                                    .plugins
                                    .iter()
                                    .filter(|p| filter.is_none_or(|q| p.plugin_id.contains(q)))
                                    .collect();
                                app.push_chat_line(&format!(
                                    "[plugins] safe_mode={} count={}",
                                    resp.safe_mode,
                                    matched.len()
                                ));
                                for p in matched.into_iter().take(16) {
                                    let pid = app.scrub_text(&p.plugin_id);
                                    let spdx = app.scrub_text(&p.license_spdx);
                                    app.push_chat_line(&format!(
                                        "[plugin] {pid} state={} crl={} license={spdx}",
                                        p.state.as_str(),
                                        p.crl_state.as_cedar_str(),
                                    ));
                                }
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugins] {}", app.scrub_text(&e)))
                            }
                        }
                    }
                }
            }
            SlashCommandResult::MarketplaceCmd(arg) => {
                #[cfg(unix)]
                {
                    if let Some(b) = bridge {
                        match parse_marketplace_slash_arg(&arg) {
                            MarketplaceSlashAction::ListShards { tap } => {
                                let is_default_tap = tap
                                    .as_deref()
                                    .is_none_or(|t| t == srx_proto::HUB_DEFAULT_TAP_ID);
                                if is_default_tap {
                                    match b.list_marketplace_shards() {
                                        Ok(resp) => {
                                            app.push_chat_line(&format!(
                                                "[marketplace] tap=hub snapshot=v{} rev_epoch={} shards={}",
                                                resp.snapshot_version,
                                                resp.revocation_epoch,
                                                resp.shards.len()
                                            ));
                                            for shard in resp.shards.iter().take(16) {
                                                let sid = app.scrub_text(&shard.shard_id);
                                                let facet = app.scrub_text(&shard.facet);
                                                app.push_chat_line(&format!(
                                                    "[shard] {sid} facet={facet} page={} rows={}",
                                                    shard.page, shard.row_count
                                                ));
                                            }
                                        }
                                        Err(e) => app.push_chat_line(&format!(
                                            "[marketplace] {}",
                                            app.scrub_text(&e)
                                        )),
                                    }
                                } else {
                                    let req = srx_proto::MarketSearchReq {
                                        tap,
                                        limit: Some(1),
                                        ..srx_proto::MarketSearchReq::default()
                                    };
                                    match b.search_marketplace(&req) {
                                        Ok(resp) => {
                                            let resp_tap = app.scrub_text(&resp.tap);
                                            app.push_chat_line(&format!(
                                                "[marketplace] tap={resp_tap} snapshot=v{} rev_epoch={} shards={}",
                                                resp.snapshot_version,
                                                resp.revocation_epoch,
                                                resp.shards.len()
                                            ));
                                            for shard in resp.shards.iter().take(16) {
                                                let sid = app.scrub_text(&shard.shard_id);
                                                let facet = app.scrub_text(&shard.facet);
                                                app.push_chat_line(&format!(
                                                    "[shard] {sid} facet={facet} page={} rows={}",
                                                    shard.page, shard.row_count
                                                ));
                                            }
                                        }
                                        Err(e) => app.push_chat_line(&format!(
                                            "[marketplace] {}",
                                            app.scrub_text(&e)
                                        )),
                                    }
                                }
                            }
                            MarketplaceSlashAction::Search(req) => match b.search_marketplace(&req)
                            {
                                Ok(resp) => {
                                    let resp_tap = app.scrub_text(&resp.tap);
                                    let source = app.scrub_text(&resp.source);
                                    app.push_chat_line(&format!(
                                        "[marketplace] tap={resp_tap} source={source} snapshot=v{} rev_epoch={} matched={}",
                                        resp.snapshot_version,
                                        resp.revocation_epoch,
                                        resp.total_matched
                                    ));
                                    for row in resp.rows.iter().take(16) {
                                        let coord = app.scrub_text(&row.coordinate);
                                        let tier = app.scrub_text(&row.trust_tier);
                                        let status = app.scrub_text(&row.status);
                                        let summary = app.scrub_text(&row.summary);
                                        let tail = match row.install_command.as_deref() {
                                            Some(cmd) => app.scrub_text(cmd),
                                            None => "[install blocked]".to_owned(),
                                        };
                                        app.push_chat_line(&format!(
                                            "[market] {coord} [{tier}|{status}] {summary} — {tail}"
                                        ));
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!(
                                    "[marketplace] {}",
                                    app.scrub_text(&e)
                                )),
                            },
                        }
                    } else {
                        app.push_chat_line(
                            "[marketplace] daemon bridge disconnected (run srxd or use srx hub search)",
                        );
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = arg;
                    app.push_chat_line(
                        "[marketplace] daemon bridge disconnected (run srxd or use srx hub search)",
                    );
                }
            }
            SlashCommandResult::SideQuestion(q) => {
                if let Some(b) = bridge {
                    match b.send_chat_prompt(&q, srx_proto::InboxDeliveryMode::Steer, true) {
                        Ok(resp) => app.btw_lines.push(resp.assistant_text),
                        Err(err) => app.btw_lines.push(format!("[btw error] {err}")),
                    }
                }
            }
            SlashCommandResult::OpenedSettings =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.settings_get() {
                        Ok(s) => app.push_chat_line(&format!(
                            "[settings] model={} thinking={} preset={} sandbox={} files={} internet={}",
                            s.active_model,
                            s.thinking_level,
                            s.preset,
                            s.sandbox_enabled,
                            s.non_workspace_file_access,
                            s.internet_access
                        )),
                        Err(e) => app.push_chat_line(&format!("[settings] {e}")),
                    }
                }
            }
            SlashCommandResult::MorphLevelChanged(profile) => {
                if let Some(cfg_path) = resolve_user_surface_config_path()
                    && let Err(e) = write_user_surface_profile(&cfg_path, &profile)
                {
                    app.push_chat_line(&format!("[morph] failed to save config: {e}"));
                }
            }
            SlashCommandResult::DensityChanged(density) => {
                if let Some(cfg_path) = resolve_user_surface_config_path()
                    && let Err(e) = write_user_surface_density(&cfg_path, density)
                {
                    app.push_chat_line(&format!("[density] failed to save config: {e}"));
                }
            }
            SlashCommandResult::SettingsSetCmd(arg) => {
                let mut parts = arg.splitn(2, ' ');
                let (Some(key), Some(val)) = (parts.next(), parts.next().map(str::trim)) else {
                    app.push_chat_line(
                        "[settings] usage: /settings set <preset|sandbox|files|internet|model|thinking|thread_provider|thread_env|prompt_delivery|auto_checkpoint|pr_base|port|port_offset|hooks_blocked|device_approval|byo_quota> <value>",
                    );
                    return TuiLoopAction::Continue;
                };
                let mut req = srx_proto::AntigravitySettingsUpdateReq::default();
                let parse_bool = |name: &str, v: &str| {
                    v.parse::<bool>()
                        .map_err(|_| format!("[settings] {name} must be true or false."))
                };
                let parse_u16 = |name: &str, v: &str| {
                    v.parse::<u16>()
                        .map_err(|_| format!("[settings] {name} must be an integer."))
                };
                match key {
                    "preset" => req.preset = Some(val.to_owned()),
                    "sandbox" => match parse_bool("sandbox", val) {
                        Ok(b) => req.sandbox_enabled = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "files" => req.non_workspace_file_access = Some(val.to_owned()),
                    "internet" => req.internet_access = Some(val.to_owned()),
                    "model" => req.active_model = Some(val.to_owned()),
                    "thinking" => req.thinking_level = Some(val.to_owned()),
                    "thread_provider" => req.default_thread_provider = Some(val.to_owned()),
                    "thread_env" => req.default_thread_env_mode = Some(val.to_owned()),
                    "prompt_delivery" => req.default_prompt_delivery = Some(val.to_owned()),
                    "auto_checkpoint" => match parse_bool("auto_checkpoint", val) {
                        Ok(b) => req.auto_checkpoint_per_turn = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "pr_base" => req.default_pr_base_branch = Some(val.to_owned()),
                    "port" => match parse_u16("port", val) {
                        Ok(p) => req.control_plane_port = Some(p),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "port_offset" => match parse_u16("port_offset", val) {
                        Ok(p) => req.control_plane_port_offset = Some(p),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "hooks_blocked" => match parse_bool("hooks_blocked", val) {
                        Ok(b) => req.t3_untrusted_hooks_blocked = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "device_approval" => match parse_bool("device_approval", val) {
                        Ok(b) => req.require_approval_for_new_devices = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "byo_quota" => match parse_bool("byo_quota", val) {
                        Ok(b) => req.show_byo_quota_telemetry = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "notifications" => match parse_bool("notifications", val) {
                        Ok(b) => req.notifications_enabled = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "keep_awake" => match parse_bool("keep_awake", val) {
                        Ok(b) => req.keep_awake = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "agent_mode" => req.default_agent_mode = Some(val.to_owned()),
                    "compaction_buffer" => match val.parse::<u8>() {
                        Ok(pct) => req.compaction_buffer_pct = Some(pct),
                        Err(_) => {
                            app.push_chat_line(
                                "[settings] compaction_buffer must be an integer 5..=50.",
                            );
                            return TuiLoopAction::Continue;
                        }
                    },
                    "theme" => req.theme_slug = Some(val.to_owned()),
                    "diff_mode" => req.diff_mode = Some(val.to_owned()),
                    "show_thinking" => match parse_bool("show_thinking", val) {
                        Ok(b) => req.show_thinking = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "keymap_mode" => req.keymap_mode = Some(val.to_owned()),
                    "two_phase_revert" => match parse_bool("two_phase_revert", val) {
                        Ok(b) => req.two_phase_revert = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "voice_safety_gate" => match parse_bool("voice_safety_gate", val) {
                        Ok(b) => req.voice_safety_gate = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    other => {
                        app.push_chat_line(&format!("[settings] unknown key '{other}'."));
                        return TuiLoopAction::Continue;
                    }
                }
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.settings_update(&req) {
                        Ok(s) => {
                            app.settings_model.default_thread_provider =
                                s.default_thread_provider.clone();
                            app.settings_model.default_thread_env_mode =
                                s.default_thread_env_mode.clone();
                            app.settings_model.default_prompt_delivery =
                                s.default_prompt_delivery.clone();
                            app.settings_model.auto_checkpoint_per_turn =
                                s.auto_checkpoint_per_turn;
                            app.settings_model.default_pr_base_branch =
                                s.default_pr_base_branch.clone();
                            app.settings_model.control_plane_port = s.control_plane_port;
                            app.settings_model.control_plane_port_offset =
                                s.control_plane_port_offset;
                            app.settings_model.t3_untrusted_hooks_blocked =
                                s.t3_untrusted_hooks_blocked;
                            app.settings_model.require_approval_for_new_devices =
                                s.require_approval_for_new_devices;
                            app.settings_model.show_byo_quota_telemetry =
                                s.show_byo_quota_telemetry;
                            app.push_chat_line(&format!(
                                "[settings] saved model={} thinking={} preset={} sandbox={} provider={} env={} delivery={}",
                                s.active_model,
                                s.thinking_level,
                                s.preset,
                                s.sandbox_enabled,
                                s.default_thread_provider,
                                s.default_thread_env_mode,
                                s.default_prompt_delivery
                            ));
                        }
                        Err(e) => app.push_chat_line(&format!("[settings] {e}")),
                    }
                } else {
                    app.push_chat_line("[settings] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::AttachCmd(arg) => {
                let trimmed = arg.trim();
                if trimmed == "clear" {
                    app.attachments.clear();
                    app.push_chat_line("[attach] Cleared attachments.");
                } else if trimmed.is_empty() {
                    app.push_chat_line(&format!(
                        "[attach] {} file(s) attached.",
                        app.attachments.len()
                    ));
                } else {
                    let root = workspace_root
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    match crate::antigravity::validate_workspace_attachment(&root, trimmed) {
                        Ok(rel) => {
                            if !app.attachments.contains(&rel) {
                                app.attachments.push(rel.clone());
                            }
                            app.push_chat_line(&format!("[attach] Attached {rel}."));
                        }
                        Err(e) => app.push_chat_line(&format!("[attach] {e}")),
                    }
                }
            }
            SlashCommandResult::RequestedExit => {
                return TuiLoopAction::Quit;
            }
            SlashCommandResult::UsageCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.usage_summary() {
                        Ok(u) => {
                            let line = format!(
                                "[usage] model={} tokens={}/{} sessions={} schedules={} breaker={}",
                                u.active_model,
                                u.prompt_tokens,
                                u.completion_tokens,
                                u.active_sessions,
                                u.active_schedules,
                                u.circuit_breaker_state
                            );
                            app.usage = Some(u);
                            app.push_chat_line(&line);
                        }
                        Err(e) => app.push_chat_line(&format!("[usage] {e}")),
                    }
                } else {
                    app.push_chat_line("[usage] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::BlobsCmd(arg) => {
                dispatch_blobs_command(app, &arg, bridge);
            }
            SlashCommandResult::QuotaCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.quota_summary() {
                        Ok(q) => {
                            app.push_chat_line(&format!(
                                "[quota] rev={} active={}/{} quarantined={} draining={}",
                                q.quota_revision,
                                q.active_provider.as_deref().unwrap_or("none"),
                                q.active_account_fp.as_deref().unwrap_or("none"),
                                q.quarantined_accounts,
                                q.draining_accounts
                            ));
                            let sys_now_ns = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .ok()
                                .and_then(|d| i64::try_from(d.as_nanos()).ok())
                                .unwrap_or(0);
                            let latest_updated_ns =
                                q.windows.iter().map(|w| w.updated_ns).max().unwrap_or(0);
                            let now_ns = sys_now_ns.max(latest_updated_ns);
                            for w in q.windows {
                                let prov = match w.source.as_str() {
                                    "official_header" => "Measured",
                                    "local_ledger" => "Estimated",
                                    "reconciled" => "Reconciled",
                                    _ => "Estimated",
                                };
                                let reset_suffix = w
                                    .reset_at_ns
                                    .and_then(|t| format_quota_eta(t, now_ns))
                                    .map(|eta| format!(" resets_in={eta}"))
                                    .unwrap_or_default();
                                app.push_chat_line(&format!(
                                    "[quota] {}/{} {} rem_tok={:?} rem_req={:?} {} age={}ms{reset_suffix}",
                                    w.provider,
                                    w.handle_label,
                                    w.window_kind,
                                    w.remaining_tokens,
                                    w.remaining_requests,
                                    prov,
                                    w.staleness_ms
                                ));
                            }
                        }
                        Err(e) => app.push_chat_line(&format!("[quota] {e}")),
                    }
                } else {
                    app.push_chat_line("[quota] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::AccountsCmd(arg) =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let parts: Vec<&str> = arg.split_whitespace().collect();
                    if parts.is_empty() {
                        match b.pool_status() {
                            Ok(p) => {
                                let sys_now_ns = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .ok()
                                    .and_then(|d| i64::try_from(d.as_nanos()).ok())
                                    .unwrap_or(0);
                                let latest_updated_ns =
                                    p.accounts.iter().map(|a| a.updated_ns).max().unwrap_or(0);
                                let now_ns = sys_now_ns.max(latest_updated_ns);
                                app.push_chat_line(&format!(
                                    "[accounts] rev={} count={}",
                                    p.quota_revision,
                                    p.accounts.len()
                                ));
                                if let Some(msg) = format_pool_exhaustion_line(&p, None, now_ns) {
                                    app.push_chat_line(&format!("[accounts] EXHAUSTED: {msg}"));
                                }
                                for a in p.accounts {
                                    let reason_suffix = a
                                        .reason_code
                                        .as_deref()
                                        .filter(|r| !r.is_empty())
                                        .map(|r| format!(" reason={r}"))
                                        .unwrap_or_default();
                                    let cd_suffix = a
                                        .cooldown_until_ns
                                        .and_then(|cd| format_quota_eta(cd, now_ns))
                                        .map(|eta| format!(" cooldown={eta}"))
                                        .unwrap_or_default();
                                    app.push_chat_line(&format!(
                                        "[accounts] {} / {} ({}) ring={} status={} draining={} faults={}/3{reason_suffix}{cd_suffix}",
                                        a.provider,
                                        a.handle_label,
                                        a.account_fp,
                                        a.trust_ring,
                                        a.status,
                                        a.draining,
                                        a.consecutive_faults
                                    ));
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[accounts] {e}")),
                        }
                    } else if parts.len() >= 3 {
                        let action = match parts[0] {
                            "ring" => "set_ring",
                            other => other,
                        };
                        let ring = if action == "set_ring" {
                            parts.get(3).map(|s| (*s).to_owned())
                        } else {
                            None
                        };
                        let req = srx_proto::PoolActionReq {
                            action: action.to_owned(),
                            provider: parts[1].to_owned(),
                            account_fp: parts[2].to_owned(),
                            trust_ring: ring,
                            expected_token_epoch: None,
                            surface_kind: None,
                        };
                        match b.pool_action(&req) {
                            Ok(r) => app.push_chat_line(&format!(
                                "[accounts] ok={} {} {} rev={} ({})",
                                r.ok, r.action, r.account_fp, r.quota_revision, r.detail
                            )),
                            Err(e) => app.push_chat_line(&format!("[accounts] {e}")),
                        }
                    } else {
                        app.push_chat_line(
                            "[accounts] Usage: /accounts | /accounts <reset|drain|undrain|switch|ring> <provider> <account_fp> [ring]",
                        );
                    }
                } else {
                    app.push_chat_line("[accounts] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::ThreadCmd(arg) => {
                let trimmed = arg.trim();
                if let Some(pf) = trimmed
                    .strip_prefix("filter ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pf = pf.to_ascii_lowercase();
                    app.thread_provider_filter = pf.clone();
                    let matches: Vec<String> = app
                        .threads
                        .iter()
                        .filter(|t| pf == "all" || t.provider == pf)
                        .take(12)
                        .map(|t| {
                            format!(
                                "  {} [{}/{}] t={} q={} {}",
                                t.id, t.provider, t.model, t.turn_count, t.queued_count, t.title
                            )
                        })
                        .collect();
                    app.push_chat_line(&format!(
                        "[thread] filter={pf} ({} matching)",
                        matches.len()
                    ));
                    for line in matches {
                        app.push_chat_line(&line);
                    }
                } else {
                    #[cfg(unix)]
                    if let Some(b) = bridge {
                        if let Some(title) = trimmed
                            .strip_prefix("new ")
                            .or_else(|| trimmed.strip_prefix("create "))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            match b.thread_create(&srx_proto::ThreadCreateReq {
                                title: title.to_owned(),
                                provider: app.settings_model.default_thread_provider.clone(),
                                model: "default".to_owned(),
                                env_mode: if app.settings_model.default_thread_env_mode == "local" {
                                    srx_proto::ThreadEnvMode::Local
                                } else {
                                    srx_proto::ThreadEnvMode::Worktree
                                },
                                worktree_id: None,
                                branch: None,
                            }) {
                                Ok(t) => {
                                    app.active_thread_id = Some(t.id.clone());
                                    app.push_chat_line(&format!(
                                        "[thread] created {} [{}/{}] {}",
                                        t.id, t.provider, t.model, t.title
                                    ));
                                    app.threads.push(t);
                                }
                                Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                            }
                        } else if let Some((mode, prompt)) = trimmed
                            .strip_prefix("steer ")
                            .map(|p| (srx_proto::ThreadQueueMode::Steer, p.trim()))
                            .or_else(|| {
                                trimmed
                                    .strip_prefix("queue ")
                                    .map(|p| (srx_proto::ThreadQueueMode::Queue, p.trim()))
                            })
                            .or_else(|| {
                                trimmed.strip_prefix("send ").map(|p| {
                                    let mode =
                                        if app.settings_model.default_prompt_delivery == "queue" {
                                            srx_proto::ThreadQueueMode::Queue
                                        } else {
                                            srx_proto::ThreadQueueMode::Steer
                                        };
                                    (mode, p.trim())
                                })
                            })
                            .filter(|(_, p)| !p.is_empty())
                        {
                            if let Some(tid) = app.active_thread_id.clone() {
                                match b.thread_queue_push(&srx_proto::ThreadQueuePushReq {
                                    thread_id: tid,
                                    mode,
                                    prompt: prompt.to_owned(),
                                }) {
                                    Ok(item) => app.push_chat_line(&format!(
                                        "[thread] queued {} ({}) on {}",
                                        item.id,
                                        item.mode.as_str(),
                                        item.thread_id
                                    )),
                                    Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                                }
                            } else {
                                app.push_chat_line("[thread] no active thread selected");
                            }
                        } else if trimmed == "archive" || trimmed.starts_with("archive ") {
                            let target = trimmed
                                .strip_prefix("archive ")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .or_else(|| app.active_thread_id.clone());
                            if let Some(tid) = target {
                                match b.thread_archive(&srx_proto::ThreadArchiveReq {
                                    thread_id: tid.clone(),
                                }) {
                                    Ok(rec) => {
                                        if let Some(slot) =
                                            app.threads.iter_mut().find(|t| t.id == rec.id)
                                        {
                                            slot.status = srx_proto::ThreadStatus::Archived;
                                        }
                                        app.push_chat_line(&format!(
                                            "[thread] archived {}",
                                            rec.id
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                                }
                            } else {
                                app.push_chat_line("[thread] usage: /thread archive <id>");
                            }
                        } else {
                            match b.thread_list() {
                                Ok(list) => {
                                    app.threads = list;
                                    if app.active_thread_id.is_none() {
                                        app.active_thread_id =
                                            app.threads.first().map(|t| t.id.clone());
                                    }
                                    app.push_chat_line(&format!(
                                        "[thread] {} thread(s) loaded",
                                        app.threads.len()
                                    ));
                                    let summary_lines: Vec<String> = app
                                        .threads
                                        .iter()
                                        .take(8)
                                        .map(|t| {
                                            format!(
                                                "  {} [{}/{}] t={} q={} {}",
                                                t.id,
                                                t.provider,
                                                t.model,
                                                t.turn_count,
                                                t.queued_count,
                                                t.title
                                            )
                                        })
                                        .collect();
                                    for line in summary_lines {
                                        app.push_chat_line(&line);
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                            }
                        }
                    } else {
                        app.push_chat_line("[thread] Standalone mode (no --state-dir configured).");
                    }
                }
            }
            SlashCommandResult::ModelCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let (Some(provider), Some(tid)) =
                        (parts.next(), app.active_thread_id.clone())
                    {
                        let model = parts.next().unwrap_or("default");
                        match b.thread_switch_model(&srx_proto::ThreadSwitchModelReq {
                            thread_id: tid,
                            provider: provider.to_owned(),
                            model: model.to_owned(),
                            reason: Some("tui /model".to_owned()),
                        }) {
                            Ok(t) => app.push_chat_line(&format!(
                                "[model] {} -> {}/{}",
                                t.id, t.provider, t.model
                            )),
                            Err(e) => app.push_chat_line(&format!("[model] {e}")),
                        }
                    } else {
                        app.push_chat_line("[model] usage: /model <provider> [model]");
                    }
                } else {
                    app.push_chat_line("[model] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::HandoffCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let (Some(provider), Some(tid)) =
                        (parts.next(), app.active_thread_id.clone())
                    {
                        let model = parts.next().unwrap_or("default");
                        match b.thread_handoff(&srx_proto::ThreadHandoffReq {
                            source_thread_id: tid,
                            target_provider: provider.to_owned(),
                            target_model: model.to_owned(),
                            summary: None,
                            create_worktree: false,
                        }) {
                            Ok(resp) => {
                                app.active_thread_id = Some(resp.target_thread.id.clone());
                                app.push_chat_line(&format!(
                                    "[handoff] {} -> {} [{}/{}]",
                                    resp.source_thread_id,
                                    resp.target_thread.id,
                                    resp.target_thread.provider,
                                    resp.target_thread.model
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[handoff] {e}")),
                        }
                    } else {
                        app.push_chat_line("[handoff] usage: /handoff <provider> [model]");
                    }
                } else {
                    app.push_chat_line("[handoff] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::CheckpointCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(tid) = app.active_thread_id.clone() {
                        let turn_index = app
                            .threads
                            .iter()
                            .find(|t| t.id == tid)
                            .map_or(1, |t| t.turn_count.saturating_add(1));
                        let label = (!arg.trim().is_empty()).then(|| arg.trim().to_owned());
                        match b.thread_checkpoint_create(&srx_proto::ThreadCheckpointCreateReq {
                            thread_id: tid,
                            turn_index,
                            label,
                        }) {
                            Ok(cp) => app.push_chat_line(&format!(
                                "[checkpoint] saved {} (turn={}) tree={}",
                                cp.id, cp.turn_index, cp.tree_oid
                            )),
                            Err(e) => app.push_chat_line(&format!("[checkpoint] {e}")),
                        }
                    } else {
                        app.push_chat_line("[checkpoint] no active thread selected");
                    }
                } else {
                    app.push_chat_line("[checkpoint] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::RevertCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let (Some(cp_id), Some(tid)) = (parts.next(), app.active_thread_id.clone()) {
                        let expected_tree_oid = parts.next().map(str::to_owned);
                        match b.thread_checkpoint_revert(&srx_proto::ThreadCheckpointRevertReq {
                            thread_id: tid,
                            checkpoint_id: cp_id.to_owned(),
                            revert_files: true,
                            expected_tree_oid,
                        }) {
                            Ok(r) => app.push_chat_line(&format!(
                                "[revert] {} tree={} files={}",
                                r.checkpoint_id, r.restored_tree_oid, r.reverted_files
                            )),
                            Err(e) => app.push_chat_line(&format!("[revert] {e}")),
                        }
                    } else {
                        app.push_chat_line("[revert] usage: /revert <checkpoint_id> [tree_oid]");
                    }
                } else {
                    app.push_chat_line("[revert] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::CheckpointsCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(tid) = app.active_thread_id.clone() {
                        match b.thread_checkpoint_list(&srx_proto::ThreadCheckpointListReq {
                            thread_id: tid,
                        }) {
                            Ok(list) => {
                                app.push_chat_line(&format!(
                                    "[checkpoints] {} checkpoint(s)",
                                    list.len()
                                ));
                                for cp in list.iter().take(12) {
                                    app.push_chat_line(&format!(
                                        "  {} t{} {} [{}] ({})",
                                        cp.id,
                                        cp.turn_index,
                                        cp.label,
                                        cp.tree_oid,
                                        cp.diff_summary
                                    ));
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[checkpoints] {e}")),
                        }
                    } else {
                        app.push_chat_line("[checkpoints] no active thread selected");
                    }
                } else {
                    app.push_chat_line(
                        "[checkpoints] Standalone mode (no --state-dir configured).",
                    );
                }
            }
            SlashCommandResult::QueueCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(tid) = app.active_thread_id.clone() {
                        match b.thread_queue_list(&srx_proto::ThreadQueueListReq { thread_id: tid })
                        {
                            Ok(list) => {
                                app.push_chat_line(&format!("[queue] {} item(s)", list.len()));
                                for item in list.iter().take(12) {
                                    app.push_chat_line(&format!(
                                        "  {} [{}] {}",
                                        item.id,
                                        item.mode.as_str(),
                                        item.prompt
                                    ));
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[queue] {e}")),
                        }
                    } else {
                        app.push_chat_line("[queue] no active thread selected");
                    }
                } else {
                    app.push_chat_line("[queue] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::CommitCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.splitn(2, ' ');
                    if let (Some(wt_id), Some(msg)) = (parts.next(), parts.next()) {
                        match b.worktree_commit(&srx_proto::WorktreeCommitReq {
                            worktree_id: wt_id.to_owned(),
                            message: msg.trim().to_owned(),
                            stage_all: true,
                        }) {
                            Ok(r) => app.push_chat_line(&format!(
                                "[commit] {} on {} ({})",
                                r.commit_oid, r.branch, r.summary
                            )),
                            Err(e) => app.push_chat_line(&format!("[commit] {e}")),
                        }
                    } else {
                        app.push_chat_line("[commit] usage: /commit <worktree_id> <message>");
                    }
                } else {
                    app.push_chat_line("[commit] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::PushCmd(arg) => {
                if app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
                    app.push_chat_line("[push] Worktree push blocked in AirgapLocal mode.");
                } else {
                    #[cfg(not(unix))]
                    let _ = arg;
                    #[cfg(unix)]
                    if let Some(b) = bridge {
                        let mut parts = arg.split_whitespace();
                        if let Some(wt_id) = parts.next() {
                            let remote = parts.next().map(str::to_owned);
                            match b.worktree_push(&srx_proto::WorktreePushReq {
                                worktree_id: wt_id.to_owned(),
                                remote,
                                set_upstream: false,
                                approval_actor: Some("tui-operator".to_owned()),
                            }) {
                                Ok(r) => app.push_chat_line(&format!(
                                    "[push] {} -> {} ({})",
                                    r.branch, r.remote, r.message
                                )),
                                Err(e) => app.push_chat_line(&format!("[push] {e}")),
                            }
                        } else {
                            app.push_chat_line("[push] usage: /push <worktree_id> [remote]");
                        }
                    } else {
                        app.push_chat_line("[push] Standalone mode (no --state-dir configured).");
                    }
                }
            }
            SlashCommandResult::PrDraftCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let Some(wt_id) = parts.next() {
                        let base_branch = parts
                            .next()
                            .map(str::to_owned)
                            .or_else(|| Some(app.settings_model.default_pr_base_branch.clone()));
                        match b.worktree_pr_draft(&srx_proto::WorktreePrDraftReq {
                            worktree_id: wt_id.to_owned(),
                            base_branch,
                            title: None,
                        }) {
                            Ok(d) => app.push_chat_line(&format!(
                                "[pr] {} ({} -> {}, {} files)",
                                d.title, d.head_branch, d.base_branch, d.files_changed
                            )),
                            Err(e) => app.push_chat_line(&format!("[pr] {e}")),
                        }
                    } else {
                        app.push_chat_line("[pr] usage: /pr <worktree_id> [base_branch]");
                    }
                } else {
                    app.push_chat_line("[pr] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::ConnectCmd(_) => {
                let eff_port = app
                    .settings_model
                    .control_plane_port
                    .saturating_add(app.settings_model.control_plane_port_offset);
                app.push_chat_line(&format!(
                    "[connect] bind=127.0.0.1:{eff_port} pending_devices={} | Run 'srx connect --qr' and approve via 'srx pair approve <id>'.",
                    app.pending_device_approvals
                ));
            }
            SlashCommandResult::ZedCmd(_) | SlashCommandResult::EditorCmd(_) => {}
            SlashCommandResult::DeltaCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    let sub = parts.next().unwrap_or("status");
                    match sub {
                        "status" | "ops" => {
                            if let Ok(snap) = b.fetch_delta_snapshot() {
                                app.zed_delta.apply_daemon_snapshot(&snap);
                                app.push_chat_line(&format!(
                                    "[delta] (srxd) worktree={} ops={} worktrees={} comments={}",
                                    snap.active_worktree_id,
                                    snap.ops.len(),
                                    snap.worktrees.len(),
                                    snap.comments.len()
                                ));
                            }
                        }
                        "fork" => {
                            let name = parts.next().unwrap_or("branch").to_owned();
                            let from_op_id = app
                                .zed_delta
                                .worktrees
                                .get(&app.zed_delta.active_worktree_id)
                                .map_or(0, |w| w.head_op_id);
                            match b.fork_delta_worktree(&srx_proto::DeltaForkReq {
                                name,
                                from_op_id,
                                thread_id: app.zed_delta.active_thread_id.clone(),
                            }) {
                                Ok(wt) => {
                                    let _ = b.switch_delta_worktree(&srx_proto::DeltaSwitchReq {
                                        worktree_id: wt.id.clone(),
                                    });
                                    if let Ok(snap) = b.fetch_delta_snapshot() {
                                        app.zed_delta.apply_daemon_snapshot(&snap);
                                    }
                                    app.push_chat_line(&format!(
                                        "[delta] (srxd) forked virtual worktree {} ({})",
                                        wt.id, wt.name
                                    ));
                                }
                                Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                            }
                        }
                        "switch" => {
                            if let Some(wt_id) = parts.next() {
                                match b.switch_delta_worktree(&srx_proto::DeltaSwitchReq {
                                    worktree_id: wt_id.to_owned(),
                                }) {
                                    Ok(wt) => {
                                        if let Ok(snap) = b.fetch_delta_snapshot() {
                                            app.zed_delta.apply_daemon_snapshot(&snap);
                                        }
                                        app.push_chat_line(&format!(
                                            "[delta] (srxd) active worktree={}",
                                            wt.id
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "rewind" => {
                            if let Some(op_s) = parts.next()
                                && let Ok(target_op_id) = op_s.parse::<u64>()
                            {
                                match b.rewind_delta(&srx_proto::DeltaRewindReq {
                                    worktree_id: app.zed_delta.active_worktree_id.clone(),
                                    target_op_id,
                                }) {
                                    Ok(wt) => {
                                        if let Ok(snap) = b.fetch_delta_snapshot() {
                                            app.zed_delta.apply_daemon_snapshot(&snap);
                                        }
                                        app.push_chat_line(&format!(
                                            "[delta] (srxd) rewound {} to op {}",
                                            wt.id, wt.head_op_id
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "blame" => {
                            if let Some(target) = parts.next()
                                && let Some((file, line_s)) = target.rsplit_once(':')
                                && let Ok(line_1based) = line_s.parse::<usize>()
                            {
                                match b.blame_delta(&srx_proto::DeltaBlameReq {
                                    file_path: file.to_owned(),
                                    line_1based,
                                }) {
                                    Ok(resp) => {
                                        if let Some(op) = resp.op {
                                            app.push_chat_line(&format!(
                                                "[delta] (srxd) blame {file}:{line_1based} -> {} (#{}): {}",
                                                op.author_label, op.op_id, op.summary
                                            ));
                                        } else {
                                            app.push_chat_line(&format!(
                                                "[delta] (srxd) no provenance at {file}:{line_1based}"
                                            ));
                                        }
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "comment" => {
                            if let Some(target) = parts.next()
                                && let Some((file, line_s)) = target.rsplit_once(':')
                                && let Ok(line_1based) = line_s.parse::<usize>()
                            {
                                let body = parts.collect::<Vec<_>>().join(" ");
                                if !body.is_empty() {
                                    match b.comment_delta(&srx_proto::DeltaCommentReq {
                                        action: "add".to_owned(),
                                        comment_id: None,
                                        thread_id: app.zed_delta.active_thread_id.clone(),
                                        file_path: file.to_owned(),
                                        line_1based,
                                        op_id: 0,
                                        author: "tui".to_owned(),
                                        body,
                                        resolved: false,
                                    }) {
                                        Ok(c) => {
                                            if let Ok(snap) = b.fetch_delta_snapshot() {
                                                app.zed_delta.apply_daemon_snapshot(&snap);
                                            }
                                            app.push_chat_line(&format!(
                                                "[delta] (srxd) added comment #{} at {}:{}",
                                                c.id, c.file_path, c.line_1based
                                            ));
                                        }
                                        Err(e) => {
                                            app.push_chat_line(&format!("[delta] (srxd) {e}"))
                                        }
                                    }
                                }
                            }
                        }
                        "resolve" => {
                            if let Some(id_s) = parts.next()
                                && let Ok(comment_id) = id_s.parse::<u64>()
                            {
                                match b.comment_delta(&srx_proto::DeltaCommentReq {
                                    action: "resolve".to_owned(),
                                    comment_id: Some(comment_id),
                                    thread_id: String::new(),
                                    file_path: String::new(),
                                    line_1based: 0,
                                    op_id: 0,
                                    author: String::new(),
                                    body: String::new(),
                                    resolved: true,
                                }) {
                                    Ok(c) => {
                                        if let Ok(snap) = b.fetch_delta_snapshot() {
                                            app.zed_delta.apply_daemon_snapshot(&snap);
                                        }
                                        app.push_chat_line(&format!(
                                            "[delta] (srxd) comment #{} resolved={}",
                                            c.id, c.resolved
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "share" => {
                            if let (Some(thread_id), Some(relay_url)) = (parts.next(), parts.next())
                            {
                                match b.share_delta(&srx_proto::DeltaShareReq {
                                    thread_id: thread_id.to_owned(),
                                    relay_url: relay_url.to_owned(),
                                }) {
                                    Ok(r) => {
                                        app.push_chat_line(&format!("[delta] (srxd) {}", r.link))
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            SlashCommandResult::CollabCmd(arg) => {
                match crate::zed::parse_tui_collab_command(&arg, false) {
                    Err(err) => app.push_chat_line(&format!("[collab] error: {err}")),
                    Ok(action) => {
                        #[cfg(not(unix))]
                        {
                            let _ = action;
                            app.push_chat_line(
                                "[collab] Standalone mode (no --state-dir configured).",
                            );
                        }
                        #[cfg(unix)]
                        if let Some(b) = bridge {
                            match action {
                                crate::zed::TuiCollabAction::Join {
                                    thread_id,
                                    relay_url,
                                } => {
                                    let egress = if relay_url.is_some() {
                                        srx_proto::EgressTier::InternetRelay
                                    } else {
                                        srx_proto::EgressTier::LanVpnMesh
                                    };
                                    match b.collab_join(&srx_proto::CollabJoinReq {
                                        thread_id,
                                        relay_url,
                                        egress,
                                        plane: srx_proto::SocketPlane::Client,
                                        proto_version: srx_proto::ProtoVersion::CURRENT,
                                    }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] joined={} room={} peers={}",
                                            r.joined, r.room_id, r.peer_count
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                                crate::zed::TuiCollabAction::Leave { room_id } => {
                                    match b.collab_leave(&srx_proto::CollabLeaveReq { room_id }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] left={} idle_reap={}",
                                            r.left, r.idle_reap_started
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                                crate::zed::TuiCollabAction::Follow { target_node_id } => {
                                    match b.collab_follow(&srx_proto::CollabFollowReq {
                                        target_node_id,
                                    }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] following={}",
                                            r.following_node_id.is_some()
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                                crate::zed::TuiCollabAction::Voice {
                                    room_id,
                                    muted,
                                    deafened,
                                } => match b.collab_voice_state(&srx_proto::CollabVoiceStateReq {
                                    room_id,
                                    muted,
                                    deafened,
                                }) {
                                    Ok(r) => app.push_chat_line(&format!(
                                        "[collab] muted={} deafened={}",
                                        r.muted, r.deafened
                                    )),
                                    Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                },
                                crate::zed::TuiCollabAction::Cursors { room_id } => {
                                    match b.collab_peer_cursors(&srx_proto::CollabPeerCursorsReq {
                                        room_id,
                                        doc_id: None,
                                    }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] peer_cursors={}",
                                            r.cursors.len()
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                            }
                        } else {
                            app.push_chat_line(
                                "[collab] Standalone mode (no --state-dir configured).",
                            );
                        }
                    }
                }
            }
            SlashCommandResult::ScheduleCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(rest) = arg.strip_prefix("create ") {
                        let parts: Vec<&str> = rest.splitn(6, ' ').collect();
                        if parts.len() == 6 {
                            let cron = parts[..5].join(" ");
                            let prompt = parts[5].trim().to_owned();
                            let repo_root = workspace_root
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            match b.schedule_create(&srx_proto::ScheduleCreateReq {
                                repo_root,
                                cron_expr: Some(cron),
                                one_shot_delay_secs: None,
                                prompt_text: prompt,
                                autonomy_mode: Some(0),
                                egress_tier: Some(0),
                                enabled: true,
                            }) {
                                Ok(rec) => app.push_chat_line(&format!(
                                    "[schedule] created {} ({})",
                                    rec.automation_id, rec.cron_expr
                                )),
                                Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                            }
                        } else {
                            app.push_chat_line(
                                "[schedule] usage: /schedule create <m h dom mon dow> <prompt>",
                            );
                        }
                    } else if let Some(rest) = arg.strip_prefix("toggle ") {
                        let mut parts = rest.splitn(2, ' ');
                        if let (Some(id), Some(flag)) = (parts.next(), parts.next())
                            && let Ok(enabled) = flag.trim().parse::<bool>()
                        {
                            match b.schedule_toggle(&srx_proto::ScheduleToggleReq {
                                automation_id: id.trim().to_owned(),
                                enabled,
                            }) {
                                Ok(rec) => app.push_chat_line(&format!(
                                    "[schedule] {} enabled={}",
                                    rec.automation_id, rec.enabled
                                )),
                                Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                            }
                        } else {
                            app.push_chat_line(
                                "[schedule] usage: /schedule toggle <id> <true|false>",
                            );
                        }
                    } else if let Some(id) = arg.strip_prefix("run ") {
                        match b.schedule_run_now(&srx_proto::ScheduleIdReq {
                            automation_id: id.trim().to_owned(),
                        }) {
                            Ok(rec) => app.push_chat_line(&format!(
                                "[schedule] triggered {}",
                                rec.automation_id
                            )),
                            Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                        }
                    } else if let Some(id) = arg.strip_prefix("delete ") {
                        match b.schedule_delete(&srx_proto::ScheduleIdReq {
                            automation_id: id.trim().to_owned(),
                        }) {
                            Ok(_) => app.push_chat_line("[schedule] deleted task."),
                            Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                        }
                    } else {
                        match b.schedule_list() {
                            Ok(rows) => app.push_chat_line(&format!(
                                "[schedule] {} task(s) registered.",
                                rows.len()
                            )),
                            Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                        }
                    }
                } else {
                    app.push_chat_line("[schedule] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::ForkCmd(arg) => {
                app.push_chat_line(&format!("[fork] requested ({arg})"));
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let isolated = arg.contains("--worktree");
                    match b.session_fork(&srx_proto::SessionForkReq {
                        session_id: "active".to_owned(),
                        turn_index: None,
                        isolated_worktree: isolated,
                        worktree_slug: None,
                    }) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[fork] {} -> {} ({})",
                            r.parent_session_id, r.new_session_id, r.workspace_path
                        )),
                        Err(e) => app.push_chat_line(&format!("[fork] {e}")),
                    }
                }
            }
            SlashCommandResult::LearnCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(sha_raw) = arg.strip_prefix("apply ") {
                        let sha = sha_raw.trim();
                        let Some(draft) = app.last_learn_draft.clone() else {
                            app.push_chat_line("[learn] no pending draft to apply.");
                            return TuiLoopAction::Continue;
                        };
                        match b.learn_apply(&srx_proto::LearnApplyReq {
                            kind: draft.kind,
                            slug: draft.slug,
                            markdown: draft.markdown,
                            confirmed_sha256_hex: sha.to_owned(),
                        }) {
                            Ok(r) => {
                                app.last_learn_draft = None;
                                app.push_chat_line(&format!(
                                    "[learn] applied {} ({} B)",
                                    r.target_rel_path, r.bytes_written
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[learn] {e}")),
                        }
                        return TuiLoopAction::Continue;
                    }
                    let mut parts = arg.splitn(3, ' ');
                    let (Some(kind), Some(slug), Some(summary)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        app.push_chat_line(
                            "[learn] usage: /learn <rule|skill> <slug> <summary> | /learn apply <sha256>",
                        );
                        return TuiLoopAction::Continue;
                    };
                    match b.learn_draft(&srx_proto::LearnDraftReq {
                        kind: kind.to_owned(),
                        slug: slug.to_owned(),
                        title: slug.replace('-', " "),
                        body: summary.to_owned(),
                    }) {
                        Ok(d) => {
                            let short = &d.content_sha256_hex[..d.content_sha256_hex.len().min(12)];
                            app.push_chat_line(&format!(
                                "[learn] draft {} sha256={short} (redactions={})",
                                d.target_rel_path, d.redaction_count
                            ));
                            app.last_learn_draft = Some(d);
                        }
                        Err(e) => app.push_chat_line(&format!("[learn] {e}")),
                    }
                } else {
                    app.push_chat_line(&format!("[learn] draft ready for review: {arg}"));
                }
            }
            SlashCommandResult::GrillMeCmd(arg) => {
                app.push_chat_line(&format!("[grill-me] interview topic: {arg}"));
            }
            SlashCommandResult::TeamworkCmd(_)
            | SlashCommandResult::BoostCmd(_)
            | SlashCommandResult::AskCmd(_)
            | SlashCommandResult::ThinkingCycled(_)
            | SlashCommandResult::AuxTabCycled(_)
            | SlashCommandResult::OpenedIdeWorkbench(_)
            | SlashCommandResult::OpenedEvalGate
            | SlashCommandResult::OpenedIdentity
            | SlashCommandResult::OpenedTool(_)
            | SlashCommandResult::ZenModeToggled(_) => {}
            SlashCommandResult::IdentityCmd(arg) => {
                handle_identity_slash_cmd(app, &arg, bridge);
            }
            SlashCommandResult::PtcCmd(arg) => {
                handle_ptc_slash_cmd(app, &arg, bridge);
            }
            SlashCommandResult::BrowserCmd(arg) => {
                app.push_chat_line(&format!("[browser] {arg}"));
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(url) = arg
                        .strip_prefix("open ")
                        .or_else(|| arg.strip_prefix("nav "))
                    {
                        match b.browser_navigate(&srx_proto::BrowserNavigateReq {
                            profile: "default".to_owned(),
                            url: url.trim().to_owned(),
                            elements: Vec::new(),
                        }) {
                            Ok(v) => app.push_chat_line(&format!("[browser] {v}")),
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if let Some(rest) = arg.strip_prefix("profile") {
                        let profile = rest.trim();
                        let name = if profile.is_empty() {
                            "default".to_owned()
                        } else {
                            profile.to_owned()
                        };
                        match b.browser_open(&srx_proto::BrowserOpenReq {
                            profile: name,
                            user_agent_override: None,
                            preview_proxy_only: true,
                            allow_downloads: false,
                        }) {
                            Ok(v) => app.push_chat_line(&format!("[browser] profile {v}")),
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if arg.trim() == "snapshot" {
                        match b.browser_snapshot(&srx_proto::BrowserSnapshotReq {
                            profile: "default".to_owned(),
                            max_tokens: 1500,
                        }) {
                            Ok(s) => {
                                app.browser_url = s.profile.clone();
                                app.browser_frame_epoch = s.frame_epoch;
                                app.browser_refs = s
                                    .elements
                                    .iter()
                                    .take(64)
                                    .map(|e| crate::app::BrowserTextRef {
                                        handle: e.handle.clone(),
                                        role: e.role.clone(),
                                        accessible_name: e.accessible_name.clone(),
                                    })
                                    .collect();
                                app.push_chat_line(&format!(
                                    "[browser] snapshot {} ref(s) epoch={} profile={}",
                                    s.elements.len(),
                                    s.frame_epoch,
                                    s.profile
                                ));
                                let lines: Vec<String> = app
                                    .browser_refs
                                    .iter()
                                    .take(16)
                                    .map(|r| {
                                        format!(
                                            "[browser] {} [{}] {}",
                                            r.handle, r.role, r.accessible_name
                                        )
                                    })
                                    .collect();
                                for line in lines {
                                    app.push_chat_line(&line);
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if let Some(rest) = arg.strip_prefix("act ") {
                        let mut parts = rest.split_whitespace();
                        if let Some(handle) = parts.next() {
                            let epoch = parts
                                .next()
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(app.browser_frame_epoch);
                            match b.browser_act(&srx_proto::BrowserActReq {
                                profile: "default".to_owned(),
                                target: srx_proto::BrowserElementRefDto {
                                    handle: handle.to_owned(),
                                    frame_epoch: epoch,
                                    role: "button".to_owned(),
                                    accessible_name: String::new(),
                                },
                                action_json: r#"{"kind":"click"}"#.to_owned(),
                            }) {
                                Ok(_) => app.push_chat_line(&format!(
                                    "[browser] acted on {handle} (epoch={epoch})"
                                )),
                                Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                            }
                        } else {
                            app.push_chat_line("[browser] usage: /browser act <@eN> [epoch]");
                        }
                    } else if arg.trim() == "logs" {
                        match b.browser_logs(&srx_proto::BrowserLogsReq {
                            profile: "default".to_owned(),
                        }) {
                            Ok(l) => app.push_chat_line(&format!(
                                "[browser] logs console={} network={}",
                                l.console.len(),
                                l.network.len()
                            )),
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if let Some(rest) = arg.strip_prefix("add-to-chat ") {
                        let mut parts = rest.splitn(2, ' ');
                        if let (Some(handle), Some(epoch_raw)) = (parts.next(), parts.next())
                            && let Ok(frame_epoch) = epoch_raw.trim().parse::<u64>()
                        {
                            match b.browser_add_to_chat(&srx_proto::BrowserAddToChatReq {
                                profile: "default".to_owned(),
                                handle: handle.trim().to_owned(),
                                frame_epoch,
                            }) {
                                Ok(sel) => app.push_chat_line(&format!(
                                    "[browser] attached {}",
                                    sel.element_handle
                                )),
                                Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                            }
                        } else {
                            app.push_chat_line(
                                "[browser] usage: /browser add-to-chat <@eN> <epoch>",
                            );
                        }
                    }
                }
            }
            SlashCommandResult::MediaPreviewCmd(arg) => {
                let rel = arg.trim();
                let Some(root) = workspace_root else {
                    app.push_chat_line("[media] no active workspace root");
                    return TuiLoopAction::Continue;
                };
                let kitty = crate::app::detect_kitty_graphics_support();
                match crate::app::inspect_tui_media_preview(root, rel, kitty) {
                    Ok(summary) => {
                        let dims = match summary.dimensions {
                            Some((w, h)) => format!("{w}x{h}"),
                            None => "n/a".to_owned(),
                        };
                        let mode = if summary.kitty_supported {
                            "kitty-graphics: ready"
                        } else {
                            "exif-metadata-only"
                        };
                        app.push_chat_line(&format!(
                            "[media] {} ({} {dims}, {} B, EXIF: {}, {mode})",
                            summary.rel_path, summary.format, summary.byte_len, summary.exif_note
                        ));
                        app.media_preview = Some(summary);
                    }
                    Err(e) => app.push_chat_line(&format!("[media] {e}")),
                }
            }
        },
    }
    TuiLoopAction::Continue
}

/// Runs the interactive full-screen Ratatui session on the attached terminal.
pub fn run_interactive(opts: &TuiRunOptions) -> io::Result<()> {
    let (resolved, output_cap, icon_mode, cfg_font_profile) = detect_runtime_theme_with_options(
        opts.theme.as_deref(),
        opts.cvd_safe,
        opts.ascii_icons,
        opts.nerd_font,
    );
    let requested_font = opts
        .font_profile
        .as_deref()
        .unwrap_or(cfg_font_profile.as_str());
    let exe_path = env::current_exe().ok();
    let search_dirs = default_sidecar_font_dirs(exe_path.as_deref());
    let resolved_font = resolve_desktop_font_profile(requested_font, &search_dirs);
    enable_raw_mode()?;
    let _guard = RawTerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let kkp_enabled = apply_kkp_attach(&mut stdout, opts.enable_kkp);
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let layout_mode = if opts.mini {
        LayoutMode::Mini
    } else {
        LayoutMode::Minimal
    };
    let mut app = TuiApp::new()
        .with_theme(resolved, output_cap, icon_mode)
        .with_font_profile(resolved_font)
        .with_layout_mode(layout_mode);
    app.esc_timeout_ms = opts.esc_timeout_ms;
    app.kkp_enabled = kkp_enabled;
    let user_surface_cfg = srx_kit::read_user_global_surface_config();
    let env_render_profile = env::var("SRX_RENDER_PROFILE").ok();
    let env_density = env::var("SRX_DENSITY").ok();
    app.apply_density_config(user_surface_cfg.density, env_density.as_deref());
    app.apply_surface_config(user_surface_cfg, env_render_profile.as_deref());
    app.surface_config_path = srx_kit::user_global_surface_config_path();

    let workspace_root = env::current_dir().ok();
    let default_ctx = PathRedactionContext {
        repo_root: workspace_root
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        home_dir: env::var("HOME").ok().filter(|s| !s.is_empty()),
    };

    let mut bridge = opts.state_dir.clone().map(DaemonBridge::new);
    if let Some(b) = bridge.as_mut() {
        let _ = b.sync_into(&mut app);
    }
    let mut last_sync = Instant::now();
    let mut dirty = true;

    loop {
        if let Some(b) = bridge.as_mut()
            && last_sync.elapsed() >= Duration::from_secs(2)
        {
            if b.sync_into(&mut app) {
                dirty = true;
            }
            if let Ok(n) = b.drain_swarm_events_into(
                &mut app,
                &SwarmEventSubscribeRequest {
                    run_id: None,
                    max_events: 16,
                },
                Duration::from_millis(25),
            ) && n > 0
            {
                dirty = true;
            }
            last_sync = Instant::now();
        }
        if dirty {
            terminal.draw(|f| render_app(f, &app))?;
            dirty = false;
        }
        let wait_event = if bridge.is_some() {
            let remaining = Duration::from_secs(2).saturating_sub(last_sync.elapsed());
            event::poll(remaining)?
        } else {
            true
        };
        if wait_event {
            match event::read()? {
                Event::Key(key) => {
                    dirty = true;
                    if handle_key_event(
                        &mut app,
                        key,
                        &default_ctx,
                        workspace_root.as_deref(),
                        bridge.as_ref(),
                    ) == TuiLoopAction::Quit
                    {
                        break;
                    }
                }
                Event::Paste(text) => {
                    dirty = true;
                    handle_paste_event(&mut app, &text);
                }
                Event::Resize(_, _) | Event::Mouse(_) => {
                    dirty = true;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn resolve_user_surface_config_path() -> Option<std::path::PathBuf> {
    srx_kit::user_global_surface_config_path()
}

/// Atomically updates `[surface].density` in `path` while preserving sibling keys and comments.
pub fn write_user_surface_density(
    path: &std::path::Path,
    density: srx_kit::UiDensity,
) -> Result<(), String> {
    srx_kit::write_user_surface_config(
        path,
        srx_kit::UserSurfaceConfig {
            profile: None,
            level_pct: None,
            backdrop_mode: None,
            density: Some(density),
        },
    )
}

/// Atomically updates `[surface].profile` in `path` while preserving comments and other sections.
pub fn write_user_surface_profile(path: &std::path::Path, profile: &str) -> Result<(), String> {
    if profile.chars().any(char::is_control) {
        return Err("profile contains control characters".to_owned());
    }
    let Some(parsed) = srx_kit::SurfaceProfilePref::parse_loose(profile) else {
        return Err(format!(
            "invalid surface profile '{}'",
            profile.trim().to_ascii_lowercase()
        ));
    };
    srx_kit::write_user_surface_config(
        path,
        srx_kit::UserSurfaceConfig {
            profile: Some(parsed),
            level_pct: None,
            backdrop_mode: None,
            density: None,
        },
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MarketplaceSlashAction {
    ListShards { tap: Option<String> },
    Search(srx_proto::MarketSearchReq),
}

pub(crate) fn parse_marketplace_slash_arg(arg: &str) -> MarketplaceSlashAction {
    let mut req = srx_proto::MarketSearchReq {
        limit: Some(16),
        ..srx_proto::MarketSearchReq::default()
    };
    let mut list_shards = false;
    let mut query_parts = Vec::new();
    for tok in arg.split_whitespace() {
        if tok == "shards" {
            list_shards = true;
        } else if let Some(v) = tok.strip_prefix("shard:") {
            if !v.is_empty() {
                req.shard_id = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("class:") {
            if !v.is_empty() {
                req.class = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("facet:") {
            if !v.is_empty() {
                req.facet = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("tap:") {
            if !v.is_empty() {
                req.tap = Some(v.to_owned());
            }
        } else if tok == "all" || tok == "--include-tombstone" {
            req.include_tombstone = true;
        } else {
            query_parts.push(tok);
        }
    }
    if list_shards
        && query_parts.is_empty()
        && req.shard_id.is_none()
        && req.class.is_none()
        && req.facet.is_none()
        && !req.include_tombstone
    {
        return MarketplaceSlashAction::ListShards { tap: req.tap };
    }
    if list_shards {
        query_parts.insert(0, "shards");
    }
    req.query = query_parts.join(" ");
    MarketplaceSlashAction::Search(req)
}

fn format_quota_eta(target_ns: i64, now_ns: i64) -> Option<String> {
    let delta_ns = target_ns.checked_sub(now_ns)?;
    if delta_ns <= 0 {
        return None;
    }
    let total_secs = (delta_ns / 1_000_000_000).max(1);
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        Some(format!("{days}d {hours}h"))
    } else if hours > 0 {
        Some(format!("{hours}h {mins}m"))
    } else if mins > 0 {
        Some(format!("{mins}m {secs}s"))
    } else {
        Some(format!("{secs}s"))
    }
}

fn is_window_actively_exhausted(w: &srx_proto::QuotaWindowStatusDto, now_ns: i64) -> bool {
    if w.reset_at_ns.is_some_and(|reset| reset <= now_ns) {
        return false;
    }
    matches!((w.remaining_requests, w.limit_requests), (Some(0), Some(lim)) if lim > 0)
        || matches!((w.remaining_tokens, w.limit_tokens), (Some(0), Some(lim)) if lim > 0)
}

fn format_pool_exhaustion_line(
    pool: &srx_proto::PoolStatusResp,
    summary: Option<&srx_proto::QuotaSummaryResp>,
    now_ns: i64,
) -> Option<String> {
    if pool.accounts.is_empty() {
        return None;
    }
    let mut quarantined = 0usize;
    let mut cooldown = 0usize;
    let mut reauth = 0usize;
    let mut draining = 0usize;
    let mut exhausted = 0usize;
    let mut earliest_ns: Option<i64> = None;

    for acct in &pool.accounts {
        let acct_windows: Vec<_> = summary
            .map(|s| {
                s.windows
                    .iter()
                    .filter(|w| w.account_fp == acct.account_fp)
                    .collect()
            })
            .unwrap_or_default();
        let any_window_exhausted = acct_windows
            .iter()
            .any(|w| is_window_actively_exhausted(w, now_ns));
        let in_future_cooldown = acct.cooldown_until_ns.is_some_and(|cd| cd > now_ns);

        if acct.status == "active" && !acct.draining && !any_window_exhausted && !in_future_cooldown
        {
            return None;
        }
        let manual_only = match acct.status.as_str() {
            "quarantined" => {
                quarantined += 1;
                true
            }
            "reauth_required" => {
                reauth += 1;
                true
            }
            "cooldown" => {
                cooldown += 1;
                false
            }
            _ if in_future_cooldown => {
                cooldown += 1;
                false
            }
            _ if acct.draining => {
                draining += 1;
                true
            }
            _ => {
                exhausted += 1;
                false
            }
        };
        if !manual_only {
            let mut acct_recovery_ns: Option<i64> = None;
            if let Some(cd) = acct.cooldown_until_ns
                && cd > now_ns
            {
                acct_recovery_ns = Some(acct_recovery_ns.map_or(cd, |cur| cur.max(cd)));
            }
            for w in &acct_windows {
                if is_window_actively_exhausted(w, now_ns)
                    && let Some(reset) = w.reset_at_ns
                    && reset > now_ns
                {
                    acct_recovery_ns = Some(acct_recovery_ns.map_or(reset, |cur| cur.max(reset)));
                }
            }
            if let Some(rec) = acct_recovery_ns {
                earliest_ns = Some(earliest_ns.map_or(rec, |cur| cur.min(rec)));
            }
        }
    }

    let mut parts = Vec::new();
    if cooldown > 0 {
        parts.push(format!("{cooldown} cooldown"));
    }
    if quarantined > 0 {
        parts.push(format!("{quarantined} quarantined"));
    }
    if reauth > 0 {
        parts.push(format!("{reauth} re-auth"));
    }
    if draining > 0 {
        parts.push(format!("{draining} draining"));
    }
    if exhausted > 0 {
        parts.push(format!("{exhausted} exhausted"));
    }
    let breakdown = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    let eta_suffix = earliest_ns
        .and_then(|t| format_quota_eta(t, now_ns))
        .map(|eta| format!(" · earliest reset in {eta}"))
        .unwrap_or_default();
    Some(format!(
        "All {} accounts unavailable{breakdown}{eta_suffix}",
        pool.accounts.len()
    ))
}

fn validate_tui_hex_64(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.to_ascii_uppercase().contains("SRX-RK1-") {
        return Err("refusing recovery-kit text in identity identifier");
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("identifier must be 64 ASCII hex characters");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_tui_identity_label(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("label must be 1..=64 bytes");
    }
    if trimmed.to_ascii_uppercase().contains("SRX-RK1-") {
        return Err("refusing recovery-kit text in label");
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    }) {
        return Err("label contains disallowed control or bidi characters");
    }
    Ok(trimmed.to_owned())
}

fn parse_tui_surface_kind(raw: &str) -> Result<srx_proto::SurfaceKind, &'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cli" => Ok(srx_proto::SurfaceKind::Cli),
        "tui" => Ok(srx_proto::SurfaceKind::Tui),
        "desktop" | "desktop-gui" => Ok(srx_proto::SurfaceKind::DesktopGui),
        "web" => Ok(srx_proto::SurfaceKind::Web),
        "mobile" => Ok(srx_proto::SurfaceKind::Mobile),
        "tablet" => Ok(srx_proto::SurfaceKind::Tablet),
        "tv" | "tv-kiosk" => Ok(srx_proto::SurfaceKind::TvKiosk),
        _ => Err("surface must be cli|tui|desktop|web|mobile|tablet|tv"),
    }
}

fn parse_ptc_session_id_hex(raw: &str) -> Result<srx_proto::SessionId, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("session_id must be 32 hex characters".to_owned());
    }
    let mut bytes = [0u8; 16];
    let raw_bytes = trimmed.as_bytes();
    for (idx, slot) in bytes.iter_mut().enumerate() {
        let pair = core::str::from_utf8(&raw_bytes[idx * 2..idx * 2 + 2])
            .map_err(|_| "session_id must be ASCII hex".to_owned())?;
        *slot =
            u8::from_str_radix(pair, 16).map_err(|_| "session_id must be valid hex".to_owned())?;
    }
    if bytes == [0u8; 16] {
        return Err("session_id must be non-zero".to_owned());
    }
    Ok(srx_proto::SessionId(bytes))
}

fn resolve_tui_ptc_session_id(
    app: &TuiApp,
    explicit: Option<&str>,
) -> Result<srx_proto::SessionId, String> {
    if let Some(raw) = explicit {
        return parse_ptc_session_id_hex(raw);
    }
    if let Some(ref active) = app.active_chat_session_id
        && let Ok(sid) = parse_ptc_session_id_hex(active)
    {
        return Ok(sid);
    }
    if let Some(sid) = app
        .ptc_trace
        .as_ref()
        .and_then(|vm| vm.rollback_action.as_ref())
        .map(|act| act.session_id)
        .filter(|s| s.0 != [0u8; 16])
    {
        return Ok(sid);
    }
    Err("missing session_id; pass 32-hex session_id".to_owned())
}

fn format_offline_ptc_status(app: &TuiApp) -> String {
    let Some(vm) = app.ptc_trace.as_ref() else {
        return "[ptc] No active Code Mode trace.".to_owned();
    };
    let approval = if vm.can_approve() { "yes" } else { "no" };
    let rollback_paths = vm
        .rollback_action
        .as_ref()
        .map_or(0usize, |act| act.paths.len());
    format!(
        "[ptc] Offline trace: {} steps={} approval_pending={approval} rollback_paths={rollback_paths}",
        vm.status_pill.badge_text,
        vm.steps.len()
    )
}

/// Handles `/ptc <subcmd>` operator controls over Client-plane IPC without losing offline state.
pub(crate) fn handle_ptc_slash_cmd(app: &mut TuiApp, arg: &str, bridge: Option<&DaemonBridge>) {
    const USAGE: &str = "[ptc] Usage: /ptc <status [exec_id]|approve [session_hex]|deny [session_hex]|undo|span <step> [session_hex]|cancel <exec_id> [session_hex]>";
    #[cfg(not(unix))]
    let _ = bridge;

    let parts: Vec<&str> = arg.split_whitespace().collect();
    match parts.as_slice() {
        [] | ["status"] | ["status", _] => {
            let exec_id = match parts.get(1) {
                Some(raw) => match raw.parse::<u64>() {
                    Ok(v) if v != 0 => Some(v),
                    _ => {
                        app.push_chat_line("[ptc] exec_id must be a positive integer.");
                        return;
                    }
                },
                None => None,
            };
            #[cfg(unix)]
            if let Some(b) = bridge {
                match b.ptc_status(&srx_proto::PtcStatusReq { exec_id }) {
                    Ok(rep) => app.push_chat_line(&format!(
                        "[ptc] workers={}/{} ops={} calls={} peak_heap={} B",
                        rep.active_workers,
                        rep.max_workers,
                        rep.vm_ops_used,
                        rep.host_calls_used,
                        rep.peak_heap_bytes
                    )),
                    Err(e) => app.push_chat_line(&format!("[ptc] status failed: {e}")),
                }
                return;
            }
            app.push_chat_line(&format_offline_ptc_status(app));
        }
        ["approve"] | ["approve", _] | ["deny"] | ["deny", _] => {
            let approved = parts[0] == "approve";
            let sid = match resolve_tui_ptc_session_id(app, parts.get(1).copied()) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[ptc] {msg}"));
                    return;
                }
            };
            if !app
                .ptc_trace
                .as_ref()
                .is_some_and(srx_kit::PtcTraceViewModel::can_approve)
            {
                app.push_chat_line("[ptc] No pending Code Mode approval.");
                return;
            }
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected; approval stays pending.");
                    return;
                };
                let Some(req) = app.take_ptc_resume_request(sid, approved) else {
                    app.push_chat_line("[ptc] No pending Code Mode approval.");
                    return;
                };
                match b.ptc_resume(&req) {
                    Ok(rep) => {
                        app.apply_ptc_run_rep(&rep);
                        let badge = app
                            .ptc_trace
                            .as_ref()
                            .map_or("OK", |vm| vm.status_pill.badge_text.as_str());
                        app.push_chat_line(&format!("[ptc] Resume completed: {badge}"));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] resume failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (sid, approved);
                app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
            }
        }
        ["undo"] | ["rollback"] => {
            if !app
                .ptc_trace
                .as_ref()
                .is_some_and(srx_kit::PtcTraceViewModel::can_rollback)
            {
                app.push_chat_line("[ptc] No reversible Code Mode rollback handle.");
                return;
            }
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected; rollback handle kept.");
                    return;
                };
                let Some(req) = app.take_ptc_rollback_request() else {
                    app.push_chat_line("[ptc] No reversible Code Mode rollback handle.");
                    return;
                };
                match b.ptc_rollback(&req) {
                    Ok(rep) => {
                        let count = rep.rolled_back_paths.len();
                        let joined = rep.rolled_back_paths.join(", ");
                        app.push_chat_line(&format!("[ptc] Rolled back {count} path(s): {joined}"));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] rollback failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
        }
        ["span", idx_str] | ["span", idx_str, _] => {
            let Ok(step_index) = idx_str.parse::<u32>() else {
                app.push_chat_line("[ptc] step index must be a non-negative integer.");
                return;
            };
            let sid = match resolve_tui_ptc_session_id(app, parts.get(2).copied()) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[ptc] {msg}"));
                    return;
                }
            };
            let Some(req) = app.build_ptc_read_span_request(sid, step_index) else {
                app.push_chat_line("[ptc] Step has no spilled CAS output slot.");
                return;
            };
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected.");
                    return;
                };
                match b.ptc_read_span(&req) {
                    Ok(rep) => {
                        if let Some(vm) = app.ptc_trace.as_mut() {
                            vm.apply_cas_span(req.slot_id, &rep.data_utf8, !rep.eof);
                        }
                        app.push_chat_line(&format!(
                            "[ptc] Loaded span for step #{step_index} ({} B, eof={}).",
                            rep.data_utf8.len(),
                            rep.eof
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] read-span failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = req;
                app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
            }
        }
        ["cancel", exec_str] | ["cancel", exec_str, _] => {
            let Ok(exec_id) = exec_str.parse::<u64>() else {
                app.push_chat_line("[ptc] exec_id must be a positive integer.");
                return;
            };
            if exec_id == 0 {
                app.push_chat_line("[ptc] exec_id must be a positive integer.");
                return;
            }
            let sid = match resolve_tui_ptc_session_id(app, parts.get(2).copied()) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[ptc] {msg}"));
                    return;
                }
            };
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected.");
                    return;
                };
                match b.ptc_cancel(&srx_proto::PtcCancelReq {
                    exec_id,
                    session_id: sid,
                }) {
                    Ok(()) => {
                        app.push_chat_line(&format!("[ptc] Cancelled Code Mode run #{exec_id}."));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] cancel failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (exec_id, sid);
                app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
            }
        }
        _ => app.push_chat_line(USAGE),
    }
}

/// Handles `/id <subcmd>` identity management actions with strict validation and `AirgapLocal` guards.
pub(crate) fn handle_identity_slash_cmd(
    app: &mut TuiApp,
    arg: &str,
    bridge: Option<&DaemonBridge>,
) {
    let parts: Vec<&str> = arg.split_whitespace().collect();
    match parts.as_slice() {
        ["add", hex, label] | ["add", hex, label, _] => {
            let node_id_hex = match validate_tui_hex_64(hex) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let device_label = match validate_tui_identity_label(label) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let surface_kind = if let Some(raw_surface) = parts.get(3) {
                match parse_tui_surface_kind(raw_surface) {
                    Ok(s) => s,
                    Err(msg) => {
                        app.push_chat_line(&format!("[id] {msg}"));
                        return;
                    }
                }
            } else {
                srx_proto::SurfaceKind::DesktopGui
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.add_identity_device(&srx_proto::IdDeviceAddReq {
                node_id_hex,
                device_label,
                surface_kind,
                vault_mask: None,
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Enrolled device {} ({}).",
                    resp.device.device_label,
                    &resp.device.node_id_hex[..resp.device.node_id_hex.len().min(12)]
                )),
                Err(e) => app.push_chat_line(&format!("[id] add failed: {e}")),
            }
        }
        ["revoke", hex] => {
            let node_id_hex = match validate_tui_hex_64(hex) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.revoke_identity_device(&srx_proto::IdDeviceRevokeReq {
                node_id_hex,
                reason: Some("revoked-from-tui".to_owned()),
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Revoked device {}.",
                    &resp.revoked_node_id_hex[..resp.revoked_node_id_hex.len().min(12)]
                )),
                Err(e) => app.push_chat_line(&format!("[id] revoke failed: {e}")),
            }
        }
        ["link-tv", code, label] => {
            let pairing_code = code.trim();
            if pairing_code.is_empty()
                || pairing_code.len() > 64
                || pairing_code.to_ascii_uppercase().contains("SRX-RK1-")
                || pairing_code.chars().any(char::is_control)
            {
                app.push_chat_line("[id] invalid TV pairing code.");
                return;
            }
            let device_label = match validate_tui_identity_label(label) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.link_identity_tv(&srx_proto::IdLinkTvReq {
                pairing_code: pairing_code.to_owned(),
                device_label,
                tv_node_id_hex: None,
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Linked read-only TV {} (vault_mask={}).",
                    &resp.tv_node_id_hex[..resp.tv_node_id_hex.len().min(12)],
                    resp.vault_mask
                )),
                Err(e) => app.push_chat_line(&format!("[id] link-tv failed: {e}")),
            }
        }
        ["fed", "revoke", hex] => {
            let attestation_id_hex = match validate_tui_hex_64(hex) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.revoke_identity_federation(&srx_proto::IdFederationRevokeReq {
                attestation_id_hex,
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Revoked federation binding {} (revoked={}).",
                    &resp.attestation_id_hex[..resp.attestation_id_hex.len().min(12)],
                    resp.revoked
                )),
                Err(e) => app.push_chat_line(&format!("[id] fed revoke failed: {e}")),
            }
        }
        ["fed", "bind", ..] => {
            if app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
                app.push_chat_line("[id] Federation bind blocked under AirgapLocal.");
                return;
            }
            app.push_chat_line("[id] Run `srx id fed bind` with verified JWT and JWKS file paths.");
        }
        _ => {
            app.push_chat_line(
                "[id] Usage: /id [add <hex64> <label> [surface] | revoke <hex64> | link-tv <code> <label> | fed revoke <hex64>]",
            );
        }
    }
}

#[cfg(test)]
mod sublime_runtime_tests {
    use super::*;

    #[test]
    fn parse_marketplace_slash_arg_handles_multitap_and_shards() {
        assert_eq!(
            parse_marketplace_slash_arg("shards"),
            MarketplaceSlashAction::ListShards { tap: None }
        );
        assert_eq!(
            parse_marketplace_slash_arg("shards tap:shulni"),
            MarketplaceSlashAction::ListShards {
                tap: Some("shulni".to_owned())
            }
        );
        assert_eq!(
            parse_marketplace_slash_arg("tap:prangri shards"),
            MarketplaceSlashAction::ListShards {
                tap: Some("prangri".to_owned())
            }
        );
        assert_eq!(
            parse_marketplace_slash_arg("tap:shulni shard:themes-p0 facet:theme all dark"),
            MarketplaceSlashAction::Search(srx_proto::MarketSearchReq {
                query: "dark".to_owned(),
                tap: Some("shulni".to_owned()),
                shard_id: Some("themes-p0".to_owned()),
                facet: Some("theme".to_owned()),
                class: None,
                limit: Some(16),
                include_tombstone: true,
            })
        );
        assert_eq!(
            parse_marketplace_slash_arg(""),
            MarketplaceSlashAction::Search(srx_proto::MarketSearchReq {
                limit: Some(16),
                ..srx_proto::MarketSearchReq::default()
            })
        );
    }

    #[test]
    fn kkp_attach_detach_esc_timeout_and_editor_tab_isolation() {
        assert_eq!(resolve_esc_timeout(0), Duration::from_millis(0));
        assert_eq!(
            resolve_esc_timeout(crate::editor::DEFAULT_ESC_TIMEOUT_MS),
            Duration::from_millis(50)
        );
        let mut buf = Vec::new();
        assert!(apply_kkp_attach(&mut buf, true));
        assert!(apply_kkp_attach(&mut buf, false));
        assert!(!buf.is_empty());

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.active_pane = crate::app::TuiPane::Editor;
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        // Tab stays inside Editor and inserts literal '\t' instead of cycling pane.
        assert_eq!(app.active_pane, crate::app::TuiPane::Editor);
        assert_eq!(app.editor.text(), "\t");

        // Shift+Tab (BackTab) exits Editor focus to the next pane.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
            &ctx,
            None,
            None,
        );
        assert_ne!(app.active_pane, crate::app::TuiPane::Editor);
    }

    #[test]
    fn thread_provider_filter_defaults_to_all_and_persists_via_slash_command() {
        let mut app = TuiApp::new();
        assert_eq!(app.thread_provider_filter, "all");
        let ctx = PathRedactionContext::default();
        let _ = dispatch_submitted_line(&mut app, "/thread filter codex", &ctx, None, None);
        assert_eq!(app.thread_provider_filter, "codex");
        let _ = dispatch_submitted_line(&mut app, "/thread filter all", &ctx, None, None);
        assert_eq!(app.thread_provider_filter, "all");
    }

    #[test]
    fn inline_edit_slash_commands_fail_closed_offline_and_accept_staged() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        let _ = dispatch_submitted_line(&mut app, "/edit add docs", &ctx, None, None);
        assert_eq!(
            app.editor.inline_edit.as_ref().map(|s| s.status),
            Some(srx_editor::InlineCommandStatus::Failed)
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("Unavailable offline"))
        );

        let _ = dispatch_submitted_line(&mut app, "/edit-reject", &ctx, None, None);
        assert!(app.editor.inline_edit.is_none());

        assert!(app.editor.open_inline_edit("doc").is_ok());
        assert!(
            app.editor
                .stage_inline_edit_reanchored("/// Doc.\n".to_owned())
                .is_ok()
        );
        let _ = dispatch_submitted_line(&mut app, "/edit-accept", &ctx, None, None);
        assert!(app.editor.text().contains("/// Doc."));
    }

    #[test]
    fn quota_eta_and_pool_exhaustion_formatting() {
        assert_eq!(format_quota_eta(100, 100), None);
        assert_eq!(
            format_quota_eta(46_000_000_000, 1_000_000_000).as_deref(),
            Some("45s")
        );
        assert_eq!(
            format_quota_eta(253_000_000_000, 1_000_000_000).as_deref(),
            Some("4m 12s")
        );
        assert_eq!(
            format_quota_eta(8_101_000_000_000, 1_000_000_000).as_deref(),
            Some("2h 15m")
        );
        assert_eq!(
            format_quota_eta(273_601_000_000_000, 1_000_000_000).as_deref(),
            Some("3d 4h")
        );

        let now_ns = 1_000_000_000i64;
        let healthy = srx_proto::PoolStatusResp {
            quota_revision: 1,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp1111111111".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "active".to_owned(),
                draining: false,
                reason_code: None,
                consecutive_faults: 0,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: None,
                updated_ns: now_ns,
            }],
        };
        assert_eq!(format_pool_exhaustion_line(&healthy, None, now_ns), None);

        let exhausted = srx_proto::PoolStatusResp {
            quota_revision: 2,
            accounts: vec![
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp1111111111".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: Some("429_rate_limit".to_owned()),
                    consecutive_faults: 2,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 840_000_000_000),
                    updated_ns: now_ns,
                },
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp2222222222".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "team".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "reauth_required".to_owned(),
                    draining: false,
                    reason_code: Some("401_expired".to_owned()),
                    consecutive_faults: 3,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: None,
                    updated_ns: now_ns,
                },
            ],
        };
        let line = format_pool_exhaustion_line(&exhausted, None, now_ns)
            .unwrap_or_else(|| panic!("expected exhaustion line"));
        assert!(line.contains("All 2 accounts unavailable"));
        assert!(line.contains("1 cooldown"));
        assert!(line.contains("1 re-auth"));
        assert!(line.contains("14m 0s"));

        let sec = 1_000_000_000i64;
        // Single exhausted window alongside healthy window marks pool exhausted with 3h ETA (not 2m).
        let one_acct_pool = srx_proto::PoolStatusResp {
            quota_revision: 3,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp_a".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "a".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "active".to_owned(),
                draining: false,
                reason_code: None,
                consecutive_faults: 0,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: None,
                updated_ns: now_ns,
            }],
        };
        let mixed_windows = srx_proto::QuotaSummaryResp {
            quota_revision: 3,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp_a".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![
                srx_proto::QuotaWindowStatusDto {
                    account_fp: "fp_a".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "a".to_owned(),
                    window_kind: "rolling_5h".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: false,
                    limit_requests: Some(100),
                    remaining_requests: Some(0),
                    limit_tokens: Some(100_000),
                    remaining_tokens: Some(0),
                    reset_at_ns: Some(now_ns + 3 * 3600 * sec),
                    staleness_ms: 0,
                    updated_ns: now_ns,
                },
                srx_proto::QuotaWindowStatusDto {
                    account_fp: "fp_a".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "a".to_owned(),
                    window_kind: "rolling_7d".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: false,
                    limit_requests: Some(1_000),
                    remaining_requests: Some(500),
                    limit_tokens: Some(1_000_000),
                    remaining_tokens: Some(500_000),
                    reset_at_ns: Some(now_ns + 120 * sec),
                    staleness_ms: 0,
                    updated_ns: now_ns,
                },
            ],
        };
        let mixed_line = format_pool_exhaustion_line(&one_acct_pool, Some(&mixed_windows), now_ns)
            .unwrap_or_else(|| panic!("expected exhaustion for single empty window"));
        assert!(
            mixed_line.contains("earliest reset in 3h 0m"),
            "got: {mixed_line}"
        );

        // Expired zero-remaining window does not mark an active account exhausted.
        let expired_windows = srx_proto::QuotaSummaryResp {
            windows: vec![srx_proto::QuotaWindowStatusDto {
                reset_at_ns: Some(now_ns),
                ..mixed_windows.windows[0].clone()
            }],
            ..mixed_windows.clone()
        };
        assert_eq!(
            format_pool_exhaustion_line(&one_acct_pool, Some(&expired_windows), now_ns),
            None
        );

        // Manual-only (reauth_required/quarantined) accounts must not inject misleading ETA.
        let manual_pool = srx_proto::PoolStatusResp {
            quota_revision: 4,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp_m".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "m".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "reauth_required".to_owned(),
                draining: false,
                reason_code: Some("401".to_owned()),
                consecutive_faults: 3,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: None,
                updated_ns: now_ns,
            }],
        };
        let manual_windows = srx_proto::QuotaSummaryResp {
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "fp_m".to_owned(),
                reset_at_ns: Some(now_ns + 60 * sec),
                ..mixed_windows.windows[0].clone()
            }],
            ..mixed_windows.clone()
        };
        let manual_line = format_pool_exhaustion_line(&manual_pool, Some(&manual_windows), now_ns)
            .unwrap_or_else(|| panic!("expected manual exhaustion line"));
        assert!(
            !manual_line.contains("earliest reset"),
            "got: {manual_line}"
        );

        // Per-account max (cooldown +10m vs window +2h => 2h) folded with pool-wide min (15m => 15m).
        let two_acct = srx_proto::PoolStatusResp {
            quota_revision: 5,
            accounts: vec![
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp_1".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "one".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: None,
                    consecutive_faults: 1,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 600 * sec),
                    updated_ns: now_ns,
                },
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp_2".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "two".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: None,
                    consecutive_faults: 1,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 900 * sec),
                    updated_ns: now_ns,
                },
            ],
        };
        let one_win = srx_proto::QuotaSummaryResp {
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "fp_1".to_owned(),
                reset_at_ns: Some(now_ns + 2 * 3600 * sec),
                ..mixed_windows.windows[0].clone()
            }],
            ..mixed_windows
        };
        let multi_line_single = format_pool_exhaustion_line(
            &srx_proto::PoolStatusResp {
                quota_revision: 5,
                accounts: vec![two_acct.accounts[0].clone()],
            },
            Some(&one_win),
            now_ns,
        )
        .unwrap_or_else(|| panic!("expected single-acct multi-timer line"));
        assert!(
            multi_line_single.contains("earliest reset in 2h 0m"),
            "got: {multi_line_single}"
        );

        let multi_line_pool = format_pool_exhaustion_line(&two_acct, Some(&one_win), now_ns)
            .unwrap_or_else(|| panic!("expected two-acct line"));
        assert!(
            multi_line_pool.contains("earliest reset in 15m 0s"),
            "got: {multi_line_pool}"
        );
    }

    #[test]
    fn identity_slash_commands_validate_inputs_and_enforce_airgap() {
        let mut app = TuiApp::new();
        // Bare /id keeps opening the read-only overlay.
        assert_eq!(
            app.handle_slash_command("/id", srx_kernel::PathRedactionContext::default()),
            SlashCommandResult::OpenedIdentity
        );
        // Subcommand routes through IdentityCmd.
        let hex = "ab".repeat(32);
        assert_eq!(
            app.handle_slash_command(
                &format!("/id revoke {hex}"),
                srx_kernel::PathRedactionContext::default(),
            ),
            SlashCommandResult::IdentityCmd(format!("revoke {hex}"))
        );

        handle_identity_slash_cmd(&mut app, "revoke short", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("64 ASCII hex"))
        );

        handle_identity_slash_cmd(&mut app, "revoke srx-rk1-secret", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("recovery-kit"))
        );

        app.set_airgap_posture(
            srx_proto::EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        );
        handle_identity_slash_cmd(&mut app, "fed bind https://idp.example.com", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("AirgapLocal"))
        );

        app.set_airgap_posture(
            srx_proto::EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        );
        handle_identity_slash_cmd(&mut app, "fed bind https://idp.example.com", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("srx id fed bind"))
        );

        for cmd in [
            format!("add {hex} tablet-1 tablet"),
            format!("revoke {hex}"),
            "link-tv PAIR-1234 living-room-tv".to_owned(),
            format!("fed revoke {hex}"),
        ] {
            handle_identity_slash_cmd(&mut app, &cmd, None);
            assert!(
                app.chat_lines
                    .last()
                    .is_some_and(|l| l.contains("Daemon not connected")),
                "expected valid command `{cmd}` to reach daemon guard"
            );
        }
    }

    #[test]
    fn ptc_slash_cmd_offline_guards_preserve_state() {
        let mut app = TuiApp::new();
        handle_ptc_slash_cmd(&mut app, "help", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("Usage: /ptc"))
        );

        handle_ptc_slash_cmd(&mut app, "status", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("No active Code Mode trace"))
        );

        handle_ptc_slash_cmd(&mut app, "approve not-hex", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("32 hex characters"))
        );

        handle_ptc_slash_cmd(&mut app, "approve 00000000000000000000000000000000", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("non-zero"))
        );

        let sid = srx_proto::SessionId([0xab; 16]);
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x11; 16],
                approval_nonce: [0x22; 32],
                tool_name: "deploy".to_owned(),
                server_id: None,
                resource_path: "prod".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "confirm".to_owned(),
                expires_ns: 99,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 9,
                script_sha256: srx_proto::ContentDigest([0x33; 32]),
                vm_ops_used: 10,
                host_calls_used: 1,
                peak_heap_bytes: 512,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::VerifiedArtifact,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: Vec::new(),
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 9,
                    session_id: sid,
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/lib.rs".to_owned(),
                        pre_digest: None,
                        post_digest: None,
                    }],
                }),
            },
        };
        app.apply_ptc_run_rep(&rep);

        handle_ptc_slash_cmd(&mut app, "status", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("Offline trace:") && l.contains("rollback_paths=1"))
        );

        handle_ptc_slash_cmd(&mut app, "approve", None);
        assert!(app.has_pending_approval());
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("stays pending"))
        );

        handle_ptc_slash_cmd(&mut app, "undo", None);
        assert!(app.diff_review.active_toast.is_some());
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("rollback handle kept"))
        );
    }
}
