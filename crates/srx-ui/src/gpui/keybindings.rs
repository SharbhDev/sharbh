//! Modal and CUA keyboard dispatch for [`SharbhDesktopView`]
//! (`design/reliability.md` Phase 3).

use crate::gpui_app::{InputTarget, MAX_INPUT_BUF_BYTES, SharbhDesktopView};
use crate::terminal::encode_keystroke_with_alt;
use crate::workspace::DEFAULT_EDITOR_PAGE_LINES;
use crate::zed_delta::UiDeltaAuthor;
use gpui::ScrollStrategy;
use srx_editor::{KeymapMode, ModalEngine, ModalKey, TextBuffer};
use srx_kit::DpadDir;

fn event_matches_sublime_rule(
    rule_chord: &str,
    lower_key: &str,
    ctrl: bool,
    platform: bool,
    shift: bool,
    alt: bool,
) -> bool {
    if srx_kit::SafetyCapsuleLock::is_reserved_safety_chord(rule_chord) {
        return false;
    }
    let event_key = if lower_key == "escape" {
        "esc"
    } else {
        lower_key
    };
    let mut need_primary = false;
    let mut need_ctrl = false;
    let mut need_alt = false;
    let mut need_shift = false;
    let mut rule_key: Option<&str> = None;
    for raw_part in rule_chord.split('+') {
        let part = raw_part.trim();
        if part.is_empty() {
            return false;
        }
        let lower = part.to_ascii_lowercase();
        match lower.as_str() {
            "primary" | "super" | "cmd" | "meta" => need_primary = true,
            "ctrl" | "control" => need_ctrl = true,
            "alt" | "option" => need_alt = true,
            "shift" => need_shift = true,
            _ => {
                if rule_key.is_some() {
                    return false;
                }
                rule_key = Some(if lower == "escape" { "esc" } else { part });
            }
        }
    }
    let Some(rk) = rule_key else {
        return false;
    };
    if !rk.eq_ignore_ascii_case(event_key) {
        return false;
    }
    if need_primary && !(ctrl || platform) {
        return false;
    }
    if need_ctrl && !ctrl {
        return false;
    }
    if need_alt && !alt {
        return false;
    }
    if need_shift && !shift {
        return false;
    }
    if alt && !need_alt {
        return false;
    }
    if shift && !need_shift {
        return false;
    }
    if ctrl && !(need_ctrl || need_primary) {
        return false;
    }
    if platform && !need_primary {
        return false;
    }
    true
}

impl SharbhDesktopView {
    /// Processes a single normalized keystroke for interactive tabs and shortcuts.
    ///
    /// Returns `true` when state changed or the keystroke was consumed.
    pub fn handle_key_input(
        &mut self,
        key: &str,
        key_char: Option<&str>,
        ctrl: bool,
        platform: bool,
    ) -> bool {
        self.handle_key_input_with_modifiers(key, key_char, ctrl, platform, false)
    }

    /// Processes a normalized keystroke including `Shift` for workspace and editor shortcuts.
    ///
    /// Returns `true` when state changed or the keystroke was consumed.
    pub fn handle_key_input_with_modifiers(
        &mut self,
        key: &str,
        key_char: Option<&str>,
        ctrl: bool,
        platform: bool,
        shift: bool,
    ) -> bool {
        self.handle_key_input_full(key, key_char, ctrl, platform, shift, false)
    }

    fn pending_capsule_items(&self) -> Vec<(bool, String)> {
        let live = self.shell.live_state();
        let mut items = Vec::new();
        for ap in &live.approvals {
            if ap.status == "pending" {
                items.push((true, ap.id.clone()));
            }
        }
        for gate in &live.gates {
            if gate.status == srx_proto::GateStatus::Open {
                items.push((false, gate.id.clone()));
            }
        }
        items
    }

    /// Processes a normalized keystroke including `Shift` and `Alt` (`Alt+A` approval capsule).
    pub fn handle_key_input_full(
        &mut self,
        key: &str,
        key_char: Option<&str>,
        ctrl: bool,
        platform: bool,
        shift: bool,
        alt: bool,
    ) -> bool {
        let lower_key = key.to_ascii_lowercase();
        self.shell.focus_modality = srx_kit::FocusModality::Keyboard;

        // Read-only TV kiosk permits directional D-pad navigation and read-only search focus (`INV-SURF-10`).
        if self.shell.is_kiosk_tv() {
            if !ctrl && !platform && !alt {
                let dir = match lower_key.as_str() {
                    "up" => Some(DpadDir::Up),
                    "down" => Some(DpadDir::Down),
                    "left" => Some(DpadDir::Left),
                    "right" => Some(DpadDir::Right),
                    _ => None,
                };
                if let Some(d) = dir {
                    let _ = self.navigate_tv_dpad(d);
                    return true;
                }
            }
            let is_read_only_search = (ctrl || platform) && !alt && lower_key == "f";
            if !is_read_only_search {
                return false;
            }
        }

        // Cmd+Shift+J / Ctrl+Shift+J toggles the peer MainStage Outliner view (`PaneKind::DocsOutline`).
        if (ctrl || platform) && shift && !alt && lower_key == "j" {
            self.toggle_outliner_view();
            return true;
        }

        // Alt+A opens or minimizes the non-stealing Cedar approval capsule without deciding.
        if alt && !ctrl && !platform && lower_key == "a" {
            self.toggle_approval_capsule();
            return true;
        }

        // Sealed ApprovalCard strictly blocks Esc (`VER-SURF-27`) and traps non-Alt+A focus.
        if self.approval_capsule_open {
            let pending = self.pending_capsule_items();
            let count = pending.len();
            if self.approval_selected >= count {
                self.approval_selected = count.saturating_sub(1);
            }
            match lower_key.as_str() {
                "escape" => {
                    let (outcome, _) = self.shell.resolve_escape(
                        false,
                        true,
                        self.ime_state.preedit.is_some(),
                        false,
                        false,
                    );
                    if outcome == srx_kit::EscOutcome::CancelledPreedit {
                        self.ime_state.clear();
                    } else {
                        self.approval_esc_hint_visible = true;
                        self.status_message =
                            crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT.to_owned();
                    }
                }
                "up" | "backtab" => {
                    let prev = self.approval_selected;
                    self.approval_selected = self.approval_selected.saturating_sub(1);
                    if self.approval_selected != prev {
                        self.approval_dwell_started_at = Some(std::time::Instant::now());
                    }
                }
                "down" | "tab" => {
                    if self.approval_selected + 1 < count {
                        self.approval_selected += 1;
                        self.approval_dwell_started_at = Some(std::time::Instant::now());
                    }
                }
                "enter" | "a" if !ctrl && !platform && !alt && !self.shell.is_kiosk_tv() => {
                    if let Some((is_approval, id)) = pending.get(self.approval_selected).cloned() {
                        let res = if is_approval {
                            self.decide_approval(id, true)
                        } else {
                            self.resolve_gate(id, "approve".to_owned())
                        };
                        self.apply_action_status(res);
                        let remaining = self.pending_capsule_items().len();
                        if self.approval_selected >= remaining {
                            self.approval_selected = remaining.saturating_sub(1);
                        }
                    }
                }
                "s" if !ctrl && !platform && !alt && !self.shell.is_kiosk_tv() => {
                    if let Some((true, id)) = pending.get(self.approval_selected).cloned() {
                        let res = self.decide_approval_with_note(
                            id,
                            true,
                            Some("allow_for_session".to_owned()),
                        );
                        self.apply_action_status(res);
                        let remaining = self.pending_capsule_items().len();
                        if self.approval_selected >= remaining {
                            self.approval_selected = remaining.saturating_sub(1);
                        }
                    }
                }
                "d" if !ctrl && !platform && !alt && !self.shell.is_kiosk_tv() => {
                    if let Some((true, id)) = pending.get(self.approval_selected).cloned() {
                        let res = self.decide_approval(id, false);
                        self.apply_action_status(res);
                        let remaining = self.pending_capsule_items().len();
                        if self.approval_selected >= remaining {
                            self.approval_selected = remaining.saturating_sub(1);
                        }
                    }
                }
                _ => {}
            }
            return true;
        }

        // Zone-0 thread deep-link confirmation modal is Esc-immune (VER-SURF-27); Alt+A minimizes only.
        if let Some(pending) = self.pending_thread_join.clone() {
            if alt && !ctrl && !platform && lower_key == "a" {
                self.toggle_minimize_pending_thread_join();
                return true;
            }
            if !pending.minimized {
                match lower_key.as_str() {
                    "escape" => {
                        let (outcome, _) = self.shell.resolve_escape(
                            false,
                            false,
                            self.ime_state.preedit.is_some(),
                            false,
                            false,
                        );
                        if outcome == srx_kit::EscOutcome::CancelledPreedit {
                            self.ime_state.clear();
                        } else {
                            self.status_message =
                                crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT.to_owned();
                        }
                    }
                    "enter" if !ctrl && !platform && !alt && !self.shell.is_kiosk_tv() => {
                        let elapsed_ms = u64::try_from(pending.opened_at.elapsed().as_millis())
                            .unwrap_or(u64::MAX);
                        let res = self.confirm_pending_thread_join(elapsed_ms);
                        self.apply_action_status(res);
                    }
                    _ => {}
                }
                return true;
            }
        }

        // Context menu owns keyboard navigation until dismissed or activated.
        if self.context_menu.is_some() && !ctrl && !platform && !alt {
            match lower_key.as_str() {
                "escape" => {
                    self.close_context_menu();
                    return true;
                }
                "down" | "j" => {
                    self.move_context_menu_selection(1);
                    return true;
                }
                "up" | "k" => {
                    self.move_context_menu_selection(-1);
                    return true;
                }
                "enter" | "return" => {
                    if let Some(sel) = self.context_menu.as_ref().map(|m| m.selected) {
                        let res = self.execute_context_menu_item(sel);
                        self.apply_action_status(res);
                    }
                    return true;
                }
                _ => {}
            }
        }

        if !self.palette_open
            && lower_key == "escape"
            && !ctrl
            && !platform
            && !alt
            && self.inline_hunk_preview.is_some()
        {
            self.inline_hunk_preview = None;
            self.status_message = "Closed inline git hunk diff.".to_owned();
            return true;
        }

        // Modal overlays own keyboard input until dismissed with Escape.
        if self.palette_open {
            match lower_key.as_str() {
                "escape" => {
                    let (outcome, _) = self.shell.resolve_escape(
                        false,
                        false,
                        self.ime_state.preedit.is_some(),
                        false,
                        false,
                    );
                    if outcome == srx_kit::EscOutcome::CancelledPreedit {
                        self.ime_state.clear();
                    } else {
                        self.close_overlays();
                    }
                }
                "up" => self.palette_selected = self.palette_selected.saturating_sub(1),
                "down" => {
                    let count = self.filtered_palette_entries().len();
                    if self.palette_selected + 1 < count {
                        self.palette_selected += 1;
                    }
                }
                "enter" => self.execute_palette_index(self.palette_selected),
                "backspace" => {
                    self.palette_query.pop();
                    self.palette_selected = 0;
                }
                _ if !ctrl && !platform => {
                    let ch = match key_char {
                        Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => Some(c),
                        _ if lower_key == "space" => Some(" "),
                        _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => {
                            Some(key)
                        }
                        _ => None,
                    };
                    if let Some(chunk) = ch
                        && self.palette_query.len().saturating_add(chunk.len())
                            <= MAX_INPUT_BUF_BYTES
                    {
                        self.palette_query.push_str(chunk);
                        self.palette_selected = 0;
                    }
                }
                _ => return false,
            }
            return true;
        }
        if self.morph_popover_open {
            let steps: [(bool, u8, Option<srx_proto::FidelityProfile>); 7] = [
                (true, 100, None),
                (false, 0, Some(srx_proto::FidelityProfile::Plain)),
                (false, 20, Some(srx_proto::FidelityProfile::Solid)),
                (false, 40, Some(srx_proto::FidelityProfile::Flat)),
                (false, 60, Some(srx_proto::FidelityProfile::Balanced)),
                (false, 80, Some(srx_proto::FidelityProfile::Layered)),
                (false, 100, Some(srx_proto::FidelityProfile::Optical)),
            ];
            let current_idx: usize = if self.shell.morph_slider.auto {
                0
            } else {
                match self.shell.morph_slider.preferred_profile {
                    Some(srx_proto::FidelityProfile::Plain) => 1,
                    Some(srx_proto::FidelityProfile::Solid) => 2,
                    Some(srx_proto::FidelityProfile::Flat) => 3,
                    Some(srx_proto::FidelityProfile::Balanced) => 4,
                    Some(srx_proto::FidelityProfile::Layered) => 5,
                    Some(srx_proto::FidelityProfile::Optical) => 6,
                    None => 0,
                }
            };
            let apply_step = |this: &mut Self, idx: usize| {
                let (auto, pct, pref) = steps[idx];
                this.apply_morph_slider_change(auto, pct, pref);
            };
            match lower_key.as_str() {
                "escape" => self.close_overlays(),
                "a" => apply_step(self, 0),
                "0" => apply_step(self, 1),
                "1" => apply_step(self, 2),
                "2" => apply_step(self, 3),
                "3" => apply_step(self, 4),
                "4" => apply_step(self, 5),
                "5" => apply_step(self, 6),
                "left" => apply_step(self, current_idx.saturating_sub(1)),
                "right" => apply_step(self, (current_idx + 1).min(steps.len() - 1)),
                "home" => apply_step(self, 0),
                "end" => apply_step(self, steps.len() - 1),
                "b" => {
                    let next = match self.shell.host_snapshot.backdrop_mode {
                        srx_kit::BackdropMode::Auto => srx_kit::BackdropMode::Vibrancy,
                        srx_kit::BackdropMode::Vibrancy => srx_kit::BackdropMode::Opaque,
                        srx_kit::BackdropMode::Opaque => srx_kit::BackdropMode::Auto,
                    };
                    self.apply_backdrop_mode_change(next);
                }
                _ => return false,
            }
            return true;
        }
        if self.quota_panel.popover_open {
            if lower_key == "escape" {
                self.close_overlays();
                return true;
            }
            return false;
        }
        if self.identity_popover_open {
            if lower_key == "escape" {
                self.close_overlays();
                return true;
            }
            return false;
        }
        if self.settings_open {
            match lower_key.as_str() {
                "escape" => {
                    let (outcome, _) = self.shell.resolve_escape(
                        false,
                        false,
                        self.ime_state.preedit.is_some(),
                        false,
                        false,
                    );
                    if outcome == srx_kit::EscOutcome::CancelledPreedit {
                        self.ime_state.clear();
                    } else {
                        self.close_overlays();
                    }
                    return true;
                }
                "backspace" => {
                    self.settings_desk.search.pop();
                    return true;
                }
                _ if !ctrl && !platform => {
                    let ch = match key_char {
                        Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => Some(c),
                        _ if lower_key == "space" => Some(" "),
                        _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => {
                            Some(key)
                        }
                        _ => None,
                    };
                    if let Some(chunk) = ch
                        && self.settings_desk.search.len().saturating_add(chunk.len())
                            <= MAX_INPUT_BUF_BYTES
                    {
                        self.settings_desk.search.push_str(chunk);
                        return true;
                    }
                    return false;
                }
                _ => return false,
            }
        }

        // Two-stroke Primary+K chord resolution (Sublime keymap & Ctrl+K in EditorCanvas).
        if self.active_input != InputTarget::TerminalLive
            && self.pending_chord.first_stroke.as_deref() == Some("Primary+K")
        {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            if self.pending_chord.is_expired(now_ms) {
                self.pending_chord.clear();
            } else {
                self.pending_chord.clear();
                match lower_key.as_str() {
                    "escape" => {
                        self.status_message = "Cancelled Primary+K chord.".to_owned();
                    }
                    "i" => {
                        let res = self.execute_palette_action("lsp: hover");
                        self.apply_action_status(res);
                    }
                    "right" | "down" => {
                        let res = self.execute_palette_action("workspace: focus next pane");
                        self.apply_action_status(res);
                    }
                    "left" | "up" => {
                        let res = self.execute_palette_action("workspace: focus prev pane");
                        self.apply_action_status(res);
                    }
                    "d" => {
                        let res = self.dispatch_sublime_command_id("editor.skip_next_match");
                        self.apply_action_status(res.map(|_| ()));
                    }
                    "u" => {
                        let res = self.transform_case(srx_editor::CaseTransform::Upper);
                        self.apply_action_status(res);
                    }
                    "l" => {
                        let res = self.transform_case(srx_editor::CaseTransform::Lower);
                        self.apply_action_status(res);
                    }
                    "k" => {
                        let res = self.delete_to_line_boundary(true);
                        self.apply_action_status(res);
                    }
                    "backspace" => {
                        let res = self.delete_to_line_boundary(false);
                        self.apply_action_status(res);
                    }
                    "b" => {
                        self.sidebar_collapsed = !self.sidebar_collapsed;
                        if self.shell.layout.mode == srx_kit::WorkspaceMode::ThreadFirst {
                            self.sync_tab_strip_guards();
                            let _ = crate::gpui::tabs::toggle_strip_shortcut(&mut self.tab_strip);
                        }
                        self.persist_workbench_layout();
                        self.status_message = if self.sidebar_collapsed {
                            "Sidebar hidden.".to_owned()
                        } else {
                            "Sidebar visible.".to_owned()
                        };
                    }
                    "0" | "j" => {
                        let res = self.execute_palette_action("editor: unfold all");
                        self.apply_action_status(res);
                    }
                    "1" => {
                        let res = self.execute_palette_action("editor: fold all");
                        self.apply_action_status(res);
                    }
                    "2" => {
                        let res = self.execute_palette_action("editor: fold level 2");
                        self.apply_action_status(res);
                    }
                    "3" => {
                        let res = self.execute_palette_action("editor: fold level 3");
                        self.apply_action_status(res);
                    }
                    "4" => {
                        let res = self.execute_palette_action("editor: fold level 4");
                        self.apply_action_status(res);
                    }
                    "v" => {
                        let res = self.paste_from_clipboard_history();
                        self.apply_action_status(res);
                    }
                    "c" => {
                        let res = self.execute_palette_action("view: center cursor");
                        self.apply_action_status(res);
                    }
                    "w" => {
                        let res = self.execute_palette_action("editor: close all tabs");
                        self.apply_action_status(res);
                    }
                    " " | "space" => {
                        let _ = self.set_mark();
                    }
                    "a" => {
                        let _ = self.select_to_mark();
                    }
                    "x" => {
                        let _ = self.swap_with_mark();
                    }
                    "g" => {
                        let _ = self.clear_mark();
                    }
                    _ => {
                        self.status_message = format!("Unknown Primary+K chord: {key}.");
                    }
                }
                return true;
            }
        }

        // On macOS Cmd (`platform`) drives workbench chrome; on Windows/Linux Ctrl drives it
        // outside TerminalLive (while preserving Ctrl+K clear inside active inline text inputs).
        let sublime_editor_focused = self.active_input == InputTarget::EditorCanvas
            && self.keymap_preset == srx_kit::KeymapPreset::Sublime;
        let workbench_mod = (platform && !ctrl)
            || (ctrl && !platform && self.active_input != InputTarget::TerminalLive);
        if workbench_mod {
            match lower_key.as_str() {
                "k" if ((platform && !ctrl) || self.active_input == InputTarget::None)
                    && !(sublime_editor_focused && !shift && !alt) =>
                {
                    self.open_palette();
                    return true;
                }
                "," | "comma" => {
                    self.open_settings();
                    return true;
                }
                "\\" | "backslash" if shift => {
                    let res = self
                        .split_editor_pane(srx_kit::PaneSplitAxis::Horizontal)
                        .map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "\\" | "backslash" => {
                    self.cycle_center_split();
                    return true;
                }
                "i" if shift => {
                    self.toggle_inspector(None);
                    return true;
                }
                "p" if shift => {
                    self.open_palette();
                    return true;
                }
                "m" if (shift || alt)
                    && !(sublime_editor_focused && ctrl && !platform && shift && !alt) =>
                {
                    self.toggle_workspace_mode();
                    return true;
                }
                "b" if !shift => {
                    self.sidebar_collapsed = !self.sidebar_collapsed;
                    if self.shell.layout.mode == srx_kit::WorkspaceMode::ThreadFirst {
                        self.sync_tab_strip_guards();
                        let _ = crate::gpui::tabs::toggle_strip_shortcut(&mut self.tab_strip);
                    }
                    self.persist_workbench_layout();
                    return true;
                }
                "j" if !shift && !alt => {
                    self.toggle_terminal_drawer();
                    return true;
                }
                "t" if shift && self.active_input != InputTarget::TerminalLive => {
                    let res = self.reopen_closed_tab().map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "t" if !shift
                    && !(sublime_editor_focused && ctrl && !platform && !shift && !alt) =>
                {
                    self.new_terminal_and_focus();
                    return true;
                }
                "w" if !shift && self.active_input != InputTarget::TerminalLive => {
                    if let Some(rel) = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .map(|d| d.rel_path.clone())
                    {
                        self.close_editor_tab(&rel);
                    }
                    return true;
                }
                "n" if !shift && !alt && self.active_input != InputTarget::TerminalLive => {
                    let res = self.new_untitled_editor_tab().map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "=" | "+" | "equal" | "plus"
                    if !alt && self.active_input != InputTarget::TerminalLive =>
                {
                    let res = self.adjust_zed_font_size(1).map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "-" | "minus"
                    if platform
                        && !ctrl
                        && !shift
                        && !alt
                        && self.active_input != InputTarget::TerminalLive =>
                {
                    let res = self.adjust_zed_font_size(-1).map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "0" if !shift && !alt && self.active_input != InputTarget::TerminalLive => {
                    let res = self.reset_zed_font_size().map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "[" | "{" | "bracketleft"
                    if shift && !alt && self.active_input != InputTarget::TerminalLive =>
                {
                    let res = self.cycle_editor_tab(-1);
                    self.apply_action_status(res);
                    return true;
                }
                "]" | "}" | "bracketright"
                    if shift && !alt && self.active_input != InputTarget::TerminalLive =>
                {
                    let res = self.cycle_editor_tab(1);
                    self.apply_action_status(res);
                    return true;
                }
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
                    if !shift && !alt && self.active_input != InputTarget::TerminalLive =>
                {
                    let idx = lower_key
                        .bytes()
                        .next()
                        .map_or(0, |b| usize::from(b.saturating_sub(b'1')));
                    let res = self.select_tab_by_index(idx).map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                _ => {}
            }
        }

        // Inside TerminalLive, unshifted Ctrl+* MUST reach the shell untouched (POSIX/tmux/vim).
        if self.active_input == InputTarget::TerminalLive {
            if self.shell.is_kiosk_tv() {
                self.active_input = InputTarget::None;
                self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
                return true;
            }
            if platform && !ctrl {
                match lower_key.as_str() {
                    "`" | "backquote" | "j" if !shift => {
                        self.toggle_terminal_drawer();
                        return true;
                    }
                    "b" if !shift => {
                        self.sidebar_collapsed = !self.sidebar_collapsed;
                        if self.shell.layout.mode == srx_kit::WorkspaceMode::ThreadFirst {
                            self.sync_tab_strip_guards();
                            let _ = crate::gpui::tabs::toggle_strip_shortcut(&mut self.tab_strip);
                        }
                        self.persist_workbench_layout();
                        return true;
                    }
                    "p" if !shift => {
                        self.active_stage_overlay = None;
                        self.active_input = InputTarget::QuickOpen;
                        return true;
                    }
                    _ => return false,
                }
            }
            if ctrl && shift && (lower_key == "`" || lower_key == "backquote" || lower_key == "j") {
                self.toggle_terminal_drawer();
                return true;
            }
            if shift && lower_key == "pageup" {
                if let Some(sid) = &self.selected_session
                    && let Some(term) = self.terminal_emulators.get_mut(sid)
                {
                    term.scroll_up(10);
                }
                return true;
            }
            if shift && lower_key == "pagedown" {
                if let Some(sid) = &self.selected_session
                    && let Some(term) = self.terminal_emulators.get_mut(sid)
                {
                    term.scroll_down(10);
                }
                return true;
            }
            let encoded = if alt && !ctrl && !platform {
                if let Some(ch) = key_char
                    && !ch.is_ascii()
                    && ch != key
                {
                    encode_keystroke_with_alt(key, Some(ch), false, false, shift)
                } else {
                    encode_keystroke_with_alt(key, key_char, false, true, shift)
                }
            } else {
                encode_keystroke_with_alt(key, key_char, ctrl, false, shift)
            };
            if let Some(bytes) = encoded {
                if self.selected_session.is_none() && self.shell.live_state().connected {
                    let _ = self.spawn_shell_session();
                }
                self.term_selection = None;
                self.snap_active_terminal_bottom();
                let res = self.send_session_input(bytes);
                self.apply_action_status(res);
                return true;
            }
            return false;
        }

        let mod_primary = ctrl || platform;

        if self.active_stage_overlay.is_none()
            && !self.imported_sublime_rules.is_empty()
            && matches!(
                self.active_input,
                InputTarget::EditorCanvas | InputTarget::None
            )
        {
            let matched_cmd = self
                .imported_sublime_rules
                .iter()
                .rev()
                .find(|rule| {
                    event_matches_sublime_rule(&rule.chord, &lower_key, ctrl, platform, shift, alt)
                })
                .map(|rule| rule.command_id.clone());
            if let Some(cmd_id) = matched_cmd {
                match self.dispatch_sublime_command_id(&cmd_id) {
                    Ok(true) => return true,
                    Ok(false) => {}
                    Err(err) => {
                        self.apply_action_status(Err(err));
                        return true;
                    }
                }
            }
        }

        if shift && !mod_primary && lower_key == "f11" {
            if self.active_stage_overlay.is_none()
                && self.active_input != InputTarget::TerminalLive
                && self.zed_dap.active
            {
                let res = self.execute_palette_action("debug: step out");
                self.apply_action_status(res);
                return true;
            }
            let res = self.toggle_distraction_free().map(|_| ());
            self.apply_action_status(res);
            return true;
        }
        if self.active_stage_overlay.is_none() && self.active_input != InputTarget::TerminalLive {
            if !mod_primary && alt && !shift && lower_key == "z" {
                let res = self.toggle_word_wrap().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && alt && !shift && lower_key == "o" {
                let res = self.switch_header_source().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && !shift && !alt && (lower_key == "-" || lower_key == "minus") {
                let res = self.jump_back().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl
                && !platform
                && shift
                && !alt
                && (lower_key == "-" || lower_key == "_" || lower_key == "minus")
            {
                let res = self.jump_forward().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && alt && !shift && (lower_key == "[" || lower_key == "bracketleft") {
                let res = self.fold_current().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && alt && !shift && (lower_key == "]" || lower_key == "bracketright") {
                let res = self.unfold_current().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f12" {
                let res = self.execute_palette_action("lsp: goto definition");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && shift && !alt && lower_key == "f12" {
                let res = self.execute_palette_action("lsp: references");
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && !shift && !alt && lower_key == "space" {
                let res = self.execute_palette_action("lsp: completion");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && shift && alt && lower_key == "f" {
                let res = self.execute_palette_action("lsp: format document");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && !alt && (lower_key == "." || lower_key == "period") {
                let res = self.execute_palette_action("lsp: code actions");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && !alt && lower_key == "o" {
                let res = self.execute_palette_action("lsp: document symbols");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && alt && lower_key == "o" {
                let res = self.execute_palette_action("lsp: workspace symbols");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f4" {
                let res = self.execute_palette_action("debugger: start");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f5" {
                let res = self.execute_palette_action("debug: continue");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f6" && self.zed_dap.active {
                let res = self.execute_palette_action("debug: pause");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !alt && lower_key == "f6" && !self.zed_dap.active {
                if let Ok(Some(region)) = self.shell.cycle_focus_landmark(shift) {
                    match region {
                        srx_kit::PartRegion::TopBar => {
                            self.tab_strip.revealed = true;
                            self.status_bar_peek_open = false;
                        }
                        srx_kit::PartRegion::StatusBar => {
                            self.status_bar_peek_open = true;
                            self.tab_strip.revealed = false;
                        }
                        _ => {
                            self.tab_strip.revealed = false;
                            self.status_bar_peek_open = false;
                        }
                    }
                    self.shell.focus_modality = srx_kit::FocusModality::Keyboard;
                }
                return true;
            }
            if (!mod_primary && !shift && !alt && lower_key == "f7")
                || (!mod_primary && !shift && alt && lower_key == "f5")
            {
                let res = self.execute_palette_action("editor: next git hunk");
                self.apply_action_status(res);
                return true;
            }
            if (!mod_primary && shift && !alt && lower_key == "f7")
                || (!mod_primary && shift && alt && lower_key == "f5")
            {
                let res = self.execute_palette_action("editor: prev git hunk");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f8" {
                let res = self.execute_palette_action("lsp: next diagnostic");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && shift && !alt && lower_key == "f8" {
                let res = self.execute_palette_action("lsp: prev diagnostic");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && shift && !alt && lower_key == "f5" {
                let res = self.execute_palette_action("debug: stop");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary
                && !shift
                && !alt
                && lower_key == "f9"
                && (self.zed_dap.active
                    || self.keymap_preset != srx_kit::KeymapPreset::Sublime
                    || self.active_input != InputTarget::EditorCanvas)
            {
                let res = self.execute_palette_action("debug: toggle breakpoint");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f10" {
                let res = self.execute_palette_action("debug: step over");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f11" {
                let res = self.execute_palette_action("debug: step into");
                self.apply_action_status(res);
                return true;
            }
        }
        if mod_primary
            && (lower_key == "`"
                || lower_key == "backquote"
                || (!shift && !alt && lower_key == "j"))
        {
            self.toggle_terminal_drawer();
            return true;
        }
        if mod_primary && !shift && lower_key == "b" {
            self.sidebar_collapsed = !self.sidebar_collapsed;
            if self.shell.layout.mode == srx_kit::WorkspaceMode::ThreadFirst {
                self.sync_tab_strip_guards();
                let _ = crate::gpui::tabs::toggle_strip_shortcut(&mut self.tab_strip);
            }
            self.persist_workbench_layout();
            self.status_message = if self.sidebar_collapsed {
                "Sidebar hidden.".to_owned()
            } else {
                "Sidebar visible.".to_owned()
            };
            return true;
        }
        if mod_primary && shift && !alt && lower_key == "f" {
            self.open_workspace_search(false);
            return true;
        }
        if mod_primary && shift && !alt && lower_key == "h" {
            self.open_workspace_search(true);
            return true;
        }
        if mod_primary && shift && !alt && lower_key == "y" {
            let res = self.execute_palette_action("panel: debug console");
            self.apply_action_status(res);
            return true;
        }
        if mod_primary && shift && !alt && lower_key == "x" {
            self.set_activity_bar_view(crate::gpui_app::ActivityBarView::Extensions);
            return true;
        }
        // Check Replace first: the Find arm below also matches macOS Cmd+Alt+F.
        if (mod_primary && !shift && !alt && lower_key == "h")
            || (platform && alt && !ctrl && !shift && lower_key == "f")
        {
            self.open_editor_replace();
            return true;
        }
        if mod_primary && !shift && lower_key == "f" {
            self.open_editor_find();
            return true;
        }
        if mod_primary && !shift && !alt && lower_key == "r" {
            self.open_goto_symbol();
            return true;
        }
        if ctrl && !platform && !shift && !alt && lower_key == "g" {
            self.open_goto_line();
            return true;
        }
        if mod_primary && !shift && lower_key == "p" {
            self.active_stage_overlay = None;
            self.active_input = InputTarget::QuickOpen;
            self.status_message = "Jump Anywhere active. Type to filter, Enter to open.".to_owned();
            return true;
        }
        if mod_primary && alt && !shift && lower_key == "s" && self.active_stage_overlay.is_none() {
            let res = self.save_all_documents().map(|_| ());
            self.apply_action_status(res);
            return true;
        }
        if !mod_primary
            && alt
            && !shift
            && lower_key == "s"
            && self.active_stage_overlay.is_none()
            && self.active_input != InputTarget::TerminalLive
        {
            self.toggle_status_bar_peek();
            return true;
        }
        if mod_primary && !alt && lower_key == "s" && self.active_stage_overlay.is_none() {
            let res = self.save_active_document().map(|_| ());
            self.apply_action_status(res);
            return true;
        }
        if mod_primary
            && !shift
            && lower_key == "i"
            && self.active_stage_overlay.is_none()
            && self.active_input != InputTarget::TerminalLive
        {
            if self.keymap_preset == srx_kit::KeymapPreset::Sublime {
                self.active_input = InputTarget::EditorFind;
                self.status_message =
                    "Incremental find active. Type query and press Enter.".to_owned();
            } else {
                self.open_inline_command_prompt();
            }
            return true;
        }
        if self.active_stage_overlay.is_none()
            && self.active_input != InputTarget::TerminalLive
            && (!self.shell.ide().lsp_overlay.completions.is_empty()
                || self.shell.ide().lsp_overlay.hover_card.is_some()
                || self.shell.ide().lsp_overlay.signature_help.is_some())
        {
            let has_completions = !self.shell.ide().lsp_overlay.completions.is_empty();
            if has_completions && !mod_primary && !alt && lower_key == "down" {
                self.shell.ide_mut().lsp_overlay.next_completion();
                return true;
            }
            if has_completions && !mod_primary && !alt && lower_key == "up" {
                let overlay = &mut self.shell.ide_mut().lsp_overlay;
                let len = overlay.completions.len();
                overlay.completion_cursor = (overlay.completion_cursor + len - 1) % len;
                return true;
            }
            if has_completions
                && !mod_primary
                && !shift
                && !alt
                && (lower_key == "enter" || lower_key == "tab")
            {
                let res = self.execute_palette_action("lsp: accept completion");
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && lower_key == "escape" {
                self.shell.ide_mut().lsp_overlay.dismiss_popups();
                self.status_message = "Dismissed LSP popups.".to_owned();
                return true;
            }
        }
        if self.active_stage_overlay.is_none()
            && self.active_input != InputTarget::TerminalLive
            && self.ide_assist.ide_completion.is_active()
        {
            if !mod_primary && !shift && lower_key == "tab" {
                self.ide_accept_tab_full();
                return true;
            }
            if mod_primary && !shift && lower_key == "right" {
                self.ide_accept_tab_word();
                return true;
            }
            if !mod_primary && lower_key == "escape" {
                self.ide_assist.ide_completion.dismiss();
                self.status_message = "Tab suggestion dismissed.".to_owned();
                return true;
            }
        }
        // `@` mention list: navigate, choose, or close without affecting other keys.
        if self.active_input == InputTarget::ChatComposer
            && (lower_key == "down"
                || lower_key == "up"
                || lower_key == "enter"
                || lower_key == "tab"
                || lower_key == "escape")
            && let Some((candidates, cur)) = self.oc_mention_list()
        {
            let len = candidates.len();
            let token = self
                .oc
                .chat_composer
                .input
                .rsplit(char::is_whitespace)
                .next()
                .unwrap_or_default()
                .to_owned();
            let query = token.trim_start_matches('@').to_owned();
            if !mod_primary && !alt && lower_key == "down" {
                self.oc.chat_composer.mention_sel = Some((query, (cur + 1) % len));
                return true;
            }
            if !mod_primary && !alt && lower_key == "up" {
                self.oc.chat_composer.mention_sel = Some((query, (cur + len - 1) % len));
                return true;
            }
            if !mod_primary
                && !shift
                && !ctrl
                && !alt
                // Enter sends when the user typed the marked path in full.
                && (lower_key == "tab" || (lower_key == "enter" && candidates[cur] != token))
            {
                self.oc_apply_mention(cur);
                return true;
            }
            if !mod_primary && lower_key == "escape" {
                self.oc.chat_composer.mention_dismiss = Some(query);
                self.oc.chat_composer.mention_sel = None;
                return true;
            }
        }
        if ctrl && lower_key == "c" && self.active_input == InputTarget::SessionCommand {
            let res = self.send_session_input("\x03".to_owned());
            self.apply_action_status(res);
            return true;
        }
        if mod_primary
            && !shift
            && lower_key == "k"
            && !matches!(
                self.active_input,
                InputTarget::None | InputTarget::EditorCanvas
            )
        {
            if let Some(buf) = self.active_input_buf_mut() {
                buf.clear();
            }
            return true;
        }

        if self.outliner.active
            && self.outliner.active_tab == crate::gpui::outliner::DesktopOutlinerTab::Srs
            && self.active_input == InputTarget::None
            && !ctrl
            && !platform
            && !alt
            && !shift
        {
            match lower_key.as_str() {
                "space" | "enter" => {
                    self.outliner.toggle_srs_answer();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "1" | "2" | "3" | "4" if !self.shell.is_kiosk_tv() => {
                    let rating = match lower_key.as_str() {
                        "1" => srx_proto::SrsRating::Again,
                        "2" => srx_proto::SrsRating::Hard,
                        "3" => srx_proto::SrsRating::Good,
                        _ => srx_proto::SrsRating::Easy,
                    };
                    if let Some(card) = self
                        .outliner
                        .srs_due_cards
                        .get(self.outliner.selected_srs_idx)
                    {
                        let block_id = card.block_id;
                        self.outliner.record_local_srs_rating(rating);
                        self.request_outliner_srs_review(block_id, rating);
                        self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                        return true;
                    }
                }
                _ => {}
            }
        }

        if self.outliner.active
            && self.active_input == InputTarget::None
            && alt
            && !ctrl
            && !platform
            && !shift
        {
            match lower_key.as_str() {
                "left" => {
                    self.navigate_outliner_back();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "right" => {
                    self.navigate_outliner_forward();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                _ => {}
            }
        }

        // Interactive OutlinerBlock handles WYSIWYG block editing shortcuts.
        if self.outliner.active && self.active_input == InputTarget::OutlinerBlock {
            if self.shell.is_kiosk_tv() {
                self.active_input = InputTarget::None;
                self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
                return true;
            }
            let mod_primary = ctrl || platform;
            match lower_key.as_str() {
                "escape" => {
                    if !self.outliner.dismiss_active_completion() {
                        self.active_input = InputTarget::None;
                    }
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "s" if mod_primary && !shift && !alt => {
                    self.request_outliner_save();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "z" if mod_primary && !shift && !alt => {
                    self.outliner.undo_outliner_edit();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "z" if mod_primary && shift && !alt => {
                    self.outliner.redo_outliner_edit();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "b" if mod_primary && !shift && !alt => {
                    let _ = self.outliner.wrap_inline_markup_at_cursor("**", "**");
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "i" if mod_primary && !shift && !alt => {
                    let _ = self.outliner.wrap_inline_markup_at_cursor("*", "*");
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "e" if mod_primary && !shift && !alt => {
                    let _ = self.outliner.wrap_inline_markup_at_cursor("`", "`");
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "h" if mod_primary && shift && !alt => {
                    let _ = self.outliner.wrap_inline_markup_at_cursor("==", "==");
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "k" if mod_primary && shift && !alt => {
                    let _ = self.outliner.delete_focused_subtree();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "backspace" if mod_primary && shift => {
                    let _ = self.outliner.delete_focused_subtree();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "enter" if mod_primary => {
                    let _ = self.outliner.toggle_focused_task();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "p" if alt && !mod_primary => {
                    let _ = self.outliner.cycle_focused_priority();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "up" if alt && !mod_primary => {
                    let _ = self.outliner.move_focused_subtree_up();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "down" if alt && !mod_primary => {
                    let _ = self.outliner.move_focused_subtree_down();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "backtab" => {
                    let _ = self.outliner.outdent_focused_subtree();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "tab" if !mod_primary && !alt => {
                    let _ = if shift {
                        self.outliner.outdent_focused_subtree()
                    } else {
                        self.outliner.indent_focused_subtree()
                    };
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "enter" if !mod_primary && !alt => {
                    if !matches!(self.outliner.accept_active_completion(), Ok(true)) {
                        let _ = self.outliner.split_or_insert_block();
                    }
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "backspace" if !mod_primary => {
                    let _ = self.outliner.backspace_in_focused_block();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "delete" if !mod_primary => {
                    let _ = self.outliner.delete_in_focused_block();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "left" if !mod_primary && !alt => {
                    self.outliner.move_cursor_in_block(-1);
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "right" if !mod_primary && !alt => {
                    self.outliner.move_cursor_in_block(1);
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "home" if !mod_primary => {
                    self.outliner.move_cursor_home();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "end" if !mod_primary => {
                    self.outliner.move_cursor_end();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "left" if alt && !mod_primary => {
                    self.navigate_outliner_back();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "right" if alt && !mod_primary => {
                    self.navigate_outliner_forward();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "up" if mod_primary && shift && !alt => {
                    self.outliner.collapse_all_blocks();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "down" if mod_primary && shift && !alt => {
                    self.outliner.expand_all_blocks();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "up" if mod_primary && !alt && !shift => {
                    let _ = self.outliner.collapse_focused_block();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "down" if mod_primary && !alt && !shift => {
                    let _ = self.outliner.expand_focused_block();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "." if mod_primary && !alt && !shift => {
                    self.outliner.zoom_to_block(self.outliner.focused_block_idx);
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "," if mod_primary && !alt && !shift => {
                    let _ = self.outliner.zoom_out_one_level();
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "up" if !mod_primary && !alt => {
                    if !self.outliner.move_completion_selection(-1) {
                        self.outliner.move_focus_visible(-1);
                    }
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                "down" if !mod_primary && !alt => {
                    if !self.outliner.move_completion_selection(1) {
                        self.outliner.move_focus_visible(1);
                    }
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    return true;
                }
                _ if !mod_primary && !alt => {
                    let ch = match key_char {
                        Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => Some(c),
                        _ if lower_key == "space" => Some(" "),
                        _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => {
                            Some(key)
                        }
                        _ => None,
                    };
                    if let Some(chunk) = ch {
                        let _ = self.outliner.insert_text_in_focused_block(chunk);
                        self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                        return true;
                    }
                }
                _ => {}
            }
            return false;
        }

        // Interactive EditorCanvas handles Undo/Redo, Vim/Helix modal keys, and direct typing.
        if self.active_input == InputTarget::EditorCanvas {
            let kiosk = self.shell.is_kiosk_tv();
            if kiosk {
                self.active_input = InputTarget::None;
                self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
                return true;
            }
            let mod_primary = ctrl || platform;
            if mod_primary && !shift && lower_key == "z" {
                let res = self.execute_palette_action("editor: undo");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && lower_key == "z" {
                let res = self.execute_palette_action("editor: redo");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && lower_key == "s" {
                let res = self.save_active_document().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && lower_key == "u" {
                let res = self.soft_undo().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && lower_key == "u" {
                let res = self.soft_redo().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && lower_key == "f2" {
                let res = self.toggle_bookmark().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && alt && lower_key == "f2" {
                let res = self.select_all_bookmarks().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f2" {
                let res = self.next_bookmark().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && shift && lower_key == "f2" {
                let res = self.prev_bookmark().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && lower_key == "f2" {
                let res = self.clear_bookmarks();
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && !shift && lower_key == "q" {
                let res = self.toggle_macro_recording().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && shift && lower_key == "q" {
                let res = self.play_last_macro().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            let Some(doc) = self.workspace.active_doc.as_mut() else {
                self.active_input = InputTarget::None;
                return false;
            };
            let keymap = doc.modal.mode();
            if !matches!(keymap, KeymapMode::Vim | KeymapMode::Helix) {
                if lower_key == "escape" {
                    if self.zed_prediction.active().is_some() {
                        self.zed_prediction.dismiss();
                        self.status_message = "Edit prediction dismissed.".to_owned();
                        return true;
                    }
                    if self.zed_inline.draft().is_some() {
                        self.zed_inline.reject();
                        self.status_message = "Inline assistant dismissed.".to_owned();
                        return true;
                    }
                    if doc.collapse_selections_to_primary() {
                        self.workspace.sync_active_doc_into_map();
                        self.status_message = "Collapsed to single cursor.".to_owned();
                        return true;
                    }
                    self.active_input = InputTarget::None;
                    return true;
                }
                if lower_key == "right"
                    && alt
                    && !mod_primary
                    && self.zed_prediction.active().is_some()
                {
                    let res = self.execute_palette_action("prediction: accept next word");
                    self.apply_action_status(res);
                    return true;
                }
                if lower_key == "down"
                    && alt
                    && !mod_primary
                    && self.zed_prediction.active().is_some()
                {
                    let res = self.execute_palette_action("prediction: accept next line");
                    self.apply_action_status(res);
                    return true;
                }
                if lower_key == "tab" && !mod_primary && self.zed_prediction.active().is_some() {
                    let res = self.execute_palette_action("prediction: accept full");
                    self.apply_action_status(res);
                    return true;
                }
            }
            if matches!(keymap, KeymapMode::Vim | KeymapMode::Helix) {
                let key_text = match key_char {
                    Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => c.to_owned(),
                    _ if lower_key == "space" => " ".to_owned(),
                    _ => key.to_owned(),
                };
                let mk = ModalKey {
                    key: key_text,
                    ctrl,
                    alt: false,
                    shift,
                };
                let mut ex_write = false;
                let res = match doc.apply_modal_key(&mk, kiosk) {
                    Ok(out) => {
                        if let Some(hint) = out.status_hint {
                            self.status_message = hint;
                        }
                        ex_write = out.ex_command.as_deref() == Some("w");
                        Ok(())
                    }
                    Err(err) => Err(err),
                };
                let did_edit = res.is_ok();
                if ex_write {
                    let save_res = self.save_active_document().map(|_| ());
                    self.apply_action_status(save_res);
                } else {
                    self.apply_action_status(res);
                }
                if did_edit {
                    let _ = self.zed_collab.on_local_edit();
                }
                self.workspace.sync_active_doc_into_map();
                self.refresh_active_code_lenses();
                return true;
            }
            if mod_primary
                && !shift
                && !alt
                && lower_key == "k"
                && (self.keymap_preset == srx_kit::KeymapPreset::Sublime || (ctrl && !platform))
            {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                let _ = self.pending_chord.feed("Primary+K", now_ms, true);
                self.status_message =
                    "Chord: Primary+K — D skip, U upper, L lower, K del EOL, Backspace del BOL, B sidebar, 0/1 unfold/fold."
                        .to_owned();
                return true;
            }
            if mod_primary && !shift && !alt && lower_key == "l" {
                let res = self.expand_selection_to_line().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if (ctrl || alt) && shift && !platform && lower_key == "up" {
                let res = self.add_cursor_vertical(true).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if (ctrl || alt) && shift && !platform && lower_key == "down" {
                let res = self.add_cursor_vertical(false).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if alt && !mod_primary && lower_key == "left" {
                let res = self.move_cursor_word(false, shift).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if alt && !mod_primary && lower_key == "right" {
                let res = self.move_cursor_word(true, shift).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && !shift && !alt && lower_key == "m" {
                let res = self.jump_to_matching_bracket(false).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && shift && !alt && lower_key == "m" {
                let res = self.jump_to_matching_bracket(true).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && !shift && !alt && lower_key == "t" {
                let res = self.transpose_at_cursors();
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "f9" {
                let res = self.sort_lines(srx_editor::LinePermuteOp::SortAsc);
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && !alt && lower_key == "d" {
                let res = self.dispatch_sublime_command_id("editor.add_next_match");
                self.apply_action_status(res.map(|_| ()));
                return true;
            }
            if mod_primary && !shift && !alt && lower_key == "c" {
                let _ = self.copy_editor_selection();
                return true;
            }
            if mod_primary && !shift && !alt && lower_key == "x" {
                let res = self.cut_editor_selection().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && !alt && lower_key == "v" {
                let res = self.paste_editor_clipboard(None);
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && !alt && lower_key == "v" {
                let res = self.paste_and_indent_editor_clipboard(None);
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && !alt && lower_key == "a" {
                let res = self.expand_selection_to_tag().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && alt && !shift && (lower_key == "." || lower_key == "period") {
                let res = self.close_tag().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if alt && !ctrl && !shift && lower_key == "q" {
                let res = self.dispatch_sublime_command_id("editor.wrap_paragraph");
                self.apply_action_status(res.map(|_| ()));
                return true;
            }
            if ((alt && shift && !ctrl && !platform) || (ctrl && shift && !platform && !alt))
                && lower_key == "w"
            {
                let res = self.wrap_with_tag("p");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && alt && !shift && lower_key == "e" {
                let res = self.replace_next_in_active_doc().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && !alt && lower_key == "l" {
                let res = self.dispatch_sublime_command_id("editor.split_selection_into_lines");
                self.apply_action_status(res.map(|_| ()));
                return true;
            }
            if (ctrl && platform && !alt && lower_key == "g")
                || (alt && !ctrl && !platform && !shift && lower_key == "f3")
            {
                let res = self.dispatch_sublime_command_id("editor.select_all_matches");
                self.apply_action_status(res.map(|_| ()));
                return true;
            }
            if mod_primary && !shift && !alt && (lower_key == "/" || lower_key == "slash") {
                let res = self.toggle_line_comment();
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && alt && !shift && (lower_key == "/" || lower_key == "slash") {
                let res = self.toggle_block_comment().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && alt && !shift && lower_key == "j" {
                let res = self.expand_selection_to_indentation().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && alt && !shift && (lower_key == "'" || lower_key == "quote") {
                let res = self.expand_selection_to_quotes().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && alt && !platform && !shift && lower_key == "up" {
                let _ = self.scroll_editor_lines(-1);
                return true;
            }
            if ctrl && alt && !platform && !shift && lower_key == "down" {
                let _ = self.scroll_editor_lines(1);
                return true;
            }
            if mod_primary && shift && !alt && lower_key == "d" {
                let res = self.duplicate_line_or_selection();
                self.apply_action_status(res);
                return true;
            }
            if ctrl && shift && !platform && !alt && lower_key == "k" {
                let res = self.delete_line();
                self.apply_action_status(res);
                return true;
            }
            if (alt && !ctrl && !platform && !shift && lower_key == "up")
                || (ctrl && platform && !alt && lower_key == "up")
            {
                let res = self.swap_lines(true);
                self.apply_action_status(res);
                return true;
            }
            if (alt && !ctrl && !platform && !shift && lower_key == "down")
                || (ctrl && platform && !alt && lower_key == "down")
            {
                let res = self.swap_lines(false);
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && !alt && lower_key == "enter" {
                let res = self.insert_line(false);
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && !alt && lower_key == "enter" {
                let res = self.insert_line(true);
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && !alt && (lower_key == "]" || lower_key == "bracketright") {
                let res = self.indent_lines(true);
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && !alt && (lower_key == "[" || lower_key == "bracketleft") {
                let res = self.indent_lines(false);
                self.apply_action_status(res);
                return true;
            }
            if (mod_primary && !shift && !alt && !(ctrl && platform) && lower_key == "g")
                || (!mod_primary && !shift && !alt && lower_key == "f3")
            {
                let res = self.find_next_in_active_doc().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if (mod_primary && shift && !alt && !(ctrl && platform) && lower_key == "g")
                || (!mod_primary && shift && !alt && lower_key == "f3")
            {
                let res = self.find_prev_in_active_doc().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && !alt && lower_key == "e" {
                let res = self.use_selection_for_find().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && !alt && lower_key == "e" {
                let res = self.use_selection_for_replace().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && alt && !shift && lower_key == "g" {
                let res = self.quick_find_under_cursor().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && alt && !platform && !shift && lower_key == "backspace" {
                let res = self.delete_word(false, true).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && alt && !platform && !shift && lower_key == "delete" {
                let res = self.delete_word(true, true).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ((alt && !ctrl && !platform && !shift) || (ctrl && !platform && !alt && !shift))
                && lower_key == "backspace"
            {
                let res = self.delete_word(false, false).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ((alt && !ctrl && !platform && !shift) || (ctrl && !platform && !alt && !shift))
                && lower_key == "delete"
            {
                let res = self.delete_word(true, false).map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && !alt && lower_key == "tab" {
                match self.try_expand_sublime_snippet_at_cursor() {
                    Ok(true) => {
                        let _ = self.zed_collab.on_local_edit();
                        return true;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        self.apply_action_status(Err(err));
                        return true;
                    }
                }
            }
            let Some(doc) = self.workspace.active_doc.as_mut() else {
                self.active_input = InputTarget::None;
                return false;
            };
            match lower_key.as_str() {
                "escape" => {
                    if doc.collapse_selections_to_primary() {
                        self.workspace.sync_active_doc_into_map();
                        self.status_message = "Collapsed to single cursor.".to_owned();
                    } else {
                        self.active_input = InputTarget::None;
                    }
                    return true;
                }
                "left" if ctrl && alt && !platform => {
                    let res = self.move_cursor_subword(false, shift).map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "right" if ctrl && alt && !platform => {
                    let res = self.move_cursor_subword(true, shift).map(|_| ());
                    self.apply_action_status(res);
                    return true;
                }
                "left" if !mod_primary => {
                    doc.move_cursor_col_with_extend(-1, shift);
                    return true;
                }
                "right" if !mod_primary => {
                    doc.move_cursor_col_with_extend(1, shift);
                    return true;
                }
                "up" if !mod_primary => {
                    doc.move_cursor_line_with_extend(-1, shift);
                    if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
                        self.code_scroll
                            .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
                    }
                    return true;
                }
                "down" if !mod_primary => {
                    doc.move_cursor_line_with_extend(1, shift);
                    if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
                        self.code_scroll
                            .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
                    }
                    return true;
                }
                "home" if !mod_primary => {
                    doc.move_cursor_line_boundary(false, shift);
                    return true;
                }
                "end" if !mod_primary => {
                    doc.move_cursor_line_boundary(true, shift);
                    return true;
                }
                "up" if mod_primary && !alt => {
                    doc.move_cursor_doc_boundary(false, shift);
                    self.code_scroll.scroll_to_item(0, ScrollStrategy::Nearest);
                    return true;
                }
                "down" if mod_primary && !alt => {
                    doc.move_cursor_doc_boundary(true, shift);
                    let last = doc.visible_line_count().saturating_sub(1);
                    self.code_scroll
                        .scroll_to_item(last, ScrollStrategy::Nearest);
                    return true;
                }
                "left" if mod_primary && !alt => {
                    doc.move_cursor_line_boundary(false, shift);
                    return true;
                }
                "right" if mod_primary && !alt => {
                    doc.move_cursor_line_boundary(true, shift);
                    return true;
                }
                "pageup" if !mod_primary && !alt => {
                    doc.move_cursor_line_with_extend(-(DEFAULT_EDITOR_PAGE_LINES as isize), shift);
                    if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
                        self.code_scroll
                            .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
                    }
                    return true;
                }
                "pagedown" if !mod_primary && !alt => {
                    doc.move_cursor_line_with_extend(DEFAULT_EDITOR_PAGE_LINES as isize, shift);
                    if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
                        self.code_scroll
                            .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
                    }
                    return true;
                }
                "a" if mod_primary && !shift => {
                    doc.select_all();
                    self.workspace.sync_active_doc_into_map();
                    self.status_message = "Selected all text.".to_owned();
                    return true;
                }
                "delete" => {
                    let res = doc.delete_at_cursor(kiosk);
                    if res.is_ok() {
                        self.zed_prediction.dismiss();
                        let _ = self.zed_collab.on_local_edit();
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.apply_action_status(res);
                    return true;
                }
                "backspace" => {
                    let res = doc.smart_backspace_at_cursor(kiosk);
                    if res.is_ok() {
                        self.zed_prediction.dismiss();
                        let _ = self.zed_collab.on_local_edit();
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.apply_action_status(res);
                    return true;
                }
                "enter" => {
                    let ln = doc.cursor_line + 1;
                    let rel = doc.rel_path.clone();
                    let res = doc.newline_with_auto_indent(kiosk);
                    if res.is_ok() {
                        self.zed_prediction.dismiss();
                        let _ = self.zed_collab.on_local_edit();
                        let author = UiDeltaAuthor::Human("local-user".to_owned());
                        let _ = self.zed_delta.record_edit_op(
                            author.clone(),
                            &rel,
                            ln,
                            ln + 1,
                            1,
                            "Inserted newline",
                            kiosk,
                        );
                        self.sync_delta_record_op(&author, &rel, ln, ln + 1, 1, "Inserted newline");
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.apply_action_status(res);
                    return true;
                }
                "tab" if !mod_primary => {
                    let has_selection = doc.cursors.selections.iter().any(|s| !s.is_empty());
                    if shift {
                        let _ = doc;
                        let res = self.indent_lines(false);
                        self.apply_action_status(res);
                        return true;
                    }
                    if has_selection {
                        let _ = doc;
                        let res = self.indent_lines(true);
                        self.apply_action_status(res);
                        return true;
                    }
                    let indent_text = if self.zed_delta.settings.hard_tabs {
                        "\t".to_owned()
                    } else {
                        " ".repeat(self.zed_delta.settings.tab_size.clamp(1, 16))
                    };
                    let res = doc.insert_text_at_cursor(&indent_text, kiosk);
                    if res.is_ok() {
                        self.zed_prediction.dismiss();
                        let _ = self.zed_collab.on_local_edit();
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.apply_action_status(res);
                    return true;
                }
                _ if !mod_primary => {
                    let ch = match key_char {
                        Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => Some(c),
                        _ if lower_key == "space" => Some(" "),
                        _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => {
                            Some(key)
                        }
                        _ => None,
                    };
                    if let Some(chunk) = ch {
                        let res = if chunk.chars().count() == 1
                            && let Some(c) = chunk.chars().next()
                        {
                            doc.insert_char_with_auto_pair(c, kiosk)
                        } else {
                            doc.insert_text_at_cursor(chunk, kiosk)
                        };
                        if res.is_ok() {
                            self.zed_prediction.dismiss();
                            let _ = self.zed_collab.on_local_edit();
                        }
                        self.workspace.sync_active_doc_into_map();
                        if res.is_ok() {
                            self.trigger_typing_edit_prediction();
                            self.lsp_sync_active_doc();
                        }
                        self.refresh_active_code_lenses();
                        self.apply_action_status(res);
                        return true;
                    }
                }
                _ => {}
            }
            return false;
        }

        if lower_key == "escape" && !self.approval_capsule_open && self.dismiss_status_toast() {
            return true;
        }

        if self.active_input == InputTarget::None {
            return false;
        }
        if self.shell.is_kiosk_tv()
            && matches!(
                self.active_input,
                InputTarget::EditorLine
                    | InputTarget::EditorReplace
                    | InputTarget::EditorCanvas
                    | InputTarget::OutlinerBlock
                    | InputTarget::SessionCommand
                    | InputTarget::TerminalLive
                    | InputTarget::ChatComposer
                    | InputTarget::InlineCommand
                    | InputTarget::SchedulePrompt
                    | InputTarget::ScheduleCron
                    | InputTarget::ExplorerInline
                    | InputTarget::RoamPlaceDraft
                    | InputTarget::RoamThingDraft
                    | InputTarget::RoamHandoffDraft
                    | InputTarget::RoamCanvasDraft
                    | InputTarget::RoamPrincipalDraft
                    | InputTarget::ScmCommitMessage
            )
        {
            self.active_input = InputTarget::None;
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return true;
        }

        match lower_key.as_str() {
            "escape" => {
                self.tab_overflow_open = false;
                self.approval_beacon_popover_open = false;
                self.backend_picker_open = false;
                self.mode_picker_open = false;
                if !self.approval_capsule_open {
                    self.status_bar_peek_open = false;
                    self.canvas_hint_dismissed = true;
                    let _ = self.dismiss_status_toast();
                }
                match self.active_input {
                    InputTarget::OrcaTaskTitle => self.orca_close_task_composer(),
                    InputTarget::OrcaGateQuestion => self.orca_close_gate_composer(),
                    InputTarget::OrcaMailboxBody => self.orca_close_mailbox_composer(),
                    InputTarget::ExplorerInline => self.cancel_explorer_inline(),
                    _ if self.explorer_inline_op.is_some() => self.cancel_explorer_inline(),
                    _ => self.active_input = InputTarget::None,
                }
                if self.active_stage_overlay.is_some() {
                    self.close_stage_overlay();
                }
                return true;
            }
            "tab" => {
                if self.active_input == InputTarget::EditorFind && !self.shell.is_kiosk_tv() {
                    self.active_input = InputTarget::EditorReplace;
                    self.status_message =
                        "Replace field active. Enter replaces next, Cmd+Shift+Enter replaces all."
                            .to_owned();
                    return true;
                }
                if self.active_input == InputTarget::EditorReplace {
                    self.active_input = InputTarget::EditorFind;
                    self.status_message = "Find field active. Tab switches to Replace.".to_owned();
                    return true;
                }
                if self.active_input == InputTarget::ChatComposer {
                    let files = self.oc_mention_file_pool();
                    if self
                        .oc
                        .apply_chat_typeahead_top(&files, &self.tasks_tool.customizations)
                    {
                        return true;
                    }
                    return self.toggle_composer_build_plan_mode();
                }
                return false;
            }
            "backspace" => {
                if self.active_input == InputTarget::QuickOpen {
                    self.quick_open_selected = 0;
                }
                if let Some(buf) = self.active_input_buf_mut() {
                    buf.pop();
                }
                if self.active_input == InputTarget::EditorFind {
                    let q = self.editor_find_buf.clone();
                    self.search_active_document(&q);
                    self.workspace.active_find_index = 0;
                }
                return true;
            }
            "enter" => {
                let res = match self.active_input {
                    InputTarget::QuickOpen => {
                        if self.quick_open_selected > 0 {
                            self.execute_goto_anything_index(self.quick_open_selected, false)
                        } else {
                            self.submit_quick_open()
                        }
                    }
                    InputTarget::WorkspaceSearch => self.run_workspace_search().map(|_| ()),
                    InputTarget::EditorFind => {
                        if alt {
                            self.select_all_find_matches_as_cursors().map(|_| ())
                        } else if shift {
                            self.find_prev_in_active_doc().map(|_| ())
                        } else {
                            self.submit_editor_find().map(|_| ())
                        }
                    }
                    InputTarget::EditorReplace => {
                        if (ctrl && alt) || (mod_primary && shift) {
                            self.replace_all_in_active_doc().map(|_| ())
                        } else {
                            self.replace_next_in_active_doc().map(|_| ())
                        }
                    }
                    InputTarget::EditorLine => self.commit_editor_line(),
                    InputTarget::SessionCommand => self.submit_session_command(),
                    InputTarget::ChatComposer => {
                        if (shift || !self.chat_composer_model.send_on_enter())
                            && !mod_primary
                            && !ctrl
                        {
                            crate::gpui_app::append_bounded_utf8(
                                &mut self.oc.chat_composer.input,
                                "\n",
                                MAX_INPUT_BUF_BYTES,
                            );
                            let _ = self.chat_composer_model.insert_text("\n");
                            return true;
                        }
                        self.submit_chat_composer_live();
                        return true;
                    }
                    InputTarget::InlineCommand => {
                        self.submit_inline_command();
                        return true;
                    }
                    InputTarget::BrowserUrl => {
                        self.browser_navigate_active();
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::SettingsSearch => {
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::SchedulePrompt => {
                        self.create_schedule_from_input();
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::ScheduleCron => {
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::OcSessionSearch | InputTarget::OcTimelineFind => {
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::OcDiffComment => {
                        let res = self.oc_submit_diff_comment().map(|_| ());
                        self.apply_action_status(res);
                        return true;
                    }
                    InputTarget::OcSessionRename => {
                        let _ = self.oc_submit_session_rename();
                        return true;
                    }
                    InputTarget::OcSessionMove => {
                        let _ = self.oc_submit_session_move();
                        return true;
                    }
                    InputTarget::OcMachineAdd => {
                        let _ = self.oc_submit_machine_add();
                        return true;
                    }
                    InputTarget::OcAuthAdd => {
                        let _ = self.oc_submit_auth_add();
                        return true;
                    }
                    InputTarget::OcModelAdd => {
                        let _ = self.oc_submit_model_add();
                        return true;
                    }
                    InputTarget::OrcaMailboxBody => {
                        let res = self.orca_submit_mailbox_message().map(|_| ());
                        self.apply_action_status(res);
                        return true;
                    }
                    InputTarget::OrcaTaskTitle => {
                        let res = self.orca_submit_task_composer().map(|_| ());
                        self.apply_action_status(res);
                        return true;
                    }
                    InputTarget::OrcaGateQuestion => {
                        let res = self.orca_submit_gate_composer().map(|_| ());
                        self.apply_action_status(res);
                        return true;
                    }
                    InputTarget::OutlinerDatalog => {
                        self.request_outliner_datalog_query();
                        self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                        return true;
                    }
                    InputTarget::OutlinerPageSearch => {
                        let query = self.outliner.all_pages_filter.trim().to_owned();
                        if !query.is_empty() {
                            let target_rel = self
                                .outliner
                                .all_pages_catalog()
                                .into_iter()
                                .next()
                                .map(|(_, rel, _, _)| rel)
                                .unwrap_or_else(|| self.outliner.resolve_slug_rel_path(&query));
                            self.outliner.all_pages_filter.clear();
                            self.active_input = InputTarget::None;
                            self.open_outliner_page_by_rel_path(target_rel, None);
                            self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                        }
                        return true;
                    }
                    InputTarget::ExplorerInline => self.commit_explorer_inline(),
                    InputTarget::RoamPlaceDraft => self.roam_submit_place_draft().map(|_| ()),
                    InputTarget::RoamThingDraft => self
                        .roam_submit_thing_draft(srx_proto::RoamThingKind::Document)
                        .map(|_| ()),
                    InputTarget::RoamSearchQuery => self.roam_submit_search_query().map(|_| ()),
                    InputTarget::RoamHandoffDraft => self.roam_submit_handoff_draft(),
                    InputTarget::RoamCanvasDraft => self.roam_submit_canvas_draft().map(|_| ()),
                    InputTarget::RoamPrincipalDraft => self.roam_set_editor_role_live(),
                    InputTarget::ScmCommitMessage => {
                        let res = self.scm_commit_staged().map(|_| ());
                        if res.is_ok() {
                            self.active_input = InputTarget::None;
                        }
                        res
                    }
                    InputTarget::None
                    | InputTarget::TerminalLive
                    | InputTarget::EditorCanvas
                    | InputTarget::OutlinerBlock => Ok(()),
                };
                self.apply_action_status(res);
                return true;
            }
            "up" if self.active_input == InputTarget::QuickOpen => {
                self.quick_open_selected = self.quick_open_selected.saturating_sub(1);
                return true;
            }
            "down" if self.active_input == InputTarget::QuickOpen => {
                let len = self.goto_anything_items(32).len();
                if len > 0 {
                    self.quick_open_selected =
                        (self.quick_open_selected.saturating_add(1)).min(len - 1);
                }
                return true;
            }
            "up" if self.active_input == InputTarget::EditorLine => {
                if let Some(line) = self.workspace.active_doc.as_ref().map(|d| d.cursor_line) {
                    let _ = self.select_editor_line(line.saturating_sub(1));
                }
                return true;
            }
            "down" if self.active_input == InputTarget::EditorLine => {
                if let Some(line) = self.workspace.active_doc.as_ref().map(|d| d.cursor_line) {
                    let _ = self.select_editor_line(line.saturating_add(1));
                }
                return true;
            }
            _ => {}
        }

        if mod_primary {
            return false;
        }

        let insert_opt = match key_char {
            Some(ch) if !ch.is_empty() && !ch.chars().any(char::is_control) => Some(ch),
            _ if lower_key == "space" => Some(" "),
            _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => Some(key),
            _ => None,
        };
        if let Some(chunk) = insert_opt
            && let Some(buf) = self.active_input_buf_mut()
            && buf.len().saturating_add(chunk.len()) <= MAX_INPUT_BUF_BYTES
        {
            buf.push_str(chunk);
            if self.active_input == InputTarget::QuickOpen {
                self.quick_open_selected = 0;
            } else if self.active_input == InputTarget::EditorFind {
                let q = self.editor_find_buf.clone();
                self.search_active_document(&q);
                self.workspace.active_find_index = 0;
            }
            return true;
        }
        false
    }

    fn trigger_typing_edit_prediction(&mut self) {
        if self.shell.is_kiosk_tv() || self.zed_inline.draft().is_some() {
            return;
        }
        let Some(doc) = self.workspace.active_doc.as_ref() else {
            return;
        };
        let Some(line_range) = doc.buffer.line_byte_range(doc.cursor_line as u64) else {
            return;
        };
        let line_text = doc
            .buffer
            .slice_utf8(line_range.clone())
            .unwrap_or_default();
        let trimmed = line_text
            .strip_suffix("\r\n")
            .or_else(|| line_text.strip_suffix('\n'))
            .unwrap_or(&line_text);
        let rel_byte = trimmed
            .char_indices()
            .nth(doc.cursor_col)
            .map(|(b, _)| b)
            .unwrap_or(trimmed.len());
        let line_prefix = &trimmed[..rel_byte];
        let byte_offset = line_range.start.0.saturating_add(rel_byte as u64) as usize;
        let full_text = doc
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        let rel_path = doc.rel_path.clone();
        let rev = doc.buffer.rev();
        if let Some((reason, suffix)) =
            crate::zed_ai::suggest_local_prediction(line_prefix, &full_text, &rel_path)
        {
            self.zed_prediction
                .propose(rev, rel_path, byte_offset, suffix, reason);
        }
    }
}
