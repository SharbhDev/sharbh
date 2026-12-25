//! GPU-rendered monospace terminal pane powered by `alacritty_terminal` and `AnsiTokens`.

use crate::gpui::assets::icon;
use crate::gpui::tokens::{
    TERM_CELL_W_APPROX, TERM_FONT_PX, TERM_LINE_H, chrome_border, hsla8, pane_border,
    resolve_mono_font, rgba8,
};
use crate::gpui_app::{BottomDrawerTab, InputTarget, SharbhDesktopView};
use crate::terminal::{MAX_TERM_COLS, MAX_TERM_ROWS, MIN_TERM_COLS, MIN_TERM_ROWS, TerminalScreen};
use gpui::{
    ClipboardItem, Context, FontStyle, FontWeight, HighlightStyle, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, MouseMoveEvent, ParentElement, ScrollDelta, ScrollEvent,
    SharedString, StatefulInteractiveElement, Styled, StyledText, UnderlineStyle, canvas, div,
    prelude::FluentBuilder, px,
};
use std::ops::Range;
use std::path::Path;

#[must_use]
fn terminal_grid_for_bounds(width_px: f32, height_px: f32) -> (u16, u16) {
    let cols = if width_px.is_finite() {
        ((width_px - 20.0) / TERM_CELL_W_APPROX)
            .floor()
            .clamp(MIN_TERM_COLS as f32, MAX_TERM_COLS as f32) as u16
    } else {
        MIN_TERM_COLS as u16
    };
    let rows = if height_px.is_finite() {
        ((height_px - 16.0) / TERM_LINE_H)
            .floor()
            .clamp(MIN_TERM_ROWS as f32, MAX_TERM_ROWS as f32) as u16
    } else {
        MIN_TERM_ROWS as u16
    };
    (cols, rows)
}

/// Renders the live interactive terminal pane with `StyledText` rows, selection, and resize.
pub fn render_terminal_pane(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let ansi = spec.ansi();
    let border = chrome_border(theme_id, chrome);
    let kiosk = view.shell.is_kiosk_tv();
    let is_focused = view.active_input == InputTarget::TerminalLive;
    let sessions = &view.shell.live_state().sessions;
    let selected = view.selected_session.clone();
    let mono = resolve_mono_font(view.shell.font_profile());

    let mut tabs = div().flex().flex_row().items_center().gap_1();
    for (idx, sess) in sessions.iter().enumerate() {
        let sid = sess.session_id.clone();
        let is_sel = selected.as_deref() == Some(sess.session_id.as_str());
        let label = view
            .terminal_emulators
            .get(&sess.session_id)
            .map(TerminalScreen::title)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let short = Path::new(&sess.program)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sh");
                format!("{short} #{}", idx + 1)
            });
        let dot_col = if sess.alive {
            chrome.status_pass
        } else {
            chrome.fg_muted
        };
        tabs = tabs.child(
            div()
                .id(SharedString::from(format!("pty-tab-{}", sess.session_id)))
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgba8(if is_sel {
                    ansi.terminal_bg
                } else {
                    chrome.bg_recessed
                }))
                .when(is_sel, |el| {
                    el.border_b_2().border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(is_sel, |el| el.font_weight(FontWeight::SEMIBOLD))
                .text_color(rgba8(if is_sel {
                    chrome.fg_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_session_and_focus(sid.clone());
                    cx.notify();
                }))
                .child(
                    div()
                        .w(px(6.0))
                        .h(px(6.0))
                        .rounded_full()
                        .bg(rgba8(dot_col)),
                )
                .child(label),
        );
    }

    let (cols, rows, scroll_offset) = view
        .selected_session
        .as_deref()
        .and_then(|sid| view.terminal_emulators.get(sid))
        .map(|t| (t.cols(), t.rows(), t.scroll_offset()))
        .unwrap_or((120, 28, 0));

    let has_selection = view.term_selection.is_some();
    let header = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .h(px(32.0))
        .px_2()
        .bg(rgba8(chrome.bg_recessed))
        .border_b_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .min_w_0()
                .child(icon("terminal", 13.0, chrome.accent_primary))
                .child(tabs)
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("pty-btn-new")
                            .p_1()
                            .rounded_sm()
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.new_terminal_and_focus();
                                cx.notify();
                            }))
                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                    )
                }),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("{cols}x{rows}")),
                )
                .when(has_selection, |el| {
                    el.child(
                        div()
                            .id("pty-btn-copy")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(chrome.bg_elevated))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(text) = this.copy_terminal_selection() {
                                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                                }
                                cx.notify();
                            }))
                            .child(icon("copy", 11.0, chrome.accent_primary))
                            .child("Copy"),
                    )
                })
                .child(
                    div()
                        .id("pty-btn-clear")
                        .p_1()
                        .rounded_sm()
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clear_selected_session_output();
                            cx.notify();
                        }))
                        .child(icon("trash", 12.0, chrome.fg_muted)),
                )
                .when(!kiosk && selected.is_some(), |el| {
                    el.child(
                        div()
                            .id("pty-btn-kill")
                            .p_1()
                            .rounded_sm()
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.kill_selected_session();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(icon("x", 12.0, chrome.status_fail)),
                    )
                }),
        );

    let sel_norm = view
        .term_selection
        .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
    let mut rows_el = div().flex().flex_col().flex_1().min_h_0().w_full();

    if let Some(sid) = &view.selected_session {
        if let Some(term) = view.terminal_emulators.get(sid) {
            let visible = term.visible_rows(rows);
            for (row_idx, row) in visible.into_iter().enumerate() {
                if row.spans.is_empty() {
                    rows_el = rows_el.child(div().h(px(TERM_LINE_H)).child(" "));
                    continue;
                }
                let mut line_text = String::new();
                let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
                let mut col_cursor = 0usize;
                for span in row.spans {
                    let start = line_text.len();
                    let span_chars = span.text.chars().count();
                    line_text.push_str(&span.text);
                    let end = line_text.len();

                    let (raw_fg, raw_bg) = if span.inverse {
                        (
                            span.bg.to_bg_rgba8_with_ansi(ansi),
                            span.fg.to_fg_rgba8(ansi),
                        )
                    } else {
                        (
                            span.fg.to_fg_rgba8(ansi),
                            span.bg.to_bg_rgba8_with_ansi(ansi),
                        )
                    };
                    let in_sel = sel_norm.is_some_and(|((r0, c0), (r1, c1))| {
                        row_idx >= r0
                            && row_idx <= r1
                            && (row_idx > r0 || col_cursor >= c0)
                            && (row_idx < r1 || col_cursor <= c1)
                    });
                    let (fg, bg) = if span.is_cursor {
                        if is_focused {
                            (ansi.cursor_fg, ansi.cursor_bg)
                        } else {
                            (raw_fg, ansi.selection_bg)
                        }
                    } else if in_sel {
                        (ansi.terminal_fg, ansi.selection_bg)
                    } else {
                        (raw_fg, raw_bg)
                    };
                    let mut hs = HighlightStyle {
                        color: Some(hsla8(fg)),
                        ..HighlightStyle::default()
                    };
                    if bg != ansi.terminal_bg || span.is_cursor || in_sel {
                        hs.background_color = Some(hsla8(bg));
                    }
                    if span.bold {
                        hs.font_weight = Some(FontWeight::BOLD);
                    }
                    if span.italic {
                        hs.font_style = Some(FontStyle::Italic);
                    }
                    if span.dim {
                        hs.fade_out = Some(0.45);
                    }
                    if span.underline {
                        hs.underline = Some(UnderlineStyle {
                            thickness: px(1.0),
                            color: Some(hsla8(fg)),
                            wavy: false,
                        });
                    }
                    highlights.push((start..end, hs));
                    col_cursor = col_cursor.saturating_add(span_chars);
                }
                rows_el = rows_el.child(
                    div()
                        .h(px(TERM_LINE_H))
                        .child(StyledText::new(line_text).with_highlights(highlights)),
                );
            }
        } else {
            rows_el = rows_el.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Shell connected. Type a command..."),
            );
        }
    } else {
        rows_el = rows_el.child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .flex_1()
                .gap_3()
                .child(icon("terminal", 24.0, chrome.fg_muted))
                .child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
                    if view.shell.live_state().connected {
                        "No active shell session"
                    } else {
                        "Daemon offline - start srxd or press Cmd+K"
                    },
                ))
                .when(!kiosk && view.shell.live_state().connected, |el| {
                    el.child(
                        div()
                            .id("pty-empty-spawn")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.new_terminal_and_focus();
                                cx.notify();
                            }))
                            .child("Start Interactive Shell"),
                    )
                }),
        );
    }

    let entity = cx.entity().clone();
    let bounds_probe = canvas(
        move |bounds, _, cx| {
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let (target_cols, target_rows) = terminal_grid_for_bounds(w, h);
            entity.update(cx, |this, _| {
                this.last_term_bounds = Some(bounds);
                if this.selected_session.is_some()
                    && !this.shell.is_kiosk_tv()
                    && this.last_term_bounds_resize_needed(target_cols, target_rows)
                {
                    let _ = this.resize_selected_session(target_cols, target_rows);
                }
            });
        },
        |_, _, _, _| {},
    )
    .size_full();

    let viewport = div()
        .id("pty-live-viewport")
        .relative()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .p_2()
        .bg(rgba8(ansi.terminal_bg))
        .font_family(mono)
        .text_size(px(TERM_FONT_PX))
        .text_color(rgba8(ansi.terminal_fg))
        .cursor_text()
        .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
            let dy_px: f32 = match ev.delta {
                ScrollDelta::Lines(p) => p.y * TERM_LINE_H * 3.0,
                ScrollDelta::Pixels(p) => p.y.into(),
            };
            this.scroll_active_terminal_px(dy_px);
            cx.notify();
        }))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                if !this.shell.is_kiosk_tv() {
                    if this.selected_session.is_none() && this.shell.live_state().connected {
                        let _ = this.spawn_shell_session();
                    }
                    let _ = this.focus_input(InputTarget::TerminalLive);
                }
                if let Some((r, c)) = this.pixel_to_term_cell(ev.position) {
                    if ev.click_count >= 3 {
                        this.term_selection = Some(((r, 0), (r, 399)));
                        this.term_dragging = false;
                    } else if ev.click_count == 2 {
                        if let Some(sid) = &this.selected_session
                            && let Some(term) = this.terminal_emulators.get(sid)
                        {
                            this.term_selection = Some(term.word_bounds_at(r, c));
                        }
                        this.term_dragging = false;
                    } else {
                        this.term_selection = Some(((r, c), (r, c)));
                        this.term_dragging = true;
                    }
                }
                cx.notify();
            }),
        )
        .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
            if this.term_dragging
                && let Some((anchor, _)) = this.term_selection
                && let Some(cell) = this.pixel_to_term_cell(ev.position)
            {
                this.term_selection = Some((anchor, cell));
                cx.notify();
            }
        }))
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                if this.term_dragging {
                    this.term_dragging = false;
                    if let Some((a, b)) = this.term_selection
                        && a == b
                    {
                        this.term_selection = None;
                    }
                    cx.notify();
                }
            }),
        )
        .child(div().absolute().inset_0().child(bounds_probe))
        .child(rows_el)
        .when(scroll_offset > 0, |el| {
            el.child(
                div()
                    .id("pty-jump-bottom")
                    .absolute()
                    .bottom_2()
                    .right_3()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .bg(rgba8(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_on_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.snap_active_terminal_bottom();
                        cx.notify();
                    }))
                    .child(icon("arrow-down", 11.0, chrome.accent_on_primary))
                    .child(format!("{scroll_offset} lines")),
            )
        });

    let drawer_tabs: [(BottomDrawerTab, &str); 6] = [
        (BottomDrawerTab::Terminal, "Terminal"),
        (BottomDrawerTab::Problems, "Problems"),
        (BottomDrawerTab::Output, "Output"),
        (BottomDrawerTab::DebugConsole, "Debug Console"),
        (BottomDrawerTab::Tasks, "Tasks"),
        (BottomDrawerTab::Processes, "Processes"),
    ];
    let mut drawer_bar = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .h(px(26.0))
        .px_2()
        .bg(rgba8(chrome.bg_recessed))
        .border_b_1()
        .border_color(rgba8(border));
    for (tab, label) in drawer_tabs {
        let active = view.bottom_drawer_tab == tab;
        drawer_bar = drawer_bar.child(
            div()
                .id(SharedString::from(format!("bottom-tab-{label}")))
                .px_2()
                .py_1()
                .rounded_sm()
                .text_xs()
                .when(active, |el| {
                    el.font_weight(FontWeight::SEMIBOLD)
                        .bg(rgba8(chrome.bg_selection))
                })
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.bottom_drawer_tab = tab;
                    cx.notify();
                }))
                .child(label),
        );
    }

    if view.bottom_drawer_tab != BottomDrawerTab::Terminal {
        let mut body = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .p_3()
            .gap_1()
            .bg(rgba8(chrome.bg_canvas))
            .text_xs();
        match view.bottom_drawer_tab {
            BottomDrawerTab::Problems => {
                let filter = view.problems_filter_severity;
                let filter_bar = div().flex().flex_row().items_center().gap_1().children(
                    [(0u8, "All"), (1u8, "Errors"), (2u8, "Warnings")]
                        .into_iter()
                        .map(|(sev, lbl)| {
                            let active = filter == sev;
                            div()
                                .id(SharedString::from(format!("prob-filter-{lbl}")))
                                .px_2()
                                .rounded_sm()
                                .bg(rgba8(if active {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_elevated
                                }))
                                .text_color(rgba8(if active {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.problems_filter_severity = sev;
                                    cx.notify();
                                }))
                                .child(lbl)
                        }),
                );
                body = body.child(filter_bar);
                let active_rel = view
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| d.rel_path.clone());
                let diags: Vec<_> = view
                    .shell
                    .ide()
                    .lsp_overlay
                    .diagnostics
                    .iter()
                    .filter(|d| match filter {
                        1 => d.severity <= 1,
                        2 => d.severity == 2,
                        _ => true,
                    })
                    .take(24)
                    .collect();
                if diags.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("No LSP problems matching filter."),
                    );
                } else {
                    for (idx, d) in diags.into_iter().enumerate() {
                        let d_path = d.path.clone();
                        let d_line = d.line as usize;
                        let can_jump = active_rel.as_deref() == Some(d_path.as_str());
                        body = body.child(
                            div()
                                .id(SharedString::from(format!("prob-row-{idx}")))
                                .text_color(rgba8(if d.severity <= 1 {
                                    chrome.status_fail
                                } else {
                                    chrome.status_warn
                                }))
                                .when(can_jump, |el| {
                                    el.cursor_pointer().on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let res = this.select_editor_line(d_line);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        },
                                    ))
                                })
                                .child(format!(
                                    "{}:{}:{} {}",
                                    d.path,
                                    d.line + 1,
                                    d.character + 1,
                                    d.message
                                )),
                        );
                    }
                }
            }
            BottomDrawerTab::Output => {
                let out = &view.shell.subsystems().output;
                let chan_names: Vec<String> = out.channels.keys().cloned().collect();
                let chan_bar = div().flex().flex_row().items_center().gap_1().children(
                    chan_names.into_iter().take(6).map(|ch| {
                        let active = out.active_channel == ch;
                        let ch_click = ch.clone();
                        div()
                            .id(SharedString::from(format!("out-ch-{ch}")))
                            .px_2()
                            .rounded_sm()
                            .bg(rgba8(if active {
                                chrome.bg_selection
                            } else {
                                chrome.bg_elevated
                            }))
                            .text_color(rgba8(if active {
                                chrome.accent_primary
                            } else {
                                chrome.fg_muted
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.shell.subsystems_mut().output.active_channel =
                                    ch_click.clone();
                                cx.notify();
                            }))
                            .child(ch)
                    }),
                );
                let level_bar = div().flex().flex_row().items_center().gap_1().children(
                    [
                        (crate::subsystems::OutputLogLevel::Trace, "Trace"),
                        (crate::subsystems::OutputLogLevel::Info, "Info"),
                        (crate::subsystems::OutputLogLevel::Warn, "Warn"),
                        (crate::subsystems::OutputLogLevel::Error, "Error"),
                    ]
                    .into_iter()
                    .map(|(lvl, lbl)| {
                        let active = out.min_level == lvl;
                        div()
                            .id(SharedString::from(format!("out-lvl-{lbl}")))
                            .px_1()
                            .rounded_sm()
                            .text_color(rgba8(if active {
                                chrome.accent_primary
                            } else {
                                chrome.fg_muted
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.shell.subsystems_mut().output.min_level = lvl;
                                cx.notify();
                            }))
                            .child(lbl)
                    }),
                );
                body = body.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(chan_bar)
                        .child(level_bar),
                );
                let lines = out.visible_lines();
                if lines.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("No output lines recorded."),
                    );
                } else {
                    for line in lines.into_iter().rev().take(24) {
                        body = body.child(
                            div()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!("[{:?}] {}", line.level, line.text)),
                        );
                    }
                }
            }
            BottomDrawerTab::DebugConsole => {
                let lines = &view.shell.subsystems().debug.console_lines;
                if lines.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("Debug console empty (outputs are secret-scrubbed)."),
                    );
                } else {
                    for line in lines.iter().rev().take(24) {
                        body = body.child(
                            div()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(line.clone()),
                        );
                    }
                }
            }
            BottomDrawerTab::Tasks => {
                let tasks = &view.shell.subsystems().tasks;
                body = body.child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(if tasks.workspace_trusted {
                            chrome.status_pass
                        } else {
                            chrome.status_warn
                        }))
                        .child(if tasks.workspace_trusted {
                            "Tasks (Workspace Trusted)"
                        } else {
                            "Tasks (Restricted Mode — execution blocked)"
                        }),
                );
                for (idx, task) in tasks.tasks.iter().take(24).enumerate() {
                    let lbl_run = task.label.clone();
                    body = body.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!(
                                "{} [{}] · {}{}",
                                task.label,
                                task.group,
                                task.source,
                                if task.auto_run_denied {
                                    " · review required"
                                } else {
                                    ""
                                }
                            ))
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("task-run-{idx}")))
                                        .px_2()
                                        .rounded_sm()
                                        .bg(rgba8(chrome.bg_elevated))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.check_or_run_ui_task(&lbl_run);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Run"),
                                )
                            }),
                    );
                }
            }
            BottomDrawerTab::Processes => {
                let procs = &view.shell.subsystems().processes.processes;
                if procs.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("No managed worker processes registered."),
                    );
                } else {
                    for proc_entry in procs.iter().take(24) {
                        let pid = proc_entry.pid;
                        let protected = proc_entry.protected_daemon;
                        body = body.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!(
                                    "PID {} · {} ({}) · {} KiB{}",
                                    proc_entry.pid,
                                    proc_entry.name,
                                    proc_entry.kind,
                                    proc_entry.rss_kib,
                                    if protected { " · protected" } else { "" }
                                ))
                                .when(!kiosk && !protected, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!("proc-stop-{pid}")))
                                            .px_2()
                                            .rounded_sm()
                                            .bg(rgba8(chrome.bg_elevated))
                                            .text_color(rgba8(chrome.status_fail))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.terminate_ui_process(pid);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Stop"),
                                    )
                                }),
                        );
                    }
                }
            }
            BottomDrawerTab::Terminal => {}
        }
        return div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .rounded_md()
            .bg(rgba8(chrome.bg_canvas))
            .border_1()
            .border_color(rgba8(pane_border(is_focused, theme_id, chrome)))
            .overflow_hidden()
            .child(drawer_bar)
            .child(body);
    }

    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .rounded_md()
        .bg(rgba8(ansi.terminal_bg))
        .border_1()
        .border_color(rgba8(pane_border(is_focused, theme_id, chrome)))
        .overflow_hidden()
        .child(drawer_bar)
        .child(header)
        .child(viewport)
}

#[cfg(test)]
mod tests {
    use super::terminal_grid_for_bounds;
    use crate::terminal::{MAX_TERM_COLS, MAX_TERM_ROWS, MIN_TERM_COLS, MIN_TERM_ROWS};

    #[test]
    fn terminal_grid_for_bounds_guards_non_finite_and_clamps_range() {
        let min_cols = MIN_TERM_COLS as u16;
        let max_cols = MAX_TERM_COLS as u16;
        let min_rows = MIN_TERM_ROWS as u16;
        let max_rows = MAX_TERM_ROWS as u16;
        assert_eq!(
            terminal_grid_for_bounds(f32::NAN, f32::NAN),
            (min_cols, min_rows)
        );
        assert_eq!(
            terminal_grid_for_bounds(f32::INFINITY, f32::NEG_INFINITY),
            (min_cols, min_rows)
        );
        assert_eq!(terminal_grid_for_bounds(-50.0, 0.0), (min_cols, min_rows));
        assert_eq!(
            terminal_grid_for_bounds(100_000.0, 100_000.0),
            (max_cols, max_rows)
        );
        let (cols, rows) = terminal_grid_for_bounds(800.0, 556.0);
        assert!((min_cols..=max_cols).contains(&cols));
        assert!((min_rows..=max_rows).contains(&rows));
    }
}
