//! Ratatui rendering for all 5 panes, approval modal, undo toast, and smoke render.

use crate::report::ReportComposerModal;
use crate::theme::{fg_style, idx256_for_role, safety_badge_style, safety_border_style};
use crate::{ApprovalDecisionOption, LayoutMode, LeaderGroup, TuiApp, TuiError, TuiPane};
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Sparkline, Wrap};
use srx_icons::theme::OutputCapability;
use srx_icons::{DefaultIconRegistry, IconRegistry};

/// Maps the active adaptive fidelity profile onto a Ratatui border style.
#[must_use]
pub const fn tui_border_type_for_morph(
    profile: srx_proto::FidelityProfile,
    focused: bool,
    ascii_only: bool,
) -> BorderType {
    if ascii_only {
        return BorderType::Plain;
    }
    match profile {
        srx_proto::FidelityProfile::Terminal
        | srx_proto::FidelityProfile::Embedded
        | srx_proto::FidelityProfile::Flat => BorderType::Plain,
        srx_proto::FidelityProfile::Balanced => BorderType::Rounded,
        srx_proto::FidelityProfile::Full => {
            if focused {
                BorderType::Double
            } else {
                BorderType::Rounded
            }
        }
    }
}

/// Renders the full pane layout or compact `srx mini` layout into `frame`.
pub fn render_app(frame: &mut Frame<'_>, app: &TuiApp) {
    let area = frame.area();
    let use_mini = app.layout_mode == LayoutMode::Mini
        || area.width < crate::editor::TUI_SPLIT_MIN_COLS
        || area.height < 28;
    if app.zen_mode {
        if app.active_pane == TuiPane::Editor {
            render_editor(frame, area, app);
        } else {
            render_chat(frame, area, app);
        }
    } else if use_mini {
        render_mini_layout(frame, area, app);
    } else {
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(3),
            ])
            .split(area);

        render_header(frame, vertical[0], app);

        let middle = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(22),
                Constraint::Percentage(46),
                Constraint::Percentage(32),
            ])
            .split(vertical[1]);

        render_sessions(frame, middle[0], app);
        if app.active_pane == TuiPane::Editor {
            render_editor(frame, middle[1], app);
        } else {
            render_chat(frame, middle[1], app);
        }

        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(34),
                Constraint::Percentage(33),
                Constraint::Percentage(33),
            ])
            .split(middle[2]);

        render_dag(frame, right[0], app);
        render_diff(frame, right[1], app);
        render_mcp_app(frame, right[2], app);
        render_footer(frame, vertical[2], app);
    }

    if let Some(modal) = app.approval_modal.as_ref().filter(|m| m.is_open()) {
        render_approval_modal(frame, area, app, modal);
    } else if let Some(report) = &app.report_modal {
        render_report_modal(frame, area, app, report);
    } else if app.context_overlay.visible {
        render_context_overlay(frame, area, app);
    } else if app.leader_hud.active {
        render_leader_hud(frame, area, app);
    } else if app.overlay != crate::app::TuiOverlay::None {
        render_antigravity_overlay(frame, area, app);
    }
    render_typeahead_popup(frame, area, app);
}

fn build_header_line<'a>(
    app: &'a TuiApp,
    inner_width: usize,
    allow_full: bool,
    prefix_candidates: Vec<String>,
    include_usage: bool,
) -> Line<'a> {
    let mut badge_spans: Vec<Span<'a>> = Vec::new();
    if include_usage && let Some(u) = &app.usage {
        let (badge, alert) = srx_kit::format_ambient_usage_badge(
            u.prompt_tokens,
            u.completion_tokens,
            u.total_usd_micros,
            u.task_usd_cap_micros,
            &u.circuit_breaker_state,
        );
        let spec = app.theme.spec;
        let style = if alert {
            safety_badge_style(spec, false, app.output_cap)
        } else {
            let role = spec.ansi().role_muted;
            fg_style(
                role,
                spec.chrome().fg_muted,
                idx256_for_role(spec, role),
                app.output_cap,
            )
        };
        badge_spans.push(Span::styled(badge, style));
    }
    if app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
        badge_spans.push(Span::styled(
            "[AIRGAP:LOCAL]",
            safety_badge_style(app.theme.spec, false, app.output_cap),
        ));
    }
    if app.proximity_view.radio_active && !app.proximity_view.badge_label.is_empty() {
        badge_spans.push(Span::styled(
            format!("[{}]", app.scrub_text(&app.proximity_view.badge_label)),
            safety_badge_style(app.theme.spec, true, app.output_cap),
        ));
        if app.airgap_view.egress_tier != srx_proto::EgressTier::AirgapLocal
            && app.proximity_view.transport_mode.is_some()
            && let Some(summary) = app.proximity_view.dtn_spool_summary()
        {
            badge_spans.push(Span::styled(
                app.scrub_text(&summary),
                safety_badge_style(app.theme.spec, true, app.output_cap),
            ));
        }
    }
    if let Some(label) = app.mesh_banner.badge_label() {
        badge_spans.push(Span::styled(
            format!("[{}]", app.scrub_text(&label)),
            safety_badge_style(app.theme.spec, !app.mesh_banner.is_alert(), app.output_cap),
        ));
    }
    if let Some(label) = app.identity_view.badge_label() {
        badge_spans.push(Span::styled(
            format!("[{label}]"),
            safety_badge_style(
                app.theme.spec,
                !app.identity_view.is_airgap_paused(),
                app.output_cap,
            ),
        ));
    }
    if app.pending_device_approvals > 0 {
        badge_spans.push(Span::styled(
            format!("[Pending Devices: {}]", app.pending_device_approvals),
            safety_badge_style(app.theme.spec, false, app.output_cap),
        ));
    }
    if include_usage && !app.threads.is_empty() {
        badge_spans.push(Span::raw(format!("Threads: {}", app.threads.len())));
    }
    if include_usage
        && (!app.zed_delta.ops.is_empty() || !app.zed_delta.ignored_unsafe_keys.is_empty())
    {
        badge_spans.push(Span::raw(app.scrub_text(&app.zed_delta.header_badge())));
    }
    if app.has_pending_approval() {
        badge_spans.push(Span::styled(
            "[APPROVAL PENDING (Alt+A)]",
            safety_badge_style(app.theme.spec, true, app.output_cap),
        ));
    }

    let badges_only_width: usize = badge_spans
        .iter()
        .map(|s| s.content.chars().count())
        .sum::<usize>()
        + badge_spans.len().saturating_sub(1) * 3;
    let trailing_with_prefix_sep: usize = if badge_spans.is_empty() {
        0
    } else {
        badges_only_width + 3
    };
    let budget = inner_width.saturating_sub(trailing_with_prefix_sep);

    let start_idx = usize::from(!allow_full);
    let status = prefix_candidates
        .into_iter()
        .skip(start_idx)
        .find(|cand| cand.chars().count() <= budget)
        .unwrap_or_default();

    let mut spans = Vec::with_capacity(1 + badge_spans.len() * 2);
    if !status.is_empty() {
        spans.push(Span::raw(status));
    }
    for badge in badge_spans {
        if !spans.is_empty() {
            spans.push(Span::raw(" | "));
        }
        spans.push(badge);
    }
    Line::from(spans)
}

fn render_mini_layout(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(area);

    let full = format!(
        "Sharbh Mini | Mode: {} | Pane: {} | Theme: {}",
        app.composer.mode.label(),
        app.active_pane.title(),
        theme_header_label(app),
    );
    let compact = format!(
        "Sharbh Mini | {} | {}",
        app.active_pane.title(),
        theme_header_label(app),
    );
    let header_line = build_header_line(
        app,
        usize::from(vertical[0].width),
        true,
        vec![full, compact, "Sharbh Mini".to_owned()],
        false,
    );
    frame.render_widget(Paragraph::new(header_line), vertical[0]);

    match app.active_pane {
        TuiPane::Sessions => render_sessions(frame, vertical[1], app),
        TuiPane::ChatPty => render_chat(frame, vertical[1], app),
        TuiPane::DagPlan => render_dag(frame, vertical[1], app),
        TuiPane::DiffReview => render_diff(frame, vertical[1], app),
        TuiPane::McpApp => render_mcp_app(frame, vertical[1], app),
        TuiPane::Editor => render_editor(frame, vertical[1], app),
    }

    let footer_text = format!(
        "> {}  [Tab=Pane Ctrl+K=Leader /report /mini]",
        app.scrub_text(&app.composer.buffer)
    );
    frame.render_widget(Paragraph::new(footer_text), vertical[2]);
}

fn pane_block(pane: TuiPane, app: &TuiApp) -> Block<'static> {
    let spec = app.theme.spec;
    let style = if pane == app.active_pane {
        let role = spec.ansi().role_accent;
        fg_style(
            role,
            spec.chrome().focus_ring,
            idx256_for_role(spec, role),
            app.output_cap,
        )
        .add_modifier(Modifier::BOLD)
    } else {
        let role = spec.ansi().role_muted;
        fg_style(
            role,
            spec.chrome().border_default,
            idx256_for_role(spec, role),
            app.output_cap,
        )
    };
    let focused = pane == app.active_pane;
    Block::default()
        .title(pane.title())
        .borders(Borders::ALL)
        .border_type(tui_border_type_for_morph(
            app.morph_slider.active_profile,
            focused,
            app.output_cap == OutputCapability::NoColor,
        ))
        .border_style(style)
}

fn theme_header_label(app: &TuiApp) -> String {
    let slug = app.theme.selection.id.slug();
    if app.theme.selection.cvd_safe {
        format!("{slug}+cvd")
    } else {
        slug.to_owned()
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(24)])
        .split(area);

    let diag = app.worker_diag.summary_badge().map(|b| app.scrub_text(&b));
    let base = format!(
        "Sharbh TUI | Mode: {} | Active: {} | Theme: {}",
        app.composer.mode.label(),
        app.active_pane.title(),
        theme_header_label(app),
    );
    let compact = format!(
        "Sharbh | {} | {}",
        app.active_pane.title(),
        theme_header_label(app),
    );
    let mut candidates = Vec::with_capacity(5);
    if let Some(ref d) = diag {
        candidates.push(format!("{base} | {d}"));
        candidates.push(format!("{compact} | {d}"));
        candidates.push(format!("Sharbh | {d}"));
    } else {
        candidates.push(base);
    }
    candidates.push(compact);
    candidates.push("Sharbh".to_owned());
    let header_line = build_header_line(
        app,
        usize::from(cols[0].width.saturating_sub(2)),
        cols[0].width >= 68,
        candidates,
        true,
    );
    let bar =
        Paragraph::new(header_line).block(Block::default().borders(Borders::ALL).border_type(
            tui_border_type_for_morph(
                app.morph_slider.active_profile,
                false,
                app.output_cap == OutputCapability::NoColor,
            ),
        ));
    frame.render_widget(bar, cols[0]);

    if let Some(sp) = &app.sparkline {
        let spec = app.theme.spec;
        let role = spec.ansi().role_pass;
        let spark_style = fg_style(
            role,
            spec.chrome().status_pass,
            idx256_for_role(spec, role),
            app.output_cap,
        );
        let start = sp.samples.len().saturating_sub(sp.max_samples);
        let spark = Sparkline::default()
            .block(
                Block::default()
                    .title("RSS MB")
                    .borders(Borders::ALL)
                    .border_type(tui_border_type_for_morph(
                        app.morph_slider.active_profile,
                        false,
                        app.output_cap == OutputCapability::NoColor,
                    )),
            )
            .data(&sp.samples[start..])
            .style(spark_style);
        frame.render_widget(spark, cols[1]);
    }
}

fn render_sessions(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let mut lines: Vec<Line<'_>> = Vec::new();
    let filter_suffix = if app.thread_provider_filter == "all" {
        String::new()
    } else {
        format!(" | Filter: {}", app.thread_provider_filter)
    };
    lines.push(Line::from(format!(
        "Thread Hub: {} | Pending Devices: {}{filter_suffix}",
        app.threads.len(),
        app.pending_device_approvals
    )));
    for t in app
        .threads
        .iter()
        .filter(|t| app.thread_provider_filter == "all" || t.provider == app.thread_provider_filter)
        .take(6)
    {
        let marker = if app.active_thread_id.as_deref() == Some(t.id.as_str()) {
            "*"
        } else {
            " "
        };
        lines.push(Line::from(app.scrub_text(&format!(
            "{marker} thr:{} [{}/{}] t={} q={}",
            t.title, t.provider, t.model, t.turn_count, t.queued_count
        ))));
    }
    for s in &app.sessions {
        lines.push(Line::from(app.scrub_text(s)));
    }
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::Sessions, app))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_chat(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let lines: Vec<Line<'_>> = app
        .chat_lines
        .iter()
        .map(|s| Line::from(app.scrub_text(s)))
        .collect();
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::ChatPty, app))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_dag(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spec = app.theme.spec;
    let mut lines: Vec<Line<'_>> = Vec::new();
    if let Some(review) = &app.proposal_review {
        let accent_style = fg_style(
            spec.ansi().role_accent,
            spec.chrome().accent_primary,
            idx256_for_role(spec, spec.ansi().role_accent),
            app.output_cap,
        )
        .add_modifier(Modifier::BOLD);
        let pass_style = fg_style(
            spec.ansi().role_pass,
            spec.chrome().status_pass,
            idx256_for_role(spec, spec.ansi().role_pass),
            app.output_cap,
        );
        let muted_style = fg_style(
            spec.ansi().role_muted,
            spec.chrome().fg_muted,
            idx256_for_role(spec, spec.ansi().role_muted),
            app.output_cap,
        );
        for raw in review.render_checklist_lines() {
            let clean = app.scrub_text(&raw);
            let style = if review.has_tainted_sources() && clean.contains("tainted_sources=") {
                safety_badge_style(spec, false, app.output_cap)
            } else if raw.starts_with('>') {
                accent_style
            } else if clean.contains("[x]") {
                pass_style
            } else {
                muted_style
            };
            lines.push(Line::from(Span::styled(clean, style)));
        }
        lines.push(Line::from(Span::styled(
            "Keys (DAG, empty input): j/k move | Space toggle | a all | c clear | /plan-apply | /plan-discard",
            muted_style,
        )));
        lines.push(Line::from(Span::styled("---", muted_style)));
    }
    let body_lines: Vec<Line<'_>> = match app.plan_view_mode {
        crate::PlanViewMode::DagTree => app
            .dag_lines
            .iter()
            .map(|s| Line::from(app.scrub_text(s)))
            .collect(),
        crate::PlanViewMode::Kanban => {
            let mut todo = Vec::new();
            let mut wip = Vec::new();
            let mut blk = Vec::new();
            let mut done = Vec::new();
            for raw in &app.dag_lines {
                let clean = app.scrub_text(raw);
                let lower = clean.to_ascii_lowercase();
                if lower.contains("[done]") {
                    done.push(clean);
                } else if lower.contains("[blocked]") || lower.contains("[blk]") {
                    blk.push(clean);
                } else if lower.contains("[active]")
                    || lower.contains("[wip]")
                    || lower.contains("[in-progress]")
                {
                    wip.push(clean);
                } else {
                    todo.push(clean);
                }
            }
            vec![
                Line::from(format!("[TODO] ({}): {}", todo.len(), todo.join(" | "))),
                Line::from(format!("[WIP]  ({}): {}", wip.len(), wip.join(" | "))),
                Line::from(format!("[BLK]  ({}): {}", blk.len(), blk.join(" | "))),
                Line::from(format!("[DONE] ({}): {}", done.len(), done.join(" | "))),
            ]
        }
    };
    lines.extend(body_lines);
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::DagPlan, app))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_diff(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spec = app.theme.spec;
    let mut lines: Vec<Line<'_>> = Vec::new();
    let sections = app.diff_review.prioritized_sections();
    if sections.is_empty() {
        lines.push(Line::from(format!("Scope: {:?}", app.diff_review.scope)));
        lines.push(Line::from("No pending hunks."));
    } else {
        let mut high = 0usize;
        let mut normal = 0usize;
        let mut boilerplate = 0usize;
        for section in &sections {
            match section.risk {
                srx_kit::DiffHunkRisk::High => high += 1,
                srx_kit::DiffHunkRisk::Normal => normal += 1,
                srx_kit::DiffHunkRisk::Boilerplate => boilerplate += 1,
            }
        }
        let fold_hint = if boilerplate > 0 {
            " | f or /diff-fold: expand/fold"
        } else {
            ""
        };
        lines.push(Line::from(format!(
            "Scope: {:?} | High: {high} | Std: {normal} | Folded: {boilerplate}{fold_hint}",
            app.diff_review.scope
        )));
        let muted_style = fg_style(
            spec.ansi().role_muted,
            spec.chrome().fg_muted,
            idx256_for_role(spec, spec.ansi().role_muted),
            app.output_cap,
        );
        for section in &sections {
            let show_header = sections.len() > 1 || section.risk != srx_kit::DiffHunkRisk::Normal;
            if show_header {
                let path_clean = app.scrub_text(&section.path);
                let count = section.lines.len();
                match section.risk {
                    srx_kit::DiffHunkRisk::High => {
                        lines.push(Line::from(Span::styled(
                            format!("[HIGH] {path_clean} ({count} lines)"),
                            safety_badge_style(spec, false, app.output_cap),
                        )));
                    }
                    srx_kit::DiffHunkRisk::Normal => {
                        lines.push(Line::from(Span::styled(
                            format!("[STD] {path_clean} ({count} lines)"),
                            muted_style,
                        )));
                    }
                    srx_kit::DiffHunkRisk::Boilerplate => {
                        if !app.diff_review.show_boilerplate_hunks {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "[AUTO-FOLD] {path_clean} ({count} lines) — press f or /diff-fold to expand"
                                ),
                                muted_style,
                            )));
                            continue;
                        }
                        lines.push(Line::from(Span::styled(
                            format!("[AUTO-FOLD] {path_clean} ({count} lines) [expanded]"),
                            muted_style,
                        )));
                    }
                }
            }
            for h in &section.lines {
                let clean = app.scrub_text(h);
                if clean.starts_with("@@") {
                    let role = spec.ansi().role_hunk;
                    lines.push(Line::from(Span::styled(
                        clean,
                        fg_style(
                            role,
                            spec.diff().hunk_fg,
                            idx256_for_role(spec, role),
                            app.output_cap,
                        ),
                    )));
                } else if clean.starts_with('+') && !clean.starts_with("+++") {
                    let role = spec.ansi().role_diff_add;
                    lines.push(Line::from(Span::styled(
                        clean,
                        fg_style(
                            role,
                            spec.diff().add_fg,
                            idx256_for_role(spec, role),
                            app.output_cap,
                        ),
                    )));
                } else if clean.starts_with('-') && !clean.starts_with("---") {
                    let role = spec.ansi().role_diff_del;
                    lines.push(Line::from(Span::styled(
                        clean,
                        fg_style(
                            role,
                            spec.diff().del_fg,
                            idx256_for_role(spec, role),
                            app.output_cap,
                        ),
                    )));
                } else {
                    lines.push(Line::from(clean));
                }
            }
        }
    }
    if let Some(toast) = &app.diff_review.active_toast {
        let role = spec.ansi().role_warn;
        let toast_style = fg_style(
            role,
            spec.chrome().status_warn,
            idx256_for_role(spec, role),
            app.output_cap,
        )
        .add_modifier(Modifier::BOLD);
        lines.push(Line::from(Span::styled(
            format!("UndoToast ({} ms): press u to restore", toast.ttl_ms),
            toast_style,
        )));
    }
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::DiffReview, app))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_mcp_app(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let lines = match &app.mcp_app {
        Some(manifest) => vec![
            Line::from(format!("Title: {}", app.scrub_text(&manifest.title))),
            Line::from(format!("URI: {}", app.scrub_text(&manifest.uri))),
            Line::from(app.scrub_text(&manifest.tui_fallback)),
        ],
        None => vec![Line::from("No active ui:// app.")],
    };
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::McpApp, app))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_editor(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let ed = &app.editor;
    let dirty_mark = if ed.dirty { "*" } else { "" };
    let macro_badge = if ed.macro_recording { " [REC]" } else { "" };
    let large_badge = if ed.is_large_file_mode() {
        " [LargeFileMode]"
    } else {
        ""
    };
    let cursors = ed.session.cursors.selections.len();
    let bookmarks = ed.session.bookmarks.list().len();
    let header = format!(
        "{}{dirty_mark}{macro_badge}{large_badge} | cursors={cursors} bookmarks={bookmarks} | {}",
        app.scrub_text(&ed.rel_path),
        app.scrub_text(&ed.status_message)
    );
    let mut lines = vec![Line::from(header)];
    if !ed.is_large_file_mode() {
        let content = ed.text();
        for (idx, line) in content
            .lines()
            .take(area.height.saturating_sub(3) as usize)
            .enumerate()
        {
            lines.push(Line::from(format!(
                "{:>4} | {}",
                idx + 1,
                app.scrub_text(line)
            )));
        }
    } else {
        lines.push(Line::from("Read-only viewport pager active (> 4 MiB)."));
    }

    if ed.split_enabled && crate::editor::TuiEditorState::can_split_two_panes(area.width) {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);
        let primary = Paragraph::new(lines).block(pane_block(TuiPane::Editor, app));
        frame.render_widget(primary, panes[0]);
        let secondary_label = ed.secondary_path.as_deref().unwrap_or("(empty split)");
        let secondary = Paragraph::new(Line::from(app.scrub_text(secondary_label))).block(
            Block::default()
                .title("Editor Split")
                .borders(Borders::ALL)
                .border_type(tui_border_type_for_morph(
                    app.morph_slider.active_profile,
                    false,
                    app.output_cap == OutputCapability::NoColor,
                )),
        );
        frame.render_widget(secondary, panes[1]);
    } else {
        let widget = Paragraph::new(lines).block(pane_block(TuiPane::Editor, app));
        frame.render_widget(widget, area);
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let text = format!(
        "[{}] Prompt> {}  [Enter=Queue Alt+Enter=Steer Ctrl+K=Leader /settings /keybinds /models]",
        app.active_mode,
        app.scrub_text(&app.composer.buffer)
    );
    let widget = Paragraph::new(text).block(Block::default().borders(Borders::ALL).border_type(
        tui_border_type_for_morph(
            app.morph_slider.active_profile,
            false,
            app.output_cap == OutputCapability::NoColor,
        ),
    ));
    frame.render_widget(widget, area);
}

fn render_typeahead_popup(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let buf = app.composer.buffer.as_str();
    let label = if buf.starts_with('/') && !buf.contains(' ') {
        let hits = crate::antigravity::slash_completions(buf);
        if hits.is_empty() {
            return;
        }
        hits.iter()
            .take(5)
            .map(|h| format!("{} ({})", h.command, h.summary))
            .collect::<Vec<_>>()
            .join(" | ")
    } else if let Some(at_pos) = buf.rfind('@')
        && !buf[at_pos..].contains(' ')
    {
        let hits = crate::antigravity::mention_completions(
            &buf[at_pos + 1..],
            &[],
            &app.sessions,
            &["AGENTS.md".to_owned()],
            &[],
        );
        if hits.is_empty() {
            return;
        }
        hits.iter()
            .take(5)
            .map(|h| h.insert_text.clone())
            .collect::<Vec<_>>()
            .join(" | ")
    } else {
        return;
    };
    if area.height < 6 {
        return;
    }
    let popup_area = Rect {
        x: area.x,
        y: area.y.saturating_add(area.height.saturating_sub(5)),
        width: area.width,
        height: 2,
    };
    frame.render_widget(Clear, popup_area);
    let widget = Paragraph::new(app.scrub_text(&label)).block(
        Block::default()
            .title("Tab to complete")
            .borders(Borders::TOP),
    );
    frame.render_widget(widget, popup_area);
}

fn render_antigravity_overlay(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let popup = centered_rect(64, 52, area);
    frame.render_widget(Clear, popup);
    let (title, body) = match app.overlay {
        crate::app::TuiOverlay::Agents => {
            let mut lines = vec![
                Line::from(format!("Active Mode: {}", app.active_mode)),
                Line::from(format!(
                    "Sessions: {} | Threads: {} | Pending Devices: {} | Subagents: {}/16 | Swarm Events: {}",
                    app.sessions.len(),
                    app.threads.len(),
                    app.pending_device_approvals,
                    app.subagents.len(),
                    app.swarm_events.len()
                )),
            ];
            for sa in app.subagents.iter().take(8) {
                lines.push(Line::from(app.scrub_text(&format!(
                    "  {} [{}] {} ({})",
                    sa.conversation_id, sa.type_name, sa.role, sa.state
                ))));
            }
            lines.push(Line::from(
                "Commands: /agents spawn <type> <role> <prompt> | /agents kill <id|all>",
            ));
            ("Agents & Swarm Monitor (Esc to close)", lines)
        }
        crate::app::TuiOverlay::Settings => (
            "Settings (Esc to close)",
            vec![
                Line::from(format!("Mode: {}", app.active_mode)),
                Line::from(format!("Theme: {}", theme_header_label(app))),
                Line::from(format!(
                    "Morph Level: {} (Left/Right or /morph)",
                    app.morph_slider_bar()
                )),
                Line::from(format!(
                    "Sandbox Override (--sandbox): {}",
                    app.cli_sandbox_override
                )),
                Line::from(format!("Extra Dirs (--add-dir): {}", app.extra_dirs.len())),
                Line::from("--- T3 Code Thread Hub ---"),
                Line::from(format!(
                    "Default Provider: {} | Default Env: {}",
                    app.scrub_text(&app.settings_model.default_thread_provider),
                    app.scrub_text(&app.settings_model.default_thread_env_mode)
                )),
                Line::from(format!(
                    "Prompt Mode: {} | Auto Checkpoint: {}",
                    app.scrub_text(&app.settings_model.default_prompt_delivery),
                    app.settings_model.auto_checkpoint_per_turn
                )),
                Line::from(format!(
                    "PR Base: {} | Control-Plane Port: {} (+{})",
                    app.scrub_text(&app.settings_model.default_pr_base_branch),
                    app.settings_model.control_plane_port,
                    app.settings_model.control_plane_port_offset
                )),
                Line::from(format!(
                    "Untrusted t3.json Hooks Blocked: {} | Device Approval Required: {}",
                    app.settings_model.t3_untrusted_hooks_blocked,
                    app.settings_model.require_approval_for_new_devices
                )),
                Line::from(format!(
                    "BYO Quota Telemetry: {}",
                    app.settings_model.show_byo_quota_telemetry
                )),
                Line::from(
                    "Edit: /set <provider|env|delivery|autockpt|pr_base|port|port_offset|hooks|device_approval|quota> <val>",
                ),
            ],
        ),
        crate::app::TuiOverlay::Plugins => (
            "Plugins & Customizations (Esc to close)",
            vec![
                Line::from("Workspace root: .agents/{rules,skills,plugins,hooks}"),
                Line::from("Use `srx plugin list` or `srx plugin search <q>` for details."),
            ],
        ),
        crate::app::TuiOverlay::BtwDrawer => {
            let mut lines = Vec::new();
            if app.btw_lines.is_empty() {
                lines.push(Line::from("No /btw side questions yet."));
            } else {
                for l in app.btw_lines.iter().rev().take(8).rev() {
                    lines.push(Line::from(app.scrub_text(l)));
                }
            }
            ("Side Questions (/btw read-only, Esc to close)", lines)
        }
        crate::app::TuiOverlay::AuxPane => {
            let tab = crate::antigravity::TUI_AUX_TABS
                .get(app.aux_tab_index)
                .copied()
                .unwrap_or(crate::antigravity::TUI_AUX_TABS[0]);
            let lines = vec![
                Line::from(format!("Active Tab: {tab} (/aux to cycle)")),
                Line::from(format!(
                    "Subagents: {}/16 | Attachments: {} | Model: {} ({})",
                    app.subagents.len(),
                    app.attachments.len(),
                    app.scrub_text(&app.active_model),
                    app.scrub_text(&app.thinking_level)
                )),
                Line::from(
                    "Tabs: Subagents | BackgroundTasks | Artifacts | FilesChanged | Terminals",
                ),
            ];
            ("Auxiliary Pane (Esc to close)", lines)
        }
        crate::app::TuiOverlay::AskQuestion => {
            let mut lines = Vec::new();
            if let Some(ref q) = app.pending_question {
                lines.push(Line::from(app.scrub_text(&q.question)));
                for (i, opt) in q.options.iter().enumerate() {
                    let marker = if i == q.selected { ">" } else { " " };
                    lines.push(Line::from(format!(
                        "{marker} [{}] {}",
                        i + 1,
                        app.scrub_text(opt)
                    )));
                }
            } else {
                lines.push(Line::from("No pending question."));
            }
            ("Question (Esc to dismiss)", lines)
        }
        crate::app::TuiOverlay::IdeWorkbench(tab) => {
            let (tab_name, desc) = match tab {
                crate::app::IdeOverlayTab::Tasks => (
                    "Tasks",
                    "Declarative .srx/tasks.toml & .vscode/tasks.json (auto-run denied).",
                ),
                crate::app::IdeOverlayTab::Problems => (
                    "Problems",
                    "LSP & deterministic problem matchers (rustc, gcc/clang, tsc/eslint).",
                ),
                crate::app::IdeOverlayTab::Settings => (
                    "Settings",
                    "UserGlobal/Workspace scoped settings (tighten-only security keys).",
                ),
                crate::app::IdeOverlayTab::Keybindings => (
                    "Keybindings",
                    "Searchable chords with conflict detection (Std/Vim/Helix).",
                ),
                crate::app::IdeOverlayTab::Trust => (
                    "Workspace Trust",
                    "Fail-closed Restricted Mode until explicit operator trust.",
                ),
                crate::app::IdeOverlayTab::ImportVsCode => (
                    "Import VS Code",
                    "Passive JSONC import via `srx ide import-vscode` (zero script execution).",
                ),
            };
            let lines = vec![
                Line::from(format!("Active Tab: {tab_name}")),
                Line::from(desc),
                Line::from(format!(
                    "Zen Mode: {} (/zen to toggle)",
                    if app.zen_mode { "ON" } else { "OFF" }
                )),
                Line::from(
                    "Commands: /tasks | /problems | /settings | /keybindings | /trust | /import-vscode | /zen",
                ),
            ];
            ("IDE Workbench (Esc to close)", lines)
        }
        crate::app::TuiOverlay::None => return,
    };
    let widget = Paragraph::new(body)
        .block(Block::default().title(title).borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, popup);
}

fn render_approval_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    modal: &crate::ApprovalModal,
) {
    let popup = centered_rect(64, 48, area);
    frame.render_widget(Clear, popup);

    let spec = app.theme.spec;
    let icons = DefaultIconRegistry::new();
    let mut lines: Vec<Line<'_>> = Vec::new();
    if !modal.card.reversible {
        let sym = icons.text_symbol("non-reversible", app.icon_mode);
        lines.push(Line::from(Span::styled(
            format!("[NON-REVERSIBLE] {sym}"),
            safety_badge_style(spec, true, app.output_cap),
        )));
    }
    if modal.card.tainted {
        let sym = icons.text_symbol("context-tainted", app.icon_mode);
        lines.push(Line::from(Span::styled(
            format!("[TAINTED] {sym}"),
            safety_badge_style(spec, true, app.output_cap),
        )));
    }
    lines.extend([
        Line::from(format!(
            "Action: {}",
            app.scrub_text(&modal.card.scope_summary)
        )),
        Line::from(format!(
            "Command: {}",
            app.scrub_text(&modal.card.command_preview)
        )),
        Line::from(format!(
            "Impact: {} files, {} symbols",
            modal.card.impacted_file_count, modal.card.impacted_symbol_count
        )),
        Line::from(""),
    ]);

    for (idx, opt) in ApprovalDecisionOption::ALL.iter().enumerate() {
        let marker = if idx == modal.selected_index {
            ">"
        } else {
            " "
        };
        lines.push(Line::from(format!("{marker} {}", opt.label())));
    }
    lines.push(Line::from(""));
    lines.push(Line::from("[Enter=Confirm  Alt+A=Minimize]"));
    if modal.esc_hint_visible {
        lines.push(Line::from(Span::styled(
            srx_kit::APPROVAL_ESC_MICRO_HINT,
            safety_badge_style(spec, false, app.output_cap),
        )));
    }

    let block = Block::default()
        .title("Approval Required")
        .borders(Borders::ALL)
        .border_style(safety_border_style(spec, app.output_cap));
    let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    frame.render_widget(widget, popup);
}

fn render_report_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    modal: &ReportComposerModal,
) {
    let popup = centered_rect(72, 60, area);
    frame.render_widget(Clear, popup);

    let symptom_label = match modal.symptom_kind {
        Some(s) => format!("{s:?}"),
        None => "None".to_owned(),
    };
    let digest_line = match modal.preview_sha256 {
        Some(d) => srx_kernel::sha256_lower_hex(&d),
        None => "(not prepared)".to_owned(),
    };
    let confirm_label = if modal.confirmed_sha256.is_some() {
        "confirmed"
    } else {
        "unconfirmed"
    };

    let mut lines = vec![
        Line::from(format!(
            "Kind: {:?} | Symptom: {symptom_label} | Surface: {:?}",
            modal.kind, modal.surface
        )),
        Line::from(format!("Title: {}", app.scrub_text(&modal.title))),
        Line::from(format!("Body: {}", app.scrub_text(&modal.body))),
        Line::from(format!("body_sha256: {digest_line} ({confirm_label})")),
        Line::from(format!(
            "Redactions: paths={} secrets={} | Egress: {:?}",
            modal.path_redaction_count, modal.secret_redaction_count, modal.egress
        )),
    ];
    for warn in &modal.warnings {
        lines.push(Line::from(format!("WARN: {}", app.scrub_text(warn))));
    }
    if let Some(err) = &modal.last_error {
        lines.push(Line::from(format!("ERROR: {}", app.scrub_text(err))));
    }
    lines.push(Line::from("[Esc=Close]"));

    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .title("/report Composer")
                .borders(Borders::ALL),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, popup);
}

fn render_leader_hud(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let popup = centered_rect(48, 36, area);
    frame.render_widget(Clear, popup);
    let (title, entries): (&str, &[&str]) = match app.leader_hud.group {
        LeaderGroup::Root => (
            "Leader (SPC / Ctrl+K)",
            &[
                "h  Help / Report",
                "u  UI / Theme",
                "w  Window / Mini",
                "a  Agent / Sessions",
                "Esc  Cancel",
            ],
        ),
        LeaderGroup::Help => ("Leader > Help", &["r  Open /report", "Esc  Cancel"]),
        LeaderGroup::Ui => ("Leader > UI", &["t  Cycle theme", "Esc  Cancel"]),
        LeaderGroup::Window => (
            "Leader > Window",
            &["m  Toggle srx mini mode", "Esc  Cancel"],
        ),
        LeaderGroup::Agent => ("Leader > Agent", &["a  Focus Sessions", "Esc  Cancel"]),
    };
    let lines: Vec<Line<'_>> = entries.iter().map(|e| Line::from(*e)).collect();
    let widget = Paragraph::new(lines)
        .block(Block::default().title(title).borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, popup);
}

fn render_context_overlay(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let popup = centered_rect(56, 40, area);
    frame.render_widget(Clear, popup);
    let mut lines = vec![Line::from(format!(
        "Total tokens: {}",
        app.context_overlay.total_tokens()
    ))];
    for seg in &app.context_overlay.segments {
        lines.push(Line::from(format!(
            "{:?} {}: {} tok ({} B)",
            seg.kind,
            app.scrub_text(&seg.label),
            seg.tokens,
            seg.bytes
        )));
    }
    let widget = Paragraph::new(lines).block(
        Block::default()
            .title("/context Audit")
            .borders(Borders::ALL),
    );
    frame.render_widget(widget, popup);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

/// Renders one headless `120x40` frame via [`TestBackend`] and returns a summary line.
pub fn smoke_render_summary() -> Result<String, TuiError> {
    let backend = TestBackend::new(120, 40);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    let app = TuiApp::new();
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    Ok("srx-tui smoke render OK: 120x40, 5 panes, mode=PairXp".to_owned())
}

/// Renders one headless `80x24` compact `srx mini` frame and returns a summary line.
pub fn smoke_render_mini_summary() -> Result<String, TuiError> {
    let backend = TestBackend::new(80, 24);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    let app = TuiApp::new().with_layout_mode(LayoutMode::Mini);
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    Ok("srx-tui mini smoke render OK: 80x24, layout=Mini, mode=PairXp".to_owned())
}

/// Renders a validated [`srx_proto::UiSlotTree`] into sanitized terminal lines (`FF-169`).
pub fn render_plugin_slot_lines(
    tree: &srx_proto::UiSlotTree,
) -> Result<Vec<String>, srx_kit::SurfaceError> {
    let lines = srx_kit::render_ui_slot_tree_plain(tree)?;
    Ok(lines
        .into_iter()
        .map(|l| crate::app::sanitize_terminal_text(&l))
        .collect())
}

/// Renders sanitized five-bucket `Alt+A` plugin approval lines for `srx-tui` (`FF-169`).
pub fn render_plugin_approval_lines(
    prompt: &srx_kit::PluginApprovalPrompt,
    voice_origin: bool,
) -> Vec<String> {
    let plan = srx_kit::plan_plugin_approval_for_surface(
        prompt,
        srx_proto::SurfaceKind::Tui,
        voice_origin,
    );
    let mut lines = vec![
        format!("Plugin Approval: {}", prompt.plugin_id),
        format!("  Digest:         {}", prompt.bundle_cas_digest),
        format!(
            "  License/CRL:    {} ({})",
            prompt.license_spdx,
            prompt.crl_state.as_cedar_str()
        ),
        format!("  Publisher/Age:  {}", prompt.publisher_age_summary),
        format!("  Files:          {}", prompt.buckets.files.len()),
        format!("  Network/Egress: {}", prompt.buckets.network_egress.len()),
        format!("  Commands/Hooks: {}", prompt.buckets.commands_hooks.len()),
        format!("  Tools/MCP:      {}", prompt.buckets.tools_mcp.len()),
        format!(
            "  UI Surfaces:    {}",
            prompt.buckets.ui_surfaces.join(", ")
        ),
        format!("  Action:         {}", plan.action_hint),
    ];
    if plan.requires_non_voice_confirm {
        lines.push("  Voice guard:    Confirm with keyboard or touch (inv-11c).".to_owned());
    }
    lines
        .into_iter()
        .map(|l| crate::app::sanitize_terminal_text(&l))
        .collect()
}

#[cfg(test)]
mod plugin_render_tests {
    use super::*;
    use srx_kit::{PluginApprovalBuckets, PluginApprovalPrompt};
    use srx_proto::{PluginCrlState, TrustRank, UiSlotNode, UiSlotTree};

    #[test]
    fn renders_sanitized_slot_and_approval_lines() {
        let tree = UiSlotTree {
            schema_version: 1,
            plugin_id: "acme/lint".to_owned(),
            slot_id: "status".to_owned(),
            title: "Lint".to_owned(),
            nodes: vec![UiSlotNode::Text("clean".to_owned())],
        };
        let lines = match render_plugin_slot_lines(&tree) {
            Ok(v) => v,
            Err(e) => panic!("expected slot lines: {e}"),
        };
        assert!(lines.iter().any(|l| l.contains("clean")));

        let prompt = PluginApprovalPrompt {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:aa".to_owned(),
            license_spdx: "MIT".to_owned(),
            trust_rank: TrustRank::VerifiedArtifact,
            crl_state: PluginCrlState::UnboundLocal,
            publisher_age_summary: "local".to_owned(),
            buckets: PluginApprovalBuckets::default(),
        };
        let approval = render_plugin_approval_lines(&prompt, true);
        assert!(approval.iter().any(|l| l.contains("Alt+A")));
        assert!(approval.iter().any(|l| l.contains("inv-11c")));
    }

    #[test]
    fn tui_mesh_banner_renders_badges_and_respects_airgap_override() {
        let mut app = TuiApp::new();
        app.set_airgap_posture(
            srx_proto::EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        );
        let active = srx_kit::MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![srx_kit::MeshPeerBadge {
                peer_short_id: "deadbeef".to_owned(),
                trust_tier: srx_proto::MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("mesh".to_owned()),
            }],
        };
        app.set_mesh_banner(active.clone());

        let render_text = |state: &TuiApp| -> String {
            let backend = TestBackend::new(140, 24);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(_) => return String::new(),
            };
            let _ = terminal.draw(|f| render_app(f, state));
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        assert!(render_text(&app).contains("[MESH:1P]"));

        app.set_mesh_banner(srx_kit::MeshBannerState {
            paused_until_ns: Some(1_000),
            ..active.clone()
        });
        assert!(render_text(&app).contains("[MESH:PAUSED]"));

        app.set_airgap_posture(
            srx_proto::EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        );
        assert!(!app.mesh_banner.enabled);
        app.set_mesh_banner(active);
        assert!(!app.mesh_banner.enabled);
        let airgap_text = render_text(&app);
        assert!(airgap_text.contains("[AIRGAP:LOCAL]"));
        assert!(!airgap_text.contains("[MESH:"));
    }

    #[test]
    fn tui_identity_badge_renders_and_respects_airgap_override() {
        let mut app = TuiApp::new();
        app.set_airgap_posture(
            srx_proto::EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        );
        let status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:abcdef0123456789".to_owned()),
            egress_tier: srx_proto::EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 0,
            vault_epochs: Vec::new(),
        };
        let id_view = srx_kit::IdentityStatusView::from_status_resp(
            &status,
            Some(srx_proto::EgressTier::LanVpnMesh),
        );
        app.set_identity_view(id_view.clone());

        let render_text = |state: &TuiApp| -> String {
            let backend = TestBackend::new(140, 24);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(_) => return String::new(),
            };
            let _ = terminal.draw(|f| render_app(f, state));
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        assert!(render_text(&app).contains("[ID:2D]"));

        app.set_airgap_posture(
            srx_proto::EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        );
        assert!(app.identity_view.is_airgap_paused());
        app.set_identity_view(id_view);
        assert!(app.identity_view.is_airgap_paused());
        let airgap_text = render_text(&app);
        assert!(airgap_text.contains("[AIRGAP:LOCAL]"));
        assert!(airgap_text.contains("[ID:LOCAL-ONLY]"));
    }

    #[test]
    fn tui_morph_border_types_scale_from_plain_to_rounded_and_double_and_render() {
        use srx_proto::FidelityProfile;

        for profile in [
            FidelityProfile::Terminal,
            FidelityProfile::Embedded,
            FidelityProfile::Flat,
        ] {
            assert_eq!(
                tui_border_type_for_morph(profile, true, false),
                BorderType::Plain
            );
            assert_eq!(
                tui_border_type_for_morph(profile, false, false),
                BorderType::Plain
            );
        }
        assert_eq!(
            tui_border_type_for_morph(FidelityProfile::Balanced, true, false),
            BorderType::Rounded
        );
        assert_eq!(
            tui_border_type_for_morph(FidelityProfile::Balanced, false, false),
            BorderType::Rounded
        );
        assert_eq!(
            tui_border_type_for_morph(FidelityProfile::Full, true, false),
            BorderType::Double
        );
        assert_eq!(
            tui_border_type_for_morph(FidelityProfile::Full, false, false),
            BorderType::Rounded
        );
        assert_eq!(
            tui_border_type_for_morph(FidelityProfile::Full, true, true),
            BorderType::Plain
        );

        let render_text = |profile: FidelityProfile| -> String {
            let mut app = TuiApp::new();
            app.output_cap = OutputCapability::TrueColor;
            app.morph_slider.active_profile = profile;
            let backend = TestBackend::new(140, 32);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(_) => return String::new(),
            };
            let _ = terminal.draw(|f| render_app(f, &app));
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let f0 = render_text(FidelityProfile::Terminal);
        assert!(f0.contains('┌'));
        assert!(!f0.contains('╭'));
        assert!(!f0.contains('╔'));

        let f3 = render_text(FidelityProfile::Balanced);
        assert!(f3.contains('╭'));
        assert!(!f3.contains('╔'));

        let f4 = render_text(FidelityProfile::Full);
        assert!(f4.contains('╔'));
        assert!(f4.contains('╭'));
    }
}

#[cfg(test)]
mod render_hardening_tests {
    use super::*;

    #[test]
    fn aux_pane_out_of_bounds_tab_index_does_not_panic_and_scrubs_overlays() {
        let mut app = TuiApp::new();
        app.overlay = crate::app::TuiOverlay::AuxPane;
        app.aux_tab_index = 999;
        app.active_model = "gpt\x1b[31m-evil".to_owned();
        let backend = TestBackend::new(100, 32);
        let Ok(mut terminal) = Terminal::new(backend);
        assert!(terminal.draw(|f| render_app(f, &app)).is_ok());

        app.overlay = crate::app::TuiOverlay::AskQuestion;
        app.pending_question = Some(crate::antigravity::PendingQuestionState {
            question: "Pick?".to_owned(),
            options: vec!["ok\x1b]0;pwn\x07opt".to_owned()],
            selected: 0,
        });
        assert!(terminal.draw(|f| render_app(f, &app)).is_ok());
        let buf_text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(!buf_text.contains("pwn"));
        assert!(buf_text.contains("okopt"));
    }
}
