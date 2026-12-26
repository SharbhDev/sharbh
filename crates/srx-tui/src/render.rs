//! Ratatui rendering for all 5 panes, approval modal, undo toast, and smoke render.

use crate::app::{composer_newline_hint, density_clamp_notice, effective_density_for_tui_layout};
use crate::report::ReportComposerModal;
use crate::theme::{
    fg_style, idx256_for_palette_role, safety_badge_style_for_palette,
    safety_border_style_for_palette,
};
use crate::{ApprovalDecisionOption, LayoutMode, LeaderGroup, TuiApp, TuiError, TuiPane};
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Sparkline, Wrap};
use srx_editor::TextBuffer;
use srx_icons::theme::OutputCapability;
use srx_icons::{DefaultIconRegistry, IconRegistry};

/// One-line bottom hint bar with four live actions (`/` cmd, palette, pane, `?` help).
const BOTTOM_HINT_BAR: &str = "[/] cmd  [Ctrl+P] palette  [Tab] pane  [?] help";

/// Maps the active adaptive fidelity profile onto `Plain` or `Rounded` Ratatui borders only.
///
/// Never emits `BorderType::Double`.
#[must_use]
pub const fn tui_border_type_for_morph(
    profile: srx_proto::FidelityProfile,
    _focused: bool,
    ascii_only: bool,
) -> BorderType {
    if ascii_only {
        return BorderType::Plain;
    }
    match profile {
        srx_proto::FidelityProfile::Plain
        | srx_proto::FidelityProfile::Solid
        | srx_proto::FidelityProfile::Flat => BorderType::Plain,
        srx_proto::FidelityProfile::Balanced
        | srx_proto::FidelityProfile::Layered
        | srx_proto::FidelityProfile::Optical => BorderType::Rounded,
    }
}

/// Renders the active layout (`Minimal` centered chat, opt-in 5-pane `Full`, or `--mini`).
pub fn render_app(frame: &mut Frame<'_>, app: &TuiApp) {
    let area = frame.area();
    if app.zen_mode {
        if app.outliner.active {
            crate::outliner::render_outliner_pane(frame, area, app);
        } else if app.active_pane == TuiPane::Editor {
            render_editor(frame, area, app);
        } else {
            render_chat(frame, area, app);
        }
    } else if app.layout_mode == LayoutMode::Mini
        || (app.layout_mode == LayoutMode::Full
            && (area.width < crate::editor::TUI_SPLIT_MIN_COLS || area.height < 28))
    {
        render_mini_layout(frame, area, app);
    } else if app.layout_mode == LayoutMode::Minimal {
        render_minimal_layout(frame, area, app);
    } else {
        let spacing =
            srx_kit::effective_tui_density(app.requested_density, area.width, area.height, false);
        let clamp_notice =
            density_clamp_notice(app.requested_density, spacing, area.width, area.height);
        let clamp_h = u16::from(clamp_notice.is_some());
        let composer_h = composer_height_for_buffer(area.height, &app.composer.buffer, 3);
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(clamp_h),
                Constraint::Length(composer_h),
                Constraint::Length(1),
            ])
            .split(area);

        render_header(frame, vertical[0], app);

        let middle = Layout::default()
            .direction(Direction::Horizontal)
            .spacing(spacing.pane_gap_cells)
            .constraints([
                Constraint::Percentage(22),
                Constraint::Percentage(46),
                Constraint::Percentage(32),
            ])
            .split(vertical[1]);

        render_sessions(frame, middle[0], app);
        if app.outliner.active {
            crate::outliner::render_outliner_pane(frame, middle[1], app);
        } else if app.active_pane == TuiPane::Editor {
            render_editor(frame, middle[1], app);
        } else {
            render_chat(frame, middle[1], app);
        }

        let right = Layout::default()
            .direction(Direction::Vertical)
            .spacing(spacing.pane_gap_cells)
            .constraints([
                Constraint::Percentage(34),
                Constraint::Percentage(33),
                Constraint::Percentage(33),
            ])
            .split(middle[2]);

        render_dag(frame, right[0], app);
        render_diff(frame, right[1], app);
        render_mcp_app(frame, right[2], app);
        if let Some(notice) = clamp_notice {
            render_clamp_notice(frame, vertical[2], app, &notice);
        }
        render_footer(frame, vertical[3], app);
        render_hint_bar(frame, vertical[4], app);
    }

    let has_open_modal = app.approval_modal.as_ref().is_some_and(|m| m.is_open())
        || app.report_modal.is_some()
        || app.picker.is_some()
        || app.context_overlay.visible
        || app.leader_hud.active
        || app.overlay != crate::app::TuiOverlay::None;
    if let Some(modal) = app.approval_modal.as_ref().filter(|m| m.is_open()) {
        render_approval_modal(frame, area, app, modal);
    } else if let Some(report) = &app.report_modal {
        render_report_modal(frame, area, app, report);
    } else if let Some(picker) = &app.picker {
        render_picker_modal(frame, area, app, picker);
    } else if app.context_overlay.visible {
        render_context_overlay(frame, area, app);
    } else if app.leader_hud.active {
        render_leader_hud(frame, area, app);
    } else if app.overlay != crate::app::TuiOverlay::None {
        render_antigravity_overlay(frame, area, app);
    }
    if !has_open_modal {
        render_typeahead_popup(frame, area, app);
    }
}

fn truncate_chars(text: &str, max_cols: usize) -> String {
    srx_kit::text::truncate_to_display_width(text, max_cols)
}

fn push_header_segment<'a>(
    spans: &mut Vec<Span<'a>>,
    used: &mut usize,
    inner_width: usize,
    text: String,
    style: Style,
    force_truncate: bool,
) -> bool {
    if text.is_empty() {
        return false;
    }
    let sep_len = if spans.is_empty() { 0 } else { 3 };
    let text_len = srx_kit::text::display_cell_width(&text);
    let needed = sep_len + text_len;
    if *used + needed <= inner_width {
        if sep_len > 0 {
            spans.push(Span::raw(" | "));
            *used += sep_len;
        }
        spans.push(Span::styled(text, style));
        *used += text_len;
        return true;
    }
    if force_truncate && *used + sep_len < inner_width {
        let avail = inner_width - *used - sep_len;
        if avail > 0 {
            if sep_len > 0 {
                spans.push(Span::raw(" | "));
                *used += sep_len;
            }
            let clipped = truncate_chars(&text, avail);
            *used += srx_kit::text::display_cell_width(&clipped);
            spans.push(Span::styled(clipped, style));
            return true;
        }
    }
    false
}

/// Builds the header line with strict Zone-0 `SafetyCapsule` truncation priority:
/// `Pending Approval > Egress/Unsandboxed Warning > Active Mode > Decorative Title`.
fn build_header_line<'a>(
    app: &'a TuiApp,
    inner_width: usize,
    allow_full: bool,
    prefix_candidates: Vec<String>,
    include_usage: bool,
) -> Line<'a> {
    let spec = app.active_palette();
    let spec = &spec;
    let muted_role = spec.ansi().role_muted;
    let muted_style = fg_style(
        muted_role,
        spec.chrome().fg_muted,
        idx256_for_palette_role(spec, muted_role),
        app.output_cap,
    );
    let accent_role = spec.ansi().role_accent;
    let mode_style = fg_style(
        accent_role,
        spec.chrome().accent_primary,
        idx256_for_palette_role(spec, accent_role),
        app.output_cap,
    )
    .add_modifier(Modifier::BOLD);

    let mut p1_approval: Vec<(String, Style)> = Vec::new();
    if app.has_pending_approval() {
        p1_approval.push((
            "[APPROVAL PENDING (Alt+A)]".to_owned(),
            safety_badge_style_for_palette(spec, true, app.output_cap),
        ));
    }
    if app.pending_device_approvals > 0 {
        p1_approval.push((
            format!("[Pending Devices: {}]", app.pending_device_approvals),
            safety_badge_style_for_palette(spec, false, app.output_cap),
        ));
    }

    let mut p2_warnings: Vec<(String, Style)> = Vec::new();
    if app.cli_sandbox_override {
        p2_warnings.push((
            "[UNSANDBOXED]".to_owned(),
            safety_badge_style_for_palette(spec, true, app.output_cap),
        ));
    }
    if app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
        p2_warnings.push((
            "[AIRGAP:LOCAL]".to_owned(),
            safety_badge_style_for_palette(spec, false, app.output_cap),
        ));
    }
    if app.proximity_view.radio_active && !app.proximity_view.badge_label.is_empty() {
        p2_warnings.push((
            format!("[{}]", app.proximity_view.badge_label),
            safety_badge_style_for_palette(spec, true, app.output_cap),
        ));
        if app.airgap_view.egress_tier != srx_proto::EgressTier::AirgapLocal
            && app.proximity_view.transport_mode.is_some()
            && let Some(summary) = app.proximity_view.dtn_spool_summary()
        {
            p2_warnings.push((
                summary,
                safety_badge_style_for_palette(spec, true, app.output_cap),
            ));
        }
    }
    if let Some(label) = app.mesh_banner.badge_label() {
        p2_warnings.push((
            format!("[{label}]"),
            safety_badge_style_for_palette(spec, !app.mesh_banner.is_alert(), app.output_cap),
        ));
    }
    if let Some(label) = app.identity_view.badge_label() {
        p2_warnings.push((
            format!("[{label}]"),
            safety_badge_style_for_palette(
                spec,
                !app.identity_view.is_airgap_paused(),
                app.output_cap,
            ),
        ));
    }
    if let Some(label) = app.blob_view.badge_label() {
        p2_warnings.push((
            format!("[{label}]"),
            safety_badge_style_for_palette(spec, !app.blob_view.truncated, app.output_cap),
        ));
    }

    let mut p4_meta: Vec<(String, Style)> = Vec::new();
    if include_usage && let Some(u) = &app.usage {
        let (badge, alert) = srx_kit::format_ambient_usage_badge(
            u.prompt_tokens,
            u.completion_tokens,
            u.total_usd_micros,
            u.task_usd_cap_micros,
            &u.circuit_breaker_state,
        );
        let style = if alert {
            safety_badge_style_for_palette(spec, false, app.output_cap)
        } else {
            muted_style
        };
        p4_meta.push((badge, style));
    }
    if include_usage && !app.threads.is_empty() {
        p4_meta.push((format!("Threads: {}", app.threads.len()), Style::default()));
    }
    if include_usage
        && (!app.zed_delta.ops.is_empty() || !app.zed_delta.ignored_unsafe_keys.is_empty())
    {
        p4_meta.push((app.zed_delta.header_badge(), Style::default()));
    }

    let mut spans: Vec<Span<'a>> = Vec::new();
    let mut used = 0usize;

    // Priority 1: Pending Approval (always first; truncate only if viewport narrower than capsule).
    for (text, style) in p1_approval {
        let _ = push_header_segment(&mut spans, &mut used, inner_width, text, style, true);
    }

    // Priority 2: Egress / Unsandboxed Warnings.
    for (text, style) in p2_warnings {
        let _ = push_header_segment(&mut spans, &mut used, inner_width, text, style, false);
    }

    // Priority 3: Active Mode (falls back to compact `[Mode]` token when tight).
    let mode_full = format!("Mode: {}", app.active_mode);
    let mode_compact = format!("[{}]", app.active_mode);
    if !push_header_segment(
        &mut spans,
        &mut used,
        inner_width,
        mode_full,
        mode_style,
        false,
    ) {
        let _ = push_header_segment(
            &mut spans,
            &mut used,
            inner_width,
            mode_compact,
            mode_style,
            false,
        );
    }

    // Priority 4: Decorative title and ambient diagnostics fill remaining width only.
    let meta_reserve: usize = p4_meta.iter().map(|(t, _)| t.chars().count() + 3).sum();
    let start_idx = usize::from(!allow_full);
    let chosen_title = prefix_candidates
        .iter()
        .skip(start_idx)
        .find(|cand| {
            let sep = if spans.is_empty() { 0 } else { 3 };
            used + sep + cand.chars().count() + meta_reserve <= inner_width
        })
        .or_else(|| {
            prefix_candidates.iter().skip(start_idx).find(|cand| {
                let sep = if spans.is_empty() { 0 } else { 3 };
                used + sep + cand.chars().count() <= inner_width
            })
        })
        .cloned();
    if let Some(title) = chosen_title {
        let _ = push_header_segment(
            &mut spans,
            &mut used,
            inner_width,
            title,
            Style::default(),
            false,
        );
    }
    for (text, style) in p4_meta {
        let _ = push_header_segment(&mut spans, &mut used, inner_width, text, style, false);
    }
    Line::from(spans)
}

fn composer_height_for_buffer(area_height: u16, buffer: &str, min_height: u16) -> u16 {
    let line_count = buffer.split('\n').count().clamp(1, 5) as u16;
    let desired = line_count.saturating_add(2).max(min_height);
    let max_allowed = area_height.saturating_sub(8).max(min_height);
    desired.min(max_allowed)
}

fn render_clamp_notice(frame: &mut Frame<'_>, area: Rect, app: &TuiApp, notice: &str) {
    let spec = app.active_palette();
    let spec = &spec;
    let role = spec.ansi().role_warn;
    let style = fg_style(
        role,
        spec.chrome().status_warn,
        idx256_for_palette_role(spec, role),
        app.output_cap,
    );
    frame.render_widget(Paragraph::new(Span::styled(notice.to_owned(), style)), area);
}

fn render_hint_bar(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spec = app.active_palette();
    let spec = &spec;
    let role = spec.ansi().role_muted;
    let style = fg_style(
        role,
        spec.chrome().fg_muted,
        idx256_for_palette_role(spec, role),
        app.output_cap,
    );
    frame.render_widget(Paragraph::new(Span::styled(BOTTOM_HINT_BAR, style)), area);
}

fn centered_column(area: Rect, max_width: u16) -> Rect {
    if area.width <= max_width {
        return area;
    }
    let pad = (area.width - max_width) / 2;
    Rect {
        x: area.x + pad,
        y: area.y,
        width: max_width,
        height: area.height,
    }
}

fn render_composer_box(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spec = app.active_palette();
    let spec = &spec;
    let accent_role = spec.ansi().role_accent;
    let border_style = fg_style(
        accent_role,
        spec.chrome().focus_ring,
        idx256_for_palette_role(spec, accent_role),
        app.output_cap,
    );
    let muted_role = spec.ansi().role_muted;
    let hint_style = fg_style(
        muted_role,
        spec.chrome().fg_muted,
        idx256_for_palette_role(spec, muted_role),
        app.output_cap,
    );
    let title = format!(
        " {} · {} · {} ",
        app.active_mode,
        app.composer.mode.label(),
        app.active_pane.title()
    );
    let bottom_hint = format!(
        " Enter: Queue | Alt+Enter: Steer | {} ",
        composer_newline_hint(app.kkp_enabled)
    );
    let scrubbed = srx_kit::text::expand_tabs(&app.scrub_text(&app.composer.buffer), 4);
    let lines: Vec<Line<'_>> = scrubbed
        .split('\n')
        .enumerate()
        .map(|(idx, seg)| {
            if idx == 0 {
                Line::from(format!("> {seg}"))
            } else {
                Line::from(format!("  {seg}"))
            }
        })
        .collect();
    let inner_w = usize::from(area.width.saturating_sub(2)).max(1);
    let inner_h = usize::from(area.height.saturating_sub(2)).max(1);
    let wrapped_rows: usize = lines
        .iter()
        .map(|l| {
            let w = srx_kit::text::display_cell_width(&l.to_string());
            w.max(1).div_ceil(inner_w)
        })
        .sum();
    let scroll_y = u16::try_from(wrapped_rows.saturating_sub(inner_h)).unwrap_or(u16::MAX);
    let block = Block::default()
        .title(title)
        .title_bottom(Line::from(Span::styled(bottom_hint, hint_style)))
        .borders(Borders::ALL)
        .border_type(tui_border_type_for_morph(
            app.morph_slider.active_profile,
            true,
            app.output_cap == OutputCapability::NoColor,
        ))
        .border_style(border_style);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false })
            .scroll((scroll_y, 0)),
        area,
    );
}

fn render_minimal_layout(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spacing = effective_density_for_tui_layout(
        app.requested_density,
        area.width,
        area.height,
        LayoutMode::Minimal,
    );
    let clamp_notice =
        density_clamp_notice(app.requested_density, spacing, area.width, area.height);
    let clamp_h = u16::from(clamp_notice.is_some());
    let composer_h = composer_height_for_buffer(area.height, &app.composer.buffer, 3);
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(clamp_h),
            Constraint::Min(4),
            Constraint::Length(composer_h),
            Constraint::Length(1),
        ])
        .split(area);

    let full = format!(
        "Sharbh | {} | Theme: {} | /ide for 5-pane",
        app.active_pane.title(),
        theme_header_label(app),
    );
    let compact = format!(
        "Sharbh | {} | {}",
        app.active_pane.title(),
        theme_header_label(app),
    );
    let header_line = build_header_line(
        app,
        usize::from(outer[0].width),
        true,
        vec![full, compact, "Sharbh".to_owned()],
        false,
    );
    frame.render_widget(Paragraph::new(header_line), outer[0]);

    if let Some(notice) = clamp_notice {
        render_clamp_notice(frame, outer[1], app, &notice);
    }

    let max_col = match spacing.effective {
        srx_kit::UiDensity::Compact => 104,
        srx_kit::UiDensity::Normal => 96,
        srx_kit::UiDensity::Comfortable => 92,
    };
    let col = centered_column(outer[2], max_col);
    let pad_y = if col.height >= 12 {
        spacing.pad_y_cells
    } else {
        0
    };
    let chat_area = Rect {
        x: col.x.saturating_add(spacing.pad_x_cells),
        y: col.y.saturating_add(pad_y),
        width: col.width.saturating_sub(spacing.pad_x_cells * 2),
        height: col.height.saturating_sub(pad_y * 2),
    };
    if app.outliner.active {
        crate::outliner::render_outliner_pane(frame, chat_area, app);
    } else {
        match app.active_pane {
            TuiPane::Sessions => render_sessions(frame, chat_area, app),
            TuiPane::ChatPty => render_chat(frame, chat_area, app),
            TuiPane::DagPlan => render_dag(frame, chat_area, app),
            TuiPane::DiffReview => render_diff(frame, chat_area, app),
            TuiPane::McpApp => render_mcp_app(frame, chat_area, app),
            TuiPane::Editor => render_editor(frame, chat_area, app),
        }
    }

    let composer_col = centered_column(outer[3], max_col);
    render_composer_box(frame, composer_col, app);
    render_hint_bar(frame, outer[4], app);
}

fn render_mini_layout(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spacing =
        srx_kit::effective_tui_density(app.requested_density, area.width, area.height, true);
    let clamp_notice =
        density_clamp_notice(app.requested_density, spacing, area.width, area.height);
    let clamp_h = u16::from(clamp_notice.is_some());
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(clamp_h),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(area);

    let full = format!(
        "Sharbh Mini | Pane: {} | Theme: {}",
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

    if let Some(notice) = clamp_notice {
        render_clamp_notice(frame, vertical[1], app, &notice);
    }

    if app.outliner.active {
        crate::outliner::render_outliner_pane(frame, vertical[2], app);
    } else {
        match app.active_pane {
            TuiPane::Sessions => render_sessions(frame, vertical[2], app),
            TuiPane::ChatPty => render_chat(frame, vertical[2], app),
            TuiPane::DagPlan => render_dag(frame, vertical[2], app),
            TuiPane::DiffReview => render_diff(frame, vertical[2], app),
            TuiPane::McpApp => render_mcp_app(frame, vertical[2], app),
            TuiPane::Editor => render_editor(frame, vertical[2], app),
        }
    }

    let footer_text = format!(
        "> {}  [{} | Tab=Pane Ctrl+K=Leader /mini]",
        app.scrub_text(&app.composer.buffer).replace('\n', " ↵ "),
        composer_newline_hint(app.kkp_enabled)
    );
    frame.render_widget(Paragraph::new(footer_text), vertical[3]);
}

fn pane_block(pane: TuiPane, app: &TuiApp) -> Block<'static> {
    let spec = app.active_palette();
    let spec = &spec;
    let style = if pane == app.active_pane {
        let role = spec.ansi().role_accent;
        fg_style(
            role,
            spec.chrome().focus_ring,
            idx256_for_palette_role(spec, role),
            app.output_cap,
        )
        .add_modifier(Modifier::BOLD)
    } else {
        let role = spec.ansi().role_muted;
        fg_style(
            role,
            spec.chrome().border_default,
            idx256_for_palette_role(spec, role),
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
    let slug = app.theme_ref.slug();
    if app.theme.selection.cvd_safe {
        format!("{slug}+cvd")
    } else {
        slug.to_owned()
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let (header_area, spark_area) = if app.sparkline.is_some() {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(20), Constraint::Length(24)])
            .split(area);
        (cols[0], Some(cols[1]))
    } else {
        (area, None)
    };

    let diag = app.worker_diag.summary_badge().map(|b| app.scrub_text(&b));
    let base = format!(
        "Sharbh TUI | Active: {} | Theme: {}",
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
        candidates.push(d.clone());
    } else {
        candidates.push(base);
    }
    candidates.push(compact);
    candidates.push("Sharbh".to_owned());
    let header_line = build_header_line(
        app,
        usize::from(header_area.width.saturating_sub(2)),
        header_area.width >= 68,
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
    frame.render_widget(bar, header_area);

    if let (Some(sp), Some(sp_rect)) = (&app.sparkline, spark_area) {
        let spec = app.active_palette();
        let spec = &spec;
        let role = spec.ansi().role_pass;
        let spark_style = fg_style(
            role,
            spec.chrome().status_pass,
            idx256_for_palette_role(spec, role),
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
        frame.render_widget(spark, sp_rect);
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
    let inner_w = usize::from(area.width.saturating_sub(2)).max(1);
    let inner_h = usize::from(area.height.saturating_sub(2)).max(1);
    let lines: Vec<Line<'_>> = app
        .chat_lines
        .iter()
        .map(|s| Line::from(srx_kit::text::expand_tabs(&app.scrub_text(s), 4)))
        .collect();
    let wrapped_rows: usize = lines
        .iter()
        .map(|l| {
            let w = srx_kit::text::display_cell_width(&l.to_string());
            w.max(1).div_ceil(inner_w)
        })
        .sum();
    let scroll_y = u16::try_from(wrapped_rows.saturating_sub(inner_h)).unwrap_or(u16::MAX);
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::ChatPty, app))
        .wrap(Wrap { trim: true })
        .scroll((scroll_y, 0));
    frame.render_widget(widget, area);
}

fn render_dag(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spec = app.active_palette();
    let spec = &spec;
    let mut lines: Vec<Line<'_>> = Vec::new();
    if let Some(review) = &app.proposal_review {
        let accent_style = fg_style(
            spec.ansi().role_accent,
            spec.chrome().accent_primary,
            idx256_for_palette_role(spec, spec.ansi().role_accent),
            app.output_cap,
        )
        .add_modifier(Modifier::BOLD);
        let pass_style = fg_style(
            spec.ansi().role_pass,
            spec.chrome().status_pass,
            idx256_for_palette_role(spec, spec.ansi().role_pass),
            app.output_cap,
        );
        let muted_style = fg_style(
            spec.ansi().role_muted,
            spec.chrome().fg_muted,
            idx256_for_palette_role(spec, spec.ansi().role_muted),
            app.output_cap,
        );
        for raw in review.render_checklist_lines() {
            let clean = app.scrub_text(&raw);
            let style = if review.has_tainted_sources() && clean.contains("tainted_sources=") {
                safety_badge_style_for_palette(spec, false, app.output_cap)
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
    let spec = app.active_palette();
    let spec = &spec;
    let header_line_text;
    let mut body_lines: Vec<Line<'_>> = Vec::new();
    let sections = app.diff_review.prioritized_sections();
    if sections.is_empty() {
        header_line_text = format!("Scope: {:?}", app.diff_review.scope);
        body_lines.push(Line::from("No pending hunks."));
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
        header_line_text = format!(
            "Scope: {:?} | High: {high} | Std: {normal} | Folded: {boilerplate}{fold_hint}",
            app.diff_review.scope
        );
        let muted_style = fg_style(
            spec.ansi().role_muted,
            spec.chrome().fg_muted,
            idx256_for_palette_role(spec, spec.ansi().role_muted),
            app.output_cap,
        );
        if app.diff_truncated {
            let warn_role = spec.ansi().role_warn;
            body_lines.push(Line::from(Span::styled(
                "[TRUNCATED] Showing bounded diff projection.",
                fg_style(
                    warn_role,
                    spec.chrome().status_warn,
                    idx256_for_palette_role(spec, warn_role),
                    app.output_cap,
                )
                .add_modifier(Modifier::BOLD),
            )));
        }
        for section in &sections {
            let show_header = sections.len() > 1 || section.risk != srx_kit::DiffHunkRisk::Normal;
            if show_header {
                let path_clean = app.scrub_text(&section.path);
                let count = section.lines.len();
                match section.risk {
                    srx_kit::DiffHunkRisk::High => {
                        body_lines.push(Line::from(Span::styled(
                            format!("[HIGH] {path_clean} ({count} lines)"),
                            safety_badge_style_for_palette(spec, false, app.output_cap),
                        )));
                    }
                    srx_kit::DiffHunkRisk::Normal => {
                        body_lines.push(Line::from(Span::styled(
                            format!("[STD] {path_clean} ({count} lines)"),
                            muted_style,
                        )));
                    }
                    srx_kit::DiffHunkRisk::Boilerplate => {
                        if !app.diff_review.show_boilerplate_hunks {
                            body_lines.push(Line::from(Span::styled(
                                format!(
                                    "[AUTO-FOLD] {path_clean} ({count} lines) — press f or /diff-fold to expand"
                                ),
                                muted_style,
                            )));
                            continue;
                        }
                        body_lines.push(Line::from(Span::styled(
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
                    body_lines.push(Line::from(Span::styled(
                        clean,
                        fg_style(
                            role,
                            spec.diff().hunk_fg,
                            idx256_for_palette_role(spec, role),
                            app.output_cap,
                        ),
                    )));
                } else if clean.starts_with('+') && !clean.starts_with("+++") {
                    let role = spec.ansi().role_diff_add;
                    body_lines.push(Line::from(Span::styled(
                        clean,
                        fg_style(
                            role,
                            spec.diff().add_fg,
                            idx256_for_palette_role(spec, role),
                            app.output_cap,
                        ),
                    )));
                } else if clean.starts_with('-') && !clean.starts_with("---") {
                    let role = spec.ansi().role_diff_del;
                    body_lines.push(Line::from(Span::styled(
                        clean,
                        fg_style(
                            role,
                            spec.diff().del_fg,
                            idx256_for_palette_role(spec, role),
                            app.output_cap,
                        ),
                    )));
                } else {
                    body_lines.push(Line::from(clean));
                }
            }
        }
    }

    let inner_rows = usize::from(area.height.saturating_sub(2));
    let pinned_toast = app.diff_review.active_toast.is_some();
    let chrome_rows = 1 + usize::from(pinned_toast);
    let viewport_rows = inner_rows.saturating_sub(chrome_rows).max(1);
    let total_body = body_lines.len();
    let max_scroll = total_body.saturating_sub(viewport_rows);
    let start = app.diff_scroll_offset.min(max_scroll);
    let end = start.saturating_add(viewport_rows).min(total_body);
    let mut block = pane_block(TuiPane::DiffReview, app);
    if total_body > viewport_rows {
        let shown_start = start.saturating_add(1);
        block = block.title(format!(
            "{} [{shown_start}-{end}/{total_body} j/k]",
            TuiPane::DiffReview.title()
        ));
    }

    let mut lines: Vec<Line<'_>> = Vec::with_capacity(1 + (end - start));
    lines.push(Line::from(header_line_text));
    lines.extend(body_lines.into_iter().skip(start).take(end - start));
    if app.ptc_trace.is_some() {
        lines.extend(render_ptc_trace_lines(app));
    }
    if let Some(toast) = &app.diff_review.active_toast {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(1), Constraint::Length(1)])
            .split(inner);
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), chunks[0]);
        let role = spec.ansi().role_warn;
        let toast_style = fg_style(
            role,
            spec.chrome().status_warn,
            idx256_for_palette_role(spec, role),
            app.output_cap,
        )
        .add_modifier(Modifier::BOLD);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!("UndoToast ({} ms): press u to restore", toast.ttl_ms),
                toast_style,
            ))),
            chunks[1],
        );
    } else {
        let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
        frame.render_widget(widget, area);
    }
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
    let df_badge = if ed.distraction_free { " [DF]" } else { "" };
    let keymap_badge = match ed.keymap_preset {
        srx_kit::KeymapPreset::Cua => " [CUA]",
        srx_kit::KeymapPreset::Sublime => " [Sublime]",
    };
    let large_badge = if ed.is_large_file_mode() {
        " [LargeFileMode]"
    } else {
        ""
    };
    let cursors = ed.session.cursors.selections.len();
    let bookmarked = ed.bookmarked_lines();
    let bookmarks = bookmarked.len();
    let header = format!(
        "{}{dirty_mark}{macro_badge}{df_badge}{keymap_badge}{large_badge} | cursors={cursors} bookmarks={bookmarks} | {}",
        app.scrub_text(&ed.rel_path),
        app.scrub_text(&ed.status_message)
    );
    let mut lines = vec![Line::from(header)];
    if !ed.is_large_file_mode() {
        let content = ed.text();
        let all_lines: Vec<&str> = content.lines().collect();
        let visible_rows = usize::from(area.height.saturating_sub(3)).max(1);
        let cursor_line = ed
            .session
            .cursors
            .selections
            .first()
            .and_then(|s| ed.session.buffer.char_to_byte(s.head).ok())
            .and_then(|b| ed.session.buffer.byte_to_line(b).ok())
            .and_then(|ln| usize::try_from(ln).ok())
            .unwrap_or(0);
        let scroll_top = cursor_line
            .saturating_add(1)
            .saturating_sub(visible_rows)
            .min(all_lines.len().saturating_sub(visible_rows));
        for (idx, line) in all_lines
            .iter()
            .enumerate()
            .skip(scroll_top)
            .take(visible_rows)
        {
            let mark = if bookmarked.binary_search(&(idx as u32)).is_ok() {
                "◆"
            } else {
                " "
            };
            let expanded = srx_kit::text::expand_tabs(&app.scrub_text(line), 4);
            lines.push(Line::from(format!("{mark}{:>4} | {expanded}", idx + 1)));
        }
    } else {
        lines.push(Line::from("Read-only viewport pager active (> 4 MiB)."));
    }

    let editor_style = if app.output_cap == OutputCapability::TrueColor {
        ed.active_sublime_color_rgb().map(|(fg, bg)| {
            Style::default()
                .fg(Color::Rgb(fg[0], fg[1], fg[2]))
                .bg(Color::Rgb(bg[0], bg[1], bg[2]))
        })
    } else {
        None
    };

    if ed.split_enabled && crate::editor::TuiEditorState::can_split_two_panes(area.width) {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);
        let mut primary = Paragraph::new(lines).block(pane_block(TuiPane::Editor, app));
        if let Some(style) = editor_style {
            primary = primary.style(style);
        }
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
        let mut widget = Paragraph::new(lines).block(pane_block(TuiPane::Editor, app));
        if let Some(style) = editor_style {
            widget = widget.style(style);
        }
        frame.render_widget(widget, area);
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    render_composer_box(frame, area, app);
}

fn render_typeahead_popup(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let buf = app.composer.buffer.as_str();
    let label = if app.composer.slash_popup_open
        && !app.composer.vim_normal_mode
        && buf.starts_with('/')
        && !buf.chars().any(char::is_whitespace)
    {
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
    let composer_h = composer_height_for_buffer(area.height, &app.composer.buffer, 3);
    let composer_y = area
        .y
        .saturating_add(area.height.saturating_sub(composer_h + 1));
    let popup_area = Rect {
        x: area.x,
        y: composer_y.saturating_sub(2).max(area.y),
        width: area.width,
        height: 2,
    };
    frame.render_widget(Clear, popup_area);
    let widget = Paragraph::new(app.scrub_text(&label)).block(
        Block::default()
            .title("Tab to complete")
            .borders(Borders::TOP)
            .border_type(tui_border_type_for_morph(
                app.morph_slider.active_profile,
                false,
                app.output_cap == OutputCapability::NoColor,
            )),
    );
    frame.render_widget(widget, popup_area);
}

fn render_picker_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    picker: &crate::opencode::PickerModal,
) {
    let popup = centered_rect(72, 62, area);
    frame.render_widget(Clear, popup);
    let filtered = picker.filtered();
    let max_rows = usize::from(popup.height.saturating_sub(4)).max(1);
    let start = picker.selected.saturating_sub(max_rows.saturating_sub(1));
    let spec = app.active_palette();
    let spec = &spec;
    let accent_style = fg_style(
        spec.ansi().role_accent,
        spec.chrome().accent_primary,
        idx256_for_palette_role(spec, spec.ansi().role_accent),
        app.output_cap,
    )
    .add_modifier(Modifier::BOLD);
    let muted_style = fg_style(
        spec.ansi().role_muted,
        spec.chrome().fg_muted,
        idx256_for_palette_role(spec, spec.ansi().role_muted),
        app.output_cap,
    );

    let mut lines: Vec<Line<'_>> = vec![Line::from(format!(
        "Filter: {}  ({} items)",
        app.scrub_text(&picker.query),
        filtered.len()
    ))];
    for (idx, it) in filtered.iter().enumerate().skip(start).take(max_rows) {
        let is_sel = idx == picker.selected;
        let marker = if is_sel { "> " } else { "  " };
        let marker_style = if is_sel {
            accent_style
        } else {
            Style::default()
        };
        if let Some(swatches) = it.swatch_rgb
            && let Some(slug) = it.label.strip_prefix("[■■■] ")
        {
            let swatch_style = |rgb: (u8, u8, u8)| -> Style {
                match app.output_cap {
                    OutputCapability::NoColor => Style::default(),
                    OutputCapability::TrueColor => {
                        Style::default().fg(Color::Rgb(rgb.0, rgb.1, rgb.2))
                    }
                    OutputCapability::Ansi256 => {
                        let r6 = (u16::from(rgb.0) * 5 + 127) / 255;
                        let g6 = (u16::from(rgb.1) * 5 + 127) / 255;
                        let b6 = (u16::from(rgb.2) * 5 + 127) / 255;
                        Style::default().fg(Color::Indexed((16 + 36 * r6 + 6 * g6 + b6) as u8))
                    }
                    OutputCapability::Ansi16 => {
                        let lum = u32::from(rgb.0) * 299
                            + u32::from(rgb.1) * 587
                            + u32::from(rgb.2) * 114;
                        let idx = if lum >= 180_000 {
                            15
                        } else if rgb.0 > rgb.1.saturating_add(40)
                            && rgb.0 > rgb.2.saturating_add(40)
                        {
                            9
                        } else if rgb.1 > rgb.0.saturating_add(40)
                            && rgb.1 > rgb.2.saturating_add(40)
                        {
                            10
                        } else if rgb.2 > rgb.0.saturating_add(40)
                            && rgb.2 > rgb.1.saturating_add(40)
                        {
                            12
                        } else if lum >= 90_000 {
                            7
                        } else {
                            8
                        };
                        Style::default().fg(Color::Indexed(idx))
                    }
                }
            };
            lines.push(Line::from(vec![
                Span::styled(marker, marker_style),
                Span::raw("["),
                Span::styled("■", swatch_style(swatches[0])),
                Span::styled("■", swatch_style(swatches[1])),
                Span::styled("■", swatch_style(swatches[2])),
                Span::raw("] "),
                Span::styled(app.scrub_text(slug), marker_style),
                Span::raw(" — "),
                Span::styled(app.scrub_text(&it.detail), muted_style),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::styled(marker, marker_style),
                Span::styled(app.scrub_text(&it.label), marker_style),
                Span::raw(" — "),
                Span::styled(app.scrub_text(&it.detail), muted_style),
            ]));
        }
    }
    let block = Block::default()
        .title(format!(" {} (Esc to close) ", picker.kind.title()))
        .borders(Borders::ALL)
        .border_type(tui_border_type_for_morph(
            app.morph_slider.active_profile,
            true,
            app.output_cap == OutputCapability::NoColor,
        ));
    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

fn render_antigravity_overlay(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let popup = if app.overlay == crate::app::TuiOverlay::Identity {
        centered_rect(72, 72, area)
    } else if app.overlay == crate::app::TuiOverlay::Settings {
        modal_rect_for_lines(area, 76, 16)
    } else {
        centered_rect(64, 52, area)
    };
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
                    app.settings_model.default_thread_provider,
                    app.settings_model.default_thread_env_mode
                )),
                Line::from(format!(
                    "Prompt Mode: {} | Auto Checkpoint: {}",
                    app.settings_model.default_prompt_delivery,
                    app.settings_model.auto_checkpoint_per_turn
                )),
                Line::from(format!(
                    "PR Base: {} | Control-Plane Port: {} (+{})",
                    app.settings_model.default_pr_base_branch,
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
                    "Edit: /settings set <thread_provider|thread_env|prompt_delivery|auto_checkpoint|pr_base|port|port_offset|hooks_blocked|device_approval|byo_quota> <val>",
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
            let tab = crate::antigravity::TUI_AUX_TABS[app.aux_tab_index];
            let lines = vec![
                Line::from(format!("Active Tab: {tab} (/aux to cycle)")),
                Line::from(format!(
                    "Subagents: {}/16 | Attachments: {} | Model: {} ({})",
                    app.subagents.len(),
                    app.attachments.len(),
                    app.active_model,
                    app.thinking_level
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
                    lines.push(Line::from(format!("{marker} [{}] {}", i + 1, opt)));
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
        crate::app::TuiOverlay::EvalGate => {
            let verdict = if app.eval_gate.can_promote() {
                "PROMOTE READY"
            } else {
                "GATE BLOCKED"
            };
            let mut lines = vec![
                Line::from(format!("Grammar: {}", app.eval_gate.grammar_id)),
                Line::from(format!(
                    "Schema Digest: {}",
                    app.eval_gate.schema_digest_hex
                )),
                Line::from(format!("Status: {}", app.eval_gate.summary_badge())),
                Line::from(format!("Verdict: {verdict}")),
            ];
            for case in &app.eval_gate.cases {
                let tag = if case.passed { "PASS" } else { "FAIL" };
                lines.push(Line::from(app.scrub_single_line(&format!(
                    "[{tag}] {} ({}) — {}",
                    case.id, case.schema_name, case.detail
                ))));
            }
            ("Structured Output & Eval Gate (Esc to close)", lines)
        }
        crate::app::TuiOverlay::Identity => (
            "Sharbh Identity (Read-Only, Esc to close)",
            render_identity_detail_lines(app),
        ),
        crate::app::TuiOverlay::None => return,
    };
    let widget = Paragraph::new(body)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_type(tui_border_type_for_morph(
                    app.morph_slider.active_profile,
                    true,
                    app.output_cap == OutputCapability::NoColor,
                )),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, popup);
}

fn render_approval_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    modal: &crate::ApprovalModal,
) {
    let needed_base = 7
        + ApprovalDecisionOption::ALL.len()
        + usize::from(!modal.card.reversible)
        + usize::from(modal.card.tainted)
        + usize::from(modal.esc_hint_visible)
        + usize::from(modal.dwell_hint_visible);
    let popup = modal_rect_for_lines(area, 64, needed_base);
    let compact_modal = popup.height <= 22;
    frame.render_widget(Clear, popup);

    let spec = app.active_palette();
    let spec = &spec;
    let icons = DefaultIconRegistry::new();
    let mut lines: Vec<Line<'_>> = Vec::new();
    if !modal.card.reversible {
        let sym = icons.text_symbol("non-reversible", app.icon_mode);
        lines.push(Line::from(Span::styled(
            format!("[NON-REVERSIBLE] {sym}"),
            safety_badge_style_for_palette(spec, true, app.output_cap),
        )));
    }
    if modal.card.tainted {
        let sym = icons.text_symbol("context-tainted", app.icon_mode);
        lines.push(Line::from(Span::styled(
            format!("[TAINTED] {sym}"),
            safety_badge_style_for_palette(spec, true, app.output_cap),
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
    ]);
    if !compact_modal {
        lines.push(Line::from(""));
    }

    for (idx, opt) in ApprovalDecisionOption::ALL.iter().enumerate() {
        let marker = if idx == modal.selected_index {
            ">"
        } else {
            " "
        };
        lines.push(Line::from(format!("{marker} {}", opt.label())));
    }
    if !compact_modal {
        lines.push(Line::from(""));
    }
    lines.push(Line::from("[Enter=Confirm  Alt+A=Minimize]"));
    if modal.esc_hint_visible {
        lines.push(Line::from(Span::styled(
            srx_kit::APPROVAL_ESC_MICRO_HINT,
            safety_badge_style_for_palette(spec, false, app.output_cap),
        )));
    }
    if modal.dwell_hint_visible {
        lines.push(Line::from(Span::styled(
            format!(
                "Hold >= {} ms before confirming non-reversible Allow.",
                modal.required_dwell_ms()
            ),
            safety_badge_style_for_palette(spec, true, app.output_cap),
        )));
    }

    let block = Block::default()
        .title("Approval Required")
        .borders(Borders::ALL)
        .border_style(safety_border_style_for_palette(spec, app.output_cap));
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
                .borders(Borders::ALL)
                .border_type(tui_border_type_for_morph(
                    app.morph_slider.active_profile,
                    true,
                    app.output_cap == OutputCapability::NoColor,
                )),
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
        LeaderGroup::Ui => (
            "Leader > UI",
            &["t  Cycle theme", "d  Cycle density", "Esc  Cancel"],
        ),
        LeaderGroup::Window => (
            "Leader > Window",
            &[
                "m  Toggle srx mini mode",
                "f  Toggle 5-pane IDE split",
                "Esc  Cancel",
            ],
        ),
        LeaderGroup::Agent => ("Leader > Agent", &["a  Focus Sessions", "Esc  Cancel"]),
    };
    let lines: Vec<Line<'_>> = entries.iter().map(|e| Line::from(*e)).collect();
    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_type(tui_border_type_for_morph(
                    app.morph_slider.active_profile,
                    true,
                    app.output_cap == OutputCapability::NoColor,
                )),
        )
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
            .borders(Borders::ALL)
            .border_type(tui_border_type_for_morph(
                app.morph_slider.active_profile,
                true,
                app.output_cap == OutputCapability::NoColor,
            )),
    );
    frame.render_widget(widget, popup);
}

fn modal_rect_for_lines(area: Rect, min_w_pct: u16, needed_lines: usize) -> Rect {
    let max_h = area.height.saturating_sub(2).max(1);
    let max_w = area.width.saturating_sub(2).max(1);
    let base = centered_rect(min_w_pct, 48, area);
    let wanted_h = u16::try_from(needed_lines.saturating_add(2)).unwrap_or(max_h);
    let h = wanted_h.max(base.height).min(max_h);
    let w = if area.width <= 90 {
        base.width
            .max((area.width.saturating_mul(88)) / 100)
            .min(max_w)
    } else {
        base.width.min(max_w)
    };
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect {
        x,
        y,
        width: w,
        height: h,
    }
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
    let app = TuiApp::new().with_layout_mode(LayoutMode::Full);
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

/// Renders sanitized text-mode `@eN` browser accessibility lines (`FF-097`).
pub fn render_browser_text_lines(app: &TuiApp) -> Vec<String> {
    if app.browser_refs.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "Browser @eN ({} refs · epoch {} · {})",
        app.browser_refs.len(),
        app.browser_frame_epoch,
        app.browser_url
    )];
    for r in app.browser_refs.iter().take(64) {
        lines.push(format!("  {} [{}] {}", r.handle, r.role, r.accessible_name));
    }
    lines
        .into_iter()
        .map(|l| crate::app::sanitize_terminal_text(&l))
        .collect()
}

/// Renders sanitized EXIF/Kitty media preview metadata lines for `srx-tui`.
pub fn render_media_preview_lines(app: &TuiApp) -> Vec<String> {
    let Some(m) = &app.media_preview else {
        return Vec::new();
    };
    let dims = match m.dimensions {
        Some((w, h)) => format!("{w}x{h}"),
        None => "n/a".to_owned(),
    };
    let kitty = if m.kitty_supported {
        "kitty-graphics: ready"
    } else {
        "exif-metadata-only"
    };
    vec![
        format!("Media: {} ({})", m.rel_path, m.format),
        format!(
            "  Size: {} B  Dims: {}  EXIF: {}  Mode: {}",
            m.byte_len, dims, m.exif_note, kitty
        ),
    ]
    .into_iter()
    .map(|l| crate::app::sanitize_terminal_text(&l))
    .collect()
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

/// Renders bounded, scrubbed read-only Sharbh Identity detail lines for TUI overlays.
#[must_use]
pub fn render_identity_detail_lines(app: &TuiApp) -> Vec<Line<'static>> {
    app.identity_detail
        .plain_lines()
        .into_iter()
        .map(|line| Line::from(app.scrub_single_line(&line)))
        .collect()
}

/// Renders compact PTC step tree, keyboard approval banner, and `UndoToast` lines.
#[must_use]
pub fn render_ptc_trace_lines(app: &TuiApp) -> Vec<Line<'static>> {
    let Some(vm) = app.ptc_trace.as_ref() else {
        return Vec::new();
    };
    let mut lines = vec![Line::from(format!(
        "{} ({} ms, taint {} -> {})",
        app.scrub_text(&vm.status_pill.badge_text),
        vm.wall_ms,
        srx_kit::trust_rank_label(vm.taint_rank_in),
        srx_kit::trust_rank_label(vm.taint_rank_out),
    ))];
    for step in &vm.steps {
        let marker = if step.ok { "+" } else { "!" };
        let fold = if step.expanded { "v" } else { ">" };
        lines.push(Line::from(format!(
            "  {fold} [{marker}] #{} {} ({} B, {})",
            step.index,
            app.scrub_text(&step.tool_name),
            step.byte_len,
            srx_kit::trust_rank_label(step.trust_rank),
        )));
        if step.expanded
            && let Some(preview) = step.span_preview.as_deref()
        {
            let clipped = if step.span_truncated { " [trunc]" } else { "" };
            lines.push(Line::from(format!(
                "      {}{}",
                app.scrub_text(preview),
                clipped
            )));
        }
    }
    if let Some(banner) = vm.approval_banner.as_ref() {
        let mut risk_tag = srx_kit::action_risk_label(banner.action_risk).to_owned();
        if banner.non_reversible {
            risk_tag.push_str(" [NON-REVERSIBLE]");
        }
        lines.push(Line::from(format!(
            "APPROVAL {risk_tag}: {} -> {}",
            app.scrub_text(&banner.tool_name),
            app.scrub_text(&banner.resource_path),
        )));
        lines.push(Line::from(format!(
            "  Origin: {} | {}",
            srx_kit::trust_rank_label(banner.taint_rank),
            app.scrub_text(&banner.reason),
        )));
        lines.push(Line::from(format!(
            "  {} [Alt+A minimize | Shift+Esc deny]",
            banner.esc_micro_hint
        )));
    }
    if let Some(action) = vm.rollback_action.as_ref() {
        lines.push(Line::from(format!(
            "UndoToast ({} ms): {} (press u to restore)",
            action.ttl_ms,
            app.scrub_text(&action.label),
        )));
    }
    lines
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

        let mut app = TuiApp::new();
        app.browser_url = "http://127.0.0.1:3000".to_owned();
        app.browser_frame_epoch = 4;
        app.browser_refs = vec![crate::app::BrowserTextRef {
            handle: "@e1".to_owned(),
            role: "button".to_owned(),
            accessible_name: "Submit".to_owned(),
        }];
        let browser_lines = render_browser_text_lines(&app);
        assert!(
            browser_lines
                .iter()
                .any(|l| l.contains("@e1 [button] Submit"))
        );
        assert!(browser_lines.iter().any(|l| l.contains("epoch 4")));

        let tmp = std::env::temp_dir().join(format!("srx-tui-media-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        if std::fs::create_dir_all(&tmp).is_ok() {
            let mut png = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n'];
            png.extend_from_slice(&13u32.to_be_bytes());
            png.extend_from_slice(b"IHDR");
            png.extend_from_slice(&640u32.to_be_bytes());
            png.extend_from_slice(&480u32.to_be_bytes());
            png.extend_from_slice(&[8, 2, 0, 0, 0]);
            let _ = std::fs::write(tmp.join("ok.png"), &png);
            let _ = std::fs::write(tmp.join(".env"), b"SECRET=1");
            let summary = crate::app::inspect_tui_media_preview(&tmp, "ok.png", true);
            assert!(matches!(
                summary,
                Ok(ref s) if s.format == "PNG" && s.dimensions == Some((640, 480)) && s.kitty_supported
            ));
            if let Ok(s) = summary {
                app.media_preview = Some(s);
                let media_lines = render_media_preview_lines(&app);
                assert!(
                    media_lines
                        .iter()
                        .any(|l| l.contains("kitty-graphics: ready"))
                );
            }
            assert!(crate::app::inspect_tui_media_preview(&tmp, "../escape.png", false).is_err());
            assert!(crate::app::inspect_tui_media_preview(&tmp, ".env", false).is_err());
            let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10];
            jpg.extend_from_slice(b"Exif\0\0\x00\x00");
            let _ = std::fs::write(tmp.join("meta.jpg"), &jpg);
            let jpg_sum = crate::app::inspect_tui_media_preview(&tmp, "meta.jpg", false);
            assert!(matches!(
                jpg_sum,
                Ok(ref s) if s.format == "JPEG" && s.exif_note == "EXIF present" && !s.kitty_supported
            ));
            let _ = std::fs::write(tmp.join("doc.pdf"), b"%PDF-1.7\n");
            let pdf_sum = crate::app::inspect_tui_media_preview(&tmp, "doc.pdf", false);
            assert!(matches!(pdf_sum, Ok(ref s) if s.format == "PDF"));
            let _ = std::fs::remove_dir_all(&tmp);
        }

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
    fn tui_blob_badge_renders_and_respects_airgap_override() {
        let mut app = TuiApp::new();
        app.set_airgap_posture(
            srx_proto::EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        );
        let active = srx_kit::BlobSurfaceView::from_status(
            srx_proto::EgressTier::LanVpnMesh,
            &srx_proto::BlobStatusResponse {
                active: vec![
                    srx_proto::BlobSwarmSummary {
                        name: "weights".to_owned(),
                        root_digest: "abcdef0123456789abcdef0123456789".to_owned(),
                        mode: srx_proto::BlobWorkerMode::IrohPrivate,
                        state: srx_proto::BlobStageState::Staging,
                        bytes_done: 250,
                        total_bytes: 1000,
                        peers: 2,
                    },
                    srx_proto::BlobSwarmSummary {
                        name: "dataset".to_owned(),
                        root_digest: "0123456789abcdef0123456789abcdef".to_owned(),
                        mode: srx_proto::BlobWorkerMode::BtPublic,
                        state: srx_proto::BlobStageState::Seeding,
                        bytes_done: 500,
                        total_bytes: 500,
                        peers: 3,
                    },
                ],
            },
        );
        app.set_blob_view(active.clone());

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

        assert!(render_text(&app).contains("[BLOB:1D/1S]"));

        app.set_airgap_posture(
            srx_proto::EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        );
        assert_eq!(app.blob_view.active_count, 0);
        app.set_blob_view(active);
        assert_eq!(app.blob_view.active_count, 0);
        let airgap_text = render_text(&app);
        assert!(airgap_text.contains("[AIRGAP:LOCAL]"));
        assert!(!airgap_text.contains("[BLOB:"));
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

        app.set_airgap_posture(
            srx_proto::EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        );
        let pq_status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1234567890abcdef".to_owned()),
            egress_tier: srx_proto::EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 0,
            vault_epochs: vec![srx_proto::VaultEpochSummary {
                vault_id: srx_proto::VaultId::Secrets,
                current_epoch: 1,
                envelope_ver: 2,
            }],
        };
        app.set_identity_view(srx_kit::IdentityStatusView::from_status_resp(
            &pq_status,
            Some(srx_proto::EgressTier::LanVpnMesh),
        ));
        assert!(render_text(&app).contains("[ID:2D+PQ]"));
    }

    #[test]
    fn tui_identity_overlay_renders_detail_airgap_kiosk_and_scrubbing() {
        let mut app = TuiApp::new();
        let status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            egress_tier: srx_proto::EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 1,
            vault_epochs: vec![
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::AppearanceWallboard,
                    current_epoch: 1,
                    envelope_ver: 1,
                },
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::Secrets,
                    current_epoch: 3,
                    envelope_ver: 2,
                },
            ],
        };
        let devices = srx_proto::IdDeviceListResp {
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            devices: vec![srx_proto::IdDeviceRecord {
                node_id_hex: "aabbccddeeff0011".to_owned(),
                device_label: "laptop-arm64".to_owned(),
                surface_kind: srx_proto::SurfaceKind::DesktopGui,
                vault_mask: 0b1_1111,
                role: srx_proto::SignerRole::DeviceAdmin,
                revoked: false,
            }],
        };
        let fed = srx_proto::IdFederationListResp {
            bindings: vec![srx_proto::FederatedAttestationRecord {
                attestation_id_hex: "0123456789abcdef".to_owned(),
                kind: srx_proto::FederationKind::DidWeb,
                issuer: "did:web:example.com".to_owned(),
                subject: "SRX-RK1-SECRET".to_owned(),
                audience: "sharbh".to_owned(),
                jwks_kid: "kid-1".to_owned(),
                did_web: Some("did:web:example.com".to_owned()),
                issued_ns: 1,
                expires_ns: 2,
                revoked: false,
            }],
        };
        let profiles = srx_proto::IdProfileListResp {
            profiles: vec![srx_proto::IdentityProfileSummary {
                slug: "work-eu".to_owned(),
                active: true,
                is_default: false,
            }],
        };
        let detail = srx_kit::IdentityDetailView::from_responses(
            &status,
            Some(srx_proto::EgressTier::LanVpnMesh),
            Some(&devices),
            Some(&fed),
            Some(&profiles),
        );
        app.set_identity_detail(detail.clone());
        let slash = app.handle_slash_command("/id", srx_kernel::PathRedactionContext::default());
        assert_eq!(slash, crate::app::SlashCommandResult::OpenedIdentity);
        assert_eq!(app.overlay, crate::app::TuiOverlay::Identity);

        let draw = |state: &TuiApp| -> String {
            let backend = TestBackend::new(140, 32);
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

        let text = draw(&app);
        assert!(text.contains("Sharbh Identity (Read-Only, Esc to close)"));
        assert!(text.contains("PQC X-Wing: Active (v2)"));
        assert!(text.contains("laptop-arm64"));
        assert!(text.contains("did:web:example.com"));
        assert!(text.contains("work-eu (active)"));
        assert!(text.contains("[REDACTED]"));
        assert!(!text.contains("SRX-RK1-"));

        app.set_airgap_posture(
            srx_proto::EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        );
        let airgap_text = draw(&app);
        assert!(airgap_text.contains("Sync Posture: Airgap Local-Only"));
        assert!(airgap_text.contains("Status: ID:LOCAL-ONLY"));

        app.set_identity_detail(detail.for_kiosk());
        let kiosk_text = draw(&app);
        assert!(kiosk_text.contains("Kiosk mode: device, federation, and profile lists hidden."));
        assert!(!kiosk_text.contains("laptop-arm64"));
        assert!(!kiosk_text.contains("did:web:example.com"));
        assert!(!kiosk_text.contains("work-eu"));
    }

    #[test]
    fn tui_morph_border_types_stay_plain_or_rounded_only() {
        use srx_proto::FidelityProfile;

        for profile in [
            FidelityProfile::Plain,
            FidelityProfile::Solid,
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
        for profile in [
            FidelityProfile::Balanced,
            FidelityProfile::Layered,
            FidelityProfile::Optical,
        ] {
            assert_eq!(
                tui_border_type_for_morph(profile, true, false),
                BorderType::Rounded
            );
            assert_eq!(
                tui_border_type_for_morph(profile, false, false),
                BorderType::Rounded
            );
        }
        assert_eq!(
            tui_border_type_for_morph(FidelityProfile::Optical, true, true),
            BorderType::Plain
        );

        let render_text = |profile: FidelityProfile| -> String {
            let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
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

        let f0 = render_text(FidelityProfile::Plain);
        assert!(f0.contains('┌'));
        assert!(!f0.contains('╭'));
        assert!(!f0.contains('╔'));

        let f3 = render_text(FidelityProfile::Balanced);
        assert!(f3.contains('╭'));
        assert!(!f3.contains('╔'));

        let f5 = render_text(FidelityProfile::Optical);
        assert!(f5.contains('╭'));
        assert!(!f5.contains('╔'));

        let render_overlay_text = |profile: FidelityProfile, cap: OutputCapability| -> String {
            let mut app = TuiApp::new();
            app.output_cap = cap;
            app.morph_slider.active_profile = profile;
            app.leader_hud.active = true;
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

        let overlay_f5 = render_overlay_text(FidelityProfile::Optical, OutputCapability::TrueColor);
        assert!(overlay_f5.contains("Leader"));
        assert!(overlay_f5.contains('╭'));
        assert!(!overlay_f5.contains('╔'));

        let overlay_nocolor =
            render_overlay_text(FidelityProfile::Optical, OutputCapability::NoColor);
        assert!(overlay_nocolor.contains("Leader"));
        assert!(!overlay_nocolor.contains('╔'));
        assert!(!overlay_nocolor.contains('╭'));
    }

    #[test]
    fn ptc_trace_lines_render_steps_approval_banner_and_undo_toast() {
        let mut app = TuiApp::new();
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x11; 16],
                approval_nonce: [0x22; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("remote".to_owned()),
                resource_path: "https://example.test/hook".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "External call".to_owned(),
                expires_ns: 9_000,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 9,
                script_sha256: srx_proto::ContentDigest([0x55; 32]),
                vm_ops_used: 120,
                host_calls_used: 1,
                peak_heap_bytes: 4_096,
                wall_ms: 12,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: vec![srx_proto::PtcCallSummary {
                    index: 0,
                    tool_name: "read_file".to_owned(),
                    ok: true,
                    byte_len: 512,
                    trust_rank: srx_proto::TrustRank::ToolOutput,
                }],
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 9,
                    session_id: srx_proto::SessionId([0x01; 16]),
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/app.rs".to_owned(),
                        pre_digest: Some(srx_proto::ContentDigest([0x02; 32])),
                        post_digest: Some(srx_proto::ContentDigest([0x03; 32])),
                    }],
                }),
            },
        };
        app.apply_ptc_run_rep(&rep);
        assert!(app.has_pending_approval());
        assert!(app.diff_review.active_toast.is_some());

        if let Some(vm) = app.ptc_trace.as_mut() {
            vm.attach_spilled_slot(0, 3);
            let _ = vm.toggle_step_expanded(0);
            vm.apply_cas_span(3, "preview output chunk", false);
        }

        let lines = render_ptc_trace_lines(&app);
        let text = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("PTC PAUSED"));
        assert!(text.contains("read_file"));
        assert!(text.contains("preview output chunk"));
        assert!(text.contains("NON-REVERSIBLE"));
        assert!(text.contains("Origin: UntrustedExternal"));
        assert!(text.contains("Alt+A"));
        assert!(text.contains("Shift+Esc"));
        assert!(text.contains("UndoToast"));
    }

    #[test]
    fn render_app_displays_live_ptc_trace_panel_in_diff_pane() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.active_pane = crate::TuiPane::DiffReview;
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x11; 16],
                approval_nonce: [0x22; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("remote".to_owned()),
                resource_path: "https://example.test/hook".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "External call".to_owned(),
                expires_ns: 9_000,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 10,
                script_sha256: srx_proto::ContentDigest([0x55; 32]),
                vm_ops_used: 120,
                host_calls_used: 1,
                peak_heap_bytes: 4_096,
                wall_ms: 12,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: vec![srx_proto::PtcCallSummary {
                    index: 0,
                    tool_name: "read_file".to_owned(),
                    ok: true,
                    byte_len: 512,
                    trust_rank: srx_proto::TrustRank::ToolOutput,
                }],
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 10,
                    session_id: srx_proto::SessionId([0x01; 16]),
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/app.rs".to_owned(),
                        pre_digest: Some(srx_proto::ContentDigest([0x02; 32])),
                        post_digest: Some(srx_proto::ContentDigest([0x03; 32])),
                    }],
                }),
            },
        };
        app.apply_ptc_run_rep(&rep);

        let backend = TestBackend::new(140, 40);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_app(f, &app));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("PTC PAUSED"));
        assert!(rendered.contains("read_file"));
        assert!(rendered.contains("NON-REVERSIBLE"));
        assert!(rendered.contains("UndoToast"));
    }
}
