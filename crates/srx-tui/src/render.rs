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
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Padding, Paragraph, Sparkline, Wrap};
use srx_editor::TextBuffer;
use srx_icons::theme::OutputCapability;
use srx_icons::{DefaultIconRegistry, IconRegistry};

/// Computes inner cell padding for a TUI pane block from the resolved [`srx_kit::TuiDensitySpacing`].
///
/// Collapses to [`Padding::ZERO`] on panes smaller than `16x6` so content never starves.
#[must_use]
pub const fn density_padding(area: Rect, spacing: srx_kit::TuiDensitySpacing) -> Padding {
    if area.width < 16 || area.height < 6 {
        return Padding::ZERO;
    }
    Padding::new(
        spacing.pad_x_cells,
        spacing.pad_x_cells,
        spacing.pad_y_cells,
        spacing.pad_y_cells,
    )
}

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
            render_editor(frame, area, app, Padding::ZERO);
        } else {
            render_chat(frame, area, app, Padding::ZERO);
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

        render_sessions(frame, middle[0], app, density_padding(middle[0], spacing));
        if app.outliner.active {
            crate::outliner::render_outliner_pane(frame, middle[1], app);
        } else if app.active_pane == TuiPane::Editor {
            render_editor(frame, middle[1], app, density_padding(middle[1], spacing));
        } else {
            render_chat(frame, middle[1], app, density_padding(middle[1], spacing));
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

        render_dag(frame, right[0], app, density_padding(right[0], spacing));
        render_diff(frame, right[1], app, density_padding(right[1], spacing));
        render_mcp_app(frame, right[2], app, density_padding(right[2], spacing));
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
    let airgap_local = app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal;
    if airgap_local {
        p2_warnings.push((
            "[AIRGAP:LOCAL]".to_owned(),
            safety_badge_style_for_palette(spec, false, app.output_cap),
        ));
    }
    if !airgap_local
        && app.proximity_view.is_active_posture_valid()
        && app.proximity_view.is_dtn_consistent()
    {
        let label = TuiApp::sanitize_single_line_badge(&app.proximity_view.badge_label);
        if !label.trim().is_empty() {
            p2_warnings.push((
                format!("[{label}]"),
                safety_badge_style_for_palette(spec, true, app.output_cap),
            ));
            if app.proximity_view.transport_mode.is_some()
                && let Some(summary) = app.proximity_view.dtn_spool_summary()
            {
                p2_warnings.push((
                    app.scrub_single_line(&summary),
                    safety_badge_style_for_palette(spec, true, app.output_cap),
                ));
            }
        }
    }
    if let Some(ref frontier) = app.optical_frontier
        && let Some(summary) = app.optical_frontier_summary()
    {
        p2_warnings.push((
            app.scrub_text(&summary),
            safety_badge_style_for_palette(spec, !frontier.signature_verified, app.output_cap),
        ));
    }
    if !airgap_local && let Some(label) = app.mesh_banner.badge_label() {
        p2_warnings.push((
            format!("[{}]", app.scrub_text(&label)),
            safety_badge_style_for_palette(spec, !app.mesh_banner.is_alert(), app.output_cap),
        ));
    }
    let effective_identity = if airgap_local {
        app.identity_view.with_airgap_override()
    } else {
        app.identity_view.clone()
    };
    if let Some(label) = effective_identity.badge_label() {
        p2_warnings.push((
            format!("[{}]", app.scrub_text(&label)),
            safety_badge_style_for_palette(
                spec,
                !effective_identity.is_airgap_paused(),
                app.output_cap,
            ),
        ));
    }
    if !airgap_local && let Some(label) = app.blob_view.badge_label() {
        p2_warnings.push((
            format!("[{}]", app.scrub_text(&label)),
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
    if let Some((badge, alert)) = format_tui_quota_header_badge(app) {
        let style = if alert {
            safety_badge_style_for_palette(spec, false, app.output_cap)
        } else {
            muted_style
        };
        p4_meta.push((app.scrub_text(&badge), style));
    }
    if include_usage && !app.threads.is_empty() {
        p4_meta.push((format!("Threads: {}", app.threads.len()), Style::default()));
    }
    if include_usage
        && (!app.zed_delta.ops.is_empty() || !app.zed_delta.ignored_unsafe_keys.is_empty())
    {
        p4_meta.push((
            app.scrub_text(&app.zed_delta.header_badge()),
            Style::default(),
        ));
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
    let theme = crate::widgets::TuiWidgetTheme::from_palette(
        &spec,
        app.output_cap,
        app.morph_slider.active_profile,
    );
    let bar = srx_kit::StatusToastBarModel::new(
        1,
        "Notice",
        vec![srx_kit::StatusSegment::new(
            1,
            notice,
            srx_kit::ToastSeverity::Warn,
        )],
    );
    let lines = crate::widgets::render_status_toast_lines(&bar, 0, false, &theme);
    frame.render_widget(Paragraph::new(lines), area);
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
    let tab_hint = if app.layout_mode == LayoutMode::Minimal {
        "[Tab] mode"
    } else {
        "[Tab] pane"
    };
    let entries = [
        (
            srx_kit::OverflowBarItem {
                id: "cmd",
                min_width_px: 7,
                priority: 0,
            },
            "[/] cmd".to_owned(),
            style,
        ),
        (
            srx_kit::OverflowBarItem {
                id: "palette",
                min_width_px: 16,
                priority: 1,
            },
            "[Ctrl+P] palette".to_owned(),
            style,
        ),
        (
            srx_kit::OverflowBarItem {
                id: "pane",
                min_width_px: 10,
                priority: 2,
            },
            tab_hint.to_owned(),
            style,
        ),
        (
            srx_kit::OverflowBarItem {
                id: "help",
                min_width_px: 8,
                priority: 3,
            },
            "[?] help".to_owned(),
            style,
        ),
        (
            srx_kit::OverflowBarItem {
                id: "quit",
                min_width_px: 13,
                priority: 4,
            },
            "[Ctrl+Q] quit".to_owned(),
            style,
        ),
    ];
    let line = crate::widgets::render_overflow_bar_line(u32::from(area.width), 2, &entries);
    frame.render_widget(Paragraph::new(line), area);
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
    let roam_mode =
        crate::app::TuiRoamState::chat_mode_label(&app.settings_model.roam_chat_mode_default);
    let roam_place = app.scrub_single_line(&app.roam.active_place_title());
    let title = format!(
        " {} · {} · {} · Place: {} · {} ",
        app.active_mode,
        app.composer.mode.label(),
        app.active_pane.title(),
        roam_place,
        roam_mode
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
    let hide_borders = app.layout_mode == LayoutMode::Minimal
        && app.resolved_chrome_policy().mask.hide_outer_borders;
    let inner_w = usize::from(area.width.saturating_sub(if hide_borders { 0 } else { 2 })).max(1);
    let inner_h = usize::from(area.height.saturating_sub(if hide_borders { 0 } else { 2 })).max(1);
    let wrapped_rows: usize = lines
        .iter()
        .map(|l| {
            let w = srx_kit::text::display_cell_width(&l.to_string());
            w.max(1).div_ceil(inner_w)
        })
        .sum();
    let scroll_y = u16::try_from(wrapped_rows.saturating_sub(inner_h)).unwrap_or(u16::MAX);
    let block = if hide_borders {
        let mut b = Block::default().borders(Borders::NONE);
        if app.status_bar_peek_open {
            b = b.title_bottom(Line::from(Span::styled(bottom_hint, hint_style)));
        }
        b
    } else {
        Block::default()
            .title(title)
            .title_bottom(Line::from(Span::styled(bottom_hint, hint_style)))
            .borders(Borders::ALL)
            .border_type(tui_border_type_for_morph(
                app.morph_slider.active_profile,
                true,
                app.output_cap == OutputCapability::NoColor,
            ))
            .border_style(border_style)
    };
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false })
            .scroll((scroll_y, 0)),
        area,
    );
}

fn render_minimal_layout(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let policy = app.resolved_chrome_policy();
    let has_zone0_header = app.has_pending_approval()
        || app.pending_device_approvals > 0
        || app.cli_sandbox_override
        || app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal
        || (app.airgap_view.egress_tier != srx_proto::EgressTier::AirgapLocal
            && app.proximity_view.is_active_posture_valid()
            && app.proximity_view.is_dtn_consistent()
            && !TuiApp::sanitize_single_line_badge(&app.proximity_view.badge_label).is_empty())
        || app
            .optical_frontier
            .as_ref()
            .is_some_and(|f| f.validate().is_ok())
        || app.mesh_banner.badge_label().is_some()
        || app.identity_view.badge_label().is_some()
        || app.blob_view.badge_label().is_some();
    let show_header = has_zone0_header || !policy.mask.hide_top_bar || app.status_bar_peek_open;
    let show_hint_bar =
        !policy.mask.hide_status_bar || app.status_bar_peek_open || app.leader_hud.active;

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
            Constraint::Length(u16::from(show_header)),
            Constraint::Length(clamp_h),
            Constraint::Min(4),
            Constraint::Length(composer_h),
            Constraint::Length(u16::from(show_hint_bar)),
        ])
        .split(area);

    if show_header {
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
    }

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
            TuiPane::Sessions => render_sessions(frame, chat_area, app, Padding::ZERO),
            TuiPane::ChatPty => render_chat(frame, chat_area, app, Padding::ZERO),
            TuiPane::DagPlan => render_dag(frame, chat_area, app, Padding::ZERO),
            TuiPane::DiffReview => render_diff(frame, chat_area, app, Padding::ZERO),
            TuiPane::McpApp => render_mcp_app(frame, chat_area, app, Padding::ZERO),
            TuiPane::Editor => render_editor(frame, chat_area, app, Padding::ZERO),
        }
    }
    if app.should_show_canvas_turn0_hint() && chat_area.height >= 4 {
        let inset = u16::from(!policy.mask.hide_outer_borders);
        let hint_width = chat_area.width.saturating_sub(inset.saturating_mul(2));
        if hint_width > 0 && chat_area.height > inset.saturating_mul(2).saturating_add(1) {
            let hint_rect = Rect {
                x: chat_area.x.saturating_add(inset),
                y: chat_area
                    .y
                    .saturating_add(chat_area.height)
                    .saturating_sub(1 + inset),
                width: hint_width,
                height: 1,
            };
            render_canvas_turn0_hint_line(frame, hint_rect, app);
        }
    }

    let composer_col = centered_column(outer[3], max_col);
    render_composer_box(frame, composer_col, app);
    if show_hint_bar {
        render_hint_bar(frame, outer[4], app);
    }
}

fn render_canvas_turn0_hint_line(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let spec = app.active_palette();
    let role = spec.ansi().role_muted;
    let style = fg_style(
        role,
        spec.chrome().fg_muted,
        idx256_for_palette_role(&spec, role),
        app.output_cap,
    );
    let text = truncate_chars(crate::app::CANVAS_TURN0_HINT_TEXT, usize::from(area.width));
    frame.render_widget(Paragraph::new(Line::from(Span::styled(text, style))), area);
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
            TuiPane::Sessions => render_sessions(frame, vertical[2], app, Padding::ZERO),
            TuiPane::ChatPty => render_chat(frame, vertical[2], app, Padding::ZERO),
            TuiPane::DagPlan => render_dag(frame, vertical[2], app, Padding::ZERO),
            TuiPane::DiffReview => render_diff(frame, vertical[2], app, Padding::ZERO),
            TuiPane::McpApp => render_mcp_app(frame, vertical[2], app, Padding::ZERO),
            TuiPane::Editor => render_editor(frame, vertical[2], app, Padding::ZERO),
        }
    }

    let footer_text = format!(
        "> {}  [{} · {} | {} | /roam Tab=Pane Ctrl+K=Leader /mini]",
        app.scrub_text(&app.composer.buffer).replace('\n', " ↵ "),
        app.scrub_single_line(&app.roam.active_place_title()),
        crate::app::TuiRoamState::chat_mode_label(&app.settings_model.roam_chat_mode_default),
        composer_newline_hint(app.kkp_enabled)
    );
    frame.render_widget(Paragraph::new(footer_text), vertical[3]);
}

fn pane_block(pane: TuiPane, app: &TuiApp) -> Block<'static> {
    let policy = app.resolved_chrome_policy();
    if app.layout_mode == LayoutMode::Minimal && policy.mask.hide_outer_borders {
        return Block::default().borders(Borders::NONE);
    }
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

fn render_sessions(frame: &mut Frame<'_>, area: Rect, app: &TuiApp, padding: Padding) {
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
    {
        let chip_theme = crate::widgets::TuiWidgetTheme::from_palette(
            &app.active_palette(),
            app.output_cap,
            app.morph_slider.active_profile,
        );
        let chips = ["all", "claude", "codex", "gemini"]
            .into_iter()
            .enumerate()
            .map(|(i, p)| {
                srx_kit::ChipItem::new((i + 1) as u64, p)
                    .with_selected(app.thread_provider_filter == p)
            })
            .collect();
        let chip_group = srx_kit::ChipGroupModel::new(1, "Filter", chips, false);
        lines.push(crate::widgets::render_chip_group_line(
            &chip_group,
            &chip_theme,
        ));
    }
    let filtered_threads: Vec<_> = app
        .threads
        .iter()
        .filter(|t| app.thread_provider_filter == "all" || t.provider == app.thread_provider_filter)
        .take(6)
        .collect();
    if !filtered_threads.is_empty() {
        let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
            &app.active_palette(),
            app.output_cap,
            app.morph_slider.active_profile,
        );
        let columns = vec![
            srx_kit::TableColumn::new(1, "Thread", 20),
            srx_kit::TableColumn::new(2, "Provider", 10),
            srx_kit::TableColumn::new(3, "Model", 12),
            srx_kit::TableColumn::new(4, "Turns", 6),
        ];
        let rows = filtered_threads
            .iter()
            .enumerate()
            .map(|(idx, t)| {
                let marker = if app.active_thread_id.as_deref() == Some(t.id.as_str()) {
                    "*"
                } else {
                    " "
                };
                srx_kit::TableRow::new(
                    (idx + 1) as u64,
                    vec![
                        app.scrub_text(&format!("{marker} thr:{}", t.title)),
                        app.scrub_text(&t.provider),
                        app.scrub_text(&t.model),
                        format!("t={} q={}", t.turn_count, t.queued_count),
                    ],
                )
            })
            .collect();
        let table = srx_kit::DataTableModel::new(1, "Thread Hub", columns, rows);
        lines.extend(crate::widgets::render_data_table_lines(
            &table,
            6,
            &widget_theme,
        ));
        let total_pages = u32::try_from(app.threads.len().div_ceil(6))
            .unwrap_or(1)
            .max(1);
        let pager = srx_kit::PaginationBarModel::new(1, "Pages", 1, total_pages);
        lines.push(crate::widgets::render_pagination_bar_line(
            &pager,
            32,
            &widget_theme,
        ));
    }
    for s in &app.sessions {
        lines.push(Line::from(app.scrub_text(s)));
    }
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::Sessions, app).padding(padding))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn inline_code_spans(text: &str, code_style: Style) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('`') {
        if open > 0 {
            spans.push(Span::raw(rest[..open].to_owned()));
        }
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('`') {
            let end = open + 1 + close + 1;
            spans.push(Span::styled(rest[open..end].to_owned(), code_style));
            rest = &rest[end..];
        } else {
            spans.push(Span::raw(rest[open..].to_owned()));
            rest = "";
            break;
        }
    }
    if !rest.is_empty() {
        spans.push(Span::raw(rest.to_owned()));
    }
    if spans.is_empty() {
        spans.push(Span::raw(String::new()));
    }
    spans
}

fn format_chat_lines(app: &TuiApp) -> Vec<Line<'static>> {
    let spec = app.active_palette();
    let spec = &spec;
    let accent_bold = fg_style(
        spec.ansi().role_accent,
        spec.chrome().accent_primary,
        idx256_for_palette_role(spec, spec.ansi().role_accent),
        app.output_cap,
    )
    .add_modifier(Modifier::BOLD);
    let primary_bold = Style::default().add_modifier(Modifier::BOLD);
    let muted_style = fg_style(
        spec.ansi().role_muted,
        spec.chrome().fg_muted,
        idx256_for_palette_role(spec, spec.ansi().role_muted),
        app.output_cap,
    );
    let pass_bold = fg_style(
        spec.ansi().role_pass,
        spec.chrome().status_pass,
        idx256_for_palette_role(spec, spec.ansi().role_pass),
        app.output_cap,
    )
    .add_modifier(Modifier::BOLD);
    let warn_bold = fg_style(
        spec.ansi().role_warn,
        spec.chrome().status_warn,
        idx256_for_palette_role(spec, spec.ansi().role_warn),
        app.output_cap,
    )
    .add_modifier(Modifier::BOLD);
    let fail_bold =
        safety_badge_style_for_palette(spec, false, app.output_cap).add_modifier(Modifier::BOLD);
    let code_style = fg_style(
        spec.ansi().role_hunk,
        spec.diff().hunk_fg,
        idx256_for_palette_role(spec, spec.ansi().role_hunk),
        app.output_cap,
    );

    let mut lines: Vec<Line<'static>> = Vec::with_capacity(app.chat_lines.len());
    let mut in_code_fence = false;
    for raw in &app.chat_lines {
        // One entry can hold a full answer. Split it only here, so that the index of the
        // streamed answer stays valid.
        let scrubbed = srx_kit::text::expand_tabs(&app.scrub_text(raw), 4);
        for clean in scrubbed.split('\n') {
            let line = if clean.trim_start().starts_with("```") {
                in_code_fence = !in_code_fence;
                Line::from(Span::styled(clean.to_owned(), muted_style))
            } else if in_code_fence {
                Line::from(Span::styled(clean.to_owned(), code_style))
            } else if let Some(rest) = clean.strip_prefix("> ") {
                Line::from(vec![
                    Span::styled("> ".to_owned(), accent_bold),
                    Span::styled(rest.to_owned(), primary_bold),
                ])
            } else if let Some(rest) = clean.strip_prefix("[tool ok]") {
                Line::from(vec![
                    Span::styled("[tool ok]".to_owned(), pass_bold),
                    Span::raw(rest.to_owned()),
                ])
            } else if let Some(rest) = clean.strip_prefix("[tool err]") {
                Line::from(vec![
                    Span::styled("[tool err]".to_owned(), fail_bold),
                    Span::raw(rest.to_owned()),
                ])
            } else if let Some(rest) = clean.strip_prefix("[tool denied]") {
                Line::from(vec![
                    Span::styled("[tool denied]".to_owned(), fail_bold),
                    Span::raw(rest.to_owned()),
                ])
            } else if let Some(rest) = clean.strip_prefix("[tool]") {
                Line::from(vec![
                    Span::styled("[tool]".to_owned(), warn_bold),
                    Span::raw(rest.to_owned()),
                ])
            } else if clean.starts_with("### ")
                || clean.starts_with("## ")
                || clean.starts_with("# ")
            {
                Line::from(Span::styled(clean.to_owned(), accent_bold))
            } else if let Some((prefix, rest)) = clean
                .strip_prefix("- ")
                .map(|r| ("- ", r))
                .or_else(|| clean.strip_prefix("* ").map(|r| ("* ", r)))
            {
                let mut spans = vec![Span::styled(prefix.to_owned(), accent_bold)];
                spans.extend(inline_code_spans(rest, code_style));
                Line::from(spans)
            } else if clean.starts_with('[')
                && let Some(end) = clean.find(']')
            {
                let split = end + 1;
                Line::from(vec![
                    Span::styled(clean[..split].to_owned(), muted_style),
                    Span::raw(clean[split..].to_owned()),
                ])
            } else {
                Line::from(inline_code_spans(clean, code_style))
            };
            lines.push(line);
        }
    }
    lines
}

fn render_chat(frame: &mut Frame<'_>, area: Rect, app: &TuiApp, padding: Padding) {
    let inner_w = usize::from(
        area.width
            .saturating_sub(2)
            .saturating_sub(padding.left.saturating_add(padding.right)),
    )
    .max(1);
    let inner_h = usize::from(
        area.height
            .saturating_sub(2)
            .saturating_sub(padding.top.saturating_add(padding.bottom)),
    )
    .max(1);
    let lines = format_chat_lines(app);
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false });
    // The paragraph wraps at words, so it can need more rows than its width in cells.
    let wrapped_rows = widget.line_count(u16::try_from(inner_w).unwrap_or(u16::MAX));
    app.set_chat_metrics(wrapped_rows, inner_h, inner_w);
    let scroll_y = u16::try_from(app.chat_scroll_row()).unwrap_or(u16::MAX);
    let block = pane_block(TuiPane::ChatPty, app).padding(padding);
    let scrolled_up = app.chat_scrolled_up();
    let widget = widget.block(block).scroll((scroll_y, 0));
    frame.render_widget(widget, area);
    // The scrollback hint sits on the pane's last row, right-aligned, so it shows in
    // every layout including the borderless Minimal default. The inset mirrors the
    // canvas turn-0 hint, so the hint keeps clear of an outer border when one exists.
    let inset = u16::from(!app.resolved_chrome_policy().mask.hide_outer_borders);
    let hint_width = area.width.saturating_sub(inset.saturating_mul(2));
    if scrolled_up && hint_width > 0 && area.height > inset.saturating_mul(2).saturating_add(1) {
        let spec = app.active_palette();
        let spec = &spec;
        let role = spec.ansi().role_muted;
        let hint_style = fg_style(
            role,
            spec.chrome().fg_muted,
            idx256_for_palette_role(spec, role),
            app.output_cap,
        );
        let hint_area = Rect {
            x: area.x.saturating_add(inset),
            y: area.y.saturating_add(area.height).saturating_sub(1 + inset),
            width: hint_width,
            height: 1,
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "more below - End for latest",
                hint_style,
            )))
            .alignment(Alignment::Right),
            hint_area,
        );
    }
}

fn render_dag(frame: &mut Frame<'_>, area: Rect, app: &TuiApp, padding: Padding) {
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
    let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
        spec,
        app.output_cap,
        app.morph_slider.active_profile,
    );
    let view_seg = srx_kit::SegmentedControlModel::new(
        1,
        "View",
        vec![
            srx_kit::SegmentItem::new(1, "DagTree"),
            srx_kit::SegmentItem::new(2, "Kanban"),
        ],
    )
    .with_selected(usize::from(matches!(
        app.plan_view_mode,
        crate::PlanViewMode::Kanban
    )));
    lines.push(crate::widgets::render_segmented_control_line(
        &view_seg,
        &widget_theme,
    ));
    let wizard_active = usize::from(app.proposal_review.is_some());
    let workflow = srx_kit::StepperWizardModel::new(
        1,
        "Workflow",
        vec![
            srx_kit::WizardStep::new(1, "Plan", "").with_status(if wizard_active > 0 {
                srx_kit::WizardStepStatus::Completed
            } else {
                srx_kit::WizardStepStatus::Active
            }),
            srx_kit::WizardStep::new(2, "Review", "").with_status(if wizard_active == 1 {
                srx_kit::WizardStepStatus::Active
            } else {
                srx_kit::WizardStepStatus::Pending
            }),
            srx_kit::WizardStep::new(3, "Apply", ""),
        ],
    )
    .with_orientation(srx_kit::WizardOrientation::Horizontal)
    .with_active(wizard_active);
    lines.extend(crate::widgets::render_stepper_wizard_lines(
        &workflow,
        &widget_theme,
    ));
    let body_lines: Vec<Line<'_>> = match app.plan_view_mode {
        crate::PlanViewMode::DagTree => {
            if app.dag_lines.is_empty() {
                let empty = srx_kit::EmptyStateCardModel::new(
                    1,
                    srx_kit::ToastSeverity::Info,
                    "No Plan Nodes",
                    "Run /plan to generate a work DAG.",
                )
                .with_action("/plan");
                crate::widgets::render_empty_state_card_lines(&empty, &widget_theme)
            } else {
                let nodes: Vec<srx_kit::TreeNodeModel> = app
                    .dag_lines
                    .iter()
                    .enumerate()
                    .map(|(idx, s)| {
                        srx_kit::TreeNodeModel::leaf((idx + 1) as u64, None, 0, app.scrub_text(s))
                    })
                    .collect();
                let tree = srx_kit::TreeViewModel::new(1, "Plan DAG", nodes);
                crate::widgets::render_tree_view_lines(&tree, &widget_theme)
            }
        }
        crate::PlanViewMode::Kanban => {
            let mut todo = Vec::new();
            let mut wip = Vec::new();
            let mut blk = Vec::new();
            let mut done = Vec::new();
            for raw in &app.dag_lines {
                let clean = app.scrub_text(raw);
                let lower = clean.to_ascii_lowercase();
                if lower.contains("[done]") {
                    done.push(srx_kit::KanbanCard::new(
                        (done.len() + 1) as u64,
                        clean,
                        srx_kit::KanbanPriority::P3,
                    ));
                } else if lower.contains("[blocked]") || lower.contains("[blk]") {
                    blk.push(srx_kit::KanbanCard::new(
                        (blk.len() + 1) as u64,
                        clean,
                        srx_kit::KanbanPriority::P0,
                    ));
                } else if lower.contains("[active]")
                    || lower.contains("[wip]")
                    || lower.contains("[in-progress]")
                {
                    wip.push(srx_kit::KanbanCard::new(
                        (wip.len() + 1) as u64,
                        clean,
                        srx_kit::KanbanPriority::P1,
                    ));
                } else {
                    todo.push(srx_kit::KanbanCard::new(
                        (todo.len() + 1) as u64,
                        clean,
                        srx_kit::KanbanPriority::P2,
                    ));
                }
            }
            let board = srx_kit::KanbanBoardModel::new(
                1,
                "Plan Kanban",
                vec![
                    srx_kit::KanbanColumn::new(1, "[TODO]", todo),
                    srx_kit::KanbanColumn::new(2, "[WIP]", wip),
                    srx_kit::KanbanColumn::new(3, "[BLK]", blk),
                    srx_kit::KanbanColumn::new(4, "[DONE]", done),
                ],
            );
            crate::widgets::render_kanban_board_lines(&board, 4, &widget_theme)
        }
    };
    lines.extend(body_lines);
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::DagPlan, app).padding(padding))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_diff(frame: &mut Frame<'_>, area: Rect, app: &TuiApp, padding: Padding) {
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
        let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
            spec,
            app.output_cap,
            app.morph_slider.active_profile,
        );
        for section in &sections {
            let show_header = sections.len() > 1 || section.risk != srx_kit::DiffHunkRisk::Normal;
            if show_header {
                let path_clean = app.scrub_text(&section.path);
                let count = section.lines.len();
                let (title, expanded, fold_continue) = match section.risk {
                    srx_kit::DiffHunkRisk::High => {
                        (format!("[HIGH] {path_clean} ({count} lines)"), true, false)
                    }
                    srx_kit::DiffHunkRisk::Normal => {
                        (format!("[STD] {path_clean} ({count} lines)"), true, false)
                    }
                    srx_kit::DiffHunkRisk::Boilerplate => {
                        if !app.diff_review.show_boilerplate_hunks {
                            (
                                format!(
                                    "[AUTO-FOLD] {path_clean} ({count} lines) — press f or /diff-fold to expand"
                                ),
                                false,
                                true,
                            )
                        } else {
                            (
                                format!("[AUTO-FOLD] {path_clean} ({count} lines) [expanded]"),
                                true,
                                false,
                            )
                        }
                    }
                };
                let accordion = srx_kit::AccordionGroupModel::new(
                    1,
                    "Diff Section",
                    vec![srx_kit::AccordionSection::new(1, title, "", expanded)],
                    true,
                );
                body_lines.extend(crate::widgets::render_accordion_lines(
                    &accordion,
                    &widget_theme,
                ));
                if fold_continue {
                    continue;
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
    if !app.diff_review.comments.is_empty() {
        body_lines.push(Line::from(format!(
            "REVIEW COMMENTS ({})",
            app.diff_review.comments.len()
        )));
        for c in app.diff_review.comments.iter().take(32) {
            let state = if c.resolved { "resolved" } else { "open" };
            let eff_start = c.anchored_line_start.unwrap_or(c.line_start);
            let anchor_tag = match c.anchor_status.as_deref() {
                Some("relocated") => format!("relocated(L{}->L{eff_start})", c.line_start),
                Some("orphaned") => "orphaned".to_owned(),
                Some("exact") => "exact".to_owned(),
                _ => "anchored".to_owned(),
            };
            let b3_short: String = c.line_blake3_prefix_hex.chars().take(8).collect();
            body_lines.push(Line::from(format!(
                "  [{state}] {}:L{eff_start} [{anchor_tag}] #{b3_short} {}: {}",
                app.scrub_text(&c.file_path),
                app.scrub_text(&c.author),
                app.scrub_text(&c.body)
            )));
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
    let mut block = pane_block(TuiPane::DiffReview, app).padding(padding);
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
    if !app.protocols.a2a_tasks.is_empty()
        || !app.protocols.ag_ui_events.is_empty()
        || !app.protocols.lsp_diags.is_empty()
    {
        lines.extend(
            render_protocol_summary_lines(&app.protocols)
                .into_iter()
                .map(Line::from),
        );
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
                format!("UndoToast ({} ms): run /diff-undo to restore", toast.ttl_ms),
                toast_style,
            ))),
            chunks[1],
        );
    } else {
        let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
        frame.render_widget(widget, area);
    }
}

fn render_mcp_app(frame: &mut Frame<'_>, area: Rect, app: &TuiApp, padding: Padding) {
    let lines = match &app.mcp_app {
        Some(manifest) => vec![
            Line::from(format!("Title: {}", app.scrub_text(&manifest.title))),
            Line::from(format!("URI: {}", app.scrub_text(&manifest.uri))),
            Line::from(app.scrub_text(&manifest.tui_fallback)),
        ],
        None => vec![Line::from("No active ui:// app.")],
    };
    let widget = Paragraph::new(lines)
        .block(pane_block(TuiPane::McpApp, app).padding(padding))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

struct TuiEditorLineCtx<'a> {
    tab_width: usize,
    selections: &'a [srx_editor::CursorSelection],
    find_matches: &'a [srx_editor::BufferFindMatch],
    is_active_pane: bool,
    cap: OutputCapability,
    spec: &'a srx_icons::community::ThemePalette,
}

fn build_tui_editor_line<'a>(
    gutter: String,
    raw_line: &str,
    line_start_char: u64,
    line_byte_start: u64,
    ctx: &TuiEditorLineCtx<'_>,
) -> Line<'a> {
    let tab_width = ctx.tab_width;
    let selections = ctx.selections;
    let find_matches = ctx.find_matches;
    let is_active_pane = ctx.is_active_pane;
    let cap = ctx.cap;
    let spec = ctx.spec;
    let line_chars: Vec<char> = raw_line.chars().collect();
    let line_char_len = line_chars.len() as u64;
    let line_end_char = line_start_char.saturating_add(line_char_len);
    let step = tab_width.max(1);
    let caret_style = Style::default().add_modifier(Modifier::REVERSED);
    let sel_style = match cap {
        OutputCapability::TrueColor => Style::default()
            .bg(Color::Rgb(
                spec.chrome().accent_primary.r,
                spec.chrome().accent_primary.g,
                spec.chrome().accent_primary.b,
            ))
            .fg(Color::Rgb(
                spec.chrome().accent_on_primary.r,
                spec.chrome().accent_on_primary.g,
                spec.chrome().accent_on_primary.b,
            )),
        OutputCapability::Ansi256 => Style::default()
            .bg(Color::Indexed(idx256_for_palette_role(
                spec,
                spec.ansi().role_accent,
            )))
            .fg(Color::Black),
        _ => Style::default().add_modifier(Modifier::REVERSED),
    };
    let find_style = match cap {
        OutputCapability::TrueColor => Style::default()
            .bg(Color::Rgb(
                spec.chrome().status_warn.r,
                spec.chrome().status_warn.g,
                spec.chrome().status_warn.b,
            ))
            .fg(Color::Rgb(
                spec.chrome().bg_canvas.r,
                spec.chrome().bg_canvas.g,
                spec.chrome().bg_canvas.b,
            )),
        OutputCapability::Ansi256 => Style::default()
            .bg(Color::Indexed(idx256_for_palette_role(
                spec,
                spec.ansi().role_warn,
            )))
            .fg(Color::Black),
        _ => Style::default().add_modifier(Modifier::UNDERLINED),
    };

    let mut spans: Vec<Span<'a>> = vec![Span::raw(gutter)];
    let mut cur_text = String::new();
    let mut cur_style = Style::default();
    let mut push_ch = |ch: char, st: Style| {
        if !cur_text.is_empty() && st != cur_style {
            spans.push(Span::styled(std::mem::take(&mut cur_text), cur_style));
        }
        cur_style = st;
        cur_text.push(ch);
    };

    let mut byte_off = line_byte_start;
    let mut vis_col = 0usize;
    for (ci, ch) in line_chars.iter().copied().enumerate() {
        let ch_abs = line_start_char.saturating_add(ci as u64);
        let is_caret = is_active_pane && selections.iter().any(|s| s.head.0 == ch_abs);
        let is_sel = selections.iter().any(|s| {
            let (a, b) = s.ordered();
            b.0 > a.0 && ch_abs >= a.0 && ch_abs < b.0
        });
        let is_find = find_matches
            .iter()
            .any(|m| byte_off >= m.range.start.0 && byte_off < m.range.end.0);
        let st = if is_caret {
            caret_style
        } else if is_sel {
            sel_style
        } else if is_find {
            find_style
        } else {
            Style::default()
        };
        if ch == '\t' {
            let count = step - (vis_col % step);
            for k in 0..count {
                let cell_st = if k == 0 {
                    st
                } else if is_sel {
                    sel_style
                } else if is_find {
                    find_style
                } else {
                    Style::default()
                };
                push_ch(' ', cell_st);
                vis_col += 1;
            }
        } else {
            push_ch(ch, st);
            vis_col += 1;
        }
        byte_off = byte_off.saturating_add(ch.len_utf8() as u64);
    }

    if is_active_pane && selections.iter().any(|s| s.head.0 == line_end_char) {
        push_ch(' ', caret_style);
    }
    if !cur_text.is_empty() {
        spans.push(Span::styled(cur_text, cur_style));
    }
    Line::from(spans)
}

fn render_editor(frame: &mut Frame<'_>, area: Rect, app: &TuiApp, padding: Padding) {
    let ed = &app.editor;
    let dirty_mark = if ed.dirty { "*" } else { "" };
    let macro_badge = if ed.macro_recording { " [REC]" } else { "" };
    let keymap_badge = match ed.keymap_mode() {
        srx_editor::KeymapMode::Vim => " [Vim]",
        srx_editor::KeymapMode::Helix => " [Helix]",
        srx_editor::KeymapMode::Cua => match ed.keymap_preset {
            srx_kit::KeymapPreset::Cua => " [CUA]",
            srx_kit::KeymapPreset::Sublime => " [Sublime]",
        },
    };
    let large_badge = if ed.is_large_file_mode() {
        " [LargeFileMode]"
    } else {
        ""
    };
    let ruler_badge = if ed.rulers.is_empty() {
        String::new()
    } else {
        let cols = ed
            .rulers
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!(" [R:{cols}]")
    };
    let cursors = ed.session.cursors.selections.len();
    let bookmarked = ed.bookmarked_lines();
    let bookmarks = bookmarked.len();
    let (primary_ln, primary_col) = ed
        .session
        .cursors
        .selections
        .get(ed.session.cursors.primary)
        .or_else(|| ed.session.cursors.selections.first())
        .and_then(|s| ed.session.buffer.char_to_byte(s.head).ok())
        .and_then(|b| ed.session.buffer.byte_to_line_byte_col(b).ok())
        .map_or((1usize, 1usize), |(ln, col_b)| {
            (ln as usize + 1, col_b.0 as usize + 1)
        });
    let indent_norm = ed.indentation.normalized();
    let indent_label = if indent_norm.use_spaces {
        format!("Spaces:{}", indent_norm.tab_size)
    } else {
        format!("Tabs:{}", indent_norm.tab_size)
    };
    let eol_label = match ed.session.buffer.encoding().line_ending {
        srx_editor::LineEnding::Lf => "LF",
        srx_editor::LineEnding::Crlf => "CRLF",
    };
    let find_matches = ed.find_matches();
    let header = format!(
        "{}{dirty_mark}{macro_badge}{keymap_badge}{large_badge}{ruler_badge} | Ln {primary_ln}, Col {primary_col} | {indent_label} | {eol_label} | cursors={cursors} bookmarks={bookmarks} | {}",
        app.scrub_text(&ed.rel_path),
        app.scrub_text(&ed.status_message)
    );
    let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
        &app.active_palette(),
        app.output_cap,
        app.morph_slider.active_profile,
    );
    let clean_path = app.scrub_text(&ed.rel_path);
    let crumb_segments: Vec<srx_kit::CrumbSegment> = clean_path
        .split('/')
        .filter(|seg| !seg.is_empty())
        .enumerate()
        .map(|(idx, seg)| srx_kit::CrumbSegment::new((idx + 1) as u64, seg))
        .collect();
    let crumb_model = srx_kit::CrumbTrailModel::new(1, "Editor Path", crumb_segments);
    let crumb_width = usize::from(area.width.saturating_sub(4)).max(16);
    let mut lines = vec![
        Line::from(header),
        crate::widgets::render_crumb_trail_line(&crumb_model, crumb_width, &widget_theme),
    ];
    let split_divider = srx_kit::SplitDividerModel::new(
        1,
        "Editor Split",
        srx_kit::SplitTabOrientation::Row,
        5_000,
        4,
    );
    lines.push(crate::widgets::render_split_divider_line(
        &split_divider,
        &widget_theme,
    ));
    let mut find_flags = String::new();
    if ed.find_case_sensitive {
        find_flags.push_str(" [Aa]");
    }
    if ed.find_whole_word {
        find_flags.push_str(" [W]");
    }
    let find_counter = if ed.find_query.is_empty() {
        String::new()
    } else if find_matches.is_empty() {
        " (0)".to_owned()
    } else {
        let cur = ed.find_match_index.min(find_matches.len() - 1) + 1;
        format!(" ({cur}/{})", find_matches.len())
    };
    let find_bar_title = match ed.input_mode {
        crate::editor::TuiEditorInputMode::Find => {
            format!("Find [ACTIVE]{find_counter}{find_flags}")
        }
        crate::editor::TuiEditorInputMode::Replace => {
            format!("Find{find_counter}{find_flags}")
        }
        crate::editor::TuiEditorInputMode::Goto | crate::editor::TuiEditorInputMode::Normal => {
            if ed.find_query.is_empty() {
                "Find".to_owned()
            } else {
                format!("Find ({})", find_matches.len())
            }
        }
    };
    let find_bar = match ed.input_mode {
        crate::editor::TuiEditorInputMode::Find => {
            let query_display = format!("{}▏", app.scrub_text(&ed.find_query));
            srx_kit::SearchFilterBarModel::new(1, &find_bar_title, "Search buffer...")
                .with_query(query_display)
        }
        _ if !ed.find_query.is_empty() => {
            srx_kit::SearchFilterBarModel::new(1, &find_bar_title, "Search buffer...")
                .with_query(app.scrub_text(&ed.find_query))
        }
        _ => srx_kit::SearchFilterBarModel::new(1, &find_bar_title, "Search buffer..."),
    };
    if let Some(find_line) = crate::widgets::render_search_filter_bar_line(&find_bar, &widget_theme)
    {
        lines.push(find_line);
    }
    match ed.input_mode {
        crate::editor::TuiEditorInputMode::Find => {
            lines.push(Line::from(
                "Enter:Next · Shift+Enter:Prev · Alt+Enter:All · Alt+C:Case · Alt+W:Word · Tab:Replace · Esc:Close",
            ));
        }
        crate::editor::TuiEditorInputMode::Replace => {
            lines.push(Line::from(format!(
                "Replace [ACTIVE]: {}▏  [Enter:One · Alt+Enter:All · Tab:Find · Esc:Close]",
                app.scrub_text(&ed.replace_text)
            )));
        }
        crate::editor::TuiEditorInputMode::Goto => {
            lines.push(Line::from(format!(
                "Goto [ACTIVE] (:line / @sym / #term): {}▏  [Enter:Jump · Esc:Close]",
                app.scrub_text(&ed.goto_query)
            )));
        }
        crate::editor::TuiEditorInputMode::Normal => {}
    }
    if !ed.is_large_file_mode() {
        let content = ed.text();
        // `split` keeps the empty last line, where the cursor is after a line break.
        let all_lines: Vec<&str> = content.split('\n').collect();
        let inner = pane_block(TuiPane::Editor, app)
            .padding(padding)
            .inner(area);
        let visible_rows = usize::from(inner.height).saturating_sub(lines.len()).max(1);
        let cursor_lines = ed.active_cursor_lines();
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
        let palette_spec = app.active_palette();
        let is_active_editor = app.active_pane == TuiPane::Editor;
        let tab_width = usize::from(ed.indentation.normalized().tab_size);
        let mut line_char_start = 0u64;
        let mut line_byte_start = 0u64;
        for (idx, line) in all_lines.iter().enumerate() {
            let cur_char_start = line_char_start;
            let cur_byte_start = line_byte_start;
            line_char_start = line_char_start.saturating_add(line.chars().count() as u64 + 1);
            line_byte_start = line_byte_start.saturating_add(line.len() as u64 + 1);
            if idx < scroll_top || idx >= scroll_top.saturating_add(visible_rows) {
                continue;
            }
            let is_bm = bookmarked.binary_search(&(idx as u32)).is_ok();
            let is_cur = cursor_lines.contains(&idx);
            let mark = match (is_bm, is_cur) {
                (true, true) => "◈",
                (true, false) => "◆",
                (false, true) => "▸",
                (false, false) => " ",
            };
            let gutter = format!("{mark}{:>4} | ", idx + 1);
            let scrubbed = app.scrub_text(line);
            let line_ctx = TuiEditorLineCtx {
                tab_width,
                selections: &ed.session.cursors.selections,
                find_matches: &find_matches,
                is_active_pane: is_active_editor,
                cap: app.output_cap,
                spec: &palette_spec,
            };
            lines.push(build_tui_editor_line(
                gutter,
                &scrubbed,
                cur_char_start,
                cur_byte_start,
                &line_ctx,
            ));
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
        let mut primary =
            Paragraph::new(lines).block(pane_block(TuiPane::Editor, app).padding(padding));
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
        let mut widget =
            Paragraph::new(lines).block(pane_block(TuiPane::Editor, app).padding(padding));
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
        let hits = crate::antigravity::slash_completions_with_commands(
            buf,
            &app.discovered_skills,
            &app.discovered_commands,
        );
        if hits.is_empty() {
            return;
        }
        hits.iter()
            .take(5)
            .map(|(cmd, summary)| format!("{cmd} ({summary})"))
            .collect::<Vec<_>>()
            .join(" | ")
    } else if let Some(at_pos) = buf.rfind('@')
        && !buf[at_pos..].contains(' ')
    {
        let hits = crate::antigravity::mention_completions(
            &buf[at_pos + 1..],
            &app.workspace_files,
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
    let is_theme_picker = picker.kind == crate::opencode::PickerKind::ThemePicker;
    let filtered = picker.filtered();
    let header_rows = if is_theme_picker { 5 } else { 4 };
    let max_rows = usize::from(popup.height.saturating_sub(header_rows)).max(1);
    let start = picker.selected.saturating_sub(max_rows.saturating_sub(1));
    let spec = app.active_palette();
    let spec = &spec;
    let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
        spec,
        app.output_cap,
        app.morph_slider.active_profile,
    );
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

    let mut lines: Vec<Line<'_>> = Vec::new();
    if is_theme_picker {
        let base_theme = match app.theme_ref {
            srx_icons::community::ThemeRef::Builtin(id) => id,
            srx_icons::community::ThemeRef::Community(_) => srx_icons::theme::ThemeId::SharbhDark,
        };
        let model =
            srx_kit::ThemePickerModel::new(1, "Theme", base_theme, app.theme.selection.cvd_safe);
        lines.push(crate::widgets::render_theme_picker_line(
            &model,
            &widget_theme,
        ));
    }
    let mut filter_field =
        srx_kit::TextFieldModel::new(1, "Filter", format!("({} items)", filtered.len()), 256);
    let _ = filter_field.insert_str(&app.scrub_text(&picker.query));
    lines.push(crate::widgets::render_text_field_line(
        &filter_field,
        &widget_theme,
    ));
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
    } else if matches!(app.overlay, crate::app::TuiOverlay::Roam(_)) {
        centered_rect(82, 76, area)
    } else if app.overlay == crate::app::TuiOverlay::Settings {
        modal_rect_for_lines(area, 76, 28)
    } else {
        centered_rect(64, 52, area)
    };
    let overlay_spec = app.active_palette();
    let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
        &overlay_spec,
        app.output_cap,
        app.morph_slider.active_profile,
    );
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
            let cal = srx_kit::CalendarGridModel::new(
                1,
                "Schedule Calendar",
                srx_kit::CalendarDate::new(2026, 12, 29),
            );
            lines.extend(
                crate::widgets::render_calendar_grid_lines(&cal, &widget_theme)
                    .into_iter()
                    .take(2),
            );
            let time_input = srx_kit::TimeInputModel::new(
                1,
                "Schedule Time",
                srx_kit::TimeValue::new(9, 0, 0),
            );
            lines.push(crate::widgets::render_time_input_line(
                &time_input,
                &widget_theme,
            ));
            let mut alerts = srx_kit::NotificationCenterModel::new(1, "Swarm Alerts");
            if app.pending_device_approvals > 0 {
                alerts.push(srx_kit::NotificationEntry::new(
                    1,
                    srx_kit::ToastSeverity::Warn,
                    "Devices Pending",
                    format!("{} awaiting approval", app.pending_device_approvals),
                    0,
                ));
            } else {
                alerts.push(
                    srx_kit::NotificationEntry::new(
                        1,
                        srx_kit::ToastSeverity::Pass,
                        "Swarm Nominal",
                        "No pending approvals",
                        0,
                    )
                    .with_read(true),
                );
            }
            lines.extend(crate::widgets::render_notification_center_lines(
                &alerts,
                2,
                &widget_theme,
            ));
            let timeline_events: Vec<srx_kit::TimelineEvent> = if app.subagents.is_empty() {
                vec![srx_kit::TimelineEvent::new(
                    1,
                    srx_kit::ToastSeverity::Pass,
                    "boot",
                    "daemon",
                    "ready",
                )]
            } else {
                app.subagents
                    .iter()
                    .take(4)
                    .enumerate()
                    .map(|(idx, sa)| {
                        srx_kit::TimelineEvent::new(
                            (idx + 1) as u64,
                            srx_kit::ToastSeverity::Info,
                            app.scrub_single_line(&sa.state),
                            app.scrub_single_line(&sa.type_name),
                            app.scrub_single_line(&sa.role),
                        )
                    })
                    .collect()
            };
            let timeline = srx_kit::TimelineFeedModel::new(1, "Agent Timeline", timeline_events);
            lines.extend(crate::widgets::render_timeline_feed_lines(
                &timeline,
                3,
                &widget_theme,
            ));
            let latency_budget = srx_kit::DualRangeSliderModel::new(
                1,
                "Latency Budget",
                0,
                200,
                16,
                64,
                4,
            )
            .with_unit("ms");
            lines.push(crate::widgets::render_dual_range_slider_line(
                &latency_budget,
                &widget_theme,
            ));
            let docs_link = srx_kit::LinkButtonModel::new(
                1,
                "Prangri Docs",
                "https://docs.sharbh.dev/toolkit",
                srx_kit::LinkTargetKind::Docs,
            );
            lines.push(crate::widgets::render_link_button_line(
                &docs_link,
                &widget_theme,
            ));
            let runtime_snapshot = srx_kit::JsonTreeInspectorModel::new(
                1,
                "Runtime Snapshot",
                vec![
                    srx_kit::JsonTreeNode::container(
                        1,
                        None,
                        0,
                        "runtime",
                        srx_kit::JsonValueKind::Object,
                        true,
                    ),
                    srx_kit::JsonTreeNode::leaf(
                        2,
                        Some(0),
                        1,
                        "mode",
                        srx_kit::JsonValueKind::String,
                        app.scrub_single_line(&app.active_mode),
                    ),
                    srx_kit::JsonTreeNode::leaf(
                        3,
                        Some(0),
                        1,
                        "model",
                        srx_kit::JsonValueKind::String,
                        app.scrub_single_line(&app.active_model),
                    ),
                ],
            );
            lines.extend(crate::widgets::render_json_tree_inspector_lines(
                &runtime_snapshot,
                3,
                &widget_theme,
            ));
            let runtime_gauges = srx_kit::RadialGaugeStripModel::new(
                1,
                "Runtime Gauges",
                vec![
                    srx_kit::GaugeMetric::new(
                        1,
                        "8 ms",
                        "Frame",
                        "target",
                        50,
                        srx_kit::GaugeTone::Ok,
                    ),
                    srx_kit::GaugeMetric::new(
                        2,
                        format!("{}/16", app.subagents.len()),
                        "Subagents",
                        "active",
                        ((app.subagents.len().min(16) * 100) / 16) as u8,
                        srx_kit::GaugeTone::Info,
                    ),
                ],
            );
            lines.extend(crate::widgets::render_radial_gauge_strip_lines(
                &runtime_gauges,
                &widget_theme,
            ));
            let exec_pipeline = srx_kit::PipelineFlowDiagramModel::new(
                1,
                "Execution Pipeline",
                vec![
                    srx_kit::PipelineStage::new(
                        1,
                        "01",
                        "Plan",
                        "Spec DAG",
                        srx_kit::GaugeTone::Info,
                    ),
                    srx_kit::PipelineStage::new(
                        2,
                        "02",
                        "Verify",
                        "Gate checks",
                        srx_kit::GaugeTone::Warn,
                    ),
                    srx_kit::PipelineStage::new(
                        3,
                        "03",
                        "Land",
                        "Signed push",
                        srx_kit::GaugeTone::Ok,
                    ),
                ],
            );
            lines.extend(crate::widgets::render_pipeline_flow_lines(
                &exec_pipeline,
                &widget_theme,
            ));
            lines.push(Line::from(
                "Commands: /agents spawn <type> <role> <prompt> | /agents kill <id|all>",
            ));
            ("Agents & Swarm Monitor (Esc to close)", lines)
        }
        crate::app::TuiOverlay::Settings => (
            "Settings (Esc to close)",
            vec![
                Line::from(format!("Mode: {}", app.scrub_text(&app.active_mode))),
                Line::from(format!(
                    "Theme: {}",
                    app.scrub_text(&theme_header_label(app))
                )),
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
                Line::from(format!(
                    "Work Mode: {} | Browser Tab Muted: {}",
                    app.scrub_text(&app.settings_model.work_mode),
                    app.settings_model.browser_tab_muted
                )),
                Line::from("--- Pi Roam Parity (12 Settings) ---"),
                Line::from(format!(
                    "Start App: {} | Chat Mode: {} | Detail: {} | Zoom: {}%",
                    app.scrub_text(&app.settings_model.roam_start_app),
                    app.scrub_text(&app.settings_model.roam_chat_mode_default),
                    app.settings_model.roam_transcript_detail_level,
                    app.settings_model.roam_text_zoom_pct
                )),
                Line::from(format!(
                    "All Things: {} | Inherit: {} | Public Hosts: {} | A2A: {}",
                    app.settings_model.roam_show_all_things,
                    app.settings_model.roam_place_inherit_default,
                    app.settings_model.roam_public_hosts.len(),
                    app.settings_model.roam_a2a_enabled
                )),
                Line::from(format!(
                    "Canvas Follow: {} | Widgets Sandbox: {} | Backup: {} | Onboarded: {}",
                    app.settings_model.roam_canvas_follow_enabled,
                    app.settings_model.roam_widgets_sandbox_only,
                    app.scrub_text(&app.settings_model.roam_backup_target),
                    app.settings_model.roam_onboarding_completed
                )),
                crate::widgets::render_toggle_line(
                    &srx_kit::ToggleModel::checkbox(
                        1,
                        "A2A Roaming",
                        app.settings_model.roam_a2a_enabled,
                    ),
                    &widget_theme,
                ),
                crate::widgets::render_toggle_line(
                    &srx_kit::ToggleModel::checkbox(
                        2,
                        "Widgets Sandbox",
                        app.settings_model.roam_widgets_sandbox_only,
                    ),
                    &widget_theme,
                ),
                crate::widgets::render_numeric_stepper_line(
                    &srx_kit::NumericStepperModel::new(
                        1,
                        "Esc Timeout",
                        10,
                        2_000,
                        10,
                        i64::try_from(app.esc_timeout_ms).unwrap_or(2_000),
                    )
                    .with_unit("ms"),
                    &widget_theme,
                ),
                crate::widgets::render_range_slider_line(
                    &srx_kit::RangeSliderModel::single(
                        1,
                        "Text Zoom",
                        75,
                        175,
                        25,
                        i64::from(app.settings_model.roam_text_zoom_pct),
                    )
                    .with_unit("%"),
                    &widget_theme,
                ),
                crate::widgets::render_radio_group_lines(
                    &srx_kit::RadioGroupModel::new(
                        1,
                        "Prompt Mode",
                        vec![
                            srx_kit::RadioOption::new(1, "steer"),
                            srx_kit::RadioOption::new(2, "queue"),
                        ],
                        srx_kit::RadioOrientation::Horizontal,
                    )
                    .with_selected(usize::from(
                        app.settings_model.default_prompt_delivery != "steer",
                    )),
                    &widget_theme,
                )
                .into_iter()
                .next()
                .unwrap_or_else(|| Line::from("")),
                Line::from(
                    "Edit: /settings set <thread_provider|thread_env|prompt_delivery|auto_checkpoint|pr_base|port|port_offset|hooks_blocked|device_approval|byo_quota|work_mode|browser_tab_muted|roam_*> <val>",
                ),
            ]
            .into_iter()
            .chain(crate::widgets::render_color_swatch_picker_lines(
                &srx_kit::ColorSwatchPickerModel::new(
                    1,
                    "Palette Swatches",
                    vec![
                        srx_kit::ColorSwatch::new(1, "Rust", 0xFFD9_532F),
                        srx_kit::ColorSwatch::new(2, "Gold", 0xFFF2_B705),
                        srx_kit::ColorSwatch::new(3, "Cobalt", 0xFF2D_6CDF),
                        srx_kit::ColorSwatch::new(4, "Emerald", 0xFF21_9653),
                    ],
                    4,
                )
                .with_selected(0),
                &widget_theme,
            ))
            .chain(std::iter::once(Line::from(
                "--- Host Discovery (HostDetected) ---",
            )))
            .chain(
                app.format_host_discovery_summary_lines()
                    .into_iter()
                    .take(4)
                    .map(Line::from),
            )
            .collect::<Vec<_>>(),
        ),
        crate::app::TuiOverlay::Plugins => {
            let mut lines = vec![
                Line::from("Workspace root: .agents/{rules,skills,plugins,hooks}"),
                Line::from("Use `srx plugin list` or `srx plugin search <q>` for details."),
            ];
            let skel = srx_kit::SkeletonPlaceholderModel::new(
                1,
                "Plugin Catalog",
                srx_kit::SkeletonVariant::Lines,
                2,
            );
            lines.extend(crate::widgets::render_skeleton_placeholder_lines(
                &skel,
                &widget_theme,
            ));
            let roots = srx_kit::CollapsibleSectionModel::new(
                1,
                "Discovery Roots",
                vec![".agents/rules".to_owned(), ".agents/skills".to_owned()],
                true,
            );
            lines.extend(crate::widgets::render_collapsible_section_lines(
                &roots,
                4,
                &widget_theme,
            ));
            let scopes = srx_kit::TagInputModel::new(
                1,
                "Active Scopes",
                vec![
                    "rules".to_owned(),
                    "skills".to_owned(),
                    "plugins".to_owned(),
                    "hooks".to_owned(),
                ],
            );
            lines.push(crate::widgets::render_tag_input_line(
                &scopes,
                &widget_theme,
            ));
            let capabilities = srx_kit::TransferListModel::new(
                1,
                "Plugin Capabilities",
                vec![
                    srx_kit::TransferItem::new(1, "net"),
                    srx_kit::TransferItem::new(2, "mcp"),
                ],
                vec![
                    srx_kit::TransferItem::new(3, "rules"),
                    srx_kit::TransferItem::new(4, "skills"),
                ],
            );
            lines.extend(crate::widgets::render_transfer_list_lines(
                &capabilities,
                3,
                &widget_theme,
            ));
            let highlights = srx_kit::BentoGridModel::new(
                1,
                "Toolkit Highlights",
                vec![
                    srx_kit::BentoCard::new(
                        1,
                        6,
                        "Runtime",
                        "Zero Unsafe",
                        "Pure-Rust widgets",
                        srx_kit::GaugeTone::Ok,
                    ),
                    srx_kit::BentoCard::new(
                        2,
                        6,
                        "Parity",
                        "78/78 Catalog",
                        "Four surfaces",
                        srx_kit::GaugeTone::Accent,
                    ),
                ],
            );
            lines.extend(crate::widgets::render_bento_grid_lines(
                &highlights,
                2,
                &widget_theme,
            ));
            let cta = srx_kit::IslandCtaCardModel::new(
                1,
                "Prangri",
                "Prangri Native Path",
                "Explore shared widget contracts.",
                "Toolkit Docs",
                "https://docs.sharbh.dev/toolkit",
            )
            .with_badges(vec![srx_kit::CtaBadge::new(
                "Apache-2.0",
                srx_kit::GaugeTone::Ok,
            )]);
            lines.extend(crate::widgets::render_island_cta_card_lines(
                &cta,
                &widget_theme,
            ));
            ("Plugins & Customizations (Esc to close)", lines)
        }
        crate::app::TuiOverlay::BtwDrawer => {
            let safety_sealed = app.has_open_approval();
            let drawer_lines: Vec<String> = if app.btw_lines.is_empty() {
                vec!["No /btw side questions yet.".to_owned()]
            } else {
                app.btw_lines
                    .iter()
                    .rev()
                    .take(4)
                    .rev()
                    .map(|l| app.scrub_text(l))
                    .collect()
            };
            let drawer = srx_kit::DrawerSheetModel::new(
                1,
                srx_kit::DrawerEdge::Right,
                "Btw Drawer",
                drawer_lines,
                320,
                true,
            );
            let mut lines = crate::widgets::render_drawer_sheet_lines(
                &drawer,
                4,
                safety_sealed,
                &widget_theme,
            );
            if !app.btw_lines.is_empty() {
                let mut log_model = srx_kit::LogStreamViewerModel::new(1, "Side Questions");
                for (idx, l) in app.btw_lines.iter().rev().take(8).rev().enumerate() {
                    log_model.push_entry(srx_kit::LogEntry::new(
                        (idx + 1) as u64,
                        idx as u64,
                        srx_kit::LogLevel::Info,
                        "btw",
                        app.scrub_text(l),
                    ));
                }
                lines.extend(crate::widgets::render_log_stream_lines(
                    &log_model,
                    8,
                    &widget_theme,
                ));
            }
            ("Side Questions (/btw read-only, Esc to close)", lines)
        }
        crate::app::TuiOverlay::AuxPane => {
            let tab = crate::antigravity::TUI_AUX_TABS
                .get(app.aux_tab_index)
                .copied()
                .unwrap_or_else(|| {
                    crate::antigravity::TUI_AUX_TABS
                        .first()
                        .copied()
                        .unwrap_or("Subagents")
                });
            let safety_sealed = app.has_open_approval();
            let kpi = srx_kit::KpiStatCardModel::new(
                1,
                "Subagents",
                format!("{}/16", app.subagents.len()),
                srx_kit::ToastSeverity::Info,
            );
            let active_model = app.scrub_text(&app.active_model);
            let mut combo_opts = vec![
                srx_kit::ActionItemModel::new(1, active_model.clone(), ""),
                srx_kit::ActionItemModel::new(2, "claude-sonnet-4", ""),
                srx_kit::ActionItemModel::new(3, "claude-opus-4", ""),
            ];
            combo_opts.dedup_by(|a, b| a.label == b.label);
            let model_combo = srx_kit::ComboboxModel::new(1, "Model", "Select model", combo_opts)
                .with_selected(0);
            let tooltip = srx_kit::TooltipPopoverModel::new(
                1,
                "Aux Hint",
                "Press /aux to cycle tabs.",
                0,
                0,
                !safety_sealed,
            );
            let mut lines = vec![
                Line::from(format!("Active Tab: {tab} (/aux to cycle)")),
                crate::widgets::render_kpi_stat_card_line(&kpi, &widget_theme),
                Line::from(format!(
                    "Attachments: {} | Thinking: {}",
                    app.attachments.len(),
                    app.scrub_text(&app.thinking_level)
                )),
            ];
            lines.extend(crate::widgets::render_combobox_lines(
                &model_combo,
                4,
                safety_sealed,
                &widget_theme,
            ));
            lines.extend(crate::widgets::render_tooltip_popover_lines(
                &tooltip,
                safety_sealed,
                &widget_theme,
            ));
            let mut aux_term = srx_kit::TerminalPaneModel::new(1, "Aux Terminal");
            aux_term.push_line(srx_kit::TerminalLine::new(
                1,
                srx_kit::TerminalLineKind::Command,
                format!("aux --tab {tab} --model {active_model}"),
            ));
            lines.extend(crate::widgets::render_terminal_pane_lines(
                &aux_term,
                2,
                &widget_theme,
            ));
            let mut drop_zone = srx_kit::FileDropZoneModel::new(1, "Attachments");
            for (idx, name) in app.attachments.iter().enumerate() {
                let _ = drop_zone.try_add_file((idx + 1) as u64, &app.scrub_text(name), 0);
            }
            lines.extend(crate::widgets::render_file_drop_zone_lines(
                &drop_zone,
                &widget_theme,
            ));
            lines.push(Line::from(
                "Tabs: Subagents | BackgroundTasks | Artifacts | FilesChanged | Terminals",
            ));
            ("Auxiliary Pane (Esc to close)", lines)
        }
        crate::app::TuiOverlay::AskQuestion => {
            let mut lines = Vec::new();
            if let Some(ref q) = app.pending_question {
                lines.push(Line::from(app.scrub_text(&q.question)));
                let items: Vec<srx_kit::ActionItemModel> = q
                    .options
                    .iter()
                    .enumerate()
                    .map(|(i, opt)| {
                        srx_kit::ActionItemModel::new((i + 1) as u64, app.scrub_text(opt), "")
                    })
                    .collect();
                let mut select = srx_kit::SelectModel::new(1, "Choice", "Select option", items)
                    .with_selected(q.selected);
                let _ = select.open_popup(app.has_open_approval());
                lines.extend(crate::widgets::render_select_lines(&select, &widget_theme));
            } else {
                lines.push(Line::from("No pending question."));
            }
            ("Question (Esc to dismiss)", lines)
        }
        crate::app::TuiOverlay::IdeWorkbench(tab) => {
            let active_idx = match tab {
                crate::app::IdeOverlayTab::Tasks => 0,
                crate::app::IdeOverlayTab::Problems => 1,
                crate::app::IdeOverlayTab::Settings => 2,
                crate::app::IdeOverlayTab::Keybindings => 3,
                crate::app::IdeOverlayTab::Trust => 4,
                crate::app::IdeOverlayTab::ImportVsCode => 5,
            };
            let mut panel = srx_kit::TabPanelContainerModel::new(
                1,
                "IDE Workbench",
                vec![
                    srx_kit::TabPanelPage::new(
                        1,
                        "Tasks",
                        vec!["Declarative .srx/tasks.toml & .vscode/tasks.json (auto-run denied)."
                            .to_owned()],
                    ),
                    srx_kit::TabPanelPage::new(
                        2,
                        "Problems",
                        vec![
                            "LSP & deterministic problem matchers (rustc, gcc/clang, tsc/eslint)."
                                .to_owned(),
                        ],
                    ),
                    srx_kit::TabPanelPage::new(
                        3,
                        "Settings",
                        vec![
                            "UserGlobal/Workspace scoped settings (tighten-only security keys)."
                                .to_owned(),
                        ],
                    ),
                    srx_kit::TabPanelPage::new(
                        4,
                        "Keybindings",
                        vec![
                            "Searchable chords with conflict detection (Std/Vim/Helix)."
                                .to_owned(),
                        ],
                    ),
                    srx_kit::TabPanelPage::new(
                        5,
                        "Workspace Trust",
                        vec![
                            "Fail-closed Restricted Mode until explicit operator trust.".to_owned(),
                        ],
                    ),
                    srx_kit::TabPanelPage::new(
                        6,
                        "Import VS Code",
                        vec![
                            "Passive JSONC import via `srx ide import-vscode` (zero script execution)."
                                .to_owned(),
                        ],
                    ),
                ],
            );
            let _ = panel.set_active(active_idx);
            let mut lines =
                crate::widgets::render_tab_panel_container_lines(&panel, 2, &widget_theme);
            lines.extend([
                Line::from(format!(
                    "Zen Mode: {} (/zen to toggle)",
                    if app.zen_mode { "ON" } else { "OFF" }
                )),
                Line::from(
                    "Commands: /tasks | /problems | /settings | /keybindings | /trust | /import-vscode | /zen",
                ),
            ]);
            if tab == crate::app::IdeOverlayTab::Keybindings {
                let sheet = srx_kit::ShortcutHelpSheetModel::new(
                    1,
                    "Core Chords",
                    vec![
                        srx_kit::ShortcutEntry::new(1, "Nav", "Tab", "Cycle pane focus"),
                        srx_kit::ShortcutEntry::new(2, "Cmd", "Ctrl+P", "Command palette"),
                        srx_kit::ShortcutEntry::new(3, "Overlay", "Esc", "Close active overlay"),
                        srx_kit::ShortcutEntry::new(4, "Diff", "f", "Toggle boilerplate fold"),
                        srx_kit::ShortcutEntry::new(5, "IDE", "/zen", "Toggle Zen mode"),
                        srx_kit::ShortcutEntry::new(6, "Chat", "Alt+Enter", "Steer active turn"),
                        srx_kit::ShortcutEntry::new(7, "Chat", "PgUp/PgDn/Home/End", "Scroll chat; End jumps to latest"),
                    ],
                    true,
                );
                lines.extend(crate::widgets::render_shortcut_help_lines(
                    &sheet,
                    app.has_open_approval(),
                    7,
                    &widget_theme,
                ));
                let palette_hotkey = srx_kit::HotkeyRecorderModel::new(
                    1,
                    "Command Palette",
                    Some(srx_kit::KeyBinding::new(true, false, false, false, "P")),
                );
                lines.push(crate::widgets::render_hotkey_recorder_line(
                    &palette_hotkey,
                    &widget_theme,
                ));
            } else if tab == crate::app::IdeOverlayTab::Tasks {
                let menu = srx_kit::ContextMenuModel::new(
                    1,
                    "Task Actions",
                    vec![
                        srx_kit::MenuItem::action(1, "Run Task").with_shortcut("Enter"),
                        srx_kit::MenuItem::action(2, "Inspect Log").with_shortcut("l"),
                        srx_kit::MenuItem::separator(3),
                        srx_kit::MenuItem::action(4, "Cancel").with_shortcut("Esc"),
                    ],
                    0,
                    0,
                    true,
                );
                lines.extend(crate::widgets::render_context_menu_lines(
                    &menu,
                    app.has_open_approval(),
                    &widget_theme,
                ));
            }
            let cmd_bar = srx_kit::CommandBarModel::new(
                1,
                "Workbench Commands",
                vec![
                    srx_kit::CommandBarItem::button(1, "Tasks").with_shortcut("/tasks"),
                    srx_kit::CommandBarItem::separator(2),
                    srx_kit::CommandBarItem::toggle(3, "Zen", app.zen_mode).with_shortcut("/zen"),
                ],
            );
            lines.push(crate::widgets::render_command_bar_line(
                &cmd_bar,
                &widget_theme,
            ));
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
            let alert = srx_kit::AlertBannerModel::new(
                1,
                if app.eval_gate.can_promote() {
                    srx_kit::ToastSeverity::Pass
                } else {
                    srx_kit::ToastSeverity::Warn
                },
                verdict,
                app.eval_gate.summary_badge(),
            );
            if let Some(alert_line) =
                crate::widgets::render_alert_banner_line(&alert, &widget_theme)
            {
                lines.push(alert_line);
            }
            let inspector = srx_kit::PropertyInspectorModel::new(
                1,
                "Gate Summary",
                vec![
                    srx_kit::PropertyEntry::new(1, "Eval", "grammar", &app.eval_gate.grammar_id)
                        .with_read_only(true),
                    srx_kit::PropertyEntry::new(2, "Eval", "verdict", verdict).with_read_only(true),
                    srx_kit::PropertyEntry::new(
                        3,
                        "Eval",
                        "cases",
                        app.eval_gate.cases.len().to_string(),
                    )
                    .with_read_only(true),
                ],
            );
            lines.extend(crate::widgets::render_property_inspector_lines(
                &inspector,
                4,
                &widget_theme,
            ));
            let passed_count = app.eval_gate.cases.iter().filter(|c| c.passed).count();
            let total_count = app.eval_gate.cases.len();
            let failed_count = total_count.saturating_sub(passed_count);
            let rating = srx_kit::RatingControlModel::new(
                1,
                "Gate Quality",
                5,
                if total_count > 0 && passed_count == total_count {
                    5
                } else {
                    2
                },
            )
            .with_read_only(true);
            lines.push(crate::widgets::render_rating_control_line(
                &rating,
                &widget_theme,
            ));
            let chart = srx_kit::MetricBarChartModel::new(
                1,
                "Gate Metrics",
                vec![
                    srx_kit::ChartBar::new(1, "Pass", passed_count as u64, srx_kit::ToastSeverity::Pass),
                    srx_kit::ChartBar::new(2, "Fail", failed_count as u64, srx_kit::ToastSeverity::Fail),
                ],
            )
            .with_max_value(total_count.max(1) as u64);
            lines.extend(crate::widgets::render_metric_bar_chart_lines(
                &chart,
                &widget_theme,
            ));
            let pass_pct = (passed_count * 100)
                .checked_div(total_count)
                .unwrap_or(0) as u8;
            let matrix = srx_kit::ComparisonMatrixModel::new(
                1,
                "Gate Parity",
                "Baseline",
                "Native",
                vec![srx_kit::ComparisonRow::new(
                    1,
                    "Pass Rate",
                    format!("{passed_count}/{total_count}"),
                    pass_pct,
                    format!("{passed_count}/{total_count}"),
                    pass_pct,
                    "0%",
                    if failed_count == 0 {
                        srx_kit::GaugeTone::Ok
                    } else {
                        srx_kit::GaugeTone::Warn
                    },
                )],
            )
            .with_evidence("Gate evidence", "Verified inside eval overlay.");
            lines.extend(crate::widgets::render_comparison_matrix_lines(
                &matrix,
                2,
                &widget_theme,
            ));
            for case in &app.eval_gate.cases {
                let tag = if case.passed { "PASS" } else { "FAIL" };
                lines.push(Line::from(app.scrub_single_line(&format!(
                    "[{tag}] {} ({}) — {}",
                    case.id, case.schema_name, case.detail
                ))));
            }
            ("Structured Output & Eval Gate (Esc to close)", lines)
        }
        crate::app::TuiOverlay::Roam(tab) => {
            render_roam_overlay(app, tab)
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

fn render_roam_overlay(
    app: &TuiApp,
    tab: crate::app::RoamOverlayTab,
) -> (&'static str, Vec<Line<'static>>) {
    let pending_inbox = app.roam.workspace.pending_inbox_count();
    let tab_bar = crate::app::RoamOverlayTab::ALL
        .iter()
        .enumerate()
        .map(|(idx, &t)| {
            let mark = if t == tab { "*" } else { "" };
            if t == crate::app::RoamOverlayTab::Inbox && pending_inbox > 0 {
                format!("[{}:{mark}{}({pending_inbox})]", idx + 1, t.label())
            } else {
                format!("[{}:{mark}{}]", idx + 1, t.label())
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mode_label =
        crate::app::TuiRoamState::chat_mode_label(&app.settings_model.roam_chat_mode_default);
    let place_title = app.scrub_single_line(&app.roam.active_place_title());
    let mut lines = vec![
        Line::from(tab_bar),
        Line::from(format!(
            "Place: {place_title} ({}) · Mode: {mode_label} · View: {}",
            app.scrub_single_line(&app.roam.workspace.active_place_id),
            if app.roam.workspace.show_all_things {
                "All"
            } else {
                "Content"
            }
        )),
        Line::from(
            "Keys: Tab/←/→ Tab | ↑/↓ Select | 1-6 Jump | a All/Content | m Mode | r Sync | Esc Close",
        ),
        Line::from(""),
    ];
    match tab {
        crate::app::RoamOverlayTab::Places => {
            lines.push(Line::from(format!(
                "Places ({})",
                app.roam.workspace.places.len()
            )));
            for (idx, p) in app.roam.workspace.places.iter().take(12).enumerate() {
                let active = if p.place_id == app.roam.workspace.active_place_id {
                    "*"
                } else {
                    " "
                };
                let sel = if idx == app.roam.selected_place_idx {
                    ">"
                } else {
                    " "
                };
                let arch = if p.archived { " [archived]" } else { "" };
                let iso = if !p.inherit_things { " [isolated]" } else { "" };
                lines.push(Line::from(app.scrub_single_line(&format!(
                    "{sel}{active} {} ({}){arch}{iso}",
                    p.title, p.place_id
                ))));
            }
            lines.push(Line::from(""));
            let eff = app.roam.effective_things();
            lines.push(Line::from(format!(
                "Effective Things ({} · {}):",
                eff.len(),
                if app.roam.workspace.show_all_things {
                    "All"
                } else {
                    "Content"
                }
            )));
            if eff.is_empty() {
                lines.push(Line::from(
                    "  (no Things yet; press `a` for All config rows or /thing create ...)",
                ));
            } else {
                for rt in eff.iter().take(14) {
                    let from_tag = match rt.inherited_from.as_deref() {
                        Some(src) => format!(" [from {src}]"),
                        None => String::new(),
                    };
                    lines.push(Line::from(app.scrub_single_line(&format!(
                        "  {:?}: {}{from_tag}",
                        rt.thing.kind, rt.thing.title
                    ))));
                }
            }
            lines.push(Line::from(
                "Commands: /place create <title> | /thing create <place> <kind> <mode> <title>",
            ));
        }
        crate::app::RoamOverlayTab::Steps => {
            if let Some(ref info) = app.roam.workspace.steps_info {
                lines.push(Line::from(app.scrub_single_line(&format!(
                    "Session: {} ({} steps)",
                    info.session_id,
                    info.steps.len()
                ))));
                if info.steps.is_empty() {
                    lines.push(Line::from("  (no steps recorded yet)"));
                } else {
                    for s in info.steps.iter().take(16) {
                        lines.push(Line::from(app.scrub_single_line(&format!(
                            "  #{} [{}] {} ({}ms)",
                            s.step_index, s.status, s.label, s.duration_ms
                        ))));
                    }
                }
            } else {
                lines.push(Line::from(
                    "No session steps hydrated yet. Connect with --state-dir or run /steps.",
                ));
            }
        }
        crate::app::RoamOverlayTab::Info => {
            let subtabs = srx_kit::roam::RoamSessionInfoTab::ALL
                .iter()
                .map(|&t| {
                    if t == app.roam.workspace.active_info_tab {
                        format!("[*{}]", t.label())
                    } else {
                        format!("[{}]", t.label())
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(Line::from(format!("Info Tabs (↑/↓): {subtabs}")));
            if let Some(ref info) = app.roam.workspace.steps_info {
                let active_body = match app.roam.workspace.active_info_tab {
                    srx_kit::roam::RoamSessionInfoTab::Overview => &info.overview,
                    srx_kit::roam::RoamSessionInfoTab::Trace => &info.trace_summary,
                    srx_kit::roam::RoamSessionInfoTab::Prompt => &info.prompt_summary,
                    srx_kit::roam::RoamSessionInfoTab::Context => &info.context_summary,
                    srx_kit::roam::RoamSessionInfoTab::Data => &info.data_summary,
                    srx_kit::roam::RoamSessionInfoTab::Tasks => &info.tasks_summary,
                };
                lines.push(Line::from(app.scrub_single_line(&format!(
                    "{}: {}",
                    app.roam.workspace.active_info_tab.label(),
                    active_body
                ))));
                lines.push(Line::from(""));
                lines.push(Line::from(
                    app.scrub_single_line(&format!("Overview: {}", info.overview)),
                ));
                lines.push(Line::from(
                    app.scrub_single_line(&format!("Trace: {}", info.trace_summary)),
                ));
                lines.push(Line::from(
                    app.scrub_single_line(&format!("Prompt: {}", info.prompt_summary)),
                ));
                lines.push(Line::from(
                    app.scrub_single_line(&format!("Context: {}", info.context_summary)),
                ));
                lines.push(Line::from(
                    app.scrub_single_line(&format!("Data: {}", info.data_summary)),
                ));
                lines.push(Line::from(
                    app.scrub_single_line(&format!("Tasks: {}", info.tasks_summary)),
                ));
            } else {
                lines.push(Line::from(
                    "No session info hydrated yet. Connect with --state-dir or run /info.",
                ));
            }
        }
        crate::app::RoamOverlayTab::Inbox => {
            lines.push(Line::from(format!(
                "Unified Request Inbox (total={} pending={pending_inbox})",
                app.roam.workspace.inbox.len()
            )));
            if app.roam.workspace.inbox.is_empty() {
                lines.push(Line::from("  (inbox empty)"));
            } else {
                for (idx, item) in app.roam.workspace.inbox.iter().take(14).enumerate() {
                    let sel = if idx == app.roam.selected_inbox_idx {
                        ">"
                    } else {
                        " "
                    };
                    lines.push(Line::from(app.scrub_single_line(&format!(
                        "{sel} {} [{:?}] ({}) {}",
                        item.request_id, item.kind, item.status, item.title
                    ))));
                }
            }
            lines.push(Line::from(
                "Keys: y Approve | n Decline | /inbox approve <id> [role] [receipt]",
            ));
        }
        crate::app::RoamOverlayTab::Plugins => {
            lines.push(Line::from(format!(
                "Roam Plugins ({})",
                app.roam.plugins.len()
            )));
            if app.roam.plugins.is_empty() {
                lines.push(Line::from(
                    "  (no plugins hydrated; run /plugins list with --state-dir)",
                ));
            } else {
                for (idx, p) in app.roam.plugins.iter().take(16).enumerate() {
                    let sel = if idx == app.roam.selected_plugin_idx {
                        ">"
                    } else {
                        " "
                    };
                    let on = if p.enabled { "on" } else { "off" };
                    lines.push(Line::from(app.scrub_single_line(&format!(
                        "{sel} {} [{:?} · {:?} · {on}] {}",
                        p.name, p.source, p.verdict, p.title
                    ))));
                }
            }
            lines.push(Line::from(
                "Keys: Space/Enter Toggle | r Apply | /plugins on|off <name>",
            ));
        }
        crate::app::RoamOverlayTab::Docs => {
            if let Some(ref docs) = app.roam.docs {
                lines.push(Line::from(format!(
                    "Docs (entries={} headings={} body_bytes={})",
                    docs.docs.len(),
                    docs.headings.len(),
                    docs.body.len()
                )));
                if app.roam.active_doc_outline && !docs.headings.is_empty() {
                    for h in docs.headings.iter().take(14) {
                        lines.push(Line::from(app.scrub_single_line(h)));
                    }
                } else if !docs.body.is_empty() {
                    for ln in docs.body.lines().take(14) {
                        lines.push(Line::from(app.scrub_single_line(ln)));
                    }
                } else {
                    for (idx, d) in docs.docs.iter().take(14).enumerate() {
                        let sel = if idx == app.roam.selected_doc_idx {
                            ">"
                        } else {
                            " "
                        };
                        lines.push(Line::from(app.scrub_single_line(&format!(
                            "{sel} {} — {} ({})",
                            d.id, d.title, d.state
                        ))));
                    }
                }
            } else {
                lines.push(Line::from(
                    "  (no docs hydrated; run /docs with --state-dir)",
                ));
            }
            lines.push(Line::from(
                "Keys: Enter Open | o Outline | Backspace Index | /docs <id>",
            ));
        }
    }
    if let Some(ref notice) = app.roam.last_notice {
        lines.insert(
            3,
            Line::from(app.scrub_single_line(&format!("Status: {notice}"))),
        );
    }
    ("Pi Roam Workspace (Esc to close)", lines)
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

    let spec = app.active_palette();
    let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
        &spec,
        app.output_cap,
        app.morph_slider.active_profile,
    );
    let sheet = srx_kit::DialogSheetModel::new(
        1,
        "/report Summary",
        format!(
            "Kind: {:?} | Symptom: {symptom_label} | Surface: {:?}",
            modal.kind, modal.surface
        ),
        vec![srx_kit::ActionItemModel::new(1, "Esc=Close", "")],
        true,
    );
    let mut lines =
        crate::widgets::render_dialog_sheet_lines(&sheet, app.has_open_approval(), &widget_theme);
    lines.extend([
        Line::from(format!(
            "Kind: {:?} | Symptom: {symptom_label} | Surface: {:?}",
            modal.kind, modal.surface
        )),
        Line::from(format!("Title: {}", app.scrub_text(&modal.title))),
    ]);
    let body_area = srx_kit::TextAreaModel::new(1, "Report Body", "(empty)")
        .with_text(&app.scrub_text(&modal.body));
    lines.extend(crate::widgets::render_text_area_lines(
        &body_area,
        4,
        &widget_theme,
    ));
    let md_preview =
        srx_kit::MarkdownViewerModel::new(1, "Report Preview", &app.scrub_text(&modal.body));
    lines.extend(crate::widgets::render_markdown_viewer_lines(
        &md_preview,
        3,
        &widget_theme,
    ));
    lines.extend([
        Line::from(format!("body_sha256: {digest_line} ({confirm_label})")),
        Line::from(format!(
            "Redactions: paths={} secrets={} | Egress: {:?}",
            modal.path_redaction_count, modal.secret_redaction_count, modal.egress
        )),
    ]);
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
    let (title, entries): (&str, &[(&str, &str)]) = match app.leader_hud.group {
        LeaderGroup::Root => (
            "Leader (Ctrl+K)",
            &[
                ("h", "Help / Report"),
                ("u", "UI / Theme"),
                ("w", "Window / Mini"),
                ("a", "Agent / Sessions"),
                ("p", "Plan: DAG / Kanban"),
                ("Esc", "Cancel"),
            ],
        ),
        LeaderGroup::Help => ("Leader > Help", &[("r", "Open /report"), ("Esc", "Cancel")]),
        LeaderGroup::Ui => (
            "Leader > UI",
            &[
                ("t", "Cycle theme"),
                ("d", "Cycle density"),
                ("Esc", "Cancel"),
            ],
        ),
        LeaderGroup::Window => (
            "Leader > Window",
            &[
                ("m", "Toggle srx mini mode"),
                ("f", "Toggle 5-pane IDE split"),
                ("Esc", "Cancel"),
            ],
        ),
        LeaderGroup::Agent => (
            "Leader > Agent",
            &[("a", "Focus Sessions"), ("Esc", "Cancel")],
        ),
    };
    let items: Vec<srx_kit::ActionItemModel> = entries
        .iter()
        .enumerate()
        .map(|(idx, (key, label))| srx_kit::ActionItemModel::new(idx as u64 + 1, *key, *label))
        .collect();
    let model =
        srx_kit::ActionListModel::new(1, title, items, srx_kit::ActionListOrientation::Vertical);
    let theme = crate::widgets::TuiWidgetTheme::from_palette(
        &app.active_palette(),
        app.output_cap,
        app.morph_slider.active_profile,
    );
    let lines = crate::widgets::render_action_list_lines(&model, &theme);
    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_type(theme.border_type),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, popup);
}

fn render_context_overlay(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let popup = centered_rect(56, 40, area);
    frame.render_widget(Clear, popup);
    let total = app.context_overlay.total_tokens();
    let budget_tokens: u64 = 128_000;
    let util_bps =
        ((total.min(budget_tokens) * u64::from(srx_kit::MAX_PROGRESS_BPS)) / budget_tokens) as u16;
    let meter = srx_kit::ProgressMeterModel::new(1, "Context Budget", util_bps)
        .with_status_tag(format!("{total}/{budget_tokens} tok"));
    let theme = crate::widgets::TuiWidgetTheme::from_palette(
        &app.active_palette(),
        app.output_cap,
        app.morph_slider.active_profile,
    );
    let mut lines = vec![
        Line::from(format!("Total tokens: {total}")),
        crate::widgets::render_progress_meter_line(&meter, &theme),
    ];
    let pct = i64::try_from((total.min(budget_tokens) * 100) / budget_tokens).unwrap_or(100);
    let gauge = srx_kit::MeterGaugeModel::new(1, "Context Utilization", 0, 100, pct)
        .with_unit("%")
        .with_thresholds(60, 85, 0);
    lines.push(crate::widgets::render_meter_gauge_line(&gauge, &theme));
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
            .border_type(theme.border_type),
    );
    frame.render_widget(widget, popup);
}

/// Formats compact, terminal-safe summary lines for A2A tasks, AG-UI events, and LSP diagnostics.
#[must_use]
pub fn render_protocol_summary_lines(state: &srx_proto::ProtocolSurfaceState) -> Vec<String> {
    let mut lines = vec![format!(
        "Protocols: a2a={} ag_ui={} lsp_diags={}",
        state.a2a_tasks.len(),
        state.ag_ui_events.len(),
        state.lsp_diags.len()
    )];
    for task in state.a2a_tasks.iter().rev().take(3) {
        lines.push(format!(
            "  A2A [{} | UntrustedExternal] {}: {}",
            task.status.as_label(),
            crate::app::sanitize_terminal_text(&task.id),
            crate::app::sanitize_terminal_text(&task.summary)
        ));
    }
    for diag in state.lsp_diags.iter().rev().take(5) {
        lines.push(format!(
            "  LSP sev={} {}:{}:{} {}",
            diag.severity,
            crate::app::sanitize_terminal_text(&diag.uri),
            diag.line,
            diag.character,
            crate::app::sanitize_terminal_text(&diag.message)
        ));
    }
    lines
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
    let desired_w = (u32::from(area.width) * u32::from(percent_x)) / 100;
    let desired_h = (u32::from(area.height) * u32::from(percent_y)) / 100;
    let layout = srx_kit::ModalLayoutModel {
        desired_w: desired_w.max(1),
        desired_h: desired_h.max(1),
        margin_px: 0,
        dismissible_by_scrim: true,
    };
    crate::widgets::clamped_modal_rect(&layout, area)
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

/// Renders one headless standalone focus frame summary for `srx --app <mode> --smoke-render`.
pub fn smoke_render_app_summary(
    mode: crate::runtime::TuiAppMode,
    posture_badge: &str,
    attach_daemon: bool,
) -> Result<String, TuiError> {
    let backend = TestBackend::new(100, 30);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    let app = TuiApp::new().with_layout_mode(LayoutMode::Mini);
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    Ok(format!(
        "srx app: mode={} surface=tui posture=\"{posture_badge}\" attach_daemon={attach_daemon} egress=airgap",
        mode.as_str()
    ))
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
    let mut lines = vec![
        format!("Media: {} ({})", m.rel_path, m.format),
        format!(
            "  Size: {} B  Dims: {}  EXIF: {}  Mode: {}",
            m.byte_len, dims, m.exif_note, kitty
        ),
    ];
    if let Some(ref hex) = m.daemon_blake3 {
        let prefix = &hex[..hex.len().min(16)];
        lines.push(format!(
            "  Worker: {} B  BLAKE3: {}",
            m.daemon_png_bytes.unwrap_or(0),
            prefix
        ));
    }
    lines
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
    let spec = app.active_palette();
    let widget_theme = crate::widgets::TuiWidgetTheme::from_palette(
        &spec,
        app.output_cap,
        app.morph_slider.active_profile,
    );
    let effective_detail = if app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
        app.identity_detail.with_airgap_override()
    } else {
        app.identity_detail.clone()
    };
    let presence = if !effective_detail.status.active {
        srx_kit::PresenceStatus::Offline
    } else if effective_detail.status.is_airgap_paused() {
        srx_kit::PresenceStatus::Away
    } else {
        srx_kit::PresenceStatus::Online
    };
    let display_name = effective_detail
        .status
        .srx_id_short
        .as_deref()
        .unwrap_or("Local Identity");
    let badge_label = effective_detail
        .status
        .badge_label()
        .unwrap_or_else(|| "ID".to_owned());
    let avatar = srx_kit::AvatarBadgeModel::new(1, app.scrub_single_line(display_name), presence)
        .with_subtitle(app.scrub_single_line(&badge_label));
    let pin = srx_kit::PinCodeInputModel::new(1, "Pairing PIN", 6).with_masked(true);
    let identity_chip =
        srx_kit::CopyableCodeChipModel::new(1, "Identity ID", app.scrub_single_line(display_name))
            .with_masked(true);
    let mut lines = vec![
        crate::widgets::render_avatar_badge_line(&avatar, &widget_theme),
        crate::widgets::render_copyable_code_chip_line(&identity_chip, &widget_theme),
        crate::widgets::render_pin_code_input_line(&pin, &widget_theme),
    ];
    lines.extend(
        effective_detail
            .plain_lines()
            .into_iter()
            .map(|line| Line::from(app.scrub_single_line(&line))),
    );
    lines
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
            "UndoToast ({} ms): {} (run /ptc undo to restore)",
            action.ttl_ms,
            app.scrub_text(&action.label),
        )));
    }
    lines
}

pub(crate) fn format_tui_quota_header_badge(app: &TuiApp) -> Option<(String, bool)> {
    if !app.settings_model.show_byo_quota_telemetry {
        return None;
    }
    let q = app.quota_summary.as_ref()?;
    let now_ns = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    if let Some(pool) = app.pool_status.as_ref()
        && srx_proto::format_pool_exhaustion_summary(pool, Some(q), now_ns).is_some()
    {
        return Some(("[QUOTA:EXHAUSTED]".to_owned(), true));
    }
    let fp = q.active_account_fp.as_deref().filter(|s| !s.is_empty())?;
    let prov = q.active_provider.as_deref().unwrap_or("llm");
    let matching = srx_proto::select_active_quota_window(q).filter(|w| w.account_fp == fp);
    let label = matching.map_or(fp, |w| w.handle_label.as_str());
    let draining = matching.is_some_and(|w| w.draining) || q.draining_accounts > 0;
    if draining {
        return Some((format!("Quota: {prov}/{label} DRAINING"), true));
    }
    if matching.is_some_and(|w| srx_proto::is_quota_window_expired(w, now_ns)) {
        return Some((format!("Quota: {prov}/{label} reset"), false));
    }
    let pct = matching.and_then(|w| match (w.remaining_requests, w.limit_requests) {
        (Some(rem), Some(lim)) if lim > 0 => Some(rem.saturating_mul(100) / lim),
        _ => match (w.remaining_tokens, w.limit_tokens) {
            (Some(rem), Some(lim)) if lim > 0 => Some(rem.saturating_mul(100) / lim),
            _ => None,
        },
    });
    match pct {
        Some(p) => Some((format!("Quota: {prov}/{label} {p}%"), p <= 15)),
        None => Some((format!("Quota: {prov}/{label}"), false)),
    }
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
            if let Ok(mut s) = summary {
                s.daemon_png_bytes = Some(256);
                s.daemon_blake3 = Some("ab".repeat(32));
                app.media_preview = Some(s);
                let media_lines = render_media_preview_lines(&app);
                assert!(
                    media_lines
                        .iter()
                        .any(|l| l.contains("kitty-graphics: ready"))
                );
                assert!(
                    media_lines
                        .iter()
                        .any(|l| l.contains("Worker: 256 B") && l.contains("BLAKE3: abababab"))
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
        assert!(text.contains("run /ptc undo to restore"));
        assert!(!text.contains("press u"));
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

    #[test]
    fn tui_quota_header_badge_and_rotation_notice_respect_telemetry_toggle() {
        let mut app = TuiApp::new();
        app.settings_model.show_byo_quota_telemetry = true;

        let make_window =
            |fp: &str, handle: &str, kind: &str, rem: u64, lim: u64, draining: bool| {
                srx_proto::QuotaWindowStatusDto {
                    account_fp: fp.to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: handle.to_owned(),
                    window_kind: kind.to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining,
                    limit_requests: Some(lim),
                    remaining_requests: Some(rem),
                    limit_tokens: None,
                    remaining_tokens: None,
                    reset_at_ns: None,
                    staleness_ms: 5,
                    updated_ns: 1_000,
                }
            };
        let make_acct =
            |fp: &str, handle: &str, status: &str, draining: bool, reason: Option<&str>| {
                srx_proto::PoolAccountStatusDto {
                    account_fp: fp.to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: handle.to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: status.to_owned(),
                    draining,
                    reason_code: reason.map(str::to_owned),
                    consecutive_faults: 0,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: None,
                    updated_ns: 1_000,
                }
            };

        let q_ok = srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("aaaaaaaaaaaa".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![make_window(
                "aaaaaaaaaaaa",
                "work",
                "rolling_5h",
                80,
                100,
                false,
            )],
        };
        let p_ok = srx_proto::PoolStatusResp {
            quota_revision: 1,
            accounts: vec![
                make_acct("aaaaaaaaaaaa", "work", "active", false, None),
                make_acct("bbbbbbbbbbbb", "backup", "active", false, None),
            ],
            session_overrides: Vec::new(),
        };
        app.observe_quota_pool(q_ok, Some(p_ok));
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("Quota: openai/work 80%".to_owned(), false))
        );
        assert!(
            !app.chat_lines
                .iter()
                .any(|l| l.starts_with("[quota] rotated "))
        );

        let q_low = srx_proto::QuotaSummaryResp {
            quota_revision: 2,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("aaaaaaaaaaaa".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![make_window(
                "aaaaaaaaaaaa",
                "work",
                "rolling_5h",
                10,
                100,
                false,
            )],
        };
        app.observe_quota_pool(q_low, None);
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("Quota: openai/work 10%".to_owned(), true))
        );

        let q_rot = srx_proto::QuotaSummaryResp {
            quota_revision: 3,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("bbbbbbbbbbbb".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 1,
            windows: vec![make_window(
                "bbbbbbbbbbbb",
                "backup",
                "rolling_5h",
                90,
                100,
                false,
            )],
        };
        let p_rot = srx_proto::PoolStatusResp {
            quota_revision: 3,
            accounts: vec![
                make_acct(
                    "aaaaaaaaaaaa",
                    "work",
                    "cooldown",
                    true,
                    Some("429_rate_limit"),
                ),
                make_acct("bbbbbbbbbbbb", "backup", "active", false, None),
            ],
            session_overrides: Vec::new(),
        };
        app.observe_quota_pool(q_rot, Some(p_rot));
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("Quota: openai/backup DRAINING".to_owned(), true))
        );
        assert!(
            app.chat_lines.iter().any(|l| l
                == "[quota] rotated openai/aaaaaaaaaaaa -> openai/bbbbbbbbbbbb (429_rate_limit)")
        );

        let q_cross = srx_proto::QuotaSummaryResp {
            quota_revision: 4,
            active_provider: Some("anthropic".to_owned()),
            active_account_fp: Some("cccccccccccc".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: Vec::new(),
        };
        let p_cross = srx_proto::PoolStatusResp {
            quota_revision: 4,
            accounts: vec![
                make_acct("bbbbbbbbbbbb", "backup", "quarantined", false, None),
                srx_proto::PoolAccountStatusDto {
                    account_fp: "cccccccccccc".to_owned(),
                    provider: "anthropic".to_owned(),
                    handle_label: "claude".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "healthy".to_owned(),
                    draining: false,
                    reason_code: None,
                    consecutive_faults: 0,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: None,
                    updated_ns: 1_000,
                },
            ],
            session_overrides: Vec::new(),
        };
        app.observe_quota_pool(q_cross, Some(p_cross));
        assert!(app.chat_lines.iter().any(|l| {
            l == "[quota] rotated openai/bbbbbbbbbbbb -> anthropic/cccccccccccc (quarantined)"
        }));

        // Elapsed cooldown trigger classifies as pool_rotation instead of stale cooldown.
        let past_ns = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        )
        .unwrap_or(i64::MAX)
        .saturating_sub(60_000_000_000);
        let q_rec = srx_proto::QuotaSummaryResp {
            quota_revision: 5,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("dddddddddddd".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: Vec::new(),
        };
        let p_rec = srx_proto::PoolStatusResp {
            quota_revision: 5,
            accounts: vec![
                srx_proto::PoolAccountStatusDto {
                    account_fp: "cccccccccccc".to_owned(),
                    provider: "anthropic".to_owned(),
                    handle_label: "claude".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: None,
                    consecutive_faults: 0,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(past_ns),
                    updated_ns: past_ns,
                },
                make_acct("dddddddddddd", "backup", "healthy", false, None),
            ],
            session_overrides: Vec::new(),
        };
        app.observe_quota_pool(q_rec, Some(p_rec));
        assert!(app.chat_lines.iter().any(|l| {
            l == "[quota] rotated anthropic/cccccccccccc -> openai/dddddddddddd (pool_rotation)"
        }));

        let p_ex = srx_proto::PoolStatusResp {
            quota_revision: 4,
            accounts: vec![
                make_acct("aaaaaaaaaaaa", "work", "quarantined", false, None),
                make_acct("bbbbbbbbbbbb", "backup", "active", true, None),
            ],
            session_overrides: Vec::new(),
        };
        app.pool_status = Some(p_ex);
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("[QUOTA:EXHAUSTED]".to_owned(), true))
        );

        app.settings_model.show_byo_quota_telemetry = false;
        assert_eq!(format_tui_quota_header_badge(&app), None);
    }

    #[test]
    fn tui_quota_header_badge_detects_zero_remaining_window_exhaustion() {
        let mut app = TuiApp::new();
        app.settings_model.show_byo_quota_telemetry = true;

        let make_acct = |fp: &str, handle: &str| srx_proto::PoolAccountStatusDto {
            account_fp: fp.to_owned(),
            provider: "openai".to_owned(),
            handle_label: handle.to_owned(),
            auth_kind: "oauth".to_owned(),
            trust_ring: "org_zdr".to_owned(),
            status: "healthy".to_owned(),
            draining: false,
            reason_code: None,
            consecutive_faults: 0,
            weight: 100,
            token_epoch: 1,
            cooldown_until_ns: None,
            updated_ns: 1_000,
        };

        // Single healthy account with zero remaining tokens is exhausted.
        app.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("aaaaaaaaaaaa".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "aaaaaaaaaaaa".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                window_kind: "rolling_5h".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: false,
                limit_requests: None,
                remaining_requests: None,
                limit_tokens: Some(10_000),
                remaining_tokens: Some(0),
                reset_at_ns: None,
                staleness_ms: 5,
                updated_ns: 1_000,
            }],
        });
        app.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 1,
            accounts: vec![make_acct("aaaaaaaaaaaa", "work")],
            session_overrides: Vec::new(),
        });
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("[QUOTA:EXHAUSTED]".to_owned(), true))
        );

        // Single healthy account with zero remaining requests is exhausted.
        if let Some(q) = app.quota_summary.as_mut() {
            q.windows[0].limit_tokens = None;
            q.windows[0].remaining_tokens = None;
            q.windows[0].limit_requests = Some(50);
            q.windows[0].remaining_requests = Some(0);
        }
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("[QUOTA:EXHAUSTED]".to_owned(), true))
        );

        // Expired reset timestamp clears exhaustion and renders "reset" instead of a false 0% alert.
        if let Some(q) = app.quota_summary.as_mut() {
            q.windows[0].reset_at_ns = Some(1_000);
        }
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("Quota: openai/work reset".to_owned(), false))
        );
        if let Some(q) = app.quota_summary.as_mut() {
            q.windows[0].reset_at_ns = None;
        }

        // Adding a second healthy account with remaining capacity clears exhaustion.
        if let Some(q) = app.quota_summary.as_mut() {
            q.active_account_fp = Some("bbbbbbbbbbbb".to_owned());
            q.windows.push(srx_proto::QuotaWindowStatusDto {
                account_fp: "bbbbbbbbbbbb".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "backup".to_owned(),
                window_kind: "burst".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "local_ledger".to_owned(),
                draining: false,
                limit_requests: None,
                remaining_requests: None,
                limit_tokens: None,
                remaining_tokens: None,
                reset_at_ns: None,
                staleness_ms: 0,
                updated_ns: 9_999,
            });
            q.windows.push(srx_proto::QuotaWindowStatusDto {
                account_fp: "bbbbbbbbbbbb".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "backup".to_owned(),
                window_kind: "rolling_5h".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: false,
                limit_requests: Some(100),
                remaining_requests: Some(60),
                limit_tokens: None,
                remaining_tokens: None,
                reset_at_ns: None,
                staleness_ms: 5,
                updated_ns: 1_000,
            });
        }
        if let Some(p) = app.pool_status.as_mut() {
            p.accounts.push(make_acct("bbbbbbbbbbbb", "backup"));
        }
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("Quota: openai/backup 60%".to_owned(), false))
        );

        // Expired 0/100 window renders "reset" without a false 0% alert.
        if let Some(q) = app.quota_summary.as_mut() {
            q.active_account_fp = Some("bbbbbbbbbbbb".to_owned());
            if let Some(w) = q
                .windows
                .iter_mut()
                .find(|w| w.account_fp == "bbbbbbbbbbbb" && w.window_kind == "rolling_5h")
            {
                w.remaining_requests = Some(0);
                w.reset_at_ns = Some(1);
            }
        }
        assert_eq!(
            format_tui_quota_header_badge(&app),
            Some(("Quota: openai/backup reset".to_owned(), false))
        );
    }

    #[test]
    fn context_overlay_renders_progress_meter_widget_within_80x24() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.context_overlay.segments.push(crate::ContextSegment {
            kind: crate::ContextSegmentKind::SystemPrompt,
            label: "sys".to_owned(),
            tokens: 32_000,
            bytes: 128_000,
        });
        let backend = TestBackend::new(80, 24);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_context_overlay(f, f.area(), &app));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("Total tokens: 32000"));
        assert!(rendered.contains("Context Budget"));
        assert!(rendered.contains("["));
    }

    #[test]
    fn settings_overlay_displays_work_mode_and_browser_tab_muted() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.overlay = crate::app::TuiOverlay::Settings;
        app.settings_model.work_mode = "knowledge_work".to_owned();
        app.settings_model.browser_tab_muted = true;
        let backend = TestBackend::new(100, 30);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("Work Mode: knowledge_work"));
        assert!(rendered.contains("Browser Tab Muted: true"));
    }

    #[test]
    fn hint_bar_overflow_drops_low_priority_hints_on_narrow_width() {
        let app = TuiApp::new().with_layout_mode(LayoutMode::Full);

        let draw_width = |width: u16| -> String {
            let backend = TestBackend::new(width, 1);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(e) => panic!("test terminal failed: {e}"),
            };
            let _ = terminal.draw(|f| render_hint_bar(f, f.area(), &app));
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let wide = draw_width(80);
        assert!(wide.contains("[/] cmd  [Ctrl+P] palette  [Tab] pane  [?] help"));

        let narrow = draw_width(28);
        assert!(narrow.contains("[/] cmd"));
        assert!(narrow.contains("[Ctrl+P] palette"));
        assert!(!narrow.contains("[?] help"));
    }

    #[test]
    fn hint_bar_shows_quit_chord_without_dropping_core_hints() {
        let app = TuiApp::new().with_layout_mode(LayoutMode::Full);

        let draw_width = |width: u16| -> String {
            let backend = TestBackend::new(width, 1);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(e) => panic!("test terminal failed: {e}"),
            };
            let _ = terminal.draw(|f| render_hint_bar(f, f.area(), &app));
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        // Common widths show the quit chord next to the existing hints.
        for width in [80u16, 100] {
            let line = draw_width(width);
            assert!(
                line.contains("[Ctrl+Q] quit"),
                "quit chord missing at width {width}:\n{line}"
            );
            assert!(line.contains("[/] cmd"));
            assert!(line.contains("[Ctrl+P] palette"));
            assert!(line.contains("[Tab] pane"));
            assert!(line.contains("[?] help"));
            // The quit chord comes last and never precedes the higher-priority hints.
            let cmd_at = line.find("[/] cmd").unwrap_or(usize::MAX);
            let quit_at = line.find("[Ctrl+Q] quit").unwrap_or(0);
            assert!(cmd_at < quit_at);
        }

        // The quit chord has the lowest priority, so it never pushes out a core hint.
        let mid = draw_width(50);
        assert!(
            mid.contains("[?] help"),
            "quit chord must not push out the help hint:\n{mid}"
        );
        assert!(!mid.contains("[Ctrl+Q] quit"));

        // A narrow bar drops the quit chord whole, with no wrap and no cut fragment.
        let narrow = draw_width(28);
        assert!(narrow.contains("[/] cmd"));
        assert!(narrow.contains("[Ctrl+P] palette"));
        assert!(!narrow.contains("[Ctrl+Q] quit"));
        assert!(!narrow.contains("Ctrl+Q"));
        assert!(!narrow.contains("quit"));
    }

    #[test]
    fn welcome_line_surfaces_quit_chord_at_rest() {
        // Default new-user boot: Minimal layout under the Canvas posture, which hides
        // the hint bar and composer hint at rest. The welcome chat line is the one
        // surface a new user always sees, so it must name the quit chord.
        let mut app = TuiApp::new();
        app.output_cap = OutputCapability::TrueColor;
        for (w, h) in [(80u16, 24u16), (100, 30)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(e) => panic!("test terminal failed: {e}"),
            };
            let _ = terminal.draw(|f| render_app(f, &app));
            let screen: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("");
            assert!(
                screen.contains("Ctrl+Q to quit"),
                "quit chord missing from rest screen at {w}x{h}:\n{screen}"
            );
        }
    }

    #[test]
    fn leader_hud_renders_action_list_widget_within_80x24() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.leader_hud.active = true;
        app.leader_hud.group = LeaderGroup::Root;
        let backend = TestBackend::new(80, 24);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_leader_hud(f, f.area(), &app));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("Leader (Ctrl+K)"));
        assert!(rendered.contains("Plan: DAG / Kanban"));
        assert!(rendered.contains("[>] h"));
        assert!(rendered.contains("Help / Report"));
        assert!(rendered.contains("Esc"));
    }

    #[test]
    fn render_protocol_summary_sanitizes_and_counts() {
        let mut app = TuiApp::new();
        app.protocols.apply_a2a_task(srx_proto::A2aTaskSummary {
            id: "a2a-1".to_owned(),
            context_id: "ctx".to_owned(),
            status: srx_proto::A2aTaskStatus::Working,
            trust_rank: srx_proto::TrustRank::UntrustedExternal,
            summary: "running\u{202e}task".to_owned(),
        });
        app.protocols
            .apply_ag_ui_event(srx_proto::AgUiSurfaceEvent::RunStarted {
                thread_id: "t".to_owned(),
                run_id: "r".to_owned(),
            });
        app.protocols.apply_lsp_diag(srx_proto::LspDiagSummary {
            uri: "file:///lib.rs".to_owned(),
            line: 1,
            character: 0,
            severity: 2,
            code: Some("W01".to_owned()),
            message: "check\x1b[31m".to_owned(),
        });
        let lines = render_protocol_summary_lines(&app.protocols);
        let joined = lines.join("\n");
        assert!(joined.contains("Protocols: a2a=1 ag_ui=1 lsp_diags=1"));
        assert!(joined.contains("UntrustedExternal"));
        assert!(!joined.contains('\u{202e}'));
        assert!(!joined.contains('\x1b'));

        let mut poisoned = srx_proto::ProtocolSurfaceState::default();
        poisoned.a2a_tasks.push(srx_proto::A2aTaskSummary {
            id: "a2a-2".to_owned(),
            context_id: "ctx".to_owned(),
            status: srx_proto::A2aTaskStatus::Submitted,
            trust_rank: srx_proto::TrustRank::OperatorSigned,
            summary: "bad\u{202e}\x1bmsg".to_owned(),
        });
        app.apply_protocol_surface_snapshot(poisoned);
        let snap_lines = render_protocol_summary_lines(&app.protocols).join("\n");
        assert!(snap_lines.contains("UntrustedExternal"));
        assert!(!snap_lines.contains('\u{202e}'));
        assert!(!snap_lines.contains('\x1b'));
    }

    #[test]
    fn clamp_notice_renders_status_toast_widget_marker() {
        let app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        let backend = TestBackend::new(80, 1);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_clamp_notice(f, f.area(), &app, "clamped 80x24"));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("[WARN]"));
        assert!(rendered.contains("clamped 80x24"));
    }

    #[test]
    fn theme_picker_modal_renders_theme_picker_widget_header() {
        let app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        let picker =
            crate::opencode::PickerModal::open(crate::opencode::PickerKind::ThemePicker, &[]);
        let backend = TestBackend::new(80, 24);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_picker_modal(f, f.area(), &app, &picker));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("Theme:"));
        assert!(rendered.contains("[CVD:"));
        assert!(rendered.contains("Filter:"));
    }

    #[test]
    fn sessions_pane_renders_data_table_widget() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.threads.push(srx_proto::ThreadRecord {
            id: "t1".to_owned(),
            title: "Wire table".to_owned(),
            provider: "claude".to_owned(),
            model: "sonnet".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Worktree,
            worktree_id: None,
            session_id: None,
            status: srx_proto::ThreadStatus::Active,
            turn_count: 2,
            queued_count: 1,
            created_ns: 0,
            updated_ns: 0,
        });
        let backend = TestBackend::new(100, 20);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_sessions(f, f.area(), &app, Padding::ZERO));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("Thread | Provider | Model | Turns"));
        assert!(rendered.contains("thr:Wire table"));
        assert!(rendered.contains("t=2 q=1"));
    }

    #[test]
    fn editor_pane_renders_crumb_trail_widget() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.editor.rel_path = "crates/srx-tui/src/render.rs".to_owned();
        let backend = TestBackend::new(80, 16);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_editor(f, f.area(), &app, Padding::ZERO));
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("");
        assert!(rendered.contains("crates / srx-tui / src / render.rs"));
    }

    #[test]
    fn dag_diff_picker_settings_question_and_report_render_prangri_widgets() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.dag_lines = vec!["task-1 [active] wire widgets".to_owned()];

        let backend = TestBackend::new(96, 28);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let _ = terminal.draw(|f| render_dag(f, f.area(), &app, Padding::ZERO));
        let dag_text = buf_text(&terminal);
        assert!(
            dag_text.contains("*  task-1 [active] wire widgets"),
            "unexpected dag buffer: {dag_text}"
        );

        app.diff_review.show_boilerplate_hunks = false;
        app.diff_review.hunks = vec![
            "diff --git a/Cargo.lock b/Cargo.lock".to_owned(),
            "@@ -1 +1 @@".to_owned(),
            "-1".to_owned(),
            "+2".to_owned(),
            "diff --git a/src/auth.rs b/src/auth.rs".to_owned(),
            "@@ -1 +1 @@".to_owned(),
            "-x".to_owned(),
            "+y".to_owned(),
        ];
        let _ = terminal.draw(|f| render_diff(f, f.area(), &app, Padding::ZERO));
        let diff_text = buf_text(&terminal);
        assert!(diff_text.contains("[+] [AUTO-FOLD] Cargo.lock"));
        assert!(diff_text.contains("[-] [HIGH] src/auth.rs"));

        let picker =
            crate::opencode::PickerModal::open(crate::opencode::PickerKind::CommandPalette, &[]);
        let _ = terminal.draw(|f| render_picker_modal(f, f.area(), &app, &picker));
        assert!(buf_text(&terminal).contains("Filter:"));

        app.overlay = crate::app::TuiOverlay::Settings;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let settings_text = buf_text(&terminal);
        assert!(settings_text.contains("A2A Roaming"));
        assert!(settings_text.contains("Widgets Sandbox"));

        app.open_question("Pick mode", vec!["fast".to_owned(), "safe".to_owned()]);
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let q_text = buf_text(&terminal);
        assert!(q_text.contains("Choice: fast [^]"));
        assert!(q_text.contains("[*] fast"));

        let modal = ReportComposerModal::open(
            srx_proto::ReportKind::Bug,
            srx_kernel::PathRedactionContext::default(),
        );
        let _ = terminal.draw(|f| render_report_modal(f, f.area(), &app, &modal));
        assert!(buf_text(&terminal).contains("/report Summary"));
    }

    #[test]
    fn tui_views_wire_m3b_batch3_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.thread_provider_filter = "claude".to_owned();
        app.esc_timeout_ms = 250;
        app.btw_lines = vec!["side note".to_owned()];

        let backend = TestBackend::new(96, 30);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let _ = terminal.draw(|f| render_sessions(f, f.area(), &app, Padding::ZERO));
        assert!(buf_text(&terminal).contains("claude"));

        app.overlay = crate::app::TuiOverlay::Settings;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Esc Timeout: [-] 250 ms [+]"));

        app.overlay = crate::app::TuiOverlay::BtwDrawer;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("[INF] [btw] side note"));

        app.overlay = crate::app::TuiOverlay::IdeWorkbench(crate::app::IdeOverlayTab::Keybindings);
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Core Chords"));

        app.overlay = crate::app::TuiOverlay::IdeWorkbench(crate::app::IdeOverlayTab::Tasks);
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Task Actions"));
    }

    #[test]
    fn tui_views_wire_m3b_batch4_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.threads.push(srx_proto::ThreadRecord {
            id: "t1".to_owned(),
            title: "Batch4".to_owned(),
            provider: "claude".to_owned(),
            model: "sonnet".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Worktree,
            worktree_id: None,
            session_id: None,
            status: srx_proto::ThreadStatus::Active,
            turn_count: 1,
            queued_count: 0,
            created_ns: 0,
            updated_ns: 0,
        });

        let backend = TestBackend::new(96, 32);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let _ = terminal.draw(|f| render_sessions(f, f.area(), &app, Padding::ZERO));
        assert!(buf_text(&terminal).contains("Pages:"));

        app.overlay = crate::app::TuiOverlay::Settings;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let settings_text = buf_text(&terminal);
        assert!(settings_text.contains("Text Zoom:"));
        assert!(settings_text.contains("Prompt Mode:"));

        app.overlay = crate::app::TuiOverlay::EvalGate;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let gate_text = buf_text(&terminal);
        assert!(gate_text.contains("Gate Summary"));
        assert!(gate_text.contains("[Eval] verdict:"));
    }

    #[test]
    fn tui_views_wire_m3b_batch5_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.plan_view_mode = crate::PlanViewMode::DagTree;

        let backend = TestBackend::new(96, 32);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let _ = terminal.draw(|f| render_dag(f, f.area(), &app, Padding::ZERO));
        assert!(buf_text(&terminal).contains("[*DagTree*]"));

        app.overlay = crate::app::TuiOverlay::AuxPane;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let aux_text = buf_text(&terminal);
        assert!(aux_text.contains("Subagents:"));
        assert!(aux_text.contains("Model:"));
        assert!(aux_text.contains("Aux Hint"));

        let mut modal = ReportComposerModal::open(
            srx_proto::ReportKind::Bug,
            srx_kernel::PathRedactionContext::default(),
        );
        modal.body = "line one\nline two".to_owned();
        let _ = terminal.draw(|f| render_report_modal(f, f.area(), &app, &modal));
        let report_text = buf_text(&terminal);
        assert!(report_text.contains("Report Body"));
        assert!(report_text.contains("line one"));
    }

    #[test]
    fn tui_views_wire_m3b_batch6_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.plan_view_mode = crate::PlanViewMode::DagTree;
        app.dag_lines.clear();

        let backend = TestBackend::new(96, 32);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let _ = terminal.draw(|f| render_editor(f, f.area(), &app, Padding::ZERO));
        let editor_text = buf_text(&terminal);
        assert!(editor_text.contains("Editor Split:"));
        assert!(editor_text.contains("Find:"));

        let _ = terminal.draw(|f| render_dag(f, f.area(), &app, Padding::ZERO));
        let dag_text = buf_text(&terminal);
        assert!(dag_text.contains("Workflow:"));
        assert!(dag_text.contains("No Plan Nodes"));

        app.overlay = crate::app::TuiOverlay::IdeWorkbench(crate::app::IdeOverlayTab::Tasks);
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let ide_text = buf_text(&terminal);
        assert!(ide_text.contains("IDE Workbench:"));
        assert!(ide_text.contains("[*Tasks*]"));
    }

    fn editor_rows(app: &TuiApp, w: u16, h: u16) -> Vec<String> {
        let mut terminal = match Terminal::new(TestBackend::new(w, h)) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_editor(f, f.area(), app, Padding::ZERO));
        let buf = terminal.backend().buffer().clone();
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| buf.cell((x, y)).map_or(" ", |c| c.symbol()))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn tui_render_editor_respects_tab_size_and_ruler_badge() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.editor = crate::editor::TuiEditorState::open_text("tab.rs", "\tlet x = 1;\n");
        app.editor.indentation.tab_size = 2;
        app.editor.rulers = vec![100];

        let backend = TestBackend::new(80, 12);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };
        let _ = terminal.draw(|f| render_editor(f, f.area(), &app, Padding::ZERO));
        let rendered = buf_text(&terminal);
        assert!(rendered.contains("[R:100]"));
        assert!(rendered.contains("|   let x = 1;"));
        assert!(!rendered.contains("|     let x = 1;"));

        app.editor.rulers.clear();
        let _ = terminal.draw(|f| render_editor(f, f.area(), &app, Padding::ZERO));
        assert!(!buf_text(&terminal).contains("[R:"));
    }

    #[test]
    fn tui_render_editor_shows_the_empty_last_line_with_the_cursor() {
        let mut app = TuiApp::new();
        app.output_cap = OutputCapability::NoColor;
        app.active_pane = TuiPane::Editor;
        for ch in ['a', 'b'] {
            let _ = app.editor.insert_char(ch);
        }
        let _ = app.editor.insert_newline();
        let rows = editor_rows(&app, 60, 12);
        assert!(rows.iter().any(|r| r.contains("    1 | ab")), "{rows:?}");
        assert!(rows.iter().any(|r| r.contains("▸   2 |")), "{rows:?}");
    }

    #[test]
    fn tui_render_editor_keeps_the_cursor_line_in_view() {
        let text: Vec<String> = (1..=40).map(|n| format!("line{n}")).collect();
        for layout in [LayoutMode::Full, LayoutMode::Minimal] {
            let mut app = TuiApp::new().with_layout_mode(layout);
            app.output_cap = OutputCapability::NoColor;
            app.active_pane = TuiPane::Editor;
            app.editor = crate::editor::TuiEditorState::open_text("n.txt", &text.join("\n"));
            for line in [40, 25] {
                let _ = app.editor.goto_compound(&format!(":{line}:1"));
                let rows = editor_rows(&app, 60, 14);
                assert!(
                    rows.iter()
                        .any(|r| r.contains(&format!("▸  {line} | line{line} "))),
                    "{layout:?} line {line}: {rows:?}"
                );
            }
        }
    }

    #[test]
    fn tui_render_editor_highlights_carets_selections_find_and_status() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::TrueColor;
        app.active_pane = TuiPane::Editor;
        app.editor = crate::editor::TuiEditorState::open_text(
            "demo.rs",
            "\tlet needle = 1;\nlet needle = 2;\n",
        );
        app.editor.indentation.tab_size = 2;
        app.editor.find_query = "needle".to_owned();
        app.editor.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(1),
            head: srx_editor::CharOffset(4),
            preferred_col: None,
        }];

        let mut terminal = match Terminal::new(TestBackend::new(100, 12)) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_editor(f, f.area(), &app, Padding::ZERO));
        let buf = terminal.backend().buffer();
        let full_text: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(full_text.contains("Ln 1, Col 5"), "{full_text}");
        assert!(
            full_text.contains("Spaces:2") || full_text.contains("Tabs:2"),
            "{full_text}"
        );
        assert!(full_text.contains("LF"), "{full_text}");
        assert!(full_text.contains("Find (2)"), "{full_text}");
        assert!(
            buf.content()
                .iter()
                .any(|c| c.modifier.contains(Modifier::REVERSED)),
            "expected reversed caret cell"
        );
        let warn = app.active_palette().chrome().status_warn;
        assert!(
            buf.content()
                .iter()
                .any(|c| c.bg == Color::Rgb(warn.r, warn.g, warn.b)),
            "expected find-match background highlight"
        );
        let accent = app.active_palette().chrome().accent_primary;
        assert!(
            buf.content()
                .iter()
                .any(|c| c.bg == Color::Rgb(accent.r, accent.g, accent.b)),
            "expected selection background highlight"
        );
    }

    #[test]
    fn tui_views_wire_m3b_batch7_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.plan_view_mode = crate::PlanViewMode::Kanban;
        app.dag_lines = vec!["[WIP] wire batch7".to_owned(), "[TODO] verify".to_owned()];

        let backend = TestBackend::new(96, 36);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let _ = terminal.draw(|f| render_dag(f, f.area(), &app, Padding::ZERO));
        let kanban_text = buf_text(&terminal);
        assert!(kanban_text.contains("[TODO]"));
        assert!(kanban_text.contains("[WIP]"));

        app.overlay = crate::app::TuiOverlay::Settings;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Palette Swatches"));

        app.overlay = crate::app::TuiOverlay::BtwDrawer;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("[R] Btw Drawer"));

        app.overlay = crate::app::TuiOverlay::Agents;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Schedule Calendar:"));

        app.overlay = crate::app::TuiOverlay::AuxPane;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Aux Terminal"));
    }

    #[test]
    fn tui_views_wire_m3b_batch8_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;

        let backend = TestBackend::new(96, 36);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        app.overlay = crate::app::TuiOverlay::IdeWorkbench(crate::app::IdeOverlayTab::Keybindings);
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Command Palette:"));

        app.overlay = crate::app::TuiOverlay::Agents;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let agents_text = buf_text(&terminal);
        assert!(agents_text.contains("Schedule Time:"));
        assert!(agents_text.contains("Swarm Alerts"));

        app.overlay = crate::app::TuiOverlay::EvalGate;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let gate_text = buf_text(&terminal);
        assert!(gate_text.contains("Gate Quality:"));
        assert!(gate_text.contains("Gate Metrics:"));
    }

    #[test]
    fn tui_views_wire_m3b_batch9_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.attachments.push("report.md".to_owned());

        let backend = TestBackend::new(96, 36);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        app.overlay = crate::app::TuiOverlay::Plugins;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Plugin Catalog [loading]"));

        app.overlay = crate::app::TuiOverlay::AuxPane;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Attachments (1 files)"));

        app.overlay = crate::app::TuiOverlay::Identity;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let id_text = buf_text(&terminal);
        assert!(id_text.contains("Local Identity"));
        assert!(id_text.contains("Pairing PIN:"));

        let mut modal = crate::report::ReportComposerModal::open(
            srx_proto::ReportKind::Bug,
            srx_kernel::PathRedactionContext::default(),
        );
        modal.body = "# Heading\n- detail".to_owned();
        let _ = terminal.draw(|f| render_report_modal(f, f.area(), &app, &modal));
        assert!(buf_text(&terminal).contains("Report Preview"));
    }

    #[test]
    fn tui_views_wire_m3b_batch10_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;

        let backend = TestBackend::new(96, 36);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let _ = terminal.draw(|f| render_context_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Context Utilization:"));

        app.overlay = crate::app::TuiOverlay::Plugins;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let plugins_text = buf_text(&terminal);
        assert!(plugins_text.contains("[v] Discovery Roots"));
        assert!(plugins_text.contains("Active Scopes:"));

        app.overlay = crate::app::TuiOverlay::IdeWorkbench(crate::app::IdeOverlayTab::Tasks);
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Workbench Commands:"));

        app.overlay = crate::app::TuiOverlay::Agents;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Agent Timeline"));
    }

    #[test]
    fn tui_views_wire_m3b_batch11_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;
        app.identity_detail.status.active = true;
        app.identity_detail.status.srx_id_short = Some("SRX-SECRET-ID".to_owned());

        let backend = TestBackend::new(96, 40);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        let id_lines = render_identity_detail_lines(&app);
        let chip_line = id_lines[1].to_string();
        assert!(chip_line.contains("Identity ID: [********] [MASKED]"));
        assert!(!chip_line.contains("SRX-SECRET-ID"));

        app.overlay = crate::app::TuiOverlay::Plugins;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let plugins_text = buf_text(&terminal);
        assert!(plugins_text.contains("Plugin Capabilities"));

        app.overlay = crate::app::TuiOverlay::Agents;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let agents_text = buf_text(&terminal);
        assert!(agents_text.contains("Latency Budget:"));
        assert!(agents_text.contains("Prangri Docs"));
        assert!(agents_text.contains("Runtime Snapshot"));
    }

    #[test]
    fn tui_views_wire_m3b_batch12_presenters() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        app.output_cap = OutputCapability::NoColor;

        let backend = TestBackend::new(104, 48);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let buf_text = |t: &Terminal<TestBackend>| -> String {
            t.backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        app.overlay = crate::app::TuiOverlay::Agents;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let agents_text = buf_text(&terminal);
        assert!(agents_text.contains("Runtime Gauges"));
        assert!(agents_text.contains("Execution Pipeline"));

        app.overlay = crate::app::TuiOverlay::Plugins;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        let plugins_text = buf_text(&terminal);
        assert!(plugins_text.contains("Toolkit Highlights"));
        assert!(plugins_text.contains("Prangri Native Path"));

        app.overlay = crate::app::TuiOverlay::EvalGate;
        let _ = terminal.draw(|f| render_antigravity_overlay(f, f.area(), &app));
        assert!(buf_text(&terminal).contains("Gate Parity"));
    }
}

#[cfg(test)]
mod chat_indent_tests {
    use super::*;

    fn chat_row_with(app: &TuiApp, w: u16, h: u16, needle: &str) -> Option<String> {
        let backend = TestBackend::new(w, h);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => match e {},
        };
        let _ = terminal.draw(|f| render_app(f, app));
        let buf = terminal.backend().buffer().clone();
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| buf.cell((x, y)).map(|c| c.symbol()).unwrap_or(" "))
                    .collect::<String>()
            })
            .find(|r| r.contains(needle))
    }

    #[test]
    fn chat_shows_the_end_of_a_long_reply_that_wraps_at_words() {
        let words = "internationalization considerations notwithstanding straightforwardness ";
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Minimal);
        app.push_chat_line(&format!("{}FINALMARKER", words.repeat(40)));
        assert!(
            chat_row_with(&app, 80, 24, "FINALMARKER").is_some(),
            "the last word of the reply must be on the screen"
        );
    }

    #[test]
    fn chat_keeps_leading_indentation_of_code_lines() {
        let mut app = TuiApp::new().with_layout_mode(LayoutMode::Minimal);
        app.push_chat_line("        indented_marker()");
        let row = match chat_row_with(&app, 60, 16, "indented_marker()") {
            Some(r) => r,
            None => panic!("the chat line was not rendered"),
        };
        assert!(
            row.contains("        indented_marker"),
            "code indentation must survive in the chat transcript: {row:?}"
        );
    }

    #[test]
    fn hint_bar_shows_tab_mode_in_minimal_layout() {
        let app = TuiApp::new();
        assert_eq!(app.layout_mode, LayoutMode::Minimal);
        let backend = TestBackend::new(80, 1);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => panic!("test terminal failed: {e}"),
        };
        let _ = terminal.draw(|f| render_hint_bar(f, f.area(), &app));
        let line: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(
            line.contains("[Tab] mode"),
            "expected [Tab] mode in: {line}"
        );
    }

    #[test]
    fn render_chat_styles_user_tools_markdown_and_preserves_text() {
        let mut app = TuiApp::new();
        app.chat_lines = vec![
            "> fix bug".to_owned(),
            "[tool] bash cargo test".to_owned(),
            "[tool ok] bash ok".to_owned(),
            "[tool err] bash fail".to_owned(),
            "[tool denied] bash blocked".to_owned(),
            "# Heading".to_owned(),
            "```rust".to_owned(),
            "let x = 1;".to_owned(),
            "```".to_owned(),
            "- check `src/lib.rs`".to_owned(),
            "[mode] Build".to_owned(),
            "unmatched `tick".to_owned(),
        ];

        let spec = app.active_palette();
        let expected_code_style = fg_style(
            spec.ansi().role_hunk,
            spec.diff().hunk_fg,
            idx256_for_palette_role(&spec, spec.ansi().role_hunk),
            app.output_cap,
        );
        let lines = format_chat_lines(&app);
        assert_eq!(lines.len(), app.chat_lines.len());
        for (line, raw) in lines.iter().zip(app.chat_lines.iter()) {
            assert_eq!(&line.to_string(), raw);
        }

        // User prompt: both spans bold.
        assert_eq!(lines[0].spans.len(), 2);
        assert!(
            lines[0].spans[0]
                .style
                .add_modifier
                .contains(Modifier::BOLD)
        );
        assert!(
            lines[0].spans[1]
                .style
                .add_modifier
                .contains(Modifier::BOLD)
        );

        // Tool rows: styled bold badge span distinct from trailing text.
        for idx in [1usize, 2, 3, 4] {
            assert_eq!(lines[idx].spans.len(), 2);
            assert!(
                lines[idx].spans[0]
                    .style
                    .add_modifier
                    .contains(Modifier::BOLD)
            );
        }

        // Heading: single bold accent span.
        assert_eq!(lines[5].spans.len(), 1);
        assert!(
            lines[5].spans[0]
                .style
                .add_modifier
                .contains(Modifier::BOLD)
        );

        // Code block body: uses code_style.
        assert_eq!(lines[7].spans.len(), 1);
        assert_eq!(lines[7].spans[0].style, expected_code_style);

        // Bullet with inline backtick code span.
        assert_eq!(lines[9].spans.len(), 3);
        assert_eq!(lines[9].spans[0].content.as_ref(), "- ");
        assert_eq!(lines[9].spans[2].content.as_ref(), "`src/lib.rs`");
        assert_eq!(lines[9].spans[2].style, expected_code_style);

        // Generic bracket tag muted.
        assert_eq!(lines[10].spans.len(), 2);
        assert_eq!(lines[10].spans[0].content.as_ref(), "[mode]");

        // Unmatched backtick stays plain raw text.
        assert_eq!(lines[11].spans.len(), 2);
        assert_eq!(lines[11].spans[1].style, Style::default());
    }

    #[test]
    fn wave43_roam_overlay_renders_all_tabs_inheritance_and_scrubs_secrets() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let mut app = TuiApp::new();
        app.roam.workspace.places.push(srx_proto::RoamPlaceDto {
            place_id: "proj".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: srx_proto::RoamPlaceKind::Project,
            title: "Alpha".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        });
        app.roam.workspace.active_place_id = "proj".to_owned();
        app.roam.selected_place_idx = 1;
        app.roam.workspace.things.push(srx_proto::RoamThingDto {
            thing_id: "t1".to_owned(),
            place_id: "global".to_owned(),
            kind: srx_proto::RoamThingKind::Document,
            inherit_mode: srx_proto::RoamInheritMode::Inherit,
            title: "Global Guide\x1b[31m".to_owned(),
            payload_json: String::new(),
            updated_ns: 0,
        });
        app.roam.workspace.inbox.push(srx_proto::RoamInboxItemDto {
            request_id: "req-1".to_owned(),
            session_id: "s1".to_owned(),
            place_id: "proj".to_owned(),
            kind: srx_proto::RoamRequestKind::Question,
            title: "Approve token sk-1234567890abcdefghijklmnop?".to_owned(),
            detail_json: String::new(),
            status: "pending".to_owned(),
            created_ns: 0,
            resolved_ns: None,
        });
        app.roam.workspace.steps_info = Some(srx_proto::RoamStepsInfoResp {
            session_id: "s1".to_owned(),
            steps: vec![srx_proto::RoamStepDto {
                step_index: 1,
                kind: "prompt".to_owned(),
                label: "User turn".to_owned(),
                status: "done".to_owned(),
                duration_ms: 42,
            }],
            overview: "ov-ok".to_owned(),
            trace_summary: "tr-ok".to_owned(),
            prompt_summary: "pr-ok".to_owned(),
            context_summary: "ctx-ok".to_owned(),
            data_summary: "dt-ok".to_owned(),
            tasks_summary: "tk-ok".to_owned(),
        });
        app.roam.plugins.push(srx_proto::RoamPluginRowDto {
            name: "demo-plugin".to_owned(),
            title: "Demo Plugin".to_owned(),
            ..srx_proto::RoamPluginRowDto::default()
        });
        app.roam.docs = Some(srx_proto::RoamDocsResp {
            docs: vec![srx_proto::RoamDocSummaryDto {
                id: "roam.apps".to_owned(),
                title: "Roam Apps".to_owned(),
                description: "Apps doc".to_owned(),
                state: "ready".to_owned(),
            }],
            headings: Vec::new(),
            body: String::new(),
        });

        let render_screen = |a: &TuiApp| -> String {
            let backend = TestBackend::new(110, 34);
            let mut terminal = Terminal::new(backend).expect("terminal");
            terminal.draw(|f| render_app(f, a)).expect("draw");
            let buf = terminal.backend().buffer();
            let mut out = String::new();
            for y in 0..buf.area.height {
                for x in 0..buf.area.width {
                    out.push_str(buf[(x, y)].symbol());
                }
                out.push('\n');
            }
            out
        };

        // Places tab shows inherited `[from global]` tag, scrubs ANSI escape, and shows composer badge.
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Places);
        let places_text = render_screen(&app);
        assert!(places_text.contains("Alpha"));
        assert!(places_text.contains("[from global]"));
        assert!(places_text.contains("Global Guide"));
        assert!(!places_text.contains('\x1b'));
        assert!(places_text.contains("Inbox(1)"));

        // Steps, Info, Inbox (secret scrubbed), Plugins, Docs all render cleanly.
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Steps);
        assert!(render_screen(&app).contains("User turn"));
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Info);
        assert!(render_screen(&app).contains("ov-ok"));
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Inbox);
        let inbox_text = render_screen(&app);
        assert!(inbox_text.contains("req-1"));
        assert!(!inbox_text.contains("sk-1234567890abcdefghijklmnop"));
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Plugins);
        assert!(render_screen(&app).contains("demo-plugin"));
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Docs);
        assert!(render_screen(&app).contains("roam.apps"));
    }

    #[test]
    fn chat_splits_multiline_entry_into_rows() {
        // One stored entry holds a full streamed answer with embedded newlines. The
        // drawing must split it into one row per line (Refs #2162). CRLF and a lone CR
        // must not draw control characters.
        let mut app = TuiApp::new();
        let answer = concat!(
            "intro line\n",
            "\n",
            "```rust\n",
            "let x = 1;\n",
            "```\n",
            "- item one\n",
            "| col a | col b |\n",
            "with\r\n",
            "crlf\n",
            "lone\rcr",
        );
        app.chat_lines = vec![answer.to_owned()];

        let spec = app.active_palette();
        let expected_code_style = fg_style(
            spec.ansi().role_hunk,
            spec.diff().hunk_fg,
            idx256_for_palette_role(&spec, spec.ansi().role_hunk),
            app.output_cap,
        );

        let lines = format_chat_lines(&app);
        // One entry expands into ten drawn rows; the old code drew a single row.
        assert_eq!(lines.len(), 10, "multi-line entry must split per line");

        // Empty line inside the answer stays as a blank row.
        assert_eq!(lines[1].to_string(), "");

        // Code fence body uses the code style even though the fence opened on an
        // earlier line of the same entry.
        assert_eq!(lines[3].spans.len(), 1);
        assert_eq!(lines[3].spans[0].style, expected_code_style);
        assert_eq!(lines[3].to_string(), "let x = 1;");

        // List item keeps its bullet styling.
        assert_eq!(lines[5].spans[0].content.as_ref(), "- ");

        // Table row stays as plain text.
        assert_eq!(lines[6].to_string(), "| col a | col b |");

        // CRLF splits cleanly with no stray carriage return.
        assert_eq!(lines[7].to_string(), "with");
        assert_eq!(lines[8].to_string(), "crlf");

        // A lone CR is dropped, not drawn, so the row joins without a break.
        assert_eq!(lines[9].to_string(), "lonecr");

        for line in &lines {
            let rendered = line.to_string();
            assert!(
                !rendered.chars().any(|c| c == '\r' || c == '\u{1b}'),
                "control character leaked into drawn row: {rendered:?}"
            );
        }
    }

    #[test]
    fn chat_scrubs_escape_codes_from_model_text() {
        // Model text must not inject escape sequences into the drawn output.
        let mut app = TuiApp::new();
        app.chat_lines = vec!["before\u{1b}[31mRED\u{1b}[0mafter".to_owned()];
        let lines = format_chat_lines(&app);
        assert_eq!(lines.len(), 1);
        let rendered = lines[0].to_string();
        assert_eq!(rendered, "beforeREDafter");
        assert!(
            !rendered.contains('\u{1b}'),
            "escape code leaked: {rendered:?}"
        );
    }
}
