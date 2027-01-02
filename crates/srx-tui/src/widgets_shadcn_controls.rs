//! Ratatui presenters for the 11 Prangri `b1326e80` shadcn kit control models.

use crate::widgets::{TuiWidgetTheme, sanitize_tui_text};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use srx_kit::{
    AspectRatioBoxModel, BadgeTone, DirectionScopeModel, FieldLabelModel, FormFieldModel,
    InputGroupModel, KbdChordModel, NativeSelectModel, SeparatorRuleModel, SpinnerIndicatorModel,
    StatusBadgeModel, TypeBlockModel, TypeRole,
};

const MAX_NATIVE_OPTIONS: usize = 32;

const fn badge_style(tone: BadgeTone, theme: &TuiWidgetTheme) -> Style {
    match tone {
        BadgeTone::Neutral => theme.muted,
        BadgeTone::Info => theme.accent,
        BadgeTone::Pass => theme.pass,
        BadgeTone::Warn => theme.warn,
        BadgeTone::Fail => theme.fail,
    }
}

/// Renders a [`StatusBadgeModel`] with its non-color tone marker.
#[must_use]
pub fn render_status_badge_lines(
    model: &StatusBadgeModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![Line::from(vec![
        Span::styled(
            format!("{} ", model.tone().marker()),
            badge_style(model.tone(), theme).add_modifier(Modifier::BOLD),
        ),
        Span::styled(sanitize_tui_text(model.label()), theme.fg),
    ])]
}

/// Renders a [`FieldLabelModel`] with an optional required marker.
#[must_use]
pub fn render_field_label_lines(
    model: &FieldLabelModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let mut spans = vec![Span::styled(
        sanitize_tui_text(model.text()),
        theme.fg.add_modifier(Modifier::BOLD),
    )];
    if model.is_required() {
        spans.push(Span::styled(" *", theme.accent));
    }
    vec![Line::from(spans)]
}

/// Renders a host-driven [`SpinnerIndicatorModel`] (`0 Hz` idle).
#[must_use]
pub fn render_spinner_indicator_lines(
    model: &SpinnerIndicatorModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_active() {
        return vec![Line::from(Span::styled("[IDLE]", theme.muted))];
    }
    vec![Line::from(vec![
        Span::styled(
            format!("{} ", SpinnerIndicatorModel::marker(model.phase())),
            theme.accent,
        ),
        Span::styled(sanitize_tui_text(model.label()), theme.fg),
    ])]
}

/// Renders a [`KbdChordModel`] as a bold bracketed chord span.
#[must_use]
pub fn render_kbd_chord_lines(model: &KbdChordModel, theme: &TuiWidgetTheme) -> Vec<Line<'static>> {
    vec![Line::from(Span::styled(
        format!("[{}]", sanitize_tui_text(model.chord())),
        theme.accent.add_modifier(Modifier::BOLD),
    ))]
}

/// Renders a [`SeparatorRuleModel`] divider line.
#[must_use]
pub fn render_separator_rule_lines(
    model: &SeparatorRuleModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let label = sanitize_tui_text(model.label());
    let mut spans = vec![Span::styled(model.marker().to_owned(), theme.muted)];
    if !label.is_empty() {
        spans.push(Span::styled(format!(" {label}"), theme.muted));
    }
    vec![Line::from(spans)]
}

/// Renders an [`AspectRatioBoxModel`] computed for `width`.
#[must_use]
pub fn render_aspect_ratio_box_lines(
    model: &AspectRatioBoxModel,
    width: u32,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let h_px = model.height_for_width(width);
    vec![Line::from(vec![
        Span::styled(
            format!(
                "{}:{} ({width}x{h_px}) ",
                model.width_ratio(),
                model.height_ratio()
            ),
            theme.muted,
        ),
        Span::styled(sanitize_tui_text(model.label()), theme.fg),
    ])]
}

/// Renders a [`TypeBlockModel`] styled by [`TypeRole`].
#[must_use]
pub fn render_type_block_lines(
    model: &TypeBlockModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let (prefix, style) = match model.role() {
        TypeRole::Heading => ("# ", theme.fg.add_modifier(Modifier::BOLD)),
        TypeRole::Muted => ("~ ", theme.muted),
        TypeRole::Code => ("`", theme.accent),
        TypeRole::Body => ("", theme.fg),
    };
    vec![Line::from(Span::styled(
        format!("{prefix}{}", sanitize_tui_text(model.text())),
        style,
    ))]
}

/// Renders a [`DirectionScopeModel`] with direction tag and focus marker.
#[must_use]
pub fn render_direction_scope_lines(
    model: &DirectionScopeModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let marker = if model.is_focused() { "[>] " } else { "" };
    let style = if model.is_focused() {
        theme.accent
    } else {
        theme.fg
    };
    vec![Line::from(vec![
        Span::styled(
            format!("{marker}[{}] ", model.direction().tag()),
            style.add_modifier(Modifier::BOLD),
        ),
        Span::styled(sanitize_tui_text(model.label()), style),
    ])]
}

/// Renders a [`FormFieldModel`] with disabled/focus markers and optional error line.
#[must_use]
pub fn render_form_field_lines(
    model: &FormFieldModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let (marker, style) = if model.is_disabled() {
        ("[-]", theme.muted)
    } else if model.is_focused() {
        ("[>]", theme.accent)
    } else {
        ("[ ]", theme.fg)
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{marker} "), style),
        Span::styled(
            format!("{}: ", sanitize_tui_text(model.label())),
            style.add_modifier(Modifier::BOLD),
        ),
        Span::styled(sanitize_tui_text(model.value()), style),
    ])];
    if let Some(err) = model.error() {
        lines.push(Line::from(Span::styled(
            format!("  [{}] {}", "error", sanitize_tui_text(err)),
            theme.fail,
        )));
    }
    lines
}

/// Renders an [`InputGroupModel`] with prefix, value, and suffix spans.
#[must_use]
pub fn render_input_group_lines(
    model: &InputGroupModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let value_style = if model.is_focused() {
        theme.accent
    } else {
        theme.fg
    };
    vec![Line::from(vec![
        Span::styled(sanitize_tui_text(model.prefix()), theme.muted),
        Span::styled(sanitize_tui_text(model.value()), value_style),
        Span::styled(sanitize_tui_text(model.suffix()), theme.muted),
    ])]
}

/// Renders a [`NativeSelectModel`] capped at [`MAX_NATIVE_OPTIONS`].
#[must_use]
pub fn render_native_select_lines(
    model: &NativeSelectModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(
        sanitize_tui_text(model.label()),
        theme.fg.add_modifier(Modifier::BOLD),
    ))];
    for (idx, opt) in model.options().iter().take(MAX_NATIVE_OPTIONS).enumerate() {
        let selected = idx == model.selected_index();
        let marker = if selected { "[*]" } else { "[ ]" };
        let style = if selected { theme.accent } else { theme.fg };
        lines.push(Line::from(Span::styled(
            format!("  {marker} {}", sanitize_tui_text(opt)),
            style,
        )));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::widgets::BorderType;
    use srx_kit::TextDirection;

    fn test_theme() -> TuiWidgetTheme {
        TuiWidgetTheme {
            fg: Style::default(),
            muted: Style::default(),
            accent: Style::default(),
            pass: Style::default(),
            warn: Style::default(),
            fail: Style::default(),
            border_type: BorderType::Plain,
        }
    }

    fn flatten(lines: &[Line<'_>]) -> String {
        let mut out = String::new();
        for line in lines {
            for span in &line.spans {
                out.push_str(&span.content);
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn widgets_shadcn_controls_render_states_and_strip_hostile_escapes() {
        let theme = test_theme();
        let dirty = "\x1b[31mOk\x1b[0m\x1b]0;t\x07\u{202E}X\x1b";

        assert!(
            flatten(&render_status_badge_lines(
                &StatusBadgeModel::new(1, dirty, BadgeTone::Pass),
                &theme,
            ))
            .contains("[v]")
        );
        assert!(
            flatten(&render_field_label_lines(
                &FieldLabelModel::new(2, dirty).with_required(true),
                &theme,
            ))
            .contains(" *")
        );

        let mut spinner = SpinnerIndicatorModel::new(3, dirty);
        assert!(flatten(&render_spinner_indicator_lines(&spinner, &theme)).contains("[|]"));
        spinner.set_active(false);
        assert_eq!(
            flatten(&render_spinner_indicator_lines(&spinner, &theme)).trim(),
            "[IDLE]"
        );

        let opts: Vec<String> = (0..40).map(|i| format!("{dirty}-{i}")).collect();
        let mut dir = DirectionScopeModel::new(8, dirty, TextDirection::Rtl);
        dir.set_focused(true);
        let mut field = FormFieldModel::new(9, dirty, dirty).with_error(dirty);
        field.set_focused(true);

        let all = [
            render_kbd_chord_lines(&KbdChordModel::new(4, dirty), &theme),
            render_separator_rule_lines(&SeparatorRuleModel::new(5, dirty, true), &theme),
            render_aspect_ratio_box_lines(&AspectRatioBoxModel::new(6, dirty, 16, 9), 160, &theme),
            render_type_block_lines(&TypeBlockModel::new(7, dirty, TypeRole::Heading), &theme),
            render_direction_scope_lines(&dir, &theme),
            render_form_field_lines(&field, &theme),
            render_form_field_lines(
                &FormFieldModel::new(10, dirty, dirty).with_disabled(true),
                &theme,
            ),
            render_input_group_lines(&InputGroupModel::new(11, dirty, dirty, dirty), &theme),
            render_native_select_lines(&NativeSelectModel::new(12, dirty, opts), &theme),
        ];

        for lines in &all {
            let text = flatten(lines);
            assert!(!text.contains('\x1b'), "leaked ESC: {text:?}");
            assert!(!text.contains('\u{202E}'), "leaked BiDi RLO: {text:?}");
        }
        assert!(flatten(&all[2]).contains("16:9 (160x90)"));
        assert!(flatten(&all[4]).contains("[>] [RTL]"));
        assert!(flatten(&all[5]).contains("[error]"));
        assert!(flatten(&all[6]).contains("[-]"));
        assert_eq!(all[8].len(), MAX_NATIVE_OPTIONS + 1);
    }
}
