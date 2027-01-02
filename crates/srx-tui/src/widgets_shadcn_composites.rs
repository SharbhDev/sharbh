//! Ratatui presenters for the 19 Prangri `b1326e80` shadcn kit composite models.

use crate::widgets::{TuiWidgetTheme, sanitize_tui_text};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use srx_kit::{
    AlertDialogModel, AppSidebarModel, AttachmentCardModel, CarouselPagerModel, ChatBubbleModel,
    ChatMarkerModel, ChatMessageModel, CodeBlockPaneModel, ContentCardModel, DatePickerFieldModel,
    DropdownMenuModel, HoverCardModel, ListItemRowModel, MenuBarModel, MessageScrollerModel,
    NavigationMenuModel, OverlayPopoverModel, QuestionnaireFormModel, TracePanelModel,
};

const MAX_MENU_ITEMS: usize = 16;
const MAX_NAV_ITEMS: usize = 16;
const MAX_CHAT_ITEMS: usize = 16;

fn render_menu_lines(
    label: &str,
    items: &[String],
    selected: usize,
    open: bool,
    focused: bool,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let chevron = if open { "[^]" } else { "[v]" };
    let header_style = if focused {
        theme.accent.add_modifier(Modifier::BOLD)
    } else {
        theme.fg.add_modifier(Modifier::BOLD)
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{chevron} "), header_style),
        Span::styled(sanitize_tui_text(label), header_style),
    ])];
    if open {
        for (idx, item) in items.iter().take(MAX_MENU_ITEMS).enumerate() {
            let is_sel = idx == selected;
            let marker = if is_sel { "[>]" } else { "   " };
            let style = if is_sel { theme.accent } else { theme.fg };
            lines.push(Line::from(Span::styled(
                format!("  {marker} {}", sanitize_tui_text(item)),
                style,
            )));
        }
    }
    lines
}

/// Renders a [`ContentCardModel`] title and body.
#[must_use]
pub fn render_content_card_lines(
    model: &ContentCardModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![
        Line::from(Span::styled(
            sanitize_tui_text(model.title()),
            theme.fg.add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(sanitize_tui_text(model.body()), theme.muted)),
    ]
}

/// Renders an [`AlertDialogModel`], returning empty lines when closed or safety-sealed.
#[must_use]
pub fn render_alert_dialog_lines(
    model: &AlertDialogModel,
    safety_sealed: bool,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_visible(safety_sealed) {
        return Vec::new();
    }
    vec![
        Line::from(vec![
            Span::styled("[!] ", theme.warn.add_modifier(Modifier::BOLD)),
            Span::styled(
                sanitize_tui_text(model.title()),
                theme.fg.add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled(sanitize_tui_text(model.body()), theme.fg)),
    ]
}

/// Renders a [`DropdownMenuModel`] capped at [`MAX_MENU_ITEMS`].
#[must_use]
pub fn render_dropdown_menu_lines(
    model: &DropdownMenuModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    render_menu_lines(
        model.label(),
        model.items(),
        model.selected_index(),
        model.is_open(),
        model.is_focused(),
        theme,
    )
}

/// Renders a [`MenuBarModel`] capped at [`MAX_MENU_ITEMS`].
#[must_use]
pub fn render_menu_bar_lines(model: &MenuBarModel, theme: &TuiWidgetTheme) -> Vec<Line<'static>> {
    render_menu_lines(
        model.label(),
        model.items(),
        model.selected_index(),
        model.is_open(),
        model.is_focused(),
        theme,
    )
}

/// Renders a [`NavigationMenuModel`] capped at [`MAX_MENU_ITEMS`].
#[must_use]
pub fn render_navigation_menu_lines(
    model: &NavigationMenuModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    render_menu_lines(
        model.label(),
        model.items(),
        model.selected_index(),
        model.is_open(),
        model.is_focused(),
        theme,
    )
}

/// Renders a [`HoverCardModel`], returning empty lines when closed.
#[must_use]
pub fn render_hover_card_lines(
    model: &HoverCardModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_open() {
        return Vec::new();
    }
    vec![
        Line::from(Span::styled(
            sanitize_tui_text(model.title()),
            theme.accent.add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(sanitize_tui_text(model.body()), theme.fg)),
    ]
}

/// Renders an [`OverlayPopoverModel`], returning empty lines when closed or safety-sealed.
#[must_use]
pub fn render_overlay_popover_lines(
    model: &OverlayPopoverModel,
    safety_sealed: bool,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_visible(safety_sealed) {
        return Vec::new();
    }
    vec![
        Line::from(Span::styled(
            sanitize_tui_text(model.title()),
            theme.accent.add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(sanitize_tui_text(model.body()), theme.fg)),
    ]
}

/// Renders an [`AppSidebarModel`] reflecting collapse state and capped at [`MAX_NAV_ITEMS`].
#[must_use]
pub fn render_app_sidebar_lines(
    model: &AppSidebarModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if model.is_collapsed() {
        return vec![Line::from(Span::styled(
            format!("{} [collapsed]", sanitize_tui_text(model.label())),
            theme.muted,
        ))];
    }
    let mut lines = vec![Line::from(Span::styled(
        sanitize_tui_text(model.label()),
        theme.fg.add_modifier(Modifier::BOLD),
    ))];
    for (idx, item) in model.items().iter().take(MAX_NAV_ITEMS).enumerate() {
        let active = idx == model.active_index();
        let marker = if active { "[*]" } else { "[ ]" };
        let style = if active { theme.accent } else { theme.fg };
        lines.push(Line::from(Span::styled(
            format!("  {marker} {}", sanitize_tui_text(item)),
            style,
        )));
    }
    lines
}

/// Renders a [`CarouselPagerModel`] with position indicator and current slide.
#[must_use]
pub fn render_carousel_pager_lines(
    model: &CarouselPagerModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if model.slides().is_empty() {
        return vec![Line::from(vec![
            Span::styled(
                format!("{} ", sanitize_tui_text(model.label())),
                theme.fg.add_modifier(Modifier::BOLD),
            ),
            Span::styled("(no slides)", theme.muted),
        ])];
    }
    let total = model.slides().len().min(MAX_NAV_ITEMS);
    let idx = model.index().min(total.saturating_sub(1));
    let slide = sanitize_tui_text(model.current_slide().unwrap_or(""));
    vec![
        Line::from(Span::styled(
            format!("{} ({}/{total})", sanitize_tui_text(model.label()), idx + 1),
            theme.fg.add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(format!("  {slide}"), theme.accent)),
    ]
}

/// Renders a [`DatePickerFieldModel`] in ISO-8601 format with open/closed tag.
#[must_use]
pub fn render_date_picker_field_lines(
    model: &DatePickerFieldModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let d = model.date();
    let state = if model.is_open() { "open" } else { "closed" };
    let style = if model.is_focused() {
        theme.accent
    } else {
        theme.fg
    };
    vec![Line::from(Span::styled(
        format!(
            "{} {:04}-{:02}-{:02} [{state}]",
            sanitize_tui_text(model.label()),
            d.year,
            d.month,
            d.day
        ),
        style,
    ))]
}

/// Renders a [`ListItemRowModel`] title and detail line.
#[must_use]
pub fn render_list_item_row_lines(
    model: &ListItemRowModel,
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
            format!("{marker}{}", sanitize_tui_text(model.title())),
            style.add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" — {}", sanitize_tui_text(model.detail())),
            theme.muted,
        ),
    ])]
}

/// Renders a [`ChatMessageModel`].
#[must_use]
pub fn render_chat_message_lines(
    model: &ChatMessageModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![Line::from(Span::styled(
        sanitize_tui_text(model.text()),
        theme.fg,
    ))]
}

/// Renders a [`ChatBubbleModel`].
#[must_use]
pub fn render_chat_bubble_lines(
    model: &ChatBubbleModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![Line::from(Span::styled(
        format!("> {}", sanitize_tui_text(model.text())),
        theme.fg,
    ))]
}

/// Renders an [`AttachmentCardModel`].
#[must_use]
pub fn render_attachment_card_lines(
    model: &AttachmentCardModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![Line::from(vec![
        Span::styled("[FILE] ", theme.accent.add_modifier(Modifier::BOLD)),
        Span::styled(sanitize_tui_text(model.text()), theme.fg),
    ])]
}

/// Renders a [`ChatMarkerModel`].
#[must_use]
pub fn render_chat_marker_lines(
    model: &ChatMarkerModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![Line::from(Span::styled(
        format!("* {}", sanitize_tui_text(model.text())),
        theme.muted,
    ))]
}

/// Renders a [`CodeBlockPaneModel`].
#[must_use]
pub fn render_code_block_pane_lines(
    model: &CodeBlockPaneModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![Line::from(Span::styled(
        sanitize_tui_text(model.text()),
        theme.accent,
    ))]
}

/// Renders a [`TracePanelModel`].
#[must_use]
pub fn render_trace_panel_lines(
    model: &TracePanelModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    vec![Line::from(vec![
        Span::styled("[TRACE] ", theme.accent.add_modifier(Modifier::BOLD)),
        Span::styled(sanitize_tui_text(model.text()), theme.fg),
    ])]
}

/// Renders a [`MessageScrollerModel`] window clamped to `MAX_CHAT_ITEMS`.
#[must_use]
pub fn render_message_scroller_lines(
    model: &MessageScrollerModel,
    max_visible: usize,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(
        sanitize_tui_text(model.label()),
        theme.fg.add_modifier(Modifier::BOLD),
    ))];
    if model.messages().is_empty() {
        lines.push(Line::from(Span::styled("  (no messages)", theme.muted)));
        return lines;
    }
    let limit = max_visible.min(MAX_CHAT_ITEMS);
    let start = model.offset().min(model.messages().len().saturating_sub(1));
    for msg in model.messages().iter().skip(start).take(limit) {
        lines.push(Line::from(Span::styled(
            format!("  {}", sanitize_tui_text(msg)),
            theme.fg,
        )));
    }
    lines
}

/// Renders a [`QuestionnaireFormModel`] with progress and active question.
#[must_use]
pub fn render_questionnaire_form_lines(
    model: &QuestionnaireFormModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if model.questions().is_empty() {
        return vec![Line::from(vec![
            Span::styled(
                format!("{} ", sanitize_tui_text(model.title())),
                theme.fg.add_modifier(Modifier::BOLD),
            ),
            Span::styled("(no questions)", theme.muted),
        ])];
    }
    let total = model.questions().len().min(MAX_CHAT_ITEMS);
    let idx = model.index().min(total.saturating_sub(1));
    let q = sanitize_tui_text(model.current_question().unwrap_or(""));
    vec![
        Line::from(Span::styled(
            format!("{} ({}/{total})", sanitize_tui_text(model.title()), idx + 1),
            theme.fg.add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(format!("  {q}"), theme.fg)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Style;
    use ratatui::widgets::BorderType;
    use srx_kit::CalendarDate;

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
    fn widgets_shadcn_composites_enforce_sealing_empty_states_and_sanitization() {
        let theme = test_theme();
        let dirty = "\x1b[31mOk\x1b[0m\x1b]0;t\x07\u{202E}X\x1b";
        let many: Vec<String> = (0..32).map(|i| format!("{dirty}-{i}")).collect();

        let alert = AlertDialogModel::new(1, dirty, dirty, true);
        assert!(render_alert_dialog_lines(&alert, true, &theme).is_empty());
        assert_eq!(render_alert_dialog_lines(&alert, false, &theme).len(), 2);

        let pop = OverlayPopoverModel::new(2, dirty, dirty, true);
        assert!(render_overlay_popover_lines(&pop, true, &theme).is_empty());
        assert_eq!(render_overlay_popover_lines(&pop, false, &theme).len(), 2);

        assert!(
            render_hover_card_lines(&HoverCardModel::new(3, dirty, dirty, false), &theme)
                .is_empty()
        );

        let mut sidebar = AppSidebarModel::new(4, dirty, many.clone());
        assert_eq!(
            render_app_sidebar_lines(&sidebar, &theme).len(),
            MAX_NAV_ITEMS + 1
        );
        sidebar.set_collapsed(true);
        assert!(flatten(&render_app_sidebar_lines(&sidebar, &theme)).contains("[collapsed]"));

        assert!(
            flatten(&render_carousel_pager_lines(
                &CarouselPagerModel::new(5, dirty, Vec::new()),
                &theme,
            ))
            .contains("(no slides)")
        );
        assert!(
            flatten(&render_message_scroller_lines(
                &MessageScrollerModel::new(6, dirty, Vec::new()),
                8,
                &theme,
            ))
            .contains("(no messages)")
        );
        assert!(
            flatten(&render_questionnaire_form_lines(
                &QuestionnaireFormModel::new(7, dirty, Vec::new()),
                &theme,
            ))
            .contains("(no questions)")
        );

        let rendered = [
            render_content_card_lines(&ContentCardModel::new(8, dirty, dirty), &theme),
            render_dropdown_menu_lines(
                &DropdownMenuModel::new(9, dirty, many.clone(), true),
                &theme,
            ),
            render_menu_bar_lines(&MenuBarModel::new(10, dirty, many.clone(), true), &theme),
            render_navigation_menu_lines(
                &NavigationMenuModel::new(11, dirty, many.clone(), true),
                &theme,
            ),
            render_hover_card_lines(&HoverCardModel::new(12, dirty, dirty, true), &theme),
            render_carousel_pager_lines(&CarouselPagerModel::new(13, dirty, many.clone()), &theme),
            render_date_picker_field_lines(
                &DatePickerFieldModel::new(14, dirty, CalendarDate::new(2027, 1, 2)),
                &theme,
            ),
            render_list_item_row_lines(&ListItemRowModel::new(15, dirty, dirty), &theme),
            render_chat_message_lines(&ChatMessageModel::new(16, dirty), &theme),
            render_chat_bubble_lines(&ChatBubbleModel::new(17, dirty), &theme),
            render_attachment_card_lines(&AttachmentCardModel::new(18, dirty), &theme),
            render_chat_marker_lines(&ChatMarkerModel::new(19, dirty), &theme),
            render_code_block_pane_lines(&CodeBlockPaneModel::new(20, dirty), &theme),
            render_trace_panel_lines(&TracePanelModel::new(21, dirty), &theme),
            render_message_scroller_lines(
                &MessageScrollerModel::new(22, dirty, many.clone()),
                usize::MAX,
                &theme,
            ),
            render_questionnaire_form_lines(&QuestionnaireFormModel::new(23, dirty, many), &theme),
        ];

        for lines in &rendered {
            let text = flatten(lines);
            assert!(!text.contains('\x1b'), "leaked ESC: {text:?}");
            assert!(!text.contains('\u{202E}'), "leaked BiDi RLO: {text:?}");
        }
        assert_eq!(rendered[1].len(), MAX_MENU_ITEMS + 1);
        assert_eq!(rendered[14].len(), MAX_CHAT_ITEMS + 1);
    }
}
