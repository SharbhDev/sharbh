//! Ratatui presenters backed by shared `srx-kit` Prangri widget models.

pub use crate::widgets_batch3::*;
pub use crate::widgets_batch4::*;
pub use crate::widgets_batch5::*;
pub use crate::widgets_batch6::*;
pub use crate::widgets_batch7::*;
pub use crate::widgets_batch8::*;
pub use crate::widgets_batch9::*;
pub use crate::widgets_batch10::*;
pub use crate::widgets_batch11::*;
pub use crate::widgets_batch12::*;
pub use crate::widgets_shadcn_composites::*;
pub use crate::widgets_shadcn_controls::*;

use crate::render::tui_border_type_for_morph;
use crate::theme::{fg_style, idx256_for_palette_role};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::BorderType;
use srx_icons::community::ThemePalette;
use srx_icons::theme::OutputCapability;
use srx_kit::{
    AccordionGroupModel, ActionListModel, CrumbTrailModel, DataTableModel, DialogSheetModel,
    MAX_VISUAL_INDENT, ModalLayoutModel, OverflowBarItem, ProgressMeterModel, SelectModel,
    StatusToastBarModel, TextFieldModel, TextFieldValidation, ThemePickerModel, ToastSeverity,
    ToggleModel, TreeViewModel, pack_overflow_bar,
};
use srx_proto::FidelityProfile;

const MAX_OVERFLOW_ITEMS: usize = 64;
const MAX_OVERFLOW_GAP: usize = 16;
const MAX_ACTION_ITEMS: usize = 128;
const MAX_TOASTS: usize = 16;
const MAX_STATUS_SEGMENTS: usize = 32;
const MAX_TREE_ROWS: usize = 256;
const MAX_TABLE_COLUMNS: usize = 32;
const MAX_TABLE_ROWS: usize = 256;
const MAX_ACCORDION_SECTIONS: usize = 64;

pub(crate) use srx_kit::sanitize_presenter_text as sanitize_tui_text;

/// Resolved Ratatui styles for `srx-kit` widget presenters.
#[derive(Clone, Copy, Debug)]
pub struct TuiWidgetTheme {
    pub fg: Style,
    pub muted: Style,
    pub accent: Style,
    pub pass: Style,
    pub warn: Style,
    pub fail: Style,
    pub border_type: BorderType,
}

impl TuiWidgetTheme {
    /// Builds a [`TuiWidgetTheme`] from the active palette and terminal capability.
    #[must_use]
    pub fn from_palette(
        spec: &ThemePalette,
        cap: OutputCapability,
        profile: FidelityProfile,
    ) -> Self {
        let chrome = spec.chrome();
        let ansi = spec.ansi();
        let fg = Style::default();
        let muted = fg_style(
            ansi.role_muted,
            chrome.fg_muted,
            idx256_for_palette_role(spec, ansi.role_muted),
            cap,
        );
        let accent = fg_style(
            ansi.role_accent,
            chrome.accent_primary,
            idx256_for_palette_role(spec, ansi.role_accent),
            cap,
        );
        let pass = fg_style(
            ansi.role_pass,
            chrome.status_pass,
            idx256_for_palette_role(spec, ansi.role_pass),
            cap,
        );
        let warn = fg_style(
            ansi.role_warn,
            chrome.status_warn,
            idx256_for_palette_role(spec, ansi.role_warn),
            cap,
        );
        let fail = fg_style(
            ansi.role_fail,
            chrome.status_fail,
            idx256_for_palette_role(spec, ansi.role_fail),
            cap,
        );
        let border_type =
            tui_border_type_for_morph(profile, false, cap == OutputCapability::NoColor);
        Self {
            fg,
            muted,
            accent,
            pass,
            warn,
            fail,
            border_type,
        }
    }

    fn severity_style(&self, severity: ToastSeverity) -> Style {
        match severity {
            ToastSeverity::Pass => self.pass,
            ToastSeverity::Warn => self.warn,
            ToastSeverity::Fail => self.fail,
            ToastSeverity::Info => self.accent,
        }
    }
}

/// Clamps a [`ModalLayoutModel`] inside `area`, returning a valid non-overflowing [`Rect`].
#[must_use]
pub fn clamped_modal_rect(layout: &ModalLayoutModel, area: Rect) -> Rect {
    let clamped = layout.clamp_to_viewport(u32::from(area.width), u32::from(area.height));
    let x = area.x.saturating_add(clamped.x as u16);
    let y = area.y.saturating_add(clamped.y as u16);
    let width = (clamped.width as u16).min(area.width);
    let height = (clamped.height as u16).min(area.height);
    Rect {
        x,
        y,
        width,
        height,
    }
}

/// Packs prioritized items inside `budget_cols` via `srx_kit::pack_overflow_bar`.
#[must_use]
pub fn render_overflow_bar_line(
    budget_cols: u32,
    gap_cols: u32,
    entries: &[(OverflowBarItem, String, Style)],
) -> Line<'static> {
    let bounded = &entries[..entries.len().min(MAX_OVERFLOW_ITEMS)];
    let capped_gap = gap_cols.min(MAX_OVERFLOW_GAP as u32);
    let specs: Vec<OverflowBarItem> = bounded.iter().map(|(item, _, _)| *item).collect();
    let packed = pack_overflow_bar(budget_cols, capped_gap, &specs);
    let gap = " ".repeat(capped_gap as usize);
    let mut spans: Vec<Span<'static>> = Vec::new();
    for (pos, idx) in packed.visible_indices.into_iter().enumerate() {
        if let Some((_, text, style)) = bounded.get(idx) {
            if pos > 0 && !gap.is_empty() {
                spans.push(Span::raw(gap.clone()));
            }
            spans.push(Span::styled(sanitize_tui_text(text), *style));
        }
    }
    Line::from(spans)
}

/// Renders a [`ToggleModel`] with non-color ASCII marker.
#[must_use]
pub fn render_toggle_line(model: &ToggleModel, theme: &TuiWidgetTheme) -> Line<'static> {
    let style = if model.is_disabled() {
        theme.muted
    } else if model.is_invalid() {
        theme.fail
    } else if model.is_checked() {
        theme.accent
    } else {
        theme.fg
    };
    let mut spans = vec![
        Span::styled(format!("{} ", sanitize_tui_text(model.marker())), style),
        Span::styled(sanitize_tui_text(model.label()), style),
    ];
    if let Some(detail) = model.detail()
        && !detail.is_empty()
    {
        spans.push(Span::styled(
            format!(" ({})", sanitize_tui_text(detail)),
            theme.muted,
        ));
    }
    Line::from(spans)
}

/// Renders a [`SelectModel`] trigger and optional bounded popup list.
#[must_use]
pub fn render_select_lines(model: &SelectModel, theme: &TuiWidgetTheme) -> Vec<Line<'static>> {
    let chevron = if model.is_open() { "[^]" } else { "[v]" };
    let base_style = if model.is_disabled() {
        theme.muted
    } else if model.is_focused() {
        theme.accent.add_modifier(Modifier::BOLD)
    } else {
        theme.fg
    };
    let mut lines = vec![Line::from(vec![Span::styled(
        format!(
            "{}: {} {chevron}",
            sanitize_tui_text(model.label()),
            sanitize_tui_text(model.display_label()),
        ),
        base_style,
    )])];
    if model.is_open() && !model.is_disabled() {
        for (idx, item) in model.options().iter().take(8).enumerate() {
            let is_sel = model.selected_index() == Some(idx);
            let is_focus = model.focused_index() == Some(idx);
            let marker = if item.disabled {
                "[-]"
            } else if is_sel {
                "[*]"
            } else if is_focus {
                "[>]"
            } else {
                "[ ]"
            };
            let item_style = if item.disabled {
                theme.muted
            } else if is_sel || is_focus {
                theme.accent
            } else {
                theme.fg
            };
            lines.push(Line::from(Span::styled(
                format!("  {marker} {}", sanitize_tui_text(&item.label)),
                item_style,
            )));
        }
    }
    lines
}

/// Renders an [`ActionListModel`] honoring filtering and disabled items.
#[must_use]
pub fn render_action_list_lines(
    model: &ActionListModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for idx in model.filtered_indices().into_iter().take(MAX_ACTION_ITEMS) {
        let Some(item) = model.items().get(idx) else {
            continue;
        };
        let is_selected = model.selection().contains(idx);
        let is_focused = model.focused_index() == Some(idx);
        let marker = if item.disabled {
            "[-]"
        } else if is_selected {
            "[*]"
        } else if is_focused {
            "[>]"
        } else {
            "[ ]"
        };
        let style = if item.disabled {
            theme.muted
        } else if is_selected || is_focused {
            theme.accent
        } else {
            theme.fg
        };
        let mut spans = vec![Span::styled(
            format!("{marker} {}", sanitize_tui_text(&item.label)),
            style,
        )];
        if !item.detail.is_empty() {
            spans.push(Span::styled(
                format!("  {}", sanitize_tui_text(&item.detail)),
                theme.muted,
            ));
        }
        lines.push(Line::from(spans));
    }
    lines
}

/// Renders a tickless [`StatusToastBarModel`], suppressing toasts while `safety_sealed` is true.
#[must_use]
pub fn render_status_toast_lines(
    model: &StatusToastBarModel,
    now_ms: u64,
    safety_sealed: bool,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if !safety_sealed {
        for toast in model
            .toasts()
            .iter()
            .rev()
            .filter(|t| !t.is_expired_at(now_ms))
            .take(MAX_TOASTS)
        {
            lines.push(Line::from(Span::styled(
                format!(
                    "{} {}",
                    sanitize_tui_text(toast.severity.marker()),
                    sanitize_tui_text(&toast.message),
                ),
                theme.severity_style(toast.severity),
            )));
        }
    }
    let mut spans = Vec::new();
    for (idx, seg) in model
        .segments()
        .iter()
        .take(MAX_STATUS_SEGMENTS)
        .enumerate()
    {
        if idx > 0 {
            spans.push(Span::styled(" | ", theme.muted));
        }
        spans.push(Span::styled(
            format!(
                "{} {}",
                sanitize_tui_text(seg.severity.marker()),
                sanitize_tui_text(&seg.label),
            ),
            theme.severity_style(seg.severity),
        ));
    }
    lines.push(Line::from(spans));
    lines
}

/// Renders a presets-only [`ThemePickerModel`] line with CVD status tag.
#[must_use]
pub fn render_theme_picker_line(model: &ThemePickerModel, theme: &TuiWidgetTheme) -> Line<'static> {
    let cvd_tag = if model.cvd_safe() {
        "[CVD:ON]"
    } else {
        "[CVD:OFF]"
    };
    let cvd_style = if model.cvd_safe() {
        theme.accent
    } else {
        theme.muted
    };
    Line::from(vec![
        Span::styled(
            format!(
                "{}: {} ",
                sanitize_tui_text(model.label()),
                sanitize_tui_text(model.selected_theme().slug()),
            ),
            if model.is_focused() {
                theme.accent.add_modifier(Modifier::BOLD)
            } else {
                theme.fg
            },
        ),
        Span::styled(cvd_tag, cvd_style),
    ])
}

/// Renders a filtered [`TreeViewModel`] with indent clamped at [`MAX_VISUAL_INDENT`].
#[must_use]
pub fn render_tree_view_lines(model: &TreeViewModel, theme: &TuiWidgetTheme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for idx in model
        .filtered_visible_indices()
        .into_iter()
        .take(MAX_TREE_ROWS)
    {
        let Some(node) = model.nodes().get(idx) else {
            continue;
        };
        let is_active = model.active_node() == Some(idx);
        let indent = "  ".repeat(usize::from(node.visual_indent().min(MAX_VISUAL_INDENT)));
        let marker = if node.is_branch {
            if node.expanded { "[-]" } else { "[+]" }
        } else {
            " * "
        };
        let style = if node.disabled {
            theme.muted
        } else if is_active {
            theme.accent
        } else {
            theme.fg
        };
        lines.push(Line::from(Span::styled(
            format!("{indent}{marker} {}", sanitize_tui_text(&node.label)),
            style,
        )));
    }
    lines
}

/// Renders a tickless [`ProgressMeterModel`] with its ASCII bar.
#[must_use]
pub fn render_progress_meter_line(
    model: &ProgressMeterModel,
    theme: &TuiWidgetTheme,
) -> Line<'static> {
    let fill_style = if model.value_bps() >= srx_kit::MAX_PROGRESS_BPS {
        theme.pass
    } else {
        theme.accent
    };
    Line::from(vec![
        Span::styled(format!("{}: ", sanitize_tui_text(model.label())), theme.fg),
        Span::styled(sanitize_tui_text(&model.format_ascii_bar()), fill_style),
    ])
}

/// Renders a folded [`CrumbTrailModel`] line capped to `max_chars`.
#[must_use]
pub fn render_crumb_trail_line(
    model: &CrumbTrailModel,
    max_chars: usize,
    theme: &TuiWidgetTheme,
) -> Line<'static> {
    Line::from(Span::styled(
        sanitize_tui_text(&model.format_folded(max_chars)),
        if model.is_focused() {
            theme.accent
        } else {
            theme.fg
        },
    ))
}

/// Renders a bounded [`DataTableModel`] with ASCII sort markers.
#[must_use]
pub fn render_data_table_lines(
    model: &DataTableModel,
    max_rows: usize,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let (sort_col, sort_order) = model.sort_state();
    let header_cells: Vec<String> = model
        .columns()
        .iter()
        .take(MAX_TABLE_COLUMNS)
        .enumerate()
        .map(|(idx, col)| {
            let marker = if sort_col == Some(idx) {
                sort_order.marker()
            } else {
                ""
            };
            format!(
                "{}{}",
                sanitize_tui_text(&col.title),
                sanitize_tui_text(marker),
            )
        })
        .collect();
    let mut lines = vec![Line::from(Span::styled(
        header_cells.join(" | "),
        theme.accent.add_modifier(Modifier::BOLD),
    ))];
    for (disp, &raw_idx) in model
        .display_order()
        .iter()
        .take(max_rows.min(MAX_TABLE_ROWS))
        .enumerate()
    {
        let Some(row) = model.rows().get(raw_idx) else {
            continue;
        };
        let is_active = model.active_display_row() == Some(disp);
        let style = if row.disabled {
            theme.muted
        } else if is_active {
            theme.accent
        } else {
            theme.fg
        };
        let cells: Vec<String> = row
            .cells
            .iter()
            .take(MAX_TABLE_COLUMNS)
            .map(|c| sanitize_tui_text(c))
            .collect();
        lines.push(Line::from(Span::styled(cells.join(" | "), style)));
    }
    lines
}

/// Renders a non-safety [`DialogSheetModel`], returning empty while `safety_sealed` is true.
#[must_use]
pub fn render_dialog_sheet_lines(
    model: &DialogSheetModel,
    safety_sealed: bool,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_visible(safety_sealed) {
        return Vec::new();
    }
    let mut lines = vec![
        Line::from(Span::styled(
            sanitize_tui_text(model.title()),
            theme.accent.add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(sanitize_tui_text(model.body()), theme.muted)),
    ];
    lines.extend(render_action_list_lines(model.actions(), theme));
    lines
}

/// Renders a collapsible [`AccordionGroupModel`].
#[must_use]
pub fn render_accordion_lines(
    model: &AccordionGroupModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for (idx, sec) in model
        .sections()
        .iter()
        .take(MAX_ACCORDION_SECTIONS)
        .enumerate()
    {
        let is_active = model.active_index() == Some(idx);
        let marker = if sec.expanded { "[-]" } else { "[+]" };
        let style = if sec.disabled {
            theme.muted
        } else if is_active {
            theme.accent
        } else {
            theme.fg
        };
        lines.push(Line::from(Span::styled(
            format!("{marker} {}", sanitize_tui_text(&sec.title)),
            style,
        )));
        if sec.expanded && !sec.body.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("    {}", sanitize_tui_text(&sec.body)),
                theme.muted,
            )));
        }
    }
    lines
}

/// Renders a [`TextFieldModel`] line with validation message and preedit span.
#[must_use]
pub fn render_text_field_line(model: &TextFieldModel, theme: &TuiWidgetTheme) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{}: ", sanitize_tui_text(model.label())),
        theme.muted,
    )];
    let is_empty = model.text().is_empty() && model.preedit().is_empty();
    if is_empty {
        spans.push(Span::styled(
            sanitize_tui_text(model.placeholder()),
            theme.muted,
        ));
    } else {
        if !model.text().is_empty() {
            spans.push(Span::styled(sanitize_tui_text(model.text()), theme.fg));
        }
        if !model.preedit().is_empty() {
            spans.push(Span::styled(
                sanitize_tui_text(model.preedit().text()),
                theme.accent.add_modifier(Modifier::UNDERLINED),
            ));
        }
    }
    if let TextFieldValidation::Invalid { message } = model.validation() {
        spans.push(Span::styled(
            format!(" [ERR: {}]", sanitize_tui_text(message)),
            theme.fail,
        ));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{
        AccordionSection, ActionItemModel, ActionListOrientation, CrumbSegment, StatusSegment,
        TableColumn, TableRow, ToastItem, TreeNodeModel,
    };

    fn line_text(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn clamped_modal_rect_stays_within_tiny_and_normal_viewports() {
        let layout = ModalLayoutModel {
            desired_w: 80,
            desired_h: 30,
            margin_px: 1,
            dismissible_by_scrim: true,
        };
        let tiny = Rect::new(2, 1, 10, 5);
        let r_tiny = clamped_modal_rect(&layout, tiny);
        assert!(r_tiny.x >= tiny.x && r_tiny.y >= tiny.y);
        assert!(r_tiny.x + r_tiny.width <= tiny.x + tiny.width);
        assert!(r_tiny.y + r_tiny.height <= tiny.y + tiny.height);

        let full = Rect::new(0, 0, 120, 40);
        let r_full = clamped_modal_rect(&layout, full);
        assert_eq!(r_full.width, 80);
        assert_eq!(r_full.height, 30);
    }

    #[test]
    fn overflow_bar_drops_low_priority_items_on_narrow_budget() {
        let theme = TuiWidgetTheme::from_palette(
            &palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false),
            OutputCapability::NoColor,
            FidelityProfile::Balanced,
        );
        let entries = vec![
            (
                OverflowBarItem {
                    id: "core",
                    min_width_px: 6,
                    priority: 0,
                },
                "F2:BAL".to_owned(),
                theme.accent,
            ),
            (
                OverflowBarItem {
                    id: "hint",
                    min_width_px: 10,
                    priority: 9,
                },
                "Ctrl+K Pal".to_owned(),
                theme.muted,
            ),
        ];
        let narrow = line_text(&render_overflow_bar_line(8, 2, &entries));
        assert!(narrow.contains("F2:BAL"));
        assert!(!narrow.contains("Ctrl+K Pal"));

        let wide = line_text(&render_overflow_bar_line(30, 2, &entries));
        assert!(wide.contains("F2:BAL"));
        assert!(wide.contains("Ctrl+K Pal"));
    }

    #[test]
    fn presenters_render_ascii_markers_and_respect_safety_seal() {
        for cap in [OutputCapability::TrueColor, OutputCapability::NoColor] {
            let theme = TuiWidgetTheme::from_palette(
                &palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false),
                cap,
                FidelityProfile::Balanced,
            );
            assert_ne!(theme.border_type, BorderType::Double);

            let toggle = ToggleModel::checkbox(1, "CVD", true).with_detail("safe");
            assert!(line_text(&render_toggle_line(&toggle, &theme)).contains("CVD"));

            let mut select =
                SelectModel::new(2, "Mode", "pick", vec![ActionItemModel::new(1, "Fast", "")]);
            assert!(select.open_popup(false));
            assert_eq!(render_select_lines(&select, &theme).len(), 2);

            let picker = ThemePickerModel::new(3, "Theme", ThemeId::SharbhDark, true);
            assert!(line_text(&render_theme_picker_line(&picker, &theme)).contains("[CVD:ON]"));

            let tree = TreeViewModel::new(
                4,
                "Files",
                vec![
                    TreeNodeModel::branch(1, None, 0, "src", true),
                    TreeNodeModel::leaf(2, Some(0), 1, "lib.rs"),
                ],
            );
            assert_eq!(render_tree_view_lines(&tree, &theme).len(), 2);

            let meter = ProgressMeterModel::new(5, "Budget", 5_000);
            assert!(line_text(&render_progress_meter_line(&meter, &theme)).contains("Budget"));

            let crumbs = CrumbTrailModel::new(
                6,
                "Path",
                vec![CrumbSegment::new(1, "crates"), CrumbSegment::new(2, "srx")],
            );
            assert!(line_text(&render_crumb_trail_line(&crumbs, 40, &theme)).contains("srx"));

            let table = DataTableModel::new(
                7,
                "Peers",
                vec![TableColumn::new(1, "Name", 12)],
                vec![TableRow::new(1, vec!["mac".to_owned()])],
            );
            assert_eq!(render_data_table_lines(&table, 5, &theme).len(), 2);

            let acc = AccordionGroupModel::new(
                8,
                "Help",
                vec![AccordionSection::new(1, "Keys", "Tab", true)],
                true,
            );
            assert_eq!(render_accordion_lines(&acc, &theme).len(), 2);

            let actions = ActionListModel::new(
                9,
                "Acts",
                vec![ActionItemModel::new(1, "Run", "now")],
                ActionListOrientation::Vertical,
            );
            assert_eq!(render_action_list_lines(&actions, &theme).len(), 1);

            let mut field = TextFieldModel::new(10, "Query", "search...", 64);
            let _ = field.insert_str("abc");
            assert!(line_text(&render_text_field_line(&field, &theme)).contains("abc"));

            let mut bar = StatusToastBarModel::new(
                11,
                "Status",
                vec![StatusSegment::new(1, "OK", ToastSeverity::Pass)],
            );
            bar.push_toast(ToastItem::new(1, "Saved", ToastSeverity::Info, 0, 5_000));
            assert_eq!(render_status_toast_lines(&bar, 100, false, &theme).len(), 2);
            assert_eq!(render_status_toast_lines(&bar, 100, true, &theme).len(), 1);

            let sheet = DialogSheetModel::new(
                12,
                "Export",
                "Ready",
                vec![ActionItemModel::new(1, "OK", "")],
                true,
            );
            assert!(!render_dialog_sheet_lines(&sheet, false, &theme).is_empty());
            assert!(render_dialog_sheet_lines(&sheet, true, &theme).is_empty());
        }
    }

    #[test]
    fn core_presenters_strip_ansi_bidi_and_cap_collections() {
        let theme = TuiWidgetTheme::from_palette(
            &palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false),
            OutputCapability::NoColor,
            FidelityProfile::Balanced,
        );
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";

        let overflow_entries: Vec<_> = (0..100)
            .map(|i| {
                (
                    OverflowBarItem {
                        id: "item",
                        min_width_px: 1,
                        priority: i as u8,
                    },
                    format!("{dirty}-{i}"),
                    theme.fg,
                )
            })
            .collect();
        let overflow_text = line_text(&render_overflow_bar_line(
            10_000,
            u32::MAX,
            &overflow_entries,
        ));
        assert!(!overflow_text.contains('\x1b'));
        assert!(!overflow_text.contains('\u{202E}'));
        assert!(!overflow_text.contains('\n'));
        assert!(overflow_text.len() < 4_096);

        let toggle = ToggleModel::checkbox(1, dirty, true).with_detail(dirty);
        let mut select =
            SelectModel::new(2, dirty, dirty, vec![ActionItemModel::new(1, dirty, "")]);
        assert!(select.open_popup(false));
        let picker = ThemePickerModel::new(3, dirty, ThemeId::SharbhDark, true);
        let actions = ActionListModel::new(
            4,
            dirty,
            (0..200)
                .map(|i| ActionItemModel::new(i, format!("{dirty}-{i}"), dirty))
                .collect(),
            ActionListOrientation::Vertical,
        );
        let mut bar = StatusToastBarModel::new(
            5,
            dirty,
            (0..60)
                .map(|i| StatusSegment::new(i, format!("{dirty}-{i}"), ToastSeverity::Pass))
                .collect(),
        );
        for i in 0..40 {
            bar.push_toast(ToastItem::new(
                i,
                format!("{dirty}-{i}"),
                ToastSeverity::Info,
                0,
                5_000,
            ));
        }
        let tree = TreeViewModel::new(
            6,
            dirty,
            (0..320)
                .map(|i| TreeNodeModel::leaf(i, None, 0, format!("{dirty}-{i}")))
                .collect(),
        );
        let meter = ProgressMeterModel::new(7, dirty, 5_000);
        let crumbs = CrumbTrailModel::new(8, dirty, vec![CrumbSegment::new(1, dirty)]);
        let table = DataTableModel::new(
            9,
            dirty,
            (0..50)
                .map(|i| TableColumn::new(i, format!("{dirty}-c{i}"), 8))
                .collect(),
            (0..320)
                .map(|i| TableRow::new(i, (0..50).map(|_| dirty.to_owned()).collect()))
                .collect(),
        );
        let sheet = DialogSheetModel::new(
            10,
            dirty,
            dirty,
            vec![ActionItemModel::new(1, dirty, "")],
            true,
        );
        let acc = AccordionGroupModel::new(
            11,
            dirty,
            (0..90)
                .map(|i| AccordionSection::new(i, format!("{dirty}-{i}"), dirty, true))
                .collect(),
            true,
        );
        let mut field = TextFieldModel::new(12, dirty, dirty, 128);
        let _ = field.insert_str(dirty);
        field.set_preedit(dirty, &[]);
        field.validate_with(|_| TextFieldValidation::Invalid {
            message: dirty.to_owned(),
        });

        let action_lines = render_action_list_lines(&actions, &theme);
        assert!(!action_lines.is_empty() && action_lines.len() <= MAX_ACTION_ITEMS);
        let toast_lines = render_status_toast_lines(&bar, 100, false, &theme);
        assert!(toast_lines.len() > 1 && toast_lines.len() <= MAX_TOASTS + 1);
        let tree_lines = render_tree_view_lines(&tree, &theme);
        assert!(!tree_lines.is_empty() && tree_lines.len() <= MAX_TREE_ROWS);
        let table_lines = render_data_table_lines(&table, 500, &theme);
        assert!(table_lines.len() > 1 && table_lines.len() <= MAX_TABLE_ROWS + 1);
        let acc_lines = render_accordion_lines(&acc, &theme);
        assert!(!acc_lines.is_empty() && acc_lines.len() <= MAX_ACCORDION_SECTIONS * 2);

        let mut all_lines = vec![
            render_toggle_line(&toggle, &theme),
            render_theme_picker_line(&picker, &theme),
            render_progress_meter_line(&meter, &theme),
            render_crumb_trail_line(&crumbs, 40, &theme),
            render_text_field_line(&field, &theme),
        ];
        all_lines.extend(render_select_lines(&select, &theme));
        all_lines.extend(action_lines);
        all_lines.extend(toast_lines);
        all_lines.extend(tree_lines);
        all_lines.extend(table_lines);
        all_lines.extend(render_dialog_sheet_lines(&sheet, false, &theme));
        all_lines.extend(acc_lines);

        for line in all_lines {
            let text = line_text(&line);
            assert!(!text.contains('\x1b'));
            assert!(!text.contains('\u{202E}'));
            assert!(!text.contains('\n'));
        }
    }
}
