//! Reusable pure-Rust GPUI presenter widgets backed by `srx-kit` models (`design/reliability.md`).

pub mod bars;
pub mod catalog;
pub mod catalog_batch10;
pub mod catalog_batch11;
pub mod catalog_batch12;
pub mod catalog_batch3;
pub mod catalog_batch4;
pub mod catalog_batch5;
pub mod catalog_batch6;
pub mod catalog_batch7;
pub mod catalog_batch8;
pub mod catalog_batch9;
pub mod composites;
pub mod controls;
pub mod input;
pub mod modal;
pub mod panels;
pub mod tree;
pub mod zone0;

pub use bars::{OverflowBarEntry, render_overflow_bar};
pub use catalog::{
    render_accordion_group, render_crumb_trail, render_crumb_trail_div, render_data_table,
    render_dialog_sheet, render_progress_meter, render_progress_meter_div,
};
pub use catalog_batch3::{
    render_chip_group, render_chip_group_div, render_context_menu, render_context_menu_div,
    render_log_stream_viewer, render_log_stream_viewer_div, render_numeric_stepper,
    render_numeric_stepper_div, render_shortcut_help_sheet, render_shortcut_help_sheet_div,
};
pub use catalog_batch4::{
    render_alert_banner, render_alert_banner_div, render_pagination_bar, render_pagination_bar_div,
    render_property_inspector, render_property_inspector_div, render_radio_group,
    render_radio_group_div, render_range_slider, render_range_slider_div,
};
pub use catalog_batch5::{
    render_combobox, render_combobox_div, render_kpi_stat_card, render_kpi_stat_card_div,
    render_segmented_control, render_segmented_control_div, render_text_area, render_text_area_div,
    render_tooltip_popover, render_tooltip_popover_div,
};
pub use catalog_batch6::{
    render_empty_state_card, render_empty_state_card_div, render_search_filter_bar,
    render_search_filter_bar_div, render_split_divider, render_split_divider_div,
    render_stepper_wizard, render_stepper_wizard_div, render_tab_panel_container,
    render_tab_panel_container_div,
};
pub use catalog_batch7::{
    render_calendar_grid, render_calendar_grid_div, render_color_swatch_picker,
    render_color_swatch_picker_div, render_drawer_sheet, render_drawer_sheet_div,
    render_kanban_board, render_kanban_board_div, render_terminal_pane, render_terminal_pane_div,
};
pub use catalog_batch8::{
    render_hotkey_recorder, render_hotkey_recorder_div, render_metric_bar_chart,
    render_metric_bar_chart_div, render_notification_center, render_notification_center_div,
    render_rating_control, render_rating_control_div, render_time_input, render_time_input_div,
};
pub use catalog_batch9::{
    render_avatar_badge, render_avatar_badge_div, render_file_drop_zone, render_file_drop_zone_div,
    render_markdown_viewer, render_markdown_viewer_div, render_pin_code_input,
    render_pin_code_input_div, render_skeleton_placeholder, render_skeleton_placeholder_div,
};
pub use catalog_batch10::{
    render_collapsible_section, render_collapsible_section_div, render_command_bar,
    render_command_bar_div, render_meter_gauge, render_meter_gauge_div, render_tag_input,
    render_tag_input_div, render_timeline_feed, render_timeline_feed_div,
};
pub use catalog_batch11::{
    render_copyable_code_chip, render_copyable_code_chip_div, render_dual_range_slider,
    render_dual_range_slider_div, render_json_tree_inspector, render_json_tree_inspector_div,
    render_link_button, render_link_button_div, render_transfer_list, render_transfer_list_div,
};
pub use catalog_batch12::{
    render_bento_grid, render_bento_grid_div, render_comparison_matrix,
    render_comparison_matrix_div, render_island_cta_card, render_island_cta_card_div,
    render_pipeline_flow_diagram, render_pipeline_flow_diagram_div, render_radial_gauge_strip,
    render_radial_gauge_strip_div,
};
pub use composites::{
    render_select, render_status_toast_bar, render_theme_picker, render_theme_picker_div,
    render_toggle, render_toggle_div, render_tree_view,
};
pub use controls::{
    ControlStyle, HoverTooltip, hover_tooltip, render_action_list, render_button_bar,
    render_split_tab_strip,
};
pub use input::{SrxTextField, SrxTextInput, sanitize_text_for_input};
pub use modal::{ModalConfig, render_clamped_modal};
pub use panels::render_focus_stable_panel;
pub use tree::{clamped_tree_indent_px, tree_truncation_label};
pub use zone0::{Zone0SlotMetrics, render_zone0_overlay_slot};

/// Strips ANSI CSI/OSC escapes, bare `ESC`, and unsafe UI characters for GPUI presenters.
pub(super) fn sanitize_ui_text(input: &str) -> String {
    srx_kit::sanitize_presenter_text(input)
}

/// Builds a sanitized GPUI `debug_selector` value (`<prefix>:<clean_id>`).
pub(super) fn sanitized_selector(prefix: &str, id: &str) -> String {
    format!("{prefix}:{}", srx_kit::sanitize_presenter_text(id))
}
