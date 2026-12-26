//! Priority-based overflow bar presenter backed by `srx_kit::pack_overflow_bar`.

use gpui::{AnyElement, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{OverflowBarItem, pack_overflow_bar};

/// One item supplied to [`render_overflow_bar`].
pub struct OverflowBarEntry {
    pub id: &'static str,
    pub min_width_px: u32,
    pub priority: u8,
    pub element: AnyElement,
}

/// Renders visible items that fit inside `budget_px`, clipping overflow cleanly.
pub fn render_overflow_bar(
    bar_id: &'static str,
    budget_px: u32,
    gap_px: u32,
    entries: Vec<OverflowBarEntry>,
) -> impl IntoElement {
    let specs: Vec<OverflowBarItem> = entries
        .iter()
        .map(|e| OverflowBarItem {
            id: e.id,
            min_width_px: e.min_width_px,
            priority: e.priority,
        })
        .collect();
    let packed = pack_overflow_bar(budget_px, gap_px, &specs);
    let mut vis = vec![false; entries.len()];
    for idx in packed.visible_indices {
        if let Some(slot) = vis.get_mut(idx) {
            *slot = true;
        }
    }
    let selector = format!("bar:{bar_id}");
    let mut row = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .items_center()
        .min_w_0()
        .overflow_hidden()
        .gap(px(gap_px as f32));
    for (idx, entry) in entries.into_iter().enumerate() {
        if vis.get(idx).copied().unwrap_or(false) {
            let item_sel = format!("bar-item:{}", entry.id);
            row = row.child(
                div()
                    .debug_selector(move || item_sel.clone())
                    .flex_shrink_0()
                    .child(entry.element),
            );
        }
    }
    row
}
