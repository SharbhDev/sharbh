//! Bounded virtual tree presentation helpers backed by `srx_kit::VirtualTreeModel`.

use srx_kit::VirtualTreeModel;

/// Computes clamped pixel indentation for a tree row at `depth`.
#[must_use]
pub fn clamped_tree_indent_px(base_px: f32, step_px: f32, depth: usize) -> f32 {
    let clamped = VirtualTreeModel::clamped_depth(depth.min(u8::MAX as usize) as u8);
    base_px + f32::from(clamped) * step_px
}

/// Returns a visible truncation banner when `shown < total`.
#[must_use]
pub fn tree_truncation_label(shown: usize, total: usize) -> Option<String> {
    if total > shown {
        Some(format!(
            "Showing {shown} of {total} entries (filter to narrow)"
        ))
    } else {
        None
    }
}
