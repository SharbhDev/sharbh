//! Reusable pure-Rust GPUI presenter widgets backed by `srx-kit` models (`design/reliability.md`).

pub mod bars;
pub mod input;
pub mod modal;
pub mod panels;
pub mod tree;
pub mod zone0;

pub use bars::{OverflowBarEntry, render_overflow_bar};
pub use input::{SrxTextInput, sanitize_text_for_input};
pub use modal::{ModalConfig, render_clamped_modal};
pub use panels::render_focus_stable_panel;
pub use tree::{clamped_tree_indent_px, tree_truncation_label};
pub use zone0::render_zone0_overlay_slot;
