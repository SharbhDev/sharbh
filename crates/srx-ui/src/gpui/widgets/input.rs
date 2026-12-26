//! Reusable text-input presenter enforcing mandatory `DropPasteGuard` sanitization (`#1287`).

use crate::security::{DropPasteGuard, DropPastePayload};
use gpui::{
    Bounds, InteractiveElement, Pixels, Rgba, Styled, canvas, div, prelude::FluentBuilder, px,
};
use gpui::{IntoElement, ParentElement};
use std::cell::Cell;
use std::rc::Rc;

/// Sanitizes untrusted text or IME commit strings using a mandatory [`DropPasteGuard`].
pub fn sanitize_text_for_input(guard: &DropPasteGuard, raw: &str) -> String {
    match guard.sanitize_text(raw) {
        Ok(DropPastePayload::Text(clean)) => clean,
        _ => String::new(),
    }
}

/// Presenter parameters for a single-line or multiline sanitized text input.
pub struct SrxTextInput<'a> {
    pub id: &'static str,
    pub guard: &'a DropPasteGuard,
    pub text: &'a str,
    pub placeholder: &'a str,
    pub focused: bool,
    pub fg: Rgba,
    pub muted: Rgba,
    pub caret_bg: Rgba,
    pub bounds_slot: Rc<Cell<Option<Bounds<Pixels>>>>,
}

impl SrxTextInput<'_> {
    /// Renders the input with element-local bounds tracking and a painted caret (no literal `|`).
    pub fn render(self) -> impl IntoElement {
        let safe_text = sanitize_text_for_input(self.guard, self.text);
        let is_empty = safe_text.is_empty();
        let display = if is_empty {
            self.placeholder.to_owned()
        } else {
            safe_text
        };
        let slot = self.bounds_slot;
        let selector = format!("input:{}", self.id);
        div()
            .debug_selector(move || selector.clone())
            .relative()
            .flex()
            .flex_row()
            .items_center()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_color(if is_empty { self.muted } else { self.fg })
            .child(display)
            .when(self.focused, |el| {
                el.child(
                    div()
                        .w(px(1.5))
                        .h(px(14.0))
                        .flex_shrink_0()
                        .bg(self.caret_bg),
                )
            })
            .child(div().absolute().inset_0().child(canvas(
                |_, _, _| {},
                move |bounds, (), _, _| {
                    slot.set(Some(bounds));
                },
            )))
    }
}
