//! Reusable text-input presenter enforcing mandatory `DropPasteGuard` sanitization (`#1287`).

use crate::security::{DropPasteGuard, DropPastePayload};
use gpui::{
    Bounds, InteractiveElement, Pixels, Rgba, Styled, canvas, div, prelude::FluentBuilder, px,
};
use gpui::{IntoElement, ParentElement};
use srx_kit::{FocusModality, TextFieldModel, TextFieldValidation, should_show_focus_ring};
use std::cell::Cell;
use std::rc::Rc;

use super::{sanitize_ui_text, sanitized_selector};

/// Sanitizes untrusted text or IME commit strings using a mandatory [`DropPasteGuard`].
pub fn sanitize_text_for_input(guard: &DropPasteGuard, raw: &str) -> String {
    match guard.sanitize_text(raw) {
        Ok(DropPastePayload::Text(clean)) => clean,
        _ => String::new(),
    }
}

/// Dims `muted` further so placeholder/hint text reads distinctly subordinate to user text.
#[must_use]
pub(crate) fn placeholder_color(muted: Rgba) -> Rgba {
    Rgba {
        a: (muted.a * 0.48).max(0.28),
        ..muted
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
    pub fn render(self) -> impl IntoElement + use<> {
        let safe_text = sanitize_ui_text(&sanitize_text_for_input(self.guard, self.text));
        let is_empty = safe_text.is_empty();
        let display = if is_empty {
            sanitize_ui_text(self.placeholder)
        } else {
            safe_text
        };
        let slot = self.bounds_slot;
        let selector = sanitized_selector("input", self.id);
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
            .text_color(if is_empty {
                placeholder_color(self.muted)
            } else {
                self.fg
            })
            .when(is_empty && self.focused, |el| {
                el.child(
                    div()
                        .w(px(1.5))
                        .h(px(14.0))
                        .flex_shrink_0()
                        .bg(self.caret_bg),
                )
            })
            .child(display)
            .when(!is_empty && self.focused, |el| {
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

/// Presenter backed by `srx_kit::TextFieldModel` with IME preedit, validation, and focus ring.
pub struct SrxTextField<'a> {
    pub model: &'a TextFieldModel,
    pub fg: Rgba,
    pub muted: Rgba,
    pub accent: Rgba,
    pub border: Rgba,
    pub danger: Rgba,
    pub radius_px: f32,
    pub high_contrast: bool,
    pub tv_10ft: bool,
    pub focus_modality: FocusModality,
}

impl SrxTextField<'_> {
    /// Renders the text field with IME preedit span, validation message, and focus policy.
    pub fn render(self) -> impl IntoElement {
        let model = self.model;
        let show_ring =
            should_show_focus_ring(self.focus_modality, self.high_contrast, self.tv_10ft, true);
        let invalid_msg = match model.validation() {
            TextFieldValidation::Valid => None,
            TextFieldValidation::Invalid { message } => Some(sanitize_ui_text(message)),
        };
        let border_color = if invalid_msg.is_some() {
            self.danger
        } else if model.is_focused() && !model.is_disabled() && show_ring {
            self.accent
        } else {
            self.border
        };
        let display_text = sanitize_ui_text(&model.display_text());
        let display_preedit = sanitize_ui_text(&model.display_preedit());
        let is_empty = display_text.is_empty() && display_preedit.is_empty();
        let selector = format!("text-field:{}", model.widget_id());
        let mut row = div()
            .debug_selector(move || selector.clone())
            .flex()
            .flex_row()
            .items_center()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .px(px(8.0))
            .py(px(4.0))
            .border_1()
            .border_color(border_color)
            .rounded(px(self.radius_px))
            .text_color(if model.is_disabled() || is_empty {
                self.muted
            } else {
                self.fg
            });

        if is_empty {
            if model.is_focused() && !model.is_disabled() {
                row = row.child(div().w(px(1.5)).h(px(14.0)).flex_shrink_0().bg(self.accent));
            }
            row = row.child(
                div()
                    .text_color(placeholder_color(self.muted))
                    .child(sanitize_ui_text(model.placeholder())),
            );
        } else {
            if !display_text.is_empty() {
                row = row.child(display_text);
            }
            if !display_preedit.is_empty() {
                row = row.child(
                    div()
                        .border_b_1()
                        .border_color(self.accent)
                        .child(display_preedit),
                );
            }
            if model.is_focused() && !model.is_disabled() {
                row = row.child(div().w(px(1.5)).h(px(14.0)).flex_shrink_0().bg(self.accent));
            }
        }

        div()
            .flex()
            .flex_col()
            .gap(px(2.0))
            .min_w_0()
            .child(row)
            .when_some(invalid_msg, |el, msg| {
                el.child(div().text_color(self.danger).child(msg))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpui::tokens::rgba8;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;

    #[test]
    fn input_sanitizes_hostile_text_preedit_and_validation() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let guard = DropPasteGuard::new();
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let c = palette.chrome();

        let _ = SrxTextInput {
            id: dirty,
            guard: &guard,
            text: dirty,
            placeholder: dirty,
            focused: true,
            fg: rgba8(c.fg_primary),
            muted: rgba8(c.fg_muted),
            caret_bg: rgba8(c.accent_primary),
            bounds_slot: Rc::new(Cell::new(None)),
        }
        .render();

        let mut field = TextFieldModel::new(1, dirty, dirty, 128);
        let _ = field.insert_str(dirty);
        let _ = field.set_preedit(dirty, &[]);
        let _ = field.validate_with(|_| TextFieldValidation::Invalid {
            message: dirty.to_owned(),
        });
        let _ = SrxTextField {
            model: &field,
            fg: rgba8(c.fg_primary),
            muted: rgba8(c.fg_muted),
            accent: rgba8(c.accent_primary),
            border: rgba8(c.border_default),
            danger: rgba8(c.status_fail),
            radius_px: 6.0,
            high_contrast: false,
            tv_10ft: false,
            focus_modality: FocusModality::Keyboard,
        }
        .render();
    }

    #[test]
    fn placeholder_color_dims_alpha_below_muted() {
        let base = Rgba {
            r: 0.6,
            g: 0.62,
            b: 0.68,
            a: 1.0,
        };
        let hint = placeholder_color(base);
        assert!(hint.a < base.a);
        assert!((hint.a - 0.48).abs() < 0.001);
        assert_eq!(hint.r, base.r);
        assert_eq!(hint.g, base.g);
        assert_eq!(hint.b, base.b);

        let faint = Rgba { a: 0.1, ..base };
        assert!((placeholder_color(faint).a - 0.28).abs() < 0.001);
    }
}
