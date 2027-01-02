//! `ThreadFirst` Mission-Control stage rendering typed `ThreadCard`s and live artifacts
//! (`design/workbench.md` Wave 2 Phase 7).

use crate::antigravity::{ThreadCard, format_short_change_id};
use crate::gpui::assets::{icon, sharbh_brand_icon_image};
use crate::gpui::tokens::{
    allows_elevation_shadow_ref, hsla8, morph_card_radius_px, morph_chip_radius_px,
    resolve_mono_font, rgba8, surface_divider_ref, surface_pane_border_ref, surface_raised_rim_ref,
};
use crate::gpui::widgets::{SrxTextInput, hover_tooltip};
use crate::gpui_app::{InputTarget, SharbhDesktopView};
use crate::security::DropPasteGuard;
use gpui::{
    ClipboardItem, Context, FontWeight, HighlightStyle, InteractiveElement, IntoElement,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, StyledText, div, img,
    prelude::FluentBuilder, px,
};
use srx_kit::{ChatMode, ThreadCardKind};
use std::cell::Cell;
use std::rc::Rc;

fn card_kind_meta(kind: ThreadCardKind) -> (&'static str, &'static str) {
    match kind {
        ThreadCardKind::Prompt => ("PROMPT", "command"),
        ThreadCardKind::ToolCall => ("TOOL", "play"),
        ThreadCardKind::CommandBlock => ("CMD", "terminal"),
        ThreadCardKind::DiffSummary => ("DIFF", "diff"),
        ThreadCardKind::Approval => ("APPROVAL", "shield"),
        ThreadCardKind::Handoff => ("HANDOFF", "sharbh-checkpoint"),
    }
}

fn render_oc_transcript_section(
    view: &SharbhDesktopView,
    pad: f32,
    card_r: f32,
    chip_r: f32,
    border: srx_icons::theme::Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    const MAX_VISIBLE_OC_NODES: usize = 64;
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let workspace_root = view
        .workspace
        .root
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let filtered = view.oc.filtered_nodes();
    let total = view.oc.nodes.len();
    let header_label = if view.oc.timeline_find.trim().is_empty() {
        if total == 1 {
            "1 message".to_owned()
        } else {
            format!("{total} messages")
        }
    } else {
        format!("{} of {total} messages", filtered.len())
    };
    let mut section = div()
        .id("thread-oc-transcript")
        .debug_selector(|| "thread-oc-transcript".to_owned())
        .flex()
        .flex_col()
        .gap_2()
        .px_1()
        .py(px((pad * 0.5).max(4.0)))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba8(chrome.fg_muted))
                .child(header_label),
        );
    if filtered.is_empty() {
        return section.child(
            div()
                .id("thread-oc-transcript-empty")
                .debug_selector(|| "thread-oc-transcript-empty".to_owned())
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No matching timeline messages."),
        );
    }
    let skip_n = filtered.len().saturating_sub(MAX_VISIBLE_OC_NODES);
    for (idx, node) in filtered.into_iter().skip(skip_n).enumerate() {
        let model_label = node
            .model_id
            .as_deref()
            .filter(|m| !m.trim().is_empty())
            .map(str::to_owned);
        let reasoning_text = node
            .reasoning
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(str::to_owned);
        let tainted = node.tainted;
        let role_lower = node.role.trim().to_ascii_lowercase();
        let is_assistant = role_lower == "assistant";
        let is_user = role_lower == "user";
        let role_label = match role_lower.as_str() {
            "user" => "User".to_owned(),
            "assistant" => "Assistant".to_owned(),
            "system" => "System".to_owned(),
            "tool" => "Tool".to_owned(),
            other => other.to_owned(),
        };
        let body_el = if is_assistant {
            let mut doc =
                crate::gpui::markdown::IncrementalMarkdownDoc::new(workspace_root.clone());
            doc.push_delta(&node.content);
            doc.seal_turn();
            let block_count = doc.block_count();
            if block_count > 0 {
                let id_prefix = format!("thread-oc-node-{idx}-md");
                let mut md_col = div().flex().flex_col().gap_2().min_w_0();
                for b_idx in 0..block_count {
                    if let Some(block) = doc.block_at(b_idx) {
                        md_col = md_col.child(render_markdown_block(
                            view, block, &id_prefix, b_idx, card_r, chip_r, border, cx,
                        ));
                    }
                }
                md_col.into_any_element()
            } else {
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .child(node.content.clone())
                    .into_any_element()
            }
        } else {
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_primary))
                .child(node.content.clone())
                .into_any_element()
        };
        section = section.child(
            div()
                .id(SharedString::from(format!("thread-oc-node-{idx}")))
                .debug_selector(move || format!("thread-oc-node-{idx}"))
                .flex()
                .flex_col()
                .gap_1()
                .px(px(pad))
                .py_2()
                .rounded(px(card_r.max(8.0)))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .when(is_user, |el| {
                    el.border_l_2().border_color(rgba8(chrome.accent_primary))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgba8(chrome.accent_primary))
                                .child(role_label),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("t{}", node.turn_index)),
                        )
                        .when_some(model_label, |el, model| {
                            el.child(
                                div()
                                    .px_1()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(model),
                            )
                        })
                        .when(tainted, |el| {
                            el.child(
                                div()
                                    .id(SharedString::from(format!("thread-oc-node-tainted-{idx}")))
                                    .debug_selector(move || format!("thread-oc-node-tainted-{idx}"))
                                    .px_1()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(chrome.status_warn))
                                    .child("Tainted"),
                            )
                        }),
                )
                .when(view.oc.show_thinking, |el| {
                    el.when_some(reasoning_text, |el2, reasoning| {
                        el2.child(
                            div()
                                .id(SharedString::from(format!("thread-oc-node-thinking-{idx}")))
                                .debug_selector(move || format!("thread-oc-node-thinking-{idx}"))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("Thinking: {reasoning}")),
                        )
                    })
                })
                .child(body_el),
        );
    }
    section
}

fn render_oc_inbox_strip(
    view: &SharbhDesktopView,
    pad: f32,
    card_r: f32,
    chip_r: f32,
    border: srx_icons::theme::Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let pending: Vec<&srx_proto::ChatInboxItemDto> = view
        .oc
        .inbox
        .iter()
        .filter(|i| !i.consumed)
        .take(16)
        .collect();
    let mut strip = div()
        .id("thread-oc-inbox")
        .debug_selector(|| "thread-oc-inbox".to_owned())
        .flex()
        .flex_col()
        .gap_1()
        .px(px(pad))
        .py_1()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child(format!("PENDING INBOX ({})", pending.len())),
        );
    for (idx, item) in pending.into_iter().enumerate() {
        let inbox_id = item.inbox_id;
        let preview: String = item.payload_json.chars().take(120).collect();
        strip = strip.child(
            div()
                .id(SharedString::from(format!("thread-oc-inbox-{idx}")))
                .debug_selector(move || format!("thread-oc-inbox-{idx}"))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .min_w_0()
                        .flex_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.accent_primary))
                                .child(format!("#{} [{}]", item.inbox_id, item.mode)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .child(preview),
                        ),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("thread-oc-inbox-cancel-{idx}")))
                        .debug_selector(move || format!("thread-oc-inbox-cancel-{idx}"))
                        .flex_shrink_0()
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(border))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.oc_cancel_inbox(inbox_id);
                            cx.notify();
                        }))
                        .child("Cancel"),
                ),
        );
    }
    strip
}

fn render_oc_composer_assist(
    view: &SharbhDesktopView,
    pad: f32,
    card_r: f32,
    chip_r: f32,
    border: srx_icons::theme::Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Option<gpui::AnyElement> {
    if view.shell.is_kiosk_tv() {
        return None;
    }
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let trimmed = view.oc.chat_composer.input.trim_start();
    let slash_hits: Vec<(&'static str, &'static str)> =
        if trimmed.starts_with('/') && !trimmed.contains(' ') {
            crate::opencode_desk::OpenCodeDeskState::filter_slash_commands(trimmed)
                .into_iter()
                .take(6)
                .collect()
        } else {
            Vec::new()
        };
    let mentions: Vec<String> =
        crate::opencode_desk::OpenCodeDeskState::parse_at_mentions(&view.oc.chat_composer.input)
            .into_iter()
            .take(8)
            .collect();
    let mention_hits = view.oc_mention_list();
    if slash_hits.is_empty() && mentions.is_empty() && mention_hits.is_none() {
        return None;
    }

    let mut container = div()
        .w_full()
        .max_w(px(760.0))
        .mx_auto()
        .flex()
        .flex_col()
        .gap_1()
        .min_w_0();
    if !slash_hits.is_empty() {
        let mut slash_row = div()
            .id("thread-oc-slash-suggest")
            .debug_selector(|| "thread-oc-slash-suggest".to_owned())
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_1()
            .px(px(pad))
            .py_1()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8(border));
        for (idx, (cmd, desc)) in slash_hits.into_iter().enumerate() {
            let cmd_fill = cmd;
            slash_row = slash_row.child(
                div()
                    .id(SharedString::from(format!("thread-oc-slash-item-{idx}")))
                    .debug_selector(move || format!("thread-oc-slash-item-{idx}"))
                    .px_2()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(border))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.oc.chat_composer.input = format!("{cmd_fill} ");
                        let _ = this.focus_input(InputTarget::ChatComposer);
                        cx.notify();
                    }))
                    .child(format!("{cmd} · {desc}")),
            );
        }
        container = container.child(slash_row);
    }

    if let Some((candidates, sel)) = mention_hits {
        container = container.child(render_oc_mention_suggest(
            view,
            &candidates,
            sel,
            pad,
            card_r,
            chip_r,
            cx,
        ));
    }

    if !mentions.is_empty() {
        let mut mentions_row = div()
            .id("thread-oc-mentions-bar")
            .debug_selector(|| "thread-oc-mentions-bar".to_owned())
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_1()
            .min_w_0();
        for (idx, mention) in mentions.into_iter().enumerate() {
            let mention_click = mention.clone();
            mentions_row = mentions_row.child(
                div()
                    .id(SharedString::from(format!("thread-oc-mention-{idx}")))
                    .debug_selector(move || format!("thread-oc-mention-{idx}"))
                    .px_2()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_selection))
                    .border_1()
                    .border_color(rgba8(border))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.oc_remove_at_mention(&mention_click);
                        cx.notify();
                    }))
                    .child(format!("@{mention} ×")),
            );
        }
        container = container.child(mentions_row);
    }

    Some(container.into_any_element())
}

pub(crate) fn should_render_live_timeline_block(
    has_live_nodes: bool,
    is_streaming: bool,
    has_streaming_tail: bool,
    block: &crate::gpui::markdown::MarkdownBlock,
) -> bool {
    if !has_live_nodes || is_streaming || has_streaming_tail {
        return true;
    }
    matches!(
        block,
        crate::gpui::markdown::MarkdownBlock::ToolRow { .. }
            | crate::gpui::markdown::MarkdownBlock::ThinkingRow { .. }
    )
}

#[allow(clippy::too_many_arguments)]
fn render_markdown_block(
    view: &SharbhDesktopView,
    block: &crate::gpui::markdown::MarkdownBlock,
    id_prefix: &str,
    idx: usize,
    card_r: f32,
    chip_r: f32,
    border: srx_icons::theme::Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> gpui::AnyElement {
    use crate::gpui::markdown::MarkdownBlock;
    let spec = view.shell.active_palette();
    let theme_id = view.shell.theme_ref();
    let chrome = spec.chrome();
    let mono_font = resolve_mono_font(view.shell.font_profile());
    let block_sel = format!("{id_prefix}-block-{idx}");
    let block_id = SharedString::from(block_sel.clone());
    match block {
        MarkdownBlock::Heading { level, text } => div()
            .id(block_id)
            .debug_selector(move || block_sel.clone())
            .text_color(rgba8(chrome.fg_primary))
            .font_weight(FontWeight::SEMIBOLD)
            .when(*level <= 1, |el| el.text_lg().pt_2())
            .when(*level == 2, |el| el.text_base().pt_2())
            .when(*level >= 3, |el| el.text_sm().pt_1())
            .child(text.clone())
            .into_any_element(),
        MarkdownBlock::Paragraph { text, links } => div()
            .id(block_id)
            .debug_selector(move || block_sel.clone())
            .flex()
            .flex_col()
            .gap_1()
            .text_sm()
            .line_height(px(22.0))
            .text_color(rgba8(chrome.fg_primary))
            .child(text.clone())
            .when(!links.is_empty(), |el| {
                let mut row = div().flex().flex_row().flex_wrap().gap_1();
                for link in links.iter().take(4) {
                    row = row.child(
                        div()
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .child(link.clone()),
                    );
                }
                el.child(row)
            })
            .into_any_element(),
        MarkdownBlock::CodeFence { lang, lines, .. } => {
            let mut code_box = div()
                .id(block_id)
                .debug_selector(move || block_sel.clone())
                .flex()
                .flex_col()
                .flex_shrink_0()
                .overflow_hidden()
                .rounded(px(card_r.max(8.0)))
                .bg(rgba8(chrome.bg_elevated))
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_1().border_color(rgba8(border))
                });
            let copy_text = lines
                .iter()
                .map(|l| l.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let header_lang = if lang.is_empty() {
                "code".to_owned()
            } else {
                lang.to_ascii_lowercase()
            };
            let copy_sel = format!("{id_prefix}-copy-{idx}");
            code_box = code_box.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py_1p5()
                    .bg(rgba8(chrome.bg_recessed))
                    .when(theme_id.is_high_contrast(), |el| {
                        el.border_b_1().border_color(rgba8(border))
                    })
                    .child(
                        div()
                            .font_family(mono_font.clone())
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgba8(chrome.fg_muted))
                            .child(header_lang),
                    )
                    .when(!view.shell.is_kiosk_tv(), |el| {
                        el.child(
                            div()
                                .id(SharedString::from(copy_sel.clone()))
                                .debug_selector(move || copy_sel.clone())
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        copy_text.clone(),
                                    ));
                                    this.status_message =
                                        "Copied code block to clipboard.".to_owned();
                                    cx.notify();
                                }))
                                .child("Copy"),
                        )
                    }),
            );
            let mut code_body = div()
                .flex()
                .flex_col()
                .gap_0p5()
                .px_3()
                .py_2()
                .overflow_x_hidden()
                .font_family(mono_font.clone())
                .text_xs()
                .line_height(px(18.0))
                .text_color(rgba8(chrome.fg_primary));
            for line in lines.iter().take(200) {
                let mut highlights = Vec::new();
                let mut prev_end = 0usize;
                let text_len = line.text.len();
                for (range, role) in &line.spans {
                    if range.start >= prev_end
                        && range.start < range.end
                        && range.end <= text_len
                        && line.text.is_char_boundary(range.start)
                        && line.text.is_char_boundary(range.end)
                    {
                        let fg = view
                            .active_sublime_token_style(*role, chrome.bg_recessed)
                            .map(|st| {
                                let [r, g, b] = st.foreground_rgb;
                                srx_icons::theme::Rgba8 { r, g, b, a: 255 }
                            })
                            .unwrap_or_else(|| role.color(spec.syntax()));
                        highlights.push((
                            range.clone(),
                            HighlightStyle {
                                color: Some(hsla8(fg)),
                                ..Default::default()
                            },
                        ));
                        prev_end = range.end;
                    }
                }
                let line_text = if line.text.is_empty() {
                    SharedString::from(" ")
                } else {
                    SharedString::from(line.text.clone())
                };
                let styled = if highlights.is_empty() {
                    StyledText::new(line_text)
                } else {
                    StyledText::new(line_text).with_highlights(highlights)
                };
                code_body = code_body.child(styled);
            }
            code_box = code_box.child(code_body);
            code_box.into_any_element()
        }
        MarkdownBlock::ListItem {
            depth,
            ordered,
            text,
        } => {
            let bullet = if *ordered { "•" } else { "-" };
            div()
                .id(block_id)
                .debug_selector(move || block_sel.clone())
                .pl(px(f32::from(*depth) * 14.0))
                .text_sm()
                .line_height(px(22.0))
                .text_color(rgba8(chrome.fg_primary))
                .child(format!("{bullet} {text}"))
                .into_any_element()
        }
        MarkdownBlock::BlockQuote { text } => div()
            .id(block_id)
            .debug_selector(move || block_sel.clone())
            .pl_3()
            .pr_2()
            .py_1p5()
            .border_l_2()
            .border_color(rgba8(chrome.accent_primary))
            .bg(rgba8(chrome.bg_recessed))
            .rounded_r(px(chip_r))
            .text_sm()
            .line_height(px(21.0))
            .text_color(rgba8(chrome.fg_secondary))
            .child(text.clone())
            .into_any_element(),
        MarkdownBlock::Table { headers, rows } => {
            let mut tbl = div()
                .id(block_id)
                .debug_selector(move || block_sel.clone())
                .flex()
                .flex_col()
                .gap_0p5()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_1().border_color(rgba8(border))
                });
            if !headers.is_empty() {
                tbl = tbl.child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(headers.join(" | ")),
                );
            }
            for row in rows.iter().take(64) {
                tbl = tbl.child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(row.join(" | ")),
                );
            }
            tbl.into_any_element()
        }
        MarkdownBlock::MathBlock {
            raw,
            rendered,
            blocked_reason,
            ..
        } => {
            if blocked_reason.is_some() {
                div()
                    .id(block_id)
                    .debug_selector(move || block_sel.clone())
                    .p_2()
                    .rounded(px(card_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(chrome.status_warn))
                    .text_xs()
                    .text_color(rgba8(chrome.status_warn))
                    .child(rendered.clone())
                    .into_any_element()
            } else {
                crate::gpui::math::render_display_math_block(raw, chrome, card_r, block_sel)
            }
        }
        MarkdownBlock::ThinkingRow {
            id,
            summary,
            body,
            expanded,
        } => {
            let row_id = *id;
            let marker = if *expanded { "▾" } else { "▸" };
            let toggle_sel = format!("{id_prefix}-toggle-{row_id}");
            div()
                .id(SharedString::from(toggle_sel.clone()))
                .debug_selector(move || toggle_sel.clone())
                .flex()
                .flex_col()
                .gap_1()
                .px_3()
                .py_1p5()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_recessed))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    let _ = this.chat_timeline.toggle_row(row_id);
                    cx.notify();
                }))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("{marker} {summary}")),
                )
                .when(*expanded, |el| {
                    el.child(
                        div()
                            .text_xs()
                            .line_height(px(18.0))
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(body.clone()),
                    )
                })
                .into_any_element()
        }
        MarkdownBlock::ToolRow {
            id,
            call_id,
            title,
            output,
            cas_digest,
            total_bytes,
            expanded,
            status,
            ..
        } => {
            let row_id = *id;
            let marker = if *expanded { "▾" } else { "▸" };
            let state = crate::gpui::markdown::tool_status_label(*status);
            let shown_title = if title.is_empty() {
                format!("Tool {}", crate::security::strip_bidi_controls(call_id))
            } else {
                title.clone()
            };
            let cas_sel = format!("{id_prefix}-tool-cas-{row_id}");
            let cas_pill = cas_digest
                .as_ref()
                .filter(|_| !view.shell.is_kiosk_tv())
                .map(|digest| {
                    let short: String = digest.chars().take(12).collect();
                    let label = format!("CAS {short}… · {total_bytes} B");
                    let copy_digest = digest.clone();
                    div()
                        .id(SharedString::from(cas_sel.clone()))
                        .debug_selector(move || cas_sel.clone())
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .when(theme_id.is_high_contrast(), |el| {
                            el.border_1().border_color(rgba8(border))
                        })
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .font_family(mono_font.clone())
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(copy_digest.clone()));
                            this.status_message = "Copied CAS digest to clipboard.".to_owned();
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(label)
                });
            let toggle_sel = format!("{id_prefix}-toggle-{row_id}");
            div()
                .id(SharedString::from(toggle_sel.clone()))
                .debug_selector(move || toggle_sel.clone())
                .flex()
                .flex_col()
                .min_w_0()
                .overflow_hidden()
                .gap_1()
                .px_3()
                .py_2()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_1().border_color(rgba8(border))
                })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    let _ = this.chat_timeline.toggle_row(row_id);
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .w_full()
                        .min_w_0()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family(mono_font.clone())
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgba8(chrome.fg_secondary))
                                .child(format!("{marker} {state} · {shown_title}")),
                        )
                        .when_some(cas_pill, |row, pill| row.child(pill)),
                )
                .when(*expanded, |el| {
                    el.child(
                        div()
                            .font_family(mono_font.clone())
                            .text_xs()
                            .line_height(px(18.0))
                            .text_color(rgba8(chrome.fg_primary))
                            .child(output.clone()),
                    )
                })
                .into_any_element()
        }
    }
}

fn render_workbench_markdown_timeline(
    view: &SharbhDesktopView,
    has_live_nodes: bool,
    _pad: f32,
    card_r: f32,
    chip_r: f32,
    border: srx_icons::theme::Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let count = view.chat_timeline.block_count();
    let is_streaming = view.chat_composer_model.is_streaming();
    let has_streaming_tail = view.chat_timeline.has_streaming_tail();
    let mut column = div()
        .id("workbench-md-timeline")
        .debug_selector(|| "workbench-md-timeline".to_owned())
        .w_full()
        .max_w(px(760.0))
        .mx_auto()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .gap_3();

    for idx in 0..count {
        let Some(block) = view.chat_timeline.block_at(idx) else {
            continue;
        };
        if !should_render_live_timeline_block(
            has_live_nodes,
            is_streaming,
            has_streaming_tail,
            block,
        ) {
            continue;
        }
        column = column.child(render_markdown_block(
            view,
            block,
            "workbench-md",
            idx,
            card_r,
            chip_r,
            border,
            cx,
        ));
    }
    column
}

/// Renders the calm, OpenCode-quiet `ThreadFirst` stage backed by live `srxd` state.
pub fn render_thread_stage(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let dm = view.effective_density_metrics();
    let pad = dm.card_pad_px as f32;
    let gap = dm.section_gap_px as f32;
    let kiosk = view.shell.is_kiosk_tv();
    let live = view.shell.live_state();
    let pending = live
        .pending_approval_count
        .saturating_add(live.open_gate_count);

    let mut feed = div()
        .w_full()
        .max_w(px(760.0))
        .mx_auto()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .gap(px(gap));
    const MAX_VISIBLE_THREAD_CARDS: usize = 80;
    let total_cards = view.oc.thread_cards.len();
    let skip_cards = total_cards.saturating_sub(MAX_VISIBLE_THREAD_CARDS);
    let has_live_nodes = !view.oc.nodes.is_empty();
    let is_empty_zero_backend = view.chat_backends.is_empty()
        && view.oc.nodes.is_empty()
        && view.chat_timeline.block_count() == 0;
    let has_only_welcome_stub = total_cards == 0
        || (total_cards == 1
            && view
                .oc
                .thread_cards
                .first()
                .is_some_and(|c| c.turn_id == 1 && c.title == "Sharbh ADE Ready"));
    let is_empty_thread =
        view.oc.nodes.is_empty() && view.chat_timeline.block_count() == 0 && has_only_welcome_stub;
    let empty_subtitle = if is_empty_zero_backend {
        "Quiet local-first workspace. Connect a backend or open a file."
    } else {
        "Quiet local-first workspace. Ask anything, or use / for commands and @ for context."
    };
    // Suppress stale local thread_cards once live `oc.nodes` are present (single source of truth).
    if !has_live_nodes {
        if skip_cards > 0 {
            feed = feed.child(
                div()
                    .px_2()
                    .py_1()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!(
                        "Showing latest {MAX_VISIBLE_THREAD_CARDS} of {total_cards} thread turns"
                    )),
            );
        }
        for card in view.oc.thread_cards.iter().skip(skip_cards) {
            let is_default_welcome_stub = total_cards == 1
                && card.turn_id == 1
                && card.title == "Sharbh ADE Ready"
                && (view.chat_timeline.block_count() > 0 || is_empty_thread);
            if is_default_welcome_stub {
                continue;
            }
            feed = feed.child(render_thread_card(view, card, pad, cx));
        }
    }
    if has_live_nodes {
        feed = feed.child(render_oc_transcript_section(
            view, pad, card_r, chip_r, border, cx,
        ));
    }
    let has_visible_live_blocks = (0..view.chat_timeline.block_count()).any(|idx| {
        view.chat_timeline.block_at(idx).is_some_and(|block| {
            should_render_live_timeline_block(
                has_live_nodes,
                view.chat_composer_model.is_streaming(),
                view.chat_timeline.has_streaming_tail(),
                block,
            )
        })
    });
    if has_visible_live_blocks {
        feed = feed.child(render_workbench_markdown_timeline(
            view,
            has_live_nodes,
            pad,
            card_r,
            chip_r,
            border,
            cx,
        ));
    }

    let mode_label = match view.oc.chat_composer.active_mode {
        ChatMode::Agent => view.oc.agent_mode.clone(),
        ChatMode::Plan => "Plan".to_owned(),
        ChatMode::Orchestrator => "Orchestrator".to_owned(),
        ChatMode::Fast => "Fast".to_owned(),
    };
    let composer_focused = view.active_input == InputTarget::ChatComposer;
    let composer_display = if composer_focused {
        view.ime_state
            .display_with_preedit(&view.oc.chat_composer.input)
    } else {
        view.oc.chat_composer.input.clone()
    };

    let open_comments = view.zed_delta.open_comments_for_active_thread();
    let mut delta_comments_box = div()
        .w_full()
        .max_w(px(760.0))
        .mx_auto()
        .flex()
        .flex_col()
        .gap_1();
    for c in open_comments.iter().take(4) {
        let cid = c.id;
        delta_comments_box = delta_comments_box.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .px_2()
                .py_1()
                .rounded(px(card_r.min(10.0)))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                    "{}:{} · {}: {}",
                    c.file_path, c.line_1based, c.author, c.body
                )))
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id(SharedString::from(format!("delta-resolve-{cid}")))
                            .px_1()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.resolve_delta_comment(cid, true);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Resolve"),
                    )
                }),
        );
    }

    let blocked_banner = (pending > 0).then(|| {
        let cap = crate::gpui::tokens::cedar_capsule_palette(spec);
        let binding_line = live
            .approvals
            .iter()
            .find(|a| a.status == "pending")
            .map(crate::daemon::format_approval_binding);
        div()
            .id("thread-blocked-approval-banner")
            .debug_selector(|| "thread-blocked-approval-banner".to_owned())
            .w_full()
            .max_w(px(760.0))
            .mx_auto()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .p(px(pad))
            .rounded(px(card_r))
            .bg(rgba8(cap.bg()))
            .border_1()
            .border_color(rgba8(cap.border()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(cap.fg()))
                            .child(icon("shield", 13.0, cap.fg()))
                            .child(format!(
                                "Thread waiting on {pending} approval(s) — Review with Alt+A"
                            )),
                    )
                    .when_some(binding_line, |el, line| {
                        el.child(div().text_xs().text_color(rgba8(cap.fg())).child(line))
                    }),
            )
            .when(!kiosk, |el| {
                el.child(
                    div()
                        .id("thread-btn-review-approvals")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(cap.fg()))
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.bg()))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_approval_capsule();
                            cx.notify();
                        }))
                        .child("Review (Alt+A)"),
                )
            })
    });

    let active_thread_hub_bar = {
        let active_thread = view
            .oc
            .active_thread_id
            .as_deref()
            .and_then(|id| view.oc.threads.iter().find(|t| t.id == id));
        let pr_draft = view.oc.last_pr_draft.as_ref();
        (active_thread.is_some() || pr_draft.is_some()).then(|| {
            let mut panel = div()
                .id("thread-hub-active-bar")
                .debug_selector(|| "thread-hub-active-bar".to_owned())
                .w_full()
                .max_w(px(760.0))
                .mx_auto()
                .flex()
                .flex_col()
                .gap_1()
                .px(px(pad))
                .py_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border));
            if let Some(t) = active_thread {
                let tid = t.id.as_str();
                let mut row = div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .min_w_0()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(t.title.clone()),
                            )
                            .child(
                                div()
                                    .id("thread-hub-provider-chip")
                                    .debug_selector(|| "thread-hub-provider-chip".to_owned())
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_selection))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                let res =
                                                    this.cycle_active_thread_provider().map(|_| ());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(format!("{}/{}", t.provider, t.model)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(format!("t{}", t.turn_count)),
                            ),
                    );
                if !kiosk && view.selected_worktree.is_some() {
                    row = row.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id("thread-wt-commit")
                                    .debug_selector(|| "thread-wt-commit".to_owned())
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this
                                            .commit_selected_worktree(
                                                "feat: checkpoint worktree changes".to_owned(),
                                            )
                                            .map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Commit"),
                            )
                            .child(
                                div()
                                    .id("thread-wt-push")
                                    .debug_selector(|| "thread-wt-push".to_owned())
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this
                                            .push_selected_worktree("origin".to_owned())
                                            .map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Push"),
                            )
                            .child(
                                div()
                                    .id("thread-wt-pr-draft")
                                    .debug_selector(|| "thread-wt-pr-draft".to_owned())
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.draft_selected_worktree_pr().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("PR Draft"),
                            ),
                    );
                }
                panel = panel.child(row);

                for (idx, cp) in view
                    .oc
                    .thread_checkpoints
                    .iter()
                    .filter(|c| c.thread_id == tid)
                    .take(4)
                    .enumerate()
                {
                    let cp_id = cp.id.clone();
                    let short_oid: String = cp.tree_oid.chars().take(8).collect();
                    panel = panel.child(
                        div()
                            .id(SharedString::from(format!("thread-cp-{idx}")))
                            .debug_selector(move || format!("thread-cp-{idx}"))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(format!(
                                        "t{} {} · {}",
                                        cp.turn_index, cp.label, short_oid
                                    )),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("thread-cp-revert-{idx}")))
                                        .debug_selector(move || format!("thread-cp-revert-{idx}"))
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(rgba8(border))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .revert_thread_checkpoint(cp_id.clone(), None)
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Revert"),
                                )
                            }),
                    );
                }

                for (idx, item) in view
                    .oc
                    .thread_queue
                    .iter()
                    .filter(|q| q.thread_id == tid && !q.delivered)
                    .take(4)
                    .enumerate()
                {
                    panel = panel.child(
                        div()
                            .id(SharedString::from(format!("thread-q-{idx}")))
                            .debug_selector(move || format!("thread-q-{idx}"))
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("[{}] {}", item.mode.as_str(), item.prompt)),
                    );
                }
            }
            if let Some(draft) = pr_draft {
                panel = panel.child(
                    div()
                        .id("thread-pr-draft-card")
                        .debug_selector(|| "thread-pr-draft-card".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child(draft.title.clone()),
                                )
                                .child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
                                    format!(
                                        "{} -> {} · {} files (+{}/-{})",
                                        draft.head_branch,
                                        draft.base_branch,
                                        draft.files_changed,
                                        draft.insertions,
                                        draft.deletions
                                    ),
                                )),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("thread-pr-draft-dismiss")
                                    .debug_selector(|| "thread-pr-draft-dismiss".to_owned())
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc.last_pr_draft = None;
                                        cx.notify();
                                    }))
                                    .child("Dismiss"),
                            )
                        }),
                );
            }
            panel
        })
    };

    let pet_streaming = view.chat_composer_model.is_streaming();
    let pet_connected = view.shell.live_state().connected;
    let pet_mood_dot = if pet_streaming || pet_connected {
        chrome.status_pass
    } else {
        chrome.accent_primary
    };
    let pet_tooltip_desc = if pet_streaming {
        "Active turn running · Sharbh companion is watching."
    } else if pet_connected {
        "Daemon connected · Ready for commands."
    } else {
        "Local-first mode · Ready for commands."
    };

    div()
        .relative()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .gap(px(gap))
        .child(
            div()
                .id("sharbh-pet-companion")
                .debug_selector(|| "sharbh-pet-companion".to_owned())
                .absolute()
                .top(px(14.0))
                .right(px(18.0))
                .flex()
                .flex_row()
                .items_center()
                .gap_1p5()
                .px_1p5()
                .py_1()
                .rounded_full()
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(surface_raised_rim_ref(false, theme_id, chrome))
                .when(
                    !theme_id.is_high_contrast() && allows_elevation_shadow_ref(theme_id),
                    |el| el.shadow_sm(),
                )
                .cursor_pointer()
                .tooltip(hover_tooltip(
                    "Sharbh Companion",
                    pet_tooltip_desc,
                    chrome,
                    border,
                ))
                .child(if let Some(brand_img) = sharbh_brand_icon_image() {
                    img(brand_img)
                        .w(px(22.0))
                        .h(px(22.0))
                        .rounded(px(6.0))
                        .into_any_element()
                } else {
                    icon("sharbh-mark", 16.0, chrome.accent_primary).into_any_element()
                })
                .child(
                    div()
                        .w(px(7.0))
                        .h(px(7.0))
                        .rounded_full()
                        .bg(rgba8(pet_mood_dot)),
                ),
        )
        .when_some(blocked_banner, |el, banner| el.child(banner))
        .when_some(active_thread_hub_bar, |el, bar| el.child(bar))
        .when(!open_comments.is_empty(), |el| el.child(delta_comments_box))
        .when_some(
            view.rotation_notice.as_ref().filter(|n| !n.dismissed),
            |el, notice| {
                let msg = format!(
                    "Rotated {} ({}) -> {} ({}) · {}",
                    notice.from_label,
                    notice.from_account_fp,
                    notice.to_label,
                    notice.to_account_fp,
                    notice.trigger
                );
                el.child(
                    div()
                        .id("thread-rotation-divider")
                        .w_full()
                        .max_w(px(760.0))
                        .mx_auto()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded(px(card_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(chrome.status_warn))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.status_warn))
                                        .child(msg),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child("KV prompt cache rebuilds on next turn"),
                                ),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        div()
                                            .id("btn-rotation-pin-back")
                                            .px_2()
                                            .py_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.accent_primary))
                                            .text_xs()
                                            .text_color(rgba8(chrome.accent_on_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.pin_back_rotated_account();
                                                cx.notify();
                                            }))
                                            .child("Pin Back"),
                                    )
                                    .child(
                                        div()
                                            .id("btn-rotation-pause")
                                            .px_2()
                                            .py_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_recessed))
                                            .border_1()
                                            .border_color(rgba8(border))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.pause_rotated_account();
                                                cx.notify();
                                            }))
                                            .child("Pause"),
                                    )
                                    .child(
                                        div()
                                            .id("btn-rotation-dismiss")
                                            .px_1()
                                            .py_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.dismiss_rotation_notice();
                                                cx.notify();
                                            }))
                                            .child(icon("x", 12.0, chrome.fg_muted)),
                                    ),
                            )
                        }),
                )
            },
        )
        .child(
            div()
                .id("thread-feed-scroll")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .py_3()
                .overflow_y_scroll()
                .track_scroll(&view.thread_scroll)
                .when(is_empty_thread, |el| {
                    el.justify_end().items_center().pb_2().child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap_2()
                            .px_4()
                            .child(if let Some(brand_img) = sharbh_brand_icon_image() {
                                img(brand_img)
                                    .w(px(56.0))
                                    .h(px(56.0))
                                    .rounded(px(14.0))
                                    .into_any_element()
                            } else {
                                icon("sharbh-mark", 36.0, chrome.accent_primary).into_any_element()
                            })
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child("Sharbh"),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(empty_subtitle),
                            ),
                    )
                })
                .when(!is_empty_thread, |el| el.child(feed)),
        )
        .when(!kiosk && view.oc.active_session_id.is_some(), |el| {
            let active_mode = view.oc.agent_mode.clone();
            let mut bar = div()
                .id("thread-oc-session-bar")
                .debug_selector(|| "thread-oc-session-bar".to_owned())
                .w_full()
                .max_w(px(760.0))
                .mx_auto()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_1()
                .px_0()
                .py_0p5()
                .child(
                    div()
                        .id("thread-oc-mode")
                        .debug_selector(|| "thread-oc-mode".to_owned())
                        .w(px(24.0))
                        .h(px(24.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .tooltip(hover_tooltip(
                            format!("Mode: {active_mode}"),
                            "Cycle the active session agent mode.",
                            chrome,
                            border,
                        ))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc_cycle_agent_mode();
                            cx.notify();
                        }))
                        .child(icon("sliders", 13.0, chrome.accent_primary)),
                )
                .child({
                    let rules = view
                        .roam
                        .effective_things_for_active_place()
                        .iter()
                        .filter(|rt| rt.thing.kind == srx_proto::RoamThingKind::Instructions)
                        .count();
                    let label = if rules > 0 {
                        format!("Place: {} · {rules}r", view.roam.active_place_title())
                    } else {
                        format!("Place: {}", view.roam.active_place_title())
                    };
                    div()
                        .id("thread-roam-place")
                        .debug_selector(|| "thread-roam-place".to_owned())
                        .w(px(24.0))
                        .h(px(24.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .tooltip(hover_tooltip(
                            label,
                            "Open the active Roam place and instructions.",
                            chrome,
                            border,
                        ))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_activity_bar_view(crate::gpui_app::ActivityBarView::Roam);
                            cx.notify();
                        }))
                        .child(icon("compass", 13.0, chrome.fg_secondary))
                })
                .child({
                    let mode_label = match view.roam.workspace.chat_mode {
                        srx_proto::RoamChatMode::People => "Chat: People (@srx)",
                        srx_proto::RoamChatMode::Agent => "Chat: Agent",
                        srx_proto::RoamChatMode::Auto => "Chat: Auto",
                    };
                    div()
                        .id("thread-roam-chat-mode")
                        .debug_selector(|| "thread-roam-chat-mode".to_owned())
                        .w(px(24.0))
                        .h(px(24.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .tooltip(hover_tooltip(
                            mode_label,
                            "Cycle Roam chat routing mode.",
                            chrome,
                            border,
                        ))
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.roam_cycle_chat_mode().map(|_| ());
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(icon("message-square", 13.0, chrome.accent_primary))
                });
            for (id, glyph, title, desc, action_idx) in [
                (
                    "thread-oc-compact",
                    "minimize",
                    "Compact",
                    "Summarize older turns to free context.",
                    0u8,
                ),
                (
                    "thread-oc-fork",
                    "git-fork",
                    "Fork",
                    "Branch a new session from this point.",
                    1u8,
                ),
                (
                    "thread-oc-undo",
                    "undo",
                    "Undo",
                    "Revert the latest session turn.",
                    2u8,
                ),
                (
                    "thread-oc-redo",
                    "redo",
                    "Redo",
                    "Reapply the reverted session turn.",
                    3u8,
                ),
                (
                    "thread-oc-archive",
                    "archive",
                    "Archive",
                    "Archive this session from the active list.",
                    4u8,
                ),
                (
                    "thread-oc-interrupt",
                    "stop",
                    "Stop",
                    "Interrupt the active turn immediately.",
                    5u8,
                ),
                (
                    "thread-oc-stage-revert",
                    "history",
                    "Stage Revert",
                    "Stage a reversible checkpoint rollback.",
                    6u8,
                ),
                (
                    "thread-oc-export",
                    "download",
                    "Export",
                    "Export a sanitized JSON snapshot.",
                    7u8,
                ),
                (
                    "thread-oc-rename",
                    "edit",
                    "Rename",
                    "Rename the current session title.",
                    8u8,
                ),
                (
                    "thread-oc-move",
                    "external-link",
                    "Move",
                    "Move this session to another worktree.",
                    9u8,
                ),
            ] {
                bar = bar.child(
                    div()
                        .id(id)
                        .debug_selector(move || id.to_owned())
                        .w(px(24.0))
                        .h(px(24.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .tooltip(hover_tooltip(title, desc, chrome, border))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            match action_idx {
                                0 => this.oc_compact(),
                                1 => this.oc_fork_session(),
                                2 => this.oc_revert(srx_proto::RevertPhaseDto::Undo),
                                3 => this.oc_revert(srx_proto::RevertPhaseDto::Redo),
                                4 => this.oc_archive_session(),
                                5 => this.oc_interrupt(),
                                6 => this.oc_revert(srx_proto::RevertPhaseDto::Stage),
                                7 => this.oc_export_session(),
                                8 => {
                                    if this.oc.rename_composer_open {
                                        this.oc_close_rename_composer();
                                    } else {
                                        let _ = this.oc_open_rename_composer();
                                    }
                                }
                                _ => {
                                    if this.oc.move_composer_open {
                                        this.oc_close_move_composer();
                                    } else {
                                        let _ = this.oc_open_move_composer();
                                    }
                                }
                            }
                            cx.notify();
                        }))
                        .child(icon(glyph, 13.0, chrome.fg_muted)),
                );
            }
            let find_focused = view.active_input == InputTarget::OcTimelineFind;
            let find_display = if find_focused {
                view.ime_state.display_with_preedit(&view.oc.timeline_find)
            } else {
                view.oc.timeline_find.clone()
            };
            bar = bar
                .child(
                    div()
                        .id("thread-oc-find-input")
                        .debug_selector(|| "thread-oc-find-input".to_owned())
                        .flex_1()
                        .min_w(px(140.0))
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .when(find_focused, |el| {
                            el.border_1()
                                .border_color(surface_raised_rim_ref(true, theme_id, chrome))
                        })
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(InputTarget::OcTimelineFind);
                            cx.notify();
                        }))
                        .child({
                            let guard = DropPasteGuard::new();
                            let bounds_slot = if find_focused {
                                view.ime_state.bounds_cell()
                            } else {
                                Rc::new(Cell::new(None))
                            };
                            SrxTextInput {
                                id: "oc-timeline-find",
                                guard: &guard,
                                text: &find_display,
                                placeholder: "Find in timeline...",
                                focused: find_focused,
                                fg: rgba8(chrome.fg_primary),
                                muted: rgba8(chrome.fg_muted),
                                caret_bg: rgba8(chrome.accent_primary),
                                bounds_slot,
                            }
                            .render()
                        }),
                )
                .when(!view.oc.timeline_find.is_empty(), |row| {
                    row.child(
                        div()
                            .id("thread-oc-find-clear")
                            .debug_selector(|| "thread-oc-find-clear".to_owned())
                            .flex_shrink_0()
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.oc.timeline_find.clear();
                                cx.notify();
                            }))
                            .child("Clear"),
                    )
                });
            el.child(bar)
        })
        .when(
            !kiosk && view.oc.rename_composer_open && view.oc.active_session_id.is_some(),
            |el| {
                let rename_focused = view.active_input == InputTarget::OcSessionRename;
                let rename_display = if rename_focused {
                    view.ime_state.display_with_preedit(&view.oc.rename_draft)
                } else {
                    view.oc.rename_draft.clone()
                };
                el.child(
                    div()
                        .id("thread-oc-rename-bar")
                        .debug_selector(|| "thread-oc-rename-bar".to_owned())
                        .w_full()
                        .max_w(px(760.0))
                        .mx_auto()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .px(px(pad))
                        .py_1()
                        .rounded(px(card_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .child(
                            div()
                                .id("thread-oc-rename-input")
                                .debug_selector(|| "thread-oc-rename-input".to_owned())
                                .flex_1()
                                .min_w_0()
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .border_1()
                                .border_color(surface_raised_rim_ref(
                                    rename_focused,
                                    theme_id,
                                    chrome,
                                ))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::OcSessionRename);
                                    cx.notify();
                                }))
                                .child({
                                    let guard = DropPasteGuard::new();
                                    let bounds_slot = if rename_focused {
                                        view.ime_state.bounds_cell()
                                    } else {
                                        Rc::new(Cell::new(None))
                                    };
                                    SrxTextInput {
                                        id: "oc-session-rename",
                                        guard: &guard,
                                        text: &rename_display,
                                        placeholder: "New session title...",
                                        focused: rename_focused,
                                        fg: rgba8(chrome.fg_primary),
                                        muted: rgba8(chrome.fg_muted),
                                        caret_bg: rgba8(chrome.accent_primary),
                                        bounds_slot,
                                    }
                                    .render()
                                }),
                        )
                        .child(
                            div()
                                .id("thread-oc-rename-save")
                                .debug_selector(|| "thread-oc-rename-save".to_owned())
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_selection))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.oc_submit_session_rename();
                                    cx.notify();
                                }))
                                .child("Save"),
                        )
                        .child(
                            div()
                                .id("thread-oc-rename-cancel")
                                .debug_selector(|| "thread-oc-rename-cancel".to_owned())
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.oc_close_rename_composer();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        ),
                )
            },
        )
        .when(
            !kiosk && view.oc.move_composer_open && view.oc.active_session_id.is_some(),
            |el| {
                let move_focused = view.active_input == InputTarget::OcSessionMove;
                let move_display = if move_focused {
                    view.ime_state.display_with_preedit(&view.oc.move_draft)
                } else {
                    view.oc.move_draft.clone()
                };
                el.child(
                    div()
                        .id("thread-oc-move-bar")
                        .debug_selector(|| "thread-oc-move-bar".to_owned())
                        .w_full()
                        .max_w(px(760.0))
                        .mx_auto()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .px(px(pad))
                        .py_1()
                        .rounded(px(card_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .child(
                            div()
                                .id("thread-oc-move-input")
                                .debug_selector(|| "thread-oc-move-input".to_owned())
                                .flex_1()
                                .min_w_0()
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .border_1()
                                .border_color(surface_raised_rim_ref(
                                    move_focused,
                                    theme_id,
                                    chrome,
                                ))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::OcSessionMove);
                                    cx.notify();
                                }))
                                .child({
                                    let guard = DropPasteGuard::new();
                                    let bounds_slot = if move_focused {
                                        view.ime_state.bounds_cell()
                                    } else {
                                        Rc::new(Cell::new(None))
                                    };
                                    SrxTextInput {
                                        id: "oc-session-move",
                                        guard: &guard,
                                        text: &move_display,
                                        placeholder: "Target repository id...",
                                        focused: move_focused,
                                        fg: rgba8(chrome.fg_primary),
                                        muted: rgba8(chrome.fg_muted),
                                        caret_bg: rgba8(chrome.accent_primary),
                                        bounds_slot,
                                    }
                                    .render()
                                }),
                        )
                        .child(
                            div()
                                .id("thread-oc-move-save")
                                .debug_selector(|| "thread-oc-move-save".to_owned())
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_selection))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.oc_submit_session_move();
                                    cx.notify();
                                }))
                                .child("Move"),
                        )
                        .child(
                            div()
                                .id("thread-oc-move-cancel")
                                .debug_selector(|| "thread-oc-move-cancel".to_owned())
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.oc_close_move_composer();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        ),
                )
            },
        )
        .when(!kiosk && view.oc.inbox.iter().any(|i| !i.consumed), |el| {
            el.child(render_oc_inbox_strip(view, pad, card_r, chip_r, border, cx))
        })
        .when(!kiosk && view.oc.revert_staged, |el| {
            el.child(
                div()
                    .id("thread-oc-revert-banner")
                    .debug_selector(|| "thread-oc-revert-banner".to_owned())
                    .w_full()
                    .max_w(px(760.0))
                    .mx_auto()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px(px(pad))
                    .py_1()
                    .rounded(px(card_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(border))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.status_warn))
                            .child("Shadow-Git revert staged"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id("thread-oc-revert-commit")
                                    .debug_selector(|| "thread-oc-revert-commit".to_owned())
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_on_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_revert(srx_proto::RevertPhaseDto::Commit);
                                        cx.notify();
                                    }))
                                    .child("Commit"),
                            )
                            .child(
                                div()
                                    .id("thread-oc-revert-clear")
                                    .debug_selector(|| "thread-oc-revert-clear".to_owned())
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_revert(srx_proto::RevertPhaseDto::Clear);
                                        cx.notify();
                                    }))
                                    .child("Clear"),
                            ),
                    ),
            )
        })
        .when_some(
            (!kiosk)
                .then(|| view.oc.last_export_json.as_ref().map(String::len))
                .flatten(),
            |el, bytes| {
                el.child(
                    div()
                        .id("thread-oc-export-banner")
                        .debug_selector(|| "thread-oc-export-banner".to_owned())
                        .w_full()
                        .max_w(px(760.0))
                        .mx_auto()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px(px(pad))
                        .py_1()
                        .rounded(px(card_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(border))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .child(format!("Sanitized snapshot exported ({bytes} B)")),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("thread-oc-export-import")
                                        .debug_selector(|| "thread-oc-export-import".to_owned())
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_selection))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(json) = this.oc.last_export_json.clone() {
                                                this.oc_import_session(json);
                                            }
                                            cx.notify();
                                        }))
                                        .child("Import Copy"),
                                )
                                .child(
                                    div()
                                        .id("thread-oc-export-dismiss")
                                        .debug_selector(|| "thread-oc-export-dismiss".to_owned())
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.oc.last_export_json = None;
                                            cx.notify();
                                        }))
                                        .child("Dismiss"),
                                ),
                        ),
                )
            },
        )
        .when_some(view.oc.btw_answer.clone(), |el, answer| {
            el.child(
                div()
                    .id("thread-btw-banner")
                    .debug_selector(|| "thread-btw-banner".to_owned())
                    .w_full()
                    .max_w(px(760.0))
                    .mx_auto()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px(px(pad))
                    .py_1()
                    .rounded(px(card_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(border))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(chrome.accent_primary))
                                    .child("[btw]"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(answer),
                            ),
                    )
                    .child(
                        div()
                            .id("thread-btw-dismiss")
                            .debug_selector(|| "thread-btw-dismiss".to_owned())
                            .flex_shrink_0()
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.oc.btw_answer = None;
                                cx.notify();
                            }))
                            .child("Dismiss"),
                    ),
            )
        })
        .when(!kiosk, |el| {
            let show_zero_backend = view.chat_backends.is_empty()
                && view.oc.nodes.is_empty()
                && view.chat_timeline.block_count() == 0;
            let has_chips = !view.chat_composer_model.chips().is_empty();
            let is_streaming = view.chat_composer_model.is_streaming();
            let onboarding_card = if show_zero_backend {
                let policy_note = if view.chat_egress_tier == srx_proto::EgressTier::AirgapLocal {
                    "AirgapLocal active — zero external calls until opt-in"
                } else {
                    "Select a local, cloud, or ACP backend"
                };
                Some(
                    div()
                        .id("workbench-onboarding-card")
                        .debug_selector(|| "workbench-onboarding-card".to_owned())
                        .w_full()
                        .max_w(px(760.0))
                        .mx_auto()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .p_4()
                        .rounded(px(card_r.max(10.0)))
                        .bg(rgba8(chrome.bg_elevated))
                        .when(theme_id.is_high_contrast(), |el| {
                            el.border_1().border_color(rgba8(border))
                        })
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .when(!is_empty_zero_backend, |el| {
                                    el.child(if let Some(brand_img) = sharbh_brand_icon_image() {
                                        img(brand_img)
                                            .w(px(20.0))
                                            .h(px(20.0))
                                            .rounded(px(5.0))
                                            .into_any_element()
                                    } else {
                                        icon("sharbh-mark", 18.0, chrome.accent_primary)
                                            .into_any_element()
                                    })
                                })
                                .child(
                                    div()
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child("Connect a backend to start"),
                                ),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(policy_note),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_2()
                                .child(
                                    div()
                                        .id("wb-onboard-local")
                                        .debug_selector(|| "wb-onboard-local".to_owned())
                                        .px_3()
                                        .py_1p5()
                                        .rounded(px(chip_r.max(6.0)))
                                        .bg(rgba8(chrome.bg_selection))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.refresh_chat_backends_live();
                                            this.status_message =
                                                "Probing local loopback models...".to_owned();
                                            cx.notify();
                                        }))
                                        .child("Connect Local Model"),
                                )
                                .child(
                                    div()
                                        .id("wb-onboard-cloud")
                                        .debug_selector(|| "wb-onboard-cloud".to_owned())
                                        .px_3()
                                        .py_1p5()
                                        .rounded(px(chip_r.max(6.0)))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.open_settings();
                                            this.status_message =
                                                "Configure a cloud API key and explicit egress opt-in in Settings."
                                                    .to_owned();
                                            cx.notify();
                                        }))
                                        .child("Add Cloud API Key"),
                                )
                                .child(
                                    div()
                                        .id("wb-onboard-acp")
                                        .debug_selector(|| "wb-onboard-acp".to_owned())
                                        .px_3()
                                        .py_1p5()
                                        .rounded(px(chip_r.max(6.0)))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.refresh_chat_backends_live();
                                            this.open_settings();
                                            this.status_message =
                                                "Scanning installed ACP CLIs...".to_owned();
                                            cx.notify();
                                        }))
                                        .child("Attach External ACP CLI"),
                                ),
                        ),
                )
            } else {
                None
            };
            let error_banner = view.last_chat_error.clone().map(|err| {
                let err_code = err.code;
                let allow_override = err.allow_local_secret_override;
                let turn_tag = err.turn_id.as_ref().map(|tid| format!("Turn {tid}"));
                div()
                    .id("workbench-chat-error-banner")
                    .debug_selector(|| "workbench-chat-error-banner".to_owned())
                    .w_full()
                    .max_w(px(760.0))
                    .mx_auto()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p(px(pad))
                    .rounded(px(card_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(chrome.status_warn))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .min_w_0()
                            .when_some(turn_tag, |row, tag| {
                                row.child(
                                    div()
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_elevated))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.status_warn))
                                        .child(tag),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(err.message),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .flex_shrink_0()
                            .when(allow_override, |row| {
                                row.child(
                                    div()
                                        .id("workbench-secret-override-local")
                                        .debug_selector(|| {
                                            "workbench-secret-override-local".to_owned()
                                        })
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.status_warn))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.bg_canvas))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.pending_secret_override = true;
                                            this.last_chat_error = None;
                                            this.submit_chat_composer_live();
                                            cx.notify();
                                        }))
                                        .child("Allow Once (Local Only)"),
                                )
                            })
                            .when(!allow_override, |row| {
                                row.child(
                                    div()
                                        .id("workbench-chat-error-action")
                                        .debug_selector(|| {
                                            "workbench-chat-error-action".to_owned()
                                        })
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.accent_primary))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.accent_on_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.execute_chat_error_recovery(err_code);
                                            cx.notify();
                                        }))
                                        .child(err_code.recovery_label()),
                                )
                            })
                            .child(
                                div()
                                    .id("workbench-chat-error-dismiss")
                                    .debug_selector(|| "workbench-chat-error-dismiss".to_owned())
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.last_chat_error = None;
                                        cx.notify();
                                    }))
                                    .child("Dismiss"),
                            ),
                    )
            });
            let inline_backend_strip = (!show_zero_backend && !view.chat_backends.is_empty()).then(|| {
                let active_backend_label = view
                    .selected_backend_id
                    .as_deref()
                    .and_then(|sel| view.chat_backends.iter().find(|b| b.profile_id == sel))
                    .map(|b| b.label.clone())
                    .or_else(|| view.chat_backends.first().map(|b| b.label.clone()))
                    .unwrap_or_else(|| "Select backend".to_owned());
                let chevron = if view.backend_picker_open {
                    "chevron-up"
                } else {
                    "chevron-down"
                };
                div()
                    .id("workbench-backend-strip")
                    .debug_selector(|| "workbench-backend-strip".to_owned())
                    .flex()
                    .flex_row()
                    .items_center()
                    .min_w_0()
                    .child(
                        div()
                            .id("workbench-backend-dropdown-trigger")
                            .debug_selector(|| "workbench-backend-dropdown-trigger".to_owned())
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1p5()
                            .max_w(px(280.0))
                            .min_w_0()
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(chip_r.max(6.0)))
                            .when(view.backend_picker_open, |el| {
                                el.bg(rgba8(chrome.bg_selection))
                            })
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .tooltip(hover_tooltip(
                                "Inference Backend",
                                "Choose local loopback or external ACP agent backend.",
                                chrome,
                                border,
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.backend_picker_open = !this.backend_picker_open;
                                if this.backend_picker_open {
                                    this.mode_picker_open = false;
                                }
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .id("workbench-trust-tier-badge")
                                    .debug_selector(|| "workbench-trust-tier-badge".to_owned())
                                    .flex_shrink_0()
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(crate::gpui_app::trust_tier_label(
                                        view.selected_backend_trust_tier(),
                                    )),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(active_backend_label),
                            )
                            .child(icon(chevron, 11.0, chrome.fg_muted)),
                    )
            });
            let backend_dropdown_menu =
                (view.backend_picker_open && !show_zero_backend && !view.chat_backends.is_empty())
                    .then(|| {
                        let mut menu = div()
                            .id("workbench-backend-dropdown-menu")
                            .debug_selector(|| "workbench-backend-dropdown-menu".to_owned())
                            .w_full()
                            .max_w(px(760.0))
                            .max_h(px(320.0))
                            .overflow_y_scroll()
                            .mx_auto()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .p_1p5()
                            .rounded(px(card_r.max(8.0)))
                            .bg(rgba8(chrome.bg_overlay))
                            .border_1()
                            .border_color(surface_raised_rim_ref(false, theme_id, chrome))
                            .when(
                                !theme_id.is_high_contrast()
                                    && allows_elevation_shadow_ref(theme_id),
                                |el| el.shadow_lg(),
                            );
                        let mut sorted_backends: Vec<_> = view.chat_backends.iter().collect();
                        sorted_backends.sort_by_key(|b| !b.available);
                        for backend in sorted_backends {
                            let profile_id = backend.profile_id.clone();
                            let selected =
                                view.selected_backend_id.as_deref() == Some(profile_id.as_str());
                            let dot_color = if backend.available {
                                chrome.status_pass
                            } else {
                                chrome.fg_muted
                            };
                            let tier_lbl = crate::gpui_app::trust_tier_label(backend.trust_tier);
                            menu = menu.child(
                                div()
                                    .id(SharedString::from(format!("wb-backend-{profile_id}")))
                                    .debug_selector(move || format!("wb-backend-{profile_id}"))
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .px_2()
                                    .py_1p5()
                                    .rounded(px(chip_r.max(6.0)))
                                    .when(selected, |el| el.bg(rgba8(chrome.bg_selection)))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener({
                                        let pid = backend.profile_id.clone();
                                        move |this, _, _, cx| {
                                            this.selected_backend_id = Some(pid.clone());
                                            this.pending_secret_override = false;
                                            this.backend_picker_open = false;
                                            cx.notify();
                                        }
                                    }))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .bg(rgba8(dot_color)),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .min_w_0()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_weight(if selected {
                                                                FontWeight::SEMIBOLD
                                                            } else {
                                                                FontWeight::MEDIUM
                                                            })
                                                            .text_color(rgba8(if selected {
                                                                chrome.accent_primary
                                                            } else {
                                                                chrome.fg_primary
                                                            }))
                                                            .child(backend.label.clone()),
                                                    )
                                                    .when_some(
                                                        backend.detail.clone(),
                                                        |col, detail| {
                                                            col.child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(rgba8(
                                                                        chrome.fg_muted,
                                                                    ))
                                                                    .truncate()
                                                                    .child(detail),
                                                            )
                                                        },
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1p5()
                                            .flex_shrink_0()
                                            .child(
                                                div()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(px(chip_r))
                                                    .bg(rgba8(chrome.bg_recessed))
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(tier_lbl),
                                            )
                                            .when(selected, |el| {
                                                el.child(icon("check", 12.0, chrome.accent_primary))
                                            }),
                                    ),
                            );
                        }
                        menu.child(
                            div()
                                .id("wb-backend-refresh")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r.max(6.0)))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.refresh_chat_backends_live();
                                    cx.notify();
                                }))
                                .child(icon("refresh", 11.0, chrome.fg_muted))
                                .child("Refresh backends"),
                        )
                    });
            let mode_dropdown_menu = (view.mode_picker_open && !view.shell.is_kiosk_tv()).then(|| {
                let modes: &[(&str, &str)] = &[
                    ("Build", "Edit files and run tools directly"),
                    ("Orchestrator", "Plan, delegate subtasks, and verify"),
                    ("Plan", "Read-only analysis and step plan"),
                    ("Fast", "Quick single-turn edits in Build mode"),
                    ("General", "Full tool access for broad tasks"),
                    ("Explore", "Read-only codebase inspection"),
                ];
                let mut menu = div()
                    .id("workbench-mode-dropdown-menu")
                    .debug_selector(|| "workbench-mode-dropdown-menu".to_owned())
                    .w_full()
                    .max_w(px(760.0))
                    .mx_auto()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .p_1p5()
                    .rounded(px(card_r.max(8.0)))
                    .bg(rgba8(chrome.bg_overlay))
                    .border_1()
                    .border_color(rgba8(border));
                for &(mode_name, desc) in modes {
                    let is_active = mode_label.eq_ignore_ascii_case(mode_name);
                    let id_slug = mode_name.to_ascii_lowercase();
                    menu = menu.child(
                        div()
                            .id(SharedString::from(format!("wb-mode-{id_slug}")))
                            .debug_selector(move || format!("wb-mode-{id_slug}"))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .px_2()
                            .py_1p5()
                            .rounded(px(chip_r.max(6.0)))
                            .when(is_active, |el| el.bg(rgba8(chrome.bg_selection)))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let _ = this.select_composer_mode(mode_name);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(if is_active {
                                                FontWeight::SEMIBOLD
                                            } else {
                                                FontWeight::MEDIUM
                                            })
                                            .text_color(rgba8(if is_active {
                                                chrome.accent_primary
                                            } else {
                                                chrome.fg_primary
                                            }))
                                            .child(mode_name),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_muted))
                                            .child(desc),
                                    ),
                            )
                            .when(is_active, |el| {
                                el.child(icon("check", 12.0, chrome.accent_primary))
                            }),
                    );
                }
                menu
            });
            let mut chips_row = div()
                .id("workbench-composer-chips")
                .debug_selector(|| "workbench-composer-chips".to_owned())
                .w_full()
                .max_w(px(760.0))
                .mx_auto()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_1();
            for chip in view.chat_composer_model.chips() {
                let chip_id = chip.id;
                let label = format!("{} ({} B) ×", chip.preview, chip.byte_len);
                chips_row = chips_row.child(
                    div()
                        .id(SharedString::from(format!("wb-chip-{chip_id}")))
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let _ = this.chat_composer_model.remove_chip(chip_id);
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            el.when_some(onboarding_card, |box_el, card| box_el.child(card))
                .when_some(error_banner, |box_el, banner| box_el.child(banner))
                .when(has_chips, |box_el| box_el.child(chips_row))
                .when_some(
                    render_oc_composer_assist(view, pad, card_r, chip_r, border, cx),
                    |box_el, assist| box_el.child(assist),
                )
                .when_some(mode_dropdown_menu, |box_el, menu| box_el.child(menu))
                .when_some(backend_dropdown_menu, |box_el, menu| box_el.child(menu))
            .child(
                div()
                    .w_full()
                    .max_w(px(760.0))
                    .mx_auto()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .px_3()
                    .py_2p5()
                    .rounded(px(card_r.max(10.0)))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(surface_raised_rim_ref(
                        composer_focused,
                        theme_id,
                        chrome,
                    ))
                    .when(
                        !theme_id.is_high_contrast() && allows_elevation_shadow_ref(theme_id),
                        |el| el.shadow_md(),
                    )
                    .child(
                        div()
                            .id("thread-composer-input")
                            .w_full()
                            .min_w_0()
                            .min_h(px(36.0))
                            .px_1()
                            .py_1()
                            .text_sm()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.focus_input(InputTarget::ChatComposer);
                                cx.notify();
                            }))
                            .child({
                                let guard = DropPasteGuard::new();
                                let bounds_slot = if composer_focused {
                                    view.ime_state.bounds_cell()
                                } else {
                                    Rc::new(Cell::new(None))
                                };
                                if composer_display.contains('\n') {
                                    let lines: Vec<&str> = composer_display.split('\n').collect();
                                    let skip = lines.len().saturating_sub(8);
                                    let visible = &lines[skip..];
                                    let last_idx = visible.len().saturating_sub(1);
                                    let mut stack = div().flex().flex_col().gap_0p5().w_full();
                                    for line in &visible[..last_idx] {
                                        stack = stack.child(
                                            div()
                                                .text_sm()
                                                .text_color(rgba8(chrome.fg_primary))
                                                .child((*line).to_owned()),
                                        );
                                    }
                                    stack
                                        .child(
                                            SrxTextInput {
                                                id: "chat-composer",
                                                guard: &guard,
                                                text: visible[last_idx],
                                                placeholder: "",
                                                focused: composer_focused,
                                                fg: rgba8(chrome.fg_primary),
                                                muted: rgba8(chrome.fg_muted),
                                                caret_bg: rgba8(chrome.accent_primary),
                                                bounds_slot,
                                            }
                                            .render(),
                                        )
                                        .into_any_element()
                                } else {
                                    SrxTextInput {
                                        id: "chat-composer",
                                        guard: &guard,
                                        text: &composer_display,
                                        placeholder: "Write a prompt, /plan, /orchestrator, /fast, or /btw ...",
                                        focused: composer_focused,
                                        fg: rgba8(chrome.fg_primary),
                                        muted: rgba8(chrome.fg_muted),
                                        caret_bg: rgba8(chrome.accent_primary),
                                        bounds_slot,
                                    }
                                    .render()
                                    .into_any_element()
                                }
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .pt_1()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .id("thread-composer-mode")
                                            .debug_selector(|| "thread-composer-mode".to_owned())
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1()
                                            .flex_shrink_0()
                                            .px_2()
                                            .py_1()
                                            .rounded(px(chip_r.max(6.0)))
                                            .bg(rgba8(chrome.bg_selection))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .tooltip(hover_tooltip(
                                                "Agent Mode",
                                                "Choose Build, Orchestrator, Plan, Fast, General, or Explore mode.",
                                                chrome,
                                                border,
                                            ))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.mode_picker_open = !this.mode_picker_open;
                                                if this.mode_picker_open {
                                                    this.backend_picker_open = false;
                                                }
                                                cx.notify();
                                            }))
                                            .child(mode_label)
                                            .child(icon(
                                                if view.mode_picker_open {
                                                    "chevron-up"
                                                } else {
                                                    "chevron-down"
                                                },
                                                11.0,
                                                chrome.accent_primary,
                                            )),
                                    )
                                    .when_some(inline_backend_strip, |row, strip| {
                                        row.child(
                                            div()
                                                .flex_shrink_0()
                                                .w(px(1.0))
                                                .h(px(14.0))
                                                .bg(rgba8(border)),
                                        )
                                        .child(strip)
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .flex_shrink_0()
                                    .gap_1p5()
                                    .when(view.oc.active_thread_id.is_some(), |el| {
                                        el.child(
                                            div()
                                                .id("thread-composer-steer")
                                                .debug_selector(|| {
                                                    "thread-composer-steer".to_owned()
                                                })
                                                .w(px(28.0))
                                                .h(px(28.0))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(chip_r.max(6.0)))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .cursor_pointer()
                                                .tooltip(hover_tooltip(
                                                    "Steer",
                                                    "Redirect the running thread with this instruction.",
                                                    chrome,
                                                    border,
                                                ))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this
                                                        .submit_composer_to_active_thread(
                                                            srx_proto::ThreadQueueMode::Steer,
                                                        )
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child(icon("compass", 14.0, chrome.fg_secondary)),
                                        )
                                        .child(
                                            div()
                                                .id("thread-composer-queue")
                                                .debug_selector(|| {
                                                    "thread-composer-queue".to_owned()
                                                })
                                                .w(px(28.0))
                                                .h(px(28.0))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(chip_r.max(6.0)))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .cursor_pointer()
                                                .tooltip(hover_tooltip(
                                                    "Queue",
                                                    "Append this prompt to run after the active turn.",
                                                    chrome,
                                                    border,
                                                ))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this
                                                        .submit_composer_to_active_thread(
                                                            srx_proto::ThreadQueueMode::Queue,
                                                        )
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child(icon("list", 14.0, chrome.fg_secondary)),
                                        )
                                    })
                                    .when(is_streaming, |row| {
                                        row.child(
                                            div()
                                                .id("thread-composer-stop")
                                                .debug_selector(|| {
                                                    "thread-composer-stop".to_owned()
                                                })
                                                .w(px(28.0))
                                                .h(px(28.0))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(chip_r.max(6.0)))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .border_1()
                                                .border_color(rgba8(border))
                                                .cursor_pointer()
                                                .tooltip(hover_tooltip(
                                                    "Stop",
                                                    "Cancel the active streaming agent turn.",
                                                    chrome,
                                                    border,
                                                ))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.cancel_active_chat_turn_live();
                                                    cx.notify();
                                                }))
                                                .child(icon("x", 14.0, chrome.status_warn)),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id("thread-composer-send")
                                            .debug_selector(|| "thread-composer-send".to_owned())
                                            .w(px(30.0))
                                            .h(px(28.0))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .rounded(px(chip_r.max(6.0)))
                                            .bg(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .tooltip(hover_tooltip(
                                                "Send",
                                                "Send the prompt to the selected agent backend.",
                                                chrome,
                                                border,
                                            ))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.submit_chat_composer_live();
                                                cx.notify();
                                            }))
                                            .child(icon(
                                                "arrow-up",
                                                14.0,
                                                chrome.accent_on_primary,
                                            )),
                                    ),
                            ),
                    ),
            )
            .when(
                !is_empty_thread
                    && view.oc.nodes.is_empty()
                    && view.chat_timeline.block_count() == 0,
                |box_el| {
                box_el.child(
                    div()
                        .id("thread-oc-dx-tip")
                        .debug_selector(|| "thread-oc-dx-tip".to_owned())
                        .w_full()
                        .max_w(px(760.0))
                        .mx_auto()
                        .px_1()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc.next_dx_tip();
                            cx.notify();
                        }))
                        .child(view.oc.current_dx_tip()),
                )
            })
        })
        .when(is_empty_thread, |el| el.child(div().flex_1().min_h(px(24.0))))
}

fn render_thread_card(
    view: &SharbhDesktopView,
    card: &ThreadCard,
    pad: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let selected = view.oc.selected_turn_id == Some(card.turn_id);
    let (kind_label, kind_glyph) = card_kind_meta(card.kind);
    let kiosk = view.shell.is_kiosk_tv();
    let turn_id = card.turn_id;

    let mut chips = div().flex().flex_row().flex_wrap().gap_1();
    for cid in &card.change_ids {
        let short = format_short_change_id(cid);
        chips = chips.child(
            div()
                .id(SharedString::from(format!("card-{turn_id}-cid-{short}")))
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(rgba8(chrome.accent_primary))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_inspector(Some(srx_kit::ToolId::Review));
                    cx.notify();
                }))
                .child(icon("sharbh-change-id", 11.0, chrome.accent_primary))
                .child(short),
        );
    }

    div()
        .id(SharedString::from(format!("thread-card-{turn_id}")))
        .flex()
        .flex_col()
        .gap_2()
        .p(px(pad))
        .rounded(px(card_r))
        .bg(rgba8(if selected {
            chrome.bg_selection
        } else {
            chrome.bg_elevated
        }))
        .border_1()
        .border_color(rgba8(surface_pane_border_ref(selected, theme_id, chrome)))
        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(kind_glyph, 12.0, chrome.accent_primary))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("{kind_label} · Turn {turn_id}")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_primary))
                                .child(card.title.clone()),
                        ),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id(SharedString::from(format!("thread-fork-{turn_id}")))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.fork_thread_at_card(turn_id, true).map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(icon("fork", 11.0, chrome.fg_muted))
                            .child("Fork"),
                    )
                }),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_secondary))
                .child(card.body.clone()),
        )
        .when(!card.change_ids.is_empty(), |el| el.child(chips))
}

/// Renders the `@` mention completion list, styled like the slash suggestions with
/// the selected row marked. Reuses the composer suggestion look with no new colours.
fn render_oc_mention_suggest(
    view: &SharbhDesktopView,
    candidates: &[String],
    sel: usize,
    pad: f32,
    card_r: f32,
    chip_r: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> gpui::AnyElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let mut row = div()
        .id("thread-oc-mention-suggest")
        .debug_selector(|| "thread-oc-mention-suggest".to_owned())
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_1()
        .px(px(pad))
        .py_1()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border));
    for (idx, cand) in candidates.iter().enumerate() {
        let selected = idx == sel;
        let label = cand.clone();
        row = row.child(
            div()
                .id(SharedString::from(format!("thread-oc-mention-item-{idx}")))
                .debug_selector(move || format!("thread-oc-mention-item-{idx}"))
                .px_2()
                .py_0p5()
                .rounded(px(chip_r))
                .bg(rgba8(if selected {
                    chrome.bg_selection
                } else {
                    chrome.bg_elevated
                }))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(rgba8(if selected {
                    chrome.accent_primary
                } else {
                    chrome.fg_secondary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.oc_apply_mention(idx);
                    cx.notify();
                }))
                .child(label),
        );
    }
    row.into_any_element()
}

/// Formats the thread header label, promoting to `Multiplayer Thread` when joined or peered.
#[cfg(test)]
pub(crate) fn thread_header_badge(
    peer_count: usize,
    in_call: bool,
    active_room_id: Option<&str>,
    active_worktree_id: &str,
    op_count: usize,
    open_comment_count: usize,
) -> String {
    let multiplayer = in_call || peer_count > 0;
    let thread_kind = if multiplayer {
        "Multiplayer Thread"
    } else {
        "Thread"
    };
    let scope_id = if multiplayer {
        active_room_id.unwrap_or(active_worktree_id)
    } else {
        active_worktree_id
    };
    format!("{thread_kind} · {scope_id} · {op_count} ops · {open_comment_count} open comments")
}

#[cfg(test)]
mod thread_header_tests {
    use super::thread_header_badge;

    #[test]
    fn thread_header_promotes_to_multiplayer_and_shows_active_room_id() {
        assert_eq!(
            thread_header_badge(0, false, None, "vwt-main", 2, 1),
            "Thread · vwt-main · 2 ops · 1 open comments"
        );
        assert_eq!(
            thread_header_badge(0, true, Some("room-7"), "vwt-main", 2, 1),
            "Multiplayer Thread · room-7 · 2 ops · 1 open comments"
        );
        assert_eq!(
            thread_header_badge(2, true, Some("room-7"), "vwt-main", 2, 1),
            "Multiplayer Thread · room-7 · 2 ops · 1 open comments"
        );
    }

    #[test]
    fn live_timeline_deduplicates_settled_prose_while_preserving_tool_and_thinking_rows() {
        use super::should_render_live_timeline_block;
        use crate::gpui::markdown::{MarkdownBlock, ToolRowStatus};

        let para = MarkdownBlock::Paragraph {
            text: "hello".to_owned(),
            links: Vec::new(),
        };
        let fence = MarkdownBlock::CodeFence {
            lang: "rust".to_owned(),
            synthetic_path: "snippet.rs",
            lines: Vec::new(),
        };
        let tool = MarkdownBlock::ToolRow {
            id: 1,
            turn_id: "t-1".to_owned(),
            call_id: "c-1".to_owned(),
            title: "bash".to_owned(),
            output: "ok".to_owned(),
            cas_digest: None,
            total_bytes: 2,
            expanded: false,
            status: ToolRowStatus::Ok,
        };
        let thinking = MarkdownBlock::ThinkingRow {
            id: 2,
            summary: "Thinking".to_owned(),
            body: "plan".to_owned(),
            expanded: false,
        };

        assert!(should_render_live_timeline_block(
            false, false, false, &para
        ));
        assert!(should_render_live_timeline_block(
            false, false, false, &fence
        ));
        assert!(should_render_live_timeline_block(
            false, false, false, &tool
        ));
        assert!(should_render_live_timeline_block(
            false, false, false, &thinking
        ));

        assert!(should_render_live_timeline_block(true, true, false, &para));
        assert!(should_render_live_timeline_block(true, true, false, &tool));
        assert!(should_render_live_timeline_block(true, false, true, &fence));

        assert!(!should_render_live_timeline_block(
            true, false, false, &para
        ));
        assert!(!should_render_live_timeline_block(
            true, false, false, &fence
        ));
        assert!(should_render_live_timeline_block(true, false, false, &tool));
        assert!(should_render_live_timeline_block(
            true, false, false, &thinking
        ));
    }
}
