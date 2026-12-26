//! Live `srxd` plugin catalog and fail-closed validated `UiSlotTree` renderer (`FF-169`, `INV-11b`).

use crate::gpui::assets::icon;
use crate::gpui::tokens::{chrome_border_ref, morph_card_radius_px, morph_chip_radius_px, rgba8};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_proto::{PluginLifecycleState, UiSlotNode, UiSlotTree};

const MAX_DISPLAY_TABLE_ROWS: usize = 32;
const DIGEST_PREFIX_CHARS: usize = 18;

fn spawn_plugin_rpc<T, F, A>(cx: &mut Context<'_, SharbhDesktopView>, work: F, apply: A)
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
    A: FnOnce(&mut SharbhDesktopView, T) + 'static,
{
    cx.spawn(async move |this, cx| {
        let out = cx.background_executor().spawn(async move { work() }).await;
        let _ = this.update(cx, |this, cx| {
            apply(this, out);
            this.refresh_daemon();
            cx.notify();
        });
    })
    .detach();
}

/// Returns only [`UiSlotTree`] entries that pass fail-closed `srx-kit` validation.
#[must_use]
pub fn validated_plugin_slots(slots: &[UiSlotTree]) -> Vec<&UiSlotTree> {
    slots
        .iter()
        .filter(|slot| srx_kit::validate_ui_slot_tree(slot).is_ok())
        .collect()
}

/// Computes a deterministic canonical capability-set SHA-256 digest over a plugin's sorted metadata.
#[must_use]
pub fn canonical_plugin_capability_digest(p: &srx_proto::PluginSummaryDto) -> String {
    let canonical = serde_json::json!({
        "bundle_cas_digest": p.bundle_cas_digest,
        "license_spdx": p.license_spdx,
        "plugin_id": p.plugin_id,
        "scope": p.scope,
        "source_uri": p.source_uri,
        "trust_rank": format!("{:?}", p.trust_rank),
    });
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, b"srx.plugin.capability_set.v1:");
    sha2::Digest::update(&mut hasher, canonical.to_string().as_bytes());
    let cap_hex: String = sha2::Digest::finalize(hasher)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{cap_hex}")
}

/// Renders the live `srxd` installed plugins and validated `UiSlotTree` section inside the inspector.
pub fn render_live_daemon_plugins_section(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let border = chrome_border_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let valid_slots = validated_plugin_slots(&live.plugin_slots);
    let rejected_slots = live.plugin_slots.len().saturating_sub(valid_slots.len());

    let mut col = div()
        .mt_2()
        .pt_2()
        .border_t_1()
        .border_color(rgba8(border))
        .flex()
        .flex_col()
        .gap_2();

    col = col.child(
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
                    .child(icon("package", 13.0, chrome.accent_primary))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("Live Daemon Plugins ({})", live.plugins.len())),
                    )
                    .when(live.plugins_safe_mode, |el| {
                        el.child(
                            div()
                                .px_1()
                                .py(gpui::px(1.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8(chrome.status_warn))
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.status_warn))
                                .child("SAFE MODE"),
                        )
                    }),
            )
            .child(
                div()
                    .id("insp-plugins-refresh")
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.refresh_daemon();
                        cx.notify();
                    }))
                    .child("Refresh"),
            ),
    );

    if live.plugins.is_empty() {
        col = col.child(
            div()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child(
                    "No live daemon plugins installed. Use srx plugin install to add WASI plugins.",
                ),
        );
    } else {
        let has_daemon = view.shell.daemon_state_dir().is_some();
        let safe_mode = live.plugins_safe_mode;
        for (idx, p) in live.plugins.iter().enumerate() {
            let state_col = match p.state {
                PluginLifecycleState::Active => chrome.status_pass,
                PluginLifecycleState::Quarantined | PluginLifecycleState::Revoked => {
                    chrome.status_fail
                }
                PluginLifecycleState::PendingApproval | PluginLifecycleState::Draining => {
                    chrome.status_warn
                }
                _ => chrome.fg_muted,
            };
            let digest_short: String = p
                .bundle_cas_digest
                .chars()
                .take(DIGEST_PREFIX_CHARS)
                .collect();
            let mut card = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_primary))
                                .child(p.plugin_id.clone()),
                        )
                        .child(
                            div()
                                .px_1()
                                .rounded(px(chip_r))
                                .border_1()
                                .border_color(rgba8(state_col))
                                .text_color(rgba8(state_col))
                                .child(p.state.as_str()),
                        ),
                )
                .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                    "{} · {} · CRL: {}",
                    p.license_spdx,
                    p.scope,
                    p.crl_state.as_cedar_str()
                )))
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("digest: {digest_short}")),
                );
            if !kiosk && has_daemon {
                let mut actions = div().flex().flex_row().items_center().gap_1().pt_1();
                if p.state == PluginLifecycleState::Active {
                    let pid_dis = p.plugin_id.clone();
                    let pid_rev = p.plugin_id.clone();
                    actions = actions
                        .child(
                            div()
                                .id(SharedString::from(format!("plug-dis-{idx}")))
                                .px_2()
                                .py(gpui::px(2.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let pid = pid_dis.clone();
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::UiDaemonBridge::new(dir)
                                                    .disable_plugin(&pid)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(r) => format!(
                                                        "Disabled plugin {} ({})",
                                                        r.plugin_id,
                                                        r.state.as_str()
                                                    ),
                                                    Err(e) => {
                                                        format!("Disable plugin failed: {e}")
                                                    }
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Disable"),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("plug-rev-{idx}")))
                                .px_2()
                                .py(gpui::px(2.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(chrome.status_fail))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.status_fail))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let pid = pid_rev.clone();
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::UiDaemonBridge::new(dir)
                                                    .revoke_plugin(&pid, "desktop-ui-revoke", 1)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(r) => format!(
                                                        "Revoked plugin {} ({})",
                                                        r.plugin_id,
                                                        r.state.as_str()
                                                    ),
                                                    Err(e) => {
                                                        format!("Revoke plugin failed: {e}")
                                                    }
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Revoke"),
                        );
                } else if matches!(
                    p.state,
                    PluginLifecycleState::Disabled
                        | PluginLifecycleState::Dormant
                        | PluginLifecycleState::PendingApproval
                ) {
                    if !safe_mode
                        && matches!(
                            p.state,
                            PluginLifecycleState::Dormant | PluginLifecycleState::PendingApproval
                        )
                    {
                        let pid_app = p.plugin_id.clone();
                        let digest_app = p.bundle_cas_digest.clone();
                        let cap_digest_app = canonical_plugin_capability_digest(p);
                        actions = actions.child(
                            div()
                                .id(SharedString::from(format!("plug-app-{idx}")))
                                .px_2()
                                .py(gpui::px(2.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(chrome.accent_primary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let Some(root) = this.workspace.root.as_ref() else {
                                            this.status_message =
                                                "Approve plugin failed: no active workspace root"
                                                    .to_owned();
                                            cx.notify();
                                            return;
                                        };
                                        let repo_root_hash_hex =
                                            blake3::hash(root.to_string_lossy().as_bytes())
                                                .to_hex()
                                                .to_string();
                                        let req = srx_proto::PluginApproveReq {
                                            repo_root_hash_hex,
                                            plugin_id: pid_app.clone(),
                                            bundle_cas_digest: digest_app.clone(),
                                            capability_set_sha256: cap_digest_app.clone(),
                                            signer_key_pin: None,
                                            approval_surface: srx_proto::SurfaceKind::DesktopGui,
                                            approved_by: "operator".to_owned(),
                                            principal_kind: "User".to_owned(),
                                        };
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::UiDaemonBridge::new(dir)
                                                    .approve_plugin(&req)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(r) => format!(
                                                        "Approved plugin {} ({})",
                                                        r.plugin_id,
                                                        r.state.as_str()
                                                    ),
                                                    Err(e) => {
                                                        format!("Approve plugin failed: {e}")
                                                    }
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Approve"),
                        );
                    }
                    if !safe_mode {
                        let pid_en = p.plugin_id.clone();
                        actions = actions.child(
                            div()
                                .id(SharedString::from(format!("plug-en-{idx}")))
                                .px_2()
                                .py(gpui::px(2.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(chrome.status_pass))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.status_pass))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let pid = pid_en.clone();
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::UiDaemonBridge::new(dir)
                                                    .enable_plugin(&pid)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(r) => format!(
                                                        "Enabled plugin {} ({})",
                                                        r.plugin_id,
                                                        r.state.as_str()
                                                    ),
                                                    Err(e) => {
                                                        format!("Enable plugin failed: {e}")
                                                    }
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Enable"),
                        );
                    }
                    let pid_rev = p.plugin_id.clone();
                    let pid_rm = p.plugin_id.clone();
                    actions = actions
                        .child(
                            div()
                                .id(SharedString::from(format!("plug-rev-{idx}")))
                                .px_2()
                                .py(gpui::px(2.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(chrome.status_fail))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.status_fail))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let pid = pid_rev.clone();
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::UiDaemonBridge::new(dir)
                                                    .revoke_plugin(&pid, "desktop-ui-revoke", 1)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(r) => format!(
                                                        "Revoked plugin {} ({})",
                                                        r.plugin_id,
                                                        r.state.as_str()
                                                    ),
                                                    Err(e) => {
                                                        format!("Revoke plugin failed: {e}")
                                                    }
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Revoke"),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("plug-rm-{idx}")))
                                .px_2()
                                .py(gpui::px(2.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let pid = pid_rm.clone();
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::UiDaemonBridge::new(dir)
                                                    .remove_plugin(&pid)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(r) => format!(
                                                        "Removed plugin {} ({})",
                                                        r.plugin_id,
                                                        r.state.as_str()
                                                    ),
                                                    Err(e) => {
                                                        format!("Remove plugin failed: {e}")
                                                    }
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Remove"),
                        );
                } else if matches!(
                    p.state,
                    PluginLifecycleState::Revoked | PluginLifecycleState::Quarantined
                ) {
                    let pid_rm = p.plugin_id.clone();
                    actions = actions.child(
                        div()
                            .id(SharedString::from(format!("plug-rm-{idx}")))
                            .px_2()
                            .py(gpui::px(2.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.fg_secondary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(dir) = this.shell.daemon_state_dir() {
                                    let pid = pid_rm.clone();
                                    spawn_plugin_rpc(
                                        cx,
                                        move || {
                                            crate::daemon::UiDaemonBridge::new(dir)
                                                .remove_plugin(&pid)
                                        },
                                        |this, res| {
                                            this.status_message = match res {
                                                Ok(r) => format!(
                                                    "Removed plugin {} ({})",
                                                    r.plugin_id,
                                                    r.state.as_str()
                                                ),
                                                Err(e) => {
                                                    format!("Remove plugin failed: {e}")
                                                }
                                            };
                                        },
                                    );
                                }
                            }))
                            .child("Remove"),
                    );
                }
                card = card.child(actions);
            }
            col = col.child(card);
        }
    }

    col = col.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .pt_1()
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!("Live UI Slots ({})", valid_slots.len())),
            )
            .when(rejected_slots > 0, |el| {
                el.child(
                    div()
                        .text_color(rgba8(chrome.status_warn))
                        .child(format!("{rejected_slots} rejected")),
                )
            }),
    );

    if valid_slots.is_empty() {
        col = col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No active plugin UI slots."),
        );
    } else {
        for (slot_idx, slot) in valid_slots.iter().enumerate() {
            let mut card = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_primary))
                                .child(slot.title.clone()),
                        )
                        .child(
                            div()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(slot.slot_id.clone()),
                        ),
                )
                .child(
                    div()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(format!("[{}]", slot.plugin_id)),
                );

            for (node_idx, node) in slot.nodes.iter().enumerate() {
                card = card.child(render_slot_node(
                    slot.plugin_id.as_str(),
                    slot.slot_id.as_str(),
                    slot_idx,
                    node_idx,
                    node,
                    kiosk,
                    chrome,
                    border,
                    card_r,
                    chip_r,
                    cx,
                ));
            }
            col = col.child(card);
        }
    }

    col
}

#[allow(clippy::too_many_arguments)]
fn render_slot_node(
    plugin_id: &str,
    slot_id: &str,
    slot_idx: usize,
    node_idx: usize,
    node: &UiSlotNode,
    kiosk: bool,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    card_r: f32,
    chip_r: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> gpui::AnyElement {
    match node {
        UiSlotNode::Heading(text) => div()
            .pt_1()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgba8(chrome.fg_primary))
            .child(text.clone())
            .into_any_element(),
        UiSlotNode::Text(text) => div()
            .text_color(rgba8(chrome.fg_secondary))
            .child(text.clone())
            .into_any_element(),
        UiSlotNode::StatusRow {
            icon_id,
            label,
            value,
        } => div()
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
                    .gap_1()
                    .child(icon(icon_id, 12.0, chrome.accent_primary))
                    .child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(label.clone()),
                    ),
            )
            .child(
                div()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(value.clone()),
            )
            .into_any_element(),
        UiSlotNode::KeyValue { key, value } => div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(div().text_color(rgba8(chrome.fg_muted)).child(key.clone()))
            .child(
                div()
                    .text_color(rgba8(chrome.fg_primary))
                    .child(value.clone()),
            )
            .into_any_element(),
        UiSlotNode::Table { headers, rows } => {
            let mut tbl = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_1()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(border));
            if !headers.is_empty() {
                tbl = tbl.child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(headers.join(" · ")),
                );
            }
            for row in rows.iter().take(MAX_DISPLAY_TABLE_ROWS) {
                tbl = tbl.child(
                    div()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(row.join(" · ")),
                );
            }
            if rows.len() > MAX_DISPLAY_TABLE_ROWS {
                tbl = tbl.child(div().text_color(rgba8(chrome.fg_muted)).child(format!(
                    "... {} more row(s)",
                    rows.len().saturating_sub(MAX_DISPLAY_TABLE_ROWS)
                )));
            }
            tbl.into_any_element()
        }
        UiSlotNode::Diagnostic {
            severity,
            code,
            message,
        } => {
            let sev_lower = severity.to_ascii_lowercase();
            let sev_col = if sev_lower == "error" || sev_lower == "fail" {
                chrome.status_fail
            } else if sev_lower == "warn" || sev_lower == "warning" {
                chrome.status_warn
            } else {
                chrome.accent_primary
            };
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap_1()
                .child(
                    div()
                        .px_1()
                        .rounded(px(chip_r))
                        .border_1()
                        .border_color(rgba8(sev_col))
                        .text_color(rgba8(sev_col))
                        .child(format!("[{code}]")),
                )
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(message.clone()),
                )
                .into_any_element()
        }
        UiSlotNode::ActionButton {
            action_id,
            label,
            destructive,
        } => {
            let accent = if *destructive {
                chrome.status_fail
            } else {
                chrome.accent_primary
            };
            if kiosk {
                div()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("{label} (read-only)"))
                    .into_any_element()
            } else {
                let pid = plugin_id.to_owned();
                let sid = slot_id.to_owned();
                let aid = action_id.clone();
                div()
                    .id(SharedString::from(format!(
                        "slot-act-{slot_idx}-{node_idx}"
                    )))
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(accent))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgba8(accent))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let Some(dir) = this.shell.daemon_state_dir() else {
                            this.status_message =
                                format!("Plugin action failed: daemon disconnected ({pid}::{aid})");
                            cx.notify();
                            return;
                        };
                        let req = srx_proto::PluginUiSlotActionReq {
                            plugin_id: pid.clone(),
                            slot_id: sid.clone(),
                            action_id: aid.clone(),
                            payload_json: None,
                        };
                        let pid_err = pid.clone();
                        let aid_err = aid.clone();
                        spawn_plugin_rpc(
                            cx,
                            move || {
                                crate::daemon::UiDaemonBridge::new(dir).plugin_slot_action(&req)
                            },
                            move |this, res| {
                                this.status_message = match res {
                                    Ok(resp) => {
                                        if resp.message.is_empty() {
                                            format!(
                                                "Plugin action {}::{} ({})",
                                                resp.plugin_id,
                                                resp.action_id,
                                                if resp.accepted { "ok" } else { "rejected" }
                                            )
                                        } else {
                                            resp.message
                                        }
                                    }
                                    Err(e) => {
                                        format!("Plugin action failed ({pid_err}::{aid_err}): {e}")
                                    }
                                };
                            },
                        );
                    }))
                    .child(label.clone())
                    .into_any_element()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_plugin_capability_digest_is_deterministic_and_sensitive_to_trust_and_scope() {
        let mut p = srx_proto::PluginSummaryDto {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:11".to_owned(),
            scope: "TrustedRepoHead".to_owned(),
            state: PluginLifecycleState::PendingApproval,
            trust_rank: srx_proto::TrustRank::OperatorSigned,
            license_spdx: "Apache-2.0".to_owned(),
            source_uri: "https://example.invalid/acme-lint".to_owned(),
            tap_id: None,
            crl_state: srx_proto::PluginCrlState::Fresh,
        };
        let d1 = canonical_plugin_capability_digest(&p);
        let d2 = canonical_plugin_capability_digest(&p);
        assert_eq!(d1, d2);
        assert!(d1.starts_with("sha256:"));
        assert_eq!(d1.len(), "sha256:".len() + 64);

        p.scope = "UntrustedExternal".to_owned();
        let d_scope = canonical_plugin_capability_digest(&p);
        assert_ne!(d1, d_scope);

        p.trust_rank = srx_proto::TrustRank::UntrustedExternal;
        let d_trust = canonical_plugin_capability_digest(&p);
        assert_ne!(d_scope, d_trust);
    }
}
