//! Live `srxd` plugin catalog and fail-closed validated `UiSlotTree` renderer (`FF-169`, `INV-11b`).

use crate::gpui::assets::icon;
use crate::gpui::tokens::{morph_card_radius_px, morph_chip_radius_px, rgba8, surface_divider_ref};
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
    let border = surface_divider_ref(theme_id, chrome);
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

    let roam_active = view.roam.plugins.iter().filter(|p| p.enabled).count();
    let roam_off = view.roam.plugins.len().saturating_sub(roam_active);
    let roam_req = view.roam.plugins.iter().filter(|p| p.required).count();
    let mut roam_card = div()
        .mt_2()
        .p_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_elevated))
        .border_1()
        .border_color(rgba8(border))
        .flex()
        .flex_col()
        .gap_1();
    roam_card = roam_card.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "Roam Built-in & Local Plugins ({} active / {} off / {} required)",
                        roam_active, roam_off, roam_req
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .child(
                        div()
                            .id("roam-plugins-guide-btn")
                            .px_2()
                            .py(gpui::px(2.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(dir) = this.shell.daemon_state_dir() {
                                    let req = srx_proto::RoamDocsReq {
                                        doc: Some("roam.plugins".to_owned()),
                                        outline: false,
                                        section: None,
                                    };
                                    spawn_plugin_rpc(
                                        cx,
                                        move || {
                                            crate::daemon::DesktopDaemonClient::new(dir)
                                                .roam_docs_read(&req)
                                        },
                                        |this, res| match res {
                                            Ok(resp) => {
                                                this.roam.active_doc_id =
                                                    Some("roam.plugins".to_owned());
                                                this.roam.active_doc_outline = false;
                                                this.roam.active_doc_section = None;
                                                this.roam.active_doc_resp = Some(resp);
                                            }
                                            Err(e) => {
                                                this.status_message =
                                                    format!("Roam plugins guide failed: {e}");
                                            }
                                        },
                                    );
                                }
                            }))
                            .child("Plugins Guide"),
                    )
                    .child(
                        div()
                            .id("roam-apps-guide-btn")
                            .px_2()
                            .py(gpui::px(2.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(dir) = this.shell.daemon_state_dir() {
                                    let req = srx_proto::RoamDocsReq {
                                        doc: Some("roam.apps".to_owned()),
                                        outline: false,
                                        section: None,
                                    };
                                    spawn_plugin_rpc(
                                        cx,
                                        move || {
                                            crate::daemon::DesktopDaemonClient::new(dir)
                                                .roam_docs_read(&req)
                                        },
                                        |this, res| match res {
                                            Ok(resp) => {
                                                this.roam.active_doc_id =
                                                    Some("roam.apps".to_owned());
                                                this.roam.active_doc_outline = false;
                                                this.roam.active_doc_section = None;
                                                this.roam.active_doc_resp = Some(resp);
                                            }
                                            Err(e) => {
                                                this.status_message =
                                                    format!("Roam apps guide failed: {e}");
                                            }
                                        },
                                    );
                                }
                            }))
                            .child("Apps Guide"),
                    )
                    .child(
                        div()
                            .id("roam-places-guide-btn")
                            .px_2()
                            .py(gpui::px(2.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(dir) = this.shell.daemon_state_dir() {
                                    let req = srx_proto::RoamDocsReq {
                                        doc: Some("roam.places".to_owned()),
                                        outline: false,
                                        section: None,
                                    };
                                    spawn_plugin_rpc(
                                        cx,
                                        move || {
                                            crate::daemon::DesktopDaemonClient::new(dir)
                                                .roam_docs_read(&req)
                                        },
                                        |this, res| match res {
                                            Ok(resp) => {
                                                this.roam.active_doc_id =
                                                    Some("roam.places".to_owned());
                                                this.roam.active_doc_outline = false;
                                                this.roam.active_doc_section = None;
                                                this.roam.active_doc_resp = Some(resp);
                                            }
                                            Err(e) => {
                                                this.status_message =
                                                    format!("Roam places guide failed: {e}");
                                            }
                                        },
                                    );
                                }
                            }))
                            .child("Places Guide"),
                    )
                    .child(
                        div()
                            .id("roam-all-docs-btn")
                            .px_2()
                            .py(gpui::px(2.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(dir) = this.shell.daemon_state_dir() {
                                    let req = srx_proto::RoamDocsReq {
                                        doc: None,
                                        outline: false,
                                        section: None,
                                    };
                                    spawn_plugin_rpc(
                                        cx,
                                        move || {
                                            crate::daemon::DesktopDaemonClient::new(dir)
                                                .roam_docs_read(&req)
                                        },
                                        |this, res| match res {
                                            Ok(resp) => {
                                                this.roam.active_doc_id = Some("index".to_owned());
                                                this.roam.active_doc_outline = false;
                                                this.roam.active_doc_section = None;
                                                this.roam.active_doc_resp = Some(resp);
                                            }
                                            Err(e) => {
                                                this.status_message =
                                                    format!("Roam docs index failed: {e}");
                                            }
                                        },
                                    );
                                }
                            }))
                            .child("All Docs"),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("roam-plugins-apply")
                                .px_2()
                                .py(gpui::px(2.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::DesktopDaemonClient::new(dir)
                                                    .roam_plugin_apply()
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(r) => format!(
                                                        "Roam apply: active={} off={} shadowed={} refused={}",
                                                        r.active_count,
                                                        r.off_count,
                                                        r.shadowed_count,
                                                        r.refused_count
                                                    ),
                                                    Err(e) => format!("Roam apply failed: {e}"),
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Apply"),
                        )
                    }),
            ),
    );
    roam_card = roam_card.child(
        div()
            .text_xs()
            .text_color(rgba8(chrome.fg_muted))
            .child(format!(
                "Places: {} · Pending Inbox: {} · Chat Mode: {:?} · Onboarding: {}/12",
                view.roam.workspace.places.len(),
                view.roam.pending_inbox_count(),
                view.roam.workspace.chat_mode,
                view.roam
                    .workspace
                    .onboarding
                    .current_step
                    .saturating_add(1)
                    .min(12)
            )),
    );
    for (idx, p) in view
        .roam
        .plugins
        .iter()
        .take(MAX_DISPLAY_TABLE_ROWS)
        .enumerate()
    {
        let pname = p.name.clone();
        let pname_doc = p.name.clone();
        let next_enabled = !p.enabled;
        let state_lbl = if p.required {
            "Required"
        } else if p.enabled {
            "Disable"
        } else {
            "Enable"
        };
        let mut notes = Vec::new();
        if let Some(reason) = p.reason.as_deref().filter(|r| !r.trim().is_empty()) {
            notes.push(reason.to_owned());
        }
        for w in &p.warnings {
            if !w.trim().is_empty() {
                notes.push(w.clone());
            }
        }
        let note_str = notes.join("; ");
        roam_card = roam_card.child(
            div()
                .flex()
                .flex_col()
                .gap(gpui::px(2.0))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!(
                                    "{} — {} [{:?} · {:?}]",
                                    p.name, p.title, p.source, p.verdict
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id(SharedString::from(format!("roam-plugin-docs-{idx}")))
                                        .px_2()
                                        .py(gpui::px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .border_1()
                                        .border_color(rgba8(border))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(dir) = this.shell.daemon_state_dir() {
                                                let doc_name = pname_doc.clone();
                                                let req = srx_proto::RoamDocsReq {
                                                    doc: Some(doc_name.clone()),
                                                    outline: false,
                                                    section: None,
                                                };
                                                spawn_plugin_rpc(
                                                    cx,
                                                    move || {
                                                        crate::daemon::DesktopDaemonClient::new(dir)
                                                            .roam_docs_read(&req)
                                                    },
                                                    move |this, res| match res {
                                                        Ok(resp) => {
                                                            this.roam.active_doc_id =
                                                                Some(doc_name);
                                                            this.roam.active_doc_outline = false;
                                                            this.roam.active_doc_section = None;
                                                            this.roam.active_doc_resp = Some(resp);
                                                        }
                                                        Err(e) => {
                                                            this.status_message = format!(
                                                                "Roam docs load failed: {e}"
                                                            );
                                                        }
                                                    },
                                                );
                                            }
                                        }))
                                        .child("Docs"),
                                )
                                .when(
                                    !kiosk
                                        && !p.required
                                        && !matches!(
                                            p.verdict,
                                            srx_proto::RoamPluginVerdict::Refused
                                                | srx_proto::RoamPluginVerdict::RefusedStillRunning
                                                | srx_proto::RoamPluginVerdict::Shadowed
                                        ),
                                    |el| {
                                        el.child(
                                            div()
                                                .id(SharedString::from(format!(
                                                    "roam-plugin-toggle-{idx}"
                                                )))
                                                .px_2()
                                                .py(gpui::px(1.0))
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .border_1()
                                                .border_color(rgba8(border))
                                                .text_xs()
                                                .text_color(rgba8(chrome.fg_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let _ = this.toggle_roam_plugin_live(
                                                        &pname,
                                                        next_enabled,
                                                    );
                                                    cx.notify();
                                                }))
                                                .child(state_lbl),
                                        )
                                    },
                                )
                                .when(p.required, |el| {
                                    el.child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_muted))
                                            .child("Required"),
                                    )
                                }),
                        ),
                )
                .when(!note_str.is_empty(), |el| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.status_warn))
                            .child(note_str),
                    )
                }),
        );
    }
    if let Some(doc_resp) = &view.roam.active_doc_resp {
        let doc_label = view
            .roam
            .active_doc_id
            .clone()
            .unwrap_or_else(|| "index".to_owned());
        let doc_toggle_id = doc_label.clone();
        let next_outline = !view.roam.active_doc_outline;
        let preview: String = doc_resp.body.chars().take(600).collect();
        let mut doc_card = div()
            .mt_1()
            .p_2()
            .rounded(px(chip_r))
            .bg(rgba8(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8(border))
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("Roam Doc Reader: {doc_label}")),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_1()
                            .when(doc_label != "index", |el| {
                                el.child(
                                    div()
                                        .id("roam-doc-toggle-outline")
                                        .px_2()
                                        .py(gpui::px(1.0))
                                        .rounded(px(chip_r))
                                        .border_1()
                                        .border_color(rgba8(border))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(dir) = this.shell.daemon_state_dir() {
                                                let req = srx_proto::RoamDocsReq {
                                                    doc: Some(doc_toggle_id.clone()),
                                                    outline: next_outline,
                                                    section: None,
                                                };
                                                spawn_plugin_rpc(
                                                    cx,
                                                    move || {
                                                        crate::daemon::DesktopDaemonClient::new(dir)
                                                            .roam_docs_read(&req)
                                                    },
                                                    move |this, res| match res {
                                                        Ok(resp) => {
                                                            this.roam.active_doc_outline =
                                                                next_outline;
                                                            this.roam.active_doc_section = None;
                                                            this.roam.active_doc_resp = Some(resp);
                                                        }
                                                        Err(e) => {
                                                            this.status_message = format!(
                                                                "Roam doc toggle failed: {e}"
                                                            );
                                                        }
                                                    },
                                                );
                                            }
                                        }))
                                        .child(if view.roam.active_doc_outline {
                                            "Full"
                                        } else {
                                            "Outline"
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .id("roam-doc-close")
                                    .px_2()
                                    .py(gpui::px(1.0))
                                    .rounded(px(chip_r))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.roam.active_doc_id = None;
                                        this.roam.active_doc_outline = false;
                                        this.roam.active_doc_section = None;
                                        this.roam.active_doc_resp = None;
                                        cx.notify();
                                    }))
                                    .child("Close"),
                            ),
                    ),
            );
        if !doc_resp.docs.is_empty() {
            let mut idx_row = div().flex().flex_row().flex_wrap().gap_1();
            for (d_idx, entry) in doc_resp.docs.iter().take(8).enumerate() {
                let target_id = entry.id.clone();
                let target_label = entry.id.clone();
                let is_active = view.roam.active_doc_id.as_deref() == Some(entry.id.as_str());
                idx_row = idx_row.child(
                    div()
                        .id(SharedString::from(format!("roam-doc-idx-{d_idx}")))
                        .px_2()
                        .py(gpui::px(1.0))
                        .rounded(px(chip_r))
                        .bg(rgba8(if is_active {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(if is_active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(dir) = this.shell.daemon_state_dir() {
                                let req = srx_proto::RoamDocsReq {
                                    doc: Some(target_id.clone()),
                                    outline: false,
                                    section: None,
                                };
                                let chosen = target_id.clone();
                                spawn_plugin_rpc(
                                    cx,
                                    move || {
                                        crate::daemon::DesktopDaemonClient::new(dir)
                                            .roam_docs_read(&req)
                                    },
                                    move |this, res| match res {
                                        Ok(resp) => {
                                            this.roam.active_doc_id = Some(chosen);
                                            this.roam.active_doc_outline = false;
                                            this.roam.active_doc_section = None;
                                            this.roam.active_doc_resp = Some(resp);
                                        }
                                        Err(e) => {
                                            this.status_message =
                                                format!("Roam doc load failed: {e}");
                                        }
                                    },
                                );
                            }
                        }))
                        .child(target_label),
                );
            }
            doc_card = doc_card.child(idx_row);
        }
        for (h_idx, h) in doc_resp.headings.iter().take(8).enumerate() {
            let sec_text = h.trim_start_matches('#').trim().to_owned();
            let doc_for_sec = doc_label.clone();
            let sec_active = view.roam.active_doc_section.as_deref() == Some(sec_text.as_str());
            doc_card = doc_card.child(
                div()
                    .id(SharedString::from(format!("roam-doc-sec-{h_idx}")))
                    .text_xs()
                    .text_color(rgba8(if sec_active {
                        chrome.accent_primary
                    } else {
                        chrome.fg_secondary
                    }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let req = srx_proto::RoamDocsReq {
                                doc: Some(doc_for_sec.clone()),
                                outline: false,
                                section: Some(sec_text.clone()),
                            };
                            let chosen_sec = sec_text.clone();
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir)
                                        .roam_docs_read(&req)
                                },
                                move |this, res| match res {
                                    Ok(resp) => {
                                        this.roam.active_doc_outline = false;
                                        this.roam.active_doc_section = Some(chosen_sec);
                                        this.roam.active_doc_resp = Some(resp);
                                    }
                                    Err(e) => {
                                        this.status_message =
                                            format!("Roam doc section load failed: {e}");
                                    }
                                },
                            );
                        }
                    }))
                    .child(h.clone()),
            );
        }
        if !preview.is_empty() {
            doc_card = doc_card.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(preview),
            );
        }
        roam_card = roam_card.child(doc_card);
    }
    col = col.child(roam_card);

    let mut ws_card = div()
        .mt_1()
        .p_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_elevated))
        .border_1()
        .border_color(rgba8(border))
        .flex()
        .flex_col()
        .gap_2();
    ws_card = ws_card.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child("Roam Workspace (Inbox, Info, Onboarding)"),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .child(
                        div()
                            .id("roam-toggle-chat-mode")
                            .px_2()
                            .py(gpui::px(1.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.shell.is_kiosk_tv() {
                                    let (next, mode_str) = match this.roam.workspace.chat_mode {
                                        srx_proto::RoamChatMode::Auto => {
                                            (srx_proto::RoamChatMode::People, "people")
                                        }
                                        srx_proto::RoamChatMode::People => {
                                            (srx_proto::RoamChatMode::Agent, "agent")
                                        }
                                        srx_proto::RoamChatMode::Agent => {
                                            (srx_proto::RoamChatMode::Auto, "auto")
                                        }
                                    };
                                    this.roam.set_chat_mode(next);
                                    this.settings_desk.model.roam_chat_mode_default =
                                        mode_str.to_owned();
                                    this.persist_settings_to_daemon();
                                    this.status_message = format!("Roam chat mode: {next:?}");
                                    cx.notify();
                                }
                            }))
                            .child(match view.roam.workspace.chat_mode {
                                srx_proto::RoamChatMode::Auto => "Mode: Auto",
                                srx_proto::RoamChatMode::People => "Mode: People",
                                srx_proto::RoamChatMode::Agent => "Mode: Agent",
                            }),
                    )
                    .child(
                        div()
                            .id("roam-toggle-show-all-things")
                            .px_2()
                            .py(gpui::px(1.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.roam.toggle_show_all_things();
                                if !this.shell.is_kiosk_tv() {
                                    this.settings_desk.model.roam_show_all_things =
                                        this.roam.workspace.show_all_things;
                                    this.persist_settings_to_daemon();
                                }
                                this.refresh_roam_from_daemon();
                                cx.notify();
                            }))
                            .child(if view.roam.workspace.show_all_things {
                                "Show All"
                            } else {
                                "Content First"
                            }),
                    )
                    .child(
                        div()
                            .id("roam-toggle-show-archived")
                            .px_2()
                            .py(gpui::px(1.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.roam.toggle_show_archived_places();
                                this.refresh_roam_from_daemon();
                                cx.notify();
                            }))
                            .child(if view.roam.show_archived_places {
                                "Hide Archived"
                            } else {
                                "Show Archived"
                            }),
                    ),
            ),
    );
    if !view.roam.reclaimed_prompts.is_empty() {
        ws_card = ws_card.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .p_1()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(chrome.status_warn))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.status_warn))
                        .child(format!(
                            "ReturnsDoc reclaimed {} prompt(s)",
                            view.roam.reclaimed_prompts.len()
                        )),
                )
                .child(
                    div()
                        .id("roam-returns-clear")
                        .px_2()
                        .py(gpui::px(1.0))
                        .rounded(px(chip_r))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.roam.reclaimed_prompts.clear();
                            cx.notify();
                        }))
                        .child("Clear"),
                ),
        );
    }
    let mut places_row = div().flex().flex_row().flex_wrap().items_center().gap_1();
    for (p_idx, p) in view.roam.workspace.places.iter().take(12).enumerate() {
        let active = view.roam.workspace.active_place_id == p.place_id;
        let pid = p.place_id.clone();
        places_row = places_row.child(
            div()
                .id(SharedString::from(format!("roam-place-chip-{p_idx}")))
                .px_2()
                .py(gpui::px(1.0))
                .rounded(px(chip_r))
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_recessed
                }))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.roam.workspace.active_place_id = pid.clone();
                    this.refresh_roam_from_daemon();
                    cx.notify();
                }))
                .child(if p.archived {
                    format!("{} [archived]", p.title)
                } else {
                    p.title.clone()
                }),
        );
    }
    if !kiosk {
        let active_place = view.roam.workspace.active_place_id.clone();
        let active_place_add = active_place.clone();
        let active_place_arch = active_place.clone();
        let active_place_req = active_place.clone();
        let next_place_num = view.roam.workspace.places.len().saturating_add(1);
        places_row = places_row
            .child(
                div()
                    .id("roam-place-add-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let draft = this.roam.place_draft.trim().to_owned();
                            let title = if draft.is_empty() {
                                format!("Place {next_place_num}")
                            } else {
                                draft
                            };
                            let dto = srx_proto::RoamPlaceDto {
                                place_id: next_roam_desk_id("place-desk"),
                                parent_id: Some(active_place_add.clone()),
                                kind: srx_proto::RoamPlaceKind::Project,
                                title,
                                private_flag: false,
                                inherit_things: true,
                                pinned: false,
                                archived: false,
                                updated_ns: 0,
                            };
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir)
                                        .roam_place_upsert(&dto)
                                },
                                |this, res| {
                                    this.status_message = match res {
                                        Ok(p) => {
                                            this.roam.place_draft.clear();
                                            this.refresh_roam_from_daemon();
                                            format!("Created place {} ({})", p.place_id, p.title)
                                        }
                                        Err(e) => format!("Create place failed: {e}"),
                                    };
                                },
                            );
                        }
                    }))
                    .child("+ Place"),
            )
            .when(view.roam.workspace.active_place_id != "global", |el| {
                let is_active_archived = view
                    .roam
                    .workspace
                    .places
                    .iter()
                    .any(|p| p.place_id == active_place && p.archived);
                let active_place_move = active_place.clone();
                el.when(!is_active_archived, |el| {
                    el.child(
                        div()
                            .id("roam-place-preview-move-btn")
                            .px_2()
                            .py(gpui::px(1.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(dir) = this.shell.daemon_state_dir() {
                                    let req = srx_proto::RoamPlaceMoveReq {
                                        place_id: active_place_move.clone(),
                                        target_parent_id: "global".to_owned(),
                                        dry_run: true,
                                        is_tv_kiosk: false,
                                    };
                                    spawn_plugin_rpc(
                                        cx,
                                        move || {
                                            crate::daemon::DesktopDaemonClient::new(dir)
                                                .roam_place_move(&req)
                                        },
                                        |this, res| match res {
                                            Ok(preview) => {
                                                this.roam.move_preview = Some(preview);
                                            }
                                            Err(e) => {
                                                this.status_message =
                                                    format!("Move preview failed: {e}");
                                            }
                                        },
                                    );
                                }
                            }))
                            .child("Preview Move"),
                    )
                })
                .child({
                    div()
                        .id("roam-place-archive-btn")
                        .px_2()
                        .py(gpui::px(1.0))
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(chrome.status_warn))
                        .text_xs()
                        .text_color(rgba8(chrome.status_warn))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(dir) = this.shell.daemon_state_dir() {
                                let req = srx_proto::RoamPlaceArchiveReq {
                                    place_id: active_place_arch.clone(),
                                    restore: is_active_archived,
                                    is_tv_kiosk: false,
                                };
                                spawn_plugin_rpc(
                                    cx,
                                    move || {
                                        crate::daemon::DesktopDaemonClient::new(dir)
                                            .roam_place_archive(&req)
                                    },
                                    move |this, res| {
                                        this.status_message = match res {
                                            Ok(r) => {
                                                if !is_active_archived {
                                                    this.roam.workspace.active_place_id =
                                                        "global".to_owned();
                                                }
                                                this.refresh_roam_from_daemon();
                                                if is_active_archived {
                                                    format!("Restored place {}.", r.place_id)
                                                } else {
                                                    format!("Archived place {}.", r.place_id)
                                                }
                                            }
                                            Err(e) => format!("Archive/restore place failed: {e}"),
                                        };
                                    },
                                );
                            }
                        }))
                        .child(if is_active_archived {
                            "Restore Place"
                        } else {
                            "Archive Place"
                        })
                })
            })
            .child({
                let sid_read = active_place.clone();
                div()
                    .id("roam-mark-read-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let ts = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_nanos() as i64)
                                .unwrap_or(0);
                            let req = srx_proto::RoamReadMarkReq {
                                session_id: sid_read.clone(),
                                principal_id: "desktop-operator".to_owned(),
                                last_answered_ns: ts,
                            };
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir)
                                        .roam_read_mark(&req)
                                },
                                move |this, res| {
                                    this.status_message = match res {
                                        Ok(()) => {
                                            this.roam.last_read_mark_ns = Some(ts);
                                            format!("Marked read at {ts}.")
                                        }
                                        Err(e) => format!("Mark read failed: {e}"),
                                    };
                                },
                            );
                        }
                    }))
                    .child("Mark Read")
            })
            .child({
                let q_default = view
                    .roam
                    .workspace
                    .places
                    .iter()
                    .find(|p| p.place_id == active_place)
                    .map(|p| p.title.clone())
                    .filter(|t| !t.is_empty() && t != "Global")
                    .unwrap_or_else(|| "handoff".to_owned());
                let active_place_search = active_place.clone();
                div()
                    .id("roam-search-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let draft = this.roam.search_query.trim().to_owned();
                            let query = if draft.is_empty() {
                                q_default.clone()
                            } else {
                                draft
                            };
                            let req = srx_proto::RoamSearchMessagesReq {
                                query,
                                place_id: if active_place_search == "global" {
                                    None
                                } else {
                                    Some(active_place_search.clone())
                                },
                                limit: 8,
                            };
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir)
                                        .roam_search_messages(&req)
                                },
                                |this, res| match res {
                                    Ok(resp) => {
                                        let count = resp.hits.len();
                                        this.roam.search_hits = resp.hits;
                                        this.status_message =
                                            format!("Search found {count} hit(s).");
                                    }
                                    Err(e) => {
                                        this.status_message = format!("Search failed: {e}");
                                    }
                                },
                            );
                        }
                    }))
                    .child("Search")
            })
            .child(
                div()
                    .id("roam-inbox-create-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let req = srx_proto::RoamInboxRespondReq {
                                decision: "create".to_owned(),
                                kind: Some(srx_proto::RoamRequestKind::Question),
                                title: Some("Desktop check-in".to_owned()),
                                place_id: Some(active_place_req.clone()),
                                ..srx_proto::RoamInboxRespondReq::default()
                            };
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir)
                                        .roam_inbox_respond(&req)
                                },
                                |this, res| {
                                    this.status_message = match res {
                                        Ok(item) => {
                                            this.refresh_roam_from_daemon();
                                            format!("Created inbox request {}.", item.request_id)
                                        }
                                        Err(e) => format!("Inbox create failed: {e}"),
                                    };
                                },
                            );
                        }
                    }))
                    .child("+ Request"),
            )
            .child(
                div()
                    .id("roam-handoff-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let draft = this.roam.handoff_draft.trim().to_owned();
                            let summary = if draft.is_empty() {
                                "Desktop session handoff".to_owned()
                            } else {
                                draft
                            };
                            let session_id = this
                                .oc
                                .active_session_id
                                .clone()
                                .unwrap_or_else(|| "default".to_owned());
                            let req = srx_proto::RoamHandoffResetReq {
                                session_id,
                                summary,
                                is_tv_kiosk: false,
                            };
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir)
                                        .roam_handoff_reset(&req)
                                },
                                |this, res| {
                                    this.status_message = match res {
                                        Ok(r) => {
                                            this.roam.handoff_draft.clear();
                                            this.refresh_roam_from_daemon();
                                            format!(
                                                "Handoff saved ({} B, redacted={}).",
                                                r.scrubbed_bytes, r.secrets_redacted
                                            )
                                        }
                                        Err(e) => format!("Handoff failed: {e}"),
                                    };
                                },
                            );
                        }
                    }))
                    .child("Handoff"),
            )
            .child(
                div()
                    .id("roam-thing-add-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener({
                        let pid = active_place.clone();
                        let next_thing_num = view.roam.workspace.things.len().saturating_add(1);
                        move |this, _, _, cx| {
                            if let Some(dir) = this.shell.daemon_state_dir() {
                                let draft = this.roam.thing_draft.trim().to_owned();
                                let title = if draft.is_empty() {
                                    format!("Note {next_thing_num}")
                                } else {
                                    draft
                                };
                                let dto = srx_proto::RoamThingDto {
                                    thing_id: next_roam_desk_id("thing-desk"),
                                    place_id: pid.clone(),
                                    kind: srx_proto::RoamThingKind::Document,
                                    inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
                                    title,
                                    payload_json: "{}".to_owned(),
                                    updated_ns: 0,
                                };
                                spawn_plugin_rpc(
                                    cx,
                                    move || {
                                        crate::daemon::DesktopDaemonClient::new(dir)
                                            .roam_thing_upsert(&dto)
                                    },
                                    |this, res| {
                                        this.status_message = match res {
                                            Ok(t) => {
                                                this.roam.thing_draft.clear();
                                                this.refresh_roam_from_daemon();
                                                format!(
                                                    "Created thing {} ({})",
                                                    t.thing_id, t.title
                                                )
                                            }
                                            Err(e) => format!("Create thing failed: {e}"),
                                        };
                                    },
                                );
                            }
                        }
                    }))
                    .child("+ Thing"),
            )
            .child(
                div()
                    .id("roam-widget-add-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener({
                        let pid = active_place.clone();
                        let next_thing_num = view.roam.workspace.things.len().saturating_add(1);
                        move |this, _, _, cx| {
                            if let Some(dir) = this.shell.daemon_state_dir() {
                                let draft = this.roam.thing_draft.trim().to_owned();
                                let title = if draft.is_empty() {
                                    format!("Widget {next_thing_num}")
                                } else {
                                    draft
                                };
                                let dto = srx_proto::RoamThingDto {
                                    thing_id: next_roam_desk_id("widget-desk"),
                                    place_id: pid.clone(),
                                    kind: srx_proto::RoamThingKind::Widget,
                                    inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
                                    title,
                                    payload_json: "{}".to_owned(),
                                    updated_ns: 0,
                                };
                                spawn_plugin_rpc(
                                    cx,
                                    move || {
                                        crate::daemon::DesktopDaemonClient::new(dir)
                                            .roam_thing_upsert(&dto)
                                    },
                                    |this, res| {
                                        this.status_message = match res {
                                            Ok(t) => {
                                                this.roam.thing_draft.clear();
                                                this.refresh_roam_from_daemon();
                                                format!(
                                                    "Created widget {} ({})",
                                                    t.thing_id, t.title
                                                )
                                            }
                                            Err(e) => format!("Create widget failed: {e}"),
                                        };
                                    },
                                );
                            }
                        }
                    }))
                    .child("+ Widget"),
            )
            .child({
                let role_place = active_place.clone();
                div()
                    .id("roam-role-editor-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let req = srx_proto::RoamRoleSetReq {
                                place_id: role_place.clone(),
                                principal_id: "desktop-user".to_owned(),
                                principal_kind: "person".to_owned(),
                                role: srx_proto::RoamRole::Editor,
                                is_tv_kiosk: false,
                                ..srx_proto::RoamRoleSetReq::default()
                            };
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir).roam_role_set(&req)
                                },
                                |this, res| {
                                    this.status_message = match res {
                                        Ok(r) => {
                                            this.refresh_roam_from_daemon();
                                            format!(
                                                "Set {} role on {} to {:?}.",
                                                r.principal_id, r.place_id, r.role
                                            )
                                        }
                                        Err(e) => format!("Set role failed: {e}"),
                                    };
                                },
                            );
                        }
                    }))
                    .child("Set Editor")
            })
            .child(
                div()
                    .id("roam-invite-create-btn")
                    .px_2()
                    .py(gpui::px(1.0))
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dir) = this.shell.daemon_state_dir() {
                            let req = srx_proto::RoamInviteCreateReq {
                                scope_place_id: active_place.clone(),
                                scope_thing_id: None,
                                role: srx_proto::RoamRole::Participant,
                                max_uses: 5,
                                ttl_secs: 3600,
                                is_tv_kiosk: false,
                            };
                            spawn_plugin_rpc(
                                cx,
                                move || {
                                    crate::daemon::DesktopDaemonClient::new(dir)
                                        .roam_invite_create(&req)
                                },
                                |this, res| {
                                    this.status_message = match res {
                                        Ok(inv) => {
                                            this.refresh_roam_from_daemon();
                                            format!(
                                                "Created invite /r/{} ({})",
                                                inv.slug, inv.scope_place_id
                                            )
                                        }
                                        Err(e) => format!("Create invite failed: {e}"),
                                    };
                                },
                            );
                        }
                    }))
                    .child("Create Invite"),
            );
    }
    ws_card = ws_card.child(places_row);
    if let Some(preview) = &view.roam.move_preview {
        let p_id = preview.place_id.clone();
        let p_target = preview.target_parent_id.clone();
        let lost_lbl = if preview.lost_inherited_things.is_empty() {
            "none".to_owned()
        } else {
            preview.lost_inherited_things.join(", ")
        };
        ws_card = ws_card.child(
            div()
                .p_2()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(chrome.status_warn))
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("Move Preview: {p_id} -> {p_target}")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(format!(
                            "Subtree: {} · Lost principals: {} · Lost things: {lost_lbl}",
                            preview.subtree_size, preview.lost_principals_count
                        )),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_1()
                            .child(
                                div()
                                    .id("roam-move-confirm-btn")
                                    .px_2()
                                    .py(gpui::px(1.0))
                                    .rounded(px(chip_r))
                                    .border_1()
                                    .border_color(rgba8(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(dir) = this.shell.daemon_state_dir() {
                                            let req = srx_proto::RoamPlaceMoveReq {
                                                place_id: p_id.clone(),
                                                target_parent_id: p_target.clone(),
                                                dry_run: false,
                                                is_tv_kiosk: false,
                                            };
                                            spawn_plugin_rpc(
                                                cx,
                                                move || {
                                                    crate::daemon::DesktopDaemonClient::new(dir)
                                                        .roam_place_move(&req)
                                                },
                                                |this, res| {
                                                    this.roam.move_preview = None;
                                                    this.status_message = match res {
                                                        Ok(r) => {
                                                            this.refresh_roam_from_daemon();
                                                            format!(
                                                                "Moved {} to {}.",
                                                                r.place_id, r.target_parent_id
                                                            )
                                                        }
                                                        Err(e) => format!("Move failed: {e}"),
                                                    };
                                                },
                                            );
                                        }
                                    }))
                                    .child("Confirm Move"),
                            )
                            .child(
                                div()
                                    .id("roam-move-cancel-btn")
                                    .px_2()
                                    .py(gpui::px(1.0))
                                    .rounded(px(chip_r))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.roam.move_preview = None;
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            ),
                    )
                }),
        );
    }
    if !view.roam.search_hits.is_empty() {
        let mut hits_col = div().flex().flex_col().gap_1();
        for hit in view.roam.search_hits.iter().take(6) {
            hits_col = hits_col.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("[{}] {}", hit.sender_label, hit.snippet)),
            );
        }
        ws_card = ws_card.child(hits_col);
    }
    ws_card = ws_card.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!(
                        "Presence: {}",
                        if view.roam.workspace.presence.is_empty() {
                            "0".to_owned()
                        } else {
                            format!(
                                "{} ({})",
                                view.roam.workspace.presence.len(),
                                view.roam
                                    .workspace
                                    .presence
                                    .iter()
                                    .take(4)
                                    .map(|m| m.display_name.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        }
                    )),
            )
            .when(!kiosk, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .child(
                            div()
                                .id("roam-presence-join-btn")
                                .px_2()
                                .py(gpui::px(1.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let req = srx_proto::RoamPresenceSyncReq {
                                            session_id: "default".to_owned(),
                                            member: Some(srx_proto::RoamPresenceDto {
                                                principal_id: "desktop-operator".to_owned(),
                                                display_name: "Desktop".to_owned(),
                                                is_agent: false,
                                                role: srx_proto::RoamRole::Admin,
                                                cursor_x: None,
                                                cursor_y: None,
                                                last_seen_ns: 0,
                                            }),
                                        };
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::DesktopDaemonClient::new(dir)
                                                    .roam_presence_sync(&req)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(resp) => {
                                                        this.roam.workspace.presence = resp.members;
                                                        "Checked in to presence.".to_owned()
                                                    }
                                                    Err(e) => format!("Check in failed: {e}"),
                                                };
                                            },
                                        );
                                    }
                                }))
                                .child("Check In"),
                        )
                        .when(!view.roam.workspace.presence.is_empty(), |el| {
                            el.child(
                                div()
                                    .id("roam-presence-leave-btn")
                                    .px_2()
                                    .py(gpui::px(1.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(dir) = this.shell.daemon_state_dir() {
                                            let req = srx_proto::RoamPresenceSyncReq {
                                                session_id: "default".to_owned(),
                                                member: Some(srx_proto::RoamPresenceDto {
                                                    principal_id: "desktop-operator".to_owned(),
                                                    display_name: String::new(),
                                                    is_agent: false,
                                                    role: srx_proto::RoamRole::Admin,
                                                    cursor_x: None,
                                                    cursor_y: None,
                                                    last_seen_ns: -1,
                                                }),
                                            };
                                            spawn_plugin_rpc(
                                                cx,
                                                move || {
                                                    crate::daemon::DesktopDaemonClient::new(dir)
                                                        .roam_presence_sync(&req)
                                                },
                                                |this, res| {
                                                    this.status_message = match res {
                                                        Ok(resp) => {
                                                            this.roam.workspace.presence =
                                                                resp.members;
                                                            "Checked out of presence.".to_owned()
                                                        }
                                                        Err(e) => format!("Check out failed: {e}"),
                                                    };
                                                },
                                            );
                                        }
                                    }))
                                    .child("Check Out"),
                            )
                        }),
                )
            }),
    );
    let resolved_things = srx_kit::roam::resolve_inherited_things(
        &view.roam.workspace.places,
        &view.roam.workspace.things,
        &view.roam.workspace.active_place_id,
    );
    if !resolved_things.is_empty() {
        let mut things_col = div().flex().flex_col().gap_1();
        for rt in resolved_things.iter().take(8) {
            let suffix = rt
                .inherited_from
                .as_deref()
                .map(|pid| format!(" [inherited from {pid}]"))
                .unwrap_or_default();
            things_col = things_col.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("{} ({:?}){suffix}", rt.thing.title, rt.thing.kind)),
            );
        }
        ws_card = ws_card.child(things_col);
    }
    let canvas_place_add = view.roam.workspace.active_place_id.clone();
    let canvas_place_box = view.roam.workspace.active_place_id.clone();
    let canvas_place_undo = view.roam.workspace.active_place_id.clone();
    ws_card = ws_card.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("Canvas: {} op(s)", view.roam.canvas_ops.len())),
            )
            .when(!kiosk, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .child(
                            div()
                                .id("roam-canvas-add-btn")
                                .px_2()
                                .py(gpui::px(1.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let req = srx_proto::RoamCanvasOpReq {
                                            place_id: canvas_place_add.clone(),
                                            author_id: "desktop".to_owned(),
                                            action: "append".to_owned(),
                                            tool: srx_proto::RoamCanvasTool::Text,
                                            payload_json: "{\"text\":\"Desktop note\"}".to_owned(),
                                            is_tv_kiosk: false,
                                        };
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::DesktopDaemonClient::new(dir)
                                                    .roam_canvas_op(&req)
                                            },
                                            |this, res| match res {
                                                Ok(ops) => this.roam.canvas_ops = ops,
                                                Err(e) => {
                                                    this.status_message =
                                                        format!("Canvas append failed: {e}");
                                                }
                                            },
                                        );
                                    }
                                }))
                                .child("+ Note"),
                        )
                        .child(
                            div()
                                .id("roam-canvas-box-btn")
                                .px_2()
                                .py(gpui::px(1.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let req = srx_proto::RoamCanvasOpReq {
                                            place_id: canvas_place_box.clone(),
                                            author_id: "desktop".to_owned(),
                                            action: "append".to_owned(),
                                            tool: srx_proto::RoamCanvasTool::Box,
                                            payload_json: "{\"text\":\"Desktop box\"}".to_owned(),
                                            is_tv_kiosk: false,
                                        };
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::DesktopDaemonClient::new(dir)
                                                    .roam_canvas_op(&req)
                                            },
                                            |this, res| match res {
                                                Ok(ops) => this.roam.canvas_ops = ops,
                                                Err(e) => {
                                                    this.status_message =
                                                        format!("Canvas box failed: {e}");
                                                }
                                            },
                                        );
                                    }
                                }))
                                .child("+ Box"),
                        )
                        .child(
                            div()
                                .id("roam-canvas-undo-btn")
                                .px_2()
                                .py(gpui::px(1.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .text_color(rgba8(chrome.status_warn))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let req = srx_proto::RoamCanvasOpReq {
                                            place_id: canvas_place_undo.clone(),
                                            author_id: "desktop".to_owned(),
                                            action: "undo".to_owned(),
                                            tool: srx_proto::RoamCanvasTool::Text,
                                            payload_json: String::new(),
                                            is_tv_kiosk: false,
                                        };
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::DesktopDaemonClient::new(dir)
                                                    .roam_canvas_op(&req)
                                            },
                                            |this, res| match res {
                                                Ok(ops) => this.roam.canvas_ops = ops,
                                                Err(e) => {
                                                    this.status_message =
                                                        format!("Canvas undo failed: {e}");
                                                }
                                            },
                                        );
                                    }
                                }))
                                .child("Undo"),
                        ),
                )
            }),
    );
    for op in view.roam.canvas_ops.iter().rev().take(4) {
        ws_card = ws_card.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_secondary))
                .child(format!("{} ({:?}): {}", op.op_id, op.tool, op.payload_json)),
        );
    }
    if !kiosk {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let active_invites: Vec<_> = view
            .roam
            .workspace
            .invites
            .iter()
            .filter(|inv| inv.revoked_ns.is_none())
            .take(6)
            .collect();
        for (inv_idx, inv) in active_invites.iter().enumerate() {
            let inv_id = inv.invite_id.clone();
            let inv_slug = inv.slug.clone();
            let badge = roam_invite_status_badge(inv, now_ns);
            let redeemable = roam_invite_redeemable(inv, now_ns);
            let label = match badge {
                Some(b) => format!(
                    "/r/{} · {:?} ({}/{}) {b}",
                    inv.slug, inv.role, inv.used_count, inv.max_uses
                ),
                None => format!(
                    "/r/{} · {:?} ({}/{})",
                    inv.slug, inv.role, inv.used_count, inv.max_uses
                ),
            };
            ws_card = ws_card.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(label),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_1()
                            .when(redeemable, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "roam-invite-redeem-{inv_idx}"
                                        )))
                                        .px_2()
                                        .py(gpui::px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .border_1()
                                        .border_color(rgba8(chrome.accent_primary))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(dir) = this.shell.daemon_state_dir() {
                                                let req = srx_proto::RoamRoleSetReq {
                                                    principal_id: "desktop-user".to_owned(),
                                                    principal_kind: "person".to_owned(),
                                                    invite_slug: Some(inv_slug.clone()),
                                                    ..srx_proto::RoamRoleSetReq::default()
                                                };
                                                spawn_plugin_rpc(
                                                    cx,
                                                    move || {
                                                        crate::daemon::DesktopDaemonClient::new(dir)
                                                            .roam_role_set(&req)
                                                    },
                                                    |this, res| {
                                                        this.status_message = match res {
                                                            Ok(r) => {
                                                                this.refresh_roam_from_daemon();
                                                                format!(
                                                                    "Redeemed invite for {} ({:?}).",
                                                                    r.principal_id, r.role
                                                                )
                                                            }
                                                            Err(e) => {
                                                                format!("Redeem invite failed: {e}")
                                                            }
                                                        };
                                                    },
                                                );
                                            }
                                        }))
                                        .child("Redeem"),
                                )
                            })
                            .child(
                                div()
                                    .id(SharedString::from(format!("roam-invite-revoke-{inv_idx}")))
                                    .px_2()
                                    .py(gpui::px(1.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(chrome.status_warn))
                                    .text_xs()
                                    .text_color(rgba8(chrome.status_warn))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(dir) = this.shell.daemon_state_dir() {
                                            let req = srx_proto::RoamInviteRevokeReq {
                                                invite_id: inv_id.clone(),
                                                is_tv_kiosk: false,
                                            };
                                            spawn_plugin_rpc(
                                                cx,
                                                move || {
                                                    crate::daemon::DesktopDaemonClient::new(dir)
                                                        .roam_invite_revoke(&req)
                                                },
                                                |this, res| {
                                                    this.status_message = match res {
                                                        Ok(_) => {
                                                            this.refresh_roam_from_daemon();
                                                            "Revoked Roam invite.".to_owned()
                                                        }
                                                        Err(e) => {
                                                            format!("Revoke invite failed: {e}")
                                                        }
                                                    };
                                                },
                                            );
                                        }
                                    }))
                                    .child("Revoke"),
                            ),
                    ),
            );
        }
    }
    let mut tabs_row = div().flex().flex_row().flex_wrap().gap_1();
    for (t_idx, tab) in srx_kit::RoamSessionInfoTab::ALL.iter().copied().enumerate() {
        let active = view.roam.info_tab == tab;
        tabs_row = tabs_row.child(
            div()
                .id(SharedString::from(format!("roam-info-tab-{t_idx}")))
                .px_2()
                .py(gpui::px(1.0))
                .rounded(px(chip_r))
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_recessed
                }))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.roam.info_tab = tab;
                    cx.notify();
                }))
                .child(tab.label()),
        );
    }
    ws_card = ws_card.child(tabs_row).child(
        div()
            .text_xs()
            .text_color(rgba8(chrome.fg_muted))
            .child(view.roam.active_info_summary()),
    );
    if let Some(info) = &view.roam.steps_info {
        for s in info.steps.iter().take(6) {
            ws_card = ws_card.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("#{} {} ({})", s.step_index, s.label, s.status)),
            );
        }
    }
    ws_card = ws_card.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "Craft Your Sharbh: {}% — {}",
                        view.roam.workspace.onboarding_percent(),
                        view.roam.onboarding_step_label()
                    )),
            )
            .when(!kiosk, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .child(
                            div()
                                .id("roam-onboarding-complete-step")
                                .px_2()
                                .py(gpui::px(1.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let step = this.roam.workspace.onboarding.current_step.min(11);
                                    this.roam.workspace.complete_onboarding_step(step);
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let dto = this.roam.workspace.onboarding.clone();
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::DesktopDaemonClient::new(dir)
                                                    .roam_onboarding_sync(&dto)
                                            },
                                            |this, res| match res {
                                                Ok(updated) => {
                                                    this.roam.workspace.onboarding = updated;
                                                }
                                                Err(e) => {
                                                    this.refresh_roam_from_daemon();
                                                    this.status_message =
                                                        format!("Roam onboarding sync failed: {e}");
                                                }
                                            },
                                        );
                                    }
                                    cx.notify();
                                }))
                                .child("Complete Step"),
                        )
                        .child(
                            div()
                                .id("roam-onboarding-reset")
                                .px_2()
                                .py(gpui::px(1.0))
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .text_color(rgba8(chrome.status_warn))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.roam.workspace.onboarding.completed_mask = 0;
                                    this.roam.workspace.onboarding.current_step = 0;
                                    this.roam.workspace.onboarding.dismissed = false;
                                    if let Some(dir) = this.shell.daemon_state_dir() {
                                        let dto = srx_proto::RoamOnboardingDto {
                                            profile_id: "default".to_owned(),
                                            reset: true,
                                            ..srx_proto::RoamOnboardingDto::default()
                                        };
                                        spawn_plugin_rpc(
                                            cx,
                                            move || {
                                                crate::daemon::DesktopDaemonClient::new(dir)
                                                    .roam_onboarding_sync(&dto)
                                            },
                                            |this, res| {
                                                this.status_message = match res {
                                                    Ok(updated) => {
                                                        this.roam.workspace.onboarding = updated;
                                                        "Roam onboarding reset.".to_owned()
                                                    }
                                                    Err(e) => {
                                                        this.refresh_roam_from_daemon();
                                                        format!("Roam onboarding reset failed: {e}")
                                                    }
                                                };
                                            },
                                        );
                                    }
                                    cx.notify();
                                }))
                                .child("Reset"),
                        ),
                )
            }),
    );
    for (i_idx, item) in view.roam.workspace.inbox.iter().take(8).enumerate() {
        let rid_ok = item.request_id.clone();
        let rid_no = item.request_id.clone();
        let pending = item.status == "pending";
        ws_card = ws_card.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("{} ({})", item.title, item.status)),
                )
                .when(!kiosk && pending, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("roam-inbox-approve-{i_idx}")))
                                    .px_2()
                                    .py(gpui::px(1.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.status_pass))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(dir) = this.shell.daemon_state_dir() {
                                            let req = srx_proto::RoamInboxRespondReq {
                                                request_id: rid_ok.clone(),
                                                decision: "submitted".to_owned(),
                                                response_text: String::new(),
                                                granted_role: None,
                                                approval_receipt_id: None,
                                                is_tv_kiosk: false,
                                                ..srx_proto::RoamInboxRespondReq::default()
                                            };
                                            spawn_plugin_rpc(
                                                cx,
                                                move || {
                                                    crate::daemon::DesktopDaemonClient::new(dir)
                                                        .roam_inbox_respond(&req)
                                                },
                                                |this, res| {
                                                    this.status_message = match res {
                                                        Ok(r) => {
                                                            this.refresh_roam_from_daemon();
                                                            format!(
                                                                "Inbox {} -> {}",
                                                                r.request_id, r.status
                                                            )
                                                        }
                                                        Err(e) => {
                                                            format!("Inbox approve failed: {e}")
                                                        }
                                                    };
                                                },
                                            );
                                        }
                                    }))
                                    .child("Approve"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("roam-inbox-decline-{i_idx}")))
                                    .px_2()
                                    .py(gpui::px(1.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.status_warn))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(dir) = this.shell.daemon_state_dir() {
                                            let req = srx_proto::RoamInboxRespondReq {
                                                request_id: rid_no.clone(),
                                                decision: "declined".to_owned(),
                                                response_text: String::new(),
                                                granted_role: None,
                                                approval_receipt_id: None,
                                                is_tv_kiosk: false,
                                                ..srx_proto::RoamInboxRespondReq::default()
                                            };
                                            spawn_plugin_rpc(
                                                cx,
                                                move || {
                                                    crate::daemon::DesktopDaemonClient::new(dir)
                                                        .roam_inbox_respond(&req)
                                                },
                                                |this, res| {
                                                    this.status_message = match res {
                                                        Ok(r) => {
                                                            this.refresh_roam_from_daemon();
                                                            format!(
                                                                "Inbox {} -> {}",
                                                                r.request_id, r.status
                                                            )
                                                        }
                                                        Err(e) => {
                                                            format!("Inbox decline failed: {e}")
                                                        }
                                                    };
                                                },
                                            );
                                        }
                                    }))
                                    .child("Decline"),
                            ),
                    )
                }),
        );
    }
    col = col.child(ws_card);

    let wasi_exts = view.zed_extensions.extensions();
    let mut wasi_card = div()
        .p_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("WASI 0.3 Extensions ({})", wasi_exts.len())),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .when(!wasi_exts.is_empty(), |row| {
                                row.child(
                                    div()
                                        .id("plugins-wasi-enable-all")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("extensions: enable all");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Enable All"),
                                )
                                .child(
                                    div()
                                        .id("plugins-wasi-disable-all")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("extensions: disable all");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Disable All"),
                                )
                            })
                            .child(
                                div()
                                    .id("plugins-wasi-install")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("extensions: install");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Install"),
                            ),
                    )
                }),
        );
    for (idx, ext) in wasi_exts.iter().take(8).enumerate() {
        let toggle_id = ext.id.clone();
        let remove_id = ext.id.clone();
        let state_label = if ext.enabled { "enabled" } else { "disabled" };
        let toggle_label = if ext.enabled { "Disable" } else { "Enable" };
        wasi_card = wasi_card.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(format!("{} v{} ({state_label})", ext.id, ext.version)),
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
                                    .id(SharedString::from(format!("plugins-wasi-toggle-{idx}")))
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let k = this.shell.is_kiosk_tv();
                                        let res = this
                                            .zed_extensions
                                            .toggle_enabled(&toggle_id, k)
                                            .map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(toggle_label),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("plugins-wasi-remove-{idx}")))
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.status_fail))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let k = this.shell.is_kiosk_tv();
                                        let res = this.zed_extensions.uninstall(&remove_id, k);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Remove"),
                            ),
                    )
                }),
        );
    }
    col = col.child(wasi_card);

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

static ROAM_DESK_ID_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(crate) fn next_roam_desk_id(prefix: &str) -> String {
    let seq = ROAM_DESK_ID_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() % 1_000_000)
        .unwrap_or(0);
    format!("{prefix}-{millis}-{seq}")
}

fn roam_invite_status_badge(inv: &srx_proto::RoamInviteDto, now_ns: i64) -> Option<&'static str> {
    if inv.revoked_ns.is_some() {
        Some("[revoked]")
    } else if inv.expires_ns > 0 && now_ns >= inv.expires_ns {
        Some("[expired]")
    } else if inv.max_uses > 0 && inv.used_count >= inv.max_uses {
        Some("[exhausted]")
    } else {
        None
    }
}

fn roam_invite_redeemable(inv: &srx_proto::RoamInviteDto, now_ns: i64) -> bool {
    roam_invite_status_badge(inv, now_ns).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_roam_desk_id_generates_unique_prefixed_ids() {
        let a = next_roam_desk_id("place-desk");
        let b = next_roam_desk_id("place-desk");
        assert!(a.starts_with("place-desk-"));
        assert!(b.starts_with("place-desk-"));
        assert_ne!(a, b);
    }

    #[test]
    fn roam_invite_redeemable_and_badge_cover_active_exhausted_expired_and_revoked() {
        let base = srx_proto::RoamInviteDto {
            invite_id: "inv-1".to_owned(),
            slug: "team-abc".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: srx_proto::RoamRole::Participant,
            max_uses: 0,
            used_count: 0,
            expires_ns: 0,
            revoked_ns: None,
        };
        assert_eq!(roam_invite_status_badge(&base, 100), None);
        assert!(roam_invite_redeemable(&base, 100));

        let active_bounded = srx_proto::RoamInviteDto {
            max_uses: 2,
            used_count: 1,
            expires_ns: 200,
            ..base.clone()
        };
        assert_eq!(roam_invite_status_badge(&active_bounded, 100), None);
        assert!(roam_invite_redeemable(&active_bounded, 100));

        let exhausted = srx_proto::RoamInviteDto {
            max_uses: 2,
            used_count: 2,
            ..base.clone()
        };
        assert_eq!(
            roam_invite_status_badge(&exhausted, 100),
            Some("[exhausted]")
        );
        assert!(!roam_invite_redeemable(&exhausted, 100));

        let expired = srx_proto::RoamInviteDto {
            expires_ns: 100,
            ..base.clone()
        };
        assert_eq!(roam_invite_status_badge(&expired, 100), Some("[expired]"));
        assert!(!roam_invite_redeemable(&expired, 100));

        let revoked = srx_proto::RoamInviteDto {
            revoked_ns: Some(50),
            ..base
        };
        assert_eq!(roam_invite_status_badge(&revoked, 100), Some("[revoked]"));
        assert!(!roam_invite_redeemable(&revoked, 100));
    }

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
