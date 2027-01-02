//! Zed-native right-click context menu state, dispatch, and GPUI presenter
//! (`EditorTab`, `EditorCanvas`, and `FileTreeRow`).

use crate::gpui::tokens::{
    allows_elevation_shadow_ref, morph_card_radius_px, morph_control_radius_px, rgba8,
    surface_overlay_hairline_ref,
};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    AnyElement, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_kit::{ContextMenuModel, MenuItem, PaneSplitAxis, SurfaceError, sanitize_presenter_text};

const MENU_WIDTH_PX: f32 = 232.0;
const MENU_ROW_EST_H_PX: f32 = 28.0;
const MENU_CHROME_PAD_PX: f32 = 16.0;
const MENU_MARGIN_PX: f32 = 8.0;
const MAX_CONTEXT_MENU_ITEMS: usize = 32;

/// Target surface that opened a context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextMenuTarget {
    EditorTab {
        rel_path: String,
        pane_id: Option<u64>,
    },
    EditorCanvas {
        rel_path: String,
        line_idx: usize,
        col: usize,
    },
    FileTreeRow {
        rel_path: String,
        is_dir: bool,
    },
}

impl ContextMenuTarget {
    fn rel_path(&self) -> &str {
        match self {
            Self::EditorTab { rel_path, .. }
            | Self::EditorCanvas { rel_path, .. }
            | Self::FileTreeRow { rel_path, .. } => rel_path,
        }
    }
}

/// One row inside an open context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextMenuItem {
    pub label: &'static str,
    pub shortcut: &'static str,
    pub action_id: &'static str,
    pub mutating: bool,
    pub separator_before: bool,
}

/// Live state of the open context menu popup.
#[derive(Debug, Clone, PartialEq)]
pub struct ContextMenuState {
    pub target: ContextMenuTarget,
    pub x_px: f32,
    pub y_px: f32,
    pub selected: usize,
    pub items: Vec<ContextMenuItem>,
}

const fn item(
    label: &'static str,
    shortcut: &'static str,
    action_id: &'static str,
    mutating: bool,
    separator_before: bool,
) -> ContextMenuItem {
    ContextMenuItem {
        label,
        shortcut,
        action_id,
        mutating,
        separator_before,
    }
}

/// Builds the ordered context menu rows for `target`, filtering mutating items in TV kiosk mode.
pub fn build_context_menu_items(target: &ContextMenuTarget, kiosk: bool) -> Vec<ContextMenuItem> {
    let mut rows = match target {
        ContextMenuTarget::EditorTab { .. } => vec![
            item("Close Tab", "Cmd+W", "ctx: close tab", true, false),
            item("Close Other Tabs", "", "ctx: close other tabs", true, false),
            item(
                "Close Tabs to the Right",
                "",
                "ctx: close right tabs",
                true,
                false,
            ),
            item(
                "Close Saved Tabs",
                "",
                "editor: close unmodified tabs",
                true,
                false,
            ),
            item("Close All Tabs", "", "editor: close all tabs", true, false),
            item(
                "Split Right",
                "Cmd+\\",
                "workspace: split right",
                true,
                true,
            ),
            item("Split Down", "", "workspace: split down", true, false),
            item(
                "Copy Relative Path",
                "",
                "ctx: copy relative path",
                false,
                true,
            ),
            item("Copy Path", "", "ctx: copy path", false, false),
        ],
        ContextMenuTarget::EditorCanvas { .. } => vec![
            item(
                "Go to Definition",
                "F12",
                "lsp: goto definition",
                false,
                false,
            ),
            item(
                "Format Document",
                "Shift+Alt+F",
                "lsp: format document",
                true,
                false,
            ),
            item(
                "Toggle Line Comment",
                "Cmd+/",
                "editor: toggle line comment",
                true,
                false,
            ),
            item(
                "Toggle Fold",
                "Cmd+Alt+[",
                "editor: fold current",
                true,
                false,
            ),
            item(
                "Split Right",
                "Cmd+\\",
                "workspace: split right",
                true,
                true,
            ),
            item("Split Down", "", "workspace: split down", true, false),
            item(
                "Copy Relative Path",
                "",
                "ctx: copy relative path",
                false,
                true,
            ),
            item("Copy Path", "", "ctx: copy path", false, false),
        ],
        ContextMenuTarget::FileTreeRow { is_dir: false, .. } => vec![
            item("Open File", "Enter", "ctx: open file", false, false),
            item(
                "Open in Split Right",
                "",
                "ctx: open split right",
                true,
                false,
            ),
            item(
                "Copy Relative Path",
                "",
                "ctx: copy relative path",
                false,
                true,
            ),
            item("Copy Path", "", "ctx: copy path", false, false),
        ],
        ContextMenuTarget::FileTreeRow { is_dir: true, .. } => vec![
            item("Toggle Folder", "Enter", "ctx: toggle folder", false, false),
            item(
                "Copy Relative Path",
                "",
                "ctx: copy relative path",
                false,
                true,
            ),
            item("Copy Path", "", "ctx: copy path", false, false),
        ],
    };

    if kiosk {
        rows.retain(|row| !row.mutating);
    }
    if let Some(first) = rows.first_mut() {
        first.separator_before = false;
    }
    rows
}

/// Clamps the top-left popup origin inside the viewport bounds with an `8px` margin.
pub fn clamp_context_menu_origin(
    x_px: f32,
    y_px: f32,
    viewport_w: u32,
    viewport_h: u32,
    item_count: usize,
) -> (f32, f32) {
    let safe_x = if x_px.is_finite() {
        x_px
    } else {
        MENU_MARGIN_PX
    };
    let safe_y = if y_px.is_finite() {
        y_px
    } else {
        MENU_MARGIN_PX
    };
    let bounded_items = item_count.min(MAX_CONTEXT_MENU_ITEMS);
    let vw = viewport_w as f32;
    let vh = viewport_h as f32;
    let est_h = (bounded_items as f32) * MENU_ROW_EST_H_PX + MENU_CHROME_PAD_PX;
    let max_x = (vw - MENU_WIDTH_PX - MENU_MARGIN_PX).max(MENU_MARGIN_PX);
    let max_y = (vh - est_h - MENU_MARGIN_PX).max(MENU_MARGIN_PX);
    (
        safe_x.clamp(MENU_MARGIN_PX, max_x),
        safe_y.clamp(MENU_MARGIN_PX, max_y),
    )
}

pub(crate) fn build_context_menu_model(
    menu: &ContextMenuState,
    viewport_w: u32,
    viewport_h: u32,
) -> ContextMenuModel {
    let (left, top) = clamp_context_menu_origin(
        menu.x_px,
        menu.y_px,
        viewport_w,
        viewport_h,
        menu.items.len(),
    );
    let mut items = Vec::with_capacity(menu.items.len().min(MAX_CONTEXT_MENU_ITEMS) * 2);
    let mut next_id = 1u64;
    for row in menu.items.iter().take(MAX_CONTEXT_MENU_ITEMS) {
        if row.separator_before {
            items.push(MenuItem::separator(next_id));
            next_id = next_id.saturating_add(1);
        }
        let mut entry = MenuItem::action(next_id, sanitize_presenter_text(row.label));
        next_id = next_id.saturating_add(1);
        let shortcut = sanitize_presenter_text(row.shortcut);
        if !shortcut.is_empty() {
            entry = entry.with_shortcut(shortcut);
        }
        items.push(entry);
    }
    ContextMenuModel::new(1, "Context Menu", items, left as i32, top as i32, true)
}

impl SharbhDesktopView {
    /// Opens a Zed-native context menu at `(x_px, y_px)` for `target`.
    pub fn open_context_menu(&mut self, target: ContextMenuTarget, x_px: f32, y_px: f32) -> bool {
        let items = build_context_menu_items(&target, self.shell.is_kiosk_tv());
        if items.is_empty() {
            self.context_menu = None;
            return false;
        }
        if let ContextMenuTarget::EditorCanvas { line_idx, col, .. } = target {
            let has_selection = self
                .workspace
                .active_doc
                .as_ref()
                .is_some_and(|doc| doc.cursors.selections.iter().any(|s| !s.is_empty()));
            if !has_selection {
                let _ = self.click_editor_canvas(line_idx, col, 1, false, false);
                self.editor_dragging = false;
                self.editor_drag_anchor_span = None;
            }
        }
        self.context_menu = Some(ContextMenuState {
            target,
            x_px,
            y_px,
            selected: 0,
            items,
        });
        true
    }

    /// Closes the active context menu if one is open.
    pub fn close_context_menu(&mut self) -> bool {
        self.context_menu.take().is_some()
    }

    /// Moves the highlighted context menu selection with wraparound.
    pub fn move_context_menu_selection(&mut self, delta: isize) -> bool {
        let Some(menu) = self.context_menu.as_mut() else {
            return false;
        };
        if menu.items.is_empty() {
            return false;
        }
        let len = menu.items.len() as isize;
        let next = (menu.selected as isize + delta).rem_euclid(len) as usize;
        menu.selected = next;
        true
    }

    /// Scans and copies a relative or workspace-joined path into Sharbh clipboard history.
    pub fn copy_path_to_clipboard(
        &mut self,
        rel_path: &str,
        relative: bool,
    ) -> Result<String, SurfaceError> {
        let path_str = if relative {
            rel_path.to_owned()
        } else if let Some(root) = self.workspace.root.as_ref() {
            root.join(rel_path).to_string_lossy().into_owned()
        } else {
            rel_path.to_owned()
        };
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, path_str.as_bytes())
        {
            return Err(SurfaceError::SecretBlocked);
        }
        let payload = srx_editor::CopyCutPayload {
            text: path_str.clone(),
            whole_line: false,
        };
        self.push_clipboard_history(payload);
        self.status_message = format!("Copied path {path_str}.");
        Ok(path_str)
    }

    /// Closes the menu and runs the item at `index`.
    pub fn execute_context_menu_item(&mut self, index: usize) -> Result<(), SurfaceError> {
        let Some(menu) = self.context_menu.take() else {
            return Err(SurfaceError::Platform("no active context menu".to_owned()));
        };
        let Some(item) = menu.items.get(index) else {
            return Err(SurfaceError::Platform(
                "context menu item out of range".to_owned(),
            ));
        };
        if item.mutating && self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        match item.action_id {
            "ctx: close tab" => {
                if let ContextMenuTarget::EditorTab { rel_path, pane_id } = menu.target {
                    if let Some(pid) = pane_id {
                        self.close_tab_in_split_pane(pid, &rel_path)?;
                    } else {
                        self.close_editor_tab(&rel_path);
                    }
                }
                Ok(())
            }
            "ctx: close other tabs" => {
                if let ContextMenuTarget::EditorTab { rel_path, .. } = menu.target {
                    let _ = self.close_other_tabs_for(&rel_path)?;
                }
                Ok(())
            }
            "ctx: close right tabs" => {
                if let ContextMenuTarget::EditorTab { rel_path, .. } = menu.target {
                    let _ = self.close_tabs_to_right_for(&rel_path)?;
                }
                Ok(())
            }
            "editor: close unmodified tabs" => {
                let _ = self.close_unmodified_tabs();
                Ok(())
            }
            "ctx: copy relative path" => {
                let _ = self.copy_path_to_clipboard(menu.target.rel_path(), true)?;
                Ok(())
            }
            "ctx: copy path" => {
                let _ = self.copy_path_to_clipboard(menu.target.rel_path(), false)?;
                Ok(())
            }
            "ctx: open file" => {
                if let ContextMenuTarget::FileTreeRow { rel_path, .. } = menu.target {
                    self.open_workspace_file(&rel_path)?;
                }
                Ok(())
            }
            "ctx: open split right" => {
                if let ContextMenuTarget::FileTreeRow { rel_path, .. } = menu.target {
                    let pane_id = self.split_editor_pane(PaneSplitAxis::Horizontal)?;
                    self.open_tab_in_split_pane(pane_id, &rel_path)?;
                }
                Ok(())
            }
            "ctx: toggle folder" => {
                if let ContextMenuTarget::FileTreeRow { rel_path, .. } = menu.target {
                    self.toggle_dir_collapsed(&rel_path);
                }
                Ok(())
            }
            action_id => self.execute_palette_action(action_id),
        }
    }
}

/// Renders the floating context menu overlay when open and not preempted by Zone-0 safety chrome.
pub fn render_context_menu(
    view: &SharbhDesktopView,
    viewport_w: u32,
    viewport_h: u32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Option<AnyElement> {
    if view.approval_capsule_open || view.pending_thread_join.is_some() {
        return None;
    }
    let menu = view.context_menu.as_ref()?;
    let theme_id = view.shell.theme_ref();
    let palette = view.shell.active_palette();
    let chrome = palette.chrome();
    let hairline = surface_overlay_hairline_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let ctrl_r = morph_control_radius_px(intent);
    let menu_model = build_context_menu_model(menu, viewport_w, viewport_h);
    let (ax, ay) = menu_model.anchor();
    let (left, top) = (ax as f32, ay as f32);
    let mut panel = div()
        .id("editor-context-menu")
        .debug_selector(|| "editor-context-menu".to_owned())
        .absolute()
        .left(px(left))
        .top(px(top))
        .w(px(MENU_WIDTH_PX))
        .py_1()
        .flex()
        .flex_col()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_overlay))
        .border_1()
        .border_color(hairline)
        .when(allows_elevation_shadow_ref(theme_id), |el| el.shadow_lg())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|_, _, _, cx| {
                cx.stop_propagation();
            }),
        );

    for (idx, row) in menu.items.iter().take(MAX_CONTEXT_MENU_ITEMS).enumerate() {
        if row.separator_before {
            panel = panel.child(div().my_1().mx_2().h(px(1.0)).bg(hairline));
        }
        let is_selected = idx == menu.selected;
        let clean_label = sanitize_presenter_text(row.label);
        let clean_shortcut = sanitize_presenter_text(row.shortcut);
        panel = panel.child(
            div()
                .id(SharedString::from(format!("ctx-menu-item-{idx}")))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .px_3()
                .py_1()
                .mx_1()
                .rounded(px(ctrl_r))
                .text_xs()
                .when(is_selected, |el| {
                    el.bg(rgba8(chrome.bg_selection))
                        .font_weight(FontWeight::MEDIUM)
                })
                .text_color(rgba8(if is_selected {
                    chrome.fg_primary
                } else {
                    chrome.fg_secondary
                }))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    let res = this.execute_context_menu_item(idx);
                    this.apply_action_status(res);
                    cx.notify();
                }))
                .child(SharedString::from(clean_label))
                .when(!clean_shortcut.is_empty(), |el| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(SharedString::from(clean_shortcut)),
                    )
                }),
        );
    }
    Some(panel.into_any_element())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_context_menu_origin_guards_non_finite_and_oversized_counts() {
        let (x, y) = clamp_context_menu_origin(f32::NAN, f32::INFINITY, 1000, 800, 999);
        assert!(x.is_finite());
        assert!(y.is_finite());
        assert_eq!(x, MENU_MARGIN_PX);
        assert_eq!(y, MENU_MARGIN_PX);

        let (nx, ny) = clamp_context_menu_origin(f32::NEG_INFINITY, f32::NAN, 1000, 800, 4);
        assert_eq!(nx, MENU_MARGIN_PX);
        assert_eq!(ny, MENU_MARGIN_PX);
    }

    #[test]
    fn context_menu_model_builds_bounded_sanitized_items_with_separators() {
        let target = ContextMenuTarget::EditorTab {
            rel_path: "src/lib.rs".to_owned(),
            pane_id: None,
        };
        let state = ContextMenuState {
            target,
            x_px: f32::NAN,
            y_px: 120.0,
            selected: 0,
            items: build_context_menu_items(
                &ContextMenuTarget::EditorTab {
                    rel_path: "src/lib.rs".to_owned(),
                    pane_id: None,
                },
                false,
            ),
        };
        let model = build_context_menu_model(&state, 1024, 768);
        assert_eq!(model.anchor(), (MENU_MARGIN_PX as i32, 120));
        assert!(!model.items().is_empty());

        let kiosk_items = build_context_menu_items(
            &ContextMenuTarget::FileTreeRow {
                rel_path: "src/lib.rs".to_owned(),
                is_dir: false,
            },
            true,
        );
        assert!(kiosk_items.iter().all(|row| !row.mutating));
    }
}
