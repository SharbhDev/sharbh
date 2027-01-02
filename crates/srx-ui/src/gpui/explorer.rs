//! RSCode Activity Bar view switching and confined Explorer file/folder CRUD controllers.

use crate::gpui_app::{ActivityBarView, ExplorerInlineOp, InputTarget, SharbhDesktopView};
use srx_kit::{PartRegion, SurfaceError};
use std::collections::BTreeSet;

fn normalize_rel(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('/')
        .trim_start_matches("./")
        .to_owned()
}

fn matches_or_descendant(path: &str, target: &str) -> bool {
    path == target
        || path
            .strip_prefix(target)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn remap_prefix(path: &str, old_rel: &str, new_rel: &str) -> Option<String> {
    if path == old_rel {
        Some(new_rel.to_owned())
    } else {
        path.strip_prefix(old_rel)
            .filter(|rest| rest.starts_with('/'))
            .map(|rest| format!("{new_rel}{rest}"))
    }
}

fn join_parent_and_name(parent_dir: &str, raw_name: &str) -> String {
    let name = normalize_rel(raw_name);
    let parent = normalize_rel(parent_dir);
    if parent.is_empty() || name.contains('/') {
        name
    } else {
        format!("{parent}/{name}")
    }
}

fn remap_dir_set(set: &mut BTreeSet<String>, old_rel: &str, new_rel: &str) {
    let existing: Vec<String> = std::mem::take(set).into_iter().collect();
    for entry in existing {
        if let Some(mapped) = remap_prefix(&entry, old_rel, new_rel) {
            set.insert(mapped);
        } else {
            set.insert(entry);
        }
    }
}

impl SharbhDesktopView {
    /// Selects a sidebar panel in the Activity Bar and opens the rail if collapsed.
    pub fn set_activity_bar_view(&mut self, view: ActivityBarView) {
        self.activity_bar_view = view;
        self.sidebar_collapsed = false;
        if view == ActivityBarView::Search && !self.shell.is_kiosk_tv() {
            self.active_stage_overlay = None;
            self.active_input = InputTarget::WorkspaceSearch;
        } else if view == ActivityBarView::Roam {
            self.refresh_roam_from_daemon();
        }
        if view == ActivityBarView::SourceControl {
            let _ = self.scm_refresh();
        } else if view == ActivityBarView::Testing
            && self.shell.subsystems().tests.visible_cases().is_empty()
            && self.workspace.root.is_some()
        {
            let _ = self.discover_workspace_rust_tests();
        }
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        self.status_message = format!("Sidebar: {}.", view.label());
    }

    /// Starts an inline "New File" prompt in the Explorer rail.
    pub fn begin_explorer_new_file(
        &mut self,
        parent_dir: Option<&str>,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let parent = parent_dir.map(normalize_rel).unwrap_or_default();
        self.activity_bar_view = ActivityBarView::Explorer;
        self.sidebar_collapsed = false;
        self.explorer_inline_op = Some(ExplorerInlineOp::NewFile { parent_dir: parent });
        self.explorer_inline_buf.clear();
        self.ime_state.clear();
        self.active_input = InputTarget::ExplorerInline;
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(())
    }

    /// Starts an inline "New Folder" prompt in the Explorer rail.
    pub fn begin_explorer_new_folder(
        &mut self,
        parent_dir: Option<&str>,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let parent = parent_dir.map(normalize_rel).unwrap_or_default();
        self.activity_bar_view = ActivityBarView::Explorer;
        self.sidebar_collapsed = false;
        self.explorer_inline_op = Some(ExplorerInlineOp::NewFolder { parent_dir: parent });
        self.explorer_inline_buf.clear();
        self.ime_state.clear();
        self.active_input = InputTarget::ExplorerInline;
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(())
    }

    /// Starts an inline rename prompt for `target_rel`.
    pub fn begin_explorer_rename(
        &mut self,
        target_rel: &str,
        is_dir: bool,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let target = normalize_rel(target_rel);
        let initial_name = target
            .rsplit('/')
            .next()
            .unwrap_or(target.as_str())
            .to_owned();
        self.activity_bar_view = ActivityBarView::Explorer;
        self.sidebar_collapsed = false;
        self.explorer_inline_op = Some(ExplorerInlineOp::Rename {
            target_rel: target,
            is_dir,
        });
        self.explorer_inline_buf = initial_name;
        self.ime_state.clear();
        self.active_input = InputTarget::ExplorerInline;
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(())
    }

    /// Opens an inline delete confirmation prompt for `target_rel`.
    pub fn request_explorer_delete(
        &mut self,
        target_rel: &str,
        is_dir: bool,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let target = normalize_rel(target_rel);
        self.activity_bar_view = ActivityBarView::Explorer;
        self.sidebar_collapsed = false;
        self.explorer_inline_op = Some(ExplorerInlineOp::ConfirmDelete {
            target_rel: target,
            is_dir,
        });
        self.explorer_inline_buf.clear();
        self.ime_state.clear();
        self.active_input = InputTarget::ExplorerInline;
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(())
    }

    /// Cancels any active inline Explorer operation and releases focus.
    pub fn cancel_explorer_inline(&mut self) {
        self.explorer_inline_op = None;
        self.explorer_inline_buf.clear();
        self.ime_state.clear();
        if self.active_input == InputTarget::ExplorerInline {
            self.active_input = InputTarget::None;
        }
        self.mark_region_dirty(PartRegion::WorkspaceRail);
    }

    /// Commits the active inline Explorer operation (create, rename, or confirmed delete).
    pub fn commit_explorer_inline(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(op) = self.explorer_inline_op.clone() else {
            return Ok(());
        };
        let input = self.explorer_inline_buf.trim().to_owned();
        let res = match op {
            ExplorerInlineOp::NewFile { parent_dir } => {
                if input.is_empty() {
                    return Err(SurfaceError::Platform(
                        "file name cannot be empty".to_owned(),
                    ));
                }
                let rel = join_parent_and_name(&parent_dir, &input);
                self.explorer_create_file(&rel)
            }
            ExplorerInlineOp::NewFolder { parent_dir } => {
                if input.is_empty() {
                    return Err(SurfaceError::Platform(
                        "folder name cannot be empty".to_owned(),
                    ));
                }
                let rel = join_parent_and_name(&parent_dir, &input);
                self.explorer_create_folder(&rel)
            }
            ExplorerInlineOp::Rename { target_rel, .. } => {
                if input.is_empty() {
                    return Err(SurfaceError::Platform(
                        "new name cannot be empty".to_owned(),
                    ));
                }
                let new_rel = if input.contains('/') {
                    normalize_rel(&input)
                } else if let Some((parent, _)) = target_rel.rsplit_once('/') {
                    format!("{parent}/{input}")
                } else {
                    input
                };
                self.explorer_rename_path(&target_rel, &new_rel)
            }
            ExplorerInlineOp::ConfirmDelete { target_rel, .. } => {
                self.explorer_delete_path(&target_rel)
            }
        };
        if res.is_ok() {
            self.explorer_inline_op = None;
            self.explorer_inline_buf.clear();
            self.ime_state.clear();
            if self.active_input == InputTarget::ExplorerInline {
                self.active_input = InputTarget::None;
            }
        }
        res
    }

    /// Creates a confined file, uncollapses parents, and opens it in the editor.
    pub fn explorer_create_file(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let rel = normalize_rel(rel_path);
        self.workspace.create_file(&rel)?;
        // Any ancestor directory now contains a file, so remove it from empty-dir tracking.
        let mut cursor = rel.as_str();
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            self.explorer_empty_dirs.remove(parent);
            self.collapsed_dirs.remove(parent);
            cursor = parent;
        }
        let _ = self.open_workspace_file(&rel);
        self.explorer_selected_path = Some(rel.clone());
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        self.mark_region_dirty(PartRegion::MainStage);
        self.status_message = format!("Created file {rel}.");
        Ok(())
    }

    /// Creates a confined folder, tracks it while empty, and uncollapses its ancestors.
    pub fn explorer_create_folder(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let rel = normalize_rel(rel_path);
        self.workspace.create_folder(&rel)?;
        self.explorer_empty_dirs.insert(rel.clone());
        self.collapsed_dirs.remove(&rel);
        let mut cursor = rel.as_str();
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            self.explorer_empty_dirs.remove(parent);
            self.collapsed_dirs.remove(parent);
            cursor = parent;
        }
        self.explorer_selected_path = Some(rel.clone());
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        self.status_message = format!("Created folder {rel}.");
        Ok(())
    }

    /// Renames a confined file or folder and updates tabs, tree state, and selection.
    pub fn explorer_rename_path(
        &mut self,
        old_rel: &str,
        new_rel: &str,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let old_norm = normalize_rel(old_rel);
        let new_norm = normalize_rel(new_rel);
        self.workspace.rename_path(&old_norm, &new_norm)?;
        for tab in &mut self.open_tabs {
            if let Some(mapped) = remap_prefix(tab, &old_norm, &new_norm) {
                *tab = mapped;
            }
        }
        remap_dir_set(&mut self.collapsed_dirs, &old_norm, &new_norm);
        remap_dir_set(&mut self.explorer_empty_dirs, &old_norm, &new_norm);
        if let Some(sel) = self.explorer_selected_path.as_mut()
            && let Some(mapped) = remap_prefix(sel, &old_norm, &new_norm)
        {
            *sel = mapped;
        }
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        self.mark_region_dirty(PartRegion::MainStage);
        self.status_message = format!("Renamed {old_norm} to {new_norm}.");
        Ok(())
    }

    /// Deletes a confined file or folder and prunes matching tabs and Explorer state.
    pub fn explorer_delete_path(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let rel = normalize_rel(rel_path);
        self.workspace.delete_path(&rel)?;
        self.open_tabs.retain(|p| !matches_or_descendant(p, &rel));
        self.collapsed_dirs
            .retain(|p| !matches_or_descendant(p, &rel));
        self.explorer_empty_dirs
            .retain(|p| !matches_or_descendant(p, &rel));
        if self
            .explorer_selected_path
            .as_deref()
            .is_some_and(|p| matches_or_descendant(p, &rel))
        {
            self.explorer_selected_path = None;
        }
        if self.workspace.active_doc.is_none()
            && let Some(next) = self.open_tabs.first().cloned()
        {
            let _ = self.open_workspace_file(&next);
        }
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        self.mark_region_dirty(PartRegion::MainStage);
        self.status_message = format!("Deleted {rel}.");
        Ok(())
    }
}
