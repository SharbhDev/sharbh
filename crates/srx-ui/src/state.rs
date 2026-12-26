//! Atomic on-disk `ui-state.v1.json` persistence with `.bak` rotation (`VER-SURF-29`).

use srx_kit::{MAX_UI_STATE_BYTES, SrxCapRing, SurfaceError, UiStateStore};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

fn ensure_regular_parent_dir(parent: &Path, label: &str) -> Result<(), SurfaceError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            Err(SurfaceError::Platform(format!(
                "refusing symlink or non-directory {label} parent '{}'",
                parent.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => fs::create_dir_all(parent).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed creating {label} directory '{}': {e}",
                parent.display()
            ))
        }),
        Err(err) => Err(SurfaceError::Platform(format!(
            "failed stating {label} directory '{}': {err}",
            parent.display()
        ))),
    }
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Result of loading `ui-state.v1.json` from disk.
#[derive(Debug, Clone, PartialEq)]
pub struct UiStateLoadOutcome {
    pub state: UiStateStore,
    pub rotated_corrupt: bool,
    pub backup_path: Option<PathBuf>,
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os_name = path.file_name().unwrap_or_default().to_os_string();
    os_name.push(".bak");
    path.with_file_name(os_name)
}

fn temp_path_for(path: &Path) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut os_name = path.file_name().unwrap_or_default().to_os_string();
    os_name.push(format!(".tmp.{}.{seq}", std::process::id()));
    path.with_file_name(os_name)
}

fn rotate_to_backup(
    path: &Path,
    expected_repo_hash: [u8; 32],
) -> Result<UiStateLoadOutcome, SurfaceError> {
    let bak = backup_path_for(path);
    if let Ok(bak_meta) = fs::symlink_metadata(&bak)
        && bak_meta.file_type().is_symlink()
    {
        return Err(SurfaceError::Platform(
            "refusing symlink ui-state backup target".to_owned(),
        ));
    }
    fs::rename(path, &bak).map_err(|e| {
        SurfaceError::Platform(format!(
            "failed rotating ui-state '{}' to '{}': {e}",
            path.display(),
            bak.display()
        ))
    })?;
    Ok(UiStateLoadOutcome {
        state: UiStateStore {
            repo_root_hash: expected_repo_hash,
            ..UiStateStore::default()
        },
        rotated_corrupt: true,
        backup_path: Some(bak),
    })
}

/// Loads `ui-state.v1.json`, rejecting symlinks and rotating corrupt or oversized files to `.bak`.
pub fn load_or_rotate_ui_state_file(
    path: &Path,
    expected_repo_hash: [u8; 32],
) -> Result<UiStateLoadOutcome, SurfaceError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(UiStateLoadOutcome {
                state: UiStateStore {
                    repo_root_hash: expected_repo_hash,
                    ..UiStateStore::default()
                },
                rotated_corrupt: false,
                backup_path: None,
            });
        }
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating ui-state '{}': {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SurfaceError::Platform(
            "refusing symlink or non-regular ui-state file".to_owned(),
        ));
    }
    if meta.len() > MAX_UI_STATE_BYTES as u64 {
        return rotate_to_backup(path, expected_repo_hash);
    }

    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        opts.open(path).map_err(|e| {
            SurfaceError::Platform(format!("failed opening ui-state '{}': {e}", path.display()))
        })?
    };
    let open_meta = file.metadata().map_err(|e| {
        SurfaceError::Platform(format!(
            "failed stating open ui-state '{}': {e}",
            path.display()
        ))
    })?;
    if !open_meta.file_type().is_file() {
        return Err(SurfaceError::Platform(
            "refusing non-regular ui-state file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (open_meta.dev(), open_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(SurfaceError::Platform(
                "ui-state file changed between stat and open".to_owned(),
            ));
        }
    }
    let mut bytes = Vec::with_capacity(open_meta.len().min(MAX_UI_STATE_BYTES as u64) as usize);
    file.take((MAX_UI_STATE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            SurfaceError::Platform(format!("failed reading ui-state '{}': {e}", path.display()))
        })?;
    if bytes.len() > MAX_UI_STATE_BYTES {
        return rotate_to_backup(path, expected_repo_hash);
    }
    let Ok(state) = UiStateStore::decode_bounded(&bytes) else {
        return rotate_to_backup(path, expected_repo_hash);
    };
    if state.repo_root_hash != expected_repo_hash {
        return Ok(UiStateLoadOutcome {
            state: UiStateStore {
                repo_root_hash: expected_repo_hash,
                ..UiStateStore::default()
            },
            rotated_corrupt: false,
            backup_path: None,
        });
    }
    Ok(UiStateLoadOutcome {
        state,
        rotated_corrupt: false,
        backup_path: None,
    })
}

/// Atomically writes `ui-state.v1.json` with owner-only `0o600` permissions on Unix.
pub fn save_ui_state_file(path: &Path, state: &UiStateStore) -> Result<(), SurfaceError> {
    let bytes = state.encode_bounded()?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SurfaceError::Platform(
                "refusing symlink ui-state target".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating ui-state target '{}': {err}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_regular_parent_dir(parent, "ui-state")?;
    }

    let tmp_path = temp_path_for(path);
    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(&tmp_path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening temp ui-state '{}': {e}",
                tmp_path.display()
            ))
        })?
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                SurfaceError::Platform(format!(
                    "failed setting mode 0600 on '{}': {e}",
                    tmp_path.display()
                ))
            })?;
    }

    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed writing temp ui-state '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed committing ui-state '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

/// Summary returned after flushing a `.srxcap` ring to disk (`INV-GUI-11`, `VER-SURF-33`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrxCapWriteReport {
    pub path: PathBuf,
    pub bytes_written: usize,
    pub pruned_files: usize,
    pub total_dir_bytes: u64,
}

fn validate_srxcap_filename(filename: &str) -> Result<(), SurfaceError> {
    if filename.is_empty()
        || !filename.ends_with(".srxcap")
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(SurfaceError::Platform(format!(
            "invalid .srxcap filename: {filename}"
        )));
    }
    Ok(())
}

/// Atomically flushes scrubbed `.srxcap` lines to `dir/filename` (`0o600`) and prunes oldest files past `max_dir_bytes`.
pub fn flush_srxcap_to_dir(
    dir: &Path,
    filename: &str,
    ring: &SrxCapRing,
    max_dir_bytes: usize,
) -> Result<SrxCapWriteReport, SurfaceError> {
    validate_srxcap_filename(filename)?;
    let lines = ring.export_lines()?;
    let mut payload = lines.join("\n");
    if !payload.is_empty() {
        payload.push('\n');
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SurfaceError::Platform(
                "refusing symlink .srxcap directory".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|e| {
                SurfaceError::Platform(format!(
                    "failed creating .srxcap dir '{}': {e}",
                    dir.display()
                ))
            })?;
        }
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating .srxcap dir '{}': {err}",
                dir.display()
            )));
        }
    }

    let target = dir.join(filename);
    match fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SurfaceError::Platform(
                "refusing symlink .srxcap target".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating .srxcap target '{}': {err}",
                target.display()
            )));
        }
    }

    let tmp_path = temp_path_for(&target);
    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(&tmp_path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening temp .srxcap '{}': {e}",
                tmp_path.display()
            ))
        })?
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                SurfaceError::Platform(format!(
                    "failed setting mode 0600 on '{}': {e}",
                    tmp_path.display()
                ))
            })?;
    }

    if let Err(err) = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed writing temp .srxcap '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed committing .srxcap '{}': {err}",
            target.display()
        )));
    }

    let mut entries: Vec<(SystemTime, String, PathBuf, u64)> = Vec::new();
    let mut total_dir_bytes = 0u64;
    let read_dir = fs::read_dir(dir).map_err(|e| {
        SurfaceError::Platform(format!(
            "failed reading .srxcap dir '{}': {e}",
            dir.display()
        ))
    })?;
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        if !name.ends_with(".srxcap") {
            continue;
        }
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let len = meta.len();
        total_dir_bytes = total_dir_bytes.saturating_add(len);
        entries.push((modified, name, path, len));
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut pruned_files = 0usize;
    let cap = max_dir_bytes as u64;
    for (_, name, path, len) in entries {
        if total_dir_bytes <= cap {
            break;
        }
        if name == filename {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            total_dir_bytes = total_dir_bytes.saturating_sub(len);
            pruned_files = pruned_files.saturating_add(1);
        }
    }

    Ok(SrxCapWriteReport {
        path: target,
        bytes_written: payload.len(),
        pruned_files,
        total_dir_bytes,
    })
}

/// Additive filename for persisted desktop workbench layout (`design/workbench.md`).
pub const WORKBENCH_LAYOUT_FILENAME: &str = "workbench-layout.v1.json";
/// Expected schema version for [`WorkbenchLayoutV1`].
pub const WORKBENCH_LAYOUT_SCHEMA_VER: u32 = 1;
/// Hard byte cap for serialized workbench layout state (`16 KiB`).
pub const MAX_WORKBENCH_LAYOUT_BYTES: usize = 16 * 1024;
/// Minimum left rail width in pixels (aligned with `srx_kit::MIN_RAIL_WIDTH_PX`).
pub const MIN_RAIL_WIDTH_PX: f32 = srx_kit::MIN_RAIL_WIDTH_PX as f32;
/// Maximum left rail width in pixels (aligned with `srx_kit::MAX_RAIL_WIDTH_PX`).
pub const MAX_RAIL_WIDTH_PX: f32 = srx_kit::MAX_RAIL_WIDTH_PX as f32;
/// Default left rail width in pixels (aligned with `srx_kit::DEFAULT_RAIL_WIDTH_PX`).
pub const DEFAULT_RAIL_WIDTH_PX: f32 = srx_kit::DEFAULT_RAIL_WIDTH_PX as f32;
/// Minimum right inspector width in pixels (aligned with `srx_kit::MIN_DRAWER_WIDTH_PX`).
pub const MIN_INSPECTOR_WIDTH_PX: f32 = srx_kit::MIN_DRAWER_WIDTH_PX as f32;
/// Maximum right inspector width in pixels (aligned with `srx_kit::MAX_DRAWER_WIDTH_PX`).
pub const MAX_INSPECTOR_WIDTH_PX: f32 = srx_kit::MAX_DRAWER_WIDTH_PX as f32;
/// Default right inspector width in pixels (aligned with `srx_kit::DEFAULT_DRAWER_WIDTH_PX`).
pub const DEFAULT_INSPECTOR_WIDTH_PX: f32 = srx_kit::DEFAULT_DRAWER_WIDTH_PX as f32;
/// Minimum center-stage width in pixels when viewport width exceeds the stage and sash sum.
pub const MIN_CENTER_STAGE_WIDTH_PX: f32 = 320.0;
/// Width of one vertical resize sash in pixels.
pub const SASH_WIDTH_PX: f32 = 4.0;
/// Minimum center split ratio assigned to the code pane.
pub const MIN_SPLIT_RATIO: f32 = 0.25;
/// Maximum center split ratio assigned to the code pane.
pub const MAX_SPLIT_RATIO: f32 = 0.75;
/// Default center split ratio assigned to the code pane.
pub const DEFAULT_SPLIT_RATIO: f32 = 0.50;

/// Computes effective `(rail_px, inspector_px)` widths that fit inside `viewport_width_px`.
///
/// Preserves at least [`MIN_CENTER_STAGE_WIDTH_PX`] for the center stage when `viewport_width_px`
/// exceeds [`MIN_CENTER_STAGE_WIDTH_PX`] plus open sash widths (`Issue #1282`).
#[must_use]
pub fn coordinate_side_widths(
    viewport_width_px: f32,
    rail_open: bool,
    requested_rail_px: f32,
    inspector_open: bool,
    requested_inspector_px: f32,
) -> (f32, f32) {
    let clamped_rail = clamp_finite(
        requested_rail_px,
        MIN_RAIL_WIDTH_PX,
        MAX_RAIL_WIDTH_PX,
        DEFAULT_RAIL_WIDTH_PX,
    );
    let clamped_insp = clamp_finite(
        requested_inspector_px,
        MIN_INSPECTOR_WIDTH_PX,
        MAX_INSPECTOR_WIDTH_PX,
        DEFAULT_INSPECTOR_WIDTH_PX,
    );
    if !viewport_width_px.is_finite() || viewport_width_px <= 0.0 {
        return (clamped_rail, clamped_insp);
    }

    let sashes = (if rail_open { SASH_WIDTH_PX } else { 0.0 })
        + (if inspector_open { SASH_WIDTH_PX } else { 0.0 });
    let side_budget = (viewport_width_px - MIN_CENTER_STAGE_WIDTH_PX - sashes).max(0.0);

    match (rail_open, inspector_open) {
        (false, false) => (clamped_rail, clamped_insp),
        (true, false) => {
            let max_rail = side_budget.min(MAX_RAIL_WIDTH_PX);
            let eff_rail = if max_rail >= MIN_RAIL_WIDTH_PX {
                clamped_rail.clamp(MIN_RAIL_WIDTH_PX, max_rail)
            } else {
                clamped_rail.clamp(0.0, max_rail)
            };
            (eff_rail.floor(), clamped_insp)
        }
        (false, true) => {
            let max_insp = side_budget.min(MAX_INSPECTOR_WIDTH_PX);
            let eff_insp = if max_insp >= MIN_INSPECTOR_WIDTH_PX {
                clamped_insp.clamp(MIN_INSPECTOR_WIDTH_PX, max_insp)
            } else {
                clamped_insp.clamp(0.0, max_insp)
            };
            (clamped_rail, eff_insp.floor())
        }
        (true, true) => {
            let total = clamped_rail + clamped_insp;
            if total <= side_budget {
                return (clamped_rail, clamped_insp);
            }
            let min_sum = MIN_RAIL_WIDTH_PX + MIN_INSPECTOR_WIDTH_PX;
            if side_budget >= min_sum {
                let surplus_budget = side_budget - min_sum;
                let rail_surplus = (clamped_rail - MIN_RAIL_WIDTH_PX).max(0.0);
                let insp_surplus = (clamped_insp - MIN_INSPECTOR_WIDTH_PX).max(0.0);
                let total_surplus = rail_surplus + insp_surplus;
                if total_surplus > 0.0 {
                    let scale = (surplus_budget / total_surplus).clamp(0.0, 1.0);
                    let eff_rail = (MIN_RAIL_WIDTH_PX + rail_surplus * scale).floor();
                    let eff_insp = (MIN_INSPECTOR_WIDTH_PX + insp_surplus * scale).floor();
                    (eff_rail, eff_insp)
                } else {
                    (MIN_RAIL_WIDTH_PX, MIN_INSPECTOR_WIDTH_PX)
                }
            } else if total > 0.0 {
                let scale = (side_budget / total).clamp(0.0, 1.0);
                (
                    (clamped_rail * scale).floor(),
                    (clamped_insp * scale).floor(),
                )
            } else {
                (0.0, 0.0)
            }
        }
    }
}

fn default_bottom_drawer_tab() -> String {
    "terminal".to_owned()
}

/// Additive persisted workbench layout stored separately from `ui-state.v1.json`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchLayoutV1 {
    pub schema_ver: u32,
    pub rail_width_px: f32,
    pub rail_collapsed: bool,
    pub inspector_width_px: f32,
    pub inspector_open: bool,
    pub inspector_tab: String,
    pub center_split: String,
    pub split_ratio: f32,
    #[serde(default = "default_bottom_drawer_tab")]
    pub bottom_drawer_tab: String,
}

impl Default for WorkbenchLayoutV1 {
    fn default() -> Self {
        Self {
            schema_ver: WORKBENCH_LAYOUT_SCHEMA_VER,
            rail_width_px: DEFAULT_RAIL_WIDTH_PX,
            rail_collapsed: true,
            inspector_width_px: DEFAULT_INSPECTOR_WIDTH_PX,
            inspector_open: false,
            inspector_tab: "approvals".to_owned(),
            center_split: "code_only".to_owned(),
            split_ratio: DEFAULT_SPLIT_RATIO,
            bottom_drawer_tab: default_bottom_drawer_tab(),
        }
    }
}

fn clamp_finite(value: f32, min: f32, max: f32, default: f32) -> f32 {
    if value.is_finite() {
        value.clamp(min, max)
    } else {
        default
    }
}

impl WorkbenchLayoutV1 {
    /// Clamps dimensions/ratios, replaces non-finite floats, and normalizes enum slugs.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.schema_ver = WORKBENCH_LAYOUT_SCHEMA_VER;
        self.rail_width_px = clamp_finite(
            self.rail_width_px,
            MIN_RAIL_WIDTH_PX,
            MAX_RAIL_WIDTH_PX,
            DEFAULT_RAIL_WIDTH_PX,
        );
        self.inspector_width_px = clamp_finite(
            self.inspector_width_px,
            MIN_INSPECTOR_WIDTH_PX,
            MAX_INSPECTOR_WIDTH_PX,
            DEFAULT_INSPECTOR_WIDTH_PX,
        );
        self.split_ratio = clamp_finite(
            self.split_ratio,
            MIN_SPLIT_RATIO,
            MAX_SPLIT_RATIO,
            DEFAULT_SPLIT_RATIO,
        );
        self.inspector_tab = match self.inspector_tab.as_str() {
            "approvals" | "diff" | "plan" | "agents" | "debug" | "tests" | "notebooks"
            | "plugins" => self.inspector_tab,
            _ => "approvals".to_owned(),
        };
        self.center_split = match self.center_split.as_str() {
            "side_by_side" | "stacked" | "terminal_only" | "code_only" => self.center_split,
            _ => "side_by_side".to_owned(),
        };
        self.bottom_drawer_tab = match self.bottom_drawer_tab.as_str() {
            "terminal" | "problems" | "output" | "debug_console" | "tasks" | "processes" => {
                self.bottom_drawer_tab
            }
            _ => "terminal".to_owned(),
        };
        self
    }
}

/// Result of loading `workbench-layout.v1.json` from disk.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkbenchLayoutLoadOutcome {
    pub layout: WorkbenchLayoutV1,
    pub rotated_corrupt: bool,
    pub backup_path: Option<PathBuf>,
}

fn rotate_layout_to_backup(path: &Path) -> Result<WorkbenchLayoutLoadOutcome, SurfaceError> {
    let bak = backup_path_for(path);
    if let Ok(bak_meta) = fs::symlink_metadata(&bak)
        && bak_meta.file_type().is_symlink()
    {
        return Err(SurfaceError::Platform(
            "refusing symlink workbench-layout backup target".to_owned(),
        ));
    }
    fs::rename(path, &bak).map_err(|e| {
        SurfaceError::Platform(format!(
            "failed rotating workbench-layout '{}' to '{}': {e}",
            path.display(),
            bak.display()
        ))
    })?;
    Ok(WorkbenchLayoutLoadOutcome {
        layout: WorkbenchLayoutV1::default(),
        rotated_corrupt: true,
        backup_path: Some(bak),
    })
}

/// Loads `workbench-layout.v1.json`, rejecting symlinks and rotating corrupt files to `.bak`.
pub fn load_or_rotate_workbench_layout_file(
    path: &Path,
) -> Result<WorkbenchLayoutLoadOutcome, SurfaceError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(WorkbenchLayoutLoadOutcome {
                layout: WorkbenchLayoutV1::default(),
                rotated_corrupt: false,
                backup_path: None,
            });
        }
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating workbench-layout '{}': {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SurfaceError::Platform(
            "refusing symlink or non-regular workbench-layout file".to_owned(),
        ));
    }
    if meta.len() > MAX_WORKBENCH_LAYOUT_BYTES as u64 {
        return rotate_layout_to_backup(path);
    }

    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        opts.open(path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening workbench-layout '{}': {e}",
                path.display()
            ))
        })?
    };
    let open_meta = file.metadata().map_err(|e| {
        SurfaceError::Platform(format!(
            "failed stating open workbench-layout '{}': {e}",
            path.display()
        ))
    })?;
    if !open_meta.file_type().is_file() {
        return Err(SurfaceError::Platform(
            "refusing non-regular workbench-layout file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (open_meta.dev(), open_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(SurfaceError::Platform(
                "workbench-layout file changed between stat and open".to_owned(),
            ));
        }
    }
    let mut bytes =
        Vec::with_capacity(open_meta.len().min(MAX_WORKBENCH_LAYOUT_BYTES as u64) as usize);
    file.take((MAX_WORKBENCH_LAYOUT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            SurfaceError::Platform(format!(
                "failed reading workbench-layout '{}': {e}",
                path.display()
            ))
        })?;
    if bytes.len() > MAX_WORKBENCH_LAYOUT_BYTES {
        return rotate_layout_to_backup(path);
    }
    let Ok(parsed) = serde_json::from_slice::<WorkbenchLayoutV1>(&bytes) else {
        return rotate_layout_to_backup(path);
    };
    if parsed.schema_ver != WORKBENCH_LAYOUT_SCHEMA_VER {
        return rotate_layout_to_backup(path);
    }
    Ok(WorkbenchLayoutLoadOutcome {
        layout: parsed.sanitized(),
        rotated_corrupt: false,
        backup_path: None,
    })
}

/// Atomically writes `workbench-layout.v1.json` with owner-only `0o600` permissions on Unix.
pub fn save_workbench_layout_file(
    path: &Path,
    layout: &WorkbenchLayoutV1,
) -> Result<(), SurfaceError> {
    let clean = layout.clone().sanitized();
    let bytes = serde_json::to_vec_pretty(&clean)
        .map_err(|e| SurfaceError::Platform(format!("failed serializing workbench-layout: {e}")))?;
    if bytes.len() > MAX_WORKBENCH_LAYOUT_BYTES {
        return Err(SurfaceError::Platform(
            "serialized workbench-layout exceeds byte cap".to_owned(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SurfaceError::Platform(
                "refusing symlink workbench-layout target".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating workbench-layout target '{}': {err}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_regular_parent_dir(parent, "workbench-layout")?;
    }

    let tmp_path = temp_path_for(path);
    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(&tmp_path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening temp workbench-layout '{}': {e}",
                tmp_path.display()
            ))
        })?
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                SurfaceError::Platform(format!(
                    "failed setting mode 0600 on '{}': {e}",
                    tmp_path.display()
                ))
            })?;
    }

    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed writing temp workbench-layout '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed committing workbench-layout '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

/// Additive filename for repo-keyed Wave 3 layout (`design/workbench.md` Wave 3).
pub const WORKBENCH_LAYOUT_V2_FILENAME: &str = "workbench-layout.v2.json";
/// Expected schema version for [`WorkbenchLayoutV2`].
pub const WORKBENCH_LAYOUT_V2_SCHEMA_VER: u32 = 2;
/// Hard byte cap for serialized `workbench-layout.v2.json` (`16 KiB`).
pub const MAX_WORKBENCH_LAYOUT_V2_BYTES: usize = 16 * 1024;
/// Minimum bottom terminal dock height in pixels (aligned with `srx_kit::MIN_TERMINAL_HEIGHT_PX`).
pub const MIN_TERMINAL_HEIGHT_PX: f32 = srx_kit::MIN_TERMINAL_HEIGHT_PX as f32;
/// Maximum bottom terminal dock height in pixels (aligned with `srx_kit::MAX_TERMINAL_HEIGHT_PX`).
pub const MAX_TERMINAL_HEIGHT_PX: f32 = srx_kit::MAX_TERMINAL_HEIGHT_PX as f32;
/// Default bottom terminal dock height in pixels (aligned with `srx_kit::DEFAULT_TERMINAL_HEIGHT_PX`).
pub const DEFAULT_TERMINAL_HEIGHT_PX: f32 = srx_kit::DEFAULT_TERMINAL_HEIGHT_PX as f32;

/// Additive repo-keyed Wave 3 workbench layout (`workbench-layout.v2.json`).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchLayoutV2 {
    pub schema_ver: u32,
    pub repo_root_hash: [u8; 32],
    pub workspace_mode: String,
    pub rail_width_px: f32,
    pub rail_collapsed: bool,
    pub drawer_width_px: f32,
    pub drawer_open: bool,
    pub active_drawer_tool: String,
    pub terminal_drawer_open: bool,
    pub terminal_height_px: f32,
    pub pin_lock: bool,
    pub split_ratio: f32,
}

impl WorkbenchLayoutV2 {
    /// Returns the calm `ThreadFirst` default for `repo_root_hash` with drawers closed.
    #[must_use]
    pub fn default_for_repo(repo_root_hash: [u8; 32]) -> Self {
        Self {
            schema_ver: WORKBENCH_LAYOUT_V2_SCHEMA_VER,
            repo_root_hash,
            workspace_mode: "thread_first".to_owned(),
            rail_width_px: DEFAULT_RAIL_WIDTH_PX,
            rail_collapsed: true,
            drawer_width_px: DEFAULT_INSPECTOR_WIDTH_PX,
            drawer_open: false,
            active_drawer_tool: "review".to_owned(),
            terminal_drawer_open: false,
            terminal_height_px: DEFAULT_TERMINAL_HEIGHT_PX,
            pin_lock: true,
            split_ratio: DEFAULT_SPLIT_RATIO,
        }
    }

    /// Clamps dimensions, normalizes enum slugs, and forces drawers closed on cold start.
    #[must_use]
    pub fn sanitized_cold_start(mut self, expected_repo_hash: [u8; 32]) -> Self {
        self.schema_ver = WORKBENCH_LAYOUT_V2_SCHEMA_VER;
        self.repo_root_hash = expected_repo_hash;
        self.workspace_mode = match self.workspace_mode.as_str() {
            "thread_first" | "ide_full" => self.workspace_mode,
            _ => "thread_first".to_owned(),
        };
        self.rail_width_px = clamp_finite(
            self.rail_width_px,
            MIN_RAIL_WIDTH_PX,
            MAX_RAIL_WIDTH_PX,
            DEFAULT_RAIL_WIDTH_PX,
        );
        self.drawer_width_px = clamp_finite(
            self.drawer_width_px,
            MIN_INSPECTOR_WIDTH_PX,
            MAX_INSPECTOR_WIDTH_PX,
            DEFAULT_INSPECTOR_WIDTH_PX,
        );
        self.terminal_height_px = clamp_finite(
            self.terminal_height_px,
            MIN_TERMINAL_HEIGHT_PX,
            MAX_TERMINAL_HEIGHT_PX,
            DEFAULT_TERMINAL_HEIGHT_PX,
        );
        self.split_ratio = clamp_finite(
            self.split_ratio,
            MIN_SPLIT_RATIO,
            MAX_SPLIT_RATIO,
            DEFAULT_SPLIT_RATIO,
        );
        self.active_drawer_tool = match self.active_drawer_tool.as_str() {
            "review" | "browser" | "media" | "plugins" | "background_tasks" | "block_stack" => {
                self.active_drawer_tool
            }
            _ => "review".to_owned(),
        };
        // Wave 3 invariant: drawers always start closed on cold boot.
        self.drawer_open = false;
        self.terminal_drawer_open = false;
        self
    }

    /// One-way read-only migration from [`WorkbenchLayoutV1`] leaving `v1` untouched on disk.
    #[must_use]
    pub fn migrate_from_v1(v1: &WorkbenchLayoutV1, repo_root_hash: [u8; 32]) -> Self {
        let clean_v1 = v1.clone().sanitized();
        let active_drawer_tool = match clean_v1.inspector_tab.as_str() {
            "plugins" => "plugins",
            "agents" => "background_tasks",
            "block_stack" => "block_stack",
            _ => "review",
        }
        .to_owned();
        Self {
            schema_ver: WORKBENCH_LAYOUT_V2_SCHEMA_VER,
            repo_root_hash,
            workspace_mode: "thread_first".to_owned(),
            rail_width_px: clean_v1.rail_width_px,
            rail_collapsed: clean_v1.rail_collapsed,
            drawer_width_px: clean_v1.inspector_width_px,
            drawer_open: false,
            active_drawer_tool,
            terminal_drawer_open: false,
            terminal_height_px: DEFAULT_TERMINAL_HEIGHT_PX,
            pin_lock: true,
            split_ratio: clean_v1.split_ratio,
        }
        .sanitized_cold_start(repo_root_hash)
    }

    /// Converts this desktop repo-keyed layout into the canonical [`srx_kit::WorkbenchLayoutV2`].
    #[must_use]
    pub fn to_kit_layout(&self) -> srx_kit::WorkbenchLayoutV2 {
        let clamped_u16 = |val: f32, min: u16, max: u16, fallback: u16| -> u16 {
            if !val.is_finite() {
                return fallback;
            }
            (val.round().clamp(f32::from(min), f32::from(max))) as u16
        };
        srx_kit::WorkbenchLayoutV2 {
            schema_ver: srx_kit::WORKBENCH_LAYOUT_V2_SCHEMA,
            rail_open: !self.rail_collapsed,
            rail_width_px: clamped_u16(
                self.rail_width_px,
                srx_kit::MIN_RAIL_WIDTH_PX,
                srx_kit::MAX_RAIL_WIDTH_PX,
                srx_kit::DEFAULT_RAIL_WIDTH_PX,
            ),
            drawer_open: self.drawer_open,
            drawer_width_px: clamped_u16(
                self.drawer_width_px,
                srx_kit::MIN_DRAWER_WIDTH_PX,
                srx_kit::MAX_DRAWER_WIDTH_PX,
                srx_kit::DEFAULT_DRAWER_WIDTH_PX,
            ),
            last_drawer_tool: srx_kit::ToolId::from_legacy_slug(&self.active_drawer_tool).filter(
                |tool| {
                    matches!(
                        tool.mount_region(),
                        srx_kit::ToolMountRegion::RightToolDrawer
                    )
                },
            ),
            terminal_open: self.terminal_drawer_open,
            terminal_height_px: clamped_u16(
                self.terminal_height_px,
                srx_kit::MIN_TERMINAL_HEIGHT_PX,
                srx_kit::MAX_TERMINAL_HEIGHT_PX,
                srx_kit::DEFAULT_TERMINAL_HEIGHT_PX,
            ),
            ide_full: self.workspace_mode == "ide_full",
        }
        .normalized_for_cold_start()
    }
}

/// Result of loading or migrating `workbench-layout.v2.json`.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkbenchLayoutV2LoadOutcome {
    pub layout: WorkbenchLayoutV2,
    pub migrated_from_v1: bool,
    pub rotated_corrupt: bool,
    pub backup_path: Option<PathBuf>,
}

fn rotate_layout_v2_to_backup(
    path: &Path,
    expected_repo_hash: [u8; 32],
) -> Result<WorkbenchLayoutV2LoadOutcome, SurfaceError> {
    let bak = backup_path_for(path);
    if let Ok(bak_meta) = fs::symlink_metadata(&bak)
        && bak_meta.file_type().is_symlink()
    {
        return Err(SurfaceError::Platform(
            "refusing symlink workbench-layout.v2 backup target".to_owned(),
        ));
    }
    fs::rename(path, &bak).map_err(|e| {
        SurfaceError::Platform(format!(
            "failed rotating workbench-layout.v2 '{}' to '{}': {e}",
            path.display(),
            bak.display()
        ))
    })?;
    Ok(WorkbenchLayoutV2LoadOutcome {
        layout: WorkbenchLayoutV2::default_for_repo(expected_repo_hash),
        migrated_from_v1: false,
        rotated_corrupt: true,
        backup_path: Some(bak),
    })
}

/// Loads `workbench-layout.v2.json`, or migrates read-only from `v1_path` when `v2_path` is absent.
pub fn load_or_migrate_workbench_layout_v2(
    v2_path: &Path,
    v1_path: Option<&Path>,
    expected_repo_hash: [u8; 32],
) -> Result<WorkbenchLayoutV2LoadOutcome, SurfaceError> {
    let meta = match fs::symlink_metadata(v2_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(v1) = v1_path
                && let Ok(v1_out) = load_or_rotate_workbench_layout_file(v1)
                && !v1_out.rotated_corrupt
                && v1.exists()
            {
                return Ok(WorkbenchLayoutV2LoadOutcome {
                    layout: WorkbenchLayoutV2::migrate_from_v1(&v1_out.layout, expected_repo_hash),
                    migrated_from_v1: true,
                    rotated_corrupt: false,
                    backup_path: None,
                });
            }
            return Ok(WorkbenchLayoutV2LoadOutcome {
                layout: WorkbenchLayoutV2::default_for_repo(expected_repo_hash),
                migrated_from_v1: false,
                rotated_corrupt: false,
                backup_path: None,
            });
        }
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating workbench-layout.v2 '{}': {err}",
                v2_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SurfaceError::Platform(
            "refusing symlink or non-regular workbench-layout.v2 file".to_owned(),
        ));
    }
    if meta.len() > MAX_WORKBENCH_LAYOUT_V2_BYTES as u64 {
        return rotate_layout_v2_to_backup(v2_path, expected_repo_hash);
    }
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        opts.open(v2_path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening workbench-layout.v2 '{}': {e}",
                v2_path.display()
            ))
        })?
    };
    let open_meta = file.metadata().map_err(|e| {
        SurfaceError::Platform(format!(
            "failed stating open workbench-layout.v2 '{}': {e}",
            v2_path.display()
        ))
    })?;
    if !open_meta.file_type().is_file() {
        return Err(SurfaceError::Platform(
            "refusing non-regular workbench-layout.v2 file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (open_meta.dev(), open_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(SurfaceError::Platform(
                "workbench-layout.v2 file changed between stat and open".to_owned(),
            ));
        }
    }
    let mut bytes =
        Vec::with_capacity(open_meta.len().min(MAX_WORKBENCH_LAYOUT_V2_BYTES as u64) as usize);
    file.take((MAX_WORKBENCH_LAYOUT_V2_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            SurfaceError::Platform(format!(
                "failed reading workbench-layout.v2 '{}': {e}",
                v2_path.display()
            ))
        })?;
    if bytes.len() > MAX_WORKBENCH_LAYOUT_V2_BYTES {
        return rotate_layout_v2_to_backup(v2_path, expected_repo_hash);
    }
    let Ok(parsed) = serde_json::from_slice::<WorkbenchLayoutV2>(&bytes) else {
        return rotate_layout_v2_to_backup(v2_path, expected_repo_hash);
    };
    if parsed.schema_ver != WORKBENCH_LAYOUT_V2_SCHEMA_VER
        || parsed.repo_root_hash != expected_repo_hash
    {
        return rotate_layout_v2_to_backup(v2_path, expected_repo_hash);
    }
    Ok(WorkbenchLayoutV2LoadOutcome {
        layout: parsed.sanitized_cold_start(expected_repo_hash),
        migrated_from_v1: false,
        rotated_corrupt: false,
        backup_path: None,
    })
}

/// Atomically writes `workbench-layout.v2.json` with owner-only `0o600` permissions on Unix.
pub fn save_workbench_layout_v2(
    path: &Path,
    layout: &WorkbenchLayoutV2,
) -> Result<(), SurfaceError> {
    let mut clean = layout.clone();
    clean.schema_ver = WORKBENCH_LAYOUT_V2_SCHEMA_VER;
    clean.workspace_mode = match clean.workspace_mode.as_str() {
        "thread_first" | "ide_full" => clean.workspace_mode,
        _ => "thread_first".to_owned(),
    };
    clean.rail_width_px = clamp_finite(
        clean.rail_width_px,
        MIN_RAIL_WIDTH_PX,
        MAX_RAIL_WIDTH_PX,
        DEFAULT_RAIL_WIDTH_PX,
    );
    clean.drawer_width_px = clamp_finite(
        clean.drawer_width_px,
        MIN_INSPECTOR_WIDTH_PX,
        MAX_INSPECTOR_WIDTH_PX,
        DEFAULT_INSPECTOR_WIDTH_PX,
    );
    clean.terminal_height_px = clamp_finite(
        clean.terminal_height_px,
        MIN_TERMINAL_HEIGHT_PX,
        MAX_TERMINAL_HEIGHT_PX,
        DEFAULT_TERMINAL_HEIGHT_PX,
    );
    clean.split_ratio = clamp_finite(
        clean.split_ratio,
        MIN_SPLIT_RATIO,
        MAX_SPLIT_RATIO,
        DEFAULT_SPLIT_RATIO,
    );
    clean.active_drawer_tool = match clean.active_drawer_tool.as_str() {
        "review" | "browser" | "media" | "plugins" | "background_tasks" | "block_stack" => {
            clean.active_drawer_tool
        }
        _ => "review".to_owned(),
    };
    let bytes = serde_json::to_vec_pretty(&clean).map_err(|e| {
        SurfaceError::Platform(format!("failed serializing workbench-layout.v2: {e}"))
    })?;
    if bytes.len() > MAX_WORKBENCH_LAYOUT_V2_BYTES {
        return Err(SurfaceError::Platform(
            "serialized workbench-layout.v2 exceeds byte cap".to_owned(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SurfaceError::Platform(
                "refusing symlink workbench-layout.v2 target".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating workbench-layout.v2 target '{}': {err}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_regular_parent_dir(parent, "workbench-layout.v2")?;
    }

    let tmp_path = temp_path_for(path);
    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(&tmp_path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening temp workbench-layout.v2 '{}': {e}",
                tmp_path.display()
            ))
        })?
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                SurfaceError::Platform(format!(
                    "failed setting mode 0600 on '{}': {e}",
                    tmp_path.display()
                ))
            })?;
    }

    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed writing temp workbench-layout.v2 '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed committing workbench-layout.v2 '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod state_hardening_tests {
    use super::{
        MAX_WORKBENCH_LAYOUT_V2_BYTES, WorkbenchLayoutV1, WorkbenchLayoutV2,
        load_or_migrate_workbench_layout_v2, load_or_rotate_ui_state_file,
        load_or_rotate_workbench_layout_file, save_ui_state_file, save_workbench_layout_file,
        save_workbench_layout_v2,
    };
    use srx_kit::UiStateStore;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn save_and_load_state_and_layout_reject_symlink_targets_and_parents() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-ui-state-test-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);

        let state_path = dir.join("ui-state.v1.json");
        let layout_path = dir.join("workbench-layout.v1.json");
        let state = UiStateStore::default();
        let layout = WorkbenchLayoutV1::default();

        assert!(save_ui_state_file(&state_path, &state).is_ok());
        assert!(load_or_rotate_ui_state_file(&state_path, [0u8; 32]).is_ok());
        assert!(save_workbench_layout_file(&layout_path, &layout).is_ok());
        assert!(load_or_rotate_workbench_layout_file(&layout_path).is_ok());

        #[cfg(unix)]
        {
            let link_dir = dir.join("link_dir");
            let _ = std::os::unix::fs::symlink(&dir, &link_dir);
            assert!(save_ui_state_file(&link_dir.join("s.json"), &state).is_err());
            assert!(save_workbench_layout_file(&link_dir.join("l.json"), &layout).is_err());

            let link_state = dir.join("link_state.json");
            let _ = std::os::unix::fs::symlink(&state_path, &link_state);
            assert!(load_or_rotate_ui_state_file(&link_state, [0u8; 32]).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn workbench_layout_v2_migrates_v1_preserves_v1_and_enforces_cold_start_closed() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-ui-v2-mig-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let v1_path = dir.join("workbench-layout.v1.json");
        let v2_path = dir.join("workbench-layout.v2.json");
        let repo_hash = [7u8; 32];

        let v1 = WorkbenchLayoutV1 {
            rail_width_px: 300.0,
            inspector_width_px: 360.0,
            inspector_open: true,
            inspector_tab: "plugins".to_owned(),
            ..WorkbenchLayoutV1::default()
        };
        assert!(save_workbench_layout_file(&v1_path, &v1).is_ok());
        let v1_before = fs::read_to_string(&v1_path).ok();

        let migrated = load_or_migrate_workbench_layout_v2(&v2_path, Some(&v1_path), repo_hash);
        assert!(migrated.is_ok());
        if let Ok(out) = migrated {
            assert!(out.migrated_from_v1);
            assert!(!out.rotated_corrupt);
            assert_eq!(out.layout.rail_width_px, 300.0);
            assert_eq!(out.layout.drawer_width_px, 360.0);
            assert_eq!(out.layout.active_drawer_tool, "plugins");
            assert!(!out.layout.drawer_open);
            assert!(!out.layout.terminal_drawer_open);
            assert_eq!(out.layout.repo_root_hash, repo_hash);
        }
        // v1 file stays byte-identical on disk.
        assert_eq!(fs::read_to_string(&v1_path).ok(), v1_before);

        // Persisting open drawers reloads closed on cold start.
        let mut open_v2 = WorkbenchLayoutV2::default_for_repo(repo_hash);
        open_v2.drawer_open = true;
        open_v2.terminal_drawer_open = true;
        open_v2.active_drawer_tool = "browser".to_owned();
        assert!(save_workbench_layout_v2(&v2_path, &open_v2).is_ok());

        let reloaded = load_or_migrate_workbench_layout_v2(&v2_path, Some(&v1_path), repo_hash);
        assert!(reloaded.is_ok());
        if let Ok(out) = reloaded {
            assert!(!out.migrated_from_v1);
            assert!(!out.rotated_corrupt);
            assert!(!out.layout.drawer_open);
            assert!(!out.layout.terminal_drawer_open);
            assert_eq!(out.layout.active_drawer_tool, "browser");
        }

        // block_stack survives save + cold-start reload and maps cleanly to srx_kit::WorkbenchLayoutV2.
        let mut block_v2 = WorkbenchLayoutV2::default_for_repo(repo_hash);
        block_v2.active_drawer_tool = "block_stack".to_owned();
        block_v2.workspace_mode = "ide_full".to_owned();
        block_v2.rail_collapsed = false;
        assert!(save_workbench_layout_v2(&v2_path, &block_v2).is_ok());
        let reloaded_block = load_or_migrate_workbench_layout_v2(&v2_path, None, repo_hash);
        assert!(reloaded_block.is_ok());
        if let Ok(out) = reloaded_block {
            assert_eq!(out.layout.active_drawer_tool, "block_stack");
            let kit = out.layout.to_kit_layout();
            assert_eq!(kit.last_drawer_tool, Some(srx_kit::ToolId::BlockStack));
            assert!(kit.ide_full);
            assert!(kit.rail_open);
            assert!(!kit.drawer_open);
            assert!(!kit.terminal_open);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn workbench_layout_v2_rejects_symlinks_oversize_and_rotates_repo_hash_mismatch() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-ui-v2-guard-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let v2_path = dir.join("workbench-layout.v2.json");

        // Repo hash mismatch rotates file to .bak.
        let wrong_hash = [1u8; 32];
        let expected_hash = [2u8; 32];
        let other = WorkbenchLayoutV2::default_for_repo(wrong_hash);
        assert!(save_workbench_layout_v2(&v2_path, &other).is_ok());
        let mismatch = load_or_migrate_workbench_layout_v2(&v2_path, None, expected_hash);
        assert!(mismatch.is_ok());
        if let Ok(out) = mismatch {
            assert!(out.rotated_corrupt);
            assert!(out.backup_path.is_some());
            assert_eq!(out.layout.repo_root_hash, expected_hash);
        }

        // Oversize file rotates to .bak.
        let big = vec![b' '; MAX_WORKBENCH_LAYOUT_V2_BYTES + 128];
        let _ = fs::write(&v2_path, big);
        let oversized = load_or_migrate_workbench_layout_v2(&v2_path, None, expected_hash);
        assert!(oversized.is_ok());
        if let Ok(out) = oversized {
            assert!(out.rotated_corrupt);
        }

        // Symlink target is rejected.
        #[cfg(unix)]
        {
            let link_v2 = dir.join("link-v2.json");
            let real_v2 = dir.join("real-v2.json");
            let _ = save_workbench_layout_v2(&real_v2, &other);
            let _ = std::os::unix::fs::symlink(&real_v2, &link_v2);
            assert!(load_or_migrate_workbench_layout_v2(&link_v2, None, wrong_hash).is_err());
            assert!(save_workbench_layout_v2(&link_v2, &other).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn layout_bounds_align_with_srx_kit_and_coordinate_side_widths_preserves_center_stage() {
        use super::{
            DEFAULT_INSPECTOR_WIDTH_PX, DEFAULT_RAIL_WIDTH_PX, DEFAULT_TERMINAL_HEIGHT_PX,
            MAX_INSPECTOR_WIDTH_PX, MAX_RAIL_WIDTH_PX, MAX_TERMINAL_HEIGHT_PX,
            MIN_CENTER_STAGE_WIDTH_PX, MIN_INSPECTOR_WIDTH_PX, MIN_RAIL_WIDTH_PX,
            MIN_TERMINAL_HEIGHT_PX, SASH_WIDTH_PX, coordinate_side_widths,
        };

        assert_eq!(MIN_RAIL_WIDTH_PX, f32::from(srx_kit::MIN_RAIL_WIDTH_PX));
        assert_eq!(MAX_RAIL_WIDTH_PX, f32::from(srx_kit::MAX_RAIL_WIDTH_PX));
        assert_eq!(
            DEFAULT_RAIL_WIDTH_PX,
            f32::from(srx_kit::DEFAULT_RAIL_WIDTH_PX)
        );
        assert_eq!(
            MIN_INSPECTOR_WIDTH_PX,
            f32::from(srx_kit::MIN_DRAWER_WIDTH_PX)
        );
        assert_eq!(
            MAX_INSPECTOR_WIDTH_PX,
            f32::from(srx_kit::MAX_DRAWER_WIDTH_PX)
        );
        assert_eq!(
            DEFAULT_INSPECTOR_WIDTH_PX,
            f32::from(srx_kit::DEFAULT_DRAWER_WIDTH_PX)
        );
        assert_eq!(
            MIN_TERMINAL_HEIGHT_PX,
            f32::from(srx_kit::MIN_TERMINAL_HEIGHT_PX)
        );
        assert_eq!(
            MAX_TERMINAL_HEIGHT_PX,
            f32::from(srx_kit::MAX_TERMINAL_HEIGHT_PX)
        );
        assert_eq!(
            DEFAULT_TERMINAL_HEIGHT_PX,
            f32::from(srx_kit::DEFAULT_TERMINAL_HEIGHT_PX)
        );

        // At 880 px with both sides at max persisted widths, center stage stays >= 320 px
        // and both panels remain at or above their minimum usable widths.
        let (r880, i880) =
            coordinate_side_widths(880.0, true, MAX_RAIL_WIDTH_PX, true, MAX_INSPECTOR_WIDTH_PX);
        assert!(r880 >= MIN_RAIL_WIDTH_PX);
        assert!(i880 >= MIN_INSPECTOR_WIDTH_PX);
        assert!(880.0 - r880 - i880 - 2.0 * SASH_WIDTH_PX >= MIN_CENTER_STAGE_WIDTH_PX);

        // At 1024 px with both sides at max persisted widths, center stage stays >= 320 px.
        let (r1024, i1024) = coordinate_side_widths(
            1024.0,
            true,
            MAX_RAIL_WIDTH_PX,
            true,
            MAX_INSPECTOR_WIDTH_PX,
        );
        assert!(r1024 >= MIN_RAIL_WIDTH_PX);
        assert!(i1024 >= MIN_INSPECTOR_WIDTH_PX);
        assert!(1024.0 - r1024 - i1024 - 2.0 * SASH_WIDTH_PX >= MIN_CENTER_STAGE_WIDTH_PX);

        // Wide viewport honors requested widths without shrinking.
        let (r1600, i1600) = coordinate_side_widths(1600.0, true, 300.0, true, 420.0);
        assert_eq!((r1600, i1600), (300.0, 420.0));

        // Non-finite inputs sanitize safely.
        let (r_nan, i_nan) = coordinate_side_widths(880.0, true, f32::NAN, true, f32::INFINITY);
        assert!(r_nan.is_finite() && i_nan.is_finite());
        assert!(880.0 - r_nan - i_nan - 2.0 * SASH_WIDTH_PX >= MIN_CENTER_STAGE_WIDTH_PX);
    }
}

/// Sidecar schema version for `quota-panel.v1.json` (never touches `WorkbenchLayoutV1`).
pub const QUOTA_PANEL_SCHEMA_VER: u32 = 1;
/// Hard byte cap for `quota-panel.v1.json` (`32 KiB`).
pub const MAX_QUOTA_PANEL_BYTES: usize = 32 * 1024;
/// Sidecar filename storing quota drawer preferences beside `workbench-layout.v1.json`.
pub const QUOTA_PANEL_FILENAME: &str = "quota-panel.v1.json";

/// Sidecar preferences for the ambient quota pill and minimal shell (`quota-panel.v1.json`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaPanelStateV1 {
    pub schema_ver: u32,
    pub popover_open: bool,
    pub minimal_chrome_enabled: bool,
    pub selected_window: String,
    pub show_provenance_age: bool,
}

impl Default for QuotaPanelStateV1 {
    fn default() -> Self {
        Self {
            schema_ver: QUOTA_PANEL_SCHEMA_VER,
            popover_open: false,
            minimal_chrome_enabled: true,
            selected_window: "rolling_5h".to_owned(),
            show_provenance_age: true,
        }
    }
}

impl QuotaPanelStateV1 {
    /// Clamps persisted window label and schema version to valid values.
    pub fn sanitized(mut self) -> Self {
        self.schema_ver = QUOTA_PANEL_SCHEMA_VER;
        if !matches!(
            self.selected_window.as_str(),
            "burst" | "rolling_5h" | "rolling_7d" | "rolling_30d"
        ) {
            self.selected_window = "rolling_5h".to_owned();
        }
        self
    }
}

/// Loads sidecar `quota-panel.v1.json`, returning defaults on missing, corrupt, or unknown-field files.
pub fn load_or_default_quota_panel_file(path: &Path) -> Result<QuotaPanelStateV1, SurfaceError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(QuotaPanelStateV1::default()),
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating quota-panel '{}': {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SurfaceError::Platform(
            "refusing symlink or non-regular quota-panel file".to_owned(),
        ));
    }
    if meta.len() > MAX_QUOTA_PANEL_BYTES as u64 {
        return Ok(QuotaPanelStateV1::default());
    }
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening quota-panel '{}': {e}",
                path.display()
            ))
        })?
    };
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_QUOTA_PANEL_BYTES as u64) as usize);
    file.take((MAX_QUOTA_PANEL_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            SurfaceError::Platform(format!(
                "failed reading quota-panel '{}': {e}",
                path.display()
            ))
        })?;
    if bytes.len() > MAX_QUOTA_PANEL_BYTES {
        return Ok(QuotaPanelStateV1::default());
    }
    let Ok(parsed) = serde_json::from_slice::<QuotaPanelStateV1>(&bytes) else {
        return Ok(QuotaPanelStateV1::default());
    };
    if parsed.schema_ver != QUOTA_PANEL_SCHEMA_VER {
        return Ok(QuotaPanelStateV1::default());
    }
    Ok(parsed.sanitized())
}

/// Atomically writes sidecar `quota-panel.v1.json` with owner-only `0o600` permissions on Unix.
pub fn save_quota_panel_file(path: &Path, state: &QuotaPanelStateV1) -> Result<(), SurfaceError> {
    let clean = state.clone().sanitized();
    let bytes = serde_json::to_vec_pretty(&clean)
        .map_err(|e| SurfaceError::Platform(format!("failed serializing quota-panel: {e}")))?;
    if bytes.len() > MAX_QUOTA_PANEL_BYTES {
        return Err(SurfaceError::Platform(
            "serialized quota-panel exceeds byte cap".to_owned(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SurfaceError::Platform(
                "refusing symlink quota-panel target".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating quota-panel target '{}': {err}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed creating quota-panel dir '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let tmp_path = temp_path_for(path);
    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(&tmp_path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening temp quota-panel '{}': {e}",
                tmp_path.display()
            ))
        })?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                SurfaceError::Platform(format!(
                    "failed setting mode 0600 on '{}': {e}",
                    tmp_path.display()
                ))
            })?;
    }
    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed writing temp quota-panel '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed committing quota-panel '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod quota_panel_tests {
    use super::*;

    #[test]
    fn quota_panel_sidecar_roundtrips_rejects_symlinks_and_defaults_on_unknown_fields() {
        let dir = std::env::temp_dir().join(format!("srx-quota-panel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let path = dir.join(QUOTA_PANEL_FILENAME);

        let want = QuotaPanelStateV1 {
            schema_ver: 1,
            popover_open: true,
            minimal_chrome_enabled: true,
            selected_window: "rolling_7d".to_owned(),
            show_provenance_age: false,
        };
        save_quota_panel_file(&path, &want).unwrap_or_else(|e| panic!("save: {e}"));
        let got = load_or_default_quota_panel_file(&path).unwrap_or_else(|e| panic!("load: {e}"));
        assert_eq!(got, want);

        // Unknown field falls back cleanly to default without touching workbench-layout.v1.json.
        fs::write(
            &path,
            br#"{"schema_ver":1,"popover_open":true,"minimal_chrome_enabled":true,"selected_window":"rolling_5h","show_provenance_age":true,"extra":1}"#,
        )
        .unwrap_or_else(|e| panic!("write unknown: {e}"));
        let fallback =
            load_or_default_quota_panel_file(&path).unwrap_or_else(|e| panic!("load fb: {e}"));
        assert_eq!(fallback, QuotaPanelStateV1::default());

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&path, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(load_or_default_quota_panel_file(&link).is_err());
            assert!(save_quota_panel_file(&link, &want).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

/// Sidecar schema version for Frame-0 `session-headers.v1.json`.
pub const SESSION_HEADERS_SCHEMA_VER: u32 = 1;
/// Sidecar filename storing scrubbed Frame-0 session headers beside `ui-state.v1.json`.
pub const SESSION_HEADERS_FILENAME: &str = "session-headers.v1.json";
/// Hard byte cap for serialized `session-headers.v1.json` (`64 KiB`).
pub const MAX_SESSION_HEADERS_BYTES: usize = 64 * 1024;
/// Maximum number of session headers retained for Frame-0 boot.
pub const MAX_SESSION_HEADERS_COUNT: usize = 64;
const MAX_SESSION_HEADER_TITLE_BYTES: usize = 120;

/// One scrubbed session header persisted for Frame-0 cold start.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHeaderEntryV1 {
    pub session_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    pub agent_mode: String,
    #[serde(default)]
    pub archived: bool,
    pub updated_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
}

/// Frame-0 session headers cache (`session-headers.v1.json`, `0o600`, `<= 64 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHeadersV1 {
    pub schema_ver: u32,
    #[serde(default)]
    pub headers: Vec<SessionHeaderEntryV1>,
}

impl Default for SessionHeadersV1 {
    fn default() -> Self {
        Self {
            schema_ver: SESSION_HEADERS_SCHEMA_VER,
            headers: Vec::new(),
        }
    }
}

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn scrub_header_text(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible(*c))
        .collect();
    let (redacted, _) = LinearSecretMatcher::new().redact(&stripped);
    let trimmed = redacted.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

impl SessionHeadersV1 {
    /// Scrubs secrets, BiDi/control characters, bounds count/title, and deduplicates by `session_id`.
    pub fn sanitized(mut self) -> Self {
        self.schema_ver = SESSION_HEADERS_SCHEMA_VER;
        let mut seen = HashSet::new();
        let mut clean = Vec::with_capacity(self.headers.len().min(MAX_SESSION_HEADERS_COUNT));
        for entry in self.headers {
            if clean.len() >= MAX_SESSION_HEADERS_COUNT {
                break;
            }
            let session_id = scrub_header_text(&entry.session_id, 64);
            if session_id.is_empty() || !seen.insert(session_id.clone()) {
                continue;
            }
            let title = scrub_header_text(&entry.title, MAX_SESSION_HEADER_TITLE_BYTES);
            let repo_id = entry
                .repo_id
                .as_deref()
                .map(|v| scrub_header_text(v, 128))
                .filter(|v| !v.is_empty());
            let worktree_id = entry
                .worktree_id
                .as_deref()
                .map(|v| scrub_header_text(v, 128))
                .filter(|v| !v.is_empty());
            let agent_mode = match entry.agent_mode.trim() {
                "Build" | "Plan" | "General" | "Explore" => entry.agent_mode.trim().to_owned(),
                _ => "Build".to_owned(),
            };
            clean.push(SessionHeaderEntryV1 {
                session_id,
                title,
                repo_id,
                agent_mode,
                archived: entry.archived,
                updated_ns: entry.updated_ns,
                worktree_id,
            });
        }
        self.headers = clean;
        self
    }
}

/// Loads `session-headers.v1.json`, rejecting symlinks and defaulting on missing/corrupt/unknown-field files.
pub fn load_or_default_session_headers_file(path: &Path) -> Result<SessionHeadersV1, SurfaceError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(SessionHeadersV1::default()),
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating session-headers '{}': {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SurfaceError::Platform(format!(
            "refusing symlink or non-file session-headers '{}'",
            path.display()
        )));
    }
    if meta.len() > MAX_SESSION_HEADERS_BYTES as u64 {
        return Ok(SessionHeadersV1::default());
    }
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening session-headers '{}': {e}",
                path.display()
            ))
        })?
    };
    let mut buf = Vec::new();
    file.take((MAX_SESSION_HEADERS_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            SurfaceError::Platform(format!(
                "failed reading session-headers '{}': {e}",
                path.display()
            ))
        })?;
    if buf.len() > MAX_SESSION_HEADERS_BYTES {
        return Ok(SessionHeadersV1::default());
    }
    let Ok(parsed) = serde_json::from_slice::<SessionHeadersV1>(&buf) else {
        return Ok(SessionHeadersV1::default());
    };
    if parsed.schema_ver != SESSION_HEADERS_SCHEMA_VER {
        return Ok(SessionHeadersV1::default());
    }
    Ok(parsed.sanitized())
}

/// Atomically writes scrubbed `session-headers.v1.json` with owner-only `0o600` permissions on Unix.
pub fn save_session_headers_file(
    path: &Path,
    state: &SessionHeadersV1,
) -> Result<(), SurfaceError> {
    let clean = state.clone().sanitized();
    let bytes = serde_json::to_vec_pretty(&clean)
        .map_err(|e| SurfaceError::Platform(format!("failed serializing session-headers: {e}")))?;
    if bytes.len() > MAX_SESSION_HEADERS_BYTES {
        return Err(SurfaceError::Platform(
            "serialized session-headers exceeds 64 KiB cap".to_owned(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SurfaceError::Platform(
                "refusing symlink session-headers target".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SurfaceError::Platform(format!(
                "failed stating session-headers target '{}': {err}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed creating session-headers dir '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let tmp_path = temp_path_for(path);
    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
        }
        opts.open(&tmp_path).map_err(|e| {
            SurfaceError::Platform(format!(
                "failed opening temp session-headers '{}': {e}",
                tmp_path.display()
            ))
        })?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                SurfaceError::Platform(format!(
                    "failed setting mode 0600 on '{}': {e}",
                    tmp_path.display()
                ))
            })?;
    }
    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed writing temp session-headers '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SurfaceError::Platform(format!(
            "failed committing session-headers '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod session_headers_tests {
    use super::*;

    #[test]
    fn session_headers_roundtrip_scrubs_secrets_sets_0600_and_enforces_cap() {
        let dir = std::env::temp_dir().join(format!("srx-sess-headers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let path = dir.join(SESSION_HEADERS_FILENAME);

        let raw = SessionHeadersV1 {
            schema_ver: 1,
            headers: vec![
                SessionHeaderEntryV1 {
                    session_id: "s-1".to_owned(),
                    title: "Fix ghp_1234567890abcdefghijklmnopqrstuvwxyz\u{202E}".to_owned(),
                    repo_id: Some("repo-1".to_owned()),
                    agent_mode: "Build".to_owned(),
                    archived: false,
                    updated_ns: 100,
                    worktree_id: Some("wt-1".to_owned()),
                },
                SessionHeaderEntryV1 {
                    session_id: "s-1".to_owned(),
                    title: "duplicate".to_owned(),
                    repo_id: None,
                    agent_mode: "Plan".to_owned(),
                    archived: false,
                    updated_ns: 101,
                    worktree_id: None,
                },
            ],
        };
        save_session_headers_file(&path, &raw).unwrap_or_else(|e| panic!("save: {e}"));
        let got =
            load_or_default_session_headers_file(&path).unwrap_or_else(|e| panic!("load: {e}"));
        assert_eq!(got.headers.len(), 1);
        assert!(!got.headers[0].title.contains("ghp_1234567890"));
        assert!(!got.headers[0].title.contains('\u{202E}'));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&path)
                .unwrap_or_else(|e| panic!("stat: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let link = dir.join("link-headers.json");
            std::os::unix::fs::symlink(&path, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(load_or_default_session_headers_file(&link).is_err());
            assert!(save_session_headers_file(&link, &raw).is_err());
        }

        // Oversized (> 64 KiB) file defaults safely on load.
        fs::write(&path, vec![b'x'; MAX_SESSION_HEADERS_BYTES + 1])
            .unwrap_or_else(|e| panic!("write big: {e}"));
        let fallback =
            load_or_default_session_headers_file(&path).unwrap_or_else(|e| panic!("load big: {e}"));
        assert!(fallback.headers.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
