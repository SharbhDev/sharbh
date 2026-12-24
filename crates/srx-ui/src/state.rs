//! Atomic on-disk `ui-state.v1.json` persistence with `.bak` rotation (`VER-SURF-29`).

use srx_kit::{MAX_UI_STATE_BYTES, SrxCapRing, SurfaceError, UiStateStore};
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
/// Minimum left rail width in pixels.
pub const MIN_RAIL_WIDTH_PX: f32 = 180.0;
/// Maximum left rail width in pixels.
pub const MAX_RAIL_WIDTH_PX: f32 = 420.0;
/// Default left rail width in pixels.
pub const DEFAULT_RAIL_WIDTH_PX: f32 = 248.0;
/// Minimum right inspector width in pixels.
pub const MIN_INSPECTOR_WIDTH_PX: f32 = 240.0;
/// Maximum right inspector width in pixels.
pub const MAX_INSPECTOR_WIDTH_PX: f32 = 520.0;
/// Default right inspector width in pixels.
pub const DEFAULT_INSPECTOR_WIDTH_PX: f32 = 328.0;
/// Minimum center split ratio assigned to the code pane.
pub const MIN_SPLIT_RATIO: f32 = 0.25;
/// Maximum center split ratio assigned to the code pane.
pub const MAX_SPLIT_RATIO: f32 = 0.75;
/// Default center split ratio assigned to the code pane.
pub const DEFAULT_SPLIT_RATIO: f32 = 0.50;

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
            rail_collapsed: false,
            inspector_width_px: DEFAULT_INSPECTOR_WIDTH_PX,
            inspector_open: false,
            inspector_tab: "approvals".to_owned(),
            center_split: "side_by_side".to_owned(),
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

#[cfg(test)]
mod state_hardening_tests {
    use super::{
        WorkbenchLayoutV1, load_or_rotate_ui_state_file, load_or_rotate_workbench_layout_file,
        save_ui_state_file, save_workbench_layout_file,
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
}
