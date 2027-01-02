//! Confined user shader path guard with `BLAKE3` verification (`ADR-0055`, `Gfx-M2`).

use crate::dag::KernelError;
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq as _;

/// Maximum accepted byte size for one confined user shader file (`16 KiB`).
pub const MAX_USER_SHADER_BYTES: usize = 16_384;

#[cfg(unix)]
const DIR_MASK_CONFIG: u32 = 0o6022;
#[cfg(unix)]
const DIR_MASK_PRIVATE: u32 = 0o6077;

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const WIN_READ_CONTROL: u32 = 0x0002_0000;

fn hex_nibble_lower(b: u8) -> Result<u8, KernelError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(KernelError::PolicyDenied(
            "expected_blake3 contains invalid lowercase hex byte".to_owned(),
        )),
    }
}

fn validate_hex_blake3(expected: &str) -> Result<[u8; 32], KernelError> {
    let raw = expected.as_bytes();
    if raw.len() != 64 {
        return Err(KernelError::PolicyDenied(
            "expected_blake3 must be 64 lowercase ASCII hex characters".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        out[idx] = (hex_nibble_lower(pair[0])? << 4) | hex_nibble_lower(pair[1])?;
    }
    if out == [0u8; 32] {
        return Err(KernelError::PolicyDenied(
            "expected_blake3 must not be all-zero".to_owned(),
        ));
    }
    Ok(out)
}

fn validate_shader_path_syntax(path: &Path, label: &str) -> Result<(), KernelError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be a non-empty absolute path"
        )));
    }
    let raw = path.to_string_lossy();
    if raw.contains('\0')
        || raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not contain NUL, control, or BiDi characters"
        )));
    }
    if raw.trim() != raw {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not have leading or trailing whitespace"
        )));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || raw.split(['/', '\\']).any(|s| s == "." || s == "..")
    {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not contain parent or current-dir traversal"
        )));
    }
    Ok(())
}

fn path_starts_with_platform(path: &Path, root: &Path) -> bool {
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        let mut p_it = path.components();
        for r_comp in root.components() {
            let Some(p_comp) = p_it.next() else {
                return false;
            };
            let p_s = p_comp.as_os_str().to_string_lossy();
            let r_s = r_comp.as_os_str().to_string_lossy();
            if !p_s.eq_ignore_ascii_case(&r_s) {
                return false;
            }
        }
        true
    } else {
        path.starts_with(root)
    }
}

fn is_forbidden_temp_dir(path: &Path) -> bool {
    let mut roots: Vec<PathBuf> = vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/private/tmp"),
        PathBuf::from("/dev/shm"),
        PathBuf::from("/var/folders"),
        PathBuf::from("/private/var/folders"),
        std::env::temp_dir(),
    ];
    let mut extra = Vec::new();
    for root in &roots {
        if let Ok(canon) = std::fs::canonicalize(root) {
            extra.push(canon);
        }
    }
    roots.extend(extra);
    let canon = std::fs::canonicalize(path).ok();
    roots.iter().any(|root| {
        path_starts_with_platform(path, root)
            || canon
                .as_ref()
                .is_some_and(|c| path_starts_with_platform(c, root))
    })
}

fn split_relative_shader_parts<'a>(
    shaders_dir: &Path,
    candidate: &'a Path,
) -> Result<(Vec<&'a str>, &'a str), KernelError> {
    let rel = candidate.strip_prefix(shaders_dir).map_err(|_| {
        KernelError::PolicyDenied("shader path must stay inside xdg_config_home/srx/shaders".into())
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    KernelError::PolicyDenied("shader path segment must be valid UTF-8".to_owned())
                })?;
                parts.push(s);
            }
            _ => {
                return Err(KernelError::PolicyDenied(
                    "shader path contains disallowed component".to_owned(),
                ));
            }
        }
    }
    let Some((leaf, subdirs)) = parts.split_last() else {
        return Err(KernelError::PolicyDenied(
            "shader path must point to a file beneath shaders directory".to_owned(),
        ));
    };
    Ok((subdirs.to_vec(), leaf))
}

fn verify_outside_repo_roots(
    shaders_dir: &Path,
    candidate: &Path,
    repo_roots: &[&Path],
) -> Result<(), KernelError> {
    let canon_shaders = std::fs::canonicalize(shaders_dir)
        .map_err(|e| KernelError::PolicyDenied(format!("cannot canonicalize shaders dir: {e}")))?;
    let canon_target = std::fs::canonicalize(candidate)
        .map_err(|e| KernelError::PolicyDenied(format!("cannot canonicalize shader file: {e}")))?;
    if !path_starts_with_platform(&canon_target, &canon_shaders) || canon_target == canon_shaders {
        return Err(KernelError::PolicyDenied(
            "canonical shader path escaped shaders directory".to_owned(),
        ));
    }
    for repo_root in repo_roots {
        if repo_root.as_os_str().is_empty() {
            continue;
        }
        if path_starts_with_platform(candidate, repo_root)
            || path_starts_with_platform(shaders_dir, repo_root)
        {
            return Err(KernelError::PolicyDenied(
                "shader path must stay outside repository roots".to_owned(),
            ));
        }
        if let Ok(canon_repo) = std::fs::canonicalize(repo_root)
            && (path_starts_with_platform(&canon_target, &canon_repo)
                || path_starts_with_platform(&canon_shaders, &canon_repo))
        {
            return Err(KernelError::PolicyDenied(
                "canonical shader path must stay outside repository roots".to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_shader_platform(
    xdg_config_home: &Path,
    rel_subdirs: &[&str],
    leaf: &str,
) -> Result<Vec<u8>, KernelError> {
    srx_sys::read_confined_private_file_unix(
        xdg_config_home,
        &[("srx", DIR_MASK_CONFIG), ("shaders", DIR_MASK_PRIVATE)],
        rel_subdirs,
        leaf,
        DIR_MASK_CONFIG,
        DIR_MASK_PRIVATE,
        MAX_USER_SHADER_BYTES,
    )
    .map_err(|e| KernelError::PolicyDenied(format!("confined shader read denied: {e}")))
}

#[cfg(windows)]
fn check_windows_dir_handle(path: &Path, label: &str) -> Result<(), KernelError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsHandle;
    let file = OpenOptions::new()
        .access_mode(WIN_READ_CONTROL)
        .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| KernelError::PolicyDenied(format!("cannot open {label}: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| KernelError::PolicyDenied(format!("cannot stat {label}: {e}")))?;
    if !meta.file_type().is_dir()
        || (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be a non-reparse directory"
        )));
    }
    srx_proto::verify_windows_admin_owned_handle(file.as_handle())
        .map_err(|e| KernelError::PolicyDenied(format!("{label} windows acl check failed: {e}")))
}

#[cfg(windows)]
fn read_shader_platform(
    xdg_config_home: &Path,
    rel_subdirs: &[&str],
    leaf: &str,
) -> Result<Vec<u8>, KernelError> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsHandle;
    let mut cur = xdg_config_home.to_path_buf();
    check_windows_dir_handle(&cur, "xdg_config_home")?;
    for seg in ["srx", "shaders"]
        .into_iter()
        .chain(rel_subdirs.iter().copied())
    {
        cur.push(seg);
        check_windows_dir_handle(&cur, "shader dir")?;
    }
    cur.push(leaf);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&cur)
        .map_err(|e| KernelError::PolicyDenied(format!("cannot open shader safely: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| KernelError::PolicyDenied(format!("cannot stat shader fd: {e}")))?;
    if !meta.file_type().is_file()
        || (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(KernelError::PolicyDenied(
            "shader must be a regular non-reparse file".to_owned(),
        ));
    }
    srx_proto::verify_windows_admin_owned_handle(file.as_handle())
        .map_err(|e| KernelError::PolicyDenied(format!("shader windows acl check failed: {e}")))?;
    if meta.len() > MAX_USER_SHADER_BYTES as u64 {
        return Err(KernelError::PolicyDenied(format!(
            "shader file exceeds {MAX_USER_SHADER_BYTES} byte limit"
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_USER_SHADER_BYTES as u64) as usize);
    file.take(MAX_USER_SHADER_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| KernelError::PolicyDenied(format!("failed to read shader file: {e}")))?;
    if bytes.len() > MAX_USER_SHADER_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "shader file exceeds {MAX_USER_SHADER_BYTES} byte limit"
        )));
    }
    Ok(bytes)
}

#[cfg(not(any(unix, windows)))]
fn read_shader_platform(
    _xdg_config_home: &Path,
    _rel_subdirs: &[&str],
    _leaf: &str,
) -> Result<Vec<u8>, KernelError> {
    Err(KernelError::PolicyDenied(
        "confined shader loading is unsupported on this platform".to_owned(),
    ))
}

fn verify_blake3_ct(bytes: &[u8], expected: &[u8; 32]) -> Result<(), KernelError> {
    let actual = blake3::hash(bytes);
    if !bool::from(actual.as_bytes().ct_eq(expected)) {
        return Err(KernelError::PolicyDenied(
            "shader BLAKE3 digest mismatch".to_owned(),
        ));
    }
    Ok(())
}

fn load_confined_user_shader_inner(
    xdg_config_home: &Path,
    candidate: &Path,
    expected_blake3: &str,
    repo_roots: &[&Path],
    reject_temp_xdg: bool,
) -> Result<Vec<u8>, KernelError> {
    let expected_digest = validate_hex_blake3(expected_blake3)?;
    validate_shader_path_syntax(xdg_config_home, "xdg_config_home")?;
    validate_shader_path_syntax(candidate, "shader candidate")?;
    if reject_temp_xdg && is_forbidden_temp_dir(xdg_config_home) {
        return Err(KernelError::PolicyDenied(
            "xdg_config_home must not reside inside a temporary directory".to_owned(),
        ));
    }
    let shaders_dir = xdg_config_home.join("srx").join("shaders");
    let (rel_subdirs, leaf) = split_relative_shader_parts(&shaders_dir, candidate)?;
    let bytes = read_shader_platform(xdg_config_home, &rel_subdirs, leaf)?;
    verify_outside_repo_roots(&shaders_dir, candidate, repo_roots)?;
    verify_blake3_ct(&bytes, &expected_digest)?;
    Ok(bytes)
}

/// Loads one user shader strictly beneath `<xdg_config_home>/srx/shaders`, outside `repo_roots`.
///
/// Rejects temp directories, symlinks, hardlinks, traversal, wrong ownership, permissive modes,
/// oversized payloads, and `BLAKE3` mismatches.
pub fn load_confined_user_shader(
    xdg_config_home: &Path,
    candidate: &Path,
    expected_blake3: &str,
    repo_roots: &[&Path],
) -> Result<Vec<u8>, KernelError> {
    load_confined_user_shader_inner(
        xdg_config_home,
        candidate,
        expected_blake3,
        repo_roots,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_hex_blake3_accepts_only_64_lower_hex() {
        let ok = "a".repeat(64);
        assert!(validate_hex_blake3(&ok).is_ok());
        assert!(validate_hex_blake3(&"A".repeat(64)).is_err());
        assert!(validate_hex_blake3(&"a".repeat(63)).is_err());
        assert!(validate_hex_blake3(&"g".repeat(64)).is_err());
        let zero_err = validate_hex_blake3(&"0".repeat(64));
        assert!(
            matches!(zero_err, Err(KernelError::PolicyDenied(ref msg)) if msg.contains("all-zero"))
        );
    }

    #[test]
    fn forbidden_temp_dir_rejects_dev_shm_and_var_folders() {
        assert!(is_forbidden_temp_dir(Path::new("/dev/shm/srx-test")));
        assert!(is_forbidden_temp_dir(Path::new("/var/folders/ab/cd/srx")));
        assert!(is_forbidden_temp_dir(Path::new(
            "/private/var/folders/ab/cd/srx"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn inner_loader_accepts_valid_private_shader_and_rejects_bad_digest() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root =
            std::env::temp_dir().join(format!("srx-shader-unit-{}-{nanos}", std::process::id()));
        let srx_dir = root.join("srx");
        let shaders_dir = srx_dir.join("shaders");
        std::fs::create_dir_all(&shaders_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        for d in [&root, &srx_dir, &shaders_dir] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|e| panic!("chmod dir: {e}"));
        }
        let file = shaders_dir.join("tint.wgsl");
        let payload = b"@fragment fn main() -> @location(0) vec4<f32> { return vec4(1.0); }\n";
        std::fs::write(&file, payload).unwrap_or_else(|e| panic!("write: {e}"));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod file: {e}"));
        let digest = blake3::hash(payload).to_hex().to_string();

        let loaded = load_confined_user_shader_inner(&root, &file, &digest, &[], false)
            .unwrap_or_else(|e| panic!("expected ok: {e}"));
        assert_eq!(loaded, payload);

        let wrong = "f".repeat(64);
        assert!(matches!(
            load_confined_user_shader_inner(&root, &file, &wrong, &[], false),
            Err(KernelError::PolicyDenied(ref msg)) if msg.contains("mismatch")
        ));
        let all_zero = "0".repeat(64);
        assert!(matches!(
            load_confined_user_shader_inner(&root, &file, &all_zero, &[], false),
            Err(KernelError::PolicyDenied(ref msg)) if msg.contains("all-zero")
        ));

        let _ = std::fs::remove_dir_all(&root);
    }
}
