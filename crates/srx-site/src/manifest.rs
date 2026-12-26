use crate::error::SiteError;
use srx_track::json::JsonValue;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_MANIFEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

fn reject_symlink_or_non_dir(dir: &Path) -> Result<(), SiteError> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "output directory must be a non-symlink directory: {}",
            dir.display()
        )));
    }
    Ok(())
}

pub(crate) fn ensure_non_symlink_subdir_chain(
    root: &Path,
    segments: &[&str],
) -> Result<std::path::PathBuf, SiteError> {
    reject_symlink_or_non_dir(root)?;
    let mut current = root.to_path_buf();
    for seg in segments {
        current = current.join(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(SiteError::SecurityViolation(format!(
                        "output subdirectory must be a non-symlink directory: {}",
                        current.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
            }
            Err(err) => return Err(SiteError::Io(err)),
        }
    }
    Ok(current)
}

pub(crate) fn write_atomic_nofollow_in_dir(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<(), SiteError> {
    reject_symlink_or_non_dir(dir)?;
    let target = dir.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SiteError::SecurityViolation(format!(
            "refusing to overwrite symlink or non-regular file: {}",
            target.display()
        )));
    }
    let seq = NEXT_MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::SecurityViolation(format!(
            "refusing to overwrite symlink or non-regular file: {}",
            target.display()
        )));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct BuildManifest {
    pub target: String,
    pub maturity: String,
    pub git_sha: String,
    pub version: String,
    pub mode: String,
    pub origin: String,
    pub base_path: String,
    pub route_count: usize,
    pub dossier_count: usize,
    pub ledger_source_count: usize,
    pub paper_count: usize,
    pub subtrack_count: usize,
    pub scenario_round_count: usize,
    pub js_file_count: usize,
    pub wasm_file_count: usize,
    pub non_arcade_js_file_count: usize,
    pub non_arcade_wasm_file_count: usize,
    pub arcade_js_file_count: usize,
    pub arcade_wasm_file_count: usize,
    pub arcade_wasm_gzip_bytes: usize,
    pub arcade_boot_js_gzip_bytes: usize,
    pub island_wasm_gzip_bytes: Option<usize>,
    pub island_boot_js_gzip_bytes: Option<usize>,
    pub flagship_js_file_count: usize,
    pub flagship_wasm_file_count: usize,
    pub flagship_wasm_gzip_bytes: Option<usize>,
    pub flagship_boot_js_gzip_bytes: Option<usize>,
    pub tools_page_gzip_bytes: usize,
    pub total_bytes: u64,
    pub release_manifest_sha256: Option<String>,
    pub bench_receipt_sha256: Option<String>,
    pub attack_proof_sha256: Option<String>,
    pub broken_link_count: usize,
}

impl BuildManifest {
    pub fn to_json_string(&self) -> String {
        let mut obj = JsonValue::empty_object();
        obj.set("schema_version", JsonValue::Int(1));
        obj.set("pillar", JsonValue::String("sharbh".to_owned()));
        obj.set("license", JsonValue::String("Apache-2.0".to_owned()));
        obj.set("maturity", JsonValue::String(self.maturity.clone()));
        obj.set("rss_path", JsonValue::String("/rss.xml".to_owned()));
        obj.set("llms_path", JsonValue::String("/llms.txt".to_owned()));
        obj.set("json_ld_enabled", JsonValue::Bool(true));
        obj.set("target", JsonValue::String(self.target.clone()));
        obj.set("git_sha", JsonValue::String(self.git_sha.clone()));
        obj.set("version", JsonValue::String(self.version.clone()));
        obj.set("mode", JsonValue::String(self.mode.clone()));
        obj.set("origin", JsonValue::String(self.origin.clone()));
        obj.set("base_path", JsonValue::String(self.base_path.clone()));
        obj.set("route_count", JsonValue::Int(self.route_count as i64));
        obj.set("dossier_count", JsonValue::Int(self.dossier_count as i64));
        obj.set(
            "ledger_source_count",
            JsonValue::Int(self.ledger_source_count as i64),
        );
        obj.set("paper_count", JsonValue::Int(self.paper_count as i64));
        obj.set("subtrack_count", JsonValue::Int(self.subtrack_count as i64));
        obj.set(
            "scenario_round_count",
            JsonValue::Int(self.scenario_round_count as i64),
        );
        obj.set("js_file_count", JsonValue::Int(self.js_file_count as i64));
        obj.set(
            "wasm_file_count",
            JsonValue::Int(self.wasm_file_count as i64),
        );
        obj.set(
            "non_arcade_js_file_count",
            JsonValue::Int(self.non_arcade_js_file_count as i64),
        );
        obj.set(
            "non_arcade_wasm_file_count",
            JsonValue::Int(self.non_arcade_wasm_file_count as i64),
        );
        obj.set(
            "arcade_js_file_count",
            JsonValue::Int(self.arcade_js_file_count as i64),
        );
        obj.set(
            "arcade_wasm_file_count",
            JsonValue::Int(self.arcade_wasm_file_count as i64),
        );
        obj.set(
            "arcade_wasm_gzip_bytes",
            JsonValue::Int(self.arcade_wasm_gzip_bytes as i64),
        );
        obj.set(
            "arcade_boot_js_gzip_bytes",
            JsonValue::Int(self.arcade_boot_js_gzip_bytes as i64),
        );
        obj.set(
            "island_wasm_gzip_bytes",
            match self.island_wasm_gzip_bytes {
                Some(n) => JsonValue::Int(n as i64),
                None => JsonValue::Null,
            },
        );
        obj.set(
            "island_boot_js_gzip_bytes",
            match self.island_boot_js_gzip_bytes {
                Some(n) => JsonValue::Int(n as i64),
                None => JsonValue::Null,
            },
        );
        obj.set(
            "flagship_js_file_count",
            JsonValue::Int(self.flagship_js_file_count as i64),
        );
        obj.set(
            "flagship_wasm_file_count",
            JsonValue::Int(self.flagship_wasm_file_count as i64),
        );
        obj.set(
            "flagship_wasm_gzip_bytes",
            match self.flagship_wasm_gzip_bytes {
                Some(n) => JsonValue::Int(n as i64),
                None => JsonValue::Null,
            },
        );
        obj.set(
            "flagship_boot_js_gzip_bytes",
            match self.flagship_boot_js_gzip_bytes {
                Some(n) => JsonValue::Int(n as i64),
                None => JsonValue::Null,
            },
        );
        obj.set(
            "tools_page_gzip_bytes",
            JsonValue::Int(self.tools_page_gzip_bytes as i64),
        );
        obj.set("total_bytes", JsonValue::Int(self.total_bytes as i64));
        obj.set(
            "release_manifest_sha256",
            JsonValue::opt_string(self.release_manifest_sha256.as_deref()),
        );
        obj.set(
            "bench_receipt_sha256",
            JsonValue::opt_string(self.bench_receipt_sha256.as_deref()),
        );
        obj.set(
            "attack_proof_sha256",
            JsonValue::opt_string(self.attack_proof_sha256.as_deref()),
        );
        obj.set(
            "broken_link_count",
            JsonValue::Int(self.broken_link_count as i64),
        );
        let mut s = obj.to_pretty_string();
        s.push('\n');
        s
    }

    pub fn write_to(&self, out_dir: &Path) -> Result<(), SiteError> {
        let json = self.to_json_string();
        write_atomic_nofollow_in_dir(out_dir, "build-manifest.json", json.as_bytes())
    }
}

pub fn is_valid_git_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn resolve_git_sha(repo_root: &Path) -> String {
    if let Ok(sha) = env::var("SRX_GIT_SHA") {
        let trimmed = sha.trim();
        if is_valid_git_sha(trimmed) {
            return trimmed.to_owned();
        }
    }
    if let Ok(sha) = env::var("GITHUB_SHA") {
        let trimmed = sha.trim();
        if is_valid_git_sha(trimmed) {
            return trimmed.to_owned();
        }
    }
    let mut cmd = crate::hardened_git_cmd(repo_root);
    cmd.args(["rev-parse", "HEAD"]);
    if let Ok(output) = crate::run_command_bounded(
        &mut cmd,
        None,
        crate::GIT_CMD_TIMEOUT,
        4_096,
        crate::MAX_CMD_STDERR_BYTES,
    ) && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
    {
        let trimmed = text.trim();
        if is_valid_git_sha(trimmed) {
            return trimmed.to_owned();
        }
    }
    "unknown".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> BuildManifest {
        BuildManifest {
            target: "website".to_owned(),
            maturity: "alpha".to_owned(),
            git_sha: "0123456789abcdef".to_owned(),
            version: "0.0.1".to_owned(),
            mode: "release".to_owned(),
            origin: "https://sharbh.dev".to_owned(),
            base_path: "/".to_owned(),
            route_count: 1,
            dossier_count: 0,
            ledger_source_count: 0,
            paper_count: 0,
            subtrack_count: 0,
            scenario_round_count: 0,
            js_file_count: 1,
            wasm_file_count: 0,
            non_arcade_js_file_count: 1,
            non_arcade_wasm_file_count: 0,
            arcade_js_file_count: 0,
            arcade_wasm_file_count: 0,
            arcade_wasm_gzip_bytes: 0,
            arcade_boot_js_gzip_bytes: 0,
            island_wasm_gzip_bytes: None,
            island_boot_js_gzip_bytes: None,
            flagship_js_file_count: 0,
            flagship_wasm_file_count: 0,
            flagship_wasm_gzip_bytes: None,
            flagship_boot_js_gzip_bytes: None,
            tools_page_gzip_bytes: 0,
            total_bytes: 128,
            release_manifest_sha256: None,
            bench_receipt_sha256: None,
            attack_proof_sha256: None,
            broken_link_count: 0,
        }
    }

    #[test]
    fn write_to_writes_manifest_atomically() {
        let dir =
            std::env::temp_dir().join(format!("srx-site-manifest-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
        let manifest = sample_manifest();
        manifest
            .write_to(&dir)
            .unwrap_or_else(|e| panic!("write_to failed: {e}"));
        let written = fs::read_to_string(dir.join("build-manifest.json"))
            .unwrap_or_else(|e| panic!("read failed: {e}"));
        assert!(written.contains("\"target\": \"website\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_to_rejects_symlink_target_and_symlink_dir() {
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("srx-site-manifest-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let out_dir = base.join("out");
        let real_dir = base.join("real");
        fs::create_dir_all(&out_dir).unwrap_or_else(|e| panic!("mkdir out: {e}"));
        fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));

        let sentinel = base.join("sentinel.json");
        fs::write(&sentinel, "original").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        symlink(&sentinel, out_dir.join("build-manifest.json"))
            .unwrap_or_else(|e| panic!("symlink target: {e}"));

        let manifest = sample_manifest();
        let err = manifest
            .write_to(&out_dir)
            .err()
            .unwrap_or_else(|| panic!("expected symlink target rejection"));
        assert!(matches!(err, SiteError::SecurityViolation(_)));
        let sentinel_after =
            fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(sentinel_after, "original");

        let link_dir = base.join("out-link");
        symlink(&real_dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
        let dir_err = manifest
            .write_to(&link_dir)
            .err()
            .unwrap_or_else(|| panic!("expected symlink dir rejection"));
        assert!(matches!(dir_err, SiteError::SecurityViolation(_)));

        let _ = fs::remove_dir_all(&base);
    }
}
