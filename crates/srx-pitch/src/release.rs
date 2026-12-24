//! Pitch release packager and verifier (`pitch-v<VERSION>-r<N>`, `SHA256SUMS`, optional SSH sig).

use crate::deck::LoadedPitch;
use crate::error::PitchError;
use crate::media::{MAX_PAGES_MEDIA_BYTES, render_media};
use crate::pdf::build_pdf;
use crate::pptx::build_pptx;
use srx_research::sha256::sha256_hex;
use srx_track::yaml::parse_yaml;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::process::Command;

const MAX_RELEASE_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SHA256SUMS_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RELEASE_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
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
const UNIX_O_NOFOLLOW: i32 = 0;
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

fn read_regular_bytes_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, PitchError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PitchError::ComplianceViolation(format!(
            "Path '{}' must be a regular non-symlink file.",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(PitchError::ComplianceViolation(format!(
            "Opened path '{}' is not a regular file.",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(PitchError::ComplianceViolation(format!(
                "Path '{}' changed between stat and open.",
                path.display()
            )));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(PitchError::BudgetExceeded(format!(
            "File '{}' exceeds {max_bytes} byte cap.",
            path.display()
        )));
    }
    Ok(buf)
}

fn check_optional_regular_file(path: &Path) -> Result<bool, PitchError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(PitchError::ComplianceViolation(format!(
                    "Path '{}' must be a regular non-symlink file.",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PitchError::Io(e)),
    }
}

#[derive(Debug, Clone)]
pub struct PackageReport {
    pub tag: String,
    pub pptx_file: String,
    pub pdf_file: String,
    pub sha256sums_digest: String,
    pub media_files: Vec<String>,
}

pub fn validate_revision_monotonic(
    repo_root: &Path,
    version: &str,
    revision: u32,
) -> Result<(), PitchError> {
    if revision == 0 {
        return Err(PitchError::InvalidSpec(
            "Release revision must be >= 1.".to_owned(),
        ));
    }
    let rel_path = repo_root.join("pitch/release.yaml");
    if !check_optional_regular_file(&rel_path)? {
        return Ok(());
    }
    let raw = crate::read_regular_utf8_capped(&rel_path, MAX_RELEASE_MANIFEST_BYTES)?;
    let val = parse_yaml(&raw)
        .map_err(|e| PitchError::InvalidSpec(format!("pitch/release.yaml: {e}")))?;
    let prev_ver = val.get_str("version").unwrap_or("");
    let prev_rev = val.get_i64("revision").unwrap_or(0) as u32;
    if prev_ver == version && revision <= prev_rev {
        return Err(PitchError::VerificationFailed(format!(
            "Revision r{revision} must be strictly greater than existing r{prev_rev} for version {version}."
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct PackageReleaseOpts<'a> {
    pub version: &'a str,
    pub revision: u32,
    pub audio_dir: Option<&'a Path>,
    pub narration_source: Option<&'a str>,
    pub out_dir: &'a Path,
    pub write_manifest: Option<&'a Path>,
}

pub fn package_release(
    repo_root: &Path,
    loaded: &LoadedPitch,
    opts: PackageReleaseOpts<'_>,
) -> Result<PackageReport, PitchError> {
    let PackageReleaseOpts {
        version,
        revision,
        audio_dir,
        narration_source,
        out_dir,
        write_manifest,
    } = opts;
    validate_revision_monotonic(repo_root, version, revision)?;
    fs::create_dir_all(out_dir)?;

    let tag = format!("pitch-v{version}-r{revision}");
    let pptx_file = format!("sharbh-pitch-{version}.pptx");
    let pdf_file = format!("sharbh-pitch-{version}.pdf");

    let pptx_bytes = build_pptx(loaded)?;
    let pdf_bytes = build_pdf(loaded)?;
    fs::write(out_dir.join(&pptx_file), &pptx_bytes)?;
    fs::write(out_dir.join(&pdf_file), &pdf_bytes)?;

    let mut sums_map: BTreeMap<String, String> = BTreeMap::new();
    sums_map.insert(pptx_file.clone(), sha256_hex(&pptx_bytes));
    sums_map.insert(pdf_file.clone(), sha256_hex(&pdf_bytes));

    let mut media_files = Vec::new();
    let mut video_mp4 = None;
    let mut audio_m4a = None;
    let mut audio_opus = None;
    let mut captions_vtt = None;
    let mut poster_png = None;

    if let Some(dir) = audio_dir {
        let media = render_media(loaded, Some(dir), out_dir, false)?;
        let mut names = vec![
            media.video_mp4.clone(),
            media.captions_vtt.clone(),
            media.poster_png.clone(),
        ];
        video_mp4 = Some(media.video_mp4);
        captions_vtt = Some(media.captions_vtt);
        poster_png = Some(media.poster_png);
        if let Some(m4a) = media.audio_m4a {
            names.push(m4a.clone());
            audio_m4a = Some(m4a);
        }
        if let Some(opus) = media.audio_opus {
            names.push(opus.clone());
            audio_opus = Some(opus);
        }
        for name in names {
            let bytes = read_regular_bytes_capped(&out_dir.join(&name), MAX_PAGES_MEDIA_BYTES)?;
            sums_map.insert(name.clone(), sha256_hex(&bytes));
            media_files.push(name);
        }
    }

    let mut sums = String::new();
    for (name, sha) in &sums_map {
        let _ = writeln!(sums, "{sha}  {name}");
    }
    fs::write(out_dir.join("SHA256SUMS"), sums.as_bytes())?;
    let sha256sums_digest = sha256_hex(sums.as_bytes());

    if let Some(manifest_path) = write_manifest {
        let mut yaml = String::new();
        let _ = writeln!(yaml, "schema_version: 1");
        let _ = writeln!(yaml, "tag: \"{tag}\"");
        let _ = writeln!(yaml, "version: \"{version}\"");
        let _ = writeln!(yaml, "revision: {revision}");
        let _ = writeln!(yaml, "sha256sums_digest: \"{sha256sums_digest}\"");
        let _ = writeln!(yaml, "pptx_file: \"{pptx_file}\"");
        let _ = writeln!(yaml, "pdf_file: \"{pdf_file}\"");
        if let Some(src) = narration_source.filter(|s| !s.trim().is_empty()) {
            let escaped = src.trim().replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(yaml, "narration_source: \"{escaped}\"");
        }
        if let Some(ref v) = video_mp4 {
            let _ = writeln!(yaml, "video_mp4: \"{v}\"");
        }
        if let Some(ref a) = audio_m4a {
            let _ = writeln!(yaml, "audio_m4a: \"{a}\"");
        }
        if let Some(ref o) = audio_opus {
            let _ = writeln!(yaml, "audio_opus: \"{o}\"");
        }
        if let Some(ref c) = captions_vtt {
            let _ = writeln!(yaml, "captions_vtt: \"{c}\"");
        }
        if let Some(ref p) = poster_png {
            let _ = writeln!(yaml, "poster_png: \"{p}\"");
        }
        if let Some(parent) = manifest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(manifest_path, yaml.as_bytes())?;
    }

    Ok(PackageReport {
        tag,
        pptx_file,
        pdf_file,
        sha256sums_digest,
        media_files,
    })
}

pub fn verify_release(repo_root: &Path, dir: &Path) -> Result<String, PitchError> {
    let sums_path = dir.join("SHA256SUMS");
    let sums_bytes = match read_regular_bytes_capped(&sums_path, MAX_SHA256SUMS_BYTES) {
        Ok(bytes) => bytes,
        Err(PitchError::Io(e)) => {
            return Err(PitchError::VerificationFailed(format!(
                "Missing SHA256SUMS: {e}"
            )));
        }
        Err(other) => return Err(other),
    };
    let sums_text = String::from_utf8(sums_bytes.clone())
        .map_err(|_| PitchError::VerificationFailed("SHA256SUMS is not valid UTF-8.".to_owned()))?;
    let digest = sha256_hex(&sums_bytes);

    let mut entries = 0usize;
    for raw in sums_text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((expected_sha, name)) = line.split_once("  ") else {
            return Err(PitchError::VerificationFailed(format!(
                "Malformed SHA256SUMS line: '{line}'."
            )));
        };
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(PitchError::VerificationFailed(format!(
                "Unsafe filename in SHA256SUMS: '{name}'."
            )));
        }
        let ext = Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_media = matches!(ext.as_str(), "mp4" | "m4a" | "opus" | "vtt" | "png");
        let cap = if is_media {
            MAX_PAGES_MEDIA_BYTES
        } else {
            MAX_RELEASE_ARTIFACT_BYTES
        };
        let file_path = dir.join(name);
        let bytes = read_regular_bytes_capped(&file_path, cap)?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != expected_sha {
            return Err(PitchError::VerificationFailed(format!(
                "SHA-256 mismatch for '{name}': expected {expected_sha}, got {actual_sha}."
            )));
        }
        entries += 1;
    }
    if entries == 0 {
        return Err(PitchError::VerificationFailed(
            "SHA256SUMS contains zero entries.".to_owned(),
        ));
    }

    let sig_path = dir.join("SHA256SUMS.sig");
    let signers_path = repo_root.join(".srx/allowed_signers");
    if check_optional_regular_file(&sig_path)? && check_optional_regular_file(&signers_path)? {
        let mut cmd = Command::new("ssh-keygen");
        cmd.args([
            "-Y",
            "verify",
            "-f",
            &signers_path.to_string_lossy(),
            "-I",
            "sarvex@sharbh",
            "-n",
            "file",
            "-s",
            &sig_path.to_string_lossy(),
        ]);
        let status = crate::run_command_bounded(
            &mut cmd,
            Some(&sums_bytes),
            crate::VERIFY_CMD_TIMEOUT,
            crate::MAX_CMD_STDOUT_BYTES,
            crate::MAX_CMD_STDERR_BYTES,
        )
        .map_err(|e| PitchError::VerificationFailed(format!("ssh-keygen failed: {e}")))?;
        if !status.status.success() {
            return Err(PitchError::VerificationFailed(format!(
                "SSH signature verification failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            )));
        }
    }

    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-pitch-release-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn verify_release_accepts_regular_artifacts() {
        let dir = unique_tmp_dir("valid");
        let payload = b"pitch-deck-bytes";
        let _ = fs::write(dir.join("deck.pdf"), payload);
        let sums = format!("{}  deck.pdf\n", sha256_hex(payload));
        let _ = fs::write(dir.join("SHA256SUMS"), &sums);

        let res = verify_release(&dir, &dir);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_ok(), "expected valid release to verify: {res:?}");
    }

    #[test]
    fn read_regular_bytes_capped_rejects_oversized_file() {
        let dir = unique_tmp_dir("cap");
        let p = dir.join("big.bin");
        let _ = fs::write(&p, vec![b'x'; 64]);

        let res = read_regular_bytes_capped(&p, 32);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(PitchError::BudgetExceeded(_))),
            "expected BudgetExceeded, got {res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_release_rejects_symlinked_artifact_and_manifest() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink");
        let real = dir.join("real.pdf");
        let payload = b"secret-bytes";
        let _ = fs::write(&real, payload);
        let link = dir.join("deck.pdf");
        let _ = symlink(&real, &link);
        let sums = format!("{}  deck.pdf\n", sha256_hex(payload));
        let _ = fs::write(dir.join("SHA256SUMS"), &sums);

        let res_artifact = verify_release(&dir, &dir);
        assert!(
            matches!(res_artifact, Err(PitchError::ComplianceViolation(_))),
            "expected symlinked artifact rejection, got {res_artifact:?}"
        );

        let sums_real = dir.join("real_sums");
        let _ = fs::write(&sums_real, &sums);
        let _ = fs::remove_file(dir.join("SHA256SUMS"));
        let _ = symlink(&sums_real, dir.join("SHA256SUMS"));

        let res_manifest = verify_release(&dir, &dir);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res_manifest, Err(PitchError::ComplianceViolation(_))),
            "expected symlinked SHA256SUMS rejection, got {res_manifest:?}"
        );
    }
}
