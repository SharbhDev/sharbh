pub mod check;
pub mod community;
pub mod deferred;
pub mod glossary;
pub mod narrative;
pub mod refcheck;
pub mod render;
pub mod scan;
pub mod sha256;
pub mod tokens;

use check::{Violation, collect_markdown_files, is_header_required, rel_path};
use render::{sync_design_frontmatter, sync_text_with_options};
use scan::{RepoFacts, scan_repo};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_DOC_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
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
const UNIX_O_NOFOLLOW: i32 = 0x20000;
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

pub(crate) fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "path '{}' must be a regular non-symlink file",
                path.display()
            ),
        ));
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("opened path '{}' is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path '{}' changed between stat and open", path.display()),
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file '{}' exceeds {max_bytes} byte cap", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub(crate) fn write_regular_atomic(path: &Path, content: &str) -> io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to overwrite symlink or non-regular file '{}'",
                    path.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing symlink or non-directory parent '{}'",
                parent.display()
            ),
        ));
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("doc");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts.open(&tmp)?;
    if !file.metadata()?.file_type().is_file() {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("temp path '{}' is not a regular file", tmp.display()),
        ));
    }
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

pub fn sync_repo(root: &Path) -> io::Result<(RepoFacts, Vec<String>)> {
    let facts = scan_repo(root)?;
    let files = collect_markdown_files(root)?;
    let mut modified = Vec::new();

    for path in files {
        let rel = rel_path(root, &path);
        let text = read_regular_utf8_capped(&path, MAX_DOC_FILE_BYTES)?;
        let (stage_text, fm_changed) = if rel == "brand/DESIGN.md" {
            sync_design_frontmatter(&text, &facts)
        } else {
            (text, false)
        };
        let (updated, changed) =
            sync_text_with_options(&stage_text, &facts, is_header_required(&rel))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if fm_changed || changed {
            write_regular_atomic(&path, &updated)?;
            modified.push(rel);
        }
    }

    if let Some(Ok(tokens)) = facts.tokens.as_ref() {
        let gen_dir = root.join("brand/generated");
        fs::create_dir_all(&gen_dir)?;
        let tokens_rs_path = gen_dir.join("tokens.rs");
        let expected_rs = tokens.render_tokens_rs();
        let needs_write = match fs::symlink_metadata(&tokens_rs_path) {
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "brand/generated/tokens.rs '{}' must be a regular non-symlink file",
                        tokens_rs_path.display()
                    ),
                ));
            }
            Ok(_) => read_regular_utf8_capped(&tokens_rs_path, MAX_DOC_FILE_BYTES)? != expected_rs,
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(e),
        };
        if needs_write {
            write_regular_atomic(&tokens_rs_path, &expected_rs)?;
            modified.push("brand/generated/tokens.rs".to_owned());
        }

        if let Some(community_res) = community::load_community_catalog(root, Some(tokens))? {
            let catalog = community_res.map_err(|errs| {
                let first = errs
                    .first()
                    .map(|e| format!("{}:{} [{}] {}", e.file, e.line, e.code, e.message))
                    .unwrap_or_else(|| "community theme validation failed".to_owned());
                io::Error::new(io::ErrorKind::InvalidData, first)
            })?;
            let comm_rs_path = gen_dir.join("community.rs");
            let expected_comm = catalog.render_community_rs();
            let needs_comm_write = match fs::symlink_metadata(&comm_rs_path) {
                Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "brand/generated/community.rs '{}' must be a regular non-symlink file",
                            comm_rs_path.display()
                        ),
                    ));
                }
                Ok(_) => {
                    read_regular_utf8_capped(&comm_rs_path, MAX_DOC_FILE_BYTES)? != expected_comm
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                Err(e) => return Err(e),
            };
            if needs_comm_write {
                write_regular_atomic(&comm_rs_path, &expected_comm)?;
                modified.push("brand/generated/community.rs".to_owned());
            }
        }

        let assets_dir = root.join("brand/assets");
        if fs::symlink_metadata(&assets_dir)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        {
            let mut svgs = Vec::new();
            for entry in fs::read_dir(&assets_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if fs::symlink_metadata(&path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                    && path.extension().and_then(|e| e.to_str()) == Some("svg")
                {
                    svgs.push(path);
                }
            }
            svgs.sort();
            for svg_path in svgs {
                let svg_text = read_regular_utf8_capped(&svg_path, MAX_DOC_FILE_BYTES)?;
                let (updated_svg, svg_changed) = tokens.sync_svg_palette_blocks(&svg_text);
                if svg_changed {
                    write_regular_atomic(&svg_path, &updated_svg)?;
                    modified.push(rel_path(root, &svg_path));
                }
            }
        }
    }

    Ok((facts, modified))
}

pub fn check_all(root: &Path) -> io::Result<(RepoFacts, Vec<Violation>)> {
    let facts = scan_repo(root)?;
    let mut violations = check::check_repo(root, &facts)?;
    let brand_tokens = facts.tokens.as_ref().and_then(|r| r.as_ref().ok());
    community::check_community_themes(root, brand_tokens, &mut violations)?;
    let _ = refcheck::check_repo(root, &mut violations)?;
    Ok((facts, violations))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_io_helpers_enforce_cap_and_reject_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-docgen-lib-io-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let file = dir.join("doc.md");
        write_regular_atomic(&file, "# Hello\n").unwrap_or_else(|e| panic!("write: {e}"));
        let got = read_regular_utf8_capped(&file, 64).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(got, "# Hello\n");
        assert!(read_regular_utf8_capped(&file, 4).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.md");
            std::os::unix::fs::symlink(&file, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_regular_utf8_capped(&link, 64).is_err());
            assert!(write_regular_atomic(&link, "nope").is_err());

            let link_dir = std::env::temp_dir().join(format!(
                "srx-docgen-lib-linkdir-{}-{nanos}",
                std::process::id()
            ));
            let _ = fs::remove_file(&link_dir);
            std::os::unix::fs::symlink(&dir, &link_dir)
                .unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(write_regular_atomic(&link_dir.join("out.md"), "nope").is_err());
            let _ = fs::remove_file(&link_dir);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
