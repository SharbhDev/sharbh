use super::{PackageOpts, V01_CLI_BINS, deb, write_sha256sums};
use crate::sha256::sha256_file;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const REPO_URL: &str = "https://github.com/SharbhDev/sharbh";
const PENDING: &str = "<SHA256_PENDING>";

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

fn reject_symlink_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "Output directory '{}' must be a non-symlink directory.",
            dir.display()
        ));
    }
    Ok(())
}

pub(super) fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("Cannot stat {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "Output directory '{}' must be a non-symlink directory.",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file '{}'.",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid output file name: {}", path.display()))?;
    let seq = NEXT_MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Cannot create temp file {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot write {}: {err}", path.display()));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file '{}'.",
            path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot install {}: {err}", path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ArtifactEntry {
    pub name: String,
    pub kind: String,
    pub target: String,
    pub bytes: u64,
    pub sha256: String,
}

fn hash_or_pending(hashes: &BTreeMap<String, ArtifactEntry>, name: &str) -> String {
    hashes
        .get(name)
        .map(|e| e.sha256.clone())
        .unwrap_or_else(|| PENDING.to_owned())
}

fn hash_upper_or_pending(hashes: &BTreeMap<String, ArtifactEntry>, name: &str) -> String {
    hashes
        .get(name)
        .map(|e| e.sha256.to_ascii_uppercase())
        .unwrap_or_else(|| PENDING.to_owned())
}

pub fn resolve_release_tag(version: &str, override_tag: Option<&str>) -> String {
    if let Some(raw) = override_tag {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed.starts_with('v')
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        {
            return trimmed.to_owned();
        }
    }
    format!("v{version}")
}

pub fn release_tag_for_version(version: &str) -> String {
    resolve_release_tag(version, std::env::var("SHARBH_RELEASE_TAG").ok().as_deref())
}

fn dl_url(version: &str, filename: &str) -> String {
    let tag = release_tag_for_version(version);
    format!("{REPO_URL}/releases/download/{tag}/{filename}")
}

pub fn channel_for_version(version: &str) -> &'static str {
    if version.contains("-alpha.") {
        "alpha"
    } else if version.contains("-beta.") {
        "beta"
    } else if version.contains("-rc.") {
        "rc"
    } else {
        "stable"
    }
}

pub fn channel_for_release(version: &str, tag: &str) -> &'static str {
    let base = channel_for_version(version);
    if base != "stable" {
        base
    } else if tag.contains("-r") {
        "alpha"
    } else {
        "stable"
    }
}

pub fn generate_all(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    let _ = repo_root;
    assemble_dir(version, &opts.out_dir, opts.dry_run)
}

pub fn assemble_dir(version: &str, out_dir: &Path, dry_run: bool) -> Result<(), String> {
    assemble_dir_with_published_at(version, out_dir, dry_run, None)
}

pub fn assemble_dir_with_published_at(
    version: &str,
    out_dir: &Path,
    dry_run: bool,
    published_at_fallback: Option<&str>,
) -> Result<(), String> {
    if dry_run {
        println!(
            "[manifests v{version}] Dry-run plan (output: {}):",
            out_dir.display()
        );
        for rel in [
            "sharbh.rb",
            "manifests/homebrew/sharbh.rb",
            "sharbh-cask.rb",
            "manifests/homebrew/Casks/sharbh.rb",
            "sharbh.json",
            "manifests/scoop/sharbh.json",
            "dev.sharbh.srx.yaml",
            "manifests/winget/dev.sharbh.srx.yaml",
            "manifests/aur/PKGBUILD",
            "manifests/aur/.SRCINFO",
            "manifests/chocolatey/sharbh.nuspec",
            "manifests/chocolatey/tools/chocolateyinstall.ps1",
            "manifests/nix/sharbh.nix",
            "manifests/nix/flake.nix",
            "manifests/homebrew/Casks/font-sharbh-nerd-font.rb (when sharbh-fonts archive is present)",
            "manifests/homebrew/Formula/sharbh-icons.rb (when sharbh-icons archive is present)",
            "manifests/homebrew/sharbh-alpha.rb (when prerelease)",
            "manifests/homebrew/Casks/sharbh-alpha.rb (when prerelease)",
            "manifests/scoop/sharbh-alpha.json (when prerelease)",
            "release-manifest.yaml",
            "release-v<VERSION>.json",
            "releases/v<VERSION>.json",
            "channel-<CHANNEL>.json",
            "releases/channel-<CHANNEL>.json",
            "SHA256SUMS",
        ] {
            println!("  - Emit {}/{rel}", out_dir.display());
        }
        return Ok(());
    }

    deb::validate_package_version(version)?;
    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let artifacts = scan_artifacts(out_dir)?;

    let brew = render_homebrew_formula(version, &artifacts);
    let brew_cask = render_homebrew_cask(version, &artifacts);
    let scoop = render_scoop_manifest(version, &artifacts);
    let winget = render_winget_manifest(version, &artifacts);
    let pkgbuild = render_aur_pkgbuild(version, &artifacts);
    let srcinfo = render_aur_srcinfo(version, &artifacts);
    let nuspec = render_chocolatey_nuspec(version);
    let choco_ps1 = render_chocolatey_install_ps1(version, &artifacts);
    let nix_pkg = render_nix_package(version, &artifacts);
    let nix_flake = render_nix_flake();

    let manifest_files: &[(&str, &str)] = &[
        ("sharbh.rb", &brew),
        ("manifests/homebrew/sharbh.rb", &brew),
        ("sharbh-cask.rb", &brew_cask),
        ("manifests/homebrew/Casks/sharbh.rb", &brew_cask),
        ("sharbh.json", &scoop),
        ("manifests/scoop/sharbh.json", &scoop),
        ("dev.sharbh.srx.yaml", &winget),
        ("manifests/winget/dev.sharbh.srx.yaml", &winget),
        ("manifests/aur/PKGBUILD", &pkgbuild),
        ("manifests/aur/.SRCINFO", &srcinfo),
        ("manifests/chocolatey/sharbh.nuspec", &nuspec),
        (
            "manifests/chocolatey/tools/chocolateyinstall.ps1",
            &choco_ps1,
        ),
        ("manifests/nix/sharbh.nix", &nix_pkg),
        ("manifests/nix/flake.nix", &nix_flake),
    ];

    reject_symlink_dir(out_dir)?;
    for (rel, content) in manifest_files {
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent() {
            reject_symlink_dir(parent)?;
            fs::create_dir_all(parent)
                .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
        }
        write_atomic_nofollow(&dst, content.as_bytes())
            .map_err(|e| format!("Cannot write {}: {e}", dst.display()))?;
    }

    let mut manifest_paths: Vec<&str> = manifest_files.iter().map(|(rel, _)| *rel).collect();
    let tag = release_tag_for_version(version);
    let channel = channel_for_release(version, &tag);
    if channel != "stable" {
        let alpha_brew = render_homebrew_formula_named("SharbhAlpha", version, &artifacts);
        let alpha_cask = render_homebrew_cask_named("sharbh-alpha", version, &artifacts);
        let alpha_files: &[(&str, &str)] = &[
            ("manifests/homebrew/sharbh-alpha.rb", &alpha_brew),
            ("manifests/homebrew/Casks/sharbh-alpha.rb", &alpha_cask),
            ("manifests/scoop/sharbh-alpha.json", &scoop),
        ];
        for (rel, content) in alpha_files {
            let dst = out_dir.join(rel);
            if let Some(parent) = dst.parent() {
                reject_symlink_dir(parent)?;
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
            }
            write_atomic_nofollow(&dst, content.as_bytes())
                .map_err(|e| format!("Cannot write {}: {e}", dst.display()))?;
            manifest_paths.push(*rel);
        }
    }
    let fonts_tarball = format!("sharbh-fonts-v{version}.tar.gz");
    if artifacts.contains_key(&fonts_tarball) {
        let font_cask = render_homebrew_font_cask(version, &artifacts);
        let rel = "manifests/homebrew/Casks/font-sharbh-nerd-font.rb";
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent() {
            reject_symlink_dir(parent)?;
            fs::create_dir_all(parent)
                .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
        }
        write_atomic_nofollow(&dst, font_cask.as_bytes())
            .map_err(|e| format!("Cannot write {}: {e}", dst.display()))?;
        manifest_paths.push(rel);
    }
    let icons_tarball = format!("sharbh-icons-v{version}.tar.gz");
    if artifacts.contains_key(&icons_tarball) {
        let icons_formula = render_homebrew_icons_formula(version, &artifacts);
        let rel = "manifests/homebrew/Formula/sharbh-icons.rb";
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent() {
            reject_symlink_dir(parent)?;
            fs::create_dir_all(parent)
                .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
        }
        write_atomic_nofollow(&dst, icons_formula.as_bytes())
            .map_err(|e| format!("Cannot write {}: {e}", dst.display()))?;
        manifest_paths.push(rel);
    }
    let release_yaml = render_release_manifest_yaml(version, &artifacts, &manifest_paths);
    write_atomic_nofollow(
        &out_dir.join("release-manifest.yaml"),
        release_yaml.as_bytes(),
    )
    .map_err(|e| format!("Cannot write release-manifest.yaml: {e}"))?;

    let published_at = std::env::var("SHARBH_PUBLISHED_AT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            published_at_fallback
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unreleased".to_owned());
    if published_at
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err("published_at contains forbidden control or Bidi characters.".to_owned());
    }
    let release_json = render_release_manifest_json(version, &artifacts, &published_at);
    let releases_dir = out_dir.join("releases");
    reject_symlink_dir(&releases_dir)?;
    fs::create_dir_all(&releases_dir)
        .map_err(|e| format!("Cannot create {}: {e}", releases_dir.display()))?;
    write_atomic_nofollow(
        &releases_dir.join(format!("v{version}.json")),
        release_json.as_bytes(),
    )
    .map_err(|e| format!("Cannot write releases/v{version}.json: {e}"))?;
    write_atomic_nofollow(
        &out_dir.join(format!("release-v{version}.json")),
        release_json.as_bytes(),
    )
    .map_err(|e| format!("Cannot write release-v{version}.json: {e}"))?;
    write_atomic_nofollow(
        &releases_dir.join(format!("channel-{channel}.json")),
        release_json.as_bytes(),
    )
    .map_err(|e| format!("Cannot write releases/channel-{channel}.json: {e}"))?;
    write_atomic_nofollow(
        &out_dir.join(format!("channel-{channel}.json")),
        release_json.as_bytes(),
    )
    .map_err(|e| format!("Cannot write channel-{channel}.json: {e}"))?;

    write_sha256sums(out_dir)?;
    Ok(())
}

pub fn stage_release_bundle(version: &str, out_dir: &Path) -> Result<(), String> {
    stage_release_bundle_with_published_at(version, out_dir, None)
}

pub fn stage_release_bundle_with_published_at(
    version: &str,
    out_dir: &Path,
    published_at_fallback: Option<&str>,
) -> Result<(), String> {
    assemble_dir_with_published_at(version, out_dir, false, published_at_fallback)?;

    let manifests_dir = out_dir.join("manifests");
    if manifests_dir.is_dir() {
        let tar_path = out_dir.join(format!("sharbh-manifests-v{version}.tar.gz"));
        let abs_tar = super::resolve_abs_path(&tar_path)?;
        let abs_out = super::resolve_abs_path(out_dir)?;
        let mut cmd = std::process::Command::new("tar");
        cmd.arg("-czf")
            .arg(&abs_tar)
            .arg("-C")
            .arg(&abs_out)
            .arg("manifests");
        super::run_cmd(cmd, "tar")?;
    }

    for (src_rel, dst_name) in [
        ("manifests/aur/PKGBUILD", "PKGBUILD"),
        ("manifests/aur/.SRCINFO", ".SRCINFO"),
        ("manifests/chocolatey/sharbh.nuspec", "sharbh.nuspec"),
        ("manifests/nix/sharbh.nix", "sharbh.nix"),
        ("manifests/nix/flake.nix", "flake.nix"),
    ] {
        let src = out_dir.join(src_rel);
        if src.is_file() {
            super::copy_file(&src, &out_dir.join(dst_name))?;
        }
    }

    // Re-hash so convenience manifest copies and bundle tarball are covered by SHA256SUMS.
    assemble_dir_with_published_at(version, out_dir, false, published_at_fallback)?;
    super::sign_sha256sums_if_configured(out_dir)?;
    Ok(())
}

pub fn scan_artifacts(out_dir: &Path) -> Result<BTreeMap<String, ArtifactEntry>, String> {
    let mut map = BTreeMap::new();
    let entries =
        fs::read_dir(out_dir).map_err(|e| format!("Cannot read {}: {e}", out_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(
            name,
            "SHA256SUMS"
                | "SHA256SUMS.sig"
                | "release-manifest.yaml"
                | "sharbh.rb"
                | "sharbh-cask.rb"
                | "sharbh.json"
                | "dev.sharbh.srx.yaml"
        ) || (name.starts_with("release-v") && name.ends_with(".json"))
            || (name.starts_with("channel-") && name.ends_with(".json"))
        {
            continue;
        }
        let bytes = meta.len();
        let sha256 =
            sha256_file(&path).map_err(|e| format!("Cannot hash {}: {e}", path.display()))?;
        let (kind, target) = classify_artifact(name);
        map.insert(
            name.to_owned(),
            ArtifactEntry {
                name: name.to_owned(),
                kind: kind.to_owned(),
                target: target.to_owned(),
                bytes,
                sha256,
            },
        );
    }
    Ok(map)
}

fn classify_artifact(name: &str) -> (&'static str, &'static str) {
    if name.starts_with("attack-proof-") && name.ends_with(".json") {
        return ("attack-proof", "all");
    }
    let target = if name.contains("universal-apple-darwin") || name.contains("macos-universal") {
        "universal-apple-darwin"
    } else if name.contains("aarch64-apple-darwin") {
        "aarch64-apple-darwin"
    } else if name.contains("x86_64-apple-darwin") {
        "x86_64-apple-darwin"
    } else if name.contains("aarch64-unknown-linux-musl") {
        "aarch64-unknown-linux-musl"
    } else if name.contains("x86_64-unknown-linux-musl") {
        "x86_64-unknown-linux-musl"
    } else if name.contains("aarch64-unknown-linux-gnu")
        || name.contains("arm64.deb")
        || name.contains("aarch64.rpm")
        || name.contains("aarch64.pkg.tar.zst")
    {
        "aarch64-unknown-linux-gnu"
    } else if name.contains("x86_64-unknown-linux-gnu")
        || name.contains("amd64.deb")
        || name.contains("x86_64.rpm")
        || name.contains("x86_64.pkg.tar.zst")
    {
        "x86_64-unknown-linux-gnu"
    } else if name.contains("aarch64-pc-windows-msvc") {
        "aarch64-pc-windows-msvc"
    } else if name.contains("x86_64-pc-windows-msvc") {
        "x86_64-pc-windows-msvc"
    } else {
        "all"
    };

    let kind = if name.ends_with(".deb") {
        "deb"
    } else if name.ends_with(".rpm") {
        "rpm"
    } else if name.ends_with(".pkg.tar.zst") {
        "arch-pkg"
    } else if name.ends_with(".AppImage") {
        "appimage"
    } else if name.ends_with(".pkg") {
        "macos-pkg"
    } else if name.ends_with(".dmg") {
        "macos-dmg"
    } else if name.ends_with(".msi") {
        "msi"
    } else if name.ends_with(".msix") {
        "msix"
    } else if name.starts_with("sharbh-manifests-") {
        "manifests-bundle"
    } else if name.starts_with("sharbh-fonts-") {
        "fonts-archive"
    } else if name.starts_with("sharbh-icons-") || name.starts_with("sharbh-mobile-icons-") {
        "icons-archive"
    } else if name.starts_with("sharbh-relay-") {
        "relay-archive"
    } else if name.starts_with("bench-hooks-") && name.ends_with(".json") {
        "bench-receipt"
    } else if name.starts_with("Containerfile") {
        "containerfile"
    } else if name.ends_with(".tar.gz") || name.ends_with(".tar.zst") || name.ends_with(".zip") {
        "cli-archive"
    } else {
        "other"
    };
    (kind, target)
}

pub fn render_homebrew_formula(version: &str, hashes: &BTreeMap<String, ArtifactEntry>) -> String {
    render_homebrew_formula_named("Sharbh", version, hashes)
}

pub fn render_homebrew_formula_named(
    class_name: &str,
    version: &str,
    hashes: &BTreeMap<String, ArtifactEntry>,
) -> String {
    let mac_arm = format!("sharbh-cli-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("sharbh-cli-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("sharbh-cli-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("sharbh-cli-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    format!(
        r##"class {class_name} < Formula
  desc "Modular pure-Rust Agentic Development Environment (CLI and TUI)"
  homepage "https://sharbh.dev"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{mac_arm_url}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{mac_x64_url}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{lin_arm_url}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{lin_x64_url}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/srx"
    (libexec/"sharbh").install Dir["libexec/sharbh/*"]
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/srx --version")
    assert_predicate libexec/"sharbh/srxd", :executable?
  end
end
"##,
        mac_arm_url = dl_url(version, &mac_arm),
        mac_arm_sha = hash_or_pending(hashes, &mac_arm),
        mac_x64_url = dl_url(version, &mac_x64),
        mac_x64_sha = hash_or_pending(hashes, &mac_x64),
        lin_arm_url = dl_url(version, &lin_arm),
        lin_arm_sha = hash_or_pending(hashes, &lin_arm),
        lin_x64_url = dl_url(version, &lin_x64),
        lin_x64_sha = hash_or_pending(hashes, &lin_x64),
    )
}

pub fn render_homebrew_cask(version: &str, hashes: &BTreeMap<String, ArtifactEntry>) -> String {
    render_homebrew_cask_named("sharbh", version, hashes)
}

pub fn render_homebrew_cask_named(
    token: &str,
    version: &str,
    hashes: &BTreeMap<String, ArtifactEntry>,
) -> String {
    let dmg = format!("sharbh-v{version}-macos-universal.dmg");
    let dmg_url = dl_url(version, &dmg);
    let dmg_sha = hash_or_pending(hashes, &dmg);

    format!(
        r##"cask "{token}" do
  version "{version}"
  sha256 "{dmg_sha}"

  url "{dmg_url}",
      verified: "github.com/SharbhDev/sharbh/"
  name "Sharbh"
  desc "Modular pure-Rust Agentic Development Environment"
  homepage "https://sharbh.dev"

  depends_on macos: ">= :sonoma"

  app "Sharbh.app"

  caveats <<~EOS
    This free-tier desktop build is unsigned until Developer ID signing is provisioned.
    Verify SHA256SUMS.sig or run:
      gh attestation verify <download> --owner SharbhDev
    If macOS Gatekeeper warns on first launch, run:
      xattr -dr com.apple.quarantine /Applications/Sharbh.app
    For CLI tools (srx), install the formula:
      brew install SharbhDev/tap/sharbh
  EOS

  zap trash: [
    "~/.srx",
    "~/Library/Application Support/dev.sharbh.srx",
    "~/Library/Caches/dev.sharbh.srx",
  ]
end
"##
    )
}

pub fn render_homebrew_font_cask(
    version: &str,
    hashes: &BTreeMap<String, ArtifactEntry>,
) -> String {
    let archive = format!("sharbh-fonts-v{version}.tar.gz");
    let archive_url = dl_url(version, &archive);
    let archive_sha = hash_or_pending(hashes, &archive);
    let mut font_lines = String::new();
    for file in super::DESKTOP_SIDECAR_FONT_FILES {
        font_lines.push_str(&format!("  font \"{file}\"\n"));
    }

    format!(
        r##"cask "font-sharbh-nerd-font" do
  version "{version}"
  sha256 "{archive_sha}"

  url "{archive_url}",
      verified: "github.com/SharbhDev/sharbh/"
  name "Sharbh Nerd Font"
  desc "Clean-room Apache-2.0 Nerd Font suite for Sharbh (Normal, Mono, Strict Mono, Symbols)"
  homepage "https://sharbh.dev"

{font_lines}end
"##
    )
}

pub fn render_homebrew_icons_formula(
    version: &str,
    hashes: &BTreeMap<String, ArtifactEntry>,
) -> String {
    let archive = format!("sharbh-icons-v{version}.tar.gz");
    let archive_url = dl_url(version, &archive);
    let archive_sha = hash_or_pending(hashes, &archive);

    format!(
        r##"class SharbhIcons < Formula
  desc "Clean-room Apache-2.0 vector icon pack for Sharbh (SVG, Android XML, Apple SVG, contact sheet)"
  homepage "https://sharbh.dev"
  url "{archive_url}"
  version "{version}"
  sha256 "{archive_sha}"
  license "Apache-2.0"

  def install
    pkgshare.install "svg", "mobile", "preview.html", "LICENSE", "NOTICE", "README.md"
  end

  test do
    assert_path_exists pkgshare/"svg/sharbh-mark.svg"
    assert_path_exists pkgshare/"preview.html"
  end
end
"##
    )
}

pub fn render_scoop_manifest(version: &str, hashes: &BTreeMap<String, ArtifactEntry>) -> String {
    let x64_zip = format!("sharbh-cli-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("sharbh-cli-v{version}-aarch64-pc-windows-msvc.zip");
    let bins = V01_CLI_BINS
        .iter()
        .map(|b| format!("\"{b}.exe\""))
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        r#"{{
  "version": "{version}",
  "description": "Modular pure-Rust Agentic Development Environment (CLI and TUI)",
  "homepage": "https://sharbh.dev",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{x64_url}",
      "hash": "{x64_sha}",
      "bin": [{bins}]
    }},
    "arm64": {{
      "url": "{arm64_url}",
      "hash": "{arm64_sha}",
      "bin": [{bins}]
    }}
  }},
  "checkver": {{
    "github": "{REPO_URL}"
  }},
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "{REPO_URL}/releases/download/v$version/sharbh-cli-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "{REPO_URL}/releases/download/v$version/sharbh-cli-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }},
    "hash": {{
      "url": "$baseurl/SHA256SUMS"
    }}
  }}
}}
"#,
        x64_url = dl_url(version, &x64_zip),
        x64_sha = hash_or_pending(hashes, &x64_zip),
        arm64_url = dl_url(version, &arm64_zip),
        arm64_sha = hash_or_pending(hashes, &arm64_zip),
    )
}

pub fn render_winget_manifest(version: &str, hashes: &BTreeMap<String, ArtifactEntry>) -> String {
    let x64_msi = format!("sharbh-v{version}-x86_64-pc-windows-msvc.msi");
    let arm64_msi = format!("sharbh-v{version}-aarch64-pc-windows-msvc.msi");
    let has_msi = hashes.contains_key(&x64_msi) || hashes.contains_key(&arm64_msi);

    let installers = if has_msi {
        format!(
            "  - Architecture: x64
    InstallerType: wix
    Scope: user
    InstallerUrl: {x64_url}
    InstallerSha256: {x64_sha}
  - Architecture: arm64
    InstallerType: wix
    Scope: user
    InstallerUrl: {arm64_url}
    InstallerSha256: {arm64_sha}
",
            x64_url = dl_url(version, &x64_msi),
            x64_sha = hash_upper_or_pending(hashes, &x64_msi),
            arm64_url = dl_url(version, &arm64_msi),
            arm64_sha = hash_upper_or_pending(hashes, &arm64_msi),
        )
    } else {
        let x64_zip = format!("sharbh-cli-v{version}-x86_64-pc-windows-msvc.zip");
        let arm64_zip = format!("sharbh-cli-v{version}-aarch64-pc-windows-msvc.zip");
        format!(
            "  - Architecture: x64
    InstallerType: zip
    NestedInstallerType: portable
    NestedInstallerFiles:
      - RelativeFilePath: srx.exe
        PortableCommandAlias: srx
    InstallerUrl: {x64_url}
    InstallerSha256: {x64_sha}
  - Architecture: arm64
    InstallerType: zip
    NestedInstallerType: portable
    NestedInstallerFiles:
      - RelativeFilePath: srx.exe
        PortableCommandAlias: srx
    InstallerUrl: {arm64_url}
    InstallerSha256: {arm64_sha}
",
            x64_url = dl_url(version, &x64_zip),
            x64_sha = hash_upper_or_pending(hashes, &x64_zip),
            arm64_url = dl_url(version, &arm64_zip),
            arm64_sha = hash_upper_or_pending(hashes, &arm64_zip),
        )
    };

    format!(
        "PackageIdentifier: dev.sharbh.srx
PackageVersion: {version}
PackageLocale: en-US
Publisher: Sarvex Jatasra
PackageName: Sharbh
PackageUrl: https://sharbh.dev
License: Apache-2.0
ShortDescription: Modular pure-Rust Agentic Development Environment
Installers:
{installers}ManifestType: singleton
ManifestVersion: 1.6.0
"
    )
}

pub fn render_aur_pkgbuild(version: &str, hashes: &BTreeMap<String, ArtifactEntry>) -> String {
    let pkgver = deb::semver_to_arch_pkgver(version);
    let x64_tar = format!("sharbh-cli-v{version}-x86_64-unknown-linux-gnu.tar.gz");
    let arm_tar = format!("sharbh-cli-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let helpers = V01_CLI_BINS
        .iter()
        .copied()
        .filter(|b| *b != "srx")
        .collect::<Vec<_>>()
        .join(" ");

    format!(
        r#"# Maintainer: Sarvex Jatasra <sarvex.jatasra@gmail.com>
pkgname=sharbh-bin
pkgver={pkgver}
_ver={version}
pkgrel=1
pkgdesc="Modular pure-Rust Agentic Development Environment (CLI and TUI)"
arch=('x86_64' 'aarch64')
url="https://sharbh.dev"
license=('Apache-2.0')
provides=('sharbh')
conflicts=('sharbh')
source_x86_64=("{x64_url}")
source_aarch64=("{arm_url}")
sha256sums_x86_64=('{x64_sha}')
sha256sums_aarch64=('{arm_sha}')

package() {{
  install -Dm755 "$srcdir/bin/srx" "$pkgdir/usr/bin/srx"
  for bin in {helpers}; do
    install -Dm755 "$srcdir/libexec/sharbh/$bin" "$pkgdir/usr/libexec/sharbh/$bin"
  done
  install -Dm644 "$srcdir/LICENSE" "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
  install -Dm644 "$srcdir/NOTICE" "$pkgdir/usr/share/licenses/$pkgname/NOTICE"
}}
"#,
        x64_url = dl_url(version, &x64_tar),
        arm_url = dl_url(version, &arm_tar),
        x64_sha = hash_or_pending(hashes, &x64_tar),
        arm_sha = hash_or_pending(hashes, &arm_tar),
    )
}

pub fn render_aur_srcinfo(version: &str, hashes: &BTreeMap<String, ArtifactEntry>) -> String {
    let pkgver = deb::semver_to_arch_pkgver(version);
    let x64_tar = format!("sharbh-cli-v{version}-x86_64-unknown-linux-gnu.tar.gz");
    let arm_tar = format!("sharbh-cli-v{version}-aarch64-unknown-linux-gnu.tar.gz");

    format!(
        "pkgbase = sharbh-bin\n\
         \tpkgdesc = Modular pure-Rust Agentic Development Environment (CLI and TUI)\n\
         \tpkgver = {pkgver}\n\
         \tpkgrel = 1\n\
         \turl = https://sharbh.dev\n\
         \tarch = x86_64\n\
         \tarch = aarch64\n\
         \tlicense = Apache-2.0\n\
         \tprovides = sharbh\n\
         \tconflicts = sharbh\n\
         \tsource_x86_64 = {x64_url}\n\
         \tsha256sums_x86_64 = {x64_sha}\n\
         \tsource_aarch64 = {arm_url}\n\
         \tsha256sums_aarch64 = {arm_sha}\n\n\
         pkgname = sharbh-bin\n",
        x64_url = dl_url(version, &x64_tar),
        x64_sha = hash_or_pending(hashes, &x64_tar),
        arm_url = dl_url(version, &arm_tar),
        arm_sha = hash_or_pending(hashes, &arm_tar),
    )
}

pub fn render_chocolatey_nuspec(version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>sharbh</id>
    <version>{version}</version>
    <title>Sharbh</title>
    <authors>Sarvex Jatasra</authors>
    <projectUrl>https://sharbh.dev</projectUrl>
    <projectSourceUrl>{REPO_URL}</projectSourceUrl>
    <license type="expression">Apache-2.0</license>
    <licenseUrl>{REPO_URL}/blob/main/LICENSE</licenseUrl>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <tags>sharbh ade agent cli tui rust</tags>
    <summary>Modular pure-Rust Agentic Development Environment</summary>
    <description>Pure-Rust daemon, sandbox, PTY, CLI, TUI, and agent workspace binaries.</description>
  </metadata>
  <files>
    <file src="tools\**" target="tools" />
  </files>
</package>
"#
    )
}

pub fn render_chocolatey_install_ps1(
    version: &str,
    hashes: &BTreeMap<String, ArtifactEntry>,
) -> String {
    let x64_zip = format!("sharbh-cli-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("sharbh-cli-v{version}-aarch64-pc-windows-msvc.zip");

    format!(
        r#"$ErrorActionPreference = 'Stop'
$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {{
  $url = '{arm64_url}'
  $checksum = '{arm64_sha}'
}} else {{
  $url = '{x64_url}'
  $checksum = '{x64_sha}'
}}
Install-ChocolateyZipPackage -PackageName 'sharbh' -Url64bit $url -Checksum64 $checksum -ChecksumType64 'sha256' -UnzipLocation $toolsDir
"#,
        arm64_url = dl_url(version, &arm64_zip),
        arm64_sha = hash_upper_or_pending(hashes, &arm64_zip),
        x64_url = dl_url(version, &x64_zip),
        x64_sha = hash_upper_or_pending(hashes, &x64_zip),
    )
}

pub fn render_nix_package(version: &str, hashes: &BTreeMap<String, ArtifactEntry>) -> String {
    let mac_arm = format!("sharbh-cli-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("sharbh-cli-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_x64 = format!("sharbh-cli-v{version}-x86_64-unknown-linux-gnu.tar.gz");
    let lin_arm = format!("sharbh-cli-v{version}-aarch64-unknown-linux-gnu.tar.gz");

    format!(
        r#"{{ lib, stdenvNoCC, fetchurl }}:
let
  sources = {{
    aarch64-darwin = {{
      url = "{mac_arm_url}";
      sha256 = "{mac_arm_sha}";
    }};
    x86_64-darwin = {{
      url = "{mac_x64_url}";
      sha256 = "{mac_x64_sha}";
    }};
    x86_64-linux = {{
      url = "{lin_x64_url}";
      sha256 = "{lin_x64_sha}";
    }};
    aarch64-linux = {{
      url = "{lin_arm_url}";
      sha256 = "{lin_arm_sha}";
    }};
  }};
  srcInfo = sources.${{stdenvNoCC.hostPlatform.system}} or (throw "Unsupported system: ${{stdenvNoCC.hostPlatform.system}}");
in
stdenvNoCC.mkDerivation {{
  pname = "sharbh";
  version = "{version}";
  src = fetchurl srcInfo;
  sourceRoot = ".";
  installPhase = ''
    mkdir -p $out/bin $out/libexec/sharbh $out/share/doc/sharbh
    install -m755 bin/srx $out/bin/srx
    install -m755 libexec/sharbh/* $out/libexec/sharbh/
    install -m644 LICENSE NOTICE README.md $out/share/doc/sharbh/
  '';
  meta = with lib; {{
    description = "Modular pure-Rust Agentic Development Environment (CLI and TUI)";
    homepage = "https://sharbh.dev";
    license = licenses.asl20;
    platforms = builtins.attrNames sources;
  }};
}}
"#,
        mac_arm_url = dl_url(version, &mac_arm),
        mac_arm_sha = hash_or_pending(hashes, &mac_arm),
        mac_x64_url = dl_url(version, &mac_x64),
        mac_x64_sha = hash_or_pending(hashes, &mac_x64),
        lin_x64_url = dl_url(version, &lin_x64),
        lin_x64_sha = hash_or_pending(hashes, &lin_x64),
        lin_arm_url = dl_url(version, &lin_arm),
        lin_arm_sha = hash_or_pending(hashes, &lin_arm),
    )
}

pub fn render_nix_flake() -> String {
    r#"{
  description = "Sharbh pure-Rust Agentic Development Environment";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let pkgs = import nixpkgs { inherit system; };
        in {
          sharbh = pkgs.callPackage ./sharbh.nix {};
          default = pkgs.callPackage ./sharbh.nix {};
        });
    };
}
"#
    .to_owned()
}

pub fn render_release_manifest_yaml(
    version: &str,
    artifacts: &BTreeMap<String, ArtifactEntry>,
    manifest_paths: &[&str],
) -> String {
    let mut out = String::new();
    out.push_str("schema_version: 1\n");
    out.push_str(&format!("version: \"{}\"\n", yaml_escape(version)));
    out.push_str(&format!(
        "tag: \"{}\"\n",
        yaml_escape(&release_tag_for_version(version))
    ));
    out.push_str(&format!("repository: \"{}\"\n", yaml_escape(REPO_URL)));
    out.push_str("binaries:\n");
    for bin in V01_CLI_BINS {
        out.push_str(&format!("  - \"{}\"\n", yaml_escape(bin)));
    }
    out.push_str("artifacts:\n");
    for entry in artifacts.values() {
        out.push_str(&format!(
            "  - name: \"{}\"\n    kind: \"{}\"\n    target: \"{}\"\n    bytes: {}\n    sha256: \"{}\"\n",
            yaml_escape(&entry.name),
            yaml_escape(&entry.kind),
            yaml_escape(&entry.target),
            entry.bytes,
            yaml_escape(&entry.sha256)
        ));
    }
    out.push_str("manifests:\n");
    for rel in manifest_paths {
        out.push_str(&format!("  - \"{}\"\n", yaml_escape(rel)));
    }
    out
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn yaml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1F => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) <= 0x1F => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn map_target_os_arch(target: &str) -> Option<(&'static str, &'static str)> {
    match target {
        "universal-apple-darwin" => Some(("macOS", "universal")),
        "aarch64-apple-darwin" => Some(("macOS", "aarch64")),
        "x86_64-apple-darwin" => Some(("macOS", "x86_64")),
        "x86_64-unknown-linux-gnu" => Some(("Linux", "x86_64")),
        "aarch64-unknown-linux-gnu" => Some(("Linux", "aarch64")),
        "x86_64-unknown-linux-musl" => Some(("Linux (musl)", "x86_64")),
        "aarch64-unknown-linux-musl" => Some(("Linux (musl)", "aarch64")),
        "x86_64-pc-windows-msvc" => Some(("Windows", "x86_64")),
        "aarch64-pc-windows-msvc" => Some(("Windows", "aarch64")),
        _ => None,
    }
}

pub fn render_release_manifest_json(
    version: &str,
    artifacts: &BTreeMap<String, ArtifactEntry>,
    published_at: &str,
) -> String {
    let tag = release_tag_for_version(version);
    let channel = channel_for_release(version, &tag);
    let mut items = Vec::new();
    for entry in artifacts.values() {
        let (os, arch) = if let Some(pair) = map_target_os_arch(&entry.target) {
            pair
        } else if entry.kind == "fonts-archive" {
            ("All OS", "noarch")
        } else {
            continue;
        };
        let url = dl_url(version, &entry.name);
        items.push(format!(
            "    {{\"os\":\"{}\",\"arch\":\"{}\",\"kind\":\"{}\",\"target\":\"{}\",\"filename\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"url\":\"{}\"}}",
            json_escape(os),
            json_escape(arch),
            json_escape(&entry.kind),
            json_escape(&entry.target),
            json_escape(&entry.name),
            entry.bytes,
            json_escape(&entry.sha256),
            json_escape(&url)
        ));
    }
    format!(
        "{{\n  \"schema_version\": 1,\n  \"version\": \"{}\",\n  \"tag\": \"{}\",\n  \"channel\": \"{}\",\n  \"published_at\": \"{}\",\n  \"artifacts\": [\n{}\n  ]\n}}\n",
        json_escape(version),
        json_escape(&tag),
        json_escape(channel),
        json_escape(published_at),
        items.join(",\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_artifact_keeps_attack_proof_off_downloads() {
        assert_eq!(
            classify_artifact("attack-proof-v0.0.1.json"),
            ("attack-proof", "all")
        );
        assert_eq!(
            classify_artifact("attack-proof-v0.0.1-x86_64-unknown-linux-gnu.json"),
            ("attack-proof", "all")
        );
        assert_eq!(
            classify_artifact("attack-proof-v0.0.1-aarch64-apple-darwin.json"),
            ("attack-proof", "all")
        );
        assert_eq!(
            classify_artifact("bench-hooks-v0.0.1.json"),
            ("bench-receipt", "all")
        );
    }

    #[test]
    fn resolve_release_tag_and_channel_support_checkpoint_tags() {
        assert_eq!(resolve_release_tag("0.0.1", Some("v0.0.1-r1")), "v0.0.1-r1");
        assert_eq!(resolve_release_tag("0.0.1", Some("  ")), "v0.0.1");
        assert_eq!(resolve_release_tag("0.0.1", Some("0.0.1-r1")), "v0.0.1");
        assert_eq!(
            resolve_release_tag("0.0.1", Some("v0.0.1-r1/bad")),
            "v0.0.1"
        );
        assert_eq!(resolve_release_tag("0.0.1", None), "v0.0.1");
        assert_eq!(channel_for_release("0.0.1", "v0.0.1-r1"), "alpha");
        assert_eq!(channel_for_release("0.0.1", "v0.0.1"), "stable");
        assert_eq!(channel_for_release("0.1.0-rc.1", "v0.1.0-rc.1"), "rc");
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_nofollow_rejects_symlink_target_and_parent() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-manifests-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("out");
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let sentinel = base.join("sentinel.yaml");
        fs::write(&sentinel, "original").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        let link = dir.join("release-manifest.yaml");
        symlink(&sentinel, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let err = write_atomic_nofollow(&link, b"tampered")
            .err()
            .unwrap_or_else(|| panic!("expected symlink overwrite rejection"));
        assert!(err.contains("symlink"));
        let after = fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, "original");

        let link_dir = base.join("out-link");
        symlink(&dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
        let dir_err = write_atomic_nofollow(&link_dir.join("out.json"), b"{}")
            .err()
            .unwrap_or_else(|| panic!("expected symlink dir rejection"));
        assert!(dir_err.contains("non-symlink directory"));

        let _ = fs::remove_dir_all(&base);
    }
}
