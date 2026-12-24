use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const CHANGELOG_DIR: &str = "CHANGELOG.d";
const ALLOWED_SECTIONS: &[&str] = &["Added", "Changed", "Fixed", "Removed", "Security"];
const DOC_HEADER_LABELS: &[&str] = &[
    "**Author:**",
    "**Date:**",
    "**Version:**",
    "**Status:**",
    "**Standard:**",
];
const LINE_HINT: &str =
    "Allowed: blank, `#` heading, one leading `section:` line, `* ` or `- ` bullet.";
const MAX_FRAGMENT_BYTES: u64 = 64 * 1024;
const MAX_CHANGELOG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FRAGMENT_DIR_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FoldReport {
    pub fragments_folded: usize,
    pub bullets_added: usize,
    pub files_removed: usize,
}

struct ParsedFragment {
    section: String,
    bullets: Vec<String>,
}

fn has_conflict_marker(line: &str) -> bool {
    line.starts_with("<<<<<<<") || line.starts_with("=======") || line.starts_with(">>>>>>>")
}

/// Parse one fragment: `#` headings, one leading `section:` line, and `* ` or `- ` bullets.
/// Reject doc-header bullets and any other non-empty line. The fold drops no text in silence.
fn parse_fragment(path: &Path) -> Result<ParsedFragment, String> {
    let text = crate::lock::read_regular_utf8_capped(path, MAX_FRAGMENT_BYTES)?;
    let mut section = "Added".to_owned();
    let mut section_seen = false;
    let mut bullets = Vec::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        if has_conflict_marker(raw_line) {
            return Err(format!(
                "merge conflict marker found in {} at line {}",
                path.display(),
                line_no + 1
            ));
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !section_seen
            && bullets.is_empty()
            && let Some(raw_sec) = trimmed.strip_prefix("section:")
        {
            let sec = raw_sec.trim();
            if !ALLOWED_SECTIONS.contains(&sec) {
                return Err(format!(
                    "invalid section '{sec}' in {}. Use Added, Changed, Fixed, Removed, or Security.",
                    path.display()
                ));
            }
            section = sec.to_owned();
            section_seen = true;
            continue;
        }
        if let Some(body) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            let clean = body.trim();
            if DOC_HEADER_LABELS
                .iter()
                .any(|label| clean.starts_with(label))
            {
                return Err(format!(
                    "doc header bullet in {} at line {}: {trimmed}",
                    path.display(),
                    line_no + 1
                ));
            }
            if !clean.is_empty() {
                bullets.push(format!("* {clean}"));
            }
            continue;
        }
        return Err(format!(
            "unsupported line in {} at line {}. {LINE_HINT} Found: {trimmed}",
            path.display(),
            line_no + 1
        ));
    }

    if bullets.is_empty() {
        return Err(format!(
            "fragment {} contains no valid bullet entries.",
            path.display()
        ));
    }

    Ok(ParsedFragment { section, bullets })
}

fn bump_fragment_dir_entries(scanned: &mut usize, dir: &Path) -> Result<(), String> {
    if *scanned >= MAX_FRAGMENT_DIR_ENTRIES {
        return Err(format!(
            "changelog fragment directory {} exceeds {MAX_FRAGMENT_DIR_ENTRIES} entries.",
            dir.display()
        ));
    }
    *scanned += 1;
    Ok(())
}

fn list_fragment_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    let mut files = Vec::new();
    let mut scanned = 0usize;
    for entry in entries {
        bump_fragment_dir_entries(&mut scanned, dir)?;
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "changelog fragment {} must not be a symlink.",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "README.md" || !name.ends_with(".md") {
            continue;
        }
        files.push(path);
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(files)
}

fn normalize_bullet_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    trimmed
        .strip_prefix("* ")
        .or_else(|| trimmed.strip_prefix("- "))
        .map(|body| format!("* {}", body.trim()))
}

fn insert_bullets_into_changelog(
    changelog: &str,
    pending_by_section: &BTreeMap<String, Vec<String>>,
) -> Result<(String, usize), String> {
    let had_trailing_nl = changelog.ends_with('\n');
    let mut lines: Vec<String> = changelog.lines().map(str::to_owned).collect();

    let Some(unreleased_idx) = lines.iter().position(|l| l.trim() == "## [Unreleased]") else {
        return Err("CHANGELOG.md does not contain a '## [Unreleased]' heading.".to_owned());
    };

    let mut unreleased_end = lines.len();
    for (idx, line) in lines.iter().enumerate().skip(unreleased_idx + 1) {
        if line.starts_with("## ") {
            unreleased_end = idx;
            break;
        }
    }

    let mut existing_bullets = BTreeSet::new();
    for line in &lines[unreleased_idx + 1..unreleased_end] {
        if let Some(norm) = normalize_bullet_line(line) {
            existing_bullets.insert(norm);
        }
    }

    let mut bullets_added = 0usize;
    for sec in ALLOWED_SECTIONS {
        let Some(candidates) = pending_by_section.get(*sec) else {
            continue;
        };
        let mut to_insert = Vec::new();
        for bullet in candidates {
            if existing_bullets.insert(bullet.clone()) {
                to_insert.push(bullet.clone());
            }
        }
        if to_insert.is_empty() {
            continue;
        }

        let heading = format!("### {sec}");
        if let Some(rel_sec_idx) = lines[unreleased_idx + 1..unreleased_end]
            .iter()
            .position(|l| l.trim() == heading)
        {
            let sec_idx = unreleased_idx + 1 + rel_sec_idx;
            let mut sec_end = unreleased_end;
            for (idx, line) in lines
                .iter()
                .enumerate()
                .take(unreleased_end)
                .skip(sec_idx + 1)
            {
                if line.starts_with("### ") {
                    sec_end = idx;
                    break;
                }
            }

            // Insert after the last non-empty line in the section to keep blank separators intact.
            let mut insert_pos = sec_end;
            while insert_pos > sec_idx + 1 && lines[insert_pos - 1].trim().is_empty() {
                insert_pos -= 1;
            }
            let mut block = Vec::new();
            if insert_pos == sec_idx + 1 {
                block.push(String::new());
            }
            let added_here = to_insert.len();
            block.extend(to_insert);
            if insert_pos == sec_end {
                block.push(String::new());
            }
            let block_len = block.len();
            lines.splice(insert_pos..insert_pos, block);
            unreleased_end += block_len;
            bullets_added += added_here;
        } else {
            let mut insert_pos = unreleased_end;
            while insert_pos > unreleased_idx + 1 && lines[insert_pos - 1].trim().is_empty() {
                insert_pos -= 1;
            }
            let mut block = Vec::new();
            block.push(String::new());
            block.push(heading);
            block.push(String::new());
            let added_here = to_insert.len();
            block.extend(to_insert);
            block.push(String::new());
            let block_len = block.len();
            lines.splice(insert_pos..insert_pos, block);
            unreleased_end += block_len;
            bullets_added += added_here;
        }
    }

    let mut out = lines.join("\n");
    if had_trailing_nl || bullets_added > 0 {
        out.push('\n');
    }
    Ok((out, bullets_added))
}

/// Fold `CHANGELOG.d/*.md` fragments into `CHANGELOG.md` under `## [Unreleased]`.
pub fn fold_changelog_fragments(repo: &Path, dry_run: bool) -> Result<FoldReport, String> {
    let dir = repo.join(CHANGELOG_DIR);
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "{CHANGELOG_DIR} must be a regular non-symlink directory."
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FoldReport::default()),
        Err(e) => return Err(format!("failed to stat {}: {e}", dir.display())),
    }
    let files = list_fragment_files(&dir)?;
    if files.is_empty() {
        return Ok(FoldReport::default());
    }

    let mut pending_by_section: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in &files {
        let parsed = parse_fragment(file)?;
        pending_by_section
            .entry(parsed.section)
            .or_default()
            .extend(parsed.bullets);
    }

    let changelog_path = repo.join("CHANGELOG.md");
    let current = crate::lock::read_regular_utf8_capped(&changelog_path, MAX_CHANGELOG_BYTES)?;
    let (updated, bullets_added) = insert_bullets_into_changelog(&current, &pending_by_section)?;

    let mut files_removed = 0usize;
    if !dry_run {
        if updated != current {
            crate::doors::write_regular_atomic(&changelog_path, &updated)?;
        }
        for file in &files {
            let fmeta = fs::symlink_metadata(file)
                .map_err(|e| format!("failed to stat {}: {e}", file.display()))?;
            if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
                return Err(format!(
                    "changelog fragment {} changed to symlink or non-file before removal.",
                    file.display()
                ));
            }
            fs::remove_file(file)
                .map_err(|e| format!("failed to remove {}: {e}", file.display()))?;
            files_removed += 1;
        }
    }

    Ok(FoldReport {
        fragments_folded: files.len(),
        bullets_added,
        files_removed,
    })
}

#[cfg(test)]
mod batch_ag_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn fold_changelog_fragments_rejects_symlinks_and_oversize_fragment() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let repo =
            std::env::temp_dir().join(format!("srx-flow-frag-{}-{nanos}", std::process::id()));
        let frag_dir = repo.join(CHANGELOG_DIR);
        fs::create_dir_all(&frag_dir).unwrap_or_else(|e| panic!("mkdir frag: {e}"));
        let big = format!("- {}\n", "x".repeat(MAX_FRAGMENT_BYTES as usize + 16));
        fs::write(frag_dir.join("big.md"), big).unwrap_or_else(|e| panic!("write big: {e}"));
        fs::write(repo.join("CHANGELOG.md"), "# Changelog\n\n## Added\n")
            .unwrap_or_else(|e| panic!("write changelog: {e}"));
        assert!(fold_changelog_fragments(&repo, true).is_err());
        let _ = fs::remove_file(frag_dir.join("big.md"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = repo.join("outside.md");
            fs::write(&outside, "- item\n").unwrap_or_else(|e| panic!("write outside: {e}"));
            symlink(&outside, frag_dir.join("sym.md")).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(fold_changelog_fragments(&repo, true).is_err());
            let _ = fs::remove_file(frag_dir.join("sym.md"));

            fs::write(frag_dir.join("ok.md"), "- valid\n")
                .unwrap_or_else(|e| panic!("write ok: {e}"));
            let _ = fs::remove_file(repo.join("CHANGELOG.md"));
            symlink(&outside, repo.join("CHANGELOG.md"))
                .unwrap_or_else(|e| panic!("symlink cl: {e}"));
            assert!(fold_changelog_fragments(&repo, false).is_err());
        }

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn bump_fragment_dir_entries_enforces_limit() {
        let mut scanned = MAX_FRAGMENT_DIR_ENTRIES - 1;
        assert!(bump_fragment_dir_entries(&mut scanned, Path::new(".")).is_ok());
        assert_eq!(scanned, MAX_FRAGMENT_DIR_ENTRIES);
        assert!(bump_fragment_dir_entries(&mut scanned, Path::new(".")).is_err());
    }
}
