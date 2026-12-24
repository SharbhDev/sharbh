use crate::guard::escape_json_str;
use crate::json::parse_json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_DOOR_SOURCE_FILE_BYTES: u64 = 256 * 1024;
const MAX_AGENT_RULE_BYTES: u64 = 512 * 1024;
const MAX_DOOR_DIR_ENTRIES: usize = 4_096;

pub fn reject_symlink_or_nonfile(path: &Path) -> Result<(), String> {
    crate::lock::reject_if_symlink_or_nonfile(path)
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn reject_symlink_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "directory {} must be a regular non-symlink directory",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to stat {}: {e}", path.display())),
    }
}

pub(crate) fn write_regular_atomic(path: &Path, content: &str) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    reject_symlink_or_nonfile(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(pm) = fs::symlink_metadata(parent)
        && (pm.file_type().is_symlink() || !pm.file_type().is_dir())
    {
        return Err(format!(
            "parent directory {} must be a regular non-symlink directory",
            parent.display()
        ));
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("door");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::lock::unix_o_nofollow() | crate::lock::unix_o_nonblock());
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to create temp file {}: {e}", tmp.display()))?;
    let fmeta = file.metadata().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to stat temp file {}: {e}", tmp.display())
    })?;
    if !fmeta.file_type().is_file() {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("temp file {} is not a regular file", tmp.display()));
    }
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write temp file {}: {e}", tmp.display()));
    }
    drop(file);
    reject_symlink_or_nonfile(path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to replace {}: {e}", path.display())
    })
}

pub const DOOR_SOURCES_DIR: &str = ".agents/doors";
pub const CANONICAL_RULE_PATH: &str = ".agents/rules/sharbh.md";
pub const CANONICAL_HOOKS_PATH: &str = ".agents/hooks.yaml";
pub const LEGACY_HOOKS_PATH: &str = ".agents/hooks.json";
pub const LEGACY_DOOR_SOURCES_DIR: &str = "templates/doors";
pub const MAX_DOOR_BYTES: usize = 3500;
pub const GENERATED_MARKER: &str = "<!-- srx:door:generated -->";
pub const RUNTIME_COUNT: usize = 7;

const CODEX_POLICY: &str = "policy:\n  allow_implicit_invocation: false\n";
const CURSOR_RULE_HEADER: &str = "---\ndescription: Sharbh workspace architecture, license, ASD-STE100, and Git rules.\nalwaysApply: true\n---\n\n";

const CLAUDE_SETTINGS_JSON: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "cargo xtask flow hook-guard --runtime claude",
            "timeout": 15
          }
        ]
      }
    ]
  }
}
"#;

const GEMINI_SETTINGS_JSON: &str = r#"{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "^(?:run_shell_command|write_file|replace|edit_file)$",
        "hooks": [
          {
            "type": "command",
            "name": "sharbh-flow-guard",
            "command": "cargo xtask flow hook-guard --runtime gemini",
            "timeout": 15000
          }
        ]
      }
    ]
  }
}
"#;

const CODEX_HOOKS_JSON: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit|apply_patch",
        "hooks": [
          {
            "type": "command",
            "command": "cargo xtask flow hook-guard --runtime codex",
            "timeout": 15
          }
        ]
      }
    ]
  }
}
"#;

const CURSOR_HOOKS_JSON: &str = r#"{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "command": "PATH=\"$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"; for t in \"$HOME\"/.rustup/toolchains/*/bin; do [ -d \"$t\" ] && PATH=\"$t:$PATH\"; done; export PATH; command -v cargo >/dev/null 2>&1 || exit 0; exec cargo xtask flow hook-guard --runtime cursor",
        "timeout": 15,
        "failClosed": false
      }
    ],
    "beforeShellExecution": [
      {
        "command": "PATH=\"$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"; for t in \"$HOME\"/.rustup/toolchains/*/bin; do [ -d \"$t\" ] && PATH=\"$t:$PATH\"; done; export PATH; command -v cargo >/dev/null 2>&1 || exit 0; exec cargo xtask flow hook-guard --runtime cursor",
        "timeout": 15,
        "failClosed": false
      }
    ]
  }
}
"#;

const GROK_HOOKS_JSON: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "PATH=\"$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"; for t in \"$HOME\"/.rustup/toolchains/*/bin; do [ -d \"$t\" ] && PATH=\"$t:$PATH\"; done; export PATH; command -v cargo >/dev/null 2>&1 || exit 0; exec cargo xtask flow hook-guard --runtime grok",
            "timeout": 15,
            "failClosed": true
          }
        ]
      }
    ]
  }
}
"#;

const FORBIDDEN_RUNTIME_TOKENS: &[&str] = &[
    ".omo/",
    "/tmp/",
    "uv run",
    "just --justfile",
    "tools/maintainer",
];

const FORBIDDEN_STE_TERMS: &[&str] = &[
    "commence",
    "demonstrate",
    "ensure",
    "facilitate",
    "in order to",
    "leverage",
    "prior to",
    "subsequent to",
    "terminate",
    "utilize",
    "don't",
    "won't",
    "can't",
    "it's",
    "isn't",
    "aren't",
];

const COMMAND_DIRS: &[&str] = &[
    ".claude/commands",
    ".gemini/commands",
    ".opencode/commands",
    ".cursor/commands",
];

const RULE_DIRS: &[&str] = &[".claude/rules", ".cursor/rules", ".grok/rules"];
const HOOK_DIRS: &[&str] = &[".grok/hooks"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorSource {
    pub stem: String,
    pub description: String,
    pub manual: bool,
    pub body: String,
    pub byte_len: usize,
}

fn validate_stem(stem: &str) -> Result<(), String> {
    if stem.is_empty() || stem.len() > 32 {
        return Err(format!("door stem '{stem}' length must be 1 to 32 bytes."));
    }
    let bytes = stem.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!(
            "door stem '{stem}' must start with a lowercase letter or digit."
        ));
    }
    if !stem
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!(
            "door stem '{stem}' allows only lowercase letters, digits, and '-'."
        ));
    }
    Ok(())
}

fn parse_door_source(stem: &str, raw: &str) -> Result<DoorSource, String> {
    validate_stem(stem)?;
    let byte_len = raw.len();
    let normalized = raw.replace("\r\n", "\n");
    let Some(after_open) = normalized.strip_prefix("---\n") else {
        return Err(format!(
            "{DOOR_SOURCES_DIR}/{stem}.md: missing YAML frontmatter opening '---'."
        ));
    };
    let Some((front, rest)) = after_open.split_once("\n---\n") else {
        return Err(format!(
            "{DOOR_SOURCES_DIR}/{stem}.md: missing YAML frontmatter closing '---'."
        ));
    };

    let mut description: Option<String> = None;
    let mut manual = true;

    for line in front.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once(':') else {
            return Err(format!(
                "{DOOR_SOURCES_DIR}/{stem}.md: invalid frontmatter line '{trimmed}'."
            ));
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "description" => {
                let unquoted = strip_matching_quotes(val);
                if unquoted.is_empty() {
                    return Err(format!(
                        "{DOOR_SOURCES_DIR}/{stem}.md: description cannot be empty."
                    ));
                }
                description = Some(unquoted);
            }
            "manual" => {
                manual = match val {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(format!(
                            "{DOOR_SOURCES_DIR}/{stem}.md: manual must be 'true' or 'false'."
                        ));
                    }
                };
            }
            other => {
                return Err(format!(
                    "{DOOR_SOURCES_DIR}/{stem}.md: unknown frontmatter key '{other}'."
                ));
            }
        }
    }

    let description = description.ok_or_else(|| {
        format!("{DOOR_SOURCES_DIR}/{stem}.md: missing required 'description' field.")
    })?;
    let body = rest.trim_matches('\n').to_owned();
    if body.is_empty() {
        return Err(format!(
            "{DOOR_SOURCES_DIR}/{stem}.md: body cannot be empty."
        ));
    }

    Ok(DoorSource {
        stem: stem.to_owned(),
        description,
        manual,
        body,
        byte_len,
    })
}

fn strip_matching_quotes(val: &str) -> String {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        let inner = &val[1..val.len() - 1];
        if val.starts_with('"') {
            inner.replace("\\\"", "\"").replace("\\\\", "\\")
        } else {
            inner.to_owned()
        }
    } else {
        val.to_owned()
    }
}

fn load_sources(repo: &Path) -> Result<Vec<DoorSource>, String> {
    let dir = repo.join(DOOR_SOURCES_DIR);
    let dmeta = fs::symlink_metadata(&dir)
        .map_err(|_| format!("door source directory not found: {}.", dir.display()))?;
    if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
        return Err(format!(
            "door source directory must be a regular non-symlink directory: {}.",
            dir.display()
        ));
    }
    let mut entries = Vec::new();
    let rd = fs::read_dir(&dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for (idx, entry) in rd.enumerate() {
        if idx >= MAX_DOOR_DIR_ENTRIES {
            return Err(format!(
                "door source directory {} exceeds {MAX_DOOR_DIR_ENTRIES} entries.",
                dir.display()
            ));
        }
        let entry = entry.map_err(|e| format!("failed to read directory entry: {e}"))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "door source {} must not be a symlink.",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid door filename: {}", path.display()))?;
        let raw = crate::lock::read_regular_utf8_capped(&path, MAX_DOOR_SOURCE_FILE_BYTES)?;
        entries.push(parse_door_source(stem, &raw)?);
    }
    entries.sort_by(|a, b| a.stem.cmp(&b.stem));
    Ok(entries)
}

fn validate_source(src: &DoorSource) -> Vec<String> {
    let mut errs = Vec::new();
    let rel = format!("{DOOR_SOURCES_DIR}/{}.md", src.stem);

    if src.byte_len > MAX_DOOR_BYTES {
        errs.push(format!(
            "{rel}: size {} bytes exceeds MAX_DOOR_BYTES ({MAX_DOOR_BYTES}).",
            src.byte_len
        ));
    }

    let combined = format!("{}\n{}", src.description, src.body);
    for token in FORBIDDEN_RUNTIME_TOKENS {
        if combined.contains(token) {
            errs.push(format!("{rel}: forbidden runtime token '{token}'."));
        }
    }

    let desc_lower = strip_inline_code(&src.description).to_lowercase();
    for term in FORBIDDEN_STE_TERMS {
        if contains_word(&desc_lower, term) {
            errs.push(format!(
                "{rel}: forbidden STE term '{term}' in description."
            ));
        }
    }

    let mut in_fence = false;
    let mut fence_marker = String::new();
    for (idx, line) in src.body.lines().enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        let cleaned = strip_inline_code(line).to_lowercase();
        for term in FORBIDDEN_STE_TERMS {
            if contains_word(&cleaned, term) {
                errs.push(format!(
                    "{rel}:{}: forbidden STE term '{term}' in body.",
                    idx + 1
                ));
            }
        }
    }

    errs
}

fn update_fence(line: &str, in_fence: &mut bool, marker: &mut String) -> bool {
    let trimmed = line.trim_start();
    let ch = if trimmed.starts_with('`') {
        '`'
    } else if trimmed.starts_with('~') {
        '~'
    } else {
        return false;
    };
    let count = trimmed.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return false;
    }
    if !*in_fence {
        *in_fence = true;
        *marker = std::iter::repeat_n(ch, count).collect();
        true
    } else if let Some(first) = marker.chars().next()
        && ch == first
        && count >= marker.len()
        && trimmed[count..].trim().is_empty()
    {
        *in_fence = false;
        marker.clear();
        true
    } else {
        false
    }
}

fn strip_inline_code(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code {
            out.push(ch);
        }
    }
    out
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let prev_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn escape_toml_multiline(body: &str) -> String {
    body.replace('\\', "\\\\").replace("\"\"\"", "\\\"\"\"")
}

fn render_all(sources: &[DoorSource]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for src in sources {
        let stem = &src.stem;
        let desc_escaped = escape_json_str(&src.description);
        let body_arg = src.body.replace("$ARGUMENTS", "<argument>");
        let body_gemini = src.body.replace("$ARGUMENTS", "{{args}}");

        // 1. Canonical Agent Skills (.agents/skills/<stem>/SKILL.md)
        let manual_line = if src.manual {
            "disable-model-invocation: true\n"
        } else {
            ""
        };
        out.insert(
            format!(".agents/skills/{stem}/SKILL.md"),
            format!(
                "---\nname: {stem}\ndescription: \"{desc_escaped}\"\n{manual_line}---\n\n{body_arg}\n\n{GENERATED_MARKER}\n"
            ),
        );

        // 2. Codex implicit invocation policy (.agents/skills/<stem>/agents/openai.yaml)
        if src.manual {
            out.insert(
                format!(".agents/skills/{stem}/agents/openai.yaml"),
                CODEX_POLICY.to_owned(),
            );
        }

        // 3. Claude Code (.claude/commands/<stem>.md)
        out.insert(
            format!(".claude/commands/{stem}.md"),
            format!(
                "---\ndescription: \"{desc_escaped}\"\n---\n\n{}\n\n{GENERATED_MARKER}\n",
                src.body
            ),
        );

        // 4. Gemini CLI (.gemini/commands/<stem>.toml)
        let gemini_prompt = escape_toml_multiline(&body_gemini);
        out.insert(
            format!(".gemini/commands/{stem}.toml"),
            format!("description = \"{desc_escaped}\"\nprompt = \"\"\"\n{gemini_prompt}\n\"\"\"\n"),
        );

        // 5. OpenCode (.opencode/commands/<stem>.md)
        out.insert(
            format!(".opencode/commands/{stem}.md"),
            format!(
                "---\ndescription: \"{desc_escaped}\"\n---\n\n{}\n\n{GENERATED_MARKER}\n",
                src.body
            ),
        );

        // 6. Cursor (.cursor/commands/<stem>.md)
        out.insert(
            format!(".cursor/commands/{stem}.md"),
            format!(
                "---\ndescription: \"{desc_escaped}\"\n---\n\n{body_arg}\n\n{GENERATED_MARKER}\n"
            ),
        );
    }
    out
}

fn detect_rule_profile(repo: &Path) -> &'static str {
    for profile in ["sharbh", "prangri", "shulni"] {
        if is_real_file(&repo.join(format!(".agents/rules/{profile}.md"))) {
            return profile;
        }
    }
    "sharbh"
}

fn render_rules(repo: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let profile = detect_rule_profile(repo);
    let rule_rel = format!(".agents/rules/{profile}.md");
    let rule_path = repo.join(&rule_rel);
    match fs::symlink_metadata(&rule_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "{rule_rel}: rule file must be a regular non-symlink file."
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("failed to stat {}: {e}", rule_path.display())),
    }
    let raw = crate::lock::read_regular_utf8_capped(&rule_path, MAX_AGENT_RULE_BYTES)?;
    let normalized = raw.replace("\r\n", "\n");
    if normalized.trim().is_empty() {
        return Err(format!("{rule_rel}: rule file cannot be empty."));
    }
    for token in FORBIDDEN_RUNTIME_TOKENS {
        if normalized.contains(token) {
            return Err(format!("{rule_rel}: forbidden runtime token '{token}'."));
        }
    }
    out.insert("AGENTS.md".to_owned(), normalized.clone());
    out.insert("GEMINI.md".to_owned(), normalized.clone());
    out.insert(format!(".claude/rules/{profile}.md"), normalized.clone());
    out.insert(format!(".grok/rules/{profile}.md"), normalized.clone());
    out.insert(
        format!(".cursor/rules/{profile}.mdc"),
        format!("{CURSOR_RULE_HEADER}{normalized}"),
    );
    Ok(out)
}

fn render_hand_authored_skills(
    repo: &Path,
    door_stems: &BTreeSet<&str>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let skills_dir = repo.join(".agents/skills");
    if !is_real_dir(&skills_dir) {
        return Ok(out);
    }
    let rd = fs::read_dir(&skills_dir)
        .map_err(|e| format!("failed to read {}: {e}", skills_dir.display()))?;
    for (idx, entry) in rd.enumerate() {
        if idx >= MAX_DOOR_DIR_ENTRIES {
            return Err(format!(
                "skills directory {} exceeds {MAX_DOOR_DIR_ENTRIES} entries.",
                skills_dir.display()
            ));
        }
        let entry = entry.map_err(|e| format!("failed to read directory entry: {e}"))?;
        let path = entry.path();
        if !is_real_dir(&path) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if door_stems.contains(name.as_str()) {
            continue;
        }
        let skill_path = path.join("SKILL.md");
        match fs::symlink_metadata(&skill_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "skill file {} must not be a symlink.",
                        skill_path.display()
                    ));
                }
                if !meta.file_type().is_file() {
                    continue;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("failed to stat {}: {e}", skill_path.display())),
        }
        let raw = crate::lock::read_regular_utf8_capped(&skill_path, MAX_AGENT_RULE_BYTES)?;
        if raw.contains(GENERATED_MARKER) {
            continue;
        }
        let normalized = raw.replace("\r\n", "\n");
        out.insert(format!(".claude/skills/{name}/SKILL.md"), normalized);
    }
    Ok(out)
}

fn render_hooks(repo: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let hooks_path = repo.join(CANONICAL_HOOKS_PATH);
    let hooks_present = match fs::symlink_metadata(&hooks_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "{CANONICAL_HOOKS_PATH}: hooks file must be a regular non-symlink file."
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("failed to stat {}: {e}", hooks_path.display())),
    };
    if hooks_present {
        let raw = crate::lock::read_regular_utf8_capped(&hooks_path, MAX_DOOR_SOURCE_FILE_BYTES)?;
        if raw.trim().is_empty() || !raw.contains("PreToolUse:") || !raw.contains("command:") {
            return Err(format!(
                "{CANONICAL_HOOKS_PATH}: expected YAML hook definition with PreToolUse and command entries"
            ));
        }
        if raw.contains(".sh") {
            return Err(format!(
                "{CANONICAL_HOOKS_PATH}: legacy shell script hook forbidden; invoke `srx-flow hook-guard`."
            ));
        }
    } else {
        let legacy_path = repo.join(LEGACY_HOOKS_PATH);
        match fs::symlink_metadata(&legacy_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(format!(
                        "{LEGACY_HOOKS_PATH}: hooks file must be a regular non-symlink file."
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(format!("failed to stat {}: {e}", legacy_path.display())),
        }
        let raw = crate::lock::read_regular_utf8_capped(&legacy_path, MAX_DOOR_SOURCE_FILE_BYTES)?;
        let _ = parse_json(&raw).map_err(|e| format!("{LEGACY_HOOKS_PATH}: invalid JSON: {e}"))?;
    }
    out.insert(
        ".claude/settings.json".to_owned(),
        CLAUDE_SETTINGS_JSON.to_owned(),
    );
    out.insert(
        ".gemini/settings.json".to_owned(),
        GEMINI_SETTINGS_JSON.to_owned(),
    );
    out.insert(".codex/hooks.json".to_owned(), CODEX_HOOKS_JSON.to_owned());
    out.insert(
        ".cursor/hooks.json".to_owned(),
        CURSOR_HOOKS_JSON.to_owned(),
    );
    out.insert(
        ".grok/hooks/sharbh-flow.json".to_owned(),
        GROK_HOOKS_JSON.to_owned(),
    );
    Ok(out)
}

fn render_expected(
    repo: &Path,
    sources: &[DoorSource],
) -> Result<BTreeMap<String, String>, String> {
    let door_stems: BTreeSet<&str> = sources.iter().map(|s| s.stem.as_str()).collect();
    let mut expected = render_all(sources);
    expected.extend(render_rules(repo)?);
    expected.extend(render_hand_authored_skills(repo, &door_stems)?);
    expected.extend(render_hooks(repo)?);
    Ok(expected)
}

fn bump_dir_scan_count(visited: &mut usize, dir: &Path) -> Result<(), String> {
    if *visited >= MAX_DOOR_DIR_ENTRIES {
        return Err(format!(
            "directory scan exceeded {MAX_DOOR_DIR_ENTRIES} entries at {}.",
            dir.display()
        ));
    }
    *visited += 1;
    Ok(())
}

fn find_orphans(repo: &Path, expected: &BTreeMap<String, String>) -> Result<Vec<String>, String> {
    let expected_keys: BTreeSet<&str> = expected.keys().map(String::as_str).collect();
    let mut found = Vec::new();
    let mut visited = 0usize;

    for dir_rel in COMMAND_DIRS
        .iter()
        .chain(RULE_DIRS.iter())
        .chain(HOOK_DIRS.iter())
    {
        let dir = repo.join(dir_rel);
        if !is_real_dir(&dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            bump_dir_scan_count(&mut visited, &dir)?;
            let path = entry.path();
            if !is_real_file(&path) {
                continue;
            }
            let rel = format!("{dir_rel}/{}", entry.file_name().to_string_lossy());
            if !expected_keys.contains(rel.as_str()) {
                found.push(rel);
            }
        }
    }

    // For .agents/skills/, only inspect generated doors (preserve hand-authored skills such as worktree-commit).
    let skills_dir = repo.join(".agents/skills");
    if is_real_dir(&skills_dir)
        && let Ok(rd) = fs::read_dir(&skills_dir)
    {
        for entry in rd.flatten() {
            bump_dir_scan_count(&mut visited, &skills_dir)?;
            let path = entry.path();
            if !is_real_dir(&path) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let skill_rel = format!(".agents/skills/{name}/SKILL.md");
            if expected_keys.contains(skill_rel.as_str()) {
                let policy_rel = format!(".agents/skills/{name}/agents/openai.yaml");
                if !expected_keys.contains(policy_rel.as_str())
                    && is_real_file(&repo.join(&policy_rel))
                {
                    found.push(policy_rel);
                }
                continue;
            }
            let skill_path = path.join("SKILL.md");
            if is_real_file(&skill_path)
                && let Ok(text) =
                    crate::lock::read_regular_utf8_capped(&skill_path, MAX_AGENT_RULE_BYTES)
                && text.contains(GENERATED_MARKER)
            {
                found.push(skill_rel);
                let policy_rel = format!(".agents/skills/{name}/agents/openai.yaml");
                if is_real_file(&repo.join(&policy_rel)) {
                    found.push(policy_rel);
                }
            }
        }
    }

    // Check .claude/skills/ for stale mirrored skill files or unexpected entries.
    let claude_skills_dir = repo.join(".claude/skills");
    if is_real_dir(&claude_skills_dir)
        && let Ok(rd) = fs::read_dir(&claude_skills_dir)
    {
        for entry in rd.flatten() {
            bump_dir_scan_count(&mut visited, &claude_skills_dir)?;
            let path = entry.path();
            if is_real_file(&path) {
                let rel = format!(".claude/skills/{}", entry.file_name().to_string_lossy());
                if !expected_keys.contains(rel.as_str()) {
                    found.push(rel);
                }
                continue;
            }
            if !is_real_dir(&path) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(inner_rd) = fs::read_dir(&path) {
                for inner in inner_rd.flatten() {
                    bump_dir_scan_count(&mut visited, &path)?;
                    let inner_path = inner.path();
                    if is_real_file(&inner_path) {
                        let rel = format!(
                            ".claude/skills/{name}/{}",
                            inner.file_name().to_string_lossy()
                        );
                        if !expected_keys.contains(rel.as_str()) {
                            found.push(rel);
                        }
                    }
                }
            }
        }
    }

    found.sort();
    Ok(found)
}

/// List canonical door templates sorted by stem.
pub fn list_doors(repo: &Path) -> Result<Vec<(String, String, usize)>, String> {
    let sources = load_sources(repo)?;
    Ok(sources
        .into_iter()
        .map(|s| (s.stem, s.description, s.byte_len))
        .collect())
}

/// Render canonical doors, rules, and hooks across the Core 7 agent runtimes and remove stale orphans.
pub fn render_doors(repo: &Path, dry_run: bool) -> Result<Vec<String>, String> {
    let sources = load_sources(repo)?;
    if sources.is_empty() {
        return Err(format!("no door templates found in {DOOR_SOURCES_DIR}/."));
    }

    let mut validation_errors = Vec::new();
    for src in &sources {
        validation_errors.extend(validate_source(src));
    }
    if !validation_errors.is_empty() {
        return Err(validation_errors.join("\n"));
    }

    let expected = render_expected(repo, &sources)?;
    let mut touched = Vec::new();

    for (rel, content) in &expected {
        let abs = repo.join(rel);
        reject_symlink_or_nonfile(&abs)?;
        let unchanged = crate::lock::read_regular_utf8_capped(&abs, MAX_AGENT_RULE_BYTES)
            .ok()
            .as_deref()
            == Some(content.as_str());
        if unchanged {
            continue;
        }
        if !dry_run {
            if let Some(parent) = abs.parent() {
                reject_symlink_dir(parent)?;
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
                reject_symlink_dir(parent)?;
            }
            write_regular_atomic(&abs, content)?;
        }
        touched.push(rel.clone());
    }

    for rel in find_orphans(repo, &expected)? {
        if !dry_run {
            let abs = repo.join(&rel);
            if fs::symlink_metadata(&abs)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            {
                let _ = fs::remove_file(&abs);
            }
            for skills_root_rel in [".agents/skills", ".claude/skills"] {
                let skills_root = repo.join(skills_root_rel);
                if let Some(parent) = abs.parent()
                    && parent.starts_with(&skills_root)
                {
                    let _ = fs::remove_dir(parent);
                    if let Some(grand) = parent.parent()
                        && grand.starts_with(&skills_root)
                        && grand != skills_root
                    {
                        let _ = fs::remove_dir(grand);
                    }
                }
            }
        }
        touched.push(format!("delete:{rel}"));
    }

    touched.sort();
    Ok(touched)
}

/// Check canonical doors, rules, hooks, and rendered files for drift, orphans, size limits, and style violations.
pub fn check_doors(repo: &Path) -> Result<Vec<String>, String> {
    let mut violations = Vec::new();
    if fs::symlink_metadata(repo.join(LEGACY_DOOR_SOURCES_DIR)).is_ok() {
        violations.push(format!(
            "legacy directory '{LEGACY_DOOR_SOURCES_DIR}' exists. Move templates to '{DOOR_SOURCES_DIR}'."
        ));
    }

    let sources = load_sources(repo)?;
    if sources.is_empty() {
        violations.push(format!("no door templates found in {DOOR_SOURCES_DIR}/."));
        return Ok(violations);
    }

    for src in &sources {
        violations.extend(validate_source(src));
    }

    let expected = render_expected(repo, &sources)?;
    for (rel, content) in &expected {
        let abs = repo.join(rel);
        match fs::symlink_metadata(&abs) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    violations.push(format!(
                        "rendered agent file must be a regular non-symlink file: {rel}."
                    ));
                    continue;
                }
            }
            Err(_) => {
                violations.push(format!(
                    "missing rendered agent file: {rel} (run `srx-flow agents render`)."
                ));
                continue;
            }
        }
        let actual = crate::lock::read_regular_utf8_capped(&abs, MAX_AGENT_RULE_BYTES)?;
        if actual != *content {
            violations.push(format!(
                "drifted rendered agent file: {rel} (run `srx-flow agents render`)."
            ));
        }
    }

    for rel in find_orphans(repo, &expected)? {
        violations.push(format!(
            "orphan rendered agent file: {rel} (no matching source under .agents/)."
        ));
    }

    Ok(violations)
}

#[cfg(test)]
mod batch_ag_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn doors_reject_symlink_source_and_oversize_file() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let repo =
            std::env::temp_dir().join(format!("srx-flow-doors-{}-{nanos}", std::process::id()));
        let doors_dir = repo.join(DOOR_SOURCES_DIR);
        fs::create_dir_all(&doors_dir).unwrap_or_else(|e| panic!("mkdir doors: {e}"));

        let oversize = doors_dir.join("big.md");
        let big = vec![b'a'; (MAX_DOOR_SOURCE_FILE_BYTES as usize) + 1];
        fs::write(&oversize, big).unwrap_or_else(|e| panic!("write oversize: {e}"));
        assert!(load_sources(&repo).is_err());
        let _ = fs::remove_file(&oversize);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = repo.join("real.md");
            fs::write(&real, "---\ndescription: Test door.\n---\nBody.\n")
                .unwrap_or_else(|e| panic!("write real: {e}"));
            symlink(&real, doors_dir.join("sym.md")).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(load_sources(&repo).is_err());
        }

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn bump_dir_scan_count_enforces_limit() {
        let mut visited = MAX_DOOR_DIR_ENTRIES - 1;
        assert!(bump_dir_scan_count(&mut visited, Path::new(".")).is_ok());
        assert_eq!(visited, MAX_DOOR_DIR_ENTRIES);
        assert!(bump_dir_scan_count(&mut visited, Path::new(".")).is_err());
    }
}
