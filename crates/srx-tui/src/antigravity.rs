//! Antigravity CLI/TUI slash commands, `/` typeahead completions, and `@` mention picker.

use srx_kit::MentionKind;

/// Metadata entry displayed inside the `/` slash typeahead completion menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashCommandSpec {
    pub command: &'static str,
    pub summary: &'static str,
}

/// Complete Antigravity-parity slash commands available in `srx-tui`.
pub const SLASH_COMMAND_CATALOG: &[SlashCommandSpec] = &[
    SlashCommandSpec {
        command: "/plan",
        summary: "Enter two-model plan mode",
    },
    SlashCommandSpec {
        command: "/fast",
        summary: "Execute simple tasks directly",
    },
    SlashCommandSpec {
        command: "/goal",
        summary: "Run autonomous goal loop",
    },
    SlashCommandSpec {
        command: "/compact",
        summary: "Compact conversation context",
    },
    SlashCommandSpec {
        command: "/btw",
        summary: "Ask read-only side question",
    },
    SlashCommandSpec {
        command: "/diff",
        summary: "Open diff review pane",
    },
    SlashCommandSpec {
        command: "/agents",
        summary: "Open subagents and swarm monitor",
    },
    SlashCommandSpec {
        command: "/swarm",
        summary: "Dispatch parallel swarm agents",
    },
    SlashCommandSpec {
        command: "/schedule",
        summary: "Create or list scheduled tasks",
    },
    SlashCommandSpec {
        command: "/fork",
        summary: "Fork session into folder or worktree",
    },
    SlashCommandSpec {
        command: "/learn",
        summary: "Draft rule or skill from session",
    },
    SlashCommandSpec {
        command: "/grill-me",
        summary: "Start interactive requirements interview",
    },
    SlashCommandSpec {
        command: "/add-dir",
        summary: "Attach workspace context directory",
    },
    SlashCommandSpec {
        command: "/attach",
        summary: "Add a workspace file to your message",
    },
    SlashCommandSpec {
        command: "/usage",
        summary: "Show quota, spend, and breaker state",
    },
    SlashCommandSpec {
        command: "/quota",
        summary: "Show rolling-window quotas and provenance",
    },
    SlashCommandSpec {
        command: "/accounts",
        summary: "List or manage credential pool accounts",
    },
    SlashCommandSpec {
        command: "/blobs",
        summary: "Inspect or control Shared Artifacts blob transfers (status|stop|explain)",
    },
    SlashCommandSpec {
        command: "/config",
        summary: "Open settings overlay",
    },
    SlashCommandSpec {
        command: "/settings",
        summary: "Open settings overlay",
    },
    SlashCommandSpec {
        command: "/plugin",
        summary: "List or search plugins and skills",
    },
    SlashCommandSpec {
        command: "/marketplace",
        summary: "Browse verified Hub/Shulni/Prangri marketplace (tap:hub|shulni|prangri, shards)",
    },
    SlashCommandSpec {
        command: "/browser",
        summary: "Control isolated browser worker",
    },
    SlashCommandSpec {
        command: "/media",
        summary: "Inspect or rasterize workspace media preview",
    },
    SlashCommandSpec {
        command: "/design",
        summary: "Toggle Design Mode overlays (A/G/D) or resolve sourcemaps",
    },
    SlashCommandSpec {
        command: "/thread",
        summary: "Manage Multi-Agent Thread Hub (new|steer|queue|send|archive|filter)",
    },
    SlashCommandSpec {
        command: "/zed",
        summary: "Import .zed configs, toggle styles, and gate tasks/debug",
    },
    SlashCommandSpec {
        command: "/delta",
        summary: "Inspect DeltaLog ops, worktrees, blame, comments, and shares",
    },
    SlashCommandSpec {
        command: "/collab",
        summary: "Manage Multiplayer Thread room (join|leave|follow|voice|cursors)",
    },
    SlashCommandSpec {
        command: "/teamwork",
        summary: "Coordinate parallel subagents in worktrees",
    },
    SlashCommandSpec {
        command: "/boost",
        summary: "Run deep reasoning with multi-angle checks",
    },
    SlashCommandSpec {
        command: "/ask",
        summary: "Answer question in advisory mode",
    },
    SlashCommandSpec {
        command: "/thinking",
        summary: "Cycle thinking level (low/medium/high/xhigh)",
    },
    SlashCommandSpec {
        command: "/aux",
        summary: "Cycle Auxiliary Pane tab",
    },
    SlashCommandSpec {
        command: "/model",
        summary: "Switch provider and model mid-thread",
    },
    SlashCommandSpec {
        command: "/handoff",
        summary: "Hand off thread to another provider/model",
    },
    SlashCommandSpec {
        command: "/checkpoint",
        summary: "Save a turn-by-turn Git tree checkpoint",
    },
    SlashCommandSpec {
        command: "/checkpoints",
        summary: "List turn-by-turn Git checkpoints for active thread",
    },
    SlashCommandSpec {
        command: "/queue",
        summary: "List queued and steered prompts for active thread",
    },
    SlashCommandSpec {
        command: "/revert",
        summary: "Revert thread to a saved checkpoint",
    },
    SlashCommandSpec {
        command: "/commit",
        summary: "Commit changes inside active worktree",
    },
    SlashCommandSpec {
        command: "/push",
        summary: "Push worktree branch (policy-gated, blocked in AirgapLocal)",
    },
    SlashCommandSpec {
        command: "/pr",
        summary: "Draft offline Pull Request summary",
    },
    SlashCommandSpec {
        command: "/connect",
        summary: "Create pairing ticket pending device approval",
    },
    SlashCommandSpec {
        command: "/context",
        summary: "Toggle context window breakdown",
    },
    SlashCommandSpec {
        command: "/density",
        summary: "Set UI density (compact|normal|comfortable)",
    },
    SlashCommandSpec {
        command: "/mini",
        summary: "Toggle compact 80x24 mode",
    },
    SlashCommandSpec {
        command: "/theme",
        summary: "Switch active theme slug",
    },
    SlashCommandSpec {
        command: "/report",
        summary: "Open bug report composer",
    },
    SlashCommandSpec {
        command: "/feature",
        summary: "Open feature request composer",
    },
    SlashCommandSpec {
        command: "/clear",
        summary: "Clear transcript and start fresh",
    },
    SlashCommandSpec {
        command: "/new",
        summary: "Start new conversation",
    },
    SlashCommandSpec {
        command: "/init",
        summary: "Analyze workspace and create or update AGENTS.md",
    },
    SlashCommandSpec {
        command: "/todos",
        summary: "Show persistent task list for active session",
    },
    SlashCommandSpec {
        command: "/help",
        summary: "Show slash command reference",
    },
    SlashCommandSpec {
        command: "/exit",
        summary: "Exit interactive TUI",
    },
    SlashCommandSpec {
        command: "/quit",
        summary: "Exit interactive TUI",
    },
    SlashCommandSpec {
        command: "/agent",
        summary: "Switch active session agent mode",
    },
    SlashCommandSpec {
        command: "/move",
        summary: "Move session to target repository",
    },
    SlashCommandSpec {
        command: "/delete",
        summary: "Archive durable chat session",
    },
    SlashCommandSpec {
        command: "/import",
        summary: "Import sanitized session snapshot file",
    },
    SlashCommandSpec {
        command: "/export",
        summary: "Export sanitized session snapshot",
    },
    SlashCommandSpec {
        command: "/cancel-inbox",
        summary: "Cancel pending queued inbox item",
    },
    SlashCommandSpec {
        command: "/interrupt",
        summary: "Interrupt active turn cooperatively",
    },
    SlashCommandSpec {
        command: "/review",
        summary: "List or add hash-anchored diff review note",
    },
    SlashCommandSpec {
        command: "/voice",
        summary: "Check voice transcript safety gate",
    },
    SlashCommandSpec {
        command: "/eval",
        summary: "Inspect structured output grammar and eval gates",
    },
    SlashCommandSpec {
        command: "/pair",
        summary: "Create mobile pairing QR ticket",
    },
    SlashCommandSpec {
        command: "/auth",
        summary: "Manage keychain provider auth references",
    },
    SlashCommandSpec {
        command: "/stats",
        summary: "Show live OpenCode session statistics",
    },
    SlashCommandSpec {
        command: "/diff-comments",
        summary: "List hash-anchored diff comments",
    },
    SlashCommandSpec {
        command: "/pins",
        summary: "List, toggle, or reorder pinned sessions",
    },
    SlashCommandSpec {
        command: "/machines",
        summary: "List, add, or remove remote machines",
    },
    SlashCommandSpec {
        command: "/sessions",
        summary: "List or filter durable chat sessions",
    },
    SlashCommandSpec {
        command: "/keybinds",
        summary: "Show OpenCode keybinding reference",
    },
    SlashCommandSpec {
        command: "/models",
        summary: "Show available provider and model catalog",
    },
    SlashCommandSpec {
        command: "/themes",
        summary: "List built-in theme slugs",
    },
    SlashCommandSpec {
        command: "/delivery",
        summary: "Set inbox delivery mode (steer/queue)",
    },
    SlashCommandSpec {
        command: "/effort",
        summary: "Set reasoning effort level",
    },
    SlashCommandSpec {
        command: "/stage-revert",
        summary: "Stage two-phase chat turn revert",
    },
    SlashCommandSpec {
        command: "/clear-revert",
        summary: "Clear staged chat turn revert",
    },
    SlashCommandSpec {
        command: "/commit-revert",
        summary: "Commit staged chat turn revert",
    },
    SlashCommandSpec {
        command: "/undo",
        summary: "Undo latest chat turn with redo frame",
    },
    SlashCommandSpec {
        command: "/redo",
        summary: "Redo latest undone chat turn",
    },
    SlashCommandSpec {
        command: "/find",
        summary: "Search active session timeline messages",
    },
    SlashCommandSpec {
        command: "/resume",
        summary: "Select active durable chat session by ID, prefix, or title",
    },
    SlashCommandSpec {
        command: "/rename",
        summary: "Rename active durable chat session",
    },
    SlashCommandSpec {
        command: "/unarchive",
        summary: "Restore an archived chat session",
    },
    SlashCommandSpec {
        command: "/orca",
        summary: "Create or inspect Orca orchestration run",
    },
    SlashCommandSpec {
        command: "/run-create",
        summary: "Create Orca orchestration run (--worktree, --max-depth)",
    },
    SlashCommandSpec {
        command: "/runs",
        summary: "List Orca orchestration runs",
    },
    SlashCommandSpec {
        command: "/run-update",
        summary: "Update Orca run status (active, stopped, completed)",
    },
    SlashCommandSpec {
        command: "/run-stop",
        summary: "Stop an active Orca orchestration run",
    },
    SlashCommandSpec {
        command: "/run-resume",
        summary: "Resume a stopped Orca orchestration run",
    },
    SlashCommandSpec {
        command: "/run-complete",
        summary: "Mark an Orca orchestration run completed",
    },
    SlashCommandSpec {
        command: "/wt-create",
        summary: "Create Git worktree (--cow for CoW seed)",
    },
    SlashCommandSpec {
        command: "/wt-list",
        summary: "List managed Git worktrees and card states",
    },
    SlashCommandSpec {
        command: "/task-create",
        summary: "Create Orca task inside a run",
    },
    SlashCommandSpec {
        command: "/task-update",
        summary: "Update Orca task status and note",
    },
    SlashCommandSpec {
        command: "/tasks",
        summary: "List Orca tasks for active or selected run",
    },
    SlashCommandSpec {
        command: "/worker-start",
        summary: "Dispatch Orca worker (--on, --inject)",
    },
    SlashCommandSpec {
        command: "/worker-done",
        summary: "Settle Orca worker dispatch outcome",
    },
    SlashCommandSpec {
        command: "/worker-list",
        summary: "List Orca worker dispatches for active or selected run",
    },
    SlashCommandSpec {
        command: "/inbox",
        summary: "Check Orca run mailbox (--mark-read optional)",
    },
    SlashCommandSpec {
        command: "/inbox-send",
        summary: "Send Orca mailbox message (@all, @idle, @worktree:id)",
    },
    SlashCommandSpec {
        command: "/gate-create",
        summary: "Create Orca decision gate",
    },
    SlashCommandSpec {
        command: "/gate-resolve",
        summary: "Resolve open Orca decision gate",
    },
    SlashCommandSpec {
        command: "/skills",
        summary: "Show built-in or repo Orca skill topic",
    },
    SlashCommandSpec {
        command: "/import-orca",
        summary: "Preview passive orca.yaml import (zero script execution)",
    },
    SlashCommandSpec {
        command: "/spaces",
        summary: "Manage Team Spaces DAG, roles, epochs, and edit-confirm approvals (ADR-0036)",
    },
    SlashCommandSpec {
        command: "/viewport",
        summary: "Control split-tier Browser Takeover viewports (Tier A/Tier B, ADR-0037)",
    },
    SlashCommandSpec {
        command: "/roam",
        summary: "Open Pi Roam visual overlay (places|steps|info|inbox|plugins|docs)",
    },
];

/// Maximum workspace skills loaded into the `/` slash palette.
pub const MAX_DISCOVERED_SKILLS: usize = 64;
const MAX_SKILL_SCAN_ENTRIES: usize = 512;
const MAX_SKILL_HEADER_BYTES: u64 = 4_096;

/// Validated workspace skill discovered under `.agents/skills/<slug>/SKILL.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredSkill {
    pub slug: String,
    pub command: String,
    pub summary: String,
}

/// Returns `true` when `slug` matches `[a-z0-9_-]+` with length `1..=64`.
pub fn is_valid_skill_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn extract_skill_summary(skill_file: &std::path::Path) -> String {
    use std::io::Read;
    let Ok(file) = srx_sys::open_regular_read_nofollow(skill_file) else {
        return "Workspace skill".to_owned();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_SKILL_HEADER_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return "Workspace skill".to_owned();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut picked: Option<String> = None;
    for line in text.lines().take(32) {
        let trimmed = line.trim();
        if let Some(desc) = trimmed.strip_prefix("description:") {
            let val = desc.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                picked = Some(val.to_owned());
                break;
            }
        } else if picked.is_none() && trimmed.starts_with("# ") {
            let val = trimmed.trim_start_matches('#').trim();
            if !val.is_empty() {
                picked = Some(val.to_owned());
            }
        }
    }
    let raw = picked.unwrap_or_else(|| "Workspace skill".to_owned());
    let clean: String = raw
        .chars()
        .filter(|c| !srx_proto::is_invisible_or_control(*c) && !c.is_control())
        .take(72)
        .collect();
    if clean.trim().is_empty() {
        "Workspace skill".to_owned()
    } else {
        clean.trim().to_owned()
    }
}

/// Safely discovers non-symlink workspace skills under `.agents/skills/*/SKILL.md`.
pub fn discover_workspace_skills(workspace_root: &std::path::Path) -> Vec<DiscoveredSkill> {
    let Ok(root_meta) = std::fs::symlink_metadata(workspace_root) else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Vec::new();
    }
    let agents_dir = workspace_root.join(".agents");
    let Ok(agents_meta) = std::fs::symlink_metadata(&agents_dir) else {
        return Vec::new();
    };
    if agents_meta.file_type().is_symlink() || !agents_meta.file_type().is_dir() {
        return Vec::new();
    }
    let skills_dir = agents_dir.join("skills");
    let Ok(skills_meta) = std::fs::symlink_metadata(&skills_dir) else {
        return Vec::new();
    };
    if skills_meta.file_type().is_symlink() || !skills_meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(canon_root) = std::fs::canonicalize(workspace_root) else {
        return Vec::new();
    };
    let Ok(canon_skills) = std::fs::canonicalize(&skills_dir) else {
        return Vec::new();
    };
    if !canon_skills.starts_with(&canon_root) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&canon_skills) else {
        return Vec::new();
    };
    let mut slugs = Vec::new();
    for entry in entries.take(MAX_SKILL_SCAN_ENTRIES).flatten() {
        let name = entry.file_name();
        let Some(slug) = name.to_str() else {
            continue;
        };
        if !is_valid_skill_slug(slug) {
            continue;
        }
        let dir_path = entry.path();
        let Ok(dir_meta) = std::fs::symlink_metadata(&dir_path) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            continue;
        }
        let skill_file = dir_path.join("SKILL.md");
        let Ok(file_meta) = std::fs::symlink_metadata(&skill_file) else {
            continue;
        };
        if file_meta.file_type().is_symlink() || !file_meta.file_type().is_file() {
            continue;
        }
        let Ok(canon_file) = std::fs::canonicalize(&skill_file) else {
            continue;
        };
        if !canon_file.starts_with(&canon_skills) {
            continue;
        }
        slugs.push((slug.to_owned(), canon_file));
    }
    slugs.sort_by(|a, b| a.0.cmp(&b.0));
    slugs.truncate(MAX_DISCOVERED_SKILLS);
    slugs
        .into_iter()
        .map(|(slug, file)| DiscoveredSkill {
            command: format!("/{slug}"),
            summary: extract_skill_summary(&file),
            slug,
        })
        .collect()
}

/// Maximum byte size accepted for a workspace custom slash command markdown file.
pub const MAX_CUSTOM_COMMAND_BYTES: usize = 16 * 1024;
const MAX_DISCOVERED_COMMANDS: usize = 64;

/// Discovered workspace custom command template under `.srx/commands/*.md` or `.opencode/commands/*.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomCommandTemplate {
    pub slug: String,
    pub command: String,
    pub description: String,
    pub agent: Option<String>,
    pub body: String,
}

fn parse_command_frontmatter(raw: &str) -> (Option<String>, Option<String>, String) {
    let after_open = if let Some(rest) = raw.strip_prefix("---\n") {
        rest
    } else if let Some(rest) = raw.strip_prefix("---\r\n") {
        rest
    } else {
        return (None, None, raw.trim().to_owned());
    };
    let mut desc: Option<String> = None;
    let mut agent: Option<String> = None;
    let mut offset = 0usize;
    let mut closed = false;
    for chunk in after_open.split_inclusive('\n') {
        let line = chunk.trim_end_matches(['\r', '\n']);
        offset += chunk.len();
        if line.trim() == "---" {
            closed = true;
            break;
        }
        if let Some(val) = line.strip_prefix("description:") {
            let v = val.trim().trim_matches('"').trim_matches('\'').trim();
            if !v.is_empty() {
                desc = Some(v.chars().take(80).collect());
            }
        } else if let Some(val) = line.strip_prefix("agent:") {
            let v = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_ascii_lowercase();
            let norm = match v.as_str() {
                "build" => Some("Build"),
                "plan" => Some("Plan"),
                "general" => Some("General"),
                "explore" => Some("Explore"),
                _ => None,
            };
            if let Some(n) = norm {
                agent = Some(n.to_owned());
            }
        }
    }
    if !closed {
        return (None, None, raw.trim().to_owned());
    }
    let body = after_open[offset..].trim().to_owned();
    (desc, agent, body)
}

/// Expands `$ARGUMENTS` and positional `$1`..`$9` placeholders in a custom command template.
///
/// When no placeholder appears and `raw_args` is non-empty, appends `raw_args` after a blank line.
pub fn expand_command_template(template: &str, raw_args: &str) -> String {
    let trimmed = raw_args.trim();
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut used_placeholder = false;
    let mut out = String::with_capacity(template.len() + trimmed.len());
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        if let Some(tail) = after.strip_prefix("$ARGUMENTS") {
            out.push_str(trimmed);
            used_placeholder = true;
            rest = tail;
            continue;
        }
        let mut chars = after[1..].chars();
        if let Some(ch) = chars.next()
            && ('1'..='9').contains(&ch)
        {
            let pos = (ch as usize) - ('1' as usize);
            if let Some(tok) = tokens.get(pos) {
                out.push_str(tok);
            }
            used_placeholder = true;
            rest = &after[2..];
            continue;
        }
        out.push('$');
        rest = &after[1..];
    }
    out.push_str(rest);
    if !used_placeholder && !trimmed.is_empty() {
        out.push_str("\n\n");
        out.push_str(trimmed);
    }
    out
}

fn verify_confined_commands_dir(
    workspace_root: &std::path::Path,
    canon_root: &std::path::Path,
    parent_name: &str,
) -> Option<std::path::PathBuf> {
    let parent = workspace_root.join(parent_name);
    let p_meta = std::fs::symlink_metadata(&parent).ok()?;
    if p_meta.file_type().is_symlink() || !p_meta.file_type().is_dir() {
        return None;
    }
    let dir = parent.join("commands");
    let d_meta = std::fs::symlink_metadata(&dir).ok()?;
    if d_meta.file_type().is_symlink() || !d_meta.file_type().is_dir() {
        return None;
    }
    let canon_dir = std::fs::canonicalize(&dir).ok()?;
    if !canon_dir.starts_with(canon_root) {
        return None;
    }
    Some(canon_dir)
}

fn load_command_file(
    canon_root: &std::path::Path,
    canon_dir: &std::path::Path,
    slug: &str,
) -> Option<CustomCommandTemplate> {
    if !is_valid_skill_slug(slug) {
        return None;
    }
    let command = format!("/{slug}");
    if SLASH_COMMAND_CATALOG.iter().any(|s| s.command == command) {
        return None;
    }
    let file = canon_dir.join(format!("{slug}.md"));
    let meta = std::fs::symlink_metadata(&file).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let canon_file = std::fs::canonicalize(&file).ok()?;
    if !canon_file.starts_with(canon_dir) || !canon_file.starts_with(canon_root) {
        return None;
    }
    let bytes = srx_sys::read_regular_file_capped(
        &canon_file,
        MAX_CUSTOM_COMMAND_BYTES as u64,
        "workspace-command",
    )
    .ok()?;
    let raw = String::from_utf8_lossy(&bytes);
    let (desc, agent, body) = parse_command_frontmatter(&raw);
    if body.is_empty() {
        return None;
    }
    Some(CustomCommandTemplate {
        slug: slug.to_owned(),
        command,
        description: desc.unwrap_or_else(|| "Workspace command".to_owned()),
        agent,
        body,
    })
}

/// Discovers bounded, non-symlink workspace commands from `.srx/commands/*.md` and `.opencode/commands/*.md`.
///
/// Entries in `.srx/commands/` take precedence over `.opencode/commands/`.
pub fn discover_workspace_commands(workspace_root: &std::path::Path) -> Vec<CustomCommandTemplate> {
    let Ok(root_meta) = std::fs::symlink_metadata(workspace_root) else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(canon_root) = std::fs::canonicalize(workspace_root) else {
        return Vec::new();
    };
    let mut map: std::collections::BTreeMap<String, CustomCommandTemplate> =
        std::collections::BTreeMap::new();
    for parent_name in [".srx", ".opencode"] {
        let Some(canon_dir) =
            verify_confined_commands_dir(workspace_root, &canon_root, parent_name)
        else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(&canon_dir) else {
            continue;
        };
        for entry in entries.take(MAX_SKILL_SCAN_ENTRIES).flatten() {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let Some(slug) = name.strip_suffix(".md") else {
                continue;
            };
            if map.contains_key(slug) {
                continue;
            }
            if let Some(tpl) = load_command_file(&canon_root, &canon_dir, slug) {
                map.insert(slug.to_owned(), tpl);
                if map.len() >= MAX_DISCOVERED_COMMANDS {
                    return map.into_values().collect();
                }
            }
        }
    }
    map.into_values().collect()
}

/// Resolves a single workspace custom command by `slug`, preferring `.srx/commands/` over `.opencode/commands/`.
pub fn resolve_workspace_command(
    workspace_root: &std::path::Path,
    slug: &str,
) -> Option<CustomCommandTemplate> {
    if !is_valid_skill_slug(slug) {
        return None;
    }
    let root_meta = std::fs::symlink_metadata(workspace_root).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return None;
    }
    let canon_root = std::fs::canonicalize(workspace_root).ok()?;
    for parent_name in [".srx", ".opencode"] {
        let Some(canon_dir) =
            verify_confined_commands_dir(workspace_root, &canon_root, parent_name)
        else {
            continue;
        };
        if let Some(tpl) = load_command_file(&canon_root, &canon_dir, slug) {
            return Some(tpl);
        }
    }
    None
}

/// Returns slash completions combining built-in commands, discovered skills, and custom commands.
pub fn slash_completions_with_commands(
    prefix: &str,
    skills: &[DiscoveredSkill],
    commands: &[CustomCommandTemplate],
) -> Vec<(String, String)> {
    let trimmed = prefix.trim().to_ascii_lowercase();
    let needle = if trimmed.starts_with('/') {
        trimmed
    } else {
        format!("/{trimmed}")
    };
    let mut out = slash_completions_with_skills(prefix, skills);
    for cmd in commands {
        if cmd.command.starts_with(&needle) && !out.iter().any(|(c, _)| c == &cmd.command) {
            out.push((cmd.command.clone(), cmd.description.clone()));
        }
    }
    out
}

/// Returns slash command completions combining built-in commands and discovered workspace skills.
pub fn slash_completions_with_skills(
    prefix: &str,
    skills: &[DiscoveredSkill],
) -> Vec<(String, String)> {
    let trimmed = prefix.trim().to_ascii_lowercase();
    let needle = if trimmed.starts_with('/') {
        trimmed
    } else {
        format!("/{trimmed}")
    };
    let mut out: Vec<(String, String)> = SLASH_COMMAND_CATALOG
        .iter()
        .filter(|spec| spec.command.starts_with(&needle))
        .map(|spec| (spec.command.to_owned(), spec.summary.to_owned()))
        .collect();
    for skill in skills {
        if skill.command.starts_with(&needle) && !out.iter().any(|(c, _)| c == &skill.command) {
            out.push((skill.command.clone(), skill.summary.clone()));
        }
    }
    out
}

/// Classification for slash commands forwarded live to `srxd` via `CMD_CHAT_PROMPT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlashForward {
    Plan(String),
    Fast(String),
    Skill { slug: String, prompt: String },
}

/// Classifies `/plan <prompt>`, `/fast <prompt>`, or `/<skill> [args]` for live `CMD_CHAT_PROMPT` forwarding.
pub fn classify_slash_forward(trimmed: &str, skills: &[DiscoveredSkill]) -> Option<SlashForward> {
    let (cmd, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((c, r)) => (c, r.trim()),
        None => (trimmed, ""),
    };
    if cmd == "/plan" && !rest.is_empty() {
        return Some(SlashForward::Plan(rest.to_owned()));
    }
    if cmd == "/fast" && !rest.is_empty() {
        return Some(SlashForward::Fast(rest.to_owned()));
    }
    let slug = cmd.strip_prefix('/')?;
    if is_valid_skill_slug(slug) && skills.iter().any(|s| s.slug == slug) {
        let prompt = if rest.is_empty() {
            cmd.to_owned()
        } else {
            format!("{cmd} {rest}")
        };
        return Some(SlashForward::Skill {
            slug: slug.to_owned(),
            prompt,
        });
    }
    None
}

/// Returns slash command completions matching `prefix` (case-insensitive).
pub fn slash_completions(prefix: &str) -> Vec<&'static SlashCommandSpec> {
    let trimmed = prefix.trim().to_ascii_lowercase();
    let needle = if trimmed.starts_with('/') {
        trimmed
    } else {
        format!("/{trimmed}")
    };
    SLASH_COMMAND_CATALOG
        .iter()
        .filter(|spec| spec.command.starts_with(&needle))
        .collect()
}

/// One candidate entry rendered inside the `@` mention picker menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionCandidate {
    pub kind: MentionKind,
    pub label: String,
    pub insert_text: String,
}

/// Maximum number of relative file paths collected for `@` mention completion.
const MAX_WORKSPACE_FILE_ENTRIES: usize = 512;
/// Maximum directory recursion depth relative to workspace root for `@` file discovery.
const MAX_WORKSPACE_FILE_DEPTH: usize = 6;
/// Directory names skipped during workspace `@` file discovery.
const IGNORED_WORKSPACE_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".srx",
    ".venv",
    "dist",
    "build",
    ".ssh",
    ".aws",
    ".gnupg",
];

/// Discovers bounded, non-symlink workspace files for `@` mention completion.
///
/// Uses BFS so shallower files are preferred when a repository exceeds `MAX_WORKSPACE_FILE_ENTRIES`.
pub fn discover_workspace_files(workspace_root: &std::path::Path) -> Vec<String> {
    use std::collections::VecDeque;

    let Ok(root_meta) = std::fs::symlink_metadata(workspace_root) else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(canon_root) = std::fs::canonicalize(workspace_root) else {
        return Vec::new();
    };

    let mut queue: VecDeque<(std::path::PathBuf, usize)> = VecDeque::new();
    queue.push_back((canon_root.clone(), 0));
    let mut files: Vec<String> = Vec::new();

    while let Some((dir, depth)) = queue.pop_front() {
        if files.len() >= MAX_WORKSPACE_FILE_ENTRIES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for path in children {
            if files.len() >= MAX_WORKSPACE_FILE_ENTRIES {
                break;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(rel_path) = path.strip_prefix(&canon_root) else {
                continue;
            };
            let rel = rel_path
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if rel.is_empty() || rel.chars().any(srx_proto::is_invisible_or_control) {
                continue;
            }
            if meta.file_type().is_dir() {
                if depth < MAX_WORKSPACE_FILE_DEPTH && !IGNORED_WORKSPACE_DIRS.contains(&file_name)
                {
                    queue.push_back((path, depth + 1));
                }
            } else if meta.file_type().is_file() && !srx_policy::is_sensitive_search_path(&rel) {
                files.push(rel);
            }
        }
    }

    files.sort();
    files
}

/// Builds bounded `@` mention candidates across files, terminals, rules, and MCP servers.
pub fn mention_completions(
    query: &str,
    workspace_files: &[String],
    terminals: &[String],
    rules: &[String],
    mcp_servers: &[String],
) -> Vec<MentionCandidate> {
    let q = query.trim().trim_start_matches('@').to_ascii_lowercase();
    let mut out = Vec::new();
    let mut push_group = |kind: MentionKind, prefix: &str, items: &[String]| {
        for item in items {
            if out.len() >= 32 {
                return;
            }
            if q.is_empty() || item.to_ascii_lowercase().contains(&q) {
                out.push(MentionCandidate {
                    kind,
                    label: format!("{prefix}{item}"),
                    insert_text: format!("@{prefix}{item}"),
                });
            }
        }
    };
    push_group(MentionKind::File, "", workspace_files);
    push_group(MentionKind::Terminal, "term:", terminals);
    push_group(MentionKind::Rule, "rule:", rules);
    push_group(MentionKind::McpServer, "mcp:", mcp_servers);
    out
}

/// Pending interactive question state rendered inside the TUI AskQuestion overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingQuestionState {
    pub question: String,
    pub options: Vec<String>,
    pub selected: usize,
}

/// Ordered thinking levels cycled by `/thinking`.
pub const TUI_THINKING_LEVELS: &[&str] = &["low", "medium", "high", "xhigh"];
/// Ordered model identifiers cycled by `/model` when invoked with no argument.
pub const TUI_MODEL_CYCLE: &[&str] = &[
    "local-default",
    "gemini-4-neon",
    "gemini-4-carbon",
    "gemini-4-hydrogen",
];
/// Ordered Auxiliary Pane tabs cycled by `/aux`.
pub const TUI_AUX_TABS: &[&str] = &[
    "Subagents",
    "BackgroundTasks",
    "Artifacts",
    "FilesChanged",
    "Terminals",
];

/// Maximum attachment byte size accepted by `/attach` (`10 MiB`).
pub const MAX_TUI_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;

/// Validates a workspace-confined file attachment path, rejecting `..`, symlinks, and > 10 MiB.
pub fn validate_workspace_attachment(
    workspace_root: &std::path::Path,
    rel_path: &str,
) -> Result<String, String> {
    use std::path::{Component, Path};
    if workspace_root
        .to_string_lossy()
        .chars()
        .any(srx_proto::is_invisible_or_control)
    {
        return Err("Workspace root contains invalid control or invisible characters.".to_owned());
    }
    let root_meta = std::fs::symlink_metadata(workspace_root)
        .map_err(|e| format!("Workspace root not accessible: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err("Workspace root must be a real non-symlink directory.".to_owned());
    }
    if rel_path.chars().any(srx_proto::is_invisible_or_control) {
        return Err("Attachment path must be 1..=256 printable bytes.".to_owned());
    }
    let clean = rel_path.trim();
    if clean.is_empty() || clean.len() > 256 {
        return Err("Attachment path must be 1..=256 printable bytes.".to_owned());
    }
    let rel = Path::new(clean);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err("Attachment path must stay inside the workspace.".to_owned());
    }
    let mut cursor = workspace_root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err("Invalid attachment path component.".to_owned());
        };
        cursor.push(seg);
        let meta = std::fs::symlink_metadata(&cursor)
            .map_err(|e| format!("Attachment not accessible: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Symlink attachments are blocked.".to_owned());
        }
    }
    let meta = std::fs::symlink_metadata(&cursor)
        .map_err(|e| format!("Attachment metadata failed: {e}"))?;
    if !meta.is_file() {
        return Err("Attachment must be a regular file.".to_owned());
    }
    if meta.len() > MAX_TUI_ATTACHMENT_BYTES {
        return Err(format!(
            "Attachment exceeds {MAX_TUI_ATTACHMENT_BYTES} bytes."
        ));
    }
    Ok(clean.to_owned())
}

/// Validates `rel_path` for `/attach` and returns the `@`-reference to insert
/// into the message. The model reads the file from the workspace through the
/// reference, because srxd drops `ChatPromptReq` file attachments.
pub fn workspace_attachment_reference(
    workspace_root: &std::path::Path,
    rel_path: &str,
) -> Result<String, String> {
    if srx_policy::is_sensitive_search_path(rel_path) {
        return Err(format!(
            "Protected file blocked: the agent does not read {rel_path}."
        ));
    }
    let clean = validate_workspace_attachment(workspace_root, rel_path)?;
    Ok(format!("@{clean}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_and_mention_completions_filter_cleanly() {
        let hits = slash_completions("/sc");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].command, "/schedule");

        let mentions = mention_completions(
            "api",
            &["src/api.rs".to_owned(), "src/main.rs".to_owned()],
            &["build-term".to_owned()],
            &["api-rules".to_owned()],
            &["github-api".to_owned()],
        );
        assert_eq!(mentions.len(), 3);
        assert_eq!(mentions[0].kind, MentionKind::File);
        assert_eq!(mentions[1].kind, MentionKind::Rule);
        assert_eq!(mentions[2].kind, MentionKind::McpServer);
    }

    #[test]
    fn tui_handles_antigravity_slash_commands() {
        use crate::app::{SlashCommandResult, TuiApp};
        use srx_kernel::PathRedactionContext;

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/plan", ctx.clone()),
            SlashCommandResult::EnteredPlanMode
        );
        assert_eq!(
            app.handle_slash_command("/fast", ctx.clone()),
            SlashCommandResult::EnteredFastMode
        );
        assert_eq!(
            app.handle_slash_command("/compact", ctx.clone()),
            SlashCommandResult::TriggeredCompaction
        );
        assert_eq!(
            app.handle_slash_command("/btw why?", ctx.clone()),
            SlashCommandResult::SideQuestion("why?".to_owned())
        );
        assert!(
            slash_completions("/med")
                .iter()
                .any(|s| s.command == "/media")
        );
        assert!(
            slash_completions("/des")
                .iter()
                .any(|s| s.command == "/design")
        );
        assert_eq!(
            app.handle_slash_command("/media docs/spec.pdf 2", ctx.clone()),
            SlashCommandResult::MediaPreviewCmd("docs/spec.pdf 2".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/design overlay A", ctx.clone()),
            SlashCommandResult::DesignCmd("overlay A".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/diff", ctx.clone()),
            SlashCommandResult::OpenedDiff
        );
        assert_eq!(
            app.handle_slash_command("/agents", ctx.clone()),
            SlashCommandResult::OpenedAgents
        );
        assert_eq!(
            app.handle_slash_command("/settings", ctx.clone()),
            SlashCommandResult::OpenedSettings
        );
        assert_eq!(
            app.handle_slash_command("/plugin cf", ctx.clone()),
            SlashCommandResult::OpenedPlugins(Some("cf".to_owned()))
        );
        assert_eq!(
            app.handle_slash_command("/marketplace lint", ctx.clone()),
            SlashCommandResult::MarketplaceCmd("lint".to_owned())
        );
        assert_eq!(
            slash_completions("/ma")
                .iter()
                .map(|s| s.command)
                .collect::<Vec<_>>(),
            vec!["/marketplace", "/machines"]
        );
        assert_eq!(
            app.handle_slash_command("/add-dir libs", ctx.clone()),
            SlashCommandResult::AddedDir("libs".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/usage", ctx.clone()),
            SlashCommandResult::UsageCmd
        );
        assert_eq!(
            app.handle_slash_command("/quota", ctx.clone()),
            SlashCommandResult::QuotaCmd
        );
        assert_eq!(
            app.handle_slash_command("/accounts drain openai a1b2c3d4e5f6", ctx.clone()),
            SlashCommandResult::AccountsCmd("drain openai a1b2c3d4e5f6".to_owned())
        );
        assert!(
            slash_completions("/bl")
                .iter()
                .any(|s| s.command == "/blobs")
        );
        assert_eq!(
            app.handle_slash_command("/blobs status weights", ctx.clone()),
            SlashCommandResult::BlobsCmd("status weights".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/help", ctx.clone()),
            SlashCommandResult::ShowHelp
        );
        assert_eq!(
            app.handle_slash_command("/clear", ctx.clone()),
            SlashCommandResult::ClearedTranscript
        );
        assert_eq!(
            app.handle_slash_command("/exit", ctx),
            SlashCommandResult::RequestedExit
        );
    }

    #[test]
    fn runtime_exit_tab_completion_and_overlay_render() {
        use crate::app::{TuiApp, TuiOverlay};
        use crate::render::render_app;
        use crate::runtime::{TuiLoopAction, dispatch_submitted_line, handle_key_event};
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        use srx_kernel::PathRedactionContext;

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();

        assert_eq!(
            dispatch_submitted_line(&mut app, "/exit", &ctx, None, None),
            TuiLoopAction::Quit
        );
        assert_eq!(
            dispatch_submitted_line(&mut app, "/quit", &ctx, None, None),
            TuiLoopAction::Quit
        );

        app.composer.buffer = "/sc".to_owned();
        app.composer.slash_popup_open = true;
        let action = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(action, TuiLoopAction::Continue);
        assert_eq!(app.composer.buffer, "/schedule ");

        let chat_len_before = app.chat_lines.len();
        let _ = dispatch_submitted_line(&mut app, "/btw quick check", &ctx, None, None);
        assert_eq!(app.chat_lines.len(), chat_len_before);
        assert_eq!(app.overlay, TuiOverlay::BtwDrawer);
        assert!(!app.btw_lines.is_empty());

        for overlay in [
            TuiOverlay::Agents,
            TuiOverlay::Settings,
            TuiOverlay::Plugins,
            TuiOverlay::BtwDrawer,
        ] {
            app.overlay = overlay;
            let backend = TestBackend::new(120, 40);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(e) => match e {},
            };
            match terminal.draw(|f| render_app(f, &app)) {
                Ok(_) => {}
                Err(e) => match e {},
            }
            assert_eq!(
                handle_key_event(
                    &mut app,
                    KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
                    &ctx,
                    None,
                    None,
                ),
                TuiLoopAction::Continue
            );
            assert_eq!(app.overlay, TuiOverlay::None);
        }

        app.subagents.push(srx_proto::SubagentDto {
            conversation_id: "sa-test01".to_owned(),
            type_name: "research".to_owned(),
            role: "Code Researcher".to_owned(),
            state: "running".to_owned(),
            workspace_mode: "inherit".to_owned(),
            inbox_len: 1,
            created_ns: 0,
        });
        app.overlay = TuiOverlay::Agents;
        let backend = TestBackend::new(120, 40);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => match e {},
        };
        match terminal.draw(|f| render_app(f, &app)) {
            Ok(_) => {}
            Err(e) => match e {},
        }
        let buf = terminal.backend().buffer();
        let text: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(text.contains("sa-test01"));

        let chat_before_mkt = app.chat_lines.len();
        assert_eq!(
            dispatch_submitted_line(&mut app, "/marketplace shards", &ctx, None, None),
            TuiLoopAction::Continue
        );
        assert_eq!(app.chat_lines.len(), chat_before_mkt + 1);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("[marketplace] daemon bridge disconnected"))
        );
    }

    #[test]
    fn settings_and_attach_validation() -> Result<(), Box<dyn std::error::Error>> {
        use crate::app::{SlashCommandResult, TuiApp};
        use srx_kernel::PathRedactionContext;

        assert!(
            slash_completions("/at")
                .iter()
                .any(|s| s.command == "/attach")
        );

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/settings set preset strict", ctx.clone()),
            SlashCommandResult::SettingsSetCmd("preset strict".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/attach notes.md", ctx),
            SlashCommandResult::AttachCmd("notes.md".to_owned())
        );

        let base = std::env::temp_dir().join(format!("srx-tui-att-{}", std::process::id()));
        std::fs::create_dir_all(&base)?;
        std::fs::write(base.join("notes.md"), "hello")?;
        assert_eq!(
            validate_workspace_attachment(&base, "notes.md")?,
            "notes.md"
        );
        assert!(validate_workspace_attachment(&base, "../etc/passwd").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("notes.md"), base.join("link.md"))?;
            assert!(validate_workspace_attachment(&base, "link.md").is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn phase6_workflows_thinking_aux_and_question_state() {
        use crate::app::{SlashCommandResult, TuiApp, TuiOverlay};
        use srx_kernel::PathRedactionContext;

        for cmd in ["/teamwork", "/boost", "/ask", "/thinking", "/aux"] {
            assert!(
                slash_completions(cmd).iter().any(|s| s.command == cmd),
                "missing slash command {cmd}"
            );
        }
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/teamwork ship parity", ctx.clone()),
            SlashCommandResult::TeamworkCmd("ship parity".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/boost audit security", ctx.clone()),
            SlashCommandResult::BoostCmd("audit security".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/ask how does auth work?", ctx.clone()),
            SlashCommandResult::AskCmd("how does auth work?".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/thinking", ctx.clone()),
            SlashCommandResult::ThinkingCycled("xhigh".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/aux", ctx),
            SlashCommandResult::AuxTabCycled("BackgroundTasks".to_owned())
        );
        assert_eq!(app.overlay, TuiOverlay::AuxPane);

        app.open_question(
            "Choose preset",
            vec!["strict".to_owned(), "auto".to_owned()],
        );
        assert_eq!(app.overlay, TuiOverlay::AskQuestion);
        assert_eq!(app.answer_question(1).as_deref(), Some("auto"));
        assert!(app.pending_question.is_none());
        assert_eq!(app.overlay, TuiOverlay::None);
    }

    #[test]
    fn opencode_slash_completions_cover_live_commands() {
        for cmd in [
            "/new",
            "/agent",
            "/move",
            "/delete",
            "/import",
            "/export",
            "/fork",
            "/cancel-inbox",
            "/interrupt",
            "/review",
            "/voice",
            "/pair",
            "/auth",
            "/stats",
            "/diff-comments",
            "/pins",
            "/machines",
            "/sessions",
            "/keybinds",
            "/models",
            "/themes",
            "/delivery",
            "/effort",
            "/stage-revert",
            "/clear-revert",
            "/commit-revert",
            "/undo",
            "/redo",
            "/find",
            "/resume",
            "/thread",
            "/checkpoints",
            "/queue",
            "/push",
            "/rename",
            "/unarchive",
        ] {
            let matches = slash_completions(cmd);
            assert!(
                matches.iter().any(|s| s.command == cmd),
                "missing OpenCode slash command {cmd}"
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for spec in SLASH_COMMAND_CATALOG {
            assert!(
                seen.insert(spec.command),
                "duplicate slash command {}",
                spec.command
            );
        }
    }

    #[test]
    fn orca_slash_commands_present_in_catalog_and_filterable() {
        let all = slash_completions("/");
        for cmd in [
            "/orca",
            "/run-create",
            "/runs",
            "/run-update",
            "/run-stop",
            "/run-resume",
            "/run-complete",
            "/wt-create",
            "/wt-list",
            "/task-create",
            "/task-update",
            "/tasks",
            "/worker-start",
            "/worker-done",
            "/worker-list",
            "/inbox",
            "/inbox-send",
            "/gate-create",
            "/gate-resolve",
            "/skills",
            "/import-orca",
        ] {
            assert!(
                all.iter().any(|s| s.command == cmd),
                "missing Orca slash command {cmd}"
            );
        }
        let task_hits: Vec<&str> = slash_completions("/task")
            .into_iter()
            .map(|s| s.command)
            .collect();
        assert!(task_hits.contains(&"/task-create"));
        assert!(task_hits.contains(&"/task-update"));
        assert!(task_hits.contains(&"/tasks"));
    }

    #[test]
    fn validate_workspace_attachment_rejects_symlink_root_and_tag_chars() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!("srx-tui-ag-attach-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real_root = base.join("real");
        std::fs::create_dir_all(&real_root).map_err(|e| e.to_string())?;
        std::fs::write(real_root.join("ok.md"), "safe").map_err(|e| e.to_string())?;

        assert_eq!(validate_workspace_attachment(&real_root, "ok.md")?, "ok.md");
        assert!(validate_workspace_attachment(&real_root, "notes\u{E0001}.md").is_err());
        assert!(validate_workspace_attachment(&real_root, "notes\u{202E}.md").is_err());
        assert!(validate_workspace_attachment(&real_root, "notes\u{200B}.md").is_err());

        #[cfg(unix)]
        {
            let link_root = base.join("link-root");
            std::os::unix::fs::symlink(&real_root, &link_root).map_err(|e| e.to_string())?;
            assert!(validate_workspace_attachment(&link_root, "ok.md").is_err());

            let nested_dir = real_root.join("sub");
            std::fs::create_dir_all(&nested_dir).map_err(|e| e.to_string())?;
            std::fs::write(nested_dir.join("inside.md"), "x").map_err(|e| e.to_string())?;
            let link_dir = real_root.join("link-dir");
            std::os::unix::fs::symlink(&nested_dir, &link_dir).map_err(|e| e.to_string())?;
            assert!(validate_workspace_attachment(&real_root, "link-dir/inside.md").is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn spaces_and_viewport_slash_commands_in_catalog() {
        let all = slash_completions("/");
        for cmd in ["/spaces", "/viewport"] {
            assert!(
                all.iter().any(|s| s.command == cmd),
                "missing slash command {cmd}"
            );
        }
        assert!(
            slash_completions("/sp")
                .iter()
                .any(|s| s.command == "/spaces")
        );
        assert!(
            slash_completions("/vp").is_empty()
                || slash_completions("/view")
                    .iter()
                    .any(|s| s.command == "/viewport")
        );
        assert!(
            slash_completions("/view")
                .iter()
                .any(|s| s.command == "/viewport")
        );
    }

    #[test]
    fn workspace_skill_discovery_rejects_symlinks_and_bad_slugs() {
        let base = std::env::temp_dir().join(format!(
            "srx-tui-skills-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let skills_root = base.join(".agents").join("skills");
        let valid_dir = skills_root.join("my_skill-1");
        let bad_slug_dir = skills_root.join("Bad.Slug");
        let missing_md_dir = skills_root.join("empty-skill");
        std::fs::create_dir_all(&valid_dir).unwrap_or_else(|e| panic!("mkdir valid: {e}"));
        std::fs::create_dir_all(&bad_slug_dir).unwrap_or_else(|e| panic!("mkdir bad: {e}"));
        std::fs::create_dir_all(&missing_md_dir).unwrap_or_else(|e| panic!("mkdir empty: {e}"));
        std::fs::write(
            valid_dir.join("SKILL.md"),
            "---\ndescription: Run repo audit\n---\n# My Skill\n",
        )
        .unwrap_or_else(|e| panic!("write valid: {e}"));
        std::fs::write(bad_slug_dir.join("SKILL.md"), "# Bad Slug\n")
            .unwrap_or_else(|e| panic!("write bad: {e}"));

        #[cfg(unix)]
        {
            let outside = base.join("outside-skill");
            std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
            std::fs::write(outside.join("SKILL.md"), "# Outside\n")
                .unwrap_or_else(|e| panic!("write outside: {e}"));
            let _ = std::os::unix::fs::symlink(&outside, skills_root.join("linked-dir"));
            let _ = std::os::unix::fs::symlink(
                outside.join("SKILL.md"),
                missing_md_dir.join("SKILL.md"),
            );
        }

        let found = discover_workspace_skills(&base);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].slug, "my_skill-1");
        assert_eq!(found[0].command, "/my_skill-1");
        assert_eq!(found[0].summary, "Run repo audit");

        let palette = slash_completions_with_skills("/my_", &found);
        assert_eq!(palette.len(), 1);
        assert_eq!(palette[0].0, "/my_skill-1");

        assert!(!is_valid_skill_slug(""));
        assert!(!is_valid_skill_slug("../evil"));
        assert!(!is_valid_skill_slug("UPPER"));
        assert!(!is_valid_skill_slug("has.dot"));
        assert!(is_valid_skill_slug("valid_slug-42"));

        assert_eq!(classify_slash_forward("/plan", &found), None);
        assert_eq!(classify_slash_forward("/fast", &found), None);
        assert_eq!(
            classify_slash_forward("/plan build feature x", &found),
            Some(SlashForward::Plan("build feature x".to_owned()))
        );
        assert_eq!(
            classify_slash_forward("/fast fix typo", &found),
            Some(SlashForward::Fast("fix typo".to_owned()))
        );
        assert_eq!(
            classify_slash_forward("/my_skill-1 --dry-run", &found),
            Some(SlashForward::Skill {
                slug: "my_skill-1".to_owned(),
                prompt: "/my_skill-1 --dry-run".to_owned(),
            })
        );
        assert_eq!(classify_slash_forward("/unknown-skill arg", &found), None);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn workspace_file_discovery_skips_ignored_dirs_symlinks_and_sensitive_files() {
        let base = std::env::temp_dir().join(format!(
            "srx-tui-files-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let ignored_git = base.join(".git");
        let ignored_target = base.join("target");
        let ignored_nm = base.join("node_modules");
        for d in [&src_dir, &ignored_git, &ignored_target, &ignored_nm] {
            std::fs::create_dir_all(d).unwrap_or_else(|e| panic!("mkdir {d:?}: {e}"));
        }
        std::fs::write(base.join("Cargo.toml"), "[package]\n")
            .unwrap_or_else(|e| panic!("write Cargo.toml: {e}"));
        std::fs::write(src_dir.join("main.rs"), "fn main() {}\n")
            .unwrap_or_else(|e| panic!("write main.rs: {e}"));
        std::fs::write(src_dir.join("lib.rs"), "pub fn ok() {}\n")
            .unwrap_or_else(|e| panic!("write lib.rs: {e}"));
        std::fs::write(base.join(".env"), "SECRET=1\n")
            .unwrap_or_else(|e| panic!("write .env: {e}"));
        std::fs::write(ignored_git.join("config"), "[core]\n")
            .unwrap_or_else(|e| panic!("write .git/config: {e}"));
        std::fs::write(ignored_target.join("app"), "bin")
            .unwrap_or_else(|e| panic!("write target/app: {e}"));
        std::fs::write(ignored_nm.join("index.js"), "")
            .unwrap_or_else(|e| panic!("write node_modules/index.js: {e}"));

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(src_dir.join("main.rs"), base.join("link.rs"));
        }

        let discovered = discover_workspace_files(&base);
        assert_eq!(
            discovered,
            vec![
                "Cargo.toml".to_owned(),
                "src/lib.rs".to_owned(),
                "src/main.rs".to_owned(),
            ]
        );

        #[cfg(unix)]
        {
            let link_root = base.join("root-link");
            let _ = std::os::unix::fs::symlink(&base, &link_root);
            assert!(discover_workspace_files(&link_root).is_empty());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn workspace_commands_discover_expand_precedence_and_reject_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "srx-tui-cmds-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let srx_cmds = base.join(".srx").join("commands");
        let oc_cmds = base.join(".opencode").join("commands");
        std::fs::create_dir_all(&srx_cmds).expect("create .srx/commands");
        std::fs::create_dir_all(&oc_cmds).expect("create .opencode/commands");

        std::fs::write(
            srx_cmds.join("review-pr.md"),
            "---\ndescription: Review a PR\nagent: plan\n---\nReview $1 and $2 ($ARGUMENTS).",
        )
        .expect("write srx review-pr");
        std::fs::write(
            oc_cmds.join("review-pr.md"),
            "---\ndescription: Old PR review\n---\nOld body.",
        )
        .expect("write oc review-pr");
        std::fs::write(oc_cmds.join("notes.md"), "Summarize recent notes.")
            .expect("write oc notes");
        std::fs::write(srx_cmds.join("compact.md"), "Must not shadow built-in.")
            .expect("write shadowed built-in");

        let escape_file = base.join("escape.md");
        std::fs::write(&escape_file, "Escaped.").expect("write escape");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&escape_file, srx_cmds.join("sym.md"));

        let discovered = discover_workspace_commands(&base);
        let slugs: Vec<&str> = discovered.iter().map(|c| c.slug.as_str()).collect();
        assert_eq!(slugs, vec!["notes", "review-pr"]);
        assert_eq!(discovered[1].description, "Review a PR");
        assert_eq!(discovered[1].agent.as_deref(), Some("Plan"));
        assert!(resolve_workspace_command(&base, "compact").is_none());
        #[cfg(unix)]
        assert!(resolve_workspace_command(&base, "sym").is_none());

        assert_eq!(
            expand_command_template(&discovered[1].body, "src/lib.rs src/main.rs"),
            "Review src/lib.rs and src/main.rs (src/lib.rs src/main.rs)."
        );
        assert_eq!(
            expand_command_template(&discovered[0].body, "today"),
            "Summarize recent notes.\n\ntoday"
        );

        let hits = slash_completions_with_commands("/review-", &[], &discovered);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "/review-pr");
        assert_eq!(hits[0].1, "Review a PR");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hardening_extract_skill_summary_rejects_symlink_and_reads_large_prefix() -> Result<(), String>
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-skill-summary-hardening-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;

        let large = dir.join("SKILL.md");
        let mut content = String::from("---\ndescription: Large skill prefix\n---\n");
        content.push_str(&"x".repeat((MAX_SKILL_HEADER_BYTES as usize) + 512));
        std::fs::write(&large, &content).map_err(|e| format!("write {}: {e}", large.display()))?;
        assert_eq!(extract_skill_summary(&large), "Large skill prefix");

        #[cfg(unix)]
        {
            let link = dir.join("link-SKILL.md");
            std::os::unix::fs::symlink(&large, &link)
                .map_err(|e| format!("symlink {}: {e}", link.display()))?;
            assert_eq!(extract_skill_summary(&link), "Workspace skill");
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
